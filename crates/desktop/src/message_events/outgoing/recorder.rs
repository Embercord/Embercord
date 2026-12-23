//! Disconnected continuation for an inert ordinary-text capture. No host
//! object, draft, App, user or delivery continuation enters the recorder.
use super::*;
use std::mem::MaybeUninit;

const INPUT: &str = "Meet \u{2603} at `9:00` / `9:00 PM` / `25:00` / <t:5:t>.";
const PLAIN: &str = "No shortcut `9:5` / <t:8:T>.";
const CHANNEL: u64 = 7;

#[derive(Default)]
struct Record {
    calls: usize,
    same_args: bool,
    text: Option<String>,
    pointer: usize,
}

unsafe extern "C" fn record(
    out: *mut c_void,
    context: *mut c_void,
    capture: *mut Capture,
    site: *const c_void,
) -> *mut c_void {
    // SAFETY: this callback is private to run(), which owns all four arguments.
    let record = unsafe { &mut *out.cast::<Record>() };
    record.calls += 1;
    record.same_args = context == capture.cast() && site == out.cast_const();
    let value = unsafe { &*ordinary::content(capture) };
    if let Some(text) = unsafe { value.text() } {
        record.pointer = text.as_ptr().addr();
        record.text = Some(text.to_owned());
    }
    context
}

fn run(strings: Strings, input: &str, channel: u64, change: bool) -> bool {
    let host = Host {
        next: record,
        strings,
    };
    // Only the two proved fields are interpreted. The rest are sentinel bytes,
    // never a native message, and the sole receiver above cannot schedule work.
    let mut buffer = MaybeUninit::<Capture>::uninit();
    let capture = buffer.as_mut_ptr();
    let mut result = Record::default();
    let out = std::ptr::from_mut(&mut result).cast::<c_void>();
    let context = capture.cast::<c_void>();
    // SAFETY: buffer is aligned and live through the synchronous dispatch;
    // all content, including initial storage, uses the supplied allocator pair.
    unsafe {
        capture
            .cast::<u8>()
            .write_bytes(0xa5, ordinary::CAPTURE_BYTES);
        capture
            .cast::<u8>()
            .add(ordinary::CHANNEL_OFFSET)
            .cast::<u64>()
            .write(channel);
        let value = ordinary::content(capture);
        crate::commands::clone_borrowed_string(strings.clone, value, input.as_ptr(), input.len());
        let before = (*value).text().map(|text| text.as_ptr().addr());
        let returned = dispatch(&host, out, context, capture, out.cast_const());
        (strings.release)(value);
        let untouched = (0..ordinary::CAPTURE_BYTES).all(|index| {
            (ordinary::CONTENT_OFFSET..ordinary::CONTENT_OFFSET + size_of::<NativeString>())
                .contains(&index)
                || (ordinary::CHANNEL_OFFSET..ordinary::CHANNEL_OFFSET + 8).contains(&index)
                || capture.cast::<u8>().add(index).read() == 0xa5
        });
        if !untouched
            || ordinary::channel(capture) != channel
            || returned != context
            || result.calls != 1
            || !result.same_args
            || before.is_none()
        {
            return false;
        }
        let Some(text) = result.text else {
            return false;
        };
        if !change {
            return text == input && before == Some(result.pointer);
        }
        let timestamp = |token: &str| {
            token
                .strip_prefix("<t:")
                .and_then(|s| s.strip_suffix(":t>"))
                .and_then(|s| s.parse::<i64>().ok())
        };
        let Some(middle) = text
            .strip_prefix("Meet \u{2603} at ")
            .and_then(|s| s.strip_suffix(" / `25:00` / <t:5:t>."))
        else {
            return false;
        };
        let Some((a, b)) = middle.split_once(" / ") else {
            return false;
        };
        before != Some(result.pointer) && timestamp(a).is_some() && timestamp(b).is_some()
    }
}

fn verify(strings: Strings, enabled: bool) -> bool {
    run(strings, INPUT, CHANNEL, enabled)
        && run(strings, INPUT, 0, false)
        && run(strings, PLAIN, CHANNEL, false)
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn check_requested() {
    if !std::env::var_os("EMBERCORD_OFFICIAL_TIMESTAMP_RECORDER").is_some_and(|v| v == "1")
        || !crate::command_runtime::no_send_guard_status().0
        || !ready()
    {
        return;
    }
    let Some(host) = HOST.get() else {
        return;
    };
    let id = embercord_features::send_timestamps::ID;
    let profile = crate::config::active_profile(id);
    let enabled = profile.as_ref().is_some_and(|profile| {
        profile
            .plugins
            .get(id)
            .and_then(|p| {
                p.settings
                    .get(embercord_features::send_timestamps::REPLACE_CONTENTS_KEY)
            })
            .is_none_or(crate::config::source_condition)
    });
    let ok = verify(host.strings, enabled);
    if let Ok(dir) = embercord_core::data_directory() {
        let facts = serde_json::json!({
            "pid": std::process::id(),
            "ordinary_text": true,
            "plugin": profile.is_some(),
            "replace": enabled,
            "disconnected_continuation_passed": ok
        });
        let _ = std::fs::write(dir.join("timestamp-recorder.json"), facts.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, gpui, plugin_settings::private_restart};
    use embercord_core::Profile;
    use embercord_features::send_timestamps::{ID, REPLACE_CONTENTS_KEY};
    use std::cell::Cell;

    thread_local! { static LIVE: Cell<usize> = const { Cell::new(0) }; }

    unsafe extern "C" fn clone(
        out: *mut NativeString,
        src: *const NativeString,
    ) -> *mut NativeString {
        let text = unsafe { (*src).text() }.unwrap_or_default();
        let mut bytes = std::mem::ManuallyDrop::new(text.as_bytes().to_vec());
        unsafe {
            out.cast::<[usize; 3]>().write([
                bytes.capacity(),
                bytes.as_mut_ptr() as usize,
                bytes.len(),
            ])
        };
        LIVE.set(LIVE.get() + 1);
        out
    }

    unsafe extern "C" fn release(value: *mut NativeString) {
        let [cap, ptr, len] = unsafe { value.cast::<[usize; 3]>().read() };
        drop(unsafe { Vec::from_raw_parts(ptr as *mut u8, len, cap) });
        LIVE.set(LIVE.get() - 1);
    }

    #[test]
    fn ordinary_timestamp_content_uses_one_continuation_and_paired_storage() {
        private_restart::isolated(
            "message_events::outgoing::recorder::tests::ordinary_timestamp_content_uses_one_continuation_and_paired_storage",
            |restarted| {
                let path = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    let mut seed = Profile::default();
                    seed.preference_or_insert(ID, true);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    seed.save(&path).unwrap();
                }
                let strings = Strings { clone, release };
                assert!(verify(strings, !restarted));
                assert_eq!(LIVE.get(), 0);
                assert!(gpui::set_plugin_setting(
                    ID,
                    REPLACE_CONTENTS_KEY,
                    restarted.into()
                ));
                assert!(verify(strings, restarted));
                if restarted {
                    let mut disabled = (*config::snapshot()).clone();
                    disabled.plugins.get_mut(ID).unwrap().requested_enabled = false;
                    config::publish(disabled);
                    assert!(verify(strings, false));
                    assert_eq!(
                        parsed::replacement_for(|| panic!("inactive plugin read content")),
                        None
                    );
                }
                assert_eq!(LIVE.get(), 0);
            },
        );
    }
}

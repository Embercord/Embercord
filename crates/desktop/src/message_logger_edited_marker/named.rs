//! Join a verified ordinary edited caption to its deferred Mana conversion.
//! No native object, caption, or text survives the callback.
use super::action::Binding;
use super::mark;
#[cfg(feature = "native-development-hooks")]
use crate::composer_lifecycle::mounted::current_frame;
use crate::{
    composer_lifecycle::mounted::observation_epoch,
    input,
    message_logger_ui::{Scope, retained_scope_for_current_session},
};
use embercord_features::message_logger::MessageKey;
use std::cell::Cell;
#[cfg(feature = "native-development-hooks")]
use std::ffi::c_void;

const ROW_IN_DRAW: u32 = 1 << 5;
const STYLED_CHILD: u32 = 1 << 6;
const NAME_MATCH: u32 = 1 << 7;
const CURRENT_SCOPE: u32 = 1 << 8;
const CONVERTED: u32 = 1 << 9;
const OUTPUT_NAMED: u32 = 1 << 10;
const OUTPUT_MATCH: u32 = 1 << 11;
const PAINT_IN_DRAW: u32 = 1 << 12;
const PAINT_MATCH: u32 = 1 << 13;
const INSIDE: u32 = 1 << 14;
const OUTSIDE: u32 = 1 << 15;
const LEFT_CAPTION: u32 = 1 << 16;
const LONG_NAME: u32 = 1 << 17;
const HOVER_ATTACHED: u32 = 1 << 27;
const HOVER_UNVERIFIED_PANE: u32 = 1 << 28;
const HOVER_REFUSED: u32 = 1 << 29;
const PAINT_SUPERSEDED: u32 = 1 << 31;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pending {
    epoch: u64,
    scope: Scope,
    key: MessageKey,
    pane: [u32; 2],
}

thread_local! {
    // A later matching caption supersedes an unconverted one. This can
    // miss a deferred conversion, but never associates it with another row.
    static PENDING: Cell<Option<Pending>> = const { Cell::new(None) };
    static PAINT: Cell<Option<(Pending, Option<Binding>)>> = const { Cell::new(None) };
    // Keep an owned identity only for the in/out transition. Never save a
    // native ID, Window, pointer position or hitbox between draws.
    static HOVERED: Cell<Option<(Scope, MessageKey)>> = const { Cell::new(None) };
}

fn enabled() -> bool {
    super::PROBE.get().is_some_and(|probe| probe.draw.is_some())
}

pub(crate) fn clear() {
    if enabled() {
        let _ = PENDING.try_with(|pending| pending.set(None));
        let _ = PAINT.try_with(|paint| paint.set(None));
    }
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn observe_scope(scope: Option<Scope>) {
    if enabled() && HOVERED.get().is_some_and(|(owner, _)| Some(owner) != scope) {
        HOVERED.set(None);
    }
}

pub(super) fn expect(scope: Scope, key: MessageKey, pane: [u32; 2]) {
    if enabled()
        && let Some(epoch) = observation_epoch()
    {
        PENDING.set(Some(Pending {
            epoch,
            scope,
            key,
            pane,
        }));
        mark(ROW_IN_DRAW);
    }
}

pub(crate) fn pending() -> bool {
    enabled()
        && PENDING
            .get()
            .is_some_and(|row| Some(row.epoch) == observation_epoch())
}

pub(super) fn matches_name(name: &[u8], id: u64) -> bool {
    let Some(suffix) = name.strip_prefix(b"edited-") else {
        return false;
    };
    if suffix.is_empty() || suffix.len() > 20 || suffix[0] == b'0' {
        return false;
    }
    let mut value = 0u64;
    for &byte in suffix {
        if !byte.is_ascii_digit() {
            return false;
        }
        let Some(next) = value
            .checked_mul(10)
            .and_then(|v| v.checked_add((byte - b'0') as u64))
        else {
            return false;
        };
        value = next;
    }
    value == id
}

/// # Safety
/// The pinned converter lends the optional SharedString in its live style.
/// Only inspect a variant with the exact expected active byte count.
pub(crate) unsafe fn matches(name: *const u8) -> Option<Pending> {
    let row = PENDING.get()?;
    if observation_epoch() != Some(row.epoch) || !super::admitted() {
        return None;
    }
    mark(STYLED_CHILD);
    let len = match unsafe { name.read() } {
        n @ 0..=0x17 => usize::from(n),
        0x18 | 0x19 => unsafe { name.add(16).cast::<usize>().read_unaligned() },
        _ => return None,
    };
    let id = row.key.message().get();
    if len != b"edited-".len() + id.ilog10() as usize + 1 {
        return None;
    }
    // SAFETY: active inline, static or Arc form, still owned by this converter.
    let view = unsafe { crate::native_shared_string::read(name) }?;
    if !matches_name(view.as_bytes(), id) {
        return None;
    }
    mark(NAME_MATCH);
    if retained_scope_for_current_session() != Some(row.scope)
        || row.scope.channel != row.key.channel()
    {
        return None;
    }
    mark(CURRENT_SCOPE);
    Some(row)
}

fn native_name(bytes: &[u8], key: MessageKey) -> Option<bool> {
    let short = bytes.strip_prefix(b"message-");
    matches_name(short.unwrap_or(bytes), key.message().get()).then_some(short.is_some())
}

fn record_binding(row: Pending, binding: Option<Binding>) {
    // A native call can invalidate the draw or replace its pending paint.
    if PAINT.get() == Some((row, None)) {
        PAINT.set(Some((row, binding)));
    }
}

fn hover_checks(long: bool, binding: Option<Binding>) -> u32 {
    INSIDE
        | match (long, binding) {
            (false, Some(Binding::Attached)) => HOVER_ATTACHED,
            (false, Some(Binding::UnverifiedPane)) => HOVER_UNVERIFIED_PANE,
            (false, Some(Binding::Refused)) => HOVER_REFUSED,
            _ => 0,
        }
}

/// # Safety
/// The caller lends the complete output of the signed stock Div conversion.
pub(crate) unsafe fn converted(row: Pending, out: *mut u8, size: usize) {
    if PENDING.get() == Some(row)
        && observation_epoch() == Some(row.epoch)
        && retained_scope_for_current_session() == Some(row.scope)
    {
        mark(CONVERTED);
        PENDING.set(None);
        if let Some((prior, Some(_))) = PAINT.replace(Some((row, None)))
            && prior.epoch == row.epoch
        {
            mark(PAINT_SUPERSEDED);
        }
        let Some(layout) = crate::gpui::layout().map(|l| &l.div) else {
            return;
        };
        if out.is_null() || layout.size != size || layout.interactivity + size_of::<usize>() > size
        {
            return;
        }
        // SAFETY: this is the same initialized Interactivity slot the shared
        // input service uses. Read it only while the Div is still borrowed.
        let owner = unsafe {
            out.add(layout.interactivity)
                .cast::<*mut u8>()
                .read_unaligned()
        };
        if let Some(name) = unsafe { input::named_element(owner, |s| native_name(s, row.key)) } {
            mark(OUTPUT_NAMED);
            if name.is_some() {
                mark(OUTPUT_MATCH);
            }
            if name == Some(false) {
                // SAFETY: the converter returned its exclusive complete Div
                // with the exact native name verified during guarded paint.
                let binding = unsafe { super::action::bind(owner, row.scope, row.key, row.pane) };
                record_binding(row, binding);
            }
        }
    }
}

/// # Safety
/// Before the original paint, this Div lends its Interactivity and the
/// corresponding Hitbox, Window and App. Nothing is changed or retained.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn paint(
    owner: *const u8,
    hitbox: *const u8,
    window: *mut c_void,
    app: *mut c_void,
) {
    if !enabled() {
        return;
    }
    let Some((row, binding)) = PAINT.get() else {
        return;
    };
    if current_frame(window, app) != Some(row.epoch)
        || hitbox.is_null()
        || !input::mouse_hitbox_available()
    {
        return;
    }
    mark(PAINT_IN_DRAW);
    let Some(long) =
        (unsafe { input::named_element(owner, |s| native_name(s, row.key)) }).flatten()
    else {
        return;
    };
    PAINT.set(None);
    if !crate::command_runtime::no_send_guard_status().0
        || retained_scope_for_current_session() != Some(row.scope)
        || row.key.channel() != row.scope.channel
    {
        HOVERED.set(None);
        return;
    }
    mark(PAINT_MATCH | if long { LONG_NAME } else { 0 });
    if unsafe { input::mouse_hitbox_hovered(hitbox.cast(), window) } {
        HOVERED.set(Some((row.scope, row.key)));
        // Correlate by the verified name and epoch only. This does not read
        // the native listener vector or establish that a press survived.
        mark(hover_checks(long, binding));
    } else {
        let left = HOVERED.take() == Some((row.scope, row.key));
        mark(OUTSIDE | if left { LEFT_CAPTION } else { 0 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caption_hover_rejects_replaced_bindings_and_long_names() {
        let key = MessageKey::new(4, 17).unwrap();
        let row = Pending {
            epoch: 5,
            scope: Scope::for_marker_test(key.channel(), 1),
            key,
            pane: [11, 12],
        };
        PAINT.set(Some((row, None)));
        for stale in [
            Pending { epoch: 4, ..row },
            Pending {
                pane: [11, 13],
                ..row
            },
            Pending {
                key: MessageKey::new(4, 18).unwrap(),
                ..row
            },
        ] {
            record_binding(stale, Some(Binding::Attached));
            assert!(PAINT.get() == Some((row, None)));
        }
        assert_eq!(hover_checks(false, None), INSIDE);
        for (binding, check) in [
            (Binding::Attached, HOVER_ATTACHED),
            (Binding::UnverifiedPane, HOVER_UNVERIFIED_PANE),
            (Binding::Refused, HOVER_REFUSED),
        ] {
            PAINT.set(Some((row, None)));
            record_binding(row, Some(binding));
            let (_, observed) = PAINT.take().unwrap();
            assert_eq!(hover_checks(true, observed), INSIDE);
            assert_eq!(hover_checks(false, observed), INSIDE | check);
        }
        record_binding(row, Some(Binding::Attached));
        assert!(PAINT.get().is_none());
    }

    #[test]
    fn both_known_caption_names_require_the_same_complete_key() {
        let key = MessageKey::new(8, 17).unwrap();
        assert_eq!(native_name(b"edited-17", key), Some(false));
        assert_eq!(native_name(b"message-edited-17", key), Some(true));
        for bytes in [
            "edited-8",
            "message-edited-8",
            "message-edited-017",
            "message-message-edited-17",
            "message-edited-17-1",
            "edited-17 ",
        ] {
            assert_eq!(native_name(bytes.as_bytes(), key), None);
        }
    }

    #[test]
    fn caption_names_are_canonical_and_match_the_exact_row() {
        assert!(matches_name(b"edited-17", 17));
        assert!(matches_name(b"edited-18446744073709551615", u64::MAX));
        for name in [
            "edited-0",
            "edited-017",
            "message-edited-17",
            "edited-",
            "edited-17 ",
            "edited-18",
            "edited-+17",
            "edited-17x",
            "edited-18446744073709551633",
        ] {
            assert!(!matches_name(name.as_bytes(), 17));
        }
    }
}

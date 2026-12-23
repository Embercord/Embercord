//! Ordinary image entry points on official Phoenix. The native-development
//! recording probes have separate lifetimes and never deliver real requests.
use serde::{Deserialize, Serialize};
use super::{
    Handoff, committed_original_in_chat,
    delivery::{self, Strings, Text},
    lookup, owner, producer, viewer,
};
use crate::{
    native_call_observer::Arguments,
    native_layout_read::{call_at, word},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;

mod status;
use status::Status;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    chat: producer::Constructors,
    viewer: viewer::ViewerSource,
}

impl Prepared {
    fn locate(scan: &ReferenceScan<'_, '_>) -> Option<Self> {
        let viewer = viewer::locate(scan)?;
        if !viewer.omitted_motion {
            return None;
        }
        let chat = producer::constructors(scan, &producer::locate(scan)?)?;
        let found = Self { chat, viewer };
        found.agrees(scan).then_some(found)
    }

    fn agrees(&self, image: &Image<'_>) -> bool {
        let pair = self.chat.pair;
        let single = self.chat.single;
        let viewer = (self.viewer.site, self.viewer.target);
        pair.0 != single.0
            && viewer.0 != single.0
            && viewer.0 != pair.0
            && [pair, single, viewer]
                .iter()
                .all(|&(at, target)| call_at(image, at) == Some(target))
    }
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    if !Handoff::at_startup().enabled_at_startup {
        return None;
    }
    let prepared = Prepared::locate(scan);
    if prepared.is_none() {
        log::warn!("FixImagesQuality unavailable on the current image layout");
    }
    prepared
}

/// The current signed preparation routine passes two exclusive local
/// Strings for a pair or the sole primary String for an unpaired tile.
/// Require the actual call, local slots and variant together.
fn slots(chat: &producer::Constructors, a: &Arguments) -> Option<(usize, Option<usize>)> {
    let next = usize::try_from(word(a.rsp, 0)?).ok()?;
    if a.rsp % 16 != 8 || a.r9 != a.rsp.checked_add(0x738)? {
        return None;
    }
    if next == chat.pair.0.checked_add(5)?
        && a.rdx as u8 == 2
        && a.r8 == a.rsp.checked_add(0x8e8)?
    {
        Some((a.r8, Some(a.r9)))
    } else if next == chat.single.0.checked_add(5)? && a.rdx == 0 && a.r8 == a.rsi {
        Some((a.r9, None))
    } else {
        None
    }
}

/// # Safety
/// The shared UI observer lends the unique input slots of the two pinned
/// constructors until return. No reference is kept in application state.
unsafe fn before_chat(
    chat: &producer::Constructors,
    host: Strings,
    a: &Arguments,
    original: bool,
    status: &Status,
) -> Option<()> {
    let (first, second) = slots(chat, a)?;
    let attachment = owner::read(a.rsp, a.rsi, a.r15)?;
    // SAFETY: the two disjoint slots are initialized stack locals of the
    // current constructor's caller. The constructor consumes each once.
    let first = unsafe { &mut *(first as *mut Text) };
    let other = second.map(|slot| unsafe { &mut *(slot as *mut Text) });
    delivery::replace(host, &attachment, original, first, other)?;
    status.chat(original);
    Some(())
}

/// The viewer takes an immutable byte span, a secondary-provider control,
/// two measurements and the original render context. Only the span can
/// change. The original resolver always runs exactly once and owns the result.
type View = unsafe extern "C" fn(usize, usize, *const u8, usize, u8, f32, f32, usize) -> usize;

struct Runtime {
    plan: Prepared,
    strings: Strings,
    view: View,
    status: Status,
}

#[derive(Clone, Copy)]
struct Request {
    out: usize,
    viewer: usize,
    src: *const u8,
    len: usize,
    secondary: u8,
    width: f32,
    height: f32,
    context: usize,
}

impl Request {
    unsafe fn resolve(
        self,
        layout: &viewer::ViewerSource,
        original: View,
        enabled: bool,
        status: &Status,
    ) -> usize {
        let selected = std::panic::catch_unwind(|| {
            if !enabled || self.out == 0 {
                return None;
            }
            lookup::ordinary_viewer(
                layout,
                self.viewer,
                self.src as usize,
                self.len,
                self.secondary,
            )
        })
        .ok()
        .flatten();
        let (source, len) = selected
            .as_ref()
            .map_or((self.src, self.len), |s| (s.as_ptr(), s.len()));
        // An already-original source may produce identical bytes. Compare only
        // during the verified borrow and keep the resolver's input unchanged.
        let changed = selected.as_ref().is_some_and(|s| {
            // SAFETY: ordinary_viewer verified this nonempty, bounded span.
            // The caller lends it immutably through this synchronous call.
            len != self.len
                || s.as_bytes() != unsafe { std::slice::from_raw_parts(self.src, self.len) }
        });
        // SAFETY: the pinned resolver copies or looks up the span before
        // returning. Its borrowed source is never used as an owned String.
        let result = unsafe {
            original(
                self.out,
                self.viewer,
                source,
                len,
                self.secondary,
                self.width,
                self.height,
                self.context,
            )
        };
        if changed && result == self.out {
            status.viewer();
        }
        result
    }
}

#[cfg(not(feature = "native-development-hooks"))]
mod normal {
    use super::*;
    use crate::native_call_observer;
    use std::sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    };

    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    static READY: AtomicBool = AtomicBool::new(false);

    pub(crate) fn attached() -> bool {
        READY.load(Ordering::Acquire)
    }

    pub(crate) fn delivery_status() -> Option<&'static str> {
        if !attached() {
            return None;
        }
        RUNTIME
            .get()?
            .status
            .for_setting(committed_original_in_chat()?)
    }

    unsafe fn chat(a: &Arguments) {
        if !READY.load(Ordering::Acquire) {
            return;
        }
        let Some(runtime) = RUNTIME.get() else { return };
        let Some(original) = committed_original_in_chat() else {
            return;
        };
        // SAFETY: configured only at the two checked constructors below.
        unsafe {
            before_chat(
                &runtime.plan.chat,
                runtime.strings,
                a,
                original,
                &runtime.status,
            )
        };
    }

    unsafe extern "C" fn view(
        out: usize,
        viewer: usize,
        src: *const u8,
        len: usize,
        secondary: u8,
        width: f32,
        height: f32,
        context: usize,
    ) -> usize {
        let Some(runtime) = RUNTIME.get() else {
            std::process::abort()
        };
        let request = Request {
            out,
            viewer,
            src,
            len,
            secondary,
            width,
            height,
            context,
        };
        // SAFETY: registered only for the proved viewer signature.
        unsafe {
            request.resolve(
                &runtime.plan.viewer,
                runtime.view,
                READY.load(Ordering::Acquire),
                &runtime.status,
            )
        }
    }

    /// Called only inside the existing suspended official startup transaction.
    /// No partial image binding may be published as a healthy runtime.
    pub(crate) fn attach(image: &Image<'static>, plan: Prepared) -> Result<(), String> {
        if !plan.agrees(image) {
            return Err("FixImagesQuality source calls changed".into());
        }
        let pair = plan.chat.pair;
        let single = plan.chat.single;
        let viewer = (plan.viewer.site, plan.viewer.target);
        // SAFETY: immutable discovery bound each signature, including native
        // String ownership, to the exact same mapped image.
        let strings = unsafe {
            Strings {
                copy: std::mem::transmute::<usize, delivery::CopyText>(plan.chat.copy),
                release: std::mem::transmute::<usize, delivery::DropText>(plan.chat.release),
            }
        };
        let original = unsafe { std::mem::transmute::<usize, View>(plan.viewer.target) };
        RUNTIME
            .set(Runtime {
                plan,
                strings,
                view: original,
                status: Status::default(),
            })
            .map_err(|_| "FixImagesQuality already registered")?;
        // Slots 6 and 7 are dedicated to attachment rendering. Development
        // builds use the recording probes instead and omit this entire module.
        for (slot, (at, target)) in [(6, pair), (7, single)] {
            // SAFETY: startup excludes execution and the shared observer
            // forwards all original constructor arguments and result channels.
            let entry = unsafe { native_call_observer::configure(slot, target, chat) }?;
            if unsafe { image.hook_call(at, &[], entry) }.map_err(|e| e.to_string())? != target {
                return Err("FixImagesQuality constructor changed".into());
            }
        }
        // SAFETY: same startup transaction, exact viewer source target above.
        if unsafe { image.hook_call(viewer.0, &[], view as *const () as usize) }
            .map_err(|e| e.to_string())?
            != viewer.1
        {
            return Err("FixImagesQuality viewer changed".into());
        }
        READY.store(true, Ordering::Release);
        Ok(())
    }
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) use normal::{attach, attached, delivery_status};

#[cfg(feature = "native-development-hooks")]
pub(crate) fn delivery_status() -> Option<&'static str> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, mem::MaybeUninit};

    #[test]
    fn no_delivery_status_before_activation() {
        assert_eq!(delivery_status(), None);
    }

    fn exercise_chat(plan: &producer::Constructors) {
        exercise_chat_setting(plan, true)
    }

    fn exercise_chat_setting(plan: &producer::Constructors, use_original: bool) {
        delivery::tests::with_strings(|strings| {
            for paired in [false, true] {
                owner::tests::with_frame(|rsp, end, source| {
                    // SAFETY: this test frame reserves the two disjoint,
                    // aligned string slots and the synthetic return address.
                    unsafe {
                        let mut a: Arguments = MaybeUninit::zeroed().assume_init();
                        a.rsp = rsp;
                        a.rsi = 1;
                        a.r15 = end;
                        a.r9 = rsp + 0x738;
                        a.r8 = if paired { rsp + 0x8e8 } else { 1 };
                        a.rdx = if paired { 2 } else { 0 };
                        let at = if paired { plan.pair.0 } else { plan.single.0 };
                        let original = format!("{source}&width=60");
                        let mut locals = vec![a.r9];
                        if paired {
                            locals.push(a.r8);
                        }
                        for &slot in &locals {
                            (strings.copy)(
                                slot as *mut Text,
                                original.as_ptr(),
                                original.len(),
                                original.as_ptr(),
                                original.len(),
                            );
                        }
                        let status = Status::default();
                        (rsp as *mut usize).write(at + 4);
                        assert!(before_chat(plan, strings, &a, true, &status).is_none());
                        (rsp as *mut usize).write(at + 5);
                        a.r15 -= 0x230;
                        assert!(before_chat(plan, strings, &a, true, &status).is_none());
                        assert_eq!(status.line(), None);
                        assert_eq!(lookup::owned_source(a.r9, 0).unwrap(), original);
                        a.r15 = end;
                        before_chat(plan, strings, &a, use_original, &status).unwrap();
                        assert_eq!(
                            status.line(),
                            Some(if use_original {
                                "Chat requested originals."
                            } else {
                                "Chat requested optimized images."
                            })
                        );
                        let unchanged = Status::default();
                        assert!(before_chat(plan, strings, &a, use_original, &unchanged).is_none());
                        assert_eq!(unchanged.line(), None);
                        let expected = |animated: bool| {
                            if use_original {
                                format!(
                                    "https://cdn.discordapp.com/attachments/4/2/fixture.png?hm=synthetic&animated={animated}"
                                )
                            } else {
                                // The synthetic 2048 x 1536 attachment keeps its
                                // aspect ratio when limited to 2.4 million pixels.
                                format!("{source}&animated={animated}&width=1789&height=1342")
                            }
                        };
                        assert_eq!(lookup::owned_source(a.r9, 0).unwrap(), expected(true));
                        if paired {
                            assert_eq!(lookup::owned_source(a.r8, 0).unwrap(), expected(false));
                        }
                        for slot in locals {
                            (strings.release)(slot as *mut Text);
                        }
                    }
                });
            }
        });
    }

    #[test]
    fn both_constructors_require_exact_slots_and_the_current_attachment() {
        let plan = producer::Constructors {
            pair: (10, 20),
            single: (30, 40),
            copy: 0,
            release: 0,
        };
        exercise_chat(&plan);
        exercise_chat_setting(&plan, false);
    }

    thread_local! {static CALLS: RefCell<Vec<(String,usize,usize,u8,f32,f32)>> = const{ RefCell::new(Vec::new()) };}
    unsafe extern "C" fn view(
        out: usize,
        viewer: usize,
        src: *const u8,
        len: usize,
        secondary: u8,
        width: f32,
        height: f32,
        context: usize,
    ) -> usize {
        // SAFETY: test gives a literal or a live candidate borrowed through this call.
        let s =
            String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(src, len) }).into_owned();
        CALLS.with_borrow_mut(|calls| calls.push((s, viewer, context, secondary, width, height)));
        out
    }

    fn exercise_viewer(layout: &viewer::ViewerSource) {
        let original = "https://media.discordapp.net/attachments/4/2/fixture.png?hm=synthetic";
        let mut viewer = [0usize; 0x580 / 8];
        let mut item = [0usize; 0x2f8 / 8];
        item[8] = original.len();
        item[9] = original.as_ptr() as usize;
        item[10] = original.len();
        item[0x2f0 / 8] = 3 << 16;
        viewer[0x218 / 8] = item.as_ptr() as usize;
        viewer[0x220 / 8] = 1;
        let key = viewer.as_ptr() as usize;
        let request = Request {
            out: 90,
            viewer: key,
            src: original.as_ptr(),
            len: original.len(),
            secondary: 0,
            width: 721.5,
            height: 480.25,
            context: 95,
        };
        let cdn =
            "https://cdn.discordapp.com/attachments/4/2/fixture.png?hm=synthetic&animated=true";
        let status = Status::default();
        // SAFETY: the receiver only records the current test span.
        unsafe {
            assert_eq!(request.resolve(layout, view, false, &status), 90);
            assert_eq!(status.line(), None);
            viewer[layout.selection_offset / 8] = 1;
            assert_eq!(request.resolve(layout, view, true, &status), 90);
            assert_eq!(status.line(), None);
            viewer[layout.selection_offset / 8] = 0;
            std::hint::black_box(&viewer);
            assert_eq!(request.resolve(layout, failed_view, true, &status), 0);
            assert_eq!(status.line(), None);
            assert_eq!(request.resolve(layout, view, true, &status), 90);
            assert_eq!(status.line(), Some("Viewer requested originals."));

            item[8..=10].copy_from_slice(&[cdn.len(), cdn.as_ptr() as usize, cdn.len()]);
            let unchanged = Request {
                src: cdn.as_ptr(),
                len: cdn.len(),
                ..request
            };
            assert_eq!(
                lookup::ordinary_viewer(layout, key, unchanged.src as usize, unchanged.len, 0)
                    .as_deref(),
                Some(cdn)
            );
            let fresh = Status::default();
            assert_eq!(unchanged.resolve(layout, view, true, &fresh), 90);
            assert_eq!(fresh.line(), None);
        }
        let calls = CALLS.take();
        assert_eq!(
            calls,
            [original, original, cdn, cdn, cdn].map(|s| (s.to_owned(), key, 95, 0, 721.5, 480.25))
        );
    }

    unsafe extern "C" fn failed_view(
        out: usize,
        viewer: usize,
        src: *const u8,
        len: usize,
        secondary: u8,
        width: f32,
        height: f32,
        context: usize,
    ) -> usize {
        // SAFETY: same test receiver, but the resolver does not return the output.
        unsafe { view(out, viewer, src, len, secondary, width, height, context) };
        0
    }

    #[test]
    fn viewer_forwards_geometry_context_and_result_once_on_replacement_or_fallback() {
        exercise_viewer(&viewer::ViewerSource {
            site: 1,
            target: 2,
            selection_offset: 0x4f8,
            omitted_motion: true,
        });
    }

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the official 101989 file"]
    fn signed_normal_activation_and_chat_setting_across_restart() {
        use crate::{
            config,
            fix_images_quality::{ORIGINAL_IN_CHAT, PLUGIN},
        };
        use embercord_core::{Profile, backups::commit_preference_change};
        crate::plugin_settings::private_restart::isolated(
            "fix_images_quality::runtime::tests::signed_normal_activation_and_chat_setting_across_restart",
            |restarted| {
                let profile = embercord_core::data_directory()
                    .unwrap()
                    .join("profile.json");
                if !restarted {
                    std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
                    let mut seed = Profile::default();
                    seed.preference_or_insert(PLUGIN, true).requested_enabled = true;
                    seed.save(&profile).unwrap();
                }
                let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
                let data = std::fs::read(&path).unwrap();
                let file = phoenix_sigs::file::BinaryFile::parse(&path, &data).unwrap();
                let scan = ReferenceScan::new(file.image());
                let plan = prepare(&scan).expect("enabled profile plans both routes");
                assert_eq!(committed_original_in_chat(), Some(restarted));
                exercise_chat_setting(&plan.chat, committed_original_in_chat().unwrap());
                exercise_viewer(&plan.viewer);

                let mut committed = config::active_profile(PLUGIN).unwrap().as_ref().clone();
                let mut next = committed.clone();
                let pref = next.plugins.get_mut(PLUGIN).unwrap();
                if restarted {
                    pref.requested_enabled = false;
                } else {
                    pref.settings.insert(ORIGINAL_IN_CHAT.into(), true.into());
                }
                commit_preference_change(&mut next, &mut committed, &profile).unwrap();
                config::publish(committed);
                if restarted {
                    assert!(
                        prepare(&scan).is_none(),
                        "disabled startup registered a plan"
                    );
                }
                // Option changes affect the next lookup. Enabling or disabling
                // is latched at startup and cannot retire a running plan.
                assert_eq!(committed_original_in_chat(), Some(true));
                exercise_chat_setting(&plan.chat, committed_original_in_chat().unwrap());
            },
        );
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the official 101989 file"]
    fn signed_normal_delivery_plan_uses_both_ordinary_chat_routes_and_viewer() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let data = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &data).unwrap();
        let scan = ReferenceScan::new(file.image());
        let mut plan = Prepared::locate(&scan).expect("current normal image route");
        exercise_chat(&plan.chat);
        exercise_viewer(&plan.viewer);
        plan.chat.single.1 = plan.chat.pair.1;
        assert!(!plan.agrees(&scan));
    }
}


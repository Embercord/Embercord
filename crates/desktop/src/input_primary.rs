//! Borrow the native repetition count during the matching primary release.
//! Some stock renderers convert their action to a typed message without
//! forwarding a ClickEvent. This scope cannot generate an action. Only a
//! completed stock listener may consult it. No position or input log.
use serde::{Deserialize, Serialize};
use crate::{native_layout_read::pinned_call, reference_scan::ReferenceScan};
use phoenix_hook::{image::Image, x86};
use std::{cell::Cell, ffi::c_void, sync::OnceLock};

const DOWN: [u8; 16] = [
    0xe3, 0x3f, 0xfb, 0xba, 0x49, 0xef, 0x43, 0xd4, 0x0c, 0xfa, 0xdc, 0x68, 0x7b, 0x0a, 0x95, 0xb6,
];
const UP: [u8; 16] = [
    0xb8, 0x2b, 0xb2, 0x19, 0x57, 0x79, 0x3b, 0xd0, 0x50, 0xb0, 0xac, 0xcf, 0x94, 0x9b, 0x72, 0x87,
];
/// Exact (input dispatch, mouse dispatcher) bodies per Phoenix build. 2.0.102170
/// keeps every 101989 size, call offset and table operand. Only relocated
/// call and data displacements change both digests.
const BUILDS: [(&str, &str); 2] = [
    (
        "c70a2ecb4b27373c55b96174d68045d15be376b8ac7fcd7c7acb4b206c3a2c9d",
        "a23e092931a4a7775959d0d2b4346f2f3b60d710bbb272ab833e72c23a9897ea",
    ),
    (
        "ba247b8af78fc510838d3aa476b2f8388e36f442f533d877b7c15569fd147a6f",
        "1a2a43357cfca97f3964d2f260cf53eb62b0daa06d412cd0fa5e0a690a873919",
    ),
];
const ARGS: &[u8] = &[0x48, 0x89, 0xf9, 0x48, 0x89, 0xda, 0x4d, 0x89, 0xf1, 0xe8];

type Ui = *mut c_void;
type Dispatch = unsafe extern "system" fn(Ui, *const c_void, usize, Ui);
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    call: usize,
    bytes: [u8; 5],
    dispatcher: usize,
    down: usize,
    up: usize,
}

fn table(s: &ReferenceScan<'_, '_>, at: usize, kind: &[u8; 16]) -> Option<usize> {
    let code = s.read(at, 7)?;
    if code[..3] != [0x4c, 0x8d, 0x05] {
        return None;
    }
    let table = x86::disasm(code, at, 1).pop()?.target?;
    if s.is_code(table)
        || s.read_usize(table)? != 0
        || s.read_usize(table + 8)? != 24
        || s.read_usize(table + 16)? != 8
    {
        return None;
    }
    let getter = s.read_usize(table + 24)?;
    let bytes = s.read(getter, 14)?;
    if !s.is_code(getter)
        || bytes[..6] != [0x48, 0x89, 0xc8, 0x0f, 0x10, 0x05]
        || bytes[10..] != [0x0f, 0x11, 1, 0xc3]
    {
        return None;
    }
    let id = (getter + 10)
        .checked_add_signed(i32::from_le_bytes(bytes[6..10].try_into().ok()?) as isize)?;
    (s.read(id, 16)? == kind).then_some(table)
}
fn locate(s: &ReferenceScan<'_, '_>, site: usize) -> Option<Prepared> {
    let owner = s.function_containing(site)?;
    if site.checked_sub(owner) != Some(0x983) {
        return None;
    }
    let (_, mouse) = BUILDS
        .into_iter()
        .find(|&(input, _)| crate::native_layout_read::pinned(s, owner, 0x3fb2, input).is_some())?;
    // The physical platform path supplies a borrowed Window, event,
    // Any table and App. Synthetic draw and replay use different calls.
    let dispatcher = pinned_call(s, owner, 0x98c, 0xc9c, mouse)?;
    let call = site + 9;
    let down = table(s, owner + 0x8f4, &DOWN)?;
    let up = table(s, owner + 0x88d, &UP)?;
    if up == down {
        return None;
    }
    Some(Prepared {
        call,
        bytes: s.read(call, 5)?.try_into().ok()?,
        dispatcher,
        down,
        up,
    })
}
pub(crate) fn prepare(s: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    let mut m = s.find_bytes_iter(ARGS).filter_map(|a| locate(s, a));
    m.next()
        .filter(|_| m.next().is_none())
        .ok_or_else(|| "physical GPUI mouse event types did not validate".to_owned())
}
static BINDING: OnceLock<(Prepared, Dispatch)> = OnceLock::new();
impl Prepared {
    pub(crate) fn verify(&self, image: &Image<'_>) -> Result<(), String> {
        let s = ReferenceScan::legacy(image);
        let owner = self.call.checked_sub(0x98c).ok_or("missing mouse owner")?;
        if image.read(self.call, 5) != Some(self.bytes.as_slice())
            || x86::call_target(image, &self.bytes, self.call) != Some((5, self.dispatcher))
            || table(&s, owner + 0x8f4, &DOWN) != Some(self.down)
            || table(&s, owner + 0x88d, &UP) != Some(self.up)
        {
            return Err("GPUI primary dispatch changed before attachment".into());
        }
        Ok(())
    }
    pub(crate) fn attach(&self, image: &Image<'static>) -> Result<(), String> {
        self.verify(image)?;
        // SAFETY: this verified call forwards four arguments and its caller
        // does not use a return value. The shared dispatcher remains intact.
        let original = unsafe { std::mem::transmute::<usize, Dispatch>(self.dispatcher) };
        BINDING
            .set((*self, original))
            .map_err(|_| "primary dispatch already attached")?;
        let previous = unsafe { image.hook_call(self.call, &[], dispatch as *const () as usize) }
            .map_err(|e| e.to_string())?;
        if previous != self.dispatcher {
            return Err("GPUI primary dispatch changed".into());
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Press {
    window: usize,
    app: usize,
    count: i32,
}
thread_local! {
    static PENDING:Cell<Option<Press>>=const{Cell::new(None)};
    static ACTIVE: Cell<Option<Press>> = const { Cell::new(None) };
    // Opaque identity of the event only for the duration of its synchronous dispatch.
    static UP_EVENT: Cell<usize> = const { Cell::new(0) };
    // Opaque equality keys only. Never dereference a remembered address.
    static MAPPED:Cell<Option<(usize,u64)>>=const{Cell::new(None)};
}
/// Bind one converted action to the currently completing physical click.
/// Mapping a different action revokes any earlier association.
pub(crate) fn note_action(action: usize, item: u64) -> bool {
    let valid = action != 0 && item != 0 && ACTIVE.get().is_some();
    MAPPED.set(valid.then_some((action, item)));
    valid
}
pub(crate) fn take_action(action: usize, item: u64) -> bool {
    MAPPED.take() == Some((action, item)) && ACTIVE.get().is_some()
}
pub(crate) fn matches_release(window: usize, app: usize, event: usize) -> bool {
    event != 0
        && UP_EVENT.get() == event
        && ACTIVE
            .get()
            .is_some_and(|press| press.window == window && press.app == app)
}
pub(crate) fn clear() {
    UP_EVENT.set(0);
    MAPPED.set(None);
    PENDING.set(None);
    ACTIVE.set(None);
}
fn release(window: Ui, app: Ui, primary: bool) -> Option<Press> {
    let press = PENDING.take()?;
    (primary && press.window == window as usize && press.app == app as usize).then_some(press)
}
pub(crate) fn detail(window: Ui, app: Ui) -> Option<i32> {
    ACTIVE
        .get()
        .filter(|p| p.window == window as usize && p.app == app as usize)
        .map(|p| p.count)
}
#[cfg(test)]
fn during<R>(current: Option<Press>, run: impl FnOnce() -> R) -> R {
    during_event(current, 0, run)
}
fn during_event<R>(current: Option<Press>, event: usize, run: impl FnOnce() -> R) -> R {
    // A nested native dispatch invalidates the outer release.
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            MAPPED.set(None);
            UP_EVENT.set(0);
            ACTIVE.set(None)
        }
    }
    let _reset = Reset;
    MAPPED.set(None);
    UP_EVENT.set(if current.is_some() { event } else { 0 });
    ACTIVE.set(current);
    run()
}
unsafe extern "system" fn dispatch(window: Ui, event: *const c_void, table: usize, app: Ui) {
    let Some((binding, original)) = BINDING.get() else {
        std::process::abort()
    };
    let current = if table == binding.down {
        // SAFETY: this exact table is the native MouseDown type. Capture
        // its stock click count, never MouseUp's fixed value of one.
        let press = unsafe { super::mouse_down(event) }
            .filter(|d| d.primary)
            .map(|d| Press {
                window: window as usize,
                app: app as usize,
                count: i32::try_from(d.count).unwrap_or(i32::MAX),
            });
        PENDING.set(press);
        None
    } else if table == binding.up {
        // The independently validated up layout has the same button field.
        let primary = super::MOUSE.get().is_some_and(|layout| {
            !event.is_null() && unsafe { event.cast::<u8>().add(layout.button).read() } == 2
        });
        release(window, app, primary)
    } else {
        None
    };
    // SAFETY: all original arguments are lent unchanged exactly once.
    during_event(current, event as usize, || unsafe {
        original(window, event, table, app)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_identity_cannot_outlive_a_nested_or_completed_event() {
        let press = Some(Press {
            window: 4,
            app: 5,
            count: 1,
        });
        during_event(press, 7, || {
            assert!(matches_release(4, 5, 7));
            assert!(!matches_release(4, 5, 8));
            assert!(!matches_release(4, 6, 7));
            assert!(!matches_release(1, 5, 7));
            during_event(None, 7, || assert!(!matches_release(4, 5, 7)));
            assert!(!matches_release(4, 5, 7));
        });
        assert!(!matches_release(4, 5, 7));
    }
    #[test]
    fn converted_actions_are_one_shot_and_nested_events_invalidate_them() {
        let press = Some(Press {
            window: 1,
            app: 2,
            count: 2,
        });
        assert!(!note_action(11, 42));
        during(press, || {
            assert!(!note_action(0, 42));
            assert!(!note_action(11, 0));
            assert!(note_action(11, 42));
            assert!(!take_action(11, 43));
            assert!(!take_action(11, 42));
            assert!(note_action(11, 42));
            assert!(!take_action(12, 42));
            assert!(note_action(11, 42));
            assert!(take_action(11, 42));
            assert!(!take_action(11, 42));
            assert!(note_action(11, 42));
            during(None, || assert!(!take_action(11, 42)));
            assert!(!take_action(11, 42));
        });
        during(press, || assert!(note_action(11, 42)));
        during(press, || assert!(!take_action(11, 42)));
    }
    #[test]
    fn primary_release_lends_its_count_for_this_dispatch_only() {
        let window = 1 as Ui;
        let app = 2 as Ui;
        let press = Some(Press {
            window: 1,
            app: 2,
            count: 3,
        });
        for (w, a, primary) in [
            (3 as Ui, app, true),
            (window, 3 as Ui, true),
            (window, app, false),
        ] {
            PENDING.set(press);
            assert!(release(w, a, primary).is_none());
            assert!(release(window, app, true).is_none());
        }
        PENDING.set(press);
        during(release(window, app, true), || {
            assert_eq!(detail(window, app), Some(3));
            assert_eq!(detail(3 as Ui, app), None);
            assert_eq!(detail(window, 3 as Ui), None);
            during(None, || assert_eq!(detail(window, app), None));
            assert_eq!(detail(window, app), None);
        });
        assert!(release(window, app, true).is_none());
        PENDING.set(press);
        clear();
        assert!(release(window, app, true).is_none());
    }
    #[test]
    #[ignore = "requires signed Phoenix 2.0.101989"]
    fn signed_primary_release_checks_both_event_types() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let data = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &data).unwrap();
        let scan = ReferenceScan::legacy(file.image());
        let mut p = prepare(&scan).unwrap();
        p.verify(file.image()).unwrap();
        std::mem::swap(&mut p.down, &mut p.up);
        assert!(p.verify(file.image()).is_err());
    }
}

//! One owned native Escape binding, scoped to Embercord modal trees.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use std::{
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
#[path = "focus_binding_locators.rs"]
mod locators;
pub const CONTEXT: &str = "EmbercordModal OwnsEscape";
const PREDICATE: &str = "EmbercordModal";
#[repr(C, align(8))]
struct Binding([u8; 0xf0]);
type New = unsafe extern "C" fn(*mut Binding, *const u8, usize, *const u8, usize) -> *mut Binding;
type Extend = unsafe extern "C" fn(*mut u8, *mut Binding);
type Emit = unsafe extern "C" fn(*mut u8, *const u8);
struct Symbols {
    new: New,
    extend: Extend,
    emit: Emit,
    keymap: usize,
    borrow: usize,
    data: usize,
    emitter: usize,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static REGISTERED: AtomicBool = AtomicBool::new(false);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared(locators::Symbols);
pub(super) fn preflight(
    image: &ReferenceScan<'_, '_>,
    cancel: [u64; 2],
    official: Option<&crate::focus_keymap_official::Symbols>,
) -> Result<Prepared, String> {
    let s = if let Some(keys) = official {
        if keys.ui_cancel.type_id != cancel {
            return Err("native Cancel binding identity changed".into());
        }
        let r = &keys.registration;
        locators::Symbols {
            new_cancel: keys.ui_cancel.constructor,
            extend_one: r.extend_one,
            emit: r.emit,
            keymap: r.keymap,
            borrow: r.borrow,
            data: r.data,
            emitter: r.emitter,
            binding_bytes: keys.ui_cancel.binding_bytes,
            registrar: keys.cancel_registrar,
        }
    } else {
        locators::locate_scanned(image, cancel)?
    };
    if s.binding_bytes != size_of::<Binding>()
        || s.data != s.borrow + 8
        || s.keymap % 8 != 0
        || s.borrow % 8 != 0
    {
        return Err("native scoped keymap layout exceeds validated buffers".into());
    }
    Ok(Prepared(s))
}
pub(super) fn install(prepared: Prepared) {
    let s = prepared.0;
    // SAFETY: locator cross-checks the five-argument constructor, singleton consuming extension,
    // and 64-byte native event enqueue against two independent native registration call sites.
    let s = unsafe {
        Symbols {
            new: std::mem::transmute::<usize, New>(s.new_cancel),
            extend: std::mem::transmute::<usize, Extend>(s.extend_one),
            emit: std::mem::transmute::<usize, Emit>(s.emit),
            keymap: s.keymap,
            borrow: s.borrow,
            data: s.data,
            emitter: s.emitter,
        }
    };
    let _ = SYMBOLS.set(s);
}
struct WriteLease(*mut isize);
impl Drop for WriteLease {
    fn drop(&mut self) {
        // SAFETY: acquired from this live App's native RefCell on the UI thread. Exactly one lease
        // pairs the native -1 write with its +1 release before the KeymapChanged event is enqueued.
        unsafe { self.0.write(self.0.read() + 1) };
    }
}
/// Called only with the live render App, before assigning the modal's key context. No pointer is
/// retained. Host keymap owns the constructed binding; its Action and predicate are entirely native.
pub fn ensure(app: *mut c_void) -> bool {
    let Some(s) = SYMBOLS.get() else {
        return false;
    };
    register(app, &REGISTERED, PREDICATE, &[(s.new, b"escape")])
}

#[cfg(target_arch = "x86_64")]
pub(super) fn register_popup(
    app: *mut c_void,
    flag: &AtomicBool,
    keys: &[crate::focus_keymap_official::ActionBinding; 3],
    context: &'static str,
) -> bool {
    // SAFETY: all three typed constructors are checked against the same
    // native Binding::new and owned result as the Escape binding.
    let actions = keys
        .each_ref()
        .map(|key| unsafe { std::mem::transmute::<usize, New>(key.constructor) });
    with_popup_keys(context, actions, |bindings| {
        register(app, flag, context, bindings)
    })
}

#[cfg(target_arch = "x86_64")]
pub(super) fn register_gear(
    app: *mut c_void,
    flag: &AtomicBool,
    binding: crate::focus_keymap_official::ActionBinding,
    context: &'static str,
) -> bool {
    // SAFETY: this constructor has the same verified signature as the other scoped bindings.
    let activate = unsafe { std::mem::transmute::<usize, New>(binding.constructor) };
    register(
        app,
        flag,
        context,
        &[(activate, b"enter"), (activate, b"space")],
    )
}

#[cfg(target_arch = "x86_64")]
fn with_popup_keys<T: Copy>(
    context: &str,
    [up, down, activate]: [T; 3],
    apply: impl FnOnce(&[(T, &'static [u8])]) -> bool,
) -> bool {
    use crate::focus_escape::{HISTORY, NOTIFICATION_LOG};
    #[cfg(feature = "native-development-hooks")]
    use crate::focus_escape::POPUP;
    match context {
        HISTORY => apply(&[(up, b"left"), (down, b"right")]),
        #[cfg(feature = "native-development-hooks")]
        POPUP => apply(&[(up, b"up"), (down, b"down"), (activate, b"enter")]),
        // Tab runs before action dispatch, in the scoped modal router.
        NOTIFICATION_LOG => apply(&[(up, b"up"), (down, b"down"), (activate, b"enter")]),
        _ => false,
    }
}

fn register(
    app: *mut c_void,
    registered: &AtomicBool,
    predicate: &'static str,
    keys: &[(New, &'static [u8])],
) -> bool {
    if registered.load(Ordering::Acquire) {
        return true;
    }
    let Some(s) = SYMBOLS.get() else { return false };
    if app.is_null() {
        return false;
    }
    // SAFETY: singleton native App/Keymap layout is independently validated. UI render calls are
    // serialized by GPUI; a nonzero RefCell flag fails closed without constructing an owned binding.
    unsafe {
        let owner = app.cast::<u8>().add(s.keymap).cast::<*mut u8>().read();
        if owner.is_null() {
            return false;
        }
        let flag = owner.add(s.borrow).cast::<isize>();
        if flag.read() != 0 {
            return false;
        }
        flag.write(-1);
        let lease = WriteLease(flag);
        for &(new, key) in keys {
            let mut binding = Binding([0; 0xf0]);
            new(
                &raw mut binding,
                key.as_ptr(),
                key.len(),
                predicate.as_ptr(),
                predicate.len(),
            );
            (s.extend)(owner.add(s.data), &raw mut binding);
            // The native extension consumes the complete Binding, including its owned context/Action.
            // Rust deliberately has no Drop for moved-out native storage.
        }
        drop(lease);
        registered.store(true, Ordering::Release);
        let mut event = [0u8; 64];
        event[..4].copy_from_slice(&2u32.to_ne_bytes());
        (s.emit)(app.cast::<u8>().add(s.emitter), event.as_ptr());
    }
    true
}

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn popup_bindings_do_not_double_dispatch_tab() {
    use crate::focus_escape::{HISTORY, POPUP};
    let collect = |scope| {
        let mut keys = Vec::new();
        with_popup_keys(scope, ["previous", "next", "activate"], |pairs| {
            keys.extend(
                pairs
                    .iter()
                    .map(|(action, chord)| (std::str::from_utf8(chord).unwrap(), *action)),
            );
            true
        });
        keys
    };
    assert_eq!(collect(HISTORY), [("left", "previous"), ("right", "next")]);
    assert!(collect(CONTEXT).is_empty());
    {
        let arrows = [("up", "previous"), ("down", "next"), ("enter", "activate")];
        #[cfg(feature = "native-development-hooks")]
        assert_eq!(collect(POPUP), arrows);
        assert_eq!(collect(crate::focus_escape::NOTIFICATION_LOG), arrows);
    }
    #[cfg(not(feature = "native-development-hooks"))]
    assert!(collect(POPUP).is_empty());
}

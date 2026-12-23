use super::*;
use crate::{
    message_click_runtime::official_window_key, native_entities::OwnedStrong,
    settings_official_runtime::SettingsOwner,
};
use std::rc::Rc;

const CONTEXT: &str = "EmbercordImageZoomGear";

struct Gear {
    window: u64,
    owner: SettingsOwner,
    handle: Handle,
}

thread_local! {
    static GEAR: RefCell<Option<Rc<Gear>>> = const { RefCell::new(None) };
}

static REGISTERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static ACTIVATE: RcFnVtbl = RcFnVtbl {
    drop_in_place: noop as *const c_void,
    size: 0,
    align: 1,
    call_once: activate as *const c_void,
    call_mut: activate as *const c_void,
    call: activate as *const c_void,
    extra: ptr::null(),
};

/// The page's verified renderer lends its current UserSettings owner.
pub(crate) unsafe fn offer(user: &OwnedStrong, window: *mut c_void, app: *mut c_void) {
    let (Some(key), Some(symbols)) = (official_window_key(window), SYMBOLS.get()) else {
        return;
    };
    if GEAR.with_borrow(|slot| {
        slot.as_ref()
            .is_some_and(|gear| gear.window == key && gear.owner.matches(user))
    }) {
        return;
    }
    let Some(owner) = (unsafe { SettingsOwner::retain(user, app) }) else {
        return;
    };
    let mut handle = Handle([0; 4]);
    // SAFETY: the retained Settings owner belongs to this live App and render.
    unsafe { (symbols.new_handle)(&raw mut handle, app) };
    GEAR.set(Some(Rc::new(Gear {
        window: key,
        owner,
        handle,
    })));
}

fn current(window: *mut c_void) -> Option<Rc<Gear>> {
    let key = official_window_key(window)?;
    GEAR.with_borrow(|slot| {
        slot.as_ref()
            .filter(|gear| gear.window == key && gear.owner.live())
            .cloned()
    })
}

pub(crate) fn live(key: u64) -> bool {
    GEAR.with_borrow(|slot| {
        slot.as_ref()
            .is_some_and(|gear| gear.window == key && gear.owner.live())
    })
}

pub(crate) fn notify(window: *mut c_void, app: *mut c_void) -> Option<()> {
    current(window)?.owner.notify(app)
}

fn focused(s: &Symbols, handle: &Handle, window: *mut c_void, app: *mut c_void) -> bool {
    let mut current = Handle([0; 4]);
    // SAFETY: the native render or action dispatch lends these Window/App arguments.
    unsafe { (s.focused)(&raw mut current, window, app) };
    if current.0[3] & 0xff == 2 {
        current.0 = [0; 4];
        return false;
    }
    current.0[..2] == handle.0[..2]
}

pub(crate) fn focus(window: *mut c_void, app: *mut c_void) -> bool {
    let (Some(gear), Some(s)) = (current(window), SYMBOLS.get()) else {
        return false;
    };
    let handle = &gear.handle;
    if app.is_null() || !REGISTERED.load(Ordering::Acquire) {
        return false;
    }
    // SAFETY: matching mounted Settings owner and native activation on its live window.
    unsafe { (s.focus)(window, handle, app) };
    true
}

pub(crate) fn wrap(mut button: RawDiv, window: *mut c_void, app: *mut c_void) -> Option<RawDiv> {
    let (Some(gear), Some(s), Some(binding)) =
        (current(window), SYMBOLS.get(), popup::activate_key())
    else {
        return Some(button);
    };
    let type_id = binding.type_id;
    if !bindings::register_gear(app, &REGISTERED, binding, CONTEXT) {
        return Some(button);
    }
    let handle = &gear.handle;
    if focused(s, handle, window, app) {
        crate::plugin_settings::zoom_keyboard::highlight(&mut button);
    }
    let extra = [ActionEntry {
        id: type_id,
        data: ptr::dangling_mut(),
        vtable: &ACTIVATE,
    }];
    write_actions(&mut button, s, &[], &extra)?;
    let mut scoped = RawDiv::zeroed();
    // SAFETY: fresh native Div; validated GPUI context mover consumes it once.
    unsafe {
        (s.key_context)(
            &raw mut scoped,
            &raw mut button,
            CONTEXT.as_ptr(),
            CONTEXT.len(),
        )
    };
    let mut content = trap(s, scoped, "embercord-image-zoom-gear-anchor", handle)?;
    let mut slot = gpui::raw_div()?;
    gpui::push_any(&mut slot, &mut content).then_some(slot)
}

unsafe extern "C" fn activate(
    _: *const u8,
    _: *const c_void,
    _: *const c_void,
    phase: u8,
    window: *mut c_void,
    app: *mut u8,
) {
    if phase != 0 || window.is_null() || app.is_null() || super::super::has_open_panel() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let (Some(gear), Some(s)) = (current(window), SYMBOLS.get()) else {
            return;
        };
        let handle = &gear.handle;
        if !focused(s, handle, window, app.cast()) {
            return;
        }
        // SAFETY: this dispatch owns the validated propagation field.
        unsafe {
            app.add(s.propagate).write(0);
            crate::input::prevent_default(window);
        }
        crate::plugin_settings::zoom_keyboard::open(window, app.cast());
    });
}

//! Optional synchronous native focus-key association. No focus hook, cause or priority inference.
use serde::{Deserialize, Serialize};
use crate::{
    composer_focus_locators::{self, ModelFocus},
    composer_lifecycle_locators::MountedRender,
    composer_locators::Insertion,
    focus_locators::FocusState,
    native_entities::OwnedStrong,
    reference_scan::ReferenceScan,
    workspace_route,
};
use std::ffi::c_void;

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    model: ModelFocus,
    window: FocusState,
    model_type: [u64; 2],
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ModelObservation {
    pub current_key_match: bool,
    pub window_enabled: bool,
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct WindowSnapshot {
    key: Option<[u32; 2]>,
    generation: u64,
    enabled: bool,
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    insertion: Insertion,
    render: MountedRender,
    focus: (usize, usize, FocusState),
) -> Result<Prepared, String> {
    Ok(Prepared {
        model: composer_focus_locators::locate(scan, &insertion, render, focus.0, focus.1)?,
        window: focus.2,
        model_type: insertion.model_type,
    })
}
#[cfg(feature = "native-development-hooks")]
pub(crate) fn prepare_official(
    render: MountedRender,
    (model_type, handle_offset): ([u64; 2], usize),
    window: FocusState,
) -> Result<Prepared, String> {
    // CompactEditor and the current Window locator validate the same native
    // focus body. Keep its three related Window fields and editor handle together.
    let matched =
        window.current_key == 0x40b0 || (window.matches_current_window() && handle_offset == 0x120);
    if model_type != render.model_type
        || !matched
        || !(8..32768).contains(&handle_offset)
        || !handle_offset.is_multiple_of(8)
    {
        return Err("Official editor and native Window focus metadata disagree".into());
    }
    Ok(Prepared {
        model: ModelFocus { handle_offset },
        window,
        model_type,
    })
}
#[cfg(all(test, feature = "native-development-hooks"))]
#[test]
fn current_timestamp_focus_requires_the_matching_editor_and_window() {
    let render = MountedRender {
        render: 1,
        request_layout: 2,
        model_offset: 8,
        model_type: [1, 2],
    };
    let window = FocusState {
        current_key: 0x4348,
        generation: 0x4350,
        enabled: 0x43d1,
    };
    let prepare = |handle, state| prepare_official(render, ([1, 2], handle), state);
    assert!(prepare(0x120, window).is_ok());
    assert!(prepare(0x128, window).is_err());
    assert!(
        prepare(
            0x120,
            FocusState {
                enabled: 0x43d0,
                ..window
            }
        )
        .is_err()
    );
    assert!(
        prepare(
            0x120,
            FocusState {
                generation: 0x4358,
                ..window
            }
        )
        .is_err()
    );
    assert!(prepare_official(render, ([1, 3], 0x120), window).is_err());
}

fn at(base: usize, delta: usize) -> Result<usize, String> {
    base.checked_add(delta)
        .ok_or_else(|| "Focus association address overflow".into())
}
fn read<T: Copy>(at: usize) -> Result<T, String> {
    let bytes = phoenix_hook::x86::read_memory(at, size_of::<T>())
        .filter(|b| b.len() == size_of::<T>())
        .ok_or("Focus association field unavailable")?;
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
fn window(s: &Prepared, window: *mut c_void) -> Result<WindowSnapshot, String> {
    if window.is_null() {
        return Err("Focus association Window unavailable".into());
    }
    let key = at(window as usize, s.window.current_key)?;
    // The native absent key initializes only its low word. Do not decode an absent payload.
    let lo: u32 = read(key)?;
    let key = if lo == 0 {
        None
    } else {
        Some([lo, read(at(key, 4)?)?])
    };
    let enabled = match read::<u8>(at(window as usize, s.window.enabled)?)? {
        0 => false,
        1 => true,
        _ => return Err("Focus association enabled state unsupported".into()),
    };
    Ok(WindowSnapshot {
        key,
        generation: read(at(window as usize, s.window.generation)?)?,
        enabled,
    })
}
/// # Safety
/// Current native UI-thread Window/App, independently retained typed RTE owner mounted in that
/// Window, and no active mutable model/map lease. No model/Window/App pointer, focus handle or
/// native identity escapes.
/// This reads a current native key match; it proves neither user cause nor source provider order.
pub(crate) unsafe fn observe(
    s: &Prepared,
    model: &OwnedStrong,
    current_window: *mut c_void,
    app: *mut c_void,
) -> Result<ModelObservation, String> {
    unsafe { observe_key(s, model, None, current_window, app) }
}

/// Confirm only the current primary NORMAL input's key from an actual focus-transition event.
/// This supplies no ancestor/inline/button focus proof and retains no native key or lease.
#[cfg(feature = "native-development-hooks")]
pub(crate) unsafe fn matches_input_key(
    s: &Prepared,
    model: &OwnedStrong,
    expected: [u32; 2],
    current_window: *mut c_void,
    app: *mut c_void,
) -> bool {
    unsafe { observe_key(s, model, Some(expected), current_window, app) }
        .is_ok_and(|observed| observed.current_key_match && observed.window_enabled)
}

unsafe fn observe_key(
    s: &Prepared,
    model: &OwnedStrong,
    expected: Option<[u32; 2]>,
    current_window: *mut c_void,
    app: *mut c_void,
) -> Result<ModelObservation, String> {
    let before = window(s, current_window)?;
    if expected.is_some_and(|key| before.key != Some(key)) {
        return Err("Focus association does not match the completed transition".into());
    }
    let key: [u32; 2] = unsafe {
        workspace_route::with_typed_entity(model, app, s.model_type, |object, _| {
            read(at(object as usize, s.model.handle_offset)?)
        })
    }?;
    if key[0] == 0 || window(s, current_window)? != before {
        return Err("Focus association changed during current model read".into());
    }
    Ok(ModelObservation {
        current_key_match: before.key == Some(key),
        window_enabled: before.enabled,
    })
}

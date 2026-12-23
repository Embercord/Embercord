//! Reuse the official FieldState subscription and its exact owned RichText emitter.
use super::{Captured, Class, Evidence, STATE, State, classification_ready, evidence};
use crate::{
    composer_lifecycle_locators::SubscriptionProfile,
    fields::isolated_editor,
    native_entities::{Downgrade, OwnedStrong, RawEntity, StrongDrop, WeakDrop},
    workspace_route,
};
use std::{ffi::c_void, sync::Arc, sync::atomic::Ordering};

fn active() -> Option<&'static State> {
    let state = STATE.get()?;
    (classification_ready() && state.symbols.subscription_profile == SubscriptionProfile::Official)
        .then_some(state)
}

/// Join the field builders to the already prepared official owner proof. The search preflight
/// witnesses this exact strong drop on a complete native FieldState Entity as well as RichText.
pub(crate) fn owner_metadata(
    update: usize,
    downgrade: Downgrade,
    weak_drop: WeakDrop,
    weak_pointer: usize,
) -> Option<([u64; 2], StrongDrop)> {
    let state = active()?;
    let field_type = state.field_state_type?;
    let symbols = &state.symbols;
    if update != state.field_update
        || downgrade as usize != symbols.weak_clone
        || weak_drop as usize != symbols.weak_drop
        || weak_pointer != 8
        || symbols.strong_drop == 0
    {
        return None;
    }
    // SAFETY: the official preparation includes the matching FieldState strong-drop witness.
    Some((field_type, unsafe {
        std::mem::transmute::<usize, StrongDrop>(symbols.strong_drop)
    }))
}

fn exact_capture(captures: &[Arc<Captured>], field: &RawEntity) -> Option<Arc<Captured>> {
    let mut matching = captures.iter().filter(|capture| {
        capture.active.load(Ordering::Acquire)
            && capture.class == Class::NativeField
            && capture
                .field_state
                .as_ref()
                .is_some_and(|owner| owner.raw == *field)
    });
    let capture = matching.next()?;
    matching.next().is_none().then(|| Arc::clone(capture))
}

/// # Safety
/// Synchronous UI-thread call with the fixture's live App and owned FieldState. The caller
/// rechecks the exact panel and Window. No map, field or capture borrow may already be held.
pub(crate) unsafe fn with_model<R>(
    field: &RawEntity,
    app: *mut c_void,
    apply: impl for<'a> FnOnce(&'a OwnedStrong) -> R,
) -> Option<R> {
    // Keep the disposable selection writer exclusive to its own reservation.
    unsafe { with_owned_model(field, app, isolated_editor::owns, apply) }
}

/// # Safety
/// The current panel has just rendered this owned input in the given Window.
/// Only focus is exposed here. Never offer the selection writer to a settings field.
pub(crate) unsafe fn focus_input(
    key: &'static str,
    panel: u64,
    window: *mut c_void,
    app: *mut c_void,
) -> Option<bool> {
    let field = crate::fields::panel_identity(key, panel)?;
    unsafe {
        with_owned_model(
            &field,
            app,
            |candidate| crate::fields::panel_identity(key, panel).as_ref() == Some(candidate),
            |model| super::official::focus_input(model, panel, window, app),
        )?
    }
}

unsafe fn with_owned_model<R>(
    field: &RawEntity,
    app: *mut c_void,
    owns: impl Fn(&RawEntity) -> bool,
    apply: impl for<'a> FnOnce(&'a OwnedStrong) -> R,
) -> Option<R> {
    let state = active()?;
    let symbols = &state.symbols;
    if app.is_null() || !owns(field) || field.rest[1..] != state.field_state_type? {
        return None;
    }
    let capture = {
        let captures = state.captures.lock().ok()?;
        exact_capture(&captures, field)?
    };
    if evidence(&capture.model.raw) != Evidence::OwnedNativeField {
        return None;
    }
    // SAFETY: this exact capture owns the emitter's WeakEntity, and the native upgrade/drop
    // pair belongs to the official profile. No observer lock is held during the native call.
    let editor = unsafe {
        OwnedStrong::upgrade(
            (&raw const capture.model.raw).cast(),
            std::mem::transmute(symbols.upgrade),
            std::mem::transmute(symbols.strong_drop),
        )
    }?;
    if editor.as_raw() != &capture.model.raw {
        return None;
    }
    // Validate the actual type, App map and generation before allowing an independent edit lease.
    unsafe { workspace_route::with_typed_entity(&editor, app, symbols.model_type, |_, _| Ok(())) }
        .ok()?;
    let same_capture = {
        let captures = state.captures.lock().ok()?;
        exact_capture(&captures, field).is_some_and(|current| Arc::ptr_eq(&capture, &current))
    };
    if !classification_ready() || !owns(field) || !same_capture {
        return None;
    }
    Some(apply(&editor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composer_lifecycle::NativeWeak;
    use std::sync::atomic::AtomicBool;

    fn capture(owner: RawEntity, class: Class, active: bool) -> Arc<Captured> {
        unsafe extern "C" fn no_drop(_: *mut c_void) {}
        Arc::new(Captured {
            data: 0,
            drop: 0,
            owner: None,
            model: NativeWeak {
                raw: RawEntity { lo: 99, ..owner },
                drop: no_drop,
            },
            active: AtomicBool::new(active),
            class,
            table_index: 0,
            field_state: Some(NativeWeak {
                raw: owner,
                drop: no_drop,
            }),
        })
    }

    #[test]
    fn disposable_model_requires_one_active_native_field_for_the_exact_owner() {
        let field = RawEntity {
            lo: 2,
            hi: 3,
            rest: [4, 5, 6],
        };
        let current = capture(field, Class::NativeField, true);
        let stale = capture(field, Class::NativeField, false);
        let ordinary = capture(field, Class::Ordinary, true);
        let reopened = capture(RawEntity { hi: 9, ..field }, Class::NativeField, true);
        assert!(exact_capture(&[stale, ordinary, reopened], &field).is_none());
        assert!(Arc::ptr_eq(
            &exact_capture(&[current.clone()], &field).unwrap(),
            &current
        ));
        assert!(
            exact_capture(&[current, capture(field, Class::NativeField, true)], &field).is_none()
        );
    }
}

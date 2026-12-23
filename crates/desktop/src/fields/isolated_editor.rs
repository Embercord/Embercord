//! One guarded native FieldState for the Timestamp Picker selection fixture.
use super::{Entity, Field, SYMBOLS, Setter, read_field, set_entity};
use crate::{
    command_runtime,
    composer_lifecycle::{self, isolated_field},
    composer_ui,
    gpui::{self, RawAnyElement},
    modal,
    native_entities::{OwnedStrong, WeakContext},
    send_timestamps::panel,
    workspace_route,
};
use embercord_features::send_timestamps::ID;
use std::{cell::Cell, ffi::c_void, mem::MaybeUninit};

pub(crate) const INITIAL_TEXT: &str = "before selected!";

#[derive(Clone, Copy)]
struct Slot {
    panel: u64,
    // Compare-only weak bytes. The field's strong guard lives until its reservation is cleared.
    field: Option<Entity>,
}

thread_local! {
    static SLOT: Cell<Option<Slot>> = const { Cell::new(None) };
}

pub(crate) fn owns(field: &Entity) -> bool {
    SLOT.get()
        .is_some_and(|slot| slot.field.as_ref() == Some(field))
}

struct Reservation(u64);

impl Reservation {
    fn new(panel: u64) -> Option<Self> {
        if panel == 0 || SLOT.get().is_some() {
            return None;
        }
        SLOT.set(Some(Slot { panel, field: None }));
        Some(Self(panel))
    }

    fn publish(&self, field: Entity) -> Option<()> {
        let slot = SLOT.get()?;
        if slot.panel != self.0 || slot.field.is_some() {
            return None;
        }
        SLOT.set(Some(Slot {
            field: Some(field),
            ..slot
        }));
        Some(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if SLOT.get().is_some_and(|slot| slot.panel == self.0) {
            SLOT.set(None);
        }
    }
}

fn current(panel: u64, window: *mut c_void) -> Option<(u64, u64)> {
    if !command_runtime::no_send_guard_status().0 || modal::active_id() != Some(panel) {
        return None;
    }
    Some((
        composer_lifecycle::window_key(window)?,
        composer_ui::active_generation(ID)?,
    ))
}

/// Store one handle in the current picker and drop it outside any state borrow on close. A native
/// widget may own its own clone until the paint retires. Dropping this handle revokes access to
/// the fixture and releases its reference.
pub(crate) struct DisposableField {
    // Rust drops fields in declaration order. Retire the compare-only identity before native drop.
    slot: Reservation,
    owner: OwnedStrong,
    field: Entity,
    field_type: [u64; 2],
    window: u64,
    registration: u64,
}

impl DisposableField {
    /// # Safety
    /// Call from this panel's synchronous native render with the live Window and App. The
    /// caller has already checked that this is the picker opened in this Window.
    pub(crate) unsafe fn new(panel: u64, window: *mut c_void, app: *mut c_void) -> Option<Self> {
        let s = SYMBOLS.get()?;
        if app.is_null()
            || !panel::selection_fixture_requested()
            || !gpui::supports_push_any()
            || !matches!(s.set, Setter::Shared { .. })
        {
            return None;
        }
        let (window_key, registration) = current(panel, window)?;
        let (field_type, strong_drop) = isolated_field::owner_metadata(
            s.update as usize,
            s.downgrade,
            s.weak_drop,
            s.layout.weak_ptr,
        )?;
        let slot = Reservation::new(panel)?;
        let mut raw = MaybeUninit::<Entity>::uninit();
        // SAFETY: the official FieldState factory returns an owned Entity with the validated
        // destructor. No modal or field state borrow spans the native call.
        let owner = unsafe {
            (s.new)(raw.as_mut_ptr(), app, window);
            OwnedStrong::from_raw(raw.assume_init(), strong_drop)
        }?;
        unsafe { workspace_route::with_typed_entity(&owner, app, field_type, |_, _| Ok(())) }
            .ok()?;
        let weak = unsafe {
            WeakContext::new(
                owner.as_raw(),
                app,
                s.downgrade,
                s.weak_drop,
                s.layout.weak_ptr,
            )
        }?;
        let field = *weak.entity();
        drop(weak);
        if field.lo != owner.as_raw().lo
            || field.hi != owner.as_raw().hi
            || field.rest[0] == 0
            || field.rest[0] == u64::MAX
            || field.rest[1..] != field_type
            || current(panel, window) != Some((window_key, registration))
            || unsafe { set_entity(app, owner.as_raw(), INITIAL_TEXT) } != Some(true)
            || current(panel, window) != Some((window_key, registration))
        {
            return None;
        }
        slot.publish(field)?;
        Some(Self {
            slot,
            owner,
            field,
            field_type,
            window: window_key,
            registration,
        })
    }

    fn is_current(&self, window: *mut c_void) -> bool {
        owns(&self.field) && current(self.slot.0, window) == Some((self.window, self.registration))
    }

    /// # Safety
    /// Call from the current picker render with its live Window and App, outside state borrows.
    pub(crate) unsafe fn render(
        &self,
        window: *mut c_void,
        app: *mut c_void,
    ) -> Option<RawAnyElement> {
        let s = SYMBOLS.get()?;
        if !self.is_current(window) {
            return None;
        }
        unsafe {
            workspace_route::with_typed_entity(&self.owner, app, self.field_type, |_, _| Ok(()))
        }
        .ok()?;
        let mut field = Field::zeroed();
        let mut out = MaybeUninit::<RawAnyElement>::uninit();
        // SAFETY: a native TextInput consumes its widget and owns its own reference to this field.
        unsafe {
            (s.widget)(&raw mut field, self.owner.as_raw());
            (s.into_any)(out.as_mut_ptr(), &raw mut field);
            Some(out.assume_init())
        }
    }

    /// # Safety
    /// Current picker callback, live Window and App, outside native model or Rust state borrows.
    pub(crate) unsafe fn read(&self, window: *mut c_void, app: *mut c_void) -> Option<String> {
        let s = SYMBOLS.get()?;
        if !self.is_current(window) {
            return None;
        }
        let value = unsafe {
            workspace_route::with_typed_entity(&self.owner, app, self.field_type, |field, _| {
                Ok(read_field(s, field.cast_mut().cast(), app))
            })
        }
        .ok()??;
        self.is_current(window).then_some(value)
    }

    /// # Safety
    /// Current picker callback, live Window and App, outside native model or Rust state borrows.
    /// The callback has an independently retained fixture editor with no native map lease held.
    pub(crate) unsafe fn with_editor<R>(
        &self,
        window: *mut c_void,
        app: *mut c_void,
        apply: impl for<'a> FnOnce(&'a OwnedStrong) -> R,
    ) -> Option<R> {
        if !self.is_current(window) {
            return None;
        }
        unsafe {
            isolated_field::with_model(&self.field, app, |editor| {
                self.is_current(window).then(|| apply(editor))
            })
        }
        .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_is_local_and_retires_before_the_native_owner_drops() {
        thread_local! {
            static DROPS: Cell<u8> = const { Cell::new(0) };
        }
        unsafe extern "C" fn drop_owner(raw: *mut Entity) {
            assert!(!owns(unsafe { &*raw }));
            DROPS.set(DROPS.get() + 1);
        }

        let field = Entity {
            lo: 1,
            hi: 2,
            rest: [3, 4, 5],
        };
        let reserved = Reservation::new(6).unwrap();
        assert!(Reservation::new(7).is_none());
        assert!(!owns(&field));
        reserved.publish(field).unwrap();
        assert!(owns(&field));
        let owner = unsafe { OwnedStrong::from_raw(field, drop_owner) }.unwrap();
        let fixture = DisposableField {
            slot: reserved,
            owner,
            field,
            field_type: [4, 5],
            window: 10,
            registration: 11,
        };
        drop(fixture);
        assert_eq!(DROPS.get(), 1);
        let replacement = Reservation::new(7).unwrap();
        let reopened = Entity { hi: 8, ..field };
        replacement.publish(reopened).unwrap();
        assert!(owns(&reopened));
        assert!(!owns(&field));
    }
}

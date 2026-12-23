//! UI-thread ownership for official virtual pages. No hooks or native page writes.
//! Rows and section renders must supply a locator-validated live Entity/Context.
use crate::{
    native_entities::{
        Downgrade, OwnedStrong, RawContext, RawEntity, StrongDrop, Upgrade, WeakContext, WeakDrop,
    },
    settings_entity_locators::{Metadata, RenderContext},
    settings_navigation::Routes,
    sidebar::Tab,
};
use std::ffi::c_void;

/// Function pairs are kept together so expired owners use the same release contract
/// as activation. The owned weak guards keep this store confined to the UI thread.
pub(crate) struct Owners {
    routes: Routes<WeakContext>,
    downgrade: Downgrade,
    weak_drop: WeakDrop,
    weak_pointer: usize,
    upgrade: Upgrade,
    strong_drop: StrongDrop,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, ptr};
    struct State {
        weak: Cell<usize>,
        strong: Cell<usize>,
        live: Cell<bool>,
    }
    unsafe extern "C" fn downgrade(
        out: *mut RawEntity,
        source: *const RawEntity,
    ) -> *mut RawEntity {
        // SAFETY: this test's Entity keeps the stack counter in its map word.
        unsafe {
            let state = &*((*source).rest[0] as *const State);
            state.weak.set(state.weak.get() + 1);
            out.write(*source);
        }
        out
    }
    unsafe extern "C" fn weak_drop(slot: *mut c_void) {
        // SAFETY: WeakContext passes the address of that map word, not the Entity base.
        unsafe {
            let state = &*(*slot.cast::<usize>() as *const State);
            state.weak.set(state.weak.get() - 1);
        }
    }
    unsafe extern "C" fn upgrade(out: *mut RawEntity, source: *const c_void) -> *mut RawEntity {
        // SAFETY: source borrows the test Entity retained by a WeakContext.
        unsafe {
            let entity = &*source.cast::<RawEntity>();
            let state = &*(entity.rest[0] as *const State);
            if state.live.get() {
                state.strong.set(state.strong.get() + 1);
                out.write(*entity);
            } else {
                out.write(RawEntity::default());
            }
        }
        out
    }
    unsafe extern "C" fn strong_drop(entity: *mut RawEntity) {
        // SAFETY: successful mock upgrade owns one strong counter increment.
        unsafe {
            let state = &*((*entity).rest[0] as *const State);
            state.strong.set(state.strong.get() - 1);
        }
    }
    #[test]
    fn borrowed_render_identity_and_expired_owner_cleanup_balance_native_pairs() {
        let state = State {
            weak: Cell::new(0),
            strong: Cell::new(0),
            live: Cell::new(true),
        };
        let first = RawEntity {
            lo: 1,
            hi: 7,
            rest: [&state as *const State as u64, 21, 22],
        };
        let second = RawEntity { lo: 2, ..first };
        let mut routes = Owners {
            routes: Routes::default(),
            downgrade,
            weak_drop,
            weak_pointer: 8,
            upgrade,
            strong_drop,
        };
        // SAFETY: mock functions above own the test-only counter ABI for these two Entities.
        unsafe {
            assert!(routes.activate(&first, ptr::dangling_mut(), 24, Tab::Plugins));
        }
        let context = RawContext {
            app: ptr::dangling_mut(),
            weak: first,
        };
        assert_eq!(routes.selected(&context, 24), Some(Tab::Plugins));
        // SAFETY: this live upgrade must release its temporary strong owner immediately.
        unsafe {
            routes.prune();
        }
        assert_eq!(state.weak.get(), 1); // Render borrows; it does not retain again.
        assert_eq!(state.strong.get(), 0);
        state.live.set(false);
        // SAFETY: no native lease is active; a dead upgrade must prune and release its weak guard.
        unsafe {
            routes.prune();
        }
        assert_eq!(routes.selected(&context, 24), None);
        assert_eq!((state.weak.get(), state.strong.get()), (0, 0));
        state.live.set(true);
        // SAFETY: the next generation is now live under the same retained-map mock ABI.
        unsafe {
            assert!(routes.activate(&second, context.app, 24, Tab::Themes));
        }
        assert_eq!(routes.selected(&context, 24), None);
        let context = RawContext {
            weak: second,
            ..context
        };
        assert_eq!(routes.selected(&context, 24), Some(Tab::Themes));
        routes.native_navigation(&context);
        assert_eq!((state.weak.get(), state.strong.get()), (0, 0));
    }
}
impl Owners {
    /// # Safety
    /// Metadata must come from successful locators for the currently loaded image,
    /// whose executable mapping must outlive this store and every owned callback.
    pub unsafe fn from_validated(
        metadata: &Metadata,
        context: &RenderContext,
    ) -> Result<Self, String> {
        if metadata.entity_size != size_of::<RawEntity>()
            || metadata.context_size != size_of::<RawContext>()
            || metadata.weak_pointer_offset != 8
            || context.argument != 6
            || context.app_offset != 0
            || context.weak_entity_offset != 8
        {
            return Err("official settings owner layout disagrees with native guards".into());
        }
        // SAFETY: caller supplies proven native function addresses and ownership pairs.
        unsafe {
            Ok(Self {
                routes: Routes::default(),
                downgrade: std::mem::transmute::<usize, Downgrade>(metadata.downgrade),
                weak_drop: std::mem::transmute::<usize, WeakDrop>(metadata.weak_drop),
                weak_pointer: metadata.weak_pointer_offset,
                upgrade: std::mem::transmute::<usize, Upgrade>(metadata.upgrade),
                strong_drop: std::mem::transmute::<usize, StrongDrop>(metadata.strong_drop),
            })
        }
    }

    /// Borrowed native Context identity does not require another weak allocation/retain.
    /// Only entries in this store own references; the Context is never saved here.
    pub fn selected(&mut self, context: &RawContext, native_page: u8) -> Option<Tab> {
        self.selected_entity(&context.weak, native_page)
    }

    pub fn selected_entity(&mut self, entity: &RawEntity, native_page: u8) -> Option<Tab> {
        self.routes.selected(entity, native_page)
    }

    pub fn matches_selection(&self, entity: &RawEntity, native_page: u8, tab: Tab) -> bool {
        self.routes.matches_selection(entity, native_page, tab)
    }

    pub fn take_scroll_reset(&mut self, entity: &RawEntity, native_page: u8, tab: Tab) -> bool {
        self.routes.take_scroll_reset(entity, native_page, tab)
    }

    /// Clear even for same-page native navigation. Native routing/notify still run normally.
    pub fn native_navigation(&mut self, context: &RawContext) {
        self.native_navigation_entity(&context.weak);
    }

    pub fn native_navigation_entity(&mut self, entity: &RawEntity) {
        self.routes.native_navigation(entity);
    }

    /// # Safety
    /// Must run on the native UI thread. `entity` is a live strong settings Entity,
    /// paired with this image's App. This operation never borrows the native Self.
    pub unsafe fn activate(
        &mut self,
        entity: &RawEntity,
        app: *mut c_void,
        native_page: u8,
        tab: Tab,
    ) -> bool {
        if app.is_null() {
            return false;
        }
        // Prune on user activation, not on a timer or every frame. At most sixteen
        // weak entries are inspected, and each temporary strong owner drops at once.
        // SAFETY: the live UI-thread operation and paired native functions are required above.
        unsafe { self.prune() };
        // SAFETY: the strong Entity is live, and this constructor retains exactly one weak owner.
        let owner = unsafe {
            WeakContext::new(
                entity,
                app,
                self.downgrade,
                self.weak_drop,
                self.weak_pointer,
            )
        };
        owner.is_some_and(|owner| self.routes.select(owner, native_page, tab))
    }

    /// # Safety
    /// Native UI thread only. This upgrades/drops handles; it does not borrow any native Self.
    pub unsafe fn prune(&mut self) {
        let (upgrade, drop) = (self.upgrade, self.strong_drop);
        self.routes.retain_live(|owner| {
            // SAFETY: owner retains this map; upgrade tests generation and native liveness.
            // Successful temporary strong ownership is released before returning.
            unsafe {
                OwnedStrong::upgrade((owner.entity() as *const RawEntity).cast(), upgrade, drop)
            }
            .is_some()
        });
    }
}

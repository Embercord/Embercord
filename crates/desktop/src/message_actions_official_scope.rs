//! Current official ChatPane update scope. No publication, legacy Symbols or account action.
//! Native Context ownership ends before the synchronous update returns.
use serde::{Deserialize, Serialize};
use super::{TypeId, Update, official_locators::TypedContext};
use crate::message_click_diagnostics::{Stage, record};
use crate::{
    composer_lifecycle_locators::{Lifecycle, LifecycleFacts},
    gpui::RcFnVtbl,
    message_events::Context64,
    native_entities::{
        Downgrade, OwnedStrong, RawContext, RawEntity, StrongDrop, Upgrade, WeakContext, WeakDrop,
    },
};
use std::{ffi::c_void, marker::PhantomData, ptr, rc::Rc};

crate::fn_ptr_addr!(Update, update_addr);
crate::fn_ptr_addr!(Downgrade, downgrade_addr);
crate::fn_ptr_addr!(WeakDrop, weak_drop_addr);
crate::fn_ptr_addr!(Upgrade, upgrade_addr);
crate::fn_ptr_addr!(StrongDrop, strong_drop_addr);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Api {
    #[serde(with = "update_addr")]
    update: Update,
    #[serde(with = "downgrade_addr")]
    weak_clone: Downgrade,
    #[serde(with = "weak_drop_addr")]
    weak_drop: WeakDrop,
    #[serde(with = "upgrade_addr")]
    upgrade: Upgrade,
    #[serde(with = "strong_drop_addr")]
    strong_drop: StrongDrop,
    expected_type: [u64; 2],
    weak_pointer: usize,
    entity_map_weak: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared(Api);

/// Join independently prepared current Reply and lifecycle ownership facts. This casts only
/// validated entries and invokes nothing. `life` must come from locate_from_facts with `facts`.
pub(crate) fn prepare(
    context: &TypedContext,
    chat_pane_type: [u64; 2],
    life: &Lifecycle,
    facts: LifecycleFacts,
) -> Result<Prepared, String> {
    if size_of::<RawEntity>() != 32
        || size_of::<RawContext>() != 40
        || std::mem::offset_of!(RawContext, weak) != 8
        || context.weak_pointer != 8
        || chat_pane_type == [0, 0]
        || context.update == 0
        || context.weak_clone == 0
        || context.weak_drop == 0
        || context.upgrade == 0
        || context.strong_drop == 0
        || context.update != facts.update
        || context.weak_clone != facts.downgrade
        || context.weak_drop != facts.weak_drop
        || context.upgrade != facts.upgrade
        || context.weak_clone != life.weak_clone
        || context.weak_drop != life.weak_drop
        || context.upgrade != life.upgrade
        || context.strong_drop != life.strong_drop
        || life.entity_map_weak == 0
        || !life.entity_map_weak.is_multiple_of(align_of::<usize>())
        || life
            .entity_map_weak
            .checked_add(size_of::<usize>())
            .is_none()
    {
        return Err("official ChatPane scope ownership/Context join changed".into());
    }
    Ok(Prepared(unsafe {
        Api {
            update: std::mem::transmute::<usize, Update>(context.update),
            weak_clone: std::mem::transmute::<usize, Downgrade>(context.weak_clone),
            weak_drop: std::mem::transmute::<usize, WeakDrop>(context.weak_drop),
            upgrade: std::mem::transmute::<usize, Upgrade>(context.upgrade),
            strong_drop: std::mem::transmute::<usize, StrongDrop>(context.strong_drop),
            expected_type: chat_pane_type,
            weak_pointer: context.weak_pointer,
            entity_map_weak: life.entity_map_weak,
        }
    }))
}

/// Borrowed only inside one native typed update. Neither this capability nor its pointers may
/// be retained; the current channel is a scalar copied while that exact ChatPane is leased.
pub(crate) struct BorrowedPane<'a> {
    triple: [*mut c_void; 3],
    channel: u64,
    _lease: PhantomData<&'a mut RawContext>,
    _ui: PhantomData<Rc<()>>,
}
impl BorrowedPane<'_> {
    pub(crate) fn triple(&self) -> &[*mut c_void; 3] {
        &self.triple
    }
    pub(crate) fn current_channel(&self) -> u64 {
        self.channel
    }
}
impl Api {
    unsafe fn matches(&self, entity: &RawEntity, app: *mut c_void) -> bool {
        if app.is_null()
            || entity.lo == 0
            || entity.rest[0] == 0
            || entity.rest[0] == u64::MAX
            || entity.rest[1..] != self.expected_type
        {
            return false;
        }
        let map = unsafe {
            app.cast::<u8>()
                .add(self.entity_map_weak)
                .cast::<usize>()
                .read_unaligned()
        };
        map != 0 && map != usize::MAX && entity.rest[0] == map as u64
    }
}
impl Prepared {
    /// Upgrade this event's actual retained callback Context, preserving its full key,
    /// generation, map and type, then enter App::update_entity_dyn synchronously.
    /// # Safety
    /// UI thread only, with this native callback's actual live Window/App and retained
    /// Context64. Hold no entity-map, ChatPane, Store or Embercord mutex lease. The handler
    /// must keep the borrowed tuple scoped and must not re-enter this same entity update.
    pub(crate) unsafe fn with_context<R>(
        &self,
        context: &Context64,
        window: *mut c_void,
        app: *mut c_void,
        handler: impl FnOnce(&mut BorrowedPane<'_>) -> R,
    ) -> Option<R> {
        record(Stage::ScopeAttempt);
        if window.is_null() || app.is_null() {
            return None;
        }
        // Native None initializes only this low-key niche. The generation/map/type tail
        // remains opaque and must not be materialized as a RawEntity until Some is known.
        if unsafe { context.as_ptr().cast::<u32>().read_unaligned() } == 0 {
            record(Stage::ScopeAbsent);
            return None;
        }
        let source = unsafe { context.as_ptr().cast::<RawEntity>().read_unaligned() };
        if !unsafe { self.0.matches(&source, app) } {
            record(Stage::ScopeIdentityMismatch);
            return None;
        }
        let Some(entity) =
            (unsafe { OwnedStrong::upgrade(context.as_ptr(), self.0.upgrade, self.0.strong_drop) })
        else {
            record(Stage::ScopeUpgradeFailed);
            return None;
        };
        if entity.as_raw() != &source || !unsafe { self.0.matches(entity.as_raw(), app) } {
            record(Stage::ScopeIdentityMismatch);
            return None;
        }
        unsafe { self.with_entity(entity.as_raw(), window, app, handler) }
    }
    /// The caller retains this exact complete native Entity until return. No ownership is
    /// taken from the caller; only a scoped weak Context is cloned inside the typed callback.
    /// # Safety
    /// Same live UI thread/Window/App, exclusive update and scoped-handler requirements as
    /// with_context. `entity` must already own a native strong reference, not copied row bytes.
    pub(crate) unsafe fn with_entity<R, F>(
        &self,
        entity: &RawEntity,
        window: *mut c_void,
        app: *mut c_void,
        handler: F,
    ) -> Option<R>
    where
        F: FnOnce(&mut BorrowedPane<'_>) -> R,
    {
        if window.is_null() || !unsafe { self.0.matches(entity, app) } {
            return None;
        }
        let mut environment = Environment {
            api: &self.0,
            entity,
            identity: *entity,
            window,
            app,
            handler: Some(handler),
            result: None,
        };
        unsafe {
            (self.0.update)(
                app,
                entity,
                b"ChatPaneView".as_ptr(),
                12,
                (&raw mut environment).cast(),
                &Environment::<F, R>::VTABLE,
            )
        };
        environment.result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    #[repr(C)]
    struct App {
        padding: [usize; 3],
        map: usize,
    }
    #[repr(C)]
    struct View {
        tag: u32,
        padding: u32,
        channel: u64,
        fixture: *const Fixture,
    }
    struct Fixture {
        app: App,
        view: View,
        entity: RawEntity,
        some: Cell<bool>,
        changed_generation: Cell<bool>,
        changed_type: Cell<bool>,
        changed_clone: Cell<bool>,
        bad_arguments: Cell<bool>,
        in_update: Cell<bool>,
        events: RefCell<Vec<&'static str>>,
    }
    impl Fixture {
        fn new() -> Box<Self> {
            let mut f = Box::new(Self {
                app: App {
                    padding: [0; 3],
                    map: 0,
                },
                view: View {
                    tag: 1,
                    padding: 0,
                    channel: 19,
                    fixture: ptr::null(),
                },
                entity: RawEntity {
                    lo: 7,
                    hi: 11,
                    rest: [0, 13, 17],
                },
                some: Cell::new(true),
                changed_generation: Cell::new(false),
                changed_type: Cell::new(false),
                changed_clone: Cell::new(false),
                bad_arguments: Cell::new(false),
                in_update: Cell::new(false),
                events: RefCell::new(Vec::new()),
            });
            let pointer = &raw const *f;
            f.app.map = pointer as usize;
            f.entity.rest[0] = pointer as u64;
            f.view.fixture = pointer;
            f
        }
        fn prepared(&self) -> Prepared {
            let context = TypedContext {
                upgrade: upgrade as *const () as usize,
                strong_drop: strong_drop as *const () as usize,
                weak_clone: weak_clone as *const () as usize,
                weak_drop: weak_drop as *const () as usize,
                update: update as *const () as usize,
                weak_pointer: 8,
            };
            let facts = LifecycleFacts {
                weak_drop: context.weak_drop,
                update: context.update,
                downgrade: context.weak_clone,
                upgrade: context.upgrade,
            };
            let life = Lifecycle {
                subscribe: 0,
                subscription_profile:
                    crate::composer_lifecycle_locators::SubscriptionProfile::Official,
                event_type: [0; 2],
                model_type: [23, 29],
                callbacks: Vec::new(),
                weak_clone: context.weak_clone,
                weak_drop: context.weak_drop,
                upgrade: context.upgrade,
                strong_drop: context.strong_drop,
                window_lookup: 0,
                window_map: 0,
                window_id: 0,
                entity_map_weak: std::mem::offset_of!(App, map),
                event_dispatch: 0,
                event_fold: 0,
                event_invoke: 0,
            };
            assert_ne!(life.entity_map_weak, 0x68);
            let mut wrong = context;
            wrong.update = wrong.update.wrapping_add(1);
            assert!(prepare(&wrong, [13, 17], &life, facts).is_err());
            wrong = context;
            wrong.strong_drop = wrong.strong_drop.wrapping_add(1);
            assert!(prepare(&wrong, [13, 17], &life, facts).is_err());
            prepare(&context, [13, 17], &life, facts).unwrap()
        }
        fn context(&self) -> Context64 {
            // Fixture-only fully initialized retained two-Entity storage, not a production
            // constructor or a way to publish synthetic native identities.
            unsafe { std::mem::transmute([self.entity, self.entity]) }
        }
        fn app(&self) -> *mut c_void {
            (&raw const self.app).cast_mut().cast()
        }
    }
    unsafe fn fixture(entity: *const RawEntity) -> &'static Fixture {
        unsafe { &*((*entity).rest[0] as *const Fixture) }
    }
    unsafe extern "C" fn upgrade(out: *mut RawEntity, source: *const c_void) -> *mut RawEntity {
        let source = source.cast::<RawEntity>();
        let f = unsafe { fixture(source) };
        f.events.borrow_mut().push("upgrade");
        if !f.some.get() {
            unsafe { ptr::addr_of_mut!((*out).lo).write(0) };
            return out;
        }
        let mut raw = unsafe { source.read() };
        if f.changed_generation.get() {
            raw.hi += 1;
        }
        unsafe { out.write(raw) };
        out
    }
    unsafe extern "C" fn strong_drop(entity: *mut RawEntity) {
        unsafe { fixture(entity) }
            .events
            .borrow_mut()
            .push("strong-drop");
    }
    unsafe extern "C" fn weak_clone(
        out: *mut RawEntity,
        entity: *const RawEntity,
    ) -> *mut RawEntity {
        let f = unsafe { fixture(entity) };
        f.events.borrow_mut().push("weak-clone");
        let mut raw = unsafe { entity.read() };
        if f.changed_clone.get() {
            raw.hi += 1;
        }
        unsafe { out.write(raw) };
        out
    }
    unsafe extern "C" fn weak_drop(slot: *mut c_void) {
        let f = unsafe { &*(slot.cast::<usize>().read() as *const Fixture) };
        // A returned WeakContext can move after cloning. Check full identity relative to
        // its supplied map slot, not the address of the clone factory's old stack local.
        let raw = unsafe {
            slot.cast::<u8>()
                .sub(8)
                .cast::<RawEntity>()
                .read_unaligned()
        };
        if raw.lo != f.entity.lo || raw.rest != f.entity.rest {
            f.bad_arguments.set(true);
        }
        f.events.borrow_mut().push("weak-drop");
    }
    unsafe extern "C" fn type_id(out: *mut [u64; 2], view: *mut c_void) -> *mut [u64; 2] {
        let f = unsafe { &*(*view.cast::<View>()).fixture };
        f.events.borrow_mut().push("type-id");
        unsafe {
            out.write(if f.changed_type.get() {
                [13, 18]
            } else {
                [13, 17]
            })
        };
        out
    }
    unsafe extern "C" fn update(
        app: *mut c_void,
        entity: *const RawEntity,
        name: *const u8,
        length: usize,
        environment: *mut c_void,
        table: *const RcFnVtbl,
    ) {
        let f = unsafe { fixture(entity) };
        if app != f.app()
            || length != 12
            || unsafe { std::slice::from_raw_parts(name, length) } != b"ChatPaneView"
            || unsafe { &*entity } != &f.entity
        {
            f.bad_arguments.set(true);
        }
        f.events.borrow_mut().push("update");
        f.in_update.set(true);
        type Callback = unsafe extern "C" fn(*mut c_void, *mut c_void, *const usize, *mut c_void);
        let callback: Callback = unsafe { std::mem::transmute((*table).call_once) };
        let type_info = [0, 0, 0, type_id as *const () as usize];
        let view = (&raw const f.view).cast_mut().cast();
        unsafe { callback(environment, view, type_info.as_ptr(), app) };
        // A duplicate invocation cannot replay a consumed user handler or construct another
        // native weak Context after a completed or panicking first invocation.
        unsafe { callback(environment, view, type_info.as_ptr(), app) };
        f.in_update.set(false);
        f.events.borrow_mut().push("update-return");
    }
    #[test]
    fn none_context_refuses_before_reading_its_uninitialized_identity_tail() {
        let f = Fixture::new();
        let prepared = f.prepared();
        let mut context = std::mem::MaybeUninit::<Context64>::uninit();
        // Context64 is opaque MaybeUninit storage. Only the native None low-key niche is
        // initialized; all remaining 60 bytes deliberately have no initialized value.
        unsafe { context.as_mut_ptr().cast::<u32>().write(0) };
        let context = unsafe { context.assume_init() };
        let called = Cell::new(false);
        assert_eq!(
            unsafe {
                prepared.with_context(&context, ptr::dangling_mut::<u8>().cast(), f.app(), |_| {
                    called.set(true)
                })
            },
            None
        );
        assert!(!called.get());
        assert!(f.events.borrow().is_empty());
    }
    #[test]
    fn actual_scope_keeps_full_identity_and_drops_context_before_strong_on_all_exits() {
        let mut f = Fixture::new();
        let prepared = f.prepared();
        let context = f.context();
        let window = ptr::dangling_mut::<u8>().cast();
        let result = unsafe {
            prepared.with_context(&context, window, f.app(), |pane| {
                f.events.borrow_mut().push("handler");
                assert!(f.in_update.get());
                assert_eq!(pane.current_channel(), 19);
                let triple = pane.triple();
                assert_eq!(triple[0], (&raw const f.view).cast_mut().cast());
                assert_eq!(triple[1], window);
                let native = &*triple[2].cast::<RawContext>();
                assert_eq!(native.app, f.app());
                assert!(native.weak == f.entity);
                31
            })
        };
        assert_eq!(result, Some(31));
        assert_eq!(
            &*f.events.borrow(),
            &[
                "upgrade",
                "update",
                "type-id",
                "weak-clone",
                "handler",
                "weak-drop",
                "update-return",
                "strong-drop"
            ]
        );
        assert!(!f.bad_arguments.get());

        f.events.borrow_mut().clear();
        f.app.map = 1;
        assert_eq!(
            unsafe { prepared.with_context(&context, window, f.app(), |_| 1) },
            None
        );
        assert!(f.events.borrow().is_empty());
        f.app.map = f.entity.rest[0] as usize;

        f.changed_generation.set(true);
        assert_eq!(
            unsafe { prepared.with_context(&context, window, f.app(), |_| 1) },
            None
        );
        assert_eq!(&*f.events.borrow(), &["upgrade", "strong-drop"]);
        f.changed_generation.set(false);
        f.events.borrow_mut().clear();

        f.some.set(false);
        assert_eq!(
            unsafe { prepared.with_context(&context, window, f.app(), |_| 1) },
            None
        );
        assert_eq!(&*f.events.borrow(), &["upgrade"]);
        f.some.set(true);
        f.events.borrow_mut().clear();

        f.changed_type.set(true);
        assert_eq!(
            unsafe { prepared.with_context(&context, window, f.app(), |_| 1) },
            None
        );
        assert_eq!(
            &*f.events.borrow(),
            &[
                "upgrade",
                "update",
                "type-id",
                "type-id",
                "update-return",
                "strong-drop"
            ]
        );
        f.changed_type.set(false);
        f.events.borrow_mut().clear();

        f.changed_clone.set(true);
        assert_eq!(
            unsafe { prepared.with_context(&context, window, f.app(), |_| 1) },
            None
        );
        assert_eq!(
            &*f.events.borrow(),
            &[
                "upgrade",
                "update",
                "type-id",
                "weak-clone",
                "weak-drop",
                "type-id",
                "weak-clone",
                "weak-drop",
                "update-return",
                "strong-drop"
            ]
        );
        f.changed_clone.set(false);
        f.events.borrow_mut().clear();

        let result = unsafe {
            prepared.with_context::<()>(&context, window, f.app(), |_| {
                f.events.borrow_mut().push("panic");
                panic!("synthetic handler refusal");
            })
        };
        assert_eq!(result, None);
        assert_eq!(
            &*f.events.borrow(),
            &[
                "upgrade",
                "update",
                "type-id",
                "weak-clone",
                "panic",
                "weak-drop",
                "update-return",
                "strong-drop"
            ]
        );
        assert!(!f.bad_arguments.get());
    }
}
struct Environment<'a, F, R> {
    api: &'a Api,
    entity: &'a RawEntity,
    identity: RawEntity,
    window: *mut c_void,
    app: *mut c_void,
    handler: Option<F>,
    result: Option<R>,
}
impl<F, R> Environment<'_, F, R>
where
    F: FnOnce(&mut BorrowedPane<'_>) -> R,
{
    const VTABLE: RcFnVtbl = RcFnVtbl {
        drop_in_place: ptr::null(),
        size: size_of::<Self>(),
        align: align_of::<Self>(),
        call_once: callback::<F, R> as *const c_void,
        call_mut: callback::<F, R> as *const c_void,
        call: callback::<F, R> as *const c_void,
        extra: ptr::null(),
    };
}
// The same four-argument update callback and TypeId sret ABI as the parent callback and the
// current official Reply typed-closure proof. In particular this is NOT a guessed RAX/RDX pair.
unsafe extern "C" fn callback<F, R>(
    environment: *mut Environment<'_, F, R>,
    view: *mut c_void,
    type_info: *const usize,
    app: *mut c_void,
) where
    F: FnOnce(&mut BorrowedPane<'_>) -> R,
{
    if environment.is_null() || view.is_null() || type_info.is_null() || app.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let env = unsafe { &mut *environment };
        if env.handler.is_none()
            || app != env.app
            || env.entity != &env.identity
            || !unsafe { env.api.matches(env.entity, app) }
        {
            return;
        }
        let function = unsafe { type_info.add(3).read_unaligned() };
        if function == 0 {
            return;
        }
        let get: TypeId = unsafe { std::mem::transmute(function) };
        let mut actual = [0; 2];
        unsafe { get(&raw mut actual, view) };
        if actual != env.api.expected_type
            || !unsafe { env.api.matches(env.entity, app) }
            || unsafe { view.cast::<u32>().read_unaligned() } != 1
        {
            return;
        }
        let channel = unsafe { view.cast::<u8>().add(8).cast::<u64>().read_unaligned() };
        if channel == 0 {
            return;
        }
        let Some(mut context) = (unsafe {
            WeakContext::new(
                env.entity,
                app,
                env.api.weak_clone,
                env.api.weak_drop,
                env.api.weak_pointer,
            )
        }) else {
            return;
        };
        if context.entity() != &env.identity || !unsafe { env.api.matches(context.entity(), app) } {
            return;
        }
        let mut pane = BorrowedPane {
            triple: [view, env.window, context.as_mut_ptr().cast()],
            channel,
            _lease: PhantomData,
            _ui: PhantomData,
        };
        if let Some(handler) = env.handler.take() {
            env.result = Some(handler(&mut pane));
        }
        // `context` drops its native weak-map slot exactly once before update returns.
    }));
}

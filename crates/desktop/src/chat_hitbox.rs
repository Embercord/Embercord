//! Bounded native Div ID/node facts and separate completed-root input authority.
//! Native addresses live only in synchronous draw and original-call scopes.
//! Installation and input use require the existing explicit native-development opt-in.

use std::ffi::c_void;

#[derive(Clone, Copy, Default)]
pub(crate) struct Snapshot {
    pub eligible: bool,
    pub id_count: usize,
    pub input_counts: [u64; 2],
    pub focus_accepted: u64,
    pub focus_stage: u32,
    /// Coarse progress only: current draw and preceding completed draw. No identities or text.
    pub evidence: [u32; 2],
    pub refusal: [u32; 8],
}

#[cfg(all(feature = "native-development-hooks", test))]
pub(crate) use native::barrier_state_for_test;
#[cfg(feature = "native-development-hooks")]
pub(crate) use native::{
    Marker, Prepared, attach_prepared, available, begin_draw, eligible, end_draw, focus_eligible,
    invalidate_generation, next_generation, prepare, snapshot,
};

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) struct Prepared;
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn available() -> bool {
    false
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn next_generation() -> Option<u64> {
    None
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn invalidate_generation(_: u64) {}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn snapshot() -> Snapshot {
    Snapshot::default()
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) unsafe fn begin_draw(_: *mut c_void, _: *mut c_void) {}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) unsafe fn end_draw(_: *mut c_void, _: *mut c_void) {}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn eligible(_: u64, _: *mut c_void, _: *mut c_void) -> bool {
    false
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn prepare(
    _: &crate::reference_scan::ReferenceScan<'_, '_>,
    _: crate::composer_lifecycle_locators::DrawFrame,
    _: crate::input_dispatch_locators::Metadata,
    _: crate::chat_container_locators::Metadata,
    _: phoenix_sigs::desktop::Dismiss,
    _: usize,
) -> Result<Prepared, String> {
    Err("Descendant hitboxes require native development hooks".into())
}
#[cfg(not(feature = "native-development-hooks"))]
pub(crate) unsafe fn attach_prepared(
    _: &phoenix_hook::image::Image<'static>,
    _: Prepared,
) -> Result<(), String> {
    Err("Descendant hitboxes require native development hooks".into())
}

#[cfg(feature = "native-development-hooks")]
mod native {
    use super::{Snapshot, c_void};
    use crate::{
        chat_child_prepaint_locators as children, chat_container_locators,
        chat_hitbox_bridge as bridge, chat_hitbox_frame_locators as frames,
        composer_focus_event_locators::FocusTreeMap,
        composer_lifecycle::receiver::ButtonModelIdentity, composer_lifecycle_locators::DrawFrame,
        input_dispatch_locators, reference_scan::ReferenceScan,
    };
    use phoenix_hook::{image::Image, pattern::Pattern};
    use phoenix_sigs::desktop::Dismiss;
    use std::{
        alloc::{Layout, alloc_zeroed},
        cell::{Cell, OnceCell},
        panic::AssertUnwindSafe,
        ptr,
        sync::{
            OnceLock,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
    };

    const HITS: usize = 8192;
    const NODES: usize = 16384;
    const HASH: usize = 16384;
    const PROBES: usize = 64;
    const SCOPES: usize = 128;
    const BARRIERS: usize = 64;
    const PUBLICATIONS: usize = 64;
    const HOVER: usize = 512;
    const MAPPINGS: usize = 1024;

    #[derive(Clone, Copy, Eq, PartialEq)]
    pub(crate) struct Marker {
        pub generation: u64,
        pub model: ButtonModelIdentity,
        pub channel: u64,
    }
    #[derive(Clone, Copy)]
    pub(crate) struct Prepared {
        frame: frames::Metadata,
        child: children::Metadata,
        window_id: usize,
    }
    static CONFIG: OnceLock<Prepared> = OnceLock::new();
    static READY: AtomicBool = AtomicBool::new(false);
    static GENERATION: AtomicU64 = AtomicU64::new(0);
    static EPOCH: AtomicU64 = AtomicU64::new(0);
    static COOKIE: AtomicU64 = AtomicU64::new(0);
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    static EXHAUSTED: AtomicBool = AtomicBool::new(false);
    static INPUT: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    static FOCUS_ACCEPTED: AtomicU64 = AtomicU64::new(0);

    // Zero tags are unknown. Native hitbox ordinals, including every unknown hole, are retained.
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    struct Fact {
        tag: u64,
        id: u64,
        node: usize,
    }
    impl Fact {
        fn node(self, tag: u64, id: u64) -> Option<usize> {
            (tag != 0 && self.tag == tag && self.id == id).then_some(self.node)
        }
    }
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    struct NodeEvent {
        cookie: u64,
        new_node: usize,
    }
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    struct HashSlot {
        tag: u64,
        id: u64,
        ordinal: usize,
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct Vector {
        capacity: usize,
        base: usize,
        length: usize,
    }
    impl Vector {
        const EMPTY: Self = Self {
            capacity: 0,
            base: 0,
            length: 0,
        };
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct CollectorDomain {
        depth: usize,
        top_cookie: u64,
    }
    #[derive(Clone, Copy)]
    struct Context {
        cookie: u64,
        receiver: usize,
        interactivity: usize,
        node: Option<usize>,
        published: bool,
        domain: CollectorDomain,
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct Identity {
        window: usize,
        app: usize,
        key: u64,
        sequence: u64,
        epoch: u64,
        serial: u64,
        buffer: usize,
        depth: usize,
    }
    #[derive(Clone, Copy)]
    struct Frame {
        identity: Identity,
        context: Option<Context>,
        known: usize,
        indexed_length: usize,
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct Completed {
        key: u64,
        sequence: u64,
        epoch: u64,
        serial: u64,
        buffer: usize,
        length: usize,
        known: usize,
        authority_ok: bool,
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct Seal {
        marker: Marker,
        root_id: u64,
        root_node: usize,
        root_ordinal: usize,
        frame: Completed,
    }
    /// Owned scalar/descriptor snapshot for one synchronous caller borrow only.
    /// Never persist this header or its native Vector bases across calls or native leases.
    #[derive(Clone, Copy)]
    struct RootCertificate {
        completed: Completed,
        seal: Seal,
        hits: Vector,
        nodes: Vector,
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct FocusMapDescriptor {
        control: usize,
        mask: usize,
        items: usize,
    }
    #[derive(Clone, Copy)]
    struct FocusBucket {
        key: [u32; 2],
        node: usize,
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct FocusLookup {
        bucket: usize,
        node: usize,
    }
    #[derive(Clone, Copy)]
    #[repr(u32)]
    enum RootFailure {
        DisabledAuthority = 7,
        MalformedWrapper = 8,
        NoPrivateRoot = 9,
        MissingOrDuplicateHitbox = 10,
        UnknownRootFact = 11,
        RootNodeOutOfBounds = 12,
    }
    #[derive(Clone, Copy)]
    struct DivScope {
        cookie: u64,
        identity: Option<Identity>,
        previous: Option<Context>,
        domain: Option<CollectorDomain>,
    }
    impl DivScope {
        const EMPTY: Self = Self {
            cookie: 0,
            identity: None,
            previous: None,
            domain: None,
        };
    }
    #[derive(Clone, Copy)]
    struct Barrier {
        cookie: u64,
        reason: u32,
        identity: Option<Identity>,
        previous: Option<Context>,
    }
    impl Barrier {
        const EMPTY: Self = Self {
            cookie: 0,
            reason: 0,
            identity: None,
            previous: None,
        };
    }
    #[derive(Clone, Copy)]
    struct Publication {
        cookie: u64,
        identity: Option<Identity>,
        context: Option<Context>,
        out: usize,
        window: usize,
        interactivity: usize,
        before: Vector,
        domain: Option<CollectorDomain>,
    }
    impl Publication {
        const EMPTY: Self = Self {
            cookie: 0,
            identity: None,
            context: None,
            out: 0,
            window: 0,
            interactivity: 0,
            before: Vector::EMPTY,
            domain: None,
        };
    }
    #[derive(Clone, Copy, Eq, PartialEq)]
    struct Ranges {
        hit_start: usize,
        hit_end: usize,
        node_start: usize,
        node_end: usize,
        deferred_start: usize,
        deferred_end: usize,
    }
    impl Ranges {
        const EMPTY: Self = Self {
            hit_start: 0,
            hit_end: 0,
            node_start: 0,
            node_end: 0,
            deferred_start: 0,
            deferred_end: 0,
        };
    }
    #[derive(Clone, Copy)]
    struct Replay {
        cookie: u64,
        valid: bool,
        relevant: bool,
        identity: Option<Identity>,
        source_frame: Option<Completed>,
        out: usize,
        window: usize,
        ranges: usize,
        storage: usize,
        mappings: usize,
        source: Ranges,
        source_hits: Vector,
        source_nodes: Vector,
        pending_hits: Vector,
        pending_nodes: Vector,
        mapping_before: Vector,
        next_old: usize,
        seen: usize,
        known: usize,
        known_before: usize,
    }
    impl Replay {
        fn inert(
            cookie: u64,
            out: usize,
            window: usize,
            ranges: usize,
            storage: usize,
            mappings: usize,
        ) -> Self {
            Self {
                cookie,
                valid: false,
                relevant: false,
                identity: None,
                source_frame: None,
                out,
                window,
                ranges,
                storage,
                mappings,
                source: Ranges::EMPTY,
                source_hits: Vector::EMPTY,
                source_nodes: Vector::EMPTY,
                pending_hits: Vector::EMPTY,
                pending_nodes: Vector::EMPTY,
                mapping_before: Vector::EMPTY,
                next_old: 0,
                seen: 0,
                known: 0,
                known_before: 0,
            }
        }
    }
    // Allocated once on an actual UI thread, not reserved by Windows TLS for every host thread.
    // The large arrays contain exclusively zero-valid integer Cells. Option-bearing small slots
    // are explicitly initialized through raw pointers before constructing the owning Box.
    #[repr(C)]
    struct Storage {
        facts: [[Cell<Fact>; HITS]; 2],
        events: [Cell<NodeEvent>; NODES],
        hash: [Cell<HashSlot>; HASH],
        divs: [Cell<DivScope>; SCOPES],
        barriers: [Cell<Barrier>; BARRIERS],
        publications: [Cell<Publication>; PUBLICATIONS],
        source_words: [Cell<usize>; 20],
    }
    thread_local! {
        static STORAGE: OnceCell<Box<Storage>> = const { OnceCell::new() };
        static INITIALIZING: Cell<bool> = const { Cell::new(false) };
        static FRAME: Cell<Option<Frame>> = const { Cell::new(None) };
        static COMPLETED: Cell<Option<Completed>> = const { Cell::new(None) };
        static AUTHORITY: Cell<Option<Seal>> = const { Cell::new(None) };
        static AUTHORITY_GENERATION: Cell<u64> = const { Cell::new(0) };
        static SOURCE: Cell<Option<Completed>> = const { Cell::new(None) };
        static LAST_BUFFER: Cell<usize> = const { Cell::new(0) };
        static POISON: Cell<bool> = const { Cell::new(true) };
        static INVALIDATIONS: Cell<u64> = const { Cell::new(0) };
        static DEPTH: Cell<u32> = const { Cell::new(0) };
        static BARRIER_DEPTH: Cell<usize> = const { Cell::new(0) };
        static BARRIER_COOKIES: [Cell<u64>; BARRIERS] = const { [const { Cell::new(0) }; BARRIERS] };
        static BARRIER_BROKEN: Cell<bool> = const { Cell::new(false) };
        static PUB_DEPTH: Cell<usize> = const { Cell::new(0) };
        static REPLAY: Cell<Option<Replay>> = const { Cell::new(None) };
        static REPLAY_DEPTH: Cell<usize> = const { Cell::new(0) };
        static EVIDENCE: Cell<u32> = const { Cell::new(0) };
        static LAST_EVIDENCE: Cell<u32> = const { Cell::new(0) };
        static FIRST_REFUSAL: Cell<u32> = const { Cell::new(0) };
        static LAST_REFUSAL: Cell<u32> = const { Cell::new(0) };
        static BARRIER_REASON: Cell<u32> = const { Cell::new(0) };
        static LAST_BARRIER_REASON: Cell<u32> = const { Cell::new(0) };
        static INPUT_REFUSAL: Cell<u32> = const { Cell::new(0) };
        static POISON_ORIGIN: Cell<u32> = const { Cell::new(0) };
        static INPUT_ORIGIN: Cell<u32> = const { Cell::new(0) };
        static FOCUS_STAGE: Cell<u32> = const { Cell::new(0) };
    }
    fn next(counter: &AtomicU64) -> Option<u64> {
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_add(1))
            .ok()
            .and_then(|v| v.checked_add(1))
    }
    fn with_storage<R>(f: impl FnOnce(&Storage) -> R) -> Option<R> {
        STORAGE
            .try_with(|slot| slot.get().map(|storage| f(storage)))
            .ok()
            .flatten()
    }
    fn initialize_storage() -> bool {
        if with_storage(|_| ()).is_some() {
            return true;
        }
        if INITIALIZING
            .try_with(|slot| slot.replace(true))
            .unwrap_or(true)
        {
            return false;
        }
        let pointer = unsafe { alloc_zeroed(Layout::new::<Storage>()) }.cast::<Storage>();
        if pointer.is_null() {
            let _ = INITIALIZING.try_with(|s| s.set(false));
            return false;
        }
        unsafe {
            for i in 0..SCOPES {
                ptr::addr_of_mut!((*pointer).divs)
                    .cast::<Cell<DivScope>>()
                    .add(i)
                    .write(Cell::new(DivScope::EMPTY));
            }
            for i in 0..BARRIERS {
                ptr::addr_of_mut!((*pointer).barriers)
                    .cast::<Cell<Barrier>>()
                    .add(i)
                    .write(Cell::new(Barrier::EMPTY));
            }
            for i in 0..PUBLICATIONS {
                ptr::addr_of_mut!((*pointer).publications)
                    .cast::<Cell<Publication>>()
                    .add(i)
                    .write(Cell::new(Publication::EMPTY));
            }
        }
        let owned = unsafe { Box::from_raw(pointer) };
        let installed = STORAGE
            .try_with(|slot| slot.set(owned).is_ok())
            .unwrap_or(false);
        let _ = INITIALIZING.try_with(|s| s.set(false));
        installed
    }
    pub(crate) fn available() -> bool {
        READY.load(Ordering::Acquire)
    }
    pub(crate) fn next_generation() -> Option<u64> {
        if EXHAUSTED.load(Ordering::Acquire) {
            None
        } else {
            next(&GENERATION)
        }
    }
    fn evidence(bits: u32) {
        let _ = EVIDENCE.try_with(|s| s.set(s.get() | bits));
    }
    fn revoke_authority() {
        let _ = AUTHORITY.try_with(|s| s.set(None));
        let _ = AUTHORITY_GENERATION.try_with(|s| s.set(0));
    }
    #[track_caller]
    fn abandon() {
        let _ = INVALIDATIONS.try_with(|s| {
            if let Some(next) = s.get().checked_add(1) {
                s.set(next);
            } else {
                EXHAUSTED.store(true, Ordering::Release);
            }
        });
        let previous = POISON.try_with(|s| s.replace(true)).unwrap_or(true);
        if !previous {
            let line = std::panic::Location::caller().line();
            let _ = POISON_ORIGIN.try_with(|s| s.set(line));
            let _ = FIRST_REFUSAL.try_with(|s| {
                if s.get() == 0 {
                    s.set(line);
                }
            });
        }
        evidence(32);
        revoke_authority();
        let _ = FRAME.try_with(|s| s.set(None));
        let _ = COMPLETED.try_with(|s| s.set(None));
        let _ = SOURCE.try_with(|s| s.set(None));
        let _ = PUB_DEPTH.try_with(|s| s.set(0));
        let _ = REPLAY.try_with(|s| {
            if let Some(mut r) = s.get() {
                r.valid = false;
                s.set(Some(r));
            }
        });
        let _ = with_storage(|storage| {
            for scope in &storage.divs {
                scope.set(DivScope::EMPTY);
            }
            for publication in &storage.publications {
                publication.set(Publication::EMPTY);
            }
            for slot in &storage.barriers {
                let mut barrier = slot.get();
                barrier.previous = None;
                barrier.identity = None;
                slot.set(barrier);
            }
        });
    }
    fn contained<R>(f: impl FnOnce() -> R) -> Option<R> {
        match std::panic::catch_unwind(AssertUnwindSafe(f)) {
            Ok(result) => Some(result),
            Err(payload) => {
                std::mem::forget(payload);
                abandon();
                None
            }
        }
    }
    fn clean() -> bool {
        !EXHAUSTED.load(Ordering::Acquire) && !POISON.try_with(Cell::get).unwrap_or(true)
    }
    fn active() -> Option<Frame> {
        if !available() || !clean() || DEPTH.try_with(Cell::get).ok()? != 1 {
            return None;
        }
        let frame = FRAME.try_with(Cell::get).ok().flatten()?;
        if frame.identity.serial != SERIAL.load(Ordering::Acquire) {
            abandon();
            return None;
        }
        Some(frame)
    }
    fn set_frame(frame: Frame) {
        let _ = FRAME.try_with(|s| s.set(Some(frame)));
    }
    pub(crate) fn invalidate_generation(generation: u64) {
        if generation == 0 {
            if next(&SERIAL).is_none() {
                EXHAUSTED.store(true, Ordering::Release);
            }
            abandon();
        } else if AUTHORITY_GENERATION.try_with(Cell::get).unwrap_or(0) == generation {
            // Private Box death revokes input authority, never independently observed ID/node facts.
            revoke_authority();
        }
    }
    unsafe fn word(base: usize, offset: usize) -> Option<usize> {
        let at = base.checked_add(offset)?;
        (base != 0 && at.checked_add(8).is_some())
            .then(|| unsafe { ptr::read_unaligned(at as *const usize) })
    }
    unsafe fn byte(base: usize, offset: usize) -> Option<u8> {
        let at = base.checked_add(offset)?;
        (base != 0).then(|| unsafe { ptr::read_unaligned(at as *const u8) })
    }
    unsafe fn dword(base: usize, offset: usize) -> Option<u32> {
        let at = base.checked_add(offset)?;
        (base != 0 && at.checked_add(4).is_some())
            .then(|| unsafe { ptr::read_unaligned(at as *const u32) })
    }
    fn span(base: usize, length: usize, stride: usize) -> bool {
        length == 0
            || (base != 0
                && base % 8 == 0
                && length
                    .checked_mul(stride)
                    .and_then(|n| base.checked_add(n))
                    .is_some())
    }
    unsafe fn vector(
        base: usize,
        capacity: usize,
        data: usize,
        length: usize,
        stride: usize,
        cap: usize,
    ) -> Option<Vector> {
        let value = Vector {
            capacity: unsafe { word(base, capacity) }?,
            base: unsafe { word(base, data) }?,
            length: unsafe { word(base, length) }?,
        };
        (value.length <= value.capacity
            && value.capacity <= cap
            && span(value.base, value.length, stride))
        .then_some(value)
    }
    unsafe fn identity_current(identity: Identity, window: usize, app: usize) -> bool {
        let Some(config) = CONFIG.get() else {
            return false;
        };
        window == identity.window
            && app == identity.app
            && identity.serial == SERIAL.load(Ordering::Acquire)
            && unsafe { word(window, config.window_id) } == Some(identity.key as usize)
            && unsafe { word(window, config.frame.draw_sequence) }
                == Some(identity.sequence as usize)
    }
    unsafe fn pending_hits(window: usize, config: &Prepared) -> Option<Vector> {
        let r = config.child.replay;
        unsafe {
            vector(
                window,
                r.pending_capacity,
                r.pending_base,
                r.pending_length,
                48,
                HITS,
            )
        }
    }
    unsafe fn rendered_hits(window: usize, config: &Prepared) -> Option<Vector> {
        let f = config.frame;
        unsafe {
            vector(
                window,
                f.rendered_hitbox_capacity,
                f.rendered_hitbox_base,
                f.rendered_hitbox_length,
                48,
                HITS,
            )
        }
    }
    unsafe fn tree_nodes(window: usize, completed: bool, config: &Prepared) -> Option<Vector> {
        let t = config.child.tree;
        let tree = window.checked_add(if completed {
            t.completed_tree
        } else {
            t.pending_tree
        })?;
        unsafe {
            vector(
                tree,
                t.nodes_capacity,
                t.nodes_base,
                t.nodes_length,
                t.node_stride,
                NODES,
            )
        }
    }
    unsafe fn tree_top(window: usize, config: &Prepared) -> Option<usize> {
        let t = config.child.tree;
        let tree = window.checked_add(t.pending_tree)?;
        let stack = unsafe {
            vector(
                tree,
                t.stack_capacity,
                t.stack_base,
                t.stack_length,
                8,
                NODES,
            )
        }?;
        let node = unsafe { word(stack.base, stack.length.checked_sub(1)?.checked_mul(8)?) }?;
        (node < unsafe { tree_nodes(window, false, config) }?.length).then_some(node)
    }
    fn barrier_blocked() -> bool {
        BARRIER_BROKEN.try_with(Cell::get).unwrap_or(true)
            || BARRIER_DEPTH.try_with(Cell::get).unwrap_or(1) != 0
    }
    fn same_draw(mut left: Identity, mut right: Identity) -> bool {
        // Typed Div nesting changes independently inside an opaque invocation. Scope exit
        // still checks exact depth; barrier eligibility compares only stable draw fields.
        left.depth = 0;
        right.depth = 0;
        left == right
    }
    fn checked_collector_domain(
        identity: Identity,
        broken: bool,
        depth: usize,
        mut entry: impl FnMut(usize) -> Option<(Barrier, u64)>,
    ) -> Option<CollectorDomain> {
        if broken || depth > BARRIERS {
            return None;
        }
        let mut top_cookie = 0;
        for index in 0..depth {
            let (barrier, cookie) = entry(index)?;
            if cookie == 0
                || barrier.cookie != cookie
                || barrier.reason != 512
                || barrier
                    .identity
                    .is_none_or(|saved| !same_draw(saved, identity))
            {
                return None;
            }
            top_cookie = cookie;
        }
        Some(CollectorDomain { depth, top_cookie })
    }
    fn collector_domain(identity: Identity) -> Option<CollectorDomain> {
        let broken = BARRIER_BROKEN.try_with(Cell::get).ok()?;
        let depth = BARRIER_DEPTH.try_with(Cell::get).ok()?;
        if depth == 0 {
            return checked_collector_domain(identity, broken, depth, |_| None);
        }
        BARRIER_COOKIES
            .try_with(|cookies| {
                with_storage(|storage| {
                    checked_collector_domain(identity, broken, depth, |index| {
                        Some((
                            storage.barriers.get(index)?.get(),
                            cookies.get(index)?.get(),
                        ))
                    })
                })
            })
            .ok()
            .flatten()
            .flatten()
    }
    fn context_in_domain(context: Context, domain: Option<CollectorDomain>) -> bool {
        domain == Some(context.domain)
    }
    fn barrier_top() -> Option<u64> {
        let depth = BARRIER_DEPTH.try_with(Cell::get).ok()?;
        BARRIER_COOKIES
            .try_with(|slots| slots.get(depth.checked_sub(1)?).map(Cell::get))
            .ok()
            .flatten()
    }
    fn break_barrier() {
        let _ = BARRIER_BROKEN.try_with(|s| s.set(true));
        abandon();
    }
    fn enter_barrier(reason: u32) -> u64 {
        evidence(reason & (128 | 256 | 512));
        if BARRIER_BROKEN.try_with(Cell::get).unwrap_or(true) {
            break_barrier();
            return 0;
        }
        // READYfalse fixture/partial attachment still balances a scalar mask without native reads.
        let depth = BARRIER_DEPTH.try_with(Cell::get).unwrap_or(BARRIERS);
        let Some(cookie) = next(&COOKIE) else {
            break_barrier();
            return 0;
        };
        if depth >= BARRIERS {
            break_barrier();
            return 0;
        }
        let mut entry = Barrier {
            cookie,
            reason,
            ..Barrier::EMPTY
        };
        if let Some(mut frame) = active() {
            entry.identity = Some(frame.identity);
            entry.previous = frame.context.take();
            set_frame(frame);
        } else if available() && COMPLETED.try_with(Cell::get).ok().flatten().is_some() {
            // No active draw borrow bounds these opaque effects. Marker retirement is harmless
            // to facts, but arbitrary out-of-draw native work has no completed-tree writer proof.
            abandon();
        } else {
            revoke_authority();
        }
        let _ = with_storage(|storage| storage.barriers[depth].set(entry));
        if BARRIER_COOKIES
            .try_with(|slots| slots[depth].set(cookie))
            .is_err()
        {
            break_barrier();
            return 0;
        }
        let _ = BARRIER_DEPTH.try_with(|s| s.set(depth + 1));
        cookie
    }
    fn exit_barrier(cookie: u64, restore: bool) {
        let depth = BARRIER_DEPTH.try_with(Cell::get).unwrap_or(0);
        let Some(index) = depth.checked_sub(1) else {
            break_barrier();
            return;
        };
        if index >= BARRIERS {
            break_barrier();
            return;
        }
        if cookie == 0 || barrier_top() != Some(cookie) {
            break_barrier();
            return;
        }
        let entry = with_storage(|storage| storage.barriers[index].get()).unwrap_or(Barrier::EMPTY);
        if entry.cookie != 0 && entry.cookie != cookie {
            break_barrier();
            return;
        }
        let _ = with_storage(|storage| storage.barriers[index].set(Barrier::EMPTY));
        let _ = BARRIER_COOKIES.try_with(|slots| slots[index].set(0));
        let _ = BARRIER_DEPTH.try_with(|s| s.set(index));
        if restore {
            if let Some(identity) = entry.identity {
                let Some(mut frame) = active() else {
                    return;
                };
                if frame.identity != identity
                    || frame.context.is_some()
                    || PUB_DEPTH.try_with(Cell::get).unwrap_or(1) != 0
                    || entry.previous.is_some_and(|previous| {
                        !context_in_domain(previous, collector_domain(frame.identity))
                    })
                    || !unsafe { identity_current(identity, identity.window, identity.app) }
                {
                    abandon();
                    return;
                }
                frame.context = entry.previous;
                set_frame(frame);
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn barrier_state_for_test() -> (usize, bool) {
        (
            BARRIER_DEPTH.try_with(Cell::get).unwrap_or(usize::MAX),
            BARRIER_BROKEN.try_with(Cell::get).unwrap_or(true),
        )
    }
    fn hash_index(id: u64) -> usize {
        ((id ^ (id >> 33)).wrapping_mul(0xff51afd7ed558ccd) as usize) & (HASH - 1)
    }
    fn known_ordinal(storage: &Storage, epoch: u64, id: u64) -> Option<usize> {
        let start = hash_index(id);
        for step in 0..PROBES {
            let slot = storage.hash[(start + step) & (HASH - 1)].get();
            if slot.tag != epoch {
                return None;
            }
            if slot.id == id {
                return Some(slot.ordinal);
            }
        }
        None
    }
    fn index_ordinal(storage: &Storage, epoch: u64, ordinal: usize, id: u64) -> bool {
        let start = hash_index(id);
        for step in 0..PROBES {
            let slot = &storage.hash[(start + step) & (HASH - 1)];
            let old = slot.get();
            if old.tag == epoch {
                if old.id == id {
                    return old.ordinal == ordinal;
                }
                continue;
            }
            slot.set(HashSlot {
                tag: epoch,
                id,
                ordinal,
            });
            return true;
        }
        false
    }
    fn index_tail(
        frame: &mut Frame,
        length: usize,
        mut id_at: impl FnMut(usize) -> Option<u64>,
    ) -> Option<()> {
        if length > HITS || length < frame.indexed_length {
            return None;
        }
        for ordinal in frame.indexed_length..length {
            let id = id_at(ordinal)?;
            with_storage(|storage| index_ordinal(storage, frame.identity.epoch, ordinal, id))?
                .then_some(())?;
        }
        frame.indexed_length = length;
        Some(())
    }
    unsafe fn returned_ordinal(frame: &mut Frame, id: u64, config: &Prepared) -> Option<usize> {
        // Only an append cursor persists. Reacquire the current native base after any
        // reallocation; each newly appended ordinal is indexed at most once per draw.
        let hits = unsafe { pending_hits(frame.identity.window, config) }?;
        index_tail(frame, hits.length, |ordinal| {
            Some(unsafe { word(hits.base, ordinal.checked_mul(48)?) }? as u64)
        })?;
        let ordinal = with_storage(|storage| known_ordinal(storage, frame.identity.epoch, id))??;
        (ordinal < hits.length
            && unsafe { word(hits.base, ordinal.checked_mul(48)?) }? as u64 == id
            && unsafe { pending_hits(frame.identity.window, config) }? == hits
            && unsafe {
                identity_current(frame.identity, frame.identity.window, frame.identity.app)
            })
        .then_some(ordinal)
    }
    unsafe fn returned_pair(
        context: Context,
        window: usize,
        config: &Prepared,
    ) -> Result<Option<(u64, usize)>, ()> {
        let Some(node) = context.node else {
            return Ok(None);
        };
        let r = config.child.returned;
        if unsafe { byte(context.receiver, r.phase_tag) }.ok_or(())? != r.phase_active
            || unsafe { byte(context.receiver, r.hitbox_niche) }.ok_or(())? == r.hitbox_absent
        {
            return Ok(None);
        }
        // A normal typed-prepaint return leaves its own state live. Its node was
        // observed at actual creation; the native pop has already removed it from top.
        if unsafe { word(context.receiver, r.node) }.ok_or(())? != node
            || node
                >= unsafe { tree_nodes(window, false, config) }
                    .ok_or(())?
                    .length
        {
            return Err(());
        }
        // The absent variant must not read its stale ID storage.
        Ok(Some((
            unsafe { word(context.receiver, r.hitbox) }.ok_or(())? as u64,
            node,
        )))
    }
    fn fact_agrees(old: Fact, epoch: u64, id: u64, node: usize) -> Option<bool> {
        if old.tag != epoch {
            Some(false)
        } else if old.id == id && old.node == node {
            Some(true)
        } else {
            None
        }
    }
    fn record_fact(frame: &mut Frame, ordinal: usize, id: u64, node: usize) -> bool {
        if ordinal >= HITS || node >= NODES || !clean() {
            return false;
        }
        with_storage(|storage| {
            let slot = &storage.facts[frame.identity.buffer][ordinal];
            let Some(already_known) = fact_agrees(slot.get(), frame.identity.epoch, id, node)
            else {
                return false;
            };
            if !index_ordinal(storage, frame.identity.epoch, ordinal, id) {
                return false;
            }
            if !already_known {
                slot.set(Fact {
                    tag: frame.identity.epoch,
                    id,
                    node,
                });
                frame.known += 1;
            }
            true
        })
        .unwrap_or(false)
    }
    fn fact(frame: Completed, ordinal: usize, id: u64) -> Option<usize> {
        if ordinal >= frame.length || ordinal >= HITS {
            return None;
        }
        with_storage(|storage| {
            storage.facts[frame.buffer][ordinal]
                .get()
                .node(frame.epoch, id)
        })
        .flatten()
    }
    fn reaches_root(
        mut node: usize,
        root: usize,
        length: usize,
        mut parent: impl FnMut(usize) -> Option<Option<usize>>,
    ) -> bool {
        if node >= length || root >= length || length > NODES {
            return false;
        }
        match parent(root) {
            Some(None) => {}
            Some(Some(parent)) if parent < root => {}
            _ => return false,
        }
        for _ in 0..length {
            if node == root {
                return true;
            }
            let Some(Some(next)) = parent(node) else {
                return false;
            };
            if next >= node {
                return false;
            }
            node = next;
        }
        false
    }
    unsafe fn descendant(nodes: Vector, node: usize, root: usize, config: &Prepared) -> bool {
        let t = config.child.tree;
        reaches_root(node, root, nodes.length, |index| {
            let at = nodes.base.checked_add(index.checked_mul(t.node_stride)?)?;
            match unsafe { byte(at, t.parent_tag) }? {
                0 => Some(None),
                1 => Some(Some(unsafe { word(at, t.parent_index) }?)),
                _ => None,
            }
        })
    }
    unsafe fn unique_ordinal(hits: Vector, id: u64) -> Option<usize> {
        let mut result = None;
        for ordinal in 0..hits.length {
            if unsafe { word(hits.base, ordinal.checked_mul(48)?) }? as u64 == id {
                if result.is_some() {
                    return None;
                }
                result = Some(ordinal);
            }
        }
        result
    }
    unsafe fn painted_root(window: usize, config: &Prepared) -> Result<Option<(Marker, u64)>, ()> {
        let t = config.child.tree;
        let listeners = unsafe {
            vector(
                window,
                t.completed_mouse_capacity,
                t.completed_mouse_base,
                t.completed_mouse_length,
                t.mouse_stride,
                HITS,
            )
        }
        .ok_or(())?;
        let mut result = None;
        for ordinal in 0..listeners.length {
            let entry = listeners
                .base
                .checked_add(ordinal.checked_mul(t.mouse_stride).ok_or(())?)
                .ok_or(())?;
            let vtable = unsafe { word(entry, 8) }.ok_or(())?;
            let Some(wrapper) = t.wrappers.iter().find(|w| w.vtable == vtable) else {
                continue;
            };
            let payload = unsafe { word(entry, 0) }.ok_or(())?;
            if wrapper.bytes < t.wrapper_hitbox.checked_add(8).ok_or(())?
                || !span(payload, 1, wrapper.bytes)
            {
                return Err(());
            }
            let original_data = unsafe { word(payload, t.wrapper_original_data) }.ok_or(())?;
            let original_vtable = unsafe { word(payload, t.wrapper_original_vtable) }.ok_or(())?;
            if let Some(marker) = unsafe {
                crate::chat_container::owned_painted_marker(original_data, original_vtable)
            }? {
                if result.is_some() {
                    return Err(());
                }
                result = Some((
                    marker,
                    unsafe { word(payload, t.wrapper_hitbox) }.ok_or(())? as u64,
                ));
            }
        }
        Ok(result)
    }
    pub(crate) fn snapshot() -> Snapshot {
        let completed = COMPLETED
            .try_with(Cell::get)
            .ok()
            .flatten()
            .filter(|frame| frame.serial == SERIAL.load(Ordering::Acquire));
        let sealed = AUTHORITY
            .try_with(Cell::get)
            .ok()
            .flatten()
            .is_some_and(|seal| {
                Some(seal.frame) == completed
                    && AUTHORITY_GENERATION.try_with(Cell::get).unwrap_or(0)
                        == seal.marker.generation
            })
            && clean()
            && !barrier_blocked()
            && DEPTH.try_with(Cell::get).unwrap_or(1) == 0;
        Snapshot {
            eligible: sealed,
            id_count: completed.map_or(0, |f| f.known),
            input_counts: std::array::from_fn(|i| INPUT[i].load(Ordering::Relaxed)),
            focus_accepted: FOCUS_ACCEPTED.load(Ordering::Relaxed),
            focus_stage: FOCUS_STAGE.try_with(Cell::get).unwrap_or(1),
            evidence: [
                EVIDENCE.try_with(Cell::get).unwrap_or(0),
                LAST_EVIDENCE.try_with(Cell::get).unwrap_or(0),
            ],
            refusal: [
                FIRST_REFUSAL.try_with(Cell::get).unwrap_or(0),
                LAST_REFUSAL.try_with(Cell::get).unwrap_or(0),
                BARRIER_REASON.try_with(Cell::get).unwrap_or(0),
                LAST_BARRIER_REASON.try_with(Cell::get).unwrap_or(0),
                0,
                0,
                INPUT_REFUSAL.try_with(Cell::get).unwrap_or(0),
                INPUT_ORIGIN.try_with(Cell::get).unwrap_or(0),
            ],
        }
    }
    pub(crate) fn prepare(
        scan: &ReferenceScan<'_, '_>,
        draw: DrawFrame,
        dispatcher: input_dispatch_locators::Metadata,
        container: chat_container_locators::Metadata,
        dismiss: Dismiss,
        window_id: usize,
    ) -> Result<Prepared, String> {
        if !crate::chat_container::requested() {
            return Err("Descendant hitboxes were not explicitly requested".into());
        }
        if window_id != 0x3008 {
            return Err("Descendant hitbox full Window key layout unsupported".into());
        }
        let frame = frames::locate(scan, draw, dispatcher, dismiss)?;
        let child = children::locate(scan, container, frame)?;
        if child.tree.node_stride != 128
            || child.tree.mapping_stride != 40
            || child.tree.mouse_stride != 16
            || child.tree.replay_source_ranges_bytes != 160
        {
            return Err("Descendant hitbox native tree layout unsupported".into());
        }
        if child.replay.stack_arguments != 1
            || child.unsupported_stack_arguments != 0
            || child.deferred.stack_arguments != 2
        {
            return Err("Descendant hitbox scoped native argument layout unsupported".into());
        }
        // Checked relocation must accept each actual prologue before any runtime mutation.
        for (entry, prefix, length) in [
            (child.typed_prepaint, children::TYPED_PREFIX, 19),
            (child.replay.entry, children::REPLAY_PREFIX, 19),
        ] {
            scan.validate_entry_unwind_plan(entry, Pattern::new(prefix), length)
                .map_err(|_| "Descendant hitbox checked entry continuation/unwind unsupported")?;
        }
        Ok(Prepared {
            frame,
            child,
            window_id,
        })
    }

    /// Startup only, with all host execution suspended and the DLL process-pinned.
    /// Checked-code-write errors retain trampoline registrations; the existing startup fatal
    /// rollback policy prevents resumption if an incomplete patch could execute a zero original.
    pub(crate) unsafe fn attach_prepared(
        image: &Image<'static>,
        prepared: Prepared,
    ) -> Result<(), String> {
        use std::sync::atomic::Ordering::Release;
        if CONFIG.get().is_some() || !crate::chat_container::requested() {
            return Err("Descendant hitbox attachment unavailable or already attempted".into());
        }
        let c = prepared.child;
        for site in [c.tree.node_create_call]
            .into_iter()
            .chain(c.tree.replay_node_calls)
        {
            let call = image
                .read(site, 5)
                .ok_or("Descendant tree node call unavailable")?;
            if call[0] != 0xe8
                || phoenix_hook::x86::call_target(image, call, site)
                    != Some((5, c.tree.node_create_target))
            {
                return Err("Descendant tree node target changed".into());
            }
        }
        // Validate the *live* shared FF15 guard slot, not the immutable loader placeholder.
        for site in c.unsupported_callbacks.map(|s| s.call) {
            let bytes = image
                .read(site, 6)
                .ok_or("Descendant hitbox call bytes unavailable")?;
            if bytes[..2] != [0xff, 0x15] {
                return Err("Descendant hitbox CFG call encoding changed".into());
            }
            let displacement =
                i32::from_le_bytes(bytes[2..6].try_into().map_err(|_| "CFG displacement")?);
            let slot = site
                .checked_add(6)
                .and_then(|at| at.checked_add_signed(displacement as isize));
            if slot != Some(c.cfg_slot) {
                return Err("Descendant hitbox CFG calls no longer share one guard".into());
            }
        }
        let deferred_call = image
            .read(c.deferred.invalidation_call, 5)
            .ok_or("Descendant hitbox deferred prologue call unavailable")?;
        if deferred_call[0] != 0xe8
            || phoenix_hook::x86::call_target(image, deferred_call, c.deferred.invalidation_call)
                != Some((5, c.deferred.invalidation_target))
        {
            return Err("Descendant hitbox deferred prologue target changed".into());
        }
        let publisher_call = image
            .read(c.publisher_call, 5)
            .ok_or("Descendant hitbox publisher call unavailable")?;
        if publisher_call[0] != 0xe8
            || phoenix_hook::x86::call_target(image, publisher_call, c.publisher_call)
                != Some((5, c.publisher))
        {
            return Err("Descendant hitbox publisher call target changed".into());
        }
        for site in c.deferred.direct_calls {
            let call = image
                .read(site, 5)
                .ok_or("Descendant hitbox scoped deferred call unavailable")?;
            if call[0] != 0xe8
                || phoenix_hook::x86::call_target(image, call, site) != Some((5, c.deferred.entry))
            {
                return Err("Descendant hitbox scoped deferred target changed".into());
            }
        }
        let live_cfg = unsafe { word(c.cfg_slot, 0) }
            .filter(|p| *p != 0)
            .ok_or("Descendant hitbox live CFG dispatcher unavailable")?;
        // A live loader guard can be executable outside any PE section.
        if !crate::native_code::executable_pointer(live_cfg) {
            return Err("Descendant hitbox live CFG guard is not executable".into());
        }
        CONFIG
            .set(prepared)
            .map_err(|_| "Descendant hitbox configuration already installed")?;
        // Entry bridges cannot run until startup resumes. Publish every original before the
        // first call-site patch; call islands preserve the original CFG dispatcher semantics.
        let prepaint = unsafe {
            image.hook_entry_unwind_checked(
                c.typed_prepaint,
                Pattern::new(children::TYPED_PREFIX),
                19,
                bridge::embercord_hitbox_div_bridge as *const () as usize,
            )
        }
        .map_err(|_| "Descendant hitbox typed entry attachment failed")?;
        bridge::ORIGINAL_PREPAINT.store(prepaint, Release);
        let replay = unsafe {
            image.hook_entry_unwind_checked(
                c.replay.entry,
                Pattern::new(children::REPLAY_PREFIX),
                19,
                bridge::embercord_hitbox_replay_bridge as *const () as usize,
            )
        }
        .map_err(|_| "Descendant hitbox replay entry attachment failed")?;
        bridge::ORIGINAL_REPLAY.store(replay, Release);
        // The native mandatory stack-probe call precedes all deferred enqueue work. Keeping
        // its call/return inside the native prologue preserves the original unwind contract.
        bridge::ORIGINAL_DEFER.store(c.deferred.invalidation_target, Release);
        bridge::ORIGINAL_DEFER_CALL.store(c.deferred.entry, Release);
        bridge::ORIGINAL_CHILD_CFG.store(live_cfg, Release);
        bridge::ORIGINAL_PUBLISHER.store(c.publisher, Release);
        bridge::ORIGINAL_NODE_CREATE.store(c.tree.node_create_target, Release);
        for (site, detour) in [(
            c.tree.node_create_call,
            bridge::embercord_hitbox_node_bridge as *const () as usize,
        )]
        .into_iter()
        .chain(c.tree.replay_node_calls.map(|site| {
            (
                site,
                bridge::embercord_hitbox_replay_node_bridge as *const () as usize,
            )
        })) {
            let original = unsafe { image.hook_call(site, &[], detour) }
                .map_err(|_| "Descendant tree node hook failed")?;
            if original != c.tree.node_create_target {
                return Err("Descendant tree node forwarding target changed".into());
            }
        }
        let original = unsafe {
            image.hook_call(
                c.deferred.invalidation_call,
                &[],
                bridge::embercord_hitbox_defer_bridge as *const () as usize,
            )
        }
        .map_err(|_| "Descendant hitbox deferred prologue call attachment failed")?;
        if original != c.deferred.invalidation_target {
            return Err("Descendant hitbox deferred probe target changed".into());
        }
        for site in c.deferred.direct_calls {
            let original = unsafe {
                image.hook_call(
                    site,
                    &[],
                    bridge::embercord_hitbox_defer_call_bridge as *const () as usize,
                )
            }
            .map_err(|error| {
                format!("Descendant hitbox scoped deferred call attachment failed: {error}")
            })?;
            if original != c.deferred.entry {
                return Err(
                    "Descendant hitbox scoped deferred target changed during attachment".into(),
                );
            }
        }
        let original = unsafe {
            image.hook_call(
                c.publisher_call,
                &[],
                bridge::embercord_hitbox_publisher_bridge as *const () as usize,
            )
        }
        .map_err(|_| "Descendant hitbox publisher call attachment failed")?;
        if original != c.publisher {
            return Err("Descendant hitbox publisher target changed".into());
        }
        for site in c.unsupported_callbacks {
            let original = unsafe {
                image.hook_indirect_call_checked(
                    site.call,
                    c.cfg_slot,
                    live_cfg,
                    &[],
                    bridge::embercord_hitbox_unsupported_bridge as *const () as usize,
                )
            }
            .map_err(|error| {
                format!("Descendant hitbox unsupported callback attachment failed: {error}")
            })?;
            if original != live_cfg {
                return Err("Descendant hitbox unsupported-call guard changed".into());
            }
        }
        READY.store(true, Release);
        Ok(())
    }

    pub(crate) unsafe fn begin_draw(window: *mut c_void, app: *mut c_void) {
        let _ = contained(|| {
            let depth = DEPTH.try_with(Cell::get).unwrap_or(u32::MAX);
            let _ = DEPTH.try_with(|s| s.set(depth.saturating_add(1)));
            revoke_authority();
            if depth != 0 {
                abandon();
                return;
            }
            let _ = EVIDENCE.try_with(|s| s.set(0));
            let _ = FIRST_REFUSAL.try_with(|s| s.set(0));
            let _ = BARRIER_REASON.try_with(|s| s.set(0));
            let _ = SOURCE.try_with(|s| s.set(None));
            if !available() || window.is_null() || app.is_null() {
                abandon();
                return;
            }
            let Some(config) = CONFIG.get() else {
                abandon();
                return;
            };
            let Some(key) = (unsafe { word(window as usize, config.window_id) }) else {
                abandon();
                return;
            };
            let Some(sequence) = (unsafe { word(window as usize, config.frame.draw_sequence) })
            else {
                abandon();
                return;
            };
            let serial = SERIAL.load(Ordering::Acquire);
            let prior = COMPLETED.try_with(Cell::get).ok().flatten().filter(|c| {
                c.key == key as u64 && c.sequence == sequence as u64 && c.serial == serial
            });
            let invalidations = INVALIDATIONS.try_with(Cell::get).unwrap_or(u64::MAX);
            if !initialize_storage()
                || INVALIDATIONS.try_with(Cell::get).ok() != Some(invalidations)
                || EXHAUSTED.load(Ordering::Acquire)
                || sequence == usize::MAX
                || key == 0
                || PUB_DEPTH.try_with(Cell::get).unwrap_or(1) != 0
                || REPLAY_DEPTH.try_with(Cell::get).unwrap_or(1) != 0
            {
                abandon();
                return;
            }
            let Some(epoch) = next(&EPOCH) else {
                abandon();
                return;
            };
            let buffer = prior.map_or_else(
                || 1 - LAST_BUFFER.try_with(Cell::get).unwrap_or(0),
                |c| 1 - c.buffer,
            );
            if buffer > 1 {
                abandon();
                return;
            }
            let identity = Identity {
                window: window as usize,
                app: app as usize,
                key: key as u64,
                sequence: sequence as u64,
                epoch,
                serial,
                buffer,
                depth: 0,
            };
            set_frame(Frame {
                identity,
                context: None,
                known: 0,
                indexed_length: 0,
            });
            let _ = SOURCE.try_with(|s| s.set(prior));
            let _ = POISON.try_with(|s| s.set(false));
            let _ = POISON_ORIGIN.try_with(|s| s.set(0));
            evidence(1 | if prior.is_some() { 1024 } else { 0 });
        });
    }
    unsafe fn authority_for(
        frame: Completed,
        window: usize,
        hits: Vector,
        nodes: Vector,
        config: &Prepared,
    ) -> Result<Seal, RootFailure> {
        if !frame.authority_ok {
            return Err(RootFailure::DisabledAuthority);
        }
        let (marker, root_id) = unsafe { painted_root(window, config) }
            .map_err(|_| RootFailure::MalformedWrapper)?
            .ok_or(RootFailure::NoPrivateRoot)?;
        evidence(2);
        let ordinal = unsafe { unique_ordinal(hits, root_id) }
            .ok_or(RootFailure::MissingOrDuplicateHitbox)?;
        let root_node = fact(frame, ordinal, root_id).ok_or(RootFailure::UnknownRootFact)?;
        if root_node >= nodes.length {
            return Err(RootFailure::RootNodeOutOfBounds);
        }
        Ok(Seal {
            marker,
            root_id,
            root_node,
            root_ordinal: ordinal,
            frame,
        })
    }
    pub(crate) unsafe fn end_draw(window: *mut c_void, app: *mut c_void) {
        let _ = contained(|| {
            let completed = (|| {
                let mut frame = active()?;
                let identity = frame.identity;
                let config = CONFIG.get()?;
                if identity.window != window as usize
                    || identity.app != app as usize
                    || identity.depth != 0
                    || frame.context.is_some()
                    || barrier_blocked()
                    || PUB_DEPTH.try_with(Cell::get).ok()? != 0
                    || REPLAY_DEPTH.try_with(Cell::get).ok()? != 0
                {
                    return None;
                }
                let sequence = identity.sequence.checked_add(1)?;
                if unsafe { word(identity.window, config.window_id) }? as u64 != identity.key
                    || unsafe { word(identity.window, config.frame.draw_sequence) }? as u64
                        != sequence
                {
                    return None;
                }
                let hits = unsafe { rendered_hits(identity.window, config) }?;
                let nodes = unsafe { tree_nodes(identity.window, true, config) }?;
                index_tail(&mut frame, hits.length, |ordinal| {
                    Some(unsafe { word(hits.base, ordinal.checked_mul(48)?) }? as u64)
                })?;
                let mut known = 0usize;
                let mut authority_ok = true;
                for ordinal in 0..hits.length {
                    let id = unsafe { word(hits.base, ordinal.checked_mul(48)?) }? as u64;
                    let candidate =
                        with_storage(|storage| storage.facts[identity.buffer][ordinal].get())?;
                    if candidate.tag == identity.epoch {
                        if candidate.id != id || candidate.node >= nodes.length {
                            return None;
                        }
                        known = known.checked_add(1)?;
                    }
                    if with_storage(|storage| known_ordinal(storage, identity.epoch, id))?
                        .is_some_and(|expected| expected != ordinal)
                    {
                        authority_ok = false;
                    }
                }
                if known != frame.known {
                    return None;
                }
                let completed = Completed {
                    key: identity.key,
                    sequence,
                    epoch: identity.epoch,
                    serial: identity.serial,
                    buffer: identity.buffer,
                    length: hits.length,
                    known,
                    authority_ok,
                };
                // Missing/malformed root authority does not erase independently completed facts.
                let authority =
                    unsafe { authority_for(completed, identity.window, hits, nodes, config) }.ok();
                let current = active()?;
                if current.identity != identity
                    || current.known != known
                    || current.context.is_some()
                    || !clean()
                    || SERIAL.load(Ordering::Acquire) != identity.serial
                    || unsafe { word(identity.window, config.window_id) }? as u64 != identity.key
                    || unsafe { word(identity.window, config.frame.draw_sequence) }? as u64
                        != sequence
                    || unsafe { rendered_hits(identity.window, config) }? != hits
                    || unsafe { tree_nodes(identity.window, true, config) }? != nodes
                {
                    return None;
                }
                Some((completed, authority))
            })();
            if let Some((frame, authority)) = completed {
                let _ = COMPLETED.try_with(|s| s.set(Some(frame)));
                let _ = LAST_BUFFER.try_with(|s| s.set(frame.buffer));
                let _ = FRAME.try_with(|s| s.set(None));
                let _ = SOURCE.try_with(|s| s.set(None));
                let _ = AUTHORITY.try_with(|s| s.set(authority));
                let _ = AUTHORITY_GENERATION
                    .try_with(|s| s.set(authority.map_or(0, |a| a.marker.generation)));
                evidence(262144 | if authority.is_some() { 16 } else { 0 });
            } else {
                abandon();
            }
            let _ = LAST_EVIDENCE.try_with(|s| s.set(EVIDENCE.try_with(Cell::get).unwrap_or(0)));
            let _ =
                LAST_REFUSAL.try_with(|s| s.set(FIRST_REFUSAL.try_with(Cell::get).unwrap_or(0)));
            let _ = LAST_BARRIER_REASON
                .try_with(|s| s.set(BARRIER_REASON.try_with(Cell::get).unwrap_or(0)));
        });
        let _ = DEPTH.try_with(|s| s.set(s.get().saturating_sub(1)));
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn embercord_hitbox_div_enter(
        receiver: *mut c_void,
        window: *mut c_void,
        app: *mut c_void,
    ) -> u64 {
        contained(|| {
            let Some(mut frame) = active() else {
                return 0;
            };
            let Some(domain) = collector_domain(frame.identity) else {
                return 0;
            };
            if frame
                .context
                .is_some_and(|previous| !context_in_domain(previous, Some(domain)))
            {
                abandon();
                return 0;
            }
            let Some(config) = CONFIG.get() else {
                abandon();
                return 0;
            };
            if receiver.is_null()
                || !unsafe { identity_current(frame.identity, window as usize, app as usize) }
                || frame.identity.depth >= SCOPES
            {
                abandon();
                return 0;
            }
            let Some(interactivity) =
                (unsafe { word(receiver as usize, config.child.interactivity) })
                    .filter(|i| *i != 0)
            else {
                abandon();
                return 0;
            };
            let Some(cookie) = next(&COOKIE) else {
                abandon();
                return 0;
            };
            let scope = DivScope {
                cookie,
                identity: Some(frame.identity),
                previous: frame.context,
                domain: Some(domain),
            };
            if with_storage(|storage| storage.divs[frame.identity.depth].set(scope)).is_none() {
                abandon();
                return 0;
            }
            frame.identity.depth += 1;
            frame.context = Some(Context {
                cookie,
                receiver: receiver as usize,
                interactivity,
                node: None,
                published: false,
                domain,
            });
            set_frame(frame);
            evidence(4);
            cookie
        })
        .unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    extern "C" fn embercord_hitbox_div_exit(cookie: u64) {
        let _ = contained(|| {
            if cookie == 0 || !clean() {
                return;
            }
            let Some(mut frame) = active() else {
                return;
            };
            let Some(index) = frame.identity.depth.checked_sub(1) else {
                abandon();
                return;
            };
            let Some(scope) =
                with_storage(|storage| storage.divs.get(index).map(Cell::get)).flatten()
            else {
                abandon();
                return;
            };
            let mut before = frame.identity;
            before.depth = index;
            let domain = collector_domain(frame.identity);
            if scope.cookie != cookie
                || scope.identity != Some(before)
                || scope.domain.is_none()
                || scope.domain != domain
                || frame
                    .context
                    .is_none_or(|c| c.cookie != cookie || !context_in_domain(c, domain))
                || scope
                    .previous
                    .is_some_and(|c| !context_in_domain(c, domain))
                || PUB_DEPTH.try_with(Cell::get).unwrap_or(1) != 0
                || !unsafe {
                    identity_current(frame.identity, frame.identity.window, frame.identity.app)
                }
            {
                abandon();
                return;
            }
            let Some(config) = CONFIG.get() else {
                abandon();
                return;
            };
            let Some(context) = frame.context else {
                abandon();
                return;
            };
            match unsafe { returned_pair(context, frame.identity.window, config) } {
                Ok(Some((id, node))) => {
                    let ordinal = unsafe { returned_ordinal(&mut frame, id, config) };
                    if ordinal.is_none_or(|ordinal| !record_fact(&mut frame, ordinal, id, node)) {
                        abandon();
                        return;
                    }
                }
                Ok(None) => {}
                Err(()) => {
                    abandon();
                    return;
                }
            }
            if active().is_none_or(|current| current.identity != frame.identity)
                || !unsafe {
                    identity_current(frame.identity, frame.identity.window, frame.identity.app)
                }
            {
                abandon();
                return;
            }
            let _ = with_storage(|storage| storage.divs[index].set(DivScope::EMPTY));
            frame.identity.depth = index;
            frame.context = scope.previous;
            set_frame(frame);
        });
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn embercord_hitbox_node_created(tree: *mut c_void, node: usize) {
        let _ = contained(|| {
            let Some(mut frame) = active() else {
                return;
            };
            let Some(mut context) = frame.context else {
                return;
            };
            if !context_in_domain(context, collector_domain(frame.identity)) {
                abandon();
                return;
            }
            let Some(config) = CONFIG.get() else {
                abandon();
                return;
            };
            if context.node.is_some()
                || tree as usize
                    != frame
                        .identity
                        .window
                        .checked_add(config.child.tree.pending_tree)
                        .unwrap_or(0)
                || !unsafe {
                    identity_current(frame.identity, frame.identity.window, frame.identity.app)
                }
                || unsafe { tree_top(frame.identity.window, config) } != Some(node)
                || unsafe { tree_nodes(frame.identity.window, false, config) }
                    .and_then(|v| v.length.checked_sub(1))
                    != Some(node)
            {
                abandon();
                return;
            }
            context.node = Some(node);
            frame.context = Some(context);
            set_frame(frame);
        });
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn embercord_hitbox_publisher_enter(
        out: *const c_void,
        window: *mut c_void,
        interactivity: usize,
    ) -> u64 {
        contained(|| {
            let Some(frame) = active() else {
                return 0;
            };
            let Some(context) = frame.context else {
                return 0;
            };
            let domain = collector_domain(frame.identity);
            if !context_in_domain(context, domain) {
                abandon();
                return 0;
            }
            if PUB_DEPTH.try_with(Cell::get).unwrap_or(1) != 0 {
                abandon();
                return 0;
            }
            // An untyped native Div may reach this shared publisher while a typed caller is
            // still on the stack. Its different I is unknown, never an inherited association.
            if context.interactivity != interactivity {
                return 0;
            }
            let Some(node) = context.node else {
                return 0;
            };
            let Some(config) = CONFIG.get() else {
                abandon();
                return 0;
            };
            let depth = PUB_DEPTH.try_with(Cell::get).unwrap_or(PUBLICATIONS);
            if depth != 0
                || out.is_null()
                || context.published
                || !unsafe { identity_current(frame.identity, window as usize, frame.identity.app) }
                || unsafe { tree_top(window as usize, config) } != Some(node)
            {
                abandon();
                return 0;
            }
            let Some(before) =
                (unsafe { pending_hits(window as usize, config) }).filter(|v| v.length < HITS)
            else {
                abandon();
                return 0;
            };
            let Some(cookie) = next(&COOKIE) else {
                abandon();
                return 0;
            };
            let receipt = Publication {
                cookie,
                identity: Some(frame.identity),
                context: Some(context),
                out: out as usize,
                window: window as usize,
                interactivity,
                before,
                domain,
            };
            if with_storage(|storage| storage.publications[depth].set(receipt)).is_none() {
                abandon();
                return 0;
            }
            let _ = PUB_DEPTH.try_with(|s| s.set(depth + 1));
            cookie
        })
        .unwrap_or(0)
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn embercord_hitbox_published(
        cookie: u64,
        out: *const c_void,
        window: *mut c_void,
        interactivity: usize,
    ) {
        let _ = contained(|| {
            if cookie == 0 {
                return;
            }
            let depth = PUB_DEPTH.try_with(Cell::get).unwrap_or(0);
            let Some(index) = depth.checked_sub(1).filter(|i| *i < PUBLICATIONS) else {
                abandon();
                return;
            };
            let Some(receipt) = with_storage(|storage| storage.publications[index].get()) else {
                abandon();
                return;
            };
            let Some(mut frame) = active() else {
                return;
            };
            let Some(mut context) = frame.context else {
                abandon();
                return;
            };
            let Some(config) = CONFIG.get() else {
                abandon();
                return;
            };
            let matches = receipt.context.is_some_and(|old| {
                old.cookie == context.cookie
                    && old.receiver == context.receiver
                    && old.interactivity == context.interactivity
                    && old.node == context.node
                    && old.domain == context.domain
                    && !old.published
                    && !context.published
            });
            let domain = collector_domain(frame.identity);
            if receipt.cookie != cookie
                || receipt.identity != Some(frame.identity)
                || receipt.domain.is_none()
                || receipt.domain != domain
                || !context_in_domain(context, domain)
                || !matches
                || receipt.out != out as usize
                || receipt.window != window as usize
                || receipt.interactivity != interactivity
                || !unsafe { identity_current(frame.identity, window as usize, frame.identity.app) }
            {
                abandon();
                return;
            }
            let Some(node) = context.node else {
                abandon();
                return;
            };
            let Some(after) = (unsafe { pending_hits(window as usize, config) }) else {
                abandon();
                return;
            };
            let Some(id) = (unsafe { word(out as usize, 0) }) else {
                abandon();
                return;
            };
            if after.length != receipt.before.length.checked_add(1).unwrap_or(usize::MAX)
                || unsafe {
                    word(
                        after.base,
                        receipt.before.length.checked_mul(48).unwrap_or(usize::MAX),
                    )
                } != Some(id)
                || unsafe { tree_top(window as usize, config) } != Some(node)
                || !record_fact(&mut frame, receipt.before.length, id as u64, node)
            {
                abandon();
                return;
            }
            let _ = with_storage(|storage| storage.publications[index].set(Publication::EMPTY));
            let _ = PUB_DEPTH.try_with(|s| s.set(index));
            context.published = true;
            frame.context = Some(context);
            set_frame(frame);
            evidence(8);
        });
    }

    unsafe fn replay_ranges(at: usize, t: children::TreeMetadata) -> Option<Ranges> {
        Some(Ranges {
            hit_start: unsafe { word(at, t.replay_hitbox_start) }?,
            hit_end: unsafe { word(at, t.replay_hitbox_end) }?,
            node_start: unsafe { word(at, t.replay_node_start) }?,
            node_end: unsafe { word(at, t.replay_node_end) }?,
            deferred_start: unsafe { word(at, t.replay_deferred_start) }?,
            deferred_end: unsafe { word(at, t.replay_deferred_end) }?,
        })
    }
    fn translated_node(
        old: usize,
        old_start: usize,
        old_end: usize,
        new_start: usize,
        new_end: usize,
    ) -> Option<usize> {
        if old < old_start
            || old >= old_end
            || old_end.checked_sub(old_start)? != new_end.checked_sub(new_start)?
        {
            return None;
        }
        let result = new_start.checked_add(old.checked_sub(old_start)?)?;
        (result < new_end).then_some(result)
    }
    fn observed_step(
        receipt: Replay,
        old: usize,
        new: usize,
        top: usize,
        length: usize,
    ) -> Option<(usize, usize)> {
        if old != receipt.next_old
            || old >= receipt.source.node_end
            || old >= NODES
            || new >= NODES
            || new != receipt.pending_nodes.length.checked_add(receipt.seen)?
            || top != new
            || length != new.checked_add(1)?
        {
            return None;
        }
        Some((old.checked_add(1)?, receipt.seen.checked_add(1)?))
    }
    fn replay_candidate_node(
        candidate: Fact,
        source_tag: u64,
        id: u64,
        nodes: usize,
        start: usize,
        end: usize,
    ) -> Option<Option<usize>> {
        if candidate.tag != source_tag {
            return Some(None);
        }
        if candidate.id != id || candidate.node >= nodes {
            return None;
        }
        // A known source hitbox need not belong to this unit's node interval. Its destination
        // is unknown, rather than evidence that other independent facts became invalid.
        Some((candidate.node >= start && candidate.node < end).then_some(candidate.node))
    }
    unsafe fn prepare_replay(
        mut receipt: Replay,
        frame: Frame,
        config: &Prepared,
    ) -> Option<Replay> {
        let source_frame = SOURCE.try_with(Cell::get).ok().flatten()?;
        let identity = frame.identity;
        if source_frame.epoch >= identity.epoch
            || source_frame.key != identity.key
            || source_frame.sequence != identity.sequence
            || source_frame.serial != identity.serial
            || source_frame.buffer == identity.buffer
            || !unsafe { identity_current(identity, receipt.window, identity.app) }
        {
            return None;
        }
        let t = config.child.tree;
        let source = unsafe { replay_ranges(receipt.ranges, t) }?;
        let hits = unsafe { rendered_hits(identity.window, config) }?;
        let nodes = unsafe { tree_nodes(identity.window, true, config) }?;
        if hits.length != source_frame.length
            || source.hit_start > source.hit_end
            || source.hit_end > hits.length
            || source.node_start > source.node_end
            || source.node_end > nodes.length
            || source.deferred_start > source.deferred_end
        {
            return None;
        }
        let mut known = 0usize;
        for ordinal in source.hit_start..source.hit_end {
            let id = unsafe { word(hits.base, ordinal.checked_mul(48)?) }? as u64;
            let candidate =
                with_storage(|storage| storage.facts[source_frame.buffer][ordinal].get())?;
            if replay_candidate_node(
                candidate,
                source_frame.epoch,
                id,
                nodes.length,
                source.node_start,
                source.node_end,
            )?
            .is_some()
            {
                known = known.checked_add(1)?;
            }
        }
        if known == 0 || source.deferred_start != source.deferred_end {
            evidence(32768);
            return Some(receipt);
        }
        evidence(4096);
        for index in 0..20 {
            let value = unsafe { word(receipt.ranges, index * 8) }?;
            with_storage(|storage| storage.source_words[index].set(value))?;
        }
        receipt.identity = Some(identity);
        receipt.source_frame = Some(source_frame);
        receipt.source = source;
        receipt.source_hits = hits;
        receipt.source_nodes = nodes;
        receipt.pending_hits = unsafe { pending_hits(identity.window, config) }?;
        receipt.pending_nodes = unsafe { tree_nodes(identity.window, false, config) }?;
        receipt.mapping_before = unsafe {
            vector(
                receipt.mappings,
                t.mapping_capacity,
                t.mapping_base,
                t.mapping_length,
                t.mapping_stride,
                MAPPINGS,
            )
        }?;
        if receipt
            .pending_hits
            .length
            .checked_add(source.hit_end.checked_sub(source.hit_start)?)?
            > HITS
            || receipt
                .pending_nodes
                .length
                .checked_add(source.node_end.checked_sub(source.node_start)?)?
                > NODES
        {
            return None;
        }
        receipt.next_old = source.node_start;
        receipt.known = known;
        receipt.known_before = frame.known;
        receipt.valid = true;
        receipt.relevant = true;
        Some(receipt)
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn embercord_hitbox_replay_enter(
        out: *mut c_void,
        window: *mut c_void,
        ranges: *const c_void,
        storage: *mut c_void,
        mappings: *mut c_void,
    ) -> u64 {
        contained(|| {
            let cookie = enter_barrier(128);
            if cookie == 0 {
                return 0;
            }
            let depth = REPLAY_DEPTH.try_with(Cell::get).unwrap_or(BARRIERS);
            let Some(next_depth) = depth.checked_add(1).filter(|d| *d <= BARRIERS) else {
                break_barrier();
                return cookie;
            };
            let _ = REPLAY_DEPTH.try_with(|s| s.set(next_depth));
            if depth != 0 {
                abandon();
                return cookie;
            }
            let inert = Replay::inert(
                cookie,
                out as usize,
                window as usize,
                ranges as usize,
                storage as usize,
                mappings as usize,
            );
            let _ = REPLAY.try_with(|s| s.set(Some(inert)));
            let Some(frame) = active() else {
                evidence(131072);
                return cookie;
            };
            if SOURCE.try_with(Cell::get).ok().flatten().is_none() {
                evidence(65536);
                return cookie;
            }
            evidence(2048);
            if PUB_DEPTH.try_with(Cell::get).unwrap_or(1) != 0 {
                abandon();
                return cookie;
            }
            let Some(config) = CONFIG.get() else {
                abandon();
                return cookie;
            };
            match unsafe { prepare_replay(inert, frame, config) } {
                Some(receipt) => {
                    let _ = REPLAY.try_with(|s| s.set(Some(receipt)));
                }
                None => abandon(),
            }
            cookie
        })
        .unwrap_or_else(|| {
            break_barrier();
            0
        })
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn embercord_hitbox_replay_node_created(
        tree: *mut c_void,
        old: usize,
        new: usize,
    ) {
        let _ = contained(|| {
            let Some(mut receipt) = REPLAY
                .try_with(Cell::get)
                .ok()
                .flatten()
                .filter(|r| r.valid && r.relevant)
            else {
                return;
            };
            let Some(frame) = active() else {
                return;
            };
            let Some(config) = CONFIG.get() else {
                abandon();
                return;
            };
            if REPLAY_DEPTH.try_with(Cell::get).ok() != Some(1)
                || barrier_top() != Some(receipt.cookie)
                || receipt.identity != Some(frame.identity)
                || frame.context.is_some()
                || frame.known != receipt.known_before
                || tree as usize
                    != frame
                        .identity
                        .window
                        .checked_add(config.child.tree.pending_tree)
                        .unwrap_or(0)
                || !unsafe { identity_current(frame.identity, receipt.window, frame.identity.app) }
            {
                abandon();
                return;
            }
            let position = unsafe { tree_top(frame.identity.window, config) }.and_then(|top| {
                let length = unsafe { tree_nodes(frame.identity.window, false, config) }?.length;
                observed_step(receipt, old, new, top, length)
            });
            let Some((next_old, seen)) = position else {
                abandon();
                return;
            };
            let assigned = with_storage(|storage| {
                if storage.events[old].get().cookie == receipt.cookie {
                    return false;
                }
                storage.events[old].set(NodeEvent {
                    cookie: receipt.cookie,
                    new_node: new,
                });
                true
            })
            .unwrap_or(false);
            if !assigned {
                abandon();
                return;
            }
            receipt.next_old = next_old;
            receipt.seen = seen;
            let _ = REPLAY.try_with(|s| s.set(Some(receipt)));
        });
    }
    unsafe fn commit_replay(receipt: Replay, config: &Prepared) -> Option<()> {
        let mut frame = active()?;
        let identity = frame.identity;
        let source_frame = receipt.source_frame?;
        let t = config.child.tree;
        if !receipt.valid
            || !receipt.relevant
            || receipt.identity != Some(identity)
            || frame.context.is_some()
            || frame.known != receipt.known_before
            || SOURCE.try_with(Cell::get).ok().flatten()? != source_frame
            || source_frame.key != identity.key
            || source_frame.sequence != identity.sequence
            || source_frame.serial != identity.serial
            || receipt.next_old != receipt.source.node_end
            || receipt.seen
                != receipt
                    .source
                    .node_end
                    .checked_sub(receipt.source.node_start)?
            || !unsafe { identity_current(identity, receipt.window, identity.app) }
        {
            return None;
        }
        for index in 0..20 {
            let expected = with_storage(|storage| storage.source_words[index].get())?;
            if unsafe { word(receipt.ranges, index * 8) }? != expected
                || unsafe {
                    word(
                        receipt.out,
                        t.replay_output_source_ranges.checked_add(index * 8)?,
                    )
                }? != expected
            {
                return None;
            }
        }
        if unsafe { replay_ranges(receipt.ranges, t) }? != receipt.source
            || unsafe { word(receipt.out, t.replay_output_hitbox_start) }?
                != receipt.pending_hits.length
            || unsafe { word(receipt.out, t.replay_output_node_start) }?
                != receipt.pending_nodes.length
        {
            return None;
        }
        let source_hits = unsafe { rendered_hits(identity.window, config) }?;
        if source_hits != receipt.source_hits
            || unsafe { tree_nodes(identity.window, true, config) }? != receipt.source_nodes
        {
            return None;
        }
        let hits = unsafe { pending_hits(identity.window, config) }?;
        let nodes = unsafe { tree_nodes(identity.window, false, config) }?;
        let mappings = unsafe {
            vector(
                receipt.mappings,
                t.mapping_capacity,
                t.mapping_base,
                t.mapping_length,
                t.mapping_stride,
                MAPPINGS,
            )
        }?;
        let hit_count = receipt
            .source
            .hit_end
            .checked_sub(receipt.source.hit_start)?;
        let node_count = receipt
            .source
            .node_end
            .checked_sub(receipt.source.node_start)?;
        if hits.length.checked_sub(receipt.pending_hits.length)? != hit_count
            || nodes.length.checked_sub(receipt.pending_nodes.length)? != node_count
            || mappings.length != receipt.mapping_before.length.checked_add(1)?
        {
            return None;
        }
        let mapping = mappings.base.checked_add(
            receipt
                .mapping_before
                .length
                .checked_mul(t.mapping_stride)?,
        )?;
        let old_start = unsafe { word(mapping, t.mapping_old_start) }?;
        let old_end = unsafe { word(mapping, t.mapping_old_end) }?;
        let new_start = unsafe { word(mapping, t.mapping_new_start) }?;
        let new_end = unsafe { word(mapping, t.mapping_new_end) }?;
        if old_start != receipt.source.node_start
            || old_end != receipt.source.node_end
            || new_start != receipt.pending_nodes.length
            || new_end != nodes.length
            || unsafe { byte(mapping, t.mapping_flag) }? > 1
        {
            return None;
        }
        let mut imported = 0usize;
        for offset in 0..hit_count {
            let source_ordinal = receipt.source.hit_start.checked_add(offset)?;
            let destination = receipt.pending_hits.length.checked_add(offset)?;
            let id = unsafe { word(source_hits.base, source_ordinal.checked_mul(48)?) }? as u64;
            if unsafe { word(hits.base, destination.checked_mul(48)?) }? as u64 != id {
                return None;
            }
            let candidate =
                with_storage(|storage| storage.facts[source_frame.buffer][source_ordinal].get())?;
            let Some(old_node) = replay_candidate_node(
                candidate,
                source_frame.epoch,
                id,
                receipt.source_nodes.length,
                old_start,
                old_end,
            )?
            else {
                // Never copy a source tag into an unknown destination. Reusing an already
                // known CURRENT ordinal would instead be an integrity failure.
                let cleared = with_storage(|storage| {
                    let slot = &storage.facts[identity.buffer][destination];
                    if slot.get().tag == identity.epoch {
                        return false;
                    }
                    slot.set(Fact::default());
                    true
                })?;
                if !cleared {
                    return None;
                }
                continue;
            };
            let observed = with_storage(|storage| storage.events[old_node].get())?;
            if observed.cookie != receipt.cookie
                || observed.new_node >= nodes.length
                || translated_node(old_node, old_start, old_end, new_start, new_end)?
                    != observed.new_node
            {
                return None;
            }
            if !record_fact(&mut frame, destination, id, observed.new_node) {
                return None;
            }
            imported = imported.checked_add(1)?;
        }
        if imported != receipt.known
            || !clean()
            || !unsafe { identity_current(identity, receipt.window, identity.app) }
        {
            return None;
        }
        set_frame(frame);
        evidence(8192);
        Some(())
    }
    fn replay_cleanup(cookie: u64) {
        let depth = REPLAY_DEPTH.try_with(Cell::get).unwrap_or(0);
        if depth == 0 || barrier_top() != Some(cookie) {
            break_barrier();
            return;
        }
        if depth == 1 {
            if !REPLAY
                .try_with(Cell::get)
                .ok()
                .flatten()
                .is_some_and(|r| r.cookie == cookie)
            {
                break_barrier();
                return;
            }
            let _ = REPLAY.try_with(|s| s.set(None));
        }
        let _ = REPLAY_DEPTH.try_with(|s| s.set(depth - 1));
        exit_barrier(cookie, true);
    }
    #[unsafe(no_mangle)]
    unsafe extern "C" fn embercord_hitbox_replay_exit(
        cookie: u64,
        out: *mut c_void,
        window: *mut c_void,
        mappings: *mut c_void,
    ) {
        if contained(|| {
            if REPLAY_DEPTH.try_with(Cell::get).unwrap_or(0) == 1 {
                if let Some(receipt) = REPLAY
                    .try_with(Cell::get)
                    .ok()
                    .flatten()
                    .filter(|r| r.cookie == cookie)
                {
                    if receipt.out != out as usize
                        || receipt.window != window as usize
                        || receipt.mappings != mappings as usize
                    {
                        abandon();
                    } else if receipt.valid
                        && receipt.relevant
                        && CONFIG
                            .get()
                            .and_then(|config| unsafe { commit_replay(receipt, config) })
                            .is_none()
                    {
                        abandon();
                    }
                } else {
                    abandon();
                }
            } else {
                abandon();
            }
            replay_cleanup(cookie);
        })
        .is_none()
        {
            break_barrier();
        }
    }
    #[unsafe(no_mangle)]
    extern "C" fn embercord_hitbox_replay_unwind(cookie: u64) {
        abandon();
        if contained(|| replay_cleanup(cookie)).is_none() {
            break_barrier();
        }
    }

    pub(crate) fn eligible(generation: u64, window: *mut c_void, app: *mut c_void) -> bool {
        let _ = INPUT_ORIGIN.try_with(|s| s.set(POISON_ORIGIN.try_with(Cell::get).unwrap_or(0)));
        let accepted =
            contained(|| unsafe { eligible_inner(generation, window, app) }).unwrap_or(false);
        if accepted {
            let _ = INPUT_REFUSAL.try_with(|s| s.set(0));
            let _ = INPUT_ORIGIN.try_with(|s| s.set(0));
        }
        let _ =
            INPUT[usize::from(!accepted)].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_add(1))
            });
        accepted
    }
    /// Resolver stage stays in bits0..7. Stage3 subreasons occupy bits8..18:
    /// 0 serial,1 key,2 sequence,3 override,4 suppression,5 hitbox descriptor,
    /// 6 node descriptor,7 hitbox length,8 prederive scopes,9 publication,10 final certificate.
    /// Focus packs this entire 19-bit code above its own low byte, fitting in u32.
    fn root_stamp_refusal(mask: u32) {
        let _ = INPUT_REFUSAL.try_with(|s| s.set(3 | (mask << 8)));
    }
    /// Caller holds a fresh Window borrow and has checked the common no-draw/scope guards
    /// plus its event-specific receipt. Disabling hover is not a substitute for that receipt.
    unsafe fn resolve_root_certificate(
        generation: u64,
        w: usize,
        require_hover: bool,
    ) -> Option<RootCertificate> {
        let _ = INPUT_REFUSAL.try_with(|s| s.set(2));
        let completed = COMPLETED.try_with(Cell::get).ok().flatten()?;
        let config = CONFIG.get()?;
        let f = config.frame;
        if !completed.authority_ok {
            let _ = INPUT_REFUSAL.try_with(|s| s.set(RootFailure::DisabledAuthority as u32));
            return None;
        }
        let _ = INPUT_REFUSAL.try_with(|s| s.set(3));
        if completed.serial != SERIAL.load(Ordering::Acquire) {
            root_stamp_refusal(1);
            return None;
        }
        if unsafe { word(w, config.window_id) }.map(|v| v as u64) != Some(completed.key) {
            root_stamp_refusal(1 << 1);
            return None;
        }
        if unsafe { word(w, f.draw_sequence) }.map(|v| v as u64) != Some(completed.sequence) {
            root_stamp_refusal(1 << 2);
            return None;
        }
        if unsafe { dword(w, f.override_state) }.is_none_or(|v| v == 1) {
            root_stamp_refusal(1 << 3);
            return None;
        }
        // This is native Hitbox::is_hovered's mouse-mode gate. Native focus publication
        // uses its separately validated frame gate; focus callers hold that exact receipt.
        if require_hover && unsafe { byte(w, f.suppression) }.is_none_or(|v| v == 1) {
            root_stamp_refusal(1 << 4);
            return None;
        }
        root_stamp_refusal(1 << 5);
        let hits = unsafe { rendered_hits(w, config) }?;
        root_stamp_refusal(1 << 6);
        let nodes = unsafe { tree_nodes(w, true, config) }?;
        if hits.length != completed.length {
            root_stamp_refusal(1 << 7);
            return None;
        }
        let _ = INPUT_REFUSAL.try_with(|s| s.set(3));
        let original_authority = AUTHORITY.try_with(Cell::get).ok()?;
        let original_generation = AUTHORITY_GENERATION.try_with(Cell::get).ok()?;
        let seal = match original_authority {
            Some(seal)
                if require_hover
                    && seal.marker.generation == generation
                    && seal.frame == completed =>
            {
                seal
            }
            _ => {
                root_stamp_refusal(1 << 8);
                if !clean()
                    || barrier_blocked()
                    || DEPTH.try_with(Cell::get).ok()? != 0
                    || FRAME.try_with(Cell::get).ok()?.is_some()
                    || PUB_DEPTH.try_with(Cell::get).ok()? != 0
                    || REPLAY_DEPTH.try_with(Cell::get).ok()? != 0
                    || (require_hover && !crate::input_dispatch::hover_prefix_current())
                {
                    return None;
                }
                let _ = INPUT_REFUSAL.try_with(|s| s.set(3));
                // Focus always certifies the fresh current root. Mouse retains a matching
                // certificate while its dispatcher has taken the callback Vec, but a changed
                // generation/frame must derive anew without falling back to the old seal.
                let derived = match unsafe { authority_for(completed, w, hits, nodes, config) } {
                    Ok(derived) => derived,
                    Err(reason) => {
                        let _ = INPUT_REFUSAL.try_with(|s| s.set(reason as u32));
                        return None;
                    }
                };
                root_stamp_refusal(1 << 9);
                if derived.marker.generation != generation
                    || !clean()
                    || barrier_blocked()
                    || DEPTH.try_with(Cell::get).ok()? != 0
                    || FRAME.try_with(Cell::get).ok()?.is_some()
                    || PUB_DEPTH.try_with(Cell::get).ok()? != 0
                    || REPLAY_DEPTH.try_with(Cell::get).ok()? != 0
                    || (require_hover && !crate::input_dispatch::hover_prefix_current())
                    || COMPLETED.try_with(Cell::get).ok().flatten()? != completed
                    || completed.serial != SERIAL.load(Ordering::Acquire)
                    || AUTHORITY.try_with(Cell::get).ok()? != original_authority
                    || AUTHORITY_GENERATION.try_with(Cell::get).ok()? != original_generation
                    || unsafe { word(w, config.window_id) }? as u64 != completed.key
                    || unsafe { word(w, f.draw_sequence) }? as u64 != completed.sequence
                    || unsafe { dword(w, f.override_state) }? == 1
                    || (require_hover && unsafe { byte(w, f.suppression) }? == 1)
                    || unsafe { rendered_hits(w, config) }? != hits
                    || unsafe { tree_nodes(w, true, config) }? != nodes
                {
                    return None;
                }
                // No native call or lease separates these checked owned-scalar stores.
                AUTHORITY.try_with(|s| s.set(Some(derived))).ok()?;
                AUTHORITY_GENERATION.try_with(|s| s.set(generation)).ok()?;
                derived
            }
        };
        root_stamp_refusal(1 << 10);
        if seal.marker.generation != generation
            || AUTHORITY_GENERATION.try_with(Cell::get).ok()? != generation
            || seal.frame != completed
            || seal.root_node >= nodes.length
            || unsafe { unique_ordinal(hits, seal.root_id) }? != seal.root_ordinal
            || fact(completed, seal.root_ordinal, seal.root_id)? != seal.root_node
        {
            return None;
        }
        let _ = INPUT_REFUSAL.try_with(|s| s.set(3));
        Some(RootCertificate {
            completed,
            seal,
            hits,
            nodes,
        })
    }
    /// Use only within the resolver's same synchronous caller borrow, without an intervening
    /// native call/lease. This rechecks the certificate after caller-specific membership work.
    unsafe fn confirm_root_certificate(
        certificate: RootCertificate,
        generation: u64,
        w: usize,
        require_hover: bool,
        matched: bool,
    ) -> Option<()> {
        let RootCertificate {
            completed,
            seal,
            hits,
            nodes,
        } = certificate;
        let latest = AUTHORITY.try_with(Cell::get).ok().flatten()?;
        let config = CONFIG.get()?;
        let f = config.frame;
        (matched
            && clean()
            && !barrier_blocked()
            && DEPTH.try_with(Cell::get).ok()? == 0
            && latest.marker == seal.marker
            && latest.root_id == seal.root_id
            && latest.root_node == seal.root_node
            && latest.frame == completed
            && AUTHORITY_GENERATION.try_with(Cell::get).ok()? == generation
            && COMPLETED.try_with(Cell::get).ok().flatten()? == completed
            && completed.serial == SERIAL.load(Ordering::Acquire)
            && (!require_hover || crate::input_dispatch::hover_prefix_current())
            && unsafe { word(w, config.window_id) }? as u64 == completed.key
            && unsafe { word(w, f.draw_sequence) }? as u64 == completed.sequence
            && unsafe { rendered_hits(w, config) }? == hits
            && unsafe { tree_nodes(w, true, config) }? == nodes)
            .then_some(())
    }
    fn focus_map_family(map: FocusTreeMap) -> bool {
        map.control == 0x80
            && map.mask == 0x88
            && map.items == 0x98
            && map.bucket_stride == 16
            && map.key_low == 0
            && map.key_high == 4
            && map.node_value == 8
            && map.seed_offset == 0xa0
            && map.multiplier == 0xf1357aea2e62a9c5
            && map.rotate == 26
            && map.h2_shift == 57
            && map.group_width == 16
            && map.empty_control == 0xff
    }
    fn focus_hash(key: [u32; 2], multiplier: u64, rotate: u32) -> u64 {
        (((key[0] as u64) << 32) | key[1] as u64)
            .wrapping_mul(multiplier)
            .rotate_left(rotate)
    }
    unsafe fn focus_map_descriptor(window: usize, map: FocusTreeMap) -> Option<FocusMapDescriptor> {
        let tree = window.checked_add(map.completed_tree)?;
        let descriptor = FocusMapDescriptor {
            control: unsafe { word(tree, map.control) }?,
            mask: unsafe { word(tree, map.mask) }?,
            items: unsafe { word(tree, map.items) }?,
        };
        let capacity = descriptor.mask.checked_add(1)?;
        if !capacity.is_power_of_two()
            || capacity > 32768
            || descriptor.items >= capacity
            || !span(descriptor.control, capacity.checked_add(15)?, 1)
            || descriptor
                .control
                .checked_sub(capacity.checked_mul(map.bucket_stride)?)?
                == 0
        {
            return None;
        }
        Some(descriptor)
    }
    fn lookup_focus_map(
        capacity: usize,
        items: usize,
        key: [u32; 2],
        hash: u64,
        h2: u8,
        node_count: usize,
        mut control: impl FnMut(usize) -> Option<u8>,
        mut bucket: impl FnMut(usize) -> Option<FocusBucket>,
    ) -> Option<FocusLookup> {
        if !capacity.is_power_of_two()
            || capacity > 32768
            || items == 0
            || items >= capacity
            || h2 >= 0x80
            || node_count > NODES
        {
            return None;
        }
        let mask = capacity - 1;
        let mut candidate = None;
        // Only matching fingerprints permit a full-key read. Unknown occupied buckets are
        // never enumerated for membership, and node payload focus fields are not authority.
        for index in 0..capacity {
            if control(index)? != h2 {
                continue;
            }
            let entry = bucket(index)?;
            if entry.key != key {
                continue;
            }
            if candidate.is_some() || entry.node >= node_count {
                return None;
            }
            candidate = Some(FocusLookup {
                bucket: index,
                node: entry.node,
            });
        }
        let candidate = candidate?;
        let mut position = hash as usize & mask;
        let mut step = 0usize;
        for _ in 0..capacity.div_ceil(16) {
            let mut group = [0u8; 16];
            for (lane, byte) in group.iter_mut().enumerate() {
                *byte = control(position.checked_add(lane)?)?;
            }
            let mut seen = [usize::MAX; 16];
            let mut count = 0;
            // Native full-key matches are tested before any FF terminates this group.
            for (lane, byte) in group.iter().enumerate() {
                if *byte != h2 {
                    continue;
                }
                let index = position.checked_add(lane)? & mask;
                if seen[..count].contains(&index) {
                    continue;
                }
                seen[count] = index;
                count += 1;
                let entry = bucket(index)?;
                if entry.key == key {
                    return (index == candidate.bucket && entry.node == candidate.node)
                        .then_some(candidate);
                }
            }
            if group.contains(&0xff) {
                return None;
            }
            step = step.checked_add(16)?;
            position = position.checked_add(step)? & mask;
        }
        None
    }
    unsafe fn focus_lookup(
        descriptor: FocusMapDescriptor,
        map: FocusTreeMap,
        key: [u32; 2],
        node_count: usize,
    ) -> Option<FocusLookup> {
        let hash = focus_hash(key, map.multiplier, map.rotate);
        let h2 = (hash >> map.h2_shift) as u8;
        lookup_focus_map(
            descriptor.mask.checked_add(1)?,
            descriptor.items,
            key,
            hash,
            h2,
            node_count,
            |offset| unsafe { byte(descriptor.control, offset) },
            |index| {
                let at = descriptor
                    .control
                    .checked_sub(index.checked_add(1)?.checked_mul(map.bucket_stride)?)?;
                Some(FocusBucket {
                    key: [unsafe { dword(at, map.key_low) }?, unsafe {
                        dword(at, map.key_high)
                    }?],
                    node: unsafe { word(at, map.node_value) }?,
                })
            },
        )
    }
    pub(crate) fn focus_eligible(
        model: ButtonModelIdentity,
        channel: u64,
        key: [u32; 2],
        window: *mut c_void,
        app: *mut c_void,
        map: FocusTreeMap,
    ) -> bool {
        let saved_stage = INPUT_REFUSAL.try_with(Cell::get).ok();
        let saved_origin = INPUT_ORIGIN.try_with(Cell::get).ok();
        let _ = FOCUS_STAGE.try_with(|s| s.set(1));
        let accepted =
            contained(|| unsafe { focus_eligible_inner(model, channel, key, window, app, map) })
                .unwrap_or(false);
        if let Some(stage) = saved_stage {
            let _ = INPUT_REFUSAL.try_with(|s| s.set(stage));
        }
        if let Some(origin) = saved_origin {
            let _ = INPUT_ORIGIN.try_with(|s| s.set(origin));
        }
        if accepted {
            let _ = FOCUS_STAGE.try_with(|s| s.set(0));
            let _ = FOCUS_ACCEPTED.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_add(1))
            });
        }
        accepted
    }
    unsafe fn focus_eligible_inner(
        model: ButtonModelIdentity,
        channel: u64,
        key: [u32; 2],
        window: *mut c_void,
        app: *mut c_void,
        map: FocusTreeMap,
    ) -> bool {
        (|| {
            if !available()
                || !clean()
                || barrier_blocked()
                || channel == 0
                || window.is_null()
                || app.is_null()
                || DEPTH.try_with(Cell::get).ok()? != 0
                || FRAME.try_with(Cell::get).ok()?.is_some()
                || PUB_DEPTH.try_with(Cell::get).ok()? != 0
                || REPLAY_DEPTH.try_with(Cell::get).ok()? != 0
                || crate::composer_focus_event::commit_target(window, app) != Some(key)
            {
                return None;
            }
            let _ = FOCUS_STAGE.try_with(|s| s.set(2));
            let config = CONFIG.get()?;
            if !focus_map_family(map) || !map.matches_tree(config.child.tree) {
                return None;
            }
            let w = window as usize;
            let _ = FOCUS_STAGE.try_with(|s| s.set(3));
            let (marker, root_id) = unsafe { painted_root(w, config) }.ok()??;
            if marker.model != model || marker.channel != channel {
                return None;
            }
            let _ = FOCUS_STAGE.try_with(|s| s.set(4));
            let certificate = match unsafe { resolve_root_certificate(marker.generation, w, false) }
            {
                Some(certificate) => certificate,
                None => {
                    let code = INPUT_REFUSAL.try_with(Cell::get).unwrap_or(0);
                    let _ = FOCUS_STAGE.try_with(|s| s.set(4 | (code << 8)));
                    return None;
                }
            };
            if certificate.seal.marker != marker
                || certificate.seal.root_id != root_id
                || crate::composer_focus_event::commit_target(window, app) != Some(key)
            {
                return None;
            }
            let _ = FOCUS_STAGE.try_with(|s| s.set(5));
            let descriptor = unsafe { focus_map_descriptor(w, map) }?;
            let _ = FOCUS_STAGE.try_with(|s| s.set(6));
            let lookup = unsafe { focus_lookup(descriptor, map, key, certificate.nodes.length) }?;
            let _ = FOCUS_STAGE.try_with(|s| s.set(7));
            if !unsafe {
                descendant(
                    certificate.nodes,
                    lookup.node,
                    certificate.seal.root_node,
                    config,
                )
            } || crate::composer_focus_event::commit_target(window, app) != Some(key)
            {
                return None;
            }
            let _ = FOCUS_STAGE.try_with(|s| s.set(8));
            unsafe { confirm_root_certificate(certificate, marker.generation, w, false, true) }?;
            (crate::composer_focus_event::commit_target(window, app) == Some(key)
                && FRAME.try_with(Cell::get).ok()?.is_none()
                && PUB_DEPTH.try_with(Cell::get).ok()? == 0
                && REPLAY_DEPTH.try_with(Cell::get).ok()? == 0
                && unsafe { focus_map_descriptor(w, map) }? == descriptor
                && unsafe { focus_lookup(descriptor, map, key, certificate.nodes.length) }?
                    == lookup)
                .then_some(())
        })()
        .is_some()
    }
    unsafe fn eligible_inner(generation: u64, window: *mut c_void, app: *mut c_void) -> bool {
        (|| {
            let initial = u32::from(!available())
                | (u32::from(!clean()) << 1)
                | (u32::from(barrier_blocked()) << 2)
                | (u32::from(generation == 0 || window.is_null() || app.is_null()) << 4)
                | (u32::from(DEPTH.try_with(Cell::get).unwrap_or(u32::MAX) != 0) << 5)
                | (u32::from(!crate::input_dispatch::hover_prefix_current()) << 6);
            if initial != 0 {
                let _ = INPUT_REFUSAL.try_with(|s| s.set(0x100 | initial));
                return None;
            }
            let certificate =
                unsafe { resolve_root_certificate(generation, window as usize, true) }?;
            let RootCertificate {
                completed,
                seal,
                hits,
                nodes,
            } = certificate;
            let config = CONFIG.get()?;
            let f = config.frame;
            let w = window as usize;
            let _ = INPUT_REFUSAL.try_with(|s| s.set(4));
            let record = w.checked_add(f.hover_record)?;
            let tag = unsafe { word(record, f.hover_storage_tag) }?;
            let (base, length) = if tag <= f.hover_inline_capacity {
                (record, tag)
            } else {
                let length = unsafe { word(record, f.hover_heap_length) }?;
                if tag > HOVER || length > tag {
                    return None;
                }
                (unsafe { word(record, f.hover_heap_data) }?, length)
            };
            let prefix = unsafe { word(record, f.hover_prefix) }?;
            if length > HOVER || prefix > length || !span(base, length, 8) {
                return None;
            }
            let mut found = false;
            for index in 0..prefix {
                let id = unsafe { word(base, index.checked_mul(8)?) }? as u64;
                let ordinal = unsafe { unique_ordinal(hits, id) }?;
                if let Some(node) = fact(completed, ordinal, id) {
                    found |= unsafe { descendant(nodes, node, seal.root_node, config) };
                }
            }
            let _ = INPUT_REFUSAL.try_with(|s| s.set(if found { 6 } else { 5 }));
            unsafe { confirm_root_certificate(certificate, generation, w, true, found) }
        })()
        .is_some()
    }
    #[unsafe(no_mangle)]
    extern "C" fn embercord_hitbox_invalidate() {
        evidence(64);
        abandon();
    }
    #[unsafe(no_mangle)]
    extern "C" fn embercord_hitbox_invalidate_reason(reason: u32) {
        evidence(reason & (128 | 256 | 512));
        // Direct deferred calls are fully masked. An unwrapped fallback has no restoring
        // invocation proof, so it must invalidate rather than infer a safe scope.
        if barrier_top().is_none() || BARRIER_BROKEN.try_with(Cell::get).unwrap_or(true) {
            abandon();
        }
    }
    #[unsafe(no_mangle)]
    extern "C" fn embercord_hitbox_barrier_enter(reason: u32) -> u64 {
        contained(|| enter_barrier(reason)).unwrap_or_else(|| {
            break_barrier();
            0
        })
    }
    #[unsafe(no_mangle)]
    extern "C" fn embercord_hitbox_barrier_exit(cookie: u64) {
        if contained(|| exit_barrier(cookie, true)).is_none() {
            break_barrier();
        }
    }
    #[unsafe(no_mangle)]
    extern "C" fn embercord_hitbox_barrier_unwind(cookie: u64) {
        abandon();
        if contained(|| exit_barrier(cookie, false)).is_none() {
            break_barrier();
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn candidate_unknown_slots_survive_root_retirement_and_refuse_siblings() {
            let identity = Identity {
                window: 1,
                app: 2,
                key: 3,
                sequence: 4,
                epoch: 5,
                serial: 6,
                buffer: 0,
                depth: 0,
            };
            let nested = Identity {
                depth: 2,
                ..identity
            };
            let barriers = [
                Barrier {
                    cookie: 10,
                    reason: 512,
                    identity: Some(identity),
                    previous: None,
                },
                Barrier {
                    cookie: 11,
                    reason: 512,
                    identity: Some(Identity {
                        depth: 1,
                        ..identity
                    }),
                    previous: None,
                },
            ];
            let domain = checked_collector_domain(nested, false, 2, |i| {
                Some((barriers[i], barriers[i].cookie))
            })
            .unwrap();
            assert!(
                domain
                    == CollectorDomain {
                        depth: 2,
                        top_cookie: 11
                    }
            );
            assert!(same_draw(identity, nested) && identity != nested); // Exact scope depth remains separate.
            for blocked in [128, 256] {
                assert!(
                    checked_collector_domain(nested, false, 2, |i| {
                        let entry = if i == 0 {
                            Barrier {
                                reason: blocked,
                                ..barriers[i]
                            }
                        } else {
                            barriers[i]
                        };
                        Some((entry, entry.cookie))
                    })
                    .is_none()
                );
            }
            assert!(
                checked_collector_domain(nested, true, 2, |i| Some((
                    barriers[i],
                    barriers[i].cookie
                )))
                .is_none()
            );
            assert!(checked_collector_domain(nested, false, BARRIERS + 1, |_| None).is_none());
            assert!(
                checked_collector_domain(nested, false, 2, |i| Some((
                    barriers[i],
                    barriers[i].cookie + 1
                )))
                .is_none()
            );
            assert!(
                checked_collector_domain(Identity { epoch: 7, ..nested }, false, 2, |i| Some((
                    barriers[i],
                    barriers[i].cookie
                )))
                .is_none()
            );
            let outer = Context {
                cookie: 20,
                receiver: 1,
                interactivity: 2,
                node: Some(0),
                published: false,
                domain: CollectorDomain {
                    depth: 0,
                    top_cookie: 0,
                },
            };
            assert!(!context_in_domain(outer, Some(domain))); // A masked outer context cannot donate.
            let fresh = Context {
                cookie: 21,
                domain,
                ..outer
            };
            assert!(context_in_domain(fresh, Some(domain)));
            assert!(!context_in_domain(
                fresh,
                Some(CollectorDomain {
                    top_cookie: 12,
                    ..domain
                })
            ));
            assert!(initialize_storage());
            let previous_poison = POISON.with(|s| s.replace(false));
            let mut returned_frame = Frame {
                identity: Identity {
                    epoch: u64::MAX - 2,
                    ..identity
                },
                context: None,
                known: 0,
                indexed_length: 0,
            };
            let epoch = returned_frame.identity.epoch;
            let native_ids = [86, 87, 88, 89, 90, 91];
            let mut indexed_reads = [0u8; 6];
            for length in [4, 6, 6] {
                assert!(
                    index_tail(&mut returned_frame, length, |ordinal| {
                        indexed_reads[ordinal] += 1;
                        Some(native_ids[ordinal])
                    })
                    .is_some()
                );
            }
            assert_eq!(indexed_reads, [1; 6]); // Reallocated native bases need only the appended tail.
            assert_eq!(returned_frame.indexed_length, 6);
            assert!(index_tail(&mut returned_frame, 5, |_| None).is_none());
            assert_eq!(with_storage(|s| known_ordinal(s, epoch, 91)), Some(Some(5)));
            assert!(
                with_storage(|s| s.facts[0][5].get().node(epoch, 91))
                    .flatten()
                    .is_none()
            );
            assert!(record_fact(&mut returned_frame, 5, 91, 1));
            assert_eq!(returned_frame.known, 1);
            assert!(record_fact(&mut returned_frame, 5, 91, 1)); // Publisher and returned own state agree; counted once.
            assert_eq!(returned_frame.known, 1);
            assert!(!record_fact(&mut returned_frame, 5, 91, 2));
            assert!(!record_fact(&mut returned_frame, 6, 91, 1));
            assert!(!record_fact(&mut returned_frame, 5, 92, 1));
            POISON.with(|s| s.set(previous_poison));
            let tag = 3;
            let facts = [
                Fact {
                    tag,
                    id: 11,
                    node: 1,
                },
                Fact::default(),
                Fact {
                    tag,
                    id: 12,
                    node: 2,
                },
                Fact {
                    tag,
                    id: 13,
                    node: 3,
                },
            ];
            assert_eq!(facts[0].node(tag, 11), Some(1));
            assert_eq!(facts[1].node(tag, 99), None); // The native ordinal remains an unknown hole.
            assert_eq!(facts[2].node(tag + 1, 12), None); // Old-buffer tags cannot create current facts.
            assert_eq!(
                replay_candidate_node(facts[2], tag, 12, 5, 3, 5),
                Some(None)
            );
            assert_eq!(
                replay_candidate_node(facts[3], tag, 13, 5, 3, 5),
                Some(Some(3))
            );
            assert!(replay_candidate_node(facts[3], tag, 99, 5, 3, 5).is_none());
            assert!(
                replay_candidate_node(
                    Fact {
                        node: 5,
                        ..facts[3]
                    },
                    tag,
                    13,
                    5,
                    3,
                    5
                )
                .is_none()
            );
            // An unqualified source slot stays unknown; its known source tag is not copied.
            assert_eq!(Fact::default().node(tag + 1, facts[2].id), None);
            let completed = Completed {
                key: 1,
                sequence: 2,
                epoch: tag,
                serial: SERIAL.load(Ordering::Acquire),
                buffer: 0,
                length: facts.len(),
                known: 3,
                authority_ok: true,
            };
            COMPLETED.with(|s| s.set(Some(completed)));
            AUTHORITY_GENERATION.with(|s| s.set(9));
            invalidate_generation(9);
            assert_eq!(AUTHORITY_GENERATION.with(Cell::get), 0);
            assert!(COMPLETED.with(Cell::get) == Some(completed));
            assert_eq!(facts[2].node(tag, 12), Some(2)); // Structural facts contain no private generation.
            let parents = [None, Some(0), Some(1), Some(0), Some(4)];
            assert!(reaches_root(
                facts[2].node(tag, 12).unwrap(),
                1,
                parents.len(),
                |n| Some(parents[n])
            ));
            assert!(!reaches_root(
                facts[3].node(tag, 13).unwrap(),
                1,
                parents.len(),
                |n| Some(parents[n])
            ));
            assert!(!reaches_root(4, 1, parents.len(), |n| Some(parents[n])));
            assert!(!reaches_root(2, 1, parents.len(), |_| None));

            let mut replay = Replay::inert(1, 0, 0, 0, 0, 0);
            replay.source.node_start = 3;
            replay.source.node_end = 5;
            replay.pending_nodes.length = 10;
            replay.next_old = 3;
            assert!(observed_step(replay, 4, 10, 10, 11).is_none());
            assert!(observed_step(replay, 3, 11, 11, 12).is_none());
            assert!(observed_step(replay, 3, 10, 9, 11).is_none());
            let (next, seen) = observed_step(replay, 3, 10, 10, 11).unwrap();
            replay.next_old = next;
            replay.seen = seen;
            assert_eq!(observed_step(replay, 4, 11, 11, 12), Some((5, 2)));
            assert_eq!(translated_node(3, 3, 5, 10, 12), Some(10));
            assert!(translated_node(3, 3, 5, 10, 11).is_none());

            let key = [0x10, 0x20];
            let hash = focus_hash(key, 0xf1357aea2e62a9c5, 26);
            let h2 = (hash >> 57) as u8;
            let other = (0u32..4096)
                .map(|high| [0x11, high])
                .find(|other| (focus_hash(*other, 0xf1357aea2e62a9c5, 26) >> 57) as u8 == h2)
                .unwrap();
            let start = hash as usize & 31;
            let target = (start + 2) & 31;
            let unrelated = (start + 5) & 31;
            let duplicate = (start + 7) & 31;
            let unreachable = (start + 20) & 31;
            let mut controls = [0xff; 47];
            let mut buckets = [FocusBucket {
                key: [0, 0],
                node: 0,
            }; 32];
            let refresh_tail = |controls: &mut [u8; 47]| {
                for index in 0..15 {
                    controls[32 + index] = controls[index];
                }
            };
            let lookup = |controls: &[u8; 47], buckets: &[FocusBucket; 32], items| {
                lookup_focus_map(
                    32,
                    items,
                    key,
                    hash,
                    h2,
                    parents.len(),
                    |index| controls.get(index).copied(),
                    |index| buckets.get(index).copied(),
                )
            };
            controls[target] = h2;
            controls[unrelated] = h2;
            buckets[target] = FocusBucket { key, node: 2 };
            buckets[unrelated] = FocusBucket {
                key: other,
                node: usize::MAX,
            };
            refresh_tail(&mut controls);
            assert_eq!(controls[start], 0xff);
            let found = lookup(&controls, &buckets, 2).unwrap();
            assert!(
                found
                    == FocusLookup {
                        bucket: target,
                        node: 2
                    }
            ); // Full-key match before FF termination.
            assert!(reaches_root(found.node, 1, parents.len(), |n| Some(
                parents[n]
            )));
            // A stale focus key in a descendant node cannot override a map reassignment.
            let stale_descendant_key = key;
            buckets[target].node = 3;
            assert!(stale_descendant_key == key);
            let reassigned = lookup(&controls, &buckets, 2).unwrap();
            assert_eq!(reassigned.node, 3);
            assert!(!reaches_root(reassigned.node, 1, parents.len(), |n| Some(
                parents[n]
            )));
            buckets[target].node = 2;
            controls[target] = 0xff;
            refresh_tail(&mut controls);
            assert!(lookup(&controls, &buckets, 1).is_none()); // Missing key, despite stale bucket bytes.
            controls[target] = h2;
            controls[duplicate] = h2;
            buckets[duplicate] = buckets[target];
            refresh_tail(&mut controls);
            assert!(lookup(&controls, &buckets, 3).is_none()); // Duplicate full key.
            controls[duplicate] = 0xff;
            controls[target] = 0xff;
            controls[unreachable] = h2;
            buckets[unreachable] = buckets[target];
            refresh_tail(&mut controls);
            assert!(lookup(&controls, &buckets, 2).is_none()); // First empty group makes a later bucket unreachable.
            controls[unreachable] = 0xff;
            controls[target] = h2;
            buckets[target].node = parents.len();
            refresh_tail(&mut controls);
            assert!(lookup(&controls, &buckets, 2).is_none());
            // Reuse the same table storage for a small-table raw group with repeated physical
            // bucket lanes. Repeated lanes are not duplicate primary map entries.
            controls.fill(0xff);
            let small = hash as usize & 7;
            for index in 0..23 {
                if index & 7 == small {
                    controls[index] = h2;
                }
            }
            buckets[small] = FocusBucket { key, node: 2 };
            let repeated = lookup_focus_map(
                8,
                1,
                key,
                hash,
                h2,
                parents.len(),
                |index| controls.get(index).copied(),
                |index| buckets.get(index).copied(),
            )
            .unwrap();
            assert!(
                repeated
                    == FocusLookup {
                        bucket: small,
                        node: 2
                    }
            );
            COMPLETED.with(|s| s.set(None));
        }
    }
}

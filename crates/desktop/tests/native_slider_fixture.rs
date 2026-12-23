#![allow(dead_code)]
#[path = "../src/native_control_locators.rs"]
mod native_control_locators;
#[allow(dead_code)]
#[path = "../src/native_layout_read.rs"]
mod native_layout_read;
#[path = "../src/native_entities.rs"]
mod native_entities;
#[path = "../src/native_slider.rs"]
mod native_slider;
#[path = "../src/reference_scan.rs"]
mod reference_scan;
// Only host-service scaffolding: exact existing storage/vtable definitions;
// synthetic allocator + Rust callbacks replace every native invocation.
mod gpui {
    use std::{
        ffi::c_void,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    pub static FAIL: AtomicBool = AtomicBool::new(false);
    pub static ALLOCS: AtomicUsize = AtomicUsize::new(0);
    pub fn alloc_bytes(align: usize, size: usize) -> Option<*mut u8> {
        if FAIL.load(Ordering::SeqCst) {
            return None;
        }
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        Some(unsafe {
            std::alloc::alloc(std::alloc::Layout::from_size_align(size, align).unwrap())
        })
    }
    pub fn intern_str(s: &str) -> &'static str {
        Box::leak(s.to_owned().into_boxed_str())
    }
    #[repr(C)]
    pub struct SharedString {
        tag: u8,
        pad: [u8; 7],
        ptr: *const u8,
        len: usize,
    }
    impl SharedString {
        pub fn fixture_label(&self) -> &[u8] {
            assert_eq!(self.tag, 24);
            // SAFETY: this fixture creates only interned, process-lifetime strings.
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }

        pub fn from_str(s: &str) -> Self {
            let s = intern_str(s);
            Self {
                tag: 24,
                pad: [0; 7],
                ptr: s.as_ptr(),
                len: s.len(),
            }
        }
    }
    #[repr(C, align(8))]
    pub struct RawAnyElement(pub [u8; 32]);
    #[repr(C, align(16))]
    pub struct Scratch<const N: usize>(std::mem::MaybeUninit<[u8; N]>);

    impl<const N: usize> Scratch<N> {
        pub const fn zeroed() -> Self {
            Self(std::mem::MaybeUninit::zeroed())
        }

        pub const fn as_mut_ptr(&mut self) -> *mut u8 {
            self.0.as_mut_ptr().cast()
        }

        /// Writes `value` at `at`, or nothing if it would not fit.
        pub fn put<T>(&mut self, at: usize, value: T) {
            if at.checked_add(size_of::<T>()).is_some_and(|end| end <= N) {
                // SAFETY: in bounds of `self.0`, checked above.
                unsafe {
                    self.as_mut_ptr().add(at).cast::<T>().write_unaligned(value);
                }
            }
        }
    }

    #[repr(C)]
    pub struct RcFnVtbl {
        pub drop_in_place: *const c_void,
        pub size: usize,
        pub align: usize,
        pub call_once: *const c_void,
        pub call_mut: *const c_void,
        pub call: *const c_void,
        pub extra: *const c_void,
    }

    // SAFETY: vtables contain only function pointers and plain integers.
    unsafe impl Sync for RcFnVtbl {}
}
#[cfg(test)]
mod ownership {
    use super::*;
    use native_slider::{locators::Official, official::Runtime, panel::PanelByteSlider};
    use std::{
        cell::{RefCell, UnsafeCell},
        ffi::c_void,
        ptr,
        rc::Rc,
        sync::atomic::{AtomicUsize, Ordering},
    };
    type Widget = gpui::Scratch<0x800>;
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static MOVES: AtomicUsize = AtomicUsize::new(0);
    static FIRST_USE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static DENSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static RESETS: AtomicUsize = AtomicUsize::new(0);
    #[repr(C)]
    struct SliderState {
        tag: u32,
        value: f32,
        alternate_value: f32,
        min: f32,
        max: f32,
        step: f32,
    }

    impl SliderState {
        fn new(min: f32, max: f32, value: f32, step: f32) -> Self {
            Self {
                tag: 0,
                value: value.clamp(min, max),
                alternate_value: 0.0,
                min,
                max,
                step,
            }
        }
    }

    struct FixtureEntity {
        state: Option<Rc<UnsafeCell<SliderState>>>,
        retains: usize,
        releases: usize,
    }

    thread_local! {
        static ENTITIES: RefCell<Vec<FixtureEntity>> = const { RefCell::new(Vec::new()) };
        static CALLBACKS: RefCell<Vec<(char, u64, u8)>> = const { RefCell::new(Vec::new()) };
        static SETTING_CALLBACKS: RefCell<Vec<(char, u64, f32)>> = const { RefCell::new(Vec::new()) };
    }

    fn retain_entity(id: u32) {
        if id == 0 {
            return;
        }
        ENTITIES.with_borrow_mut(|entities| {
            let entry = &mut entities[id as usize - 1];
            assert!(entry.state.is_some());
            entry.retains += 1;
        });
    }

    fn release_entity(id: u32) {
        if id == 0 {
            return;
        }
        ENTITIES.with_borrow_mut(|entities| {
            let entry = &mut entities[id as usize - 1];
            assert!(entry.releases < entry.retains);
            entry.releases += 1;
            if entry.releases == entry.retains {
                entry.state = None;
            }
        });
    }

    fn entity_state(id: u32) -> *mut SliderState {
        if id == 0 {
            return ptr::null_mut();
        }
        ENTITIES.with_borrow(|entities| {
            entities
                .get(id as usize - 1)
                .and_then(|entry| entry.state.as_ref())
                .map_or(ptr::null_mut(), |state| state.get())
        })
    }

    fn entity_count() -> u32 {
        ENTITIES.with_borrow(|entities| u32::try_from(entities.len()).unwrap())
    }

    fn entity_ownership(id: u32) -> (usize, usize) {
        ENTITIES.with_borrow(|entities| {
            let entry = &entities[id as usize - 1];
            (entry.retains, entry.releases)
        })
    }

    impl gpui::RawAnyElement {
        fn entity_id(&self) -> u32 {
            u32::from_ne_bytes(self.0[..4].try_into().unwrap())
        }
    }

    impl Drop for gpui::RawAnyElement {
        fn drop(&mut self) {
            release_entity(self.entity_id());
        }
    }

    unsafe extern "C" fn new(
        out: *mut Widget,
        _id: *const u8,
        _len: usize,
        entity: *const native_entities::RawEntity,
    ) -> *mut Widget {
        unsafe {
            let id = (*entity).lo;
            retain_entity(id);
            (*out).put(0, id);
        }
        out
    }
    unsafe extern "C" fn drop_widget(widget: *mut Widget) {
        unsafe {
            DROPS.fetch_add(1, Ordering::SeqCst);
            let raw = (*widget).as_mut_ptr();
            release_entity(raw.cast::<u32>().read_unaligned());
            let len = raw.add(0x20).cast::<usize>().read_unaligned();
            if len != 0 {
                let memory = raw.add(0x28).cast::<*mut u8>().read_unaligned();
                std::alloc::dealloc(
                    memory,
                    std::alloc::Layout::from_size_align(len * 32, 8).unwrap(),
                );
            }
        }
    }
    unsafe extern "C" fn into(
        out: *mut gpui::RawAnyElement,
        widget: *mut Widget,
    ) -> *mut gpui::RawAnyElement {
        unsafe {
            let raw = (*widget).as_mut_ptr();
            let cap = raw.add(0x20).cast::<usize>().read_unaligned();
            let memory = raw.add(0x28).cast::<*mut u8>().read_unaligned();
            let len = raw.add(0x30).cast::<usize>().read_unaligned();
            let scoped = len == 2;
            let (expected, captions): (&[f32], &[&str]) = if scoped {
                (&[0.0, 255.0], &["0", "255"])
            } else if DENSE.load(Ordering::SeqCst) {
                (&[50.0, 100.0, 1000.0], &["50", "100", "1000"])
            } else if FIRST_USE.load(Ordering::SeqCst) {
                (&[-1.0, 0.0, 1.0], &["-1.00", "0.00", "1.00"])
            } else {
                (&[0.0, 0.5, 1.0], &["0.00", "0.50", "1.00"])
            };
            assert_eq!((cap, len), (expected.len(), expected.len()));
            for (index, value) in expected.iter().enumerate() {
                let record = memory.add(index * 32);
                assert_eq!(record.read(), 255);
                assert_eq!(record.add(24).cast::<f32>().read_unaligned(), *value);
            }
            assert_eq!(raw.add(0xf1).read(), u8::from(!scoped));
            assert_eq!(raw.add(0xe8).cast::<f32>().read_unaligned(), 0.0);
            let capture = raw.add(0x368).cast::<*const u8>().read_unaligned();
            assert_eq!(capture, ptr::dangling::<u8>());
            let vtable = raw
                .add(0x370)
                .cast::<*const gpui::RcFnVtbl>()
                .read_unaligned();
            assert!((*vtable).drop_in_place.is_null());
            assert_eq!(((*vtable).size, (*vtable).align), (0, 1));
            // Exercise the formatter installed by the widget, including an
            // unsnapped value between ticks on the compact scale.
            let format: unsafe extern "C" fn(
                *mut gpui::SharedString,
                *const u8,
                f32,
            ) -> *mut gpui::SharedString = std::mem::transmute((*vtable).call);
            for (value, caption) in expected
                .iter()
                .copied()
                .zip(captions.iter().copied())
                .chain([(50.75, "50.75")])
            {
                let mut label = std::mem::MaybeUninit::uninit();
                assert_eq!(
                    format(label.as_mut_ptr(), capture, value),
                    label.as_mut_ptr()
                );
                assert_eq!(label.assume_init().fixture_label(), caption.as_bytes());
            }
            let mut element = gpui::RawAnyElement([0; 32]);
            // Model the widget's entity clone moving into every rendered element.
            let entity = raw.cast::<u32>().read_unaligned();
            element.0[..4].copy_from_slice(&entity.to_ne_bytes());
            (*widget).put(0, 0u32);
            MOVES.fetch_add(1, Ordering::SeqCst);
            drop_widget(widget);
            out.write(element);
            out
        }
    }
    unsafe extern "C" fn fixture_entity(
        out: *mut native_entities::RawEntity,
        _app: *mut c_void,
        value: *const f32,
    ) -> *mut native_entities::RawEntity {
        let state = Rc::new(UnsafeCell::new(SliderState::new(
            0.0,
            1.0,
            unsafe { *value },
            0.1,
        )));
        let id = ENTITIES.with_borrow_mut(|entities| {
            entities.push(FixtureEntity {
                state: Some(state),
                retains: 1,
                releases: 0,
            });
            u32::try_from(entities.len()).unwrap()
        });
        unsafe {
            out.write(native_entities::RawEntity {
                lo: id,
                hi: 1,
                rest: [0; 3],
            });
        }
        out
    }

    unsafe extern "C" fn fixture_drop_entity(entity: *mut native_entities::RawEntity) {
        release_entity(unsafe { (*entity).lo });
    }

    unsafe extern "C" fn fixture_state(
        out: *mut gpui::Scratch<24>,
        min: f32,
        max: f32,
        value: f32,
    ) -> *mut gpui::Scratch<24> {
        unsafe {
            (*out)
                .as_mut_ptr()
                .cast::<SliderState>()
                .write(SliderState::new(min, max, value, 1.0));
        }
        out
    }
    unsafe extern "C" fn fixture_get(_: *mut c_void, id: u32, generation: u32) -> *mut c_void {
        assert_eq!(generation, 1);
        entity_state(id).cast()
    }
    unsafe extern "C" fn fixture_update(
        app: *mut c_void,
        entity: *const native_entities::RawEntity,
        _name: *const u8,
        _len: usize,
        data: *mut c_void,
        vtable: *const gpui::RcFnVtbl,
    ) {
        RESETS.fetch_add(1, Ordering::SeqCst);
        unsafe {
            let call: unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void, *mut c_void) =
                std::mem::transmute((*vtable).call_mut);
            let state = entity_state((*entity).lo);
            assert!(!state.is_null());
            call(data, state.cast(), ptr::null(), app);
        }
    }
    fn layout() -> Official {
        Official {
            new: new as *const () as usize,
            into_any: into as *const () as usize,
            size: 0x390,
            entity_map_get: 0,
            update_entity_dyn: 0,
            app_entities: 0x28,
            new_entity_value: fixture_entity as *const () as usize,
            state_new: fixture_state as *const () as usize,
            state_insert: 0,
            state_type_vtable: 0,
            state_size: 24,
            update_mut: 0,
            update_once: 0,
            update_vtable: 0,
            widget_drop: drop_widget as *const () as usize,
            props_drop: 0,
            markers_offset: 0x20,
            marker_size: 32,
            marker_value: 24,
            formatter_offset: 0x368,
            menu: None,
            snap_offset: 0xf1,
            step_offset: 0xe8,
        }
    }
    fn record_panel<const PANEL: char>(token: u64, value: u8) {
        CALLBACKS.with_borrow_mut(|seen| seen.push((PANEL, token, value)));
    }

    unsafe fn observe_change(state: *mut SliderState, value: f32) {
        // The panel or a rendered element still owns this synthetic state.
        unsafe {
            (*state).value = value;
            native_slider::fixture_observe(state.cast());
        }
    }

    unsafe fn panel_owned_sliders(app: *mut c_void) {
        const TOKEN: u64 = 23;
        let before = entity_count();
        let mut a = PanelByteSlider::new(TOKEN, record_panel::<'A'>).unwrap();
        let mut b = PanelByteSlider::new(TOKEN, record_panel::<'B'>).unwrap();
        assert_eq!(entity_count(), before);

        unsafe {
            let a_view = a.render("panel-a", 28, app).unwrap();
            let b_view = b.render("panel-b", 190, app).unwrap();
            let a_id = a_view.entity_id();
            let b_id = b_view.entity_id();
            assert_ne!(a_id, b_id);
            assert_eq!(entity_ownership(a_id), (2, 0));
            assert_eq!(entity_ownership(b_id), (2, 0));
            let a_state = entity_state(a_id);
            let b_state = entity_state(b_id);
            assert!(!a_state.is_null() && !b_state.is_null());
            assert_ne!(a_state, b_state);
            assert_eq!(((*a_state).min, (*a_state).max), (0.0, 255.0));
            assert_eq!(((*a_state).value, (*a_state).step), (28.0, 1.0));
            assert_eq!(((*b_state).min, (*b_state).max), (0.0, 255.0));
            assert_eq!(((*b_state).value, (*b_state).step), (190.0, 1.0));

            observe_change(a_state, 41.6);
            CALLBACKS.with_borrow(|seen| assert_eq!(*seen, [('A', TOKEN, 42)]));
            let a_redraw = a.render("panel-a", 42, app).unwrap();
            assert_eq!(a_redraw.entity_id(), a_id);
            assert_eq!(entity_state(a_id), a_state);
            drop(a_redraw);
            drop(a);
            // The first rendered element still owns A's original state after the panel closes.
            assert_eq!(entity_ownership(a_id), (3, 2));
            assert_eq!(entity_state(a_id), a_state);
            observe_change(a_state, 88.4);
            CALLBACKS.with_borrow(|seen| assert_eq!(*seen, [('A', TOKEN, 42)]));

            observe_change(b_state, 191.6);
            CALLBACKS.with_borrow(|seen| assert_eq!(*seen, [('A', TOKEN, 42), ('B', TOKEN, 192)]));
            let b_redraw = b.render("panel-b", 201, app).unwrap();
            assert_eq!(b_redraw.entity_id(), b_id);
            assert_eq!(entity_state(b_id), b_state);
            assert_eq!(((*b_state).value, (*b_state).step), (201.0, 1.0));
            observe_change(b_state, 201.6);
            CALLBACKS.with_borrow(|seen| {
                assert_eq!(
                    *seen,
                    [('A', TOKEN, 42), ('B', TOKEN, 192), ('B', TOKEN, 202)],
                );
            });

            drop(a_view);
            assert_eq!(entity_ownership(a_id), (3, 3));
            assert!(entity_state(a_id).is_null());
            drop(b_redraw);
            drop(b);
            assert_eq!(entity_ownership(b_id), (3, 2));
            drop(b_view);
            assert_eq!(entity_ownership(b_id), (3, 3));
            assert!(entity_state(b_id).is_null());

            let mut failed = PanelByteSlider::new(TOKEN, record_panel::<'F'>).unwrap();
            let before_failure = entity_count();
            gpui::FAIL.store(true, Ordering::SeqCst);
            let result = failed.render("panel-failure", 15, app);
            gpui::FAIL.store(false, Ordering::SeqCst);
            assert!(result.is_none());
            let failed_id = before_failure + 1;
            assert_eq!(entity_count(), failed_id);
            assert_eq!(entity_ownership(failed_id), (2, 2));
            assert!(entity_state(failed_id).is_null());
            drop(failed);
            assert_eq!(entity_ownership(failed_id), (2, 2));
            CALLBACKS.with_borrow(|seen| {
                assert_eq!(
                    *seen,
                    [('A', TOKEN, 42), ('B', TOKEN, 192), ('B', TOKEN, 202)],
                );
            });
        }
    }

    fn record_setting<const GENERATION: char>(token: u64, value: f32) {
        SETTING_CALLBACKS.with_borrow_mut(|seen| seen.push((GENERATION, token, value)));
    }

    unsafe fn setting_sliders_follow_opening(app: *mut c_void) {
        const A: u32 = 23;
        const B: u32 = 24;
        const A_TOKEN: u64 = (A as u64) << 32;
        const B_TOKEN: u64 = (B as u64) << 32;
        const MARKERS: &[f64] = &[50.0, 100.0, 1000.0];

        unsafe {
            let render = |value, token, callback| {
                native_slider::slider(
                    0,
                    "setting-slot-0",
                    MARKERS,
                    true,
                    value,
                    token,
                    callback,
                    app,
                )
                .unwrap()
            };
            let a_view = render(100.0, A_TOKEN, record_setting::<'A'>);
            let a_id = a_view.entity_id();
            let a_state = entity_state(a_id);
            assert!(!a_state.is_null());
            assert_eq!(entity_ownership(a_id), (2, 0));
            assert_eq!((*a_state).value, 100.0);
            observe_change(a_state, 125.25);
            SETTING_CALLBACKS.with_borrow(|seen| assert_eq!(*seen, [('A', A_TOKEN, 125.25)]));

            let resets = RESETS.load(Ordering::SeqCst);
            let a_redraw = render(125.25, A_TOKEN, record_setting::<'A'>);
            assert_eq!(a_redraw.entity_id(), a_id);
            assert_eq!(entity_state(a_id), a_state);
            assert_eq!(RESETS.load(Ordering::SeqCst), resets);
            drop(a_redraw);
            assert_eq!(entity_ownership(a_id), (3, 1));

            // B reopens the same numbered slot while A's widget is still retained.
            let b_view = render(250.0, B_TOKEN, record_setting::<'B'>);
            let b_id = b_view.entity_id();
            let b_state = entity_state(b_id);
            assert_ne!(a_id, b_id);
            assert!(!b_state.is_null());
            assert_ne!(a_state, b_state);
            assert_eq!((*b_state).value, 250.0);
            assert_eq!(entity_ownership(b_id), (2, 0));
            assert_eq!(entity_state(a_id), a_state);
            observe_change(a_state, 300.5);
            let mut expected = vec![('A', A_TOKEN, 125.25)];
            SETTING_CALLBACKS.with_borrow(|seen| assert_eq!(*seen, expected));

            native_slider::close_settings(A);
            assert_eq!(entity_ownership(a_id), (3, 2));
            assert_eq!(entity_ownership(b_id), (2, 0));
            assert_eq!(entity_state(a_id), a_state);
            observe_change(a_state, 375.25);
            SETTING_CALLBACKS.with_borrow(|seen| assert_eq!(*seen, expected));

            observe_change(b_state, 500.5);
            expected.push(('B', B_TOKEN, 500.5));
            SETTING_CALLBACKS.with_borrow(|seen| assert_eq!(*seen, expected));

            native_slider::close_settings(B);
            assert_eq!(entity_ownership(b_id), (2, 1));
            assert_eq!(entity_state(b_id), b_state);
            observe_change(b_state, 750.75);
            SETTING_CALLBACKS.with_borrow(|seen| assert_eq!(*seen, expected));

            drop(a_view);
            drop(b_view);
            assert_eq!(entity_ownership(a_id), (3, 3));
            assert_eq!(entity_ownership(b_id), (2, 2));
            assert!(entity_state(a_id).is_null());
            assert!(entity_state(b_id).is_null());
        }
    }

    #[test]
    fn official_markers_transfer_once_and_allocation_refusal_rolls_back() {
        unsafe {
            let runtime = Runtime::from_validated(layout());
            let entity = native_entities::RawEntity::default();
            assert!(
                runtime
                    .widget("fixture", &entity, &[0.0, 0.5, 1.0], true)
                    .is_some()
            );
            assert_eq!(gpui::ALLOCS.load(Ordering::SeqCst), 1);
            assert_eq!(MOVES.load(Ordering::SeqCst), 1);
            assert_eq!(DROPS.load(Ordering::SeqCst), 1);
            gpui::FAIL.store(true, Ordering::SeqCst);
            assert!(
                runtime
                    .widget("fixture", &entity, &[0.0, 0.5, 1.0], true)
                    .is_none()
            );
            gpui::FAIL.store(false, Ordering::SeqCst);
            assert_eq!(gpui::ALLOCS.load(Ordering::SeqCst), 1);
            assert_eq!(MOVES.load(Ordering::SeqCst), 1);
            assert_eq!(DROPS.load(Ordering::SeqCst), 2);
            assert!(
                runtime
                    .widget("fixture", &entity, &[1.0, 0.0], false)
                    .is_none()
            );
            assert_eq!(DROPS.load(Ordering::SeqCst), 2);
            // Actual public builder path: token0 is valid, and matching current
            // value must not suppress initialization of the requested -1..1 range.
            FIRST_USE.store(true, Ordering::SeqCst);
            native_slider::fixture_install_official(
                layout(),
                fixture_get as *const () as usize,
                fixture_update as *const () as usize,
                fixture_drop_entity,
            );
            let mut app = [0u64; 8];
            assert!(
                native_slider::slider(
                    0,
                    "first-use-zero-token",
                    &[-1.0, 0.0, 1.0],
                    true,
                    0.5,
                    0,
                    |_, _| {},
                    app.as_mut_ptr().cast()
                )
                .is_some()
            );
            assert_eq!(RESETS.load(Ordering::SeqCst), 1);
            let first_id = entity_count();
            let state = entity_state(first_id);
            assert!(!state.is_null());
            assert_eq!(((*state).min, (*state).max), (-1.0, 1.0));
            assert_eq!(((*state).value, (*state).step), (0.5, 0.1));
            DENSE.store(true, Ordering::SeqCst);
            assert!(
                runtime
                    .widget("size", &entity, &[50., 100., 1000.], true)
                    .is_some()
            );
            assert_eq!(MOVES.load(Ordering::SeqCst), 3);
            assert_eq!(DROPS.load(Ordering::SeqCst), 4);
            panel_owned_sliders(app.as_mut_ptr().cast());
            native_slider::close_settings(0);
            assert_eq!(entity_ownership(first_id), (2, 2));
            assert!(entity_state(first_id).is_null());
            setting_sliders_follow_opening(app.as_mut_ptr().cast());
        }
    }
}

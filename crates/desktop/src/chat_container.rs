//! Shared primary ChatPane input observer. No extra element or insertion provider is created.
//! The typed render borrow ends with the original renderer; listeners own identity scalars only.

#[cfg(feature = "native-development-hooks")]
pub(crate) use native::{
    Prepared, attach_prepared, owned_painted_marker, owned_prepaint_marker, prepare_scanned,
};

pub(crate) fn requested() -> bool {
    cfg!(feature = "native-development-hooks")
        && crate::composer_lifecycle::observation::requested()
}

pub(crate) fn available() -> bool {
    #[cfg(feature = "native-development-hooks")]
    {
        native::available()
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        false
    }
}

/// Saturating primary Bubble delivery, all-button owner match/refusal, and accepted group bumps.
pub(crate) fn observed_input_counts() -> [u64; 4] {
    #[cfg(feature = "native-development-hooks")]
    {
        native::observed_input_counts()
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        [0; 4]
    }
}

/// Callback entry, primary Bubble before hover, all-button hover acceptance and hover refusal.
/// These bounded diagnostics distinguish native dispatch from hovered-ID filtering.
pub(crate) fn observed_delivery_counts() -> [u64; 4] {
    #[cfg(feature = "native-development-hooks")]
    {
        native::observed_delivery_counts()
    }
    #[cfg(not(feature = "native-development-hooks"))]
    {
        [0; 4]
    }
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) struct Prepared;
#[cfg(not(feature = "native-development-hooks"))]
impl Prepared {
    pub(crate) fn metadata(&self) -> Option<crate::chat_container_locators::Metadata> {
        None
    }
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) fn prepare_scanned(
    _: &crate::reference_scan::ReferenceScan<'_, '_>,
    _: crate::composer_ui::RowMetadata,
    _: &phoenix_sigs::desktop::Gpui,
    _: &phoenix_sigs::desktop::GpuiLayout,
) -> Result<Prepared, String> {
    Err("Chat container input requires native development hooks".into())
}

#[cfg(not(feature = "native-development-hooks"))]
pub(crate) unsafe fn attach_prepared(
    _: &phoenix_hook::image::Image<'static>,
    _: Prepared,
) -> Result<(), String> {
    Err("Chat container input requires native development hooks".into())
}

#[cfg(feature = "native-development-hooks")]
mod native {
    use crate::{
        chat_container_locators::{self, Metadata},
        composer_lifecycle::{observation, receiver::ButtonModelIdentity},
        composer_ui::RowMetadata,
        gpui::{self, RawAnyElement, RawDiv},
        input,
        reference_scan::ReferenceScan,
    };
    use phoenix_hook::{image::Image, pattern::Pattern, x86};
    use phoenix_sigs::desktop::{Gpui, GpuiLayout};
    use std::{
        cell::Cell,
        ffi::c_void,
        ptr,
        sync::{
            OnceLock,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
    };

    const RENDER_PROLOGUE: Pattern =
        Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??");
    const RENDER_PROLOGUE_LEN: usize = 19;
    type Render = unsafe extern "C" fn(
        *mut RawAnyElement,
        *mut u8,
        *mut c_void,
        *mut c_void,
    ) -> *mut RawAnyElement;
    type IntoAny = unsafe extern "C" fn(*mut RawAnyElement, *mut RawDiv) -> *mut RawAnyElement;

    pub(crate) struct Prepared {
        metadata: Metadata,
        div_size: usize,
    }
    impl Prepared {
        pub(crate) fn metadata(&self) -> Option<Metadata> {
            Some(self.metadata)
        }
    }
    struct State {
        render: Render,
        into_any: IntoAny,
        div_size: usize,
    }
    static STATE: OnceLock<State> = OnceLock::new();
    static READY: AtomicBool = AtomicBool::new(false);
    static COUNTS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static DELIVERY: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

    #[derive(Clone, Copy)]
    struct Payload {
        model: ButtonModelIdentity,
        channel: u64,
        generation: u64,
        thread: std::thread::ThreadId,
    }
    #[derive(Clone, Copy)]
    struct Frame {
        // Compare-only output address, present solely on this original-render stack.
        output: *mut RawAnyElement,
        payload: Payload,
        converted: bool,
    }
    thread_local! {
        static FRAME: Cell<Option<Frame>> = const { Cell::new(None) };
    }
    struct RenderScope(Option<Frame>);
    impl Drop for RenderScope {
        fn drop(&mut self) {
            FRAME.set(self.0.take());
        }
    }

    pub(crate) fn prepare_scanned(
        scan: &ReferenceScan<'_, '_>,
        row: RowMetadata,
        gpui: &Gpui,
        layout: &GpuiLayout,
    ) -> Result<Prepared, String> {
        if !super::requested() {
            return Err("Chat container observation was not explicitly requested".into());
        }
        if row.div_size != layout.div.size
            || row.div_size == 0
            || row.div_size > size_of::<RawDiv>()
        {
            return Err("Chat container Div extent is unavailable".into());
        }
        let metadata =
            chat_container_locators::locate(scan, &row.placement, &row.children, gpui, layout)?;
        // The primary scope must agree with the existing prepared receiver's placement family.
        if metadata.owner_mode_offset != row.placement.owner_field
            || metadata.main_mode != row.placement.main
        {
            return Err("Chat container primary ownership metadata disagrees".into());
        }
        Ok(Prepared {
            metadata,
            div_size: row.div_size,
        })
    }

    /// Startup-only attachment after immutable discovery and shared observer/input publication.
    /// Partial installation remains exact native forwarding until both hooks are ready.
    pub(crate) unsafe fn attach_prepared(
        image: &Image<'static>,
        prepared: Prepared,
    ) -> Result<(), String> {
        if STATE.get().is_some() {
            return Err("Chat container input already attached".into());
        }
        if !super::requested()
            || !input::owned_mouse_down_available()
            || !observation::container_capture_available()
            || !crate::input_dispatch::available()
        {
            return Err("Chat container owned input prerequisites unavailable".into());
        }
        let site = prepared.metadata.div_into_any_call;
        let call = image
            .read(site, 6)
            .or_else(|| image.read(site, 5))
            .ok_or("Chat container conversion call is unavailable")?;
        if !x86::call_target(image, call, site).is_some_and(|(length, target)| {
            target == prepared.metadata.div_into_any
                && site.checked_add(length) == Some(prepared.metadata.div_into_any_return)
        }) {
            return Err("Chat container conversion call changed after preflight".into());
        }
        // SAFETY: the locator validates this relocatable prefix, its unwind plan and typed ABI.
        // Attachment excludes host execution until the immutable trampoline state is published.
        let render = unsafe {
            image.hook_entry_unwind_checked(
                prepared.metadata.render,
                RENDER_PROLOGUE,
                RENDER_PROLOGUE_LEN,
                rendered as *const () as usize,
            )
        }
        .map_err(|error| error.to_string())?;
        STATE
            .set(State {
                render: unsafe { std::mem::transmute::<usize, Render>(render) },
                into_any: unsafe {
                    std::mem::transmute::<usize, IntoAny>(prepared.metadata.div_into_any)
                },
                div_size: prepared.div_size,
            })
            .map_err(|_| "Chat container input already attached")?;
        // Patch only this validated final conversion call. Other calls into div_into_any retain
        // their native target; no return-address extraction or global conversion hook is needed.
        unsafe {
            image.hook_call(
                prepared.metadata.div_into_any_call,
                &[],
                converted as *const () as usize,
            )
        }
        .map_err(|error| error.to_string())?;
        READY.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn available() -> bool {
        READY.load(Ordering::Acquire)
    }
    pub(super) fn observed_input_counts() -> [u64; 4] {
        std::array::from_fn(|index| COUNTS[index].load(Ordering::Relaxed))
    }
    pub(super) fn observed_delivery_counts() -> [u64; 4] {
        std::array::from_fn(|index| DELIVERY[index].load(Ordering::Relaxed))
    }
    fn increment(counter: &AtomicU64) {
        let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            Some(count.saturating_add(1))
        });
    }

    unsafe extern "C" fn rendered(
        output: *mut RawAnyElement,
        owner: *mut u8,
        window: *mut c_void,
        context: *mut c_void,
    ) -> *mut RawAnyElement {
        let Some(state) = STATE.get() else {
            return output;
        };
        if !available() {
            return unsafe { (state.render)(output, owner, window, context) };
        }
        let frame = std::panic::catch_unwind(|| {
            if output.is_null() || window.is_null() || context.is_null() {
                return None;
            }
            // Read only the actual typed owner already borrowed by the native outer renderer.
            // No owner, Window, Context or App pointer enters the listener payload.
            let (model, channel) = unsafe { observation::container_identity(owner) }?;
            Some(Frame {
                output,
                payload: Payload {
                    model,
                    channel,
                    generation: crate::chat_hitbox::next_generation().unwrap_or(0),
                    thread: std::thread::current().id(),
                },
                converted: false,
            })
        })
        .ok()
        .flatten();
        // Even an unsupported nested render masks its ancestor's scope until it returns.
        let _scope = RenderScope(FRAME.replace(frame));
        unsafe { (state.render)(output, owner, window, context) }
    }

    unsafe extern "C" fn converted(
        output: *mut RawAnyElement,
        div: *mut RawDiv,
    ) -> *mut RawAnyElement {
        let Some(state) = STATE.get() else {
            return output;
        };
        if available() && !output.is_null() && !div.is_null() {
            let _ = std::panic::catch_unwind(|| {
                let payload = FRAME.with(|slot| {
                    let mut frame = slot.get()?;
                    if frame.output != output || frame.converted {
                        return None;
                    }
                    frame.converted = true;
                    slot.set(Some(frame));
                    Some(frame.payload)
                });
                let Some(payload) = payload else { return };
                // Move only the decoded native extent into our adequately sized scratch. Do not
                // form a full RawDiv reference over the host's smaller stack allocation.
                let mut moved = DivMove {
                    original: div,
                    value: RawDiv::zeroed(),
                    bytes: state.div_size,
                };
                unsafe {
                    ptr::copy_nonoverlapping(
                        div.cast::<u8>(),
                        moved.value.as_mut_ptr(),
                        state.div_size,
                    );
                    // The existing host allocator/Box Vec mover owns cleanup after this transfer.
                    // Failure simply leaves this render without a root listener; no fallback.
                    input::bind_mouse_down_owned(&mut moved.value, &LISTENER, payload);
                }
            });
        }
        unsafe { (state.into_any)(output, div) }
    }
    struct DivMove {
        original: *mut RawDiv,
        value: RawDiv,
        bytes: usize,
    }
    impl Drop for DivMove {
        fn drop(&mut self) {
            // Restore the owned native Div before its final conversion, including unwind paths.
            unsafe {
                ptr::copy_nonoverlapping(
                    self.value.as_mut_ptr(),
                    self.original.cast::<u8>(),
                    self.bytes,
                );
            }
        }
    }

    unsafe extern "C" fn drop_payload(payload: *mut u8) {
        if payload.is_null() {
            return;
        }
        let value = unsafe { *payload.cast::<Payload>() };
        crate::chat_hitbox::invalidate_generation(if value.thread == std::thread::current().id() {
            value.generation
        } else {
            0
        });
        // Destroy fields only. The native Box destructor frees the host allocation exactly once.
        unsafe { ptr::drop_in_place(payload.cast::<Payload>()) };
    }
    static LISTENER: gpui::RcFnVtbl = gpui::RcFnVtbl {
        drop_in_place: drop_payload as *const c_void,
        size: size_of::<Payload>(),
        align: align_of::<Payload>(),
        call_once: mouse_down as *const c_void,
        call_mut: mouse_down as *const c_void,
        call: mouse_down as *const c_void,
        extra: ptr::null(),
    };
    /// Copy only our private callback's owned identity through a freshly borrowed paint wrapper.
    /// # Safety
    /// The caller has validated the native wrapper table/layout and currently borrows its live
    /// Window callback vector. Its original callback data/vtable pair must remain live here.
    pub(crate) unsafe fn owned_painted_marker(
        original_data: usize,
        original_vtable: usize,
    ) -> Result<Option<crate::chat_hitbox::Marker>, ()> {
        if original_vtable != ptr::from_ref(&LISTENER) as usize {
            return Ok(None);
        }
        if original_data == 0
            || original_data % align_of::<Payload>() != 0
            || original_data.checked_add(size_of::<Payload>()).is_none()
        {
            return Err(());
        }
        // Exact private vtable identity establishes our process-pinned Payload, not an arbitrary
        // erased native callback. No native pointer is retained in the returned identity.
        let payload = unsafe { (original_data as *const Payload).read_unaligned() };
        if payload.generation == 0 || payload.thread != std::thread::current().id() {
            return Err(());
        }
        Ok(Some(crate::chat_hitbox::Marker {
            generation: payload.generation,
            model: payload.model,
            channel: payload.channel,
        }))
    }
    /// # Safety
    /// The validated typed-Div prepaint currently borrows this native Interactivity.
    pub(crate) unsafe fn owned_prepaint_marker(
        interactivity: usize,
    ) -> Option<crate::chat_hitbox::Marker> {
        match unsafe { input::owned_mouse_down_payload::<Payload>(interactivity, &LISTENER) } {
            Ok(Some(payload)) if payload.generation != 0 => Some(crate::chat_hitbox::Marker {
                generation: payload.generation,
                model: payload.model,
                channel: payload.channel,
            }),
            Ok(_) => None,
            Err(()) => {
                crate::chat_hitbox::invalidate_generation(0);
                None
            }
        }
    }
    unsafe extern "C" fn mouse_down(
        payload: *const Payload,
        event: *const c_void,
        phase: u8,
        hitbox: *const c_void,
        window: *mut c_void,
        app: *mut c_void,
    ) {
        if !available() || payload.is_null() || window.is_null() || app.is_null() {
            return;
        }
        increment(&DELIVERY[0]);
        if phase != 0 {
            if phase == 1 {
                let _ = std::panic::catch_unwind(|| {
                    if unsafe { input::mouse_down(event) }.is_some() {
                        let payload = unsafe { *payload };
                        unsafe {
                            observation::capture_container_owner(
                                payload.model,
                                payload.channel,
                                payload.generation,
                                window,
                                app,
                            )
                        };
                    }
                });
            }
            return;
        }
        crate::input_dispatch::note_root_bubble();
        let _ = std::panic::catch_unwind(|| {
            let Some(mouse) = (unsafe { input::mouse_down(event) }) else {
                return;
            };
            let payload = unsafe { *payload };
            // Source handleChatInteract ignores the button. Keep legacy primary-only diagnostic
            // counts, but accept every actual native MouseDown through the same eligibility gate.
            if mouse.primary {
                increment(&DELIVERY[1]);
            }
            let hovered = unsafe { input::mouse_hitbox_hovered(hitbox, window) };
            if !hovered {
                increment(&DELIVERY[3]);
            } else {
                increment(&DELIVERY[2]);
            }
            // A child receipt is only a reason to run the fresh owner projection. It authorizes
            // nothing until the same event's full group identity and live contribution match.
            let descendant_possible =
                payload.generation != 0 && crate::chat_hitbox::snapshot().eligible;
            if !hovered && !descendant_possible && !crate::input_dispatch::pending_child_receipt() {
                return;
            }
            if mouse.primary {
                increment(&COUNTS[0]);
            }
            // The shared handler checks service lifetime before and after its fresh registered
            // Window/current-owner projection. All native leases end before the Rust group bump.
            if let Some((matched, bumped)) = unsafe {
                observation::handle_container_owner(
                    payload.model,
                    payload.channel,
                    window,
                    app,
                    hovered,
                    payload.generation,
                )
            } {
                increment(&COUNTS[if matched { 1 } else { 2 }]);
                if bumped {
                    increment(&COUNTS[3]);
                }
            }
        });
    }
}

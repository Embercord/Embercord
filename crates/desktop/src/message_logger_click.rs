//! Shared click ownership for message history controls.
use crate::{
    gpui::{self, RawDiv, RcFnVtbl},
    input,
};

pub(crate) fn bind_retained_click<T: Copy + 'static>(
    div: &mut RawDiv,
    id: &str,
    callback: &'static RcFnVtbl,
    payload: T,
) -> bool {
    // Each callback vtable accepts the corresponding payload owned by the native Rc.
    unsafe { input::bind_click_payload_in_place(div, id, callback, || retained_payload(payload)) }
}

pub(crate) fn retained_payload<T: Copy + 'static>(payload: T) -> Option<*mut gpui::RcInner> {
    // The host Rc owns two counters followed by the trivially droppable value.
    if align_of::<T>() > 16 {
        return None;
    }
    let allocation = gpui::alloc_bytes(
        align_of::<T>().max(align_of::<usize>()),
        16 + size_of::<T>(),
    )?;
    unsafe {
        allocation.cast::<usize>().write(1);
        allocation.add(8).cast::<usize>().write(1);
        allocation.add(16).cast::<T>().write(payload);
    }
    Some(allocation.cast())
}

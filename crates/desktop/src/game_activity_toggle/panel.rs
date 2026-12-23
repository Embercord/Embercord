//! Placement in the native account panel's existing Mute and Deafen row.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::{self, RawAnyElement, RawDiv},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop::Gpui;
use std::{
    ffi::c_void,
    mem::MaybeUninit,
    panic::catch_unwind,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

mod locate;

const ROW_ID: &[u8; 7] = b"buttons";
const MUTE_ID: &[u8; 18] = b"account-input-pair";
const DEAFEN_ID: &[u8; 19] = b"account-output-pair";
const LEYLINE_NODE_SIZE: usize = 0x20;

pub(super) type RenderButton = unsafe fn(window: usize, app: usize) -> Option<RawDiv>;

type ConvertClassified = unsafe extern "C" fn(
    parent: *const u8,
    children: *const u8,
    routes: usize,
    inherited: usize,
    output: *mut c_void,
    path: usize,
    state: usize,
    window: usize,
    app: usize,
);
type AppendChild = unsafe extern "C" fn(children: *mut c_void, child: *mut RawAnyElement);

struct Binding {
    original: ConvertClassified,
    append: AppendChild,
    into_any: usize,
    render: RenderButton,
}

static BINDING: OnceLock<Binding> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    address: usize,
    original: usize,
    bytes: [u8; 5],
    append: usize,
    into_any: usize,
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, builders: &Gpui) -> Result<Prepared, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64
        || size_of::<RawAnyElement>() != 0x20
        || !scan.is_code(builders.div_into_any)
    {
        return Err("native profile panel GPUI ownership unavailable".into());
    }
    locate::find(scan, builders.div_into_any)
        .ok_or_else(|| "native profile panel voice controls did not validate".into())
}

impl Prepared {
    pub(super) fn attach(self, image: &Image<'static>, render: RenderButton) -> Result<(), String> {
        if image.read(self.address, self.bytes.len()) != Some(self.bytes.as_slice())
            || x86::call_target(image, &self.bytes, self.address) != Some((5, self.original))
        {
            return Err("native profile panel child call changed before attachment".into());
        }

        // SAFETY: the locator pins the classified batch converter and the
        // native GPUI SmallVec push for its AnyElement output.
        let original = unsafe { std::mem::transmute::<usize, ConvertClassified>(self.original) };
        let append = unsafe { std::mem::transmute::<usize, AppendChild>(self.append) };
        BINDING
            .set(Binding {
                original,
                append,
                into_any: self.into_any,
                render,
            })
            .map_err(|_| "native profile panel already prepared")?;
        // SAFETY: startup excludes execution while this validated call is patched.
        let previous =
            unsafe { image.hook_call(self.address, &[], insert_classified as *const () as usize) }
                .map_err(|error| error.to_string())?;
        if previous != self.original {
            return Err("native profile panel child call changed during attachment".into());
        }
        READY.store(true, Ordering::Release);
        Ok(())
    }
}

unsafe extern "C" fn insert_classified(
    parent: *const u8,
    children: *const u8,
    routes: usize,
    inherited: usize,
    output: *mut c_void,
    path: usize,
    state: usize,
    window: usize,
    app: usize,
) {
    let binding = BINDING
        .get()
        .expect("native profile panel binding published before attachment");
    // SAFETY: the full renderer passes its Div data separately from the
    // moved-out Leyline children. Its fifth argument is the initialized
    // GPUI batch. Check it is empty before inserting the first child.
    #[cfg(feature = "native-development-hooks")]
    super::recorder::row_step(1);
    if unsafe { is_voice_row(parent, children) && empty_output(output) } {
        #[cfg(feature = "native-development-hooks")]
        super::recorder::row_step(6);
        unsafe { append_button(binding, output, window, app) };
    }
    unsafe {
        (binding.original)(
            parent, children, routes, inherited, output, path, state, window, app,
        );
    }
}

unsafe fn append_button(binding: &Binding, children: *mut c_void, window: usize, app: usize) {
    if READY.load(Ordering::Acquire)
        && window != 0
        && app != 0
        && gpui::div_into_any_addr() == Some(binding.into_any)
        && let Ok(Some(button)) = catch_unwind(|| unsafe { (binding.render)(window, app) })
    {
        let mut child = MaybeUninit::<RawAnyElement>::uninit();
        // SAFETY: GPUI conversion consumes the complete Div and initializes
        // one AnyElement. Stock push takes ownership before the stock batch
        // appends Mute, Deafen and Settings.
        gpui::write_any(button, child.as_mut_ptr());
        unsafe { (binding.append)(children, child.as_mut_ptr()) };
    }
}

unsafe fn empty_output(output: *const c_void) -> bool {
    // The pinned GPUI SmallVec stores two AnyElements inline. The trailing
    // word is the inline length or heap capacity. Read +8 only on the heap.
    unsafe {
        let bytes = output.cast::<u8>();
        match bytes.add(0x40).cast::<usize>().read_unaligned() {
            0 => true,
            1 | 2 => false,
            _ => bytes.add(8).cast::<usize>().read_unaligned() == 0,
        }
    }
}

unsafe fn is_voice_row(parent: *const u8, children: *const u8) -> bool {
    unsafe {
        if !has_inline_id(parent, ROW_ID) {
            return false;
        }
        #[cfg(feature = "native-development-hooks")]
        super::recorder::row_step(2);
        // The large batch stores capacity at +0x20, length at +8 and a
        // pointer to its Node array at zero. Only inspect the two initialized
        // boxed Divs after proving the native three-child batch.
        if children.add(0x20).cast::<usize>().read_unaligned() < 3
            || children.add(8).cast::<usize>().read_unaligned() != 3
        {
            return false;
        }
        #[cfg(feature = "native-development-hooks")]
        super::recorder::row_step(3);
        let nodes = children.cast::<*const u8>().read_unaligned();
        if !has_boxed_id(nodes, MUTE_ID) {
            return false;
        }
        #[cfg(feature = "native-development-hooks")]
        super::recorder::row_step(4);
        if !has_boxed_id(nodes.add(LEYLINE_NODE_SIZE), DEAFEN_ID) {
            return false;
        }
        #[cfg(feature = "native-development-hooks")]
        super::recorder::row_step(5);
        true
    }
}

unsafe fn has_boxed_id<const N: usize>(node: *const u8, id: &[u8; N]) -> bool {
    unsafe {
        // Tag zero is the boxed Div variant. Its initialized Rc data follows
        // the two native count words.
        node.cast::<u32>().read_unaligned() == 0
            && has_inline_id(
                node.add(8).cast::<*const u8>().read_unaligned().add(0x10),
                id,
            )
    }
}

unsafe fn has_inline_id<const N: usize>(data: *const u8, id: &[u8; N]) -> bool {
    unsafe {
        // Read the initialized discriminant and exact inline length before
        // reading any bytes from the string's payload.
        data.cast::<u64>().read_unaligned() == 0
            && usize::from(data.add(8).read()) == N
            && data.add(9).cast::<[u8; N]>().read_unaligned() == *id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_empty_gpui_batches_accept_a_prefix() {
        for (capacity_or_length, heap_length, expected) in [
            (0usize, 1usize, true),
            (1, 0, false),
            (2, 0, false),
            (4, 0, true),
            (4, 1, false),
        ] {
            let mut output = [0usize; 9];
            output[1] = heap_length;
            output[8] = capacity_or_length;
            // SAFETY: both candidate length words are initialized and in bounds.
            assert_eq!(unsafe { empty_output(output.as_ptr().cast()) }, expected);
        }
    }

    #[test]
    fn only_a_buttons_row_with_the_ordered_voice_controls_matches() {
        fn boxed(label: &[u8]) -> [u8; 48] {
            let mut raw = [0; 48];
            raw[0x18] = label.len() as u8;
            raw[0x19..0x19 + label.len()].copy_from_slice(label);
            raw
        }
        let row = boxed(ROW_ID);
        let other = boxed(b"another");
        let mute = boxed(MUTE_ID);
        let deafen = boxed(DEAFEN_ID);
        let nodes = [
            [0usize, mute.as_ptr() as usize, 0, 0],
            [0, deafen.as_ptr() as usize, 0, 0],
            [0; 4],
        ];
        let swapped = [nodes[1], nodes[0], nodes[2]];
        let matches = |parent: &[u8; 48], nodes: &[[usize; 4]; 3], count: usize| {
            let batch = [nodes.as_ptr() as usize, count, 0, 0, 3];
            // SAFETY: all arrays and the pointed-to mock Rc payloads live
            // for the duration of this read-only check.
            unsafe { is_voice_row(parent.as_ptr().add(16), batch.as_ptr().cast()) }
        };
        assert!(matches(&row, &nodes, 3));
        assert!(!matches(&other, &nodes, 3));
        assert!(!matches(&row, &nodes, 2));
        assert!(!matches(&row, &swapped, 3));
    }
}

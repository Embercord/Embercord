//! One optional contribution in the workspace title bar's Inbox and Help group.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::{self, RawAnyElement, RawDiv},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop::Gpui;
use std::{ffi::c_void, mem::MaybeUninit, panic::catch_unwind, sync::OnceLock};

mod locate;

pub(super) type RenderButton = unsafe fn(window: usize, app: usize) -> Option<RawDiv>;

/// Selected fields of the 96-byte closure constructed by the title-bar renderer.
#[repr(C)]
struct InboxCapture {
    _state: [usize; 4],
    context: *const WorkspaceContext,
    _workspace_and_state: [usize; 2],
    window: usize,
    _target: [usize; 4],
}

#[repr(C)]
struct WorkspaceContext {
    app: usize,
}

type WithInbox = unsafe extern "C" fn(
    output: *mut c_void,
    parent: *mut c_void,
    capture: *const InboxCapture,
) -> *mut c_void;
type AppendChild = unsafe extern "C" fn(parent: *mut c_void, child: *mut RawAnyElement);
type OccludeDiv = unsafe extern "C" fn(output: *mut RawDiv, input: *mut RawDiv) -> *mut RawDiv;

struct Binding {
    original: WithInbox,
    append: AppendChild,
    occlude: OccludeDiv,
    into_any: usize,
    render: RenderButton,
}

static BINDING: OnceLock<Binding> = OnceLock::new();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    site: usize,
    original: usize,
    call: [u8; 5],
    append: usize,
    occlude: usize,
    into_any: usize,
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, builders: &Gpui) -> Result<Prepared, String> {
    if x86::Abi::of(scan) != x86::Abi::Win64
        || size_of::<RawDiv>() < 0x88
        || size_of::<RawAnyElement>() != 0x20
        || size_of::<InboxCapture>() != 0x60
        || !scan.is_code(builders.div_into_any)
    {
        return Err("native Toolbox title-bar GPUI ownership unavailable".into());
    }
    locate::find(scan, builders.div_into_any)
        .ok_or_else(|| "native title-bar Inbox and Help group did not validate".into())
}

impl Prepared {
    pub(super) fn attach(self, image: &Image<'static>, render: RenderButton) -> Result<(), String> {
        if image.read(self.site, self.call.len()) != Some(self.call.as_slice())
            || x86::call_target(image, &self.call, self.site) != Some((5, self.original))
        {
            return Err("native title-bar Inbox call changed before attachment".into());
        }

        // SAFETY: the locator pins the Inbox wrapper, the child append and
        // the Div specialization of the two title controls' hitbox setter.
        let original = unsafe { std::mem::transmute::<usize, WithInbox>(self.original) };
        let append = unsafe { std::mem::transmute::<usize, AppendChild>(self.append) };
        let occlude = unsafe { std::mem::transmute::<usize, OccludeDiv>(self.occlude) };
        BINDING
            .set(Binding {
                original,
                append,
                occlude,
                into_any: self.into_any,
                render,
            })
            .map_err(|_| "native Toolbox title bar already prepared")?;
        // SAFETY: startup excludes execution of the call while it is patched.
        let previous = unsafe { image.hook_call(self.site, &[], with_inbox as *const () as usize) }
            .map_err(|error| error.to_string())?;
        if previous != self.original {
            return Err("native title-bar Inbox call changed during attachment".into());
        }
        Ok(())
    }
}

unsafe extern "C" fn with_inbox(
    output: *mut c_void,
    parent: *mut c_void,
    capture: *const InboxCapture,
) -> *mut c_void {
    let binding = BINDING
        .get()
        .expect("native title-bar binding published before attachment");
    if !output.is_null()
        && !parent.is_null()
        && gpui::div_into_any_addr() == Some(binding.into_any)
        && let Ok(Some(mut button)) = catch_unwind(|| unsafe { render(binding, capture) })
    {
        // GPUI tests children first. Stop at our outer Div before the
        // draggable title bar, keeping the nested Button and tooltip live.
        let mut control = RawDiv::zeroed();
        // SAFETY: the native builder moves the complete Div into control.
        unsafe { (binding.occlude)(&raw mut control, &raw mut button) };
        let mut child = MaybeUninit::<RawAnyElement>::uninit();
        // SAFETY: consume one complete Div in the checked GPUI conversion.
        // The stock append takes ownership of that child in the existing row.
        gpui::write_any(control, child.as_mut_ptr());
        unsafe { (binding.append)(parent, child.as_mut_ptr()) };
    }
    // SAFETY: the original Inbox call retains its same receiver, visibility
    // decision and captured state. The same row continues into stock Help.
    unsafe { (binding.original)(output, parent, capture) }
}

unsafe fn render(binding: &Binding, capture: *const InboxCapture) -> Option<RawDiv> {
    // SAFETY: the pinned caller builds this capture immediately before the
    // hook. Stock uses the same Window and reads App from Context at +0.
    let capture = unsafe { capture.as_ref() }?;
    let window = capture.window;
    let app = unsafe { capture.context.as_ref() }?.app;
    if window == 0 || app == 0 {
        return None;
    }
    unsafe { (binding.render)(window, app) }
}

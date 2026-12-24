//! Passive development witness for the guarded retained row registration.

use serde::{Deserialize, Serialize};
use super::{Profile, Site, hook_site};
use crate::{
    native_layout_read::{pinned, pinned_call, read},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{cell::Cell, ffi::c_void, sync::OnceLock};

const RENDER_WRAPPER: &str = "c842221ba28244811143a38c1fa7f39ca2727ded922b860578f2d97198d56076";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    render: [Site; 2],
    register: Site,
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    renderer: usize,
) -> Option<Prepared> {
    let mut matched = None;
    for reference in scan.code_refs(renderer..renderer + 1) {
        let wrapper = reference.function;
        if reference.line.addr.checked_sub(wrapper) != Some(0xa4)
            || pinned(scan, wrapper, 0x111c, RENDER_WRAPPER).is_none()
        {
            continue;
        }
        if matched.replace(wrapper).is_some() {
            return None;
        }
    }
    let wrapper = matched?;
    let [first, second] = [0xa4, 0x118];
    for offset in [first, second] {
        if super::call(scan, wrapper, offset)? != renderer {
            return None;
        }
    }
    let register = pinned_call(scan, renderer, 0x3e9a, 0xf4, p.register_row_click)?;
    Some(Prepared {
        render: [
            hook_site(scan, wrapper, first, renderer)?,
            hook_site(scan, wrapper, second, renderer)?,
        ],
        register: hook_site(scan, renderer, 0x3e9a, register)?,
    })
}

type Render =
    unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void, *mut c_void) -> *mut c_void;
type Register = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_void) -> *mut c_void;
static ORIGINAL: OnceLock<(Render, Register)> = OnceLock::new();

thread_local! {
    static VOICE_RENDER: Cell<bool> = const { Cell::new(false) };
}

impl Prepared {
    pub(super) fn verify(&self, image: &Image<'_>) -> Result<(), String> {
        for site in self.render.into_iter().chain([self.register]) {
            if image.read(site.address, site.bytes.len()) != Some(site.bytes.as_slice())
                || x86::call_target(image, &site.bytes, site.address) != Some((5, site.target))
            {
                return Err("guild voice row render changed before observation".into());
            }
        }
        Ok(())
    }

    pub(super) fn attach(&self, image: &Image<'static>) -> Result<(), String> {
        self.verify(image)?;
        // SAFETY: the two render calls and the registration pass the exact
        // ABI above. Both originals return the caller's output pointer.
        let render = unsafe { std::mem::transmute::<usize, Render>(self.render[0].target) };
        let register = unsafe { std::mem::transmute::<usize, Register>(self.register.target) };
        ORIGINAL
            .set((render, register))
            .map_err(|_| "guild voice row observation already prepared")?;
        for (site, hook) in [
            (self.render[0], on_render as *const () as usize),
            (self.render[1], on_render as *const () as usize),
            (self.register, on_register as *const () as usize),
        ] {
            // SAFETY: these direct calls were verified and the client is suspended.
            let previous = unsafe { image.hook_call(site.address, &[], hook) }
                .map_err(|error| error.to_string())?;
            if previous != site.target {
                return Err("guild voice row render changed during observation attachment".into());
            }
        }
        Ok(())
    }
}

unsafe extern "C" fn on_render(
    output: *mut c_void,
    row: *const c_void,
    window: *mut c_void,
    context: *mut c_void,
) -> *mut c_void {
    let (render, _) = ORIGINAL
        .get()
        .expect("renderer published before attachment");
    // Both callers lend the same rendered row. The wrapper independently
    // reads this Rust u16 channel kind for its voice-only presentation path.
    let voice = super::super::native::recording()
        && matches!(
            read::<2>(row as usize, 0xfc).map(u16::from_le_bytes),
            Some(2 | 13)
        );
    VOICE_RENDER.with(|current| {
        let previous = current.replace(voice);
        let rendered = unsafe { render(output, row, window, context) };
        current.set(previous);
        rendered
    })
}

unsafe extern "C" fn on_register(
    output: *mut c_void,
    row: *mut c_void,
    capture: *const c_void,
) -> *mut c_void {
    let (_, register) = ORIGINAL
        .get()
        .expect("registration published before attachment");
    let registered = unsafe { register(output, row, capture) };
    if VOICE_RENDER.with(Cell::get) {
        super::super::recorder::voice_surface();
    }
    registered
}

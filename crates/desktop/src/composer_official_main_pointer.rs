//! Development-only observation at the native RichText primary mouse-down itself.
//! Window-wide Bubble listeners cannot substitute for this editor-local target.
use serde::{Deserialize, Serialize};
use super::observation::{checked_body, is_call};
use crate::{
    composer_lifecycle_locators::MountedRender,
    input,
    message_actions::official_locators::TypedContext,
    native_entities::{RawContext, RawEntity},
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

type MouseDown = unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void, *mut RawContext);
type Observe = fn(*mut c_void, *mut c_void, RawEntity);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    site: usize,
    target: usize,
    model_type: [u64; 2],
}

struct Probe {
    original: MouseDown,
    observe: Observe,
    model_type: [u64; 2],
    start: Instant,
    remaining: AtomicU32,
}

static PROBE: OnceLock<Probe> = OnceLock::new();

fn one<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

fn locate(
    scan: &ReferenceScan<'_, '_>,
    mounted: MountedRender,
    context: &TypedContext,
) -> Option<Prepared> {
    if mounted.model_offset != 0x1a0
        || context.weak_pointer != 8
        || size_of::<RawContext>() != 40
        || std::mem::offset_of!(RawContext, weak) != 8
    {
        return None;
    }
    // Both RenderOnce carriers reach this renderer. Its owned model at props+1a0
    // is cloned to [rbp+15a0], then downgraded into both halves of the listener.
    let render = checked_body(
        scan,
        mounted.render,
        0x4d12,
        "410de20631ee2aee54175ca773d952864e2130cfc9f850182d28bbe0e45d688e",
    )?;
    let lines = x86::disasm(render, mounted.render, usize::MAX);
    // Other mouse listeners reuse the stack scratch. Only down publishes
    // this exact Interactivity+198 Vec with 0x50-byte capture, align 8.
    let (registration, bytes) = one(lines
        .windows(4)
        .filter(|w| {
            w[0].text == "lea rdx,[rbp+0DE0h]"
                && w[1].text == "mov rcx,rax"
                && is_call(&w[2])
                && w[3].text == "nop"
        })
        .filter_map(|w| {
            let registration = w[2].target?;
            let bytes = checked_body(
                scan,
                registration,
                0xf0,
                "43965a2105fa4e9b253cc35e78aa376e63e45e20dadd5b0da258b9b032e665b9",
            )?;
            Some((registration, bytes))
        }))?;
    let lines = x86::disasm(bytes, registration, usize::MAX);
    let table = one(lines
        .iter()
        .filter(|l| l.text.starts_with("lea rdx,[") && l.target.is_some()))?
    .target?;
    let listener = scan.read_usize(table + 0x20)?;
    if scan.read_usize(table + 8)? != 0x50
        || scan.read_usize(table + 16)? != 8
        || scan.read_usize(table + 0x28)? != listener
    {
        return None;
    }
    // Native Bubble requires the editor's own hovered Hitbox. Button==2
    // takes the first WeakEntity, upgrades it, and selects this update table.
    // The alternate button has its own table, even though its model type matches.
    let bytes = checked_body(
        scan,
        listener,
        0x2ba,
        "da7995c58a9fae4632d82ba0fed1b8103a27084623c42ca6671e136b473ab506",
    )?;
    let lines = x86::disasm(bytes, listener, usize::MAX);
    let hovered = one(lines
        .windows(3)
        .filter(|w| w[0].text == "mov rcx,r9" && w[1].text == "mov rdx,rbx" && is_call(&w[2])))?[2]
        .target?;
    checked_body(
        scan,
        hovered,
        0xa4,
        "20ce69114cd45ccf81272113d3184509f2db53f1e9173cad49b0c673fc10591f",
    )?;
    let primary = one(lines.windows(3).filter(|w| {
        w[0].text == "mov rcx,r15"
            && w[1].text == "mov rdx,r14"
            && is_call(&w[2])
            && w[2].target == Some(context.upgrade)
    }))?;
    let update = one(lines.windows(7).filter(|w| {
        w[0].addr > primary[2].addr
            && w[0].text.starts_with("lea rax,[")
            && w[1].text == "mov [rsp+28h],rax"
            && w[2].text == "mov [rsp+20h],r15"
            && w[3].target.and_then(|at| scan.read(at, 54))
                == Some(&b"mana_gpui::components::rich_text::state::RichTextState"[..])
            && w[4].text == "mov r9d,36h"
            && w[5].text == "mov rcx,rsi"
            && is_call(&w[6])
            && w[6].target == Some(context.update)
    }))?;
    let table = update[0].target?;
    if scan.read_usize(table)? != 0
        || scan.read_usize(table + 8)? != 24
        || scan.read_usize(table + 16)? != 8
    {
        return None;
    }
    let closure = scan.read_usize(table + 0x20)?;
    let bytes = checked_body(
        scan,
        closure,
        0xc5,
        "4c69d0406392b48199d280a00903dc96317f3912e66e4e6c1ef8f050ba7ec7c1",
    )?;
    let lines = x86::disasm(bytes, closure, usize::MAX);
    let ty = one(lines
        .iter()
        .filter(|l| l.text.starts_with("pcmpeqb xmm0,[")))?
    .target?;
    if [scan.read_usize(ty)? as u64, scan.read_usize(ty + 8)? as u64] != mounted.model_type {
        return None;
    }
    // The typed update receives the borrowed RTE, MouseDownEvent, Window and
    // Context. It stops propagation before forwarding even for unchanged focus.
    let call = one(lines.windows(13).filter(|w| {
        w[0].text == "mov rdx,[rsi+8]"
            && w[1].text == "lea rcx,[rbp-28h]"
            && is_call(&w[2])
            && w[2].target == Some(context.weak_clone)
            && w[3].text == "mov [rbp-30h],r15"
            && w[4].text == "mov byte ptr [r15+5F0h],0"
            && w[5].text == "lea r9,[rbp-30h]"
            && w[6].text == "mov rcx,rdi"
            && w[7].text == "mov rdx,rbx"
            && w[8].text == "mov r8,r14"
            && is_call(&w[9])
            && w[10].text == "nop"
            && w[11].text == "lea rcx,[rbp-20h]"
            && is_call(&w[12])
            && w[12].target == Some(context.weak_drop)
    }))?;
    let target = call[9].target?;
    checked_body(
        scan,
        target,
        0x7ae,
        "da526eb23f0540a5d8c776e66790e073eb337afce3e913e42cc051d85878d805",
    )?;
    Some(Prepared {
        site: call[9].addr,
        target,
        model_type: mounted.model_type,
    })
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    mounted: MountedRender,
    context: &TypedContext,
) -> Result<Option<Prepared>, &'static str> {
    if !super::observation::requested()
        || std::env::var_os("EMBERCORD_OFFICIAL_THREAD_PROVIDER_OBSERVATION")
            .is_none_or(|v| v != "1")
    {
        return Ok(None);
    }
    locate(scan, mounted, context)
        .map(Some)
        .ok_or("RichText primary mouse-down proof refused")
}

/// The observer may only compare against already retained identities. A native
/// mutable model lease is active. Never reenter GPUI, retain or dereference the
/// supplied identities, or serialize them.
pub(super) fn attach(
    image: &Image<'static>,
    prepared: Result<Option<Prepared>, &'static str>,
    observe: Observe,
) {
    let result = prepared.and_then(|p| {
        let Some(p) = p else { return Ok(()) };
        if image
            .read(p.site, 5)
            .and_then(|b| x86::call_target(image, b, p.site))
            != Some((5, p.target))
        {
            return Err("RichText primary mouse-down call changed");
        }
        PROBE
            .set(Probe {
                original: unsafe { std::mem::transmute::<usize, MouseDown>(p.target) },
                observe,
                model_type: p.model_type,
                start: Instant::now(),
                remaining: AtomicU32::new(24),
            })
            .map_err(|_| "RichText primary mouse-down already prepared")?;
        if unsafe { image.hook_call(p.site, &[], mouse_down as *const () as usize) }
            .map_err(|_| "RichText primary mouse-down attachment refused")?
            != p.target
        {
            return Err("RichText primary mouse-down original changed");
        }
        Ok(())
    });
    if let Err(reason) = result {
        log::warn!("Official RichText pointer observation unavailable: {reason}")
    }
}

unsafe extern "C" fn mouse_down(
    state: *mut c_void,
    event: *const c_void,
    window: *mut c_void,
    context: *mut RawContext,
) {
    let probe = PROBE.get().unwrap();
    let _ = std::panic::catch_unwind(|| {
        if probe.start.elapsed() < Duration::from_secs(180)
            && !state.is_null()
            && !window.is_null()
            && let Some(cx) = unsafe { context.as_ref() }
            && !cx.app.is_null()
            && cx.weak.lo != 0
            && cx.weak.rest[0] != 0
            && cx.weak.rest[1..] == probe.model_type
            && unsafe { input::mouse_down(event) }.is_some_and(|down| down.primary)
            && probe
                .remaining
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .is_ok()
        {
            (probe.observe)(window, cx.app, cx.weak);
        }
    });
    unsafe { (probe.original)(state, event, window, context) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn official_rich_text_primary_down_reaches_typed_context() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(binary.image());
        let menu = crate::context_menu_official_locators::locate_scanned(&scan).unwrap();
        let contribution =
            crate::context_menu_official_locators::locate_contribution_scanned(&scan, &menu)
                .unwrap();
        let context =
            crate::message_actions::official_locators::locate_scanned(&scan, &menu, &contribution)
                .unwrap()
                .context;
        let mut mounted = crate::composer_lifecycle_locators::locate_mounted_render(
            &scan,
            [0x3e09c2eeecd9376a, 0x0984a28b399b447c],
        )
        .unwrap();
        let p = locate(&scan, mounted, &context).expect("typed primary mouse-down");
        println!(
            "Official RichText primary down {:#x} -> {:#x}",
            p.site, p.target
        );
        mounted.model_type[0] ^= 1;
        assert!(locate(&scan, mounted, &context).is_none());
    }
}

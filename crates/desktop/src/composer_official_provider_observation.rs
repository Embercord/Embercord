//! Development observation of the current native chat container's actual mouse delivery.
use serde::{Deserialize, Serialize};
use super::super::{Evidence, window_key};
use super::{
    mounted,
    observation::{checked_body, current_thread_receivers, is_call},
};
use crate::{
    gpui::{RawAnyElement, RawDiv, RcFnVtbl},
    input,
    native_entities::RawEntity,
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{
    cell::Cell,
    collections::BTreeSet,
    ffi::c_void,
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

const FLAG: &str = "EMBERCORD_OFFICIAL_THREAD_PROVIDER_OBSERVATION";
const DIV_BYTES: usize = 0x88;
type IntoAny = unsafe extern "C" fn(*mut RawAnyElement, *mut RawDiv) -> *mut RawAnyElement;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    site: usize,
    target: usize,
}

static PROBE: OnceLock<(Instant, IntoAny)> = OnceLock::new();
static HITS: AtomicU32 = AtomicU32::new(0);
static BOUND: AtomicBool = AtomicBool::new(false);
static EDITOR_HITS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Models {
    window_address: usize,
    window_key: u64,
    app_address: usize,
    workspace: [u32; 2],
    channel: u64,
    guild: u64,
    models: [(RawEntity, Evidence); 3],
}

thread_local! {
    static MODELS: Cell<Option<Models>> = const { Cell::new(None) };
    static PENDING: Cell<Option<(Models, Evidence)>> = const { Cell::new(None) };
}

fn unique<T>(values: impl Iterator<Item = T>) -> Option<T> {
    let mut values = values;
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn callers(scan: &ReferenceScan<'_, '_>, entry: usize) -> BTreeSet<usize> {
    scan.code_refs(entry..entry + 1)
        .into_iter()
        .filter(|reference| is_call(&reference.line))
        .map(|reference| reference.function)
        .collect()
}

fn view(scan: &ReferenceScan<'_, '_>, name: &[u8], digest: &str) -> Option<usize> {
    let candidates = scan
        .find_bytes(name)
        .into_iter()
        .flat_map(|at| {
            scan.code_refs(at..at + 1)
                .into_iter()
                .map(|reference| reference.function)
        })
        .collect::<BTreeSet<_>>();
    unique(
        candidates
            .into_iter()
            .filter(|&entry| checked_body(scan, entry, 0x7e, digest).is_some()),
    )
}

fn locate(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    let messages = view(
        scan,
        b"discord_desktop_chat::chat::pane_parts::MessagesView",
        "4ffd769b843f37be21db55d5034e3f251d737ebd6cc01479d505e16edc1f080c",
    )?;
    let composer = view(
        scan,
        b"discord_desktop_chat::chat::pane_parts::ComposerView",
        "3a570c1e6cac49fa4b7a1a6370d743c6d39ad61ab437ef3125190482dc4c2025",
    )?;
    // Both owned children go into the one native parts renderer.
    let parts = unique(
        callers(scan, messages)
            .intersection(&callers(scan, composer))
            .copied(),
    )?;
    checked_body(
        scan,
        parts,
        0x3c4e,
        "7d21413a69145b6b9b899e230dcd498908b5f5d589efe0af4d4133f38acd8cb2",
    )?;
    let outer = unique(callers(scan, parts).into_iter())?;
    let body = checked_body(
        scan,
        outer,
        0x76d,
        "ffa3c842c0a298e33934f0220366e256d2fbaf65a3895a108cca490f50dc1347",
    )?;
    let lines = x86::disasm(body, outer, usize::MAX);
    let published = unique(lines.windows(6).filter(|w| {
        w[0].text == "lea rdx,[rbp+60h]"
            && w[1].text == "mov rcx,rbx"
            && is_call(&w[2])
            && w[3].text == "nop"
            && w[4].text == "mov rax,rbx"
            && w[5].text == "add rsp,208h"
    }))?;
    Some(Prepared {
        site: published[2].addr,
        target: published[2].target?,
    })
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Option<Prepared>, &'static str> {
    if std::env::var_os(FLAG).is_none_or(|value| value != "1") {
        return Ok(None);
    }
    if !phoenix_sigs::desktop::official_gpui::locate_div(scan)
        .is_ok_and(|div| div.layout.size == DIV_BYTES)
    {
        return Err("The official chat-container Div extent did not validate");
    }
    locate(scan)
        .map(Some)
        .ok_or("The official chat-container call did not validate")
}

pub(super) fn attach(image: &Image<'static>, prepared: Result<Option<Prepared>, &'static str>) {
    let result = prepared.and_then(|prepared| {
        let Some(prepared) = prepared else {
            return Ok(false);
        };
        let opcode = image
            .read(prepared.site, 5)
            .ok_or("Chat container call is missing")?;
        if x86::call_target(image, opcode, prepared.site) != Some((5, prepared.target)) {
            return Err("Chat container call changed before attachment");
        }
        let target = unsafe { std::mem::transmute::<usize, IntoAny>(prepared.target) };
        PROBE
            .set((Instant::now(), target))
            .map_err(|_| "Chat container probe already configured")?;
        let original =
            unsafe { image.hook_call(prepared.site, &[], convert as *const () as usize) }
                .map_err(|_| "Chat container call attachment refused")?;
        if original != prepared.target {
            return Err("Chat container original call target changed");
        }
        Ok(true)
    });
    match result {
        Ok(true) => write("attached"),
        Ok(false) => {}
        Err(reason) => {
            log::warn!("Official chat container observation unavailable: {reason}");
            write("unavailable");
        }
    }
}

pub(super) fn active() -> bool {
    PROBE
        .get()
        .is_some_and(|(start, _)| start.elapsed() < Duration::from_secs(180))
}

pub(super) fn editor_pointer(window: *mut c_void, app: *mut c_void, model: RawEntity) {
    if !active() {
        return;
    }
    let Some(scope) = MODELS.get() else { return };
    if scope.window_address != window as usize || scope.app_address != app as usize {
        return;
    }
    if let Some((_, class)) = scope.models.iter().find(|(identity, _)| *identity == model) {
        PENDING.set(Some((scope, *class)));
    }
}

pub(super) fn completed(window: *mut c_void, app: *mut c_void) {
    if !active() {
        MODELS.set(None);
        PENDING.set(None);
        return;
    }
    let current = completed_models(window, app);
    MODELS.set(current);
    let Some((previous, class)) = PENDING.take() else {
        return;
    };
    if current != Some(previous) {
        return;
    }
    let phase = match class {
        Evidence::ProvedOrdinary => "main_editor",
        Evidence::CreationTitleField => "thread_title",
        Evidence::CreationBody => "thread_body",
        _ => return,
    };
    let presses = EDITOR_HITS.fetch_add(1, Ordering::AcqRel) + 1;
    write_receipt(
        "official-thread-pointer-observation.json",
        serde_json::json!({"phase": phase, "confirmed_model_presses": presses}),
    );
}

fn completed_models(window: *mut c_void, app: *mut c_void) -> Option<Models> {
    let (route, mut models) = current_thread_receivers(window, app)?;
    models.sort_unstable_by_key(|(identity, _)| (identity.lo, identity.hi, identity.rest));
    Some(Models {
        window_address: window as usize,
        window_key: window_key(window)?,
        app_address: app as usize,
        workspace: route.workspace,
        channel: route.channel?,
        guild: route.guild?,
        models,
    })
}

unsafe extern "C" fn convert(out: *mut RawAnyElement, div: *mut RawDiv) -> *mut RawAnyElement {
    let (_, original) = PROBE.get().unwrap();
    if active()
        && HITS.load(Ordering::Acquire) < 12
        && !out.is_null()
        && !div.is_null()
        && mounted::observation_epoch().is_some()
    {
        let _ = std::panic::catch_unwind(|| {
            // The owned host Div has a shorter verified extent than the Rust scratch type.
            let mut scratch = RawDiv::zeroed();
            unsafe { ptr::copy_nonoverlapping(div.cast::<u8>(), scratch.as_mut_ptr(), DIV_BYTES) };
            // The binder appends through the retained Interactivity pointer. It does not
            // move or update the copied Div value, which remains owned by the native caller.
            if unsafe { input::bind_mouse_down_stateless(&mut scratch, &MOUSE) }
                && !BOUND.swap(true, Ordering::AcqRel)
            {
                write("root_bound");
            }
        });
    }
    unsafe { original(out, div) }
}

static MOUSE: RcFnVtbl = RcFnVtbl {
    drop_in_place: no_drop as *const c_void,
    size: 0,
    align: 1,
    call_once: mouse as *const c_void,
    call_mut: mouse as *const c_void,
    call: mouse as *const c_void,
    extra: ptr::null(),
};

unsafe extern "C" fn no_drop(_: *mut u8) {}

unsafe extern "C" fn mouse(
    _: *const c_void,
    event: *const c_void,
    phase: u8,
    hitbox: *const c_void,
    window: *mut c_void,
    _: *mut c_void,
) {
    let _ = std::panic::catch_unwind(|| {
        if active()
            && HITS.load(Ordering::Acquire) < 12
            && phase == 0
            && unsafe { input::mouse_down(event) }.is_some_and(|event| event.primary)
            && unsafe { input::mouse_hitbox_hovered(hitbox, window) }
        {
            HITS.fetch_add(1, Ordering::AcqRel);
            write("mouse_down");
        }
    });
}

fn write(phase: &str) {
    let receipt = serde_json::json!({
        "phase": phase,
        "bound": BOUND.load(Ordering::Acquire),
        "mouse_downs": HITS.load(Ordering::Acquire),
    });
    write_receipt("official-thread-provider-observation.json", receipt);
}

fn write_receipt(name: &str, receipt: serde_json::Value) {
    if let Ok(directory) = embercord_core::data_directory()
        && let Ok(bytes) = serde_json::to_vec_pretty(&receipt)
    {
        let _ = std::fs::write(directory.join(name), bytes);
    }
}

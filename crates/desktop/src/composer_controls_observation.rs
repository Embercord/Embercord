//! Opt-in observation at two original owned-Div conversions in the current composer.
//! The probe records whether native calls returned their expected output. It captures no UI data.
use serde::{Deserialize, Serialize};
use crate::gpui::{RawAnyElement, RawDiv};
use phoenix_hook::{image::Image, x86};
use std::sync::{
    OnceLock,
    atomic::{AtomicU8, Ordering},
};

const COMPOSER: &[u8] = b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\xb8\x38\x11\x00\x00\xe8\x1a\x8c\x4f\x0a\x48\x29\xc4\x48\x8d\xac\x24";
const CONTROLS: &[u8] = b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\x18\x0c\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\x48\xc7";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    target: usize,
    composer: usize,
    controls: usize,
}

fn conversion_site(image: &Image<'_>, prefix: &[u8], digest: &str, target: usize) -> Option<usize> {
    let mut candidates = image.find_bytes(prefix).into_iter().filter_map(|start| {
        let (begin, end) = image.function_bounds(start)?;
        let size = end.checked_sub(begin)?;
        if begin != start || size > 0x3000 || !image.is_code(begin) {
            return None;
        }
        let bytes = image.read(begin, size)?;
        if embercord_core::install::sha256(bytes) != digest {
            return None;
        }
        let body = x86::disasm(bytes, begin, usize::MAX);
        let mut calls = body.iter().filter(|line| {
            line.target == Some(target) && line.len == 5 && line.text.starts_with("call ")
        });
        let call = calls.next()?.addr;
        calls.next().is_none().then_some(call)
    });
    let first = candidates.next()?;
    candidates.next().is_none().then_some(first)
}

pub(crate) fn prepare(image: &Image<'_>, target: usize) -> Result<Option<Prepared>, String> {
    if !std::env::var_os("EMBERCORD_COMPOSER_CONTROLS_OBSERVATION").is_some_and(|flag| flag == "1")
    {
        return Ok(None);
    }
    let composer = conversion_site(
        image,
        COMPOSER,
        "20384ec4ecdc286d1570892da61819393848b6a7e5d7a2d1c3f67b7fb510e80c",
        target,
    )
    .ok_or("Composer output observation profile changed")?;
    let controls = conversion_site(
        image,
        CONTROLS,
        "3df40a6d664959c130b3002104f9319a43b50e7b627910a8d83d5aac97cbd085",
        target,
    )
    .ok_or("Composer controls observation profile changed")?;
    Ok(Some(Prepared {
        target,
        composer,
        controls,
    }))
}

type Convert = unsafe extern "C" fn(*mut RawAnyElement, *mut RawDiv) -> *mut RawAnyElement;
static ORIGINAL: OnceLock<Convert> = OnceLock::new();
static OBSERVED: AtomicU8 = AtomicU8::new(0);

fn write(stages: u8) {
    if let Ok(directory) = embercord_core::data_directory() {
        let facts = serde_json::json!({"attached": true, "composer": stages & 1 != 0, "controls": stages & 2 != 0});
        let _ = std::fs::write(
            directory.join("composer-controls-observation.json"),
            facts.to_string(),
        );
    }
}

unsafe fn observe(out: *mut RawAnyElement, div: *mut RawDiv, stage: u8) -> *mut RawAnyElement {
    // Both instrumented native callers own this Div and hand it to the same converter once.
    let result = unsafe { (ORIGINAL.get().unwrap())(out, div) };
    if !out.is_null() && result == out && OBSERVED.fetch_or(stage, Ordering::Relaxed) & stage == 0 {
        let _ = std::panic::catch_unwind(|| write(OBSERVED.load(Ordering::Relaxed)));
    }
    result
}

unsafe extern "C" fn composer(out: *mut RawAnyElement, div: *mut RawDiv) -> *mut RawAnyElement {
    unsafe { observe(out, div, 1) }
}

unsafe extern "C" fn controls(out: *mut RawAnyElement, div: *mut RawDiv) -> *mut RawAnyElement {
    unsafe { observe(out, div, 2) }
}

pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let error = "Composer controls observation attachment refused";
    let sites = [
        (prepared.composer, composer as Convert),
        (prepared.controls, controls as Convert),
    ];
    for (site, _) in sites {
        if image
            .read(site, 5)
            .and_then(|bytes| x86::call_target(image, bytes, site))
            != Some((5, prepared.target))
        {
            return Err(error.into());
        }
    }
    // SAFETY: this suspended startup has validated both complete caller bodies and the
    // original native Div converter. The callback keeps all original ownership and arguments.
    ORIGINAL
        .set(unsafe { std::mem::transmute::<usize, Convert>(prepared.target) })
        .map_err(|_| error)?;
    for (site, callback) in sites {
        if unsafe { image.hook_call(site, &[], callback as usize) }.map_err(|_| error)?
            != prepared.target
        {
            return Err(error.into());
        }
    }
    write(0);
    Ok(())
}

//! Development-only receipt at the native gateway's ordinary channel cache update.
//! Borrowed arguments and compare-only identities remain inside the original callback.
use serde::{Deserialize, Serialize};
use crate::{gateway_dispatch_locators, reference_scan::ReferenceScan};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

const FLAG: &str = "EMBERCORD_OFFICIAL_MESSAGE_CACHE_OBSERVATION";
const SYNC_FLAG: &str = "EMBERCORD_OFFICIAL_MESSAGE_CACHE_SYNC_OBSERVATION";
const PATCH_MESSAGE_ID: usize = 0x170;
const RING_CAPACITY: usize = 0x178;
const RING_ENTRIES: usize = 0x180;
const RING_HEAD: usize = 0x188;
const RING_LENGTH: usize = 0x190;
const ENTRY_BYTES: usize = 16;
const ARC_MESSAGE_ID: usize = 0x1f8;
const CHANNEL_REVISION: usize = 0x290;
const OBSERVED_LIMIT: usize = 1024;
const WINDOW: Duration = Duration::from_secs(600);

const FORWARDED: u8 = 1;
const RETURNED_CHANGED: u8 = 2;
const SAME_SLOT: u8 = 4;
const REPLACED: u8 = 8;
const REPLACED_AND_REVISED: u8 = 16;
const GATEWAY: u8 = 32;
const BACKGROUND_SYNC: u8 = 64;
const BACKGROUND_REPLACED_AND_REVISED: u8 = 128;

// The gateway caller uses EAX after the call and tests its low byte. Preserve that whole word.
type Update = unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void) -> u32;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    site: usize,
    sync_site: Option<usize>,
    original: usize,
}

struct Probe {
    original: Update,
    started: Instant,
    remaining: AtomicU8,
}

static PROBE: OnceLock<Probe> = OnceLock::new();
static RECEIPT: AtomicU8 = AtomicU8::new(0);
static WRITTEN: AtomicU8 = AtomicU8::new(0);

use crate::gateway_dispatch_observation::{gateway_update_body, pinned_body};

fn unique_call(lines: &[x86::Line], before: &[&str], after: &[&str]) -> Option<(usize, usize)> {
    let mut matched = lines
        .windows(before.len() + 1 + after.len())
        .filter_map(|window| {
            let call = &window[before.len()];
            if call.len != 5
                || !call.text.starts_with("call ")
                || !window[..before.len()]
                    .iter()
                    .map(|line| line.text.as_str())
                    .eq(before.iter().copied())
                || !window[before.len() + 1..]
                    .iter()
                    .map(|line| line.text.as_str())
                    .eq(after.iter().copied())
            {
                return None;
            }
            Some((call.addr, call.target?))
        });
    let found = matched.next()?;
    matched.next().is_none().then_some(found)
}

fn locate(scan: &ReferenceScan<'_, '_>, gateway: usize) -> Option<Prepared> {
    let source = gateway_update_body(scan, gateway)?;
    // Found channel-map entry + 8, the exact typed parsed patch and the native optional
    // replacement. The native caller still owns both pointer arguments after the update.
    let (site, original) = unique_call(
        &source,
        &["lea r8,[rbp-50h]", "mov rcx,rdi", "mov rdx,rsi"],
        &["nop", "mov edi,eax", "test r15b,r15b"],
    )?;
    let channel = pinned_body(
        scan,
        original,
        0x9db,
        "b9c90736462157f62692ca7506a0149741b21adacaffc4abfdff4a8a831b99d3",
    )?;
    let (_, ring) = unique_call(
        &channel,
        &["mov rcx,rsi", "mov rdx,rdi", "mov r8,rbx"],
        &["nop", "test al,al"],
    )?;
    let range = channel.windows(5).find(|lines| {
        lines[0].text == "mov rcx,[rsi+190h]"
            && lines[3].text == "mov bl,al"
            && lines[4].text.starts_with("call ")
    })?[4]
        .target?;
    // Rust's full range helper returns the exact pair (0, len) from RCX.
    if scan.read(range, 6)? != [0x31, 0xc0, 0x48, 0x89, 0xca, 0xc3] {
        return None;
    }
    let ring = pinned_body(
        scan,
        ring,
        0xa7b,
        "bb56d42114a2c8b69e87c3cf6067b2b9667e5e4a82cf38abf1f72a33690ca2ca",
    )?;
    let (_, merge) = unique_call(
        &ring,
        &["mov rcx,r14", "mov rdx,rsi"],
        &["nop", "test al,al"],
    )?;
    // This branch allocates a replacement Arc before dropping the old Arc. Comparing
    // their transient addresses in this exact slot can distinguish replacement from reuse.
    pinned_body(
        scan,
        merge,
        0x8a7,
        "da92fcda61eb70f137497d7fbc8359a83547ec669ea1e6b6fe4b18221e31d93b",
    )?;
    Some(Prepared {
        site,
        sync_site: None,
        original,
    })
}

fn locate_background_sync(scan: &ReferenceScan<'_, '_>, original: usize) -> Option<usize> {
    let mut candidates = scan
        .code_refs(original..original + 1)
        .into_iter()
        .filter_map(|reference| {
            let body = pinned_body(
                scan,
                reference.function,
                0xd82,
                "8af95490d0611b25aa463addf01fc427796f6cfce6466c02ab13053b1149aea5",
            )?;
            let (site, target) = unique_call(
                &body,
                &["mov rcx,r14", "mov rdx,rbx", "mov r8,rsi"],
                &["nop", "or r13b,al"],
            )?;
            (site == reference.line.addr && target == original)
                .then_some((reference.function, site))
        });
    let (sync, site) = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }

    // The calling native task supplies its own Rust source Location at this exact call.
    let mut owners = scan
        .code_refs(sync..sync + 1)
        .into_iter()
        .filter_map(|reference| {
            let body = pinned_body(
                scan,
                reference.function,
                0x7e4,
                "9e4c0f805c83ed0ca185768755dce31d815f9cac0ed004f12aa8fbae6c320ba1",
            )?;
            let (call, target) = unique_call(
                &body,
                &["lea rdx,[rbp+250h]", "mov rsi,[rbp+6A8h]", "mov rcx,rsi"],
                &["nop", "cmp dl,2"],
            )?;
            if call != reference.line.addr || target != sync {
                return None;
            }
            let index = body.iter().position(|line| line.addr == call)?;
            let location = body.get(index.checked_sub(4)?)?;
            let source = location.target?;
            let path = scan.read_usize(source)?;
            let length = scan.read_usize(source + 8)?;
            (location.text.starts_with("lea r8,[")
                && length == 0x6a
                && scan
                    .read(path, length)?
                    .ends_with(b"src\\ops\\background\\sync.rs"))
            .then_some(())
        });
    owners.next()?;
    owners.next().is_none().then_some(site)
}

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Option<Prepared>, String> {
    if std::env::var_os(FLAG).is_none_or(|value| value != "1") {
        return Ok(None);
    }
    let gateway = gateway_dispatch_locators::update_handler(scan)?;
    let mut prepared =
        locate(scan, gateway).ok_or("official channel cache update witness changed")?;
    if std::env::var_os(SYNC_FLAG).is_some_and(|value| value == "1") {
        prepared.sync_site = Some(
            locate_background_sync(scan, prepared.original)
                .ok_or("official background sync cache update witness changed")?,
        );
    }
    Ok(Some(prepared))
}

pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let sites = [
        Some((prepared.site, gateway_update as *const () as usize)),
        prepared
            .sync_site
            .map(|site| (site, background_update as *const () as usize)),
    ];
    for (site, _) in sites.into_iter().flatten() {
        let call = image.read(site, 5).ok_or("cache update call unavailable")?;
        if x86::call_target(image, call, site) != Some((5, prepared.original)) {
            return Err("cache update call changed before installation".into());
        }
    }
    PROBE
        .set(Probe {
            original: unsafe { std::mem::transmute::<usize, Update>(prepared.original) },
            started: Instant::now(),
            remaining: AtomicU8::new(32),
        })
        .map_err(|_| "cache observation already configured")?;
    // SAFETY: this is suspended pre-entry attachment. Both exact ABI and original were
    // validated on this image, and the original pointer is pinned before rewriting the call.
    for (site, detour) in sites.into_iter().flatten() {
        let previous =
            unsafe { image.hook_call(site, &[], detour) }.map_err(|error| error.to_string())?;
        if previous != prepared.original {
            return Err("cache observation original target changed".into());
        }
    }
    write(0)
}

fn value<T: Copy>(base: usize, offset: usize) -> Option<T> {
    let address = base.checked_add(offset)?;
    let bytes = x86::read_memory(address, size_of::<T>())?;
    (bytes.len() == size_of::<T>()).then(|| {
        // This module calls value only for initialized integer scalars from the proved layouts.
        unsafe { bytes.as_ptr().cast::<T>().read_unaligned() }
    })
}

#[derive(Clone, Copy)]
struct Member {
    slot: usize,
    arc: usize,
    revision: u32,
}

fn member(channel: *const c_void, message: u64) -> Option<Member> {
    if channel.is_null() || message == 0 {
        return None;
    }
    let channel = channel as usize;
    let length: usize = value(channel, RING_LENGTH)?;
    if !(1..=OBSERVED_LIMIT).contains(&length) {
        return None;
    }
    let capacity: usize = value(channel, RING_CAPACITY)?;
    let head: usize = value(channel, RING_HEAD)?;
    let entries: usize = value(channel, RING_ENTRIES)?;
    if length > capacity || head >= capacity || entries == 0 || !entries.is_multiple_of(8) {
        return None;
    }
    let mut match_found = None;
    for logical in 0..length {
        let index = head.checked_add(logical)? % capacity;
        let slot = entries.checked_add(index.checked_mul(ENTRY_BYTES)?)?;
        let arc: usize = value(slot, 0)?;
        if arc == 0 || !arc.is_multiple_of(8) {
            return None;
        }
        if value::<u64>(arc, ARC_MESSAGE_ID)? == message
            && match_found.replace((slot, arc)).is_some()
        {
            return None;
        }
    }
    let (slot, arc) = match_found?;
    Some(Member {
        slot,
        arc,
        revision: value(channel, CHANNEL_REVISION)?,
    })
}

fn classify(before: Member, after: Member, result: u32) -> u8 {
    if before.slot != after.slot {
        return 0;
    }
    if before.arc == after.arc || (result as u8) != 1 {
        return SAME_SLOT;
    }
    let revision = after.revision == before.revision.wrapping_add(1);
    SAME_SLOT | REPLACED | if revision { REPLACED_AND_REVISED } else { 0 }
}

unsafe extern "C" fn gateway_update(
    channel: *mut c_void,
    patch: *const c_void,
    replacement: *mut c_void,
) -> u32 {
    unsafe { update(channel, patch, replacement, GATEWAY) }
}

unsafe extern "C" fn background_update(
    channel: *mut c_void,
    patch: *const c_void,
    replacement: *mut c_void,
) -> u32 {
    unsafe { update(channel, patch, replacement, BACKGROUND_SYNC) }
}

unsafe fn update(
    channel: *mut c_void,
    patch: *const c_void,
    replacement: *mut c_void,
    source: u8,
) -> u32 {
    let probe = PROBE
        .get()
        .expect("native update is configured before entry");
    let active = probe.started.elapsed() < WINDOW
        && probe
            .remaining
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok();
    let before = if active && !patch.is_null() {
        std::panic::catch_unwind(|| {
            let message = value::<u64>(patch as usize, PATCH_MESSAGE_ID)?;
            Some((message, member(channel, message)?))
        })
        .ok()
        .flatten()
    } else {
        None
    };
    // The snapshots neither re-enter the host nor retain a lease across the mutation.
    let result = unsafe { (probe.original)(channel, patch, replacement) };
    if active {
        let classified = std::panic::catch_unwind(|| {
            let (message, before) = before?;
            Some(classify(before, member(channel, message)?, result))
        })
        .ok()
        .flatten()
        .unwrap_or_default();
        let returned_changed = if result as u8 == 1 {
            RETURNED_CHANGED
        } else {
            0
        };
        let background_replacement =
            if source == BACKGROUND_SYNC && classified & REPLACED_AND_REVISED != 0 {
                BACKGROUND_REPLACED_AND_REVISED
            } else {
                0
            };
        RECEIPT.fetch_or(
            FORWARDED | source | returned_changed | classified | background_replacement,
            Ordering::Release,
        );
    }
    result
}

/// Existing native UI drain flushes changed bits after the gateway returned the Store.
/// The hook does not perform I/O or schedule extra work under a native mutation lease.
pub(crate) fn flush() {
    let current = RECEIPT.load(Ordering::Acquire);
    if current != WRITTEN.load(Ordering::Acquire) && write(current).is_ok() {
        WRITTEN.store(current, Ordering::Release);
    }
}

fn write(marks: u8) -> Result<(), String> {
    let receipt = serde_json::json!({
        "attached": true,
        "forwarded": marks & FORWARDED != 0,
        "gateway_forwarded": marks & GATEWAY != 0,
        "background_sync_forwarded": marks & BACKGROUND_SYNC != 0,
        "background_sync_replaced_and_revision_advanced": marks & BACKGROUND_REPLACED_AND_REVISED != 0,
        "native_returned_changed": marks & RETURNED_CHANGED != 0,
        "same_canonical_slot": marks & SAME_SLOT != 0,
        "canonical_arc_replaced": marks & REPLACED != 0,
        "replaced_and_revision_advanced": marks & REPLACED_AND_REVISED != 0,
    });
    let directory = embercord_core::data_directory().map_err(|error| error.to_string())?;
    let bytes = serde_json::to_vec_pretty(&receipt).map_err(|error| error.to_string())?;
    std::fs::write(directory.join("message-cache-observation.json"), bytes)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_ring_requires_same_slot_and_this_updates_revision() {
        let mut original = [0u64; ARC_MESSAGE_ID / 8 + 1];
        original[ARC_MESSAGE_ID / 8] = 77;
        let replacement = original;
        let mut other = original;
        other[ARC_MESSAGE_ID / 8] = 78;
        let mut slots = [0usize; 8];
        slots[6] = original.as_ptr() as usize;
        slots[0] = other.as_ptr() as usize;
        let mut channel = [0usize; CHANNEL_REVISION / 8 + 1];
        channel[RING_CAPACITY / 8] = 4;
        channel[RING_ENTRIES / 8] = slots.as_ptr() as usize;
        channel[RING_HEAD / 8] = 3;
        channel[RING_LENGTH / 8] = 2;
        channel[CHANNEL_REVISION / 8] = u32::MAX as usize;
        let pointer = channel.as_ptr().cast();
        let before = member(pointer, 77).unwrap();
        assert_eq!(before.slot, &slots[6] as *const usize as usize);
        assert!(member(pointer, 79).is_none());
        slots[6] = replacement.as_ptr() as usize;
        channel[CHANNEL_REVISION / 8] = 0;
        std::hint::black_box((&channel, &slots, &replacement));
        let after = member(pointer, 77).unwrap();
        assert_eq!(
            classify(before, after, 1),
            SAME_SLOT | REPLACED | REPLACED_AND_REVISED
        );
        assert_eq!(classify(before, after, 0), SAME_SLOT);
        assert_eq!(classify(before, Member { slot: 2, ..after }, 1), 0);
        assert_eq!(
            classify(
                before,
                Member {
                    revision: 8,
                    ..after
                },
                1
            ),
            SAME_SLOT | REPLACED
        );
        assert_eq!(
            classify(
                before,
                Member {
                    arc: before.arc,
                    ..after
                },
                1
            ),
            SAME_SLOT
        );
    }
}

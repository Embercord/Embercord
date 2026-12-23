//! Optional owned current-Workspace Layers projection. No hook or presence publication.
use crate::{
    message_actions::ComposerFacts,
    modal_layers_locators,
    native_entities::{OwnedStrong, RawEntity, StrongDrop, Upgrade},
    reference_scan::ReferenceScan,
    workspace_route,
};
use std::ffi::c_void;
#[path = "modal_workspace_locators.rs"]
mod locators;

const MAX_RECORDS: usize = 128;
#[derive(Clone, Copy)]
pub(crate) struct Prepared {
    metadata: locators::Metadata,
    layers_type: [u64; 2],
    upgrade: Upgrade,
    drop: StrongDrop,
}
pub(crate) struct Projection {
    /// Exact live default/destination Layers owners, deduplicated by complete Entity identity.
    /// These guards remain UI-thread-only; actual pointed-to types are validated by the caller
    /// after the Workspace scope ends, alongside its independently projected Root Layers owner.
    pub owners: Vec<OwnedStrong>,
    /// Nonzero queues are unsupported, so a successful current projection has zero pending.
    pub pending_count: usize,
}
/// Existing message-action metadata can expose a native Option-return adapter rather than
/// the underlying WeakEntity upgrade. Accept only this complete ownership-preserving adapter.
fn upgrade_abi_matches(scan: &ReferenceScan<'_, '_>, adapter: usize, native: usize) -> bool {
    if adapter == native {
        return true;
    }
    let Some((start, end)) = scan.function_bounds(adapter) else {
        return false;
    };
    if start != adapter || end.checked_sub(start).is_none_or(|length| length > 128) {
        return false;
    }
    let Some(bytes) = scan.read(start, end - start) else {
        return false;
    };
    let code = phoenix_hook::x86::disasm(bytes, start, usize::MAX);
    if code.len() != 20 {
        return false;
    }
    let required = [
        (0, "push rsi"),
        (1, "push rdi"),
        (2, "sub rsp,48h"),
        (3, "mov rsi,rcx"),
        (4, "lea rdi,[rsp+28h]"),
        (5, "mov rcx,rdi"),
        (7, "cmp dword ptr [rdi],0"),
        (9, "movups xmm0,[rsp+28h]"),
        (10, "movups xmm1,[rsp+38h]"),
        (11, "movups [rsi+10h],xmm1"),
        (12, "movups [rsi],xmm0"),
        (14, "and dword ptr [rsi],0"),
        (15, "mov rax,rsi"),
        (16, "add rsp,48h"),
        (17, "pop rdi"),
        (18, "pop rsi"),
        (19, "ret"),
    ];
    required
        .iter()
        .all(|(index, text)| code[*index].text == *text)
        && code[6].text.starts_with("call ")
        && code[6].target == Some(native)
        && code[8].text.starts_with("je ")
        && code[8].target == Some(code[14].addr)
        && code[13].text.starts_with("jmp ")
        && code[13].target == Some(code[15].addr)
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    layers: &modal_layers_locators::Metadata,
    entities: ComposerFacts,
) -> Result<Prepared, String> {
    let metadata = locators::locate(scan, layers)?;
    if !upgrade_abi_matches(scan, entities.upgrade, metadata.weak_upgrade)
        || entities.strong_drop == 0
        || metadata.destination_stride % 8 != 0
        || !(32..=1024).contains(&metadata.destination_stride)
        || metadata
            .destination_owner
            .checked_add(size_of::<RawEntity>())
            .is_none_or(|end| end > metadata.destination_stride)
        || metadata.pending_stride % 8 != 0
        || !(64..=1024).contains(&metadata.pending_stride)
    {
        return Err("Current Workspace Layers ownership ABI unavailable".into());
    }
    Ok(Prepared {
        metadata,
        layers_type: layers.layers_type,
        // SAFETY: the optional locator agrees with the independently validated native upgrade,
        // directly or through the complete Option-return adapter above. The adapter forwards
        // the unchanged WeakEntity source and moves its one owned Some result without dropping
        // or retaining it again. ComposerFacts supplies that upgrade's existing paired drop.
        upgrade: unsafe { std::mem::transmute::<usize, Upgrade>(entities.upgrade) },
        drop: unsafe { std::mem::transmute::<usize, StrongDrop>(entities.strong_drop) },
    })
}
fn at(base: usize, offset: usize) -> Result<usize, String> {
    base.checked_add(offset)
        .ok_or_else(|| "Workspace Layers address overflow".into())
}
fn snapshot(address: usize, length: usize) -> Result<Vec<u8>, String> {
    if length == 0 {
        return Ok(Vec::new());
    }
    address
        .checked_add(length)
        .ok_or("Workspace Layers range overflow")?;
    phoenix_hook::x86::read_memory(address, length)
        .filter(|bytes| bytes.len() == length)
        .ok_or_else(|| "Workspace Layers range unavailable".into())
}
fn read<T: Copy>(address: usize) -> Result<T, String> {
    let bytes = snapshot(address, size_of::<T>())?;
    // SAFETY: the complete native scalar/FFI record was copied into initialized owned bytes.
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
fn range(pointer: usize, count: usize, stride: usize) -> Result<usize, String> {
    if count > MAX_RECORDS {
        return Err("Workspace Layers record bound exceeded".into());
    }
    let bytes = count
        .checked_mul(stride)
        .ok_or("Workspace Layers size overflow")?;
    if count != 0 && (pointer == 0 || pointer % 8 != 0) {
        return Err("Workspace Layers record pointer unsupported".into());
    }
    pointer
        .checked_add(bytes)
        .ok_or("Workspace Layers range overflow")?;
    Ok(bytes)
}
/// The current typed Workspace owns this WeakEntity slot throughout the native upgrade.
/// Native upgrade touches ownership counters only; it does not acquire an App model lease.
unsafe fn retain_slot(
    s: &Prepared,
    slot: usize,
    expected_map: u64,
) -> Result<Option<OwnedStrong>, String> {
    // The optional niche initializes only the key; do not decode its unused payload.
    if read::<u32>(slot)? == 0 {
        return Ok(None);
    }
    let borrowed = read::<RawEntity>(slot)?;
    if borrowed.rest[0] == 0 || borrowed.rest[1..] != s.layers_type {
        return Err("Registered Workspace Layers weak identity unsupported".into());
    }
    // The native sentinel owner is explicitly handled as expired by the validated upgrade.
    // Other borrowed owner headers must be readable before entering their original native code.
    if borrowed.rest[0] != u64::MAX {
        let owner = usize::try_from(borrowed.rest[0])
            .map_err(|_| "Workspace Layers weak owner unavailable")?;
        let _ = snapshot(owner, 16)?;
    }
    // SAFETY: the live scoped Workspace retains the original WeakEntity owner, including
    // this nonretaining stack copy, until the native upgrade returns. Functions are validated.
    let Some(owned) =
        (unsafe { OwnedStrong::upgrade((&raw const borrowed).cast(), s.upgrade, s.drop) })
    else {
        return Ok(None);
    };
    let raw = owned.as_raw();
    if raw.lo != borrowed.lo
        || raw.hi != borrowed.hi
        || raw.rest[1..] != s.layers_type
        || raw.rest[0] != expected_map
    {
        return Err("Upgraded Workspace Layers identity/map mismatch".into());
    }
    Ok(Some(owned))
}
fn push_unique(owners: &mut Vec<OwnedStrong>, owner: Option<OwnedStrong>) {
    let Some(owner) = owner else { return };
    let raw = owner.as_raw();
    if owners.iter().any(|current| {
        let current = current.as_raw();
        current.lo == raw.lo && current.hi == raw.hi && current.rest == raw.rest
    }) {
        return;
    }
    owners.push(owner);
}
/// Return owned local routing owners only. This is not a modal presence or source priority API.
/// # Safety
/// UI thread only with current native Window/App borrows, no mutable native map/Workspace read,
/// no Embercord UI lock, and no saved callback pointers. Returned guards cannot leave that thread.
pub(crate) unsafe fn project(
    s: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Projection, String> {
    // SAFETY: caller supplies the same live UI scope required by current Workspace projection.
    unsafe {
        workspace_route::with_current(window, app, |workspace| {
            let base = workspace.object() as usize;
            let map = workspace.as_raw().rest[0];
            if map == 0 || map == u64::MAX {
                return Err("Current Workspace Layers map unavailable".into());
            }
            let s_meta = s.metadata;
            let pending_count = read::<usize>(at(base, s_meta.pending_length)?)?;
            let pending_capacity = read::<usize>(at(base, s_meta.pending_capacity)?)?;
            if pending_count > pending_capacity || pending_capacity > MAX_RECORDS {
                return Err("Current Workspace pending layer descriptor unsupported".into());
            }
            if pending_count != 0 {
                let pointer = read::<usize>(at(base, s_meta.pending_pointer)?)?;
                let length = range(pointer, pending_count, s_meta.pending_stride)?;
                // Validate the complete bounded active queue without interpreting its original
                // dialog/view AnyViews as ModalBody records. No pending payload is returned.
                let _ = snapshot(pointer, length)?;
                return Err("Current Workspace has unsupported pending layers".into());
            }
            let count = read::<usize>(at(base, s_meta.destinations_length)?)?;
            let pointer = read::<usize>(at(base, s_meta.destinations_pointer)?)?;
            let bytes = range(pointer, count, s_meta.destination_stride)?;
            // Keep only a readability check of the complete collection; no labels/record payloads
            // escape. Each optional owner is decoded separately after checking its leading key.
            let _ = snapshot(pointer, bytes)?;
            let mut owners = Vec::with_capacity(count.saturating_add(1));
            push_unique(
                &mut owners,
                retain_slot(s, at(base, s_meta.default_layers)?, map)?,
            );
            for index in 0..count {
                let offset = index
                    .checked_mul(s_meta.destination_stride)
                    .and_then(|n| n.checked_add(s_meta.destination_owner))
                    .ok_or("Workspace Layers owner offset overflow")?;
                push_unique(&mut owners, retain_slot(s, at(pointer, offset)?, map)?);
            }
            Ok(Projection {
                owners,
                pending_count,
            })
        })
    }
}

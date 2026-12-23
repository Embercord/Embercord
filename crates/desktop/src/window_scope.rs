//! Optional synchronous native Window-registry snapshot. No modal-presence or priority policy.
use crate::{
    reference_scan::ReferenceScan,
    window_scope_locators::{self, Metadata},
};
use std::ffi::c_void;

const MAX_SLOTS: usize = 4096;
const MAX_CONTEXTS: usize = 64;

#[derive(Clone, Copy)]
pub(crate) struct Prepared {
    metadata: Metadata,
}
/// Scalar native scope only. SoleCurrent does not mean that any modal store is empty.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Snapshot {
    SoleCurrent,
    AdditionalRegisteredWindows { count: u32 },
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Registry {
    pointer: usize,
    length: usize,
    count: u32,
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Contexts {
    capacity: usize,
    pointer: usize,
    length: usize,
}

pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>, window_id: usize) -> Result<Prepared, String> {
    Ok(Prepared {
        metadata: window_scope_locators::locate(scan, window_id)?,
    })
}
fn at(base: usize, offset: usize) -> Result<usize, String> {
    base.checked_add(offset)
        .ok_or_else(|| "Native Window scope address overflow".into())
}
fn read<T: Copy>(address: usize) -> Result<T, String> {
    let bytes = phoenix_hook::x86::read_memory(address, size_of::<T>())
        .filter(|b| b.len() == size_of::<T>())
        .ok_or("Native Window scope field unavailable")?;
    // SAFETY: the checked copy contains exactly one T; callers use integer scalar types only.
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
fn registry(m: Metadata, app: usize) -> Result<Registry, String> {
    let r = Registry {
        pointer: read(at(app, m.registry_pointer)?)?,
        length: read(at(app, m.registry_length)?)?,
        count: read(at(app, m.registry_count)?)?,
    };
    if r.pointer == 0
        || r.length <= m.first_slot
        || r.length > MAX_SLOTS
        || r.count == 0
        || r.count as usize > r.length - m.first_slot
    {
        return Err("Native Window registry unsupported".into());
    }
    Ok(r)
}
fn contexts(m: Metadata, app: usize) -> Result<Contexts, String> {
    let c = Contexts {
        capacity: read(at(app, m.context_capacity)?)?,
        pointer: read(at(app, m.context_pointer)?)?,
        length: read(at(app, m.context_length)?)?,
    };
    if c.length == 0 || c.length > MAX_CONTEXTS || c.length > c.capacity || c.pointer == 0 {
        return Err("Native borrowed Window context unavailable".into());
    }
    Ok(c)
}
fn scalar<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], String> {
    bytes
        .get(offset..offset.checked_add(N).ok_or("Native Window slot overflow")?)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| "Native Window slot unavailable".into())
}
fn current_slot(
    m: Metadata,
    key: u64,
    current_window: usize,
    bytes: &[u8],
    native_count: u32,
    borrowed_context_matches: bool,
) -> Result<Snapshot, String> {
    let generation = key as u32;
    let index = (key >> 32) as usize;
    if current_window == 0
        || generation == 0
        || generation & m.occupied_mask != m.occupied_mask
        || m.slot_stride == 0
        || !bytes.len().is_multiple_of(m.slot_stride)
    {
        return Err("Native current Window identity unavailable".into());
    }
    let length = bytes.len() / m.slot_stride;
    if length <= m.first_slot || length > MAX_SLOTS || index < m.first_slot || index >= length {
        return Err("Native current Window slot unsupported".into());
    }
    let mut occupied = 0u32;
    for slot in bytes.chunks_exact(m.slot_stride).skip(m.first_slot) {
        let g = u32::from_le_bytes(scalar(slot, m.slot_generation)?);
        if g & m.occupied_mask == m.occupied_mask {
            occupied = occupied
                .checked_add(1)
                .ok_or("Native Window count overflow")?;
        }
    }
    if occupied == 0 || occupied != native_count {
        return Err("Native Window occupied count inconsistent".into());
    }
    let slot = &bytes[index * m.slot_stride..(index + 1) * m.slot_stride];
    if u32::from_le_bytes(scalar(slot, m.slot_generation)?) != generation {
        return Err("Native current Window generation changed".into());
    }
    let pointer = usize::from_le_bytes(scalar(slot, m.slot_pointer)?);
    if pointer != current_window && (pointer != 0 || !borrowed_context_matches) {
        return Err("Native current Window ownership unavailable".into());
    }
    Ok(if occupied == 1 {
        Snapshot::SoleCurrent
    } else {
        Snapshot::AdditionalRegisteredWindows { count: occupied }
    })
}

/// # Safety
/// Authoritative current native UI-thread Window/App pair in one synchronous callback. Do not
/// call while a model/map lease is held, or retain the result as evidence across another native
/// callback. Native registry/context storage must not be mutated concurrently. This function
/// performs checked scalar copies only: it never invokes native code, takes a native borrow,
/// dereferences another Window, or retains any Window/App/slot/context pointer or identity.
pub(crate) unsafe fn observe(
    prepared: &Prepared,
    current_window: *mut c_void,
    app: *mut c_void,
) -> Result<Snapshot, String> {
    unsafe { current_identity(prepared, current_window, app) }.map(|(_, snapshot)| snapshot)
}

/// Checked full Window generation/index identity, for callback-local scope comparisons only.
/// # Safety
/// Same authoritative current UI-thread Window/App and no-lease requirements as observe().
pub(crate) unsafe fn current_identity(
    prepared: &Prepared,
    current_window: *mut c_void,
    app: *mut c_void,
) -> Result<(u64, Snapshot), String> {
    if current_window.is_null() || app.is_null() {
        return Err("Native Window scope context unavailable".into());
    }
    let m = prepared.metadata;
    let key_address = at(current_window as usize, m.window_key)?;
    let key: u64 = read(key_address)?;
    let before = registry(m, app as usize)?;
    let byte_length = before
        .length
        .checked_mul(m.slot_stride)
        .ok_or("Native Window registry size overflow")?;
    at(before.pointer, byte_length)?;
    let slots = phoenix_hook::x86::read_memory(before.pointer, byte_length)
        .filter(|b| b.len() == byte_length)
        .ok_or("Native Window registry unavailable")?;
    let index = (key >> 32) as usize;
    if index < m.first_slot || index >= before.length {
        return Err("Native current Window slot unsupported".into());
    }
    let slot_offset = index
        .checked_mul(m.slot_stride)
        .and_then(|offset| offset.checked_add(m.slot_pointer))
        .ok_or("Native Window slot overflow")?;
    let pointer = usize::from_le_bytes(scalar(&slots, slot_offset)?);
    let mut borrowed_context_matches = false;
    let mut context_before = None;
    if pointer == 0 {
        let c = contexts(m, app as usize)?;
        let bytes = c
            .length
            .checked_mul(m.context_stride)
            .ok_or("Native Window context overflow")?;
        at(c.pointer, bytes)?;
        for index in 0..c.length {
            let offset = index
                .checked_mul(m.context_stride)
                .and_then(|offset| offset.checked_add(m.context_key))
                .ok_or("Native Window context overflow")?;
            if read::<u64>(at(c.pointer, offset)?)? == key {
                borrowed_context_matches = true;
            }
        }
        context_before = Some(c);
    }
    let snapshot = current_slot(
        m,
        key,
        current_window as usize,
        &slots,
        before.count,
        borrowed_context_matches,
    )?;
    if read::<u64>(key_address)? != key
        || registry(m, app as usize)? != before
        || context_before.is_some_and(|before| contexts(m, app as usize).ok() != Some(before))
    {
        return Err("Native Window scope changed during observation".into());
    }
    Ok((key, snapshot))
}

/// Inspect bounded, currently owned Window slots within one authoritative quiescent App scope.
/// Unlike observe(), a borrowed/null slot is unsupported here: no other Window is entered or
/// reconstructed from active-context history. The callback must return only owned capability data.
/// # Safety
/// Native UI thread, verified outermost normal App effect-drain completion, current exclusive App
/// borrow and no Window/map/model lease. Neither callback nor its native reads may mutate/retain a
/// Window/App pointer. All registered bindings are checked again after every callback has ended.
pub(crate) unsafe fn with_registered_windows<R>(
    prepared: &Prepared,
    app: *mut c_void,
    mut inspect: impl FnMut(*mut c_void) -> Result<R, String>,
) -> Result<Vec<R>, String> {
    const MAX_INSPECTED_WINDOWS: usize = 16;
    if app.is_null() {
        return Err("Native Window census needs a live App".into());
    }
    let m = prepared.metadata;
    let before = registry(m, app as usize)?;
    if before.count as usize > MAX_INSPECTED_WINDOWS {
        return Err("Native Window census bound exceeded".into());
    }
    let bindings = registered_bindings(m, before)?;
    let mut output = Vec::with_capacity(bindings.len());
    for &(key, window) in &bindings {
        if read::<u64>(at(window, m.window_key)?)? != key {
            return Err("Native Window census owner changed".into());
        }
        output.push(inspect(window as *mut c_void)?);
    }
    if registry(m, app as usize)? != before || registered_bindings(m, before)? != bindings {
        return Err("Native Window census registry changed".into());
    }
    for (key, window) in bindings {
        if read::<u64>(at(window, m.window_key)?)? != key {
            return Err("Native Window census owner changed".into());
        }
    }
    Ok(output)
}
fn registered_bindings(m: Metadata, registry: Registry) -> Result<Vec<(u64, usize)>, String> {
    let length = registry
        .length
        .checked_mul(m.slot_stride)
        .ok_or("Native Window census overflow")?;
    at(registry.pointer, length)?;
    let slots = phoenix_hook::x86::read_memory(registry.pointer, length)
        .filter(|b| b.len() == length)
        .ok_or("Native Window census slots unavailable")?;
    let mut found = Vec::new();
    for (index, slot) in slots
        .chunks_exact(m.slot_stride)
        .enumerate()
        .skip(m.first_slot)
    {
        let generation = u32::from_le_bytes(scalar(slot, m.slot_generation)?);
        if generation & m.occupied_mask != m.occupied_mask {
            continue;
        }
        let window = usize::from_le_bytes(scalar(slot, m.slot_pointer)?);
        if window == 0 || !window.is_multiple_of(8) || found.iter().any(|&(_, p)| p == window) {
            return Err("Native Window census has borrowed or ambiguous owner".into());
        }
        let key = ((index as u64) << 32) | generation as u64;
        found.push((key, window));
    }
    if found.len() != registry.count as usize {
        return Err("Native Window census occupied count inconsistent".into());
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn occupied_generation_includes_borrowed_windows_and_requires_current_context() {
        let m = Metadata {
            registry_pointer: 0,
            registry_length: 0,
            registry_count: 0,
            slot_stride: 16,
            slot_generation: 8,
            slot_pointer: 0,
            first_slot: 1,
            occupied_mask: 1,
            window_key: 0,
            context_capacity: 0,
            context_pointer: 0,
            context_length: 0,
            context_stride: 48,
            context_key: 16,
        };
        let mut slots = [0u8; 48];
        slots[24..28].copy_from_slice(&3u32.to_le_bytes());
        let key = (1u64 << 32) | 3;
        assert_eq!(
            current_slot(m, key, 64, &slots, 1, true),
            Ok(Snapshot::SoleCurrent)
        );
        assert!(current_slot(m, key, 64, &slots, 1, false).is_err());
        slots[40..44].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(
            current_slot(m, key, 64, &slots, 2, true),
            Ok(Snapshot::AdditionalRegisteredWindows { count: 2 })
        );
        assert!(current_slot(m, key, 64, &slots, 1, true).is_err());
        assert!(current_slot(m, key + 2, 64, &slots, 2, true).is_err());
        slots[16..24].copy_from_slice(&64usize.to_le_bytes());
        assert!(current_slot(m, key, 64, &slots, 2, false).is_ok());
        slots[16..24].copy_from_slice(&128usize.to_le_bytes());
        assert!(current_slot(m, key, 64, &slots, 2, true).is_err());
        slots[40..44].copy_from_slice(&6u32.to_le_bytes());
        slots[16..24].copy_from_slice(&64usize.to_le_bytes());
        assert_eq!(
            current_slot(m, key, 64, &slots, 1, false),
            Ok(Snapshot::SoleCurrent)
        );
    }
}

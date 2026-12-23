//! Optional current-Window logical Layers census. Local membership is never global modal absence.
use crate::{
    message_actions::ComposerFacts,
    modal_layers_locators::{self, Metadata},
    native_entities::{OwnedStrong, RawEntity, StrongDrop},
    reference_scan::ReferenceScan,
    workspace_route,
};
use std::ffi::c_void;

const MAX_CHILDREN: usize = 128;
const MAX_BODIES: usize = 128;

#[derive(Clone, Copy)]
pub(crate) struct Prepared {
    metadata: Metadata,
    strong_drop: usize,
}
impl Prepared {
    pub(crate) fn metadata(&self) -> &Metadata {
        &self.metadata
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Snapshot {
    pub layers_present: bool,
    pub active_bodies: usize,
    pub closing_bodies: usize,
}
pub(crate) struct Projection {
    pub owner: Option<OwnedStrong>,
    pub snapshot: Snapshot,
}
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    entities: ComposerFacts,
) -> Result<Prepared, String> {
    Ok(Prepared {
        metadata: modal_layers_locators::locate(scan, entities.strong_drop)?,
        strong_drop: entities.strong_drop,
    })
}
fn at(base: usize, delta: usize) -> Result<usize, String> {
    base.checked_add(delta)
        .ok_or_else(|| "Local Layers address overflow".into())
}
fn read<T: Copy>(at: usize) -> Result<T, String> {
    let bytes = phoenix_hook::x86::read_memory(at, size_of::<T>())
        .filter(|b| b.len() == size_of::<T>())
        .ok_or("Local Layers field unavailable")?;
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
fn rows(pointer: usize, len: usize, stride: usize, cap: usize) -> Result<(), String> {
    if len > cap || stride < size_of::<RawEntity>() || !stride.is_multiple_of(8) {
        return Err("Local Layers vector bounds unsupported".into());
    }
    if len != 0 {
        let bytes = len
            .checked_mul(stride)
            .ok_or("Local Layers size overflow")?;
        if pointer == 0 || !pointer.is_multiple_of(8) || pointer.checked_add(bytes).is_none() {
            return Err("Local Layers vector address unsupported".into());
        }
        phoenix_hook::x86::read_memory(pointer, bytes)
            .filter(|b| b.len() == bytes)
            .ok_or("Local Layers vector unavailable")?;
    }
    Ok(())
}
unsafe fn retain(
    s: &Prepared,
    raw: RawEntity,
    kind: [u64; 2],
    map: u64,
) -> Result<OwnedStrong, String> {
    if raw.lo == 0 || map == 0 || raw.rest[0] != map || raw.rest[1..] != kind {
        return Err("Local Layers Entity owner/type unsupported".into());
    }
    type Clone = unsafe extern "C" fn(*mut RawEntity, *const RawEntity) -> *mut RawEntity;
    let mut copied = RawEntity::default();
    unsafe { std::mem::transmute::<usize, Clone>(s.metadata.clone)(&raw mut copied, &raw) };
    let drop = unsafe { std::mem::transmute::<usize, StrongDrop>(s.strong_drop) };
    let owned = unsafe { OwnedStrong::from_raw(copied, drop) }
        .ok_or("Local Layers Entity clone unavailable")?;
    let copied = owned.as_raw();
    if copied.lo != raw.lo || copied.hi != raw.hi || copied.rest != raw.rest {
        return Err("Local Layers cloned Entity identity mismatch".into());
    }
    Ok(owned)
}
/// # Safety
/// Synchronous native UI-thread current Window/App, with no mutable native map lease. Each
/// parent read ends before its independently retained child is read. No native pointer or
/// identity leaves this projection. Closing bodies are reported separately, never ignored.
pub(crate) unsafe fn project(
    s: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Projection, String> {
    let m = &s.metadata;
    if window.is_null()
        || app.is_null()
        || !workspace_route::entity_abi_matches(m.app_map, m.map_lookup, m.type_method)
    {
        return Err("Local Layers current context/Entity ABI unavailable".into());
    }
    let map = unsafe { workspace_route::with_current(window, app, |ws| Ok(ws.as_raw().rest[0])) }?;
    let address = at(window as usize, m.window_root)?;
    // Absent optional keys leave the payload uninitialized. Absence is not an empty census.
    if read::<u32>(address)? == 0 {
        return Err("Local Layers current Root unavailable".into());
    }
    let root = unsafe { retain(s, read(address)?, m.root_type, map) }?;
    let owner = unsafe {
        workspace_route::with_typed_entity(&root, app, m.root_type, |object, _| {
            let pointer = read::<usize>(at(object as usize, m.root_children_pointer)?)?;
            let len = read::<usize>(at(object as usize, m.root_children_length)?)?;
            rows(pointer, len, m.root_child_stride, MAX_CHILDREN)?;
            let mut found = None;
            for index in 0..len {
                // The independently validated child iterator clones the first Entity32 field.
                let child = at(pointer, index * m.root_child_stride)?;
                if read::<u32>(child)? == 0 {
                    return Err("Local Layers Root child unavailable".into());
                }
                let raw = read::<RawEntity>(child)?;
                if raw.rest[1..] == m.layers_type {
                    if found.is_some() {
                        return Err("Local Layers Root child ambiguous".into());
                    }
                    found = Some(retain(s, raw, m.layers_type, map)?);
                }
            }
            Ok(found)
        })
    }?;
    drop(root);
    let Some(owner) = owner else {
        return Ok(Projection {
            owner: None,
            snapshot: Snapshot {
                layers_present: false,
                active_bodies: 0,
                closing_bodies: 0,
            },
        });
    };
    let bodies = unsafe {
        workspace_route::with_typed_entity(&owner, app, m.layers_type, |object, _| {
            let cap = read::<usize>(at(object as usize, m.records_capacity)?)?;
            let pointer = read::<usize>(at(object as usize, m.records_pointer)?)?;
            let len = read::<usize>(at(object as usize, m.records_length)?)?;
            if cap > MAX_BODIES || len > cap {
                return Err("Local Layers body capacity unsupported".into());
            }
            rows(pointer, len, m.record_stride, MAX_BODIES)?;
            let mut bodies = Vec::with_capacity(len);
            for index in 0..len {
                let record = at(pointer, index * m.record_stride)?;
                let closing = match read::<u8>(at(record, m.closing)?)? {
                    0 => false,
                    1 => true,
                    _ => return Err("Local Layers closing state unsupported".into()),
                };
                let body_address = at(record, m.body_entity)?;
                if read::<u32>(body_address)? == 0 {
                    return Err("Local Layers modal body unavailable".into());
                }
                let body = retain(s, read(body_address)?, m.modal_body_type, map)?;
                bodies.push((body, closing));
            }
            Ok(bodies)
        })
    }?;
    let mut snapshot = Snapshot {
        layers_present: true,
        active_bodies: 0,
        closing_bodies: 0,
    };
    for (body, closing) in bodies {
        // Validate actual generation/type only after the parent scope has ended.
        unsafe {
            workspace_route::with_typed_entity(&body, app, m.modal_body_type, |_, _| Ok(()))
        }?;
        if closing {
            snapshot.closing_bodies += 1;
        } else {
            snapshot.active_bodies += 1;
        }
    }
    Ok(Projection {
        owner: Some(owner),
        snapshot,
    })
}

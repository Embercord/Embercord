//! Optional, read-only current secondary-pane ownership projection. No receiver is selected.
//! Prepared only by opt-in observation; it installs and publishes no hook.
use crate::{
    composer_locators::Insertion,
    composer_ui::RowMetadata,
    message_actions::{self, ComposerFacts},
    native_entities::{OwnedStrong, RawEntity, StrongDrop},
    reference_scan::ReferenceScan,
    workspace_route::{self, Facts, Place},
};
use phoenix_hook::x86::{self, Line};
use std::ffi::c_void;

#[derive(Clone, Copy)]
pub(crate) struct Prepared {
    row: RowMetadata,
    entities: ComposerFacts,
    insertion: Insertion,
    clone: usize,
    payload: usize,
    channel: usize,
}
pub(crate) struct Projection {
    pub workspace: Facts,
    pub pane: OwnedStrong,
    /// This pane's normal editor; ownership alone does not prove mounted membership.
    pub model: OwnedStrong,
    pub inline: Option<OwnedStrong>,
    pub channel: u64,
}
fn body(scan: &ReferenceScan<'_, '_>, entry: usize, bound: usize) -> Option<Vec<Line>> {
    let (start, end) = scan.function_bounds(entry)?;
    (start == entry && end.checked_sub(start)? <= bound).then_some(())?;
    Some(x86::disasm(
        scan.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn has(code: &[Line], text: &str) -> bool {
    code.iter().any(|line| line.text == text)
}
fn calls(code: &[Line]) -> impl Iterator<Item = usize> + '_ {
    code.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
}
fn hex_operand(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    usize::from_str_radix(text.strip_prefix(prefix)?.strip_suffix(suffix)?, 16).ok()
}
/// Independently validate the publication's optional clone/drop pair. All addresses and
/// payload offsets originate in the existing installed-image Placement locator.
pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    row: RowMetadata,
    entities: ComposerFacts,
    insertion: Insertion,
) -> Result<Prepared, String> {
    let p = row.placement;
    let payload = p
        .panes_field
        .checked_add(p.secondary_delta)
        .ok_or("Secondary field overflow")?;
    let tag = p
        .secondary_presence
        .checked_sub(payload)
        .ok_or("Secondary tag layout invalid")?;
    // Entity32 precedes one u64 and an Option<bool> niche. Reject another representation.
    if tag != size_of::<RawEntity>() + size_of::<u64>() || p.secondary_none != 2 {
        return Err("Secondary optional Entity representation unavailable".into());
    }
    let update = body(scan, p.secondary_update, 2048).ok_or("Secondary publisher unavailable")?;
    let mut choices = Vec::new();
    for panes_clone in calls(&update) {
        let Some(code) = body(scan, panes_clone, 1024) else {
            continue;
        };
        let Some(clone) = calls(&code).next() else {
            continue;
        };
        for window in code.windows(3) {
            if hex_operand(&window[0].text, "lea rdx,[rsi+", "h]") != Some(p.secondary_delta)
                || !window[1].text.starts_with("lea rcx,")
                || !window[2].text.starts_with("call ")
            {
                continue;
            }
            let Some(optional_clone) = window[2].target else {
                continue;
            };
            let Some(optional) = body(scan, optional_clone, 128) else {
                continue;
            };
            if !has(&optional, &format!("cmp byte ptr [rdx+{tag:X}h],2"))
                || !has(&optional, &format!("mov byte ptr [rsi+{tag:X}h],2"))
            {
                continue;
            }
            for inner in calls(&optional) {
                let Some(inner) = body(scan, inner, 128) else {
                    continue;
                };
                if !has(&inner, "mov rsi,rdx")
                    || !has(&inner, "mov rdi,rcx")
                    || !has(&inner, "mov rbx,[rdx+20h]")
                    || !has(&inner, "mov [rdi+20h],rbx")
                    || !has(&inner, &format!("mov al,[rsi+{tag:X}h]"))
                    || !has(&inner, &format!("mov [rdi+{tag:X}h],al"))
                    || calls(&inner).collect::<Vec<_>>() != [clone]
                {
                    continue;
                }
                // Small drop glue may share unwind bounds with following routines: inspect
                // only its exact cmp / conditional tailcall / ret instruction prefix.
                let drop_witness = calls(&update).any(|drop| {
                    let Some(bytes) = scan.read(drop, 16) else {
                        return false;
                    };
                    let lines = x86::disasm(bytes, drop, 3);
                    lines.len() == 3
                        && lines[0].text == format!("cmp byte ptr [rcx+{tag:X}h],2")
                        && lines[1].text.starts_with("jne ")
                        && lines[1].target == Some(entities.strong_drop)
                        && lines[2].text == "ret"
                });
                if drop_witness {
                    choices.push(clone);
                }
            }
        }
    }
    choices.sort_unstable();
    choices.dedup();
    let [clone] = choices.as_slice() else {
        return Err("Secondary optional ownership path is not uniquely validated".into());
    };
    let clone_code = body(scan, *clone, 1024).ok_or("Secondary Entity clone unavailable")?;
    if !has(&clone_code, "mov rdi,rdx")
        || !has(&clone_code, "mov rsi,rcx")
        || !has(&clone_code, "mov rbx,[rdx+8]")
        || !has(&clone_code, "movlps [rsi],xmm0")
        || !has(&clone_code, "movups [rsi+10h],xmm0")
        || !has(&clone_code, "mov [rsi+8],rbx")
        || !has(&clone_code, "lock inc qword ptr [rbx+8]")
    {
        return Err("Secondary Entity32 owning clone representation unavailable".into());
    }
    let channel = payload
        .checked_add(size_of::<RawEntity>())
        .ok_or("Secondary channel field overflow")?;
    Ok(Prepared {
        row,
        entities,
        insertion,
        clone: *clone,
        payload,
        channel,
    })
}
fn read<T: Copy>(at: usize) -> Result<T, String> {
    let bytes = phoenix_hook::x86::read_memory(at, size_of::<T>())
        .filter(|v| v.len() == size_of::<T>())
        .ok_or("Secondary native field unavailable")?;
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
fn at(base: usize, delta: usize) -> Result<usize, String> {
    base.checked_add(delta)
        .ok_or_else(|| "Secondary native address overflow".into())
}
unsafe fn retain(
    s: &Prepared,
    raw: RawEntity,
    expected: [u64; 2],
    map: u64,
) -> Result<OwnedStrong, String> {
    if raw.lo == 0 || map == 0 || raw.rest[0] != map || raw.rest[1..] != expected {
        return Err("Secondary Entity identity/type unavailable".into());
    }
    type Clone = unsafe extern "C" fn(*mut RawEntity, *const RawEntity) -> *mut RawEntity;
    let mut owned = RawEntity::default();
    unsafe { std::mem::transmute::<usize, Clone>(s.clone)(&raw mut owned, &raw) };
    let drop = unsafe { std::mem::transmute::<usize, StrongDrop>(s.entities.strong_drop) };
    let owned = unsafe { OwnedStrong::from_raw(owned, drop) }
        .ok_or("Secondary Entity clone unavailable")?;
    let copy = owned.as_raw();
    if copy.lo != raw.lo || copy.hi != raw.hi || copy.rest != raw.rest {
        return Err("Secondary Entity clone identity mismatch".into());
    }
    Ok(owned)
}
/// Outer Err means unavailable; Ok(None) proves the optional absent niche. All returned
/// Entities own independent references. No view pointer, map borrow or Workspace lease escapes.
/// # Safety
/// Call synchronously on the native UI thread with live Window/App, outside an Entity-map or
/// ChatPane mutable lease. The caller must establish mounted/source eligibility separately.
pub(crate) unsafe fn project(
    s: &Prepared,
    window: *mut c_void,
    app: *mut c_void,
) -> Result<Option<Projection>, String> {
    let projected = unsafe {
        workspace_route::with_current(window, app, |workspace| {
            let facts = workspace.facts();
            if facts.favorites
                || facts.overlay_discriminant.is_some()
                || !matches!(facts.place, Place::Home | Place::Guild(1..))
                || matches!(facts.place, Place::Guild(373))
            {
                return Err("Secondary projection navigation domain unsupported".into());
            }
            let object = workspace.object() as usize;
            let tag = read::<u8>(at(object, s.row.placement.secondary_presence)?)?;
            if tag == s.row.placement.secondary_none {
                return Ok(None);
            }
            if tag > 1 {
                return Err("Secondary optional tag unsupported".into());
            }
            let raw = read::<RawEntity>(at(object, s.payload)?)?;
            let pane = retain(s, raw, s.entities.pane_type, workspace.as_raw().rest[0])?;
            let channel = read::<u64>(at(object, s.channel)?)?;
            if channel == 0 {
                return Err("Secondary channel unavailable".into());
            }
            Ok(Some((facts, pane, channel)))
        })
    }?;
    let Some((workspace, pane, channel)) = projected else {
        return Ok(None);
    };
    // Enter the typed ChatPane scope only after releasing the Workspace scope.
    let (model, inline) = unsafe {
        message_actions::with_chat_pane_entity(
            pane.as_raw(),
            window,
            app,
            |owner| -> Result<_, String> {
                let object = owner.view() as usize;
                if read::<u8>(at(object, s.row.placement.owner_field)?)?
                    != s.row.placement.secondary
                    || read::<u32>(object)? != s.insertion.channel_tag
                    || read::<u64>(at(object, s.insertion.channel_offset)?)? != channel
                {
                    return Err("Secondary typed pane/channel mismatch".into());
                }
                let raw = read::<RawEntity>(at(object, s.row.row.entity_offset)?)?;
                let model = retain(s, raw, s.insertion.model_type, pane.as_raw().rest[0])?;
                let inline = owner
                    .editing_editor()
                    .ok_or("Secondary inline projection unavailable")?;
                Ok((model, inline))
            },
        )
    }
    .ok_or("Secondary typed ChatPane lease unavailable")??;
    Ok(Some(Projection {
        workspace,
        pane,
        model,
        inline,
        channel,
    }))
}

//! Official main composer control contributions. Uses the actual owned native controls vector.
use serde::{Deserialize, Serialize};
use super::{FRAME, Frame, FrameGuard, INSTALLED, REGISTRY, render_controls};
use crate::{
    command_runtime::official_locators::{self, Build, Composer, Digest},
    composer_insertion_locators::{self, Seed},
    gpui::{RawAnyElement, RawDiv},
    native_entities::{RawContext, RawEntity},
    reference_scan::ReferenceScan,
    workspace_route::{self, OfficialPrimaryPane},
};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    mem::MaybeUninit,
    ptr,
    sync::{OnceLock, atomic::Ordering},
};

const RENDER: &[u8] = b"\x56\x48\x83\xec\x70\x48\x89\xce\x48\x8b\x8c\x24\xa8\x00\x00\x00\x4c\x8b\x94\x24\xa0\x00\x00\x00";

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    site: usize,
    target: usize,
}

fn checked_body(image: &Image<'_>, at: usize, digest: &str) -> Option<Vec<x86::Line>> {
    let (begin, end) = image.function_bounds(at)?;
    let size = end.checked_sub(begin)?;
    if begin != at || size > 0xa000 || !image.is_code(begin) {
        return None;
    }
    let bytes = image.read(begin, size)?;
    (embercord_core::install::sha256(bytes) == digest)
        .then(|| x86::disasm(bytes, begin, usize::MAX))
}

fn unique<T>(values: impl Iterator<Item = T>) -> Option<T> {
    let mut values = values;
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn direct_call(line: &x86::Line) -> Option<Call> {
    (line.len == 5 && line.text.starts_with("call ")).then_some(Call {
        site: line.addr,
        target: line.target?,
    })
}

fn legacy_sites(scan: &ReferenceScan<'_, '_>) -> Option<(Call, Call, ControlProducer)> {
    let wrapper = unique(scan.find_bytes(RENDER).into_iter().filter_map(|at| {
        checked_body(
            scan,
            at,
            "6f84fd7bb6e0c8eab78f2ed11af02ab94f5f96e079883e876b809685199b568d",
        )
    }))?;
    let render = unique(wrapper.iter().filter_map(direct_call))?;
    let body = checked_body(
        scan,
        render.target,
        "656273f7dacff3900ff980fc72479772eea600d70b0ce572060bbc2eb3eeab09",
    )?;
    let row = unique(body.windows(3).filter_map(|code| {
        if code[0].text != "lea rcx,[rbp+15A0h]" || code[1].text != "lea rdx,[rbp+1DA0h]" {
            return None;
        }
        let call = direct_call(&code[2])?;
        checked_body(
            scan,
            call.target,
            "0150608621c758cbf5563a6113d262b659c1dc49fcb0c47c9020952849019d81",
        )?;
        Some(call)
    }))?;
    // Both native producers append to the same vector that the ordinary row then consumes.
    let append = body
        .windows(3)
        .filter_map(|code| {
            (code[0].text == "lea rcx,[rbp+27A8h]" && code[1].text == "mov rdx,r15")
                .then(|| direct_call(&code[2]).map(|call| call.target))
                .flatten()
        })
        .collect::<Vec<_>>();
    let [first, second] = append.as_slice() else {
        return None;
    };
    if first != second {
        return None;
    }
    checked_body(
        scan,
        *first,
        "5f057a3a8a6ae925d40c2e6db5c543098e6ecd270c359304604d9f7b3b7ab338",
    )?;
    Some((render, row, ControlProducer::Append(*first)))
}

// Compact control assembly bodies, indexed by [`Build`]. 2.0.102170 keeps every
// length, offset and call join; only relocated addresses change the digests. The
// render wrapper embeds none and is shared.
const OWNER: Digest = [
    "b5f8bbbd9401f021ea0536740bbedb49c111d17abc183ee814b2badb2249c5d8",
    "6c867af0a60784768107731e1c0037f2da68481793e50937541f747b7c559ca5",
];
const INSTALL: Digest = [
    "66f79844adafe9503f472e16e376575f4ce83645ae809987df3de5a6b567687a",
    "9ec484454be6ca764152c64d4ec32d601706549751d14aa54e60cc546baa0236",
];
const RETAIN: Digest = [
    "392c18b44cefd19616d540c7570db6fb3736e4b275accc0e293d870f76a5e62b",
    "7c88f86f38cc4deddb84422feaa20fa9252569170fe309f625d9c013cf671760",
];
const RENDER_BODY: Digest = [
    "f1208d971709c358b953135a1250c2c1bbd1c283bcb39f9ebc87163896d4b224",
    "21200ed7d470ec1de183dfdf709679e2c4d1d6d70d42470d730f200443b54bcf",
];
const ROW: Digest = [
    "1b2ab64d576de671778c11fd896cb03341e937f7ba736a79c521626af8055d73",
    "d915c00d66e8dc5b71fb563eee6162f1bc8f395af4285f787ee5693d176d2c5b",
];
const GROW: Digest = [
    "01e4eb0bc8d4b365f0ef6d0f84a4d0ef641ce9a22500c98a4304955728d13844",
    "4ca65cadc013324a5b8d29a3126c6ecb503357e47a074f25e4744298dbd5a08f",
];
const RESERVE: Digest = [
    "5c4f42276306eac20b8fa19fe0b7a7517745bd3c911f702ae65541db2da8a41d",
    "6411848923d52f20a9f314fca7c305b4a6461d5d56c5ce6cb98a92ade54009d0",
];

fn compact_sites(scan: &ReferenceScan<'_, '_>) -> Option<(Call, Call, ControlProducer)> {
    let wrapper = unique(scan.find_bytes(RENDER).into_iter().filter_map(|entry| {
        checked_body(
            scan,
            entry,
            "014c3aeb9e283c08e7303eaf27702650f765ec19d78f523ef992da3dd6322e43",
        )
    }))?;
    let wrapper_entry = wrapper.first()?.addr;
    // The table owner selects the signed build; every later body must match it.
    let (table, build) =
        unique(
            scan.find_bytes(&wrapper_entry.to_le_bytes())
                .into_iter()
                .filter_map(|slot| {
                    let table = slot.checked_sub(0x48)?;
                    let (owner, build) =
                        unique(scan.code_refs(table..table + 1).into_iter().filter_map(|r| {
                            if r.line.addr != r.function.checked_add(0x765)?
                                || !r.line.text.starts_with("lea rdx,[")
                            {
                                return None;
                            }
                            Build::ALL.into_iter().find_map(|build| {
                                checked_body(scan, r.function, OWNER[build as usize])
                                    .map(|owner| (owner, build))
                            })
                        }))?;
                    let install = owner
                        .iter()
                        .find(|line| line.addr == owner[0].addr + 0x776)?;
                    let install = checked_body(
                        scan,
                        direct_call(install)?.target,
                        INSTALL[build as usize],
                    )?;
                    let retain = install
                        .iter()
                        .find(|line| line.addr == install[0].addr + 0x3c)?;
                    checked_body(scan, direct_call(retain)?.target, RETAIN[build as usize])?;
                    Some((table, build))
                }),
        )?;
    scan.read(table, 0x68)?;
    let render = unique(wrapper.iter().filter_map(direct_call))?;
    let body = checked_body(scan, render.target, RENDER_BODY[build as usize])?;
    let instruction = |offset| body.iter().find(|line| line.addr == render.target + offset);
    let row = direct_call(instruction(0x7df5)?)?;
    // Both branches append 0x20-byte initialized elements to this Vec and transfer its
    // three words into the ordinary Div assembler. Keep allocation native.
    for (offset, text) in [
        (0x52f1, "lea rax,[rbp+29A8h]"),
        (0x55c5, "shl rcx,5"),
        (0x55e3, "mov [rbp+29B8h],r12"),
        (0x562d, "shl rcx,5"),
        (0x564b, "mov [rbp+29B8h],r12"),
        (0x7dc3, "lea r8,[rbp+17D0h]"),
        (0x7dce, "movups xmm0,[rbp+29A8h]"),
        (0x7dd5, "movaps [r8],xmm0"),
        (0x7de7, "lea rcx,[rbp+1F40h]"),
        (0x7dee, "lea rdx,[rbp+0F60h]"),
    ] {
        if instruction(offset)?.text != text {
            return None;
        }
    }
    checked_body(scan, row.target, ROW[build as usize])?;
    let grow = direct_call(instruction(0x55b5)?)?.target;
    if direct_call(instruction(0x561d)?)?.target != grow {
        return None;
    }
    let reserve = checked_body(scan, grow, GROW[build as usize])?;
    checked_body(
        scan,
        direct_call(reserve.iter().find(|line| line.addr == grow + 0x1c)?)?.target,
        RESERVE[build as usize],
    )?;
    Some((render, row, ControlProducer::Grow(grow)))
}

#[repr(C)]
struct OwnedControls {
    capacity: usize,
    data: *mut RawAnyElement,
    len: usize,
}
type Render = unsafe extern "C" fn(
    *mut RawAnyElement,
    *mut u8,
    u64,
    *mut c_void,
    *mut c_void,
    *mut RawContext,
) -> *mut RawAnyElement;
type Assemble = unsafe extern "C" fn(*mut RawDiv, *mut RawDiv, *mut OwnedControls) -> *mut RawDiv;
type Append = unsafe extern "C" fn(*mut OwnedControls, *mut RawAnyElement);
type Grow = unsafe extern "C" fn(*mut OwnedControls);
crate::fn_ptr_addr!(Render, render_addr);
crate::fn_ptr_addr!(Assemble, assemble_addr);
crate::fn_ptr_addr!(Append, append_addr);
crate::fn_ptr_addr!(Grow, grow_addr);
enum ControlProducer {
    Append(usize),
    Grow(usize),
}
#[derive(Serialize, Deserialize)]
enum ControlInsert {
    #[serde(with = "append_addr")]
    Append(Append),
    #[serde(with = "grow_addr")]
    Grow(Grow),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    render_call: Call,
    row_call: Call,
    symbols: Symbols,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Symbols {
    pane: OfficialPrimaryPane,
    #[serde(with = "render_addr")]
    render: Render,
    #[serde(with = "assemble_addr")]
    row: Assemble,
    insert: ControlInsert,
    entity_offset: usize,
    model_type: [u64; 2],
    blocked_fields: [usize; 2],
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();

pub(crate) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    composer: &Composer,
) -> Result<Prepared, String> {
    let (render, row, producer) = legacy_sites(scan)
        .or_else(|| compact_sites(scan))
        .ok_or("Official composer controls assembly changed")?;
    if size_of::<RawAnyElement>() != 0x20 || size_of::<OwnedControls>() != 0x18 {
        return Err("Official owned controls layout changed".into());
    }
    let clear = official_locators::composer_clear_target(scan, composer)?;
    let rte = composer_insertion_locators::locate(
        scan,
        Seed {
            clear,
            entity_read: composer.entity_read,
            text_pointer: composer.text_pointer_offset,
            text_length: composer.text_length_offset,
        },
    )?;
    let pane = OfficialPrimaryPane::prepare(scan)?;
    // SAFETY: immutable discovery joins the exact live Render, owned Vec assembly and append
    // bodies to their native callers. The independently typed replacement profile supplies flags.
    Ok(unsafe {
        Prepared {
            render_call: render,
            row_call: row,
            symbols: Symbols {
                pane,
                render: std::mem::transmute::<usize, Render>(render.target),
                row: std::mem::transmute::<usize, Assemble>(row.target),
                insert: match producer {
                    ControlProducer::Append(at) => {
                        ControlInsert::Append(std::mem::transmute::<usize, Append>(at))
                    }
                    ControlProducer::Grow(at) => {
                        ControlInsert::Grow(std::mem::transmute::<usize, Grow>(at))
                    }
                },
                entity_offset: composer.entity_offset,
                model_type: rte.model_type,
                blocked_fields: rte.blocked_fields,
            },
        }
    })
}

/// Attach the two exact original call sites during suspended entry. Any partial attachment
/// remains pure forwarding until both calls are committed.
pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let error = "Official composer controls attachment refused";
    let calls = [
        (prepared.render_call, rendered as *const () as usize),
        (prepared.row_call, assemble as *const () as usize),
    ];
    for (call, _) in calls {
        if image
            .read(call.site, 5)
            .and_then(|bytes| x86::call_target(image, bytes, call.site))
            != Some((5, call.target))
        {
            return Err(error.into());
        }
    }
    SYMBOLS.set(prepared.symbols).map_err(|_| error)?;
    for (call, wrapper) in calls {
        if unsafe { image.hook_call(call.site, &[], wrapper) }.map_err(|_| error)? != call.target {
            return Err(error.into());
        }
    }
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

unsafe extern "C" fn rendered(
    out: *mut RawAnyElement,
    view: *mut u8,
    channel: u64,
    props: *mut c_void,
    window: *mut c_void,
    context: *mut RawContext,
) -> *mut RawAnyElement {
    let host = SYMBOLS.get().unwrap();
    let frame =
        std::panic::catch_unwind(|| unsafe { primary(host, view, channel, window, context) })
            .ok()
            .flatten();
    let _guard = FrameGuard(FRAME.with(|slot| slot.replace(frame)));
    unsafe { (host.render)(out, view, channel, props, window, context) }
}

unsafe fn primary(
    host: &Symbols,
    view: *mut u8,
    channel: u64,
    window: *mut c_void,
    context: *mut RawContext,
) -> Option<Frame> {
    if !super::available()
        || view.is_null()
        || context.is_null()
        || channel == 0
        || !REGISTRY.lock().ok()?.slots.iter().any(Option::is_some)
    {
        return None;
    }
    let context = unsafe { &*context };
    // Only the ordinary ChannelMessage variant initializes the view's channel ID at +8.
    if unsafe { view.cast::<u32>().read_unaligned() } != 1
        || unsafe { view.add(8).cast::<u64>().read_unaligned() } != channel
        || !unsafe { host.pane.matches(window, context.app, &context.weak) }
        || unsafe { workspace_route::official_selection(window, context.app) }
            .ok()?
            .channel
            != Some(channel)
    {
        return None;
    }
    Some(Frame {
        owner: view,
        channel,
        window,
        app: context.app,
        disabled: None,
    })
}

unsafe extern "C" fn assemble(
    out: *mut RawDiv,
    div: *mut RawDiv,
    list: *mut OwnedControls,
) -> *mut RawDiv {
    let host = SYMBOLS.get().unwrap();
    if let Some(frame) = FRAME.with(|slot| *slot.borrow()) {
        let _ = std::panic::catch_unwind(|| unsafe { prepend_controls(host, frame, list) });
    }
    unsafe { (host.row)(out, div, list) }
}

unsafe fn prepend_controls(host: &Symbols, frame: Frame, list: *mut OwnedControls) {
    let Some(list) = (unsafe { list.as_mut() }) else {
        return;
    };
    if list.len == 0
        || list.len >= 64
        || list.capacity < list.len
        || list.data.is_null()
        || !list.data.is_aligned()
    {
        return;
    }
    let entity = unsafe {
        frame
            .owner
            .add(host.entity_offset)
            .cast::<RawEntity>()
            .read_unaligned()
    };
    #[cfg(feature = "native-development-hooks")]
    crate::composer_lifecycle::official::observation::primary(frame.window, frame.app, entity);
    if unsafe {
        workspace_route::composer_blocked(&entity, frame.app, host.model_type, host.blocked_fields)
    } != Some(false)
    {
        return;
    }
    render_controls(frame, |mut element| {
        // SAFETY: both native routes grow the same Vec with the host allocator. The moves
        // preserve each element's ownership and finish before native assembly consumes the Vec.
        unsafe {
            let len = list.len;
            match host.insert {
                ControlInsert::Append(append) => {
                    append(list, &raw mut element);
                    let mut last = MaybeUninit::<RawAnyElement>::uninit();
                    ptr::copy_nonoverlapping(list.data.add(len), last.as_mut_ptr(), 1);
                    ptr::copy(list.data, list.data.add(1), len);
                    ptr::copy_nonoverlapping(last.as_ptr(), list.data, 1);
                }
                ControlInsert::Grow(grow) => {
                    if len == list.capacity {
                        grow(list);
                    }
                    ptr::copy(list.data, list.data.add(1), len);
                    list.data.write(element);
                    list.len = len + 1;
                }
            }
        }
        true
    });
}


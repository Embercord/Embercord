//! Opt-in observation of the MessageRow factory or the selected-message menu scheduler.
//! Private direct calls only. No global registry hook or retained native data.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::c_void,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Site {
    call: usize,
    target: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    factory: Option<[Site; 3]>,
    schedule: Option<Site>,
}

// These hashes describe complete PE functions, including all RIP-relative displacements.
// The addresses come exclusively from source Locations, direct calls and returned vtable.
// This one-image diagnostic deliberately refuses even an instruction-preserving relink.
fn body(image: &Image<'_>, entry: usize, digest: &str) -> Option<Vec<x86::Line>> {
    let (begin, end) = image.function_bounds(entry)?;
    if begin != entry || !image.is_code(begin) || end.checked_sub(begin)? > 0x2000 {
        return None;
    }
    let bytes = image.read(begin, end - begin)?;
    (embercord_core::install::sha256(bytes) == digest)
        .then(|| x86::disasm(bytes, begin, usize::MAX))
}

fn callee(lines: &[x86::Line], index: usize) -> Option<Site> {
    let line = lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .nth(index)?;
    (line.len == 5).then_some(Site {
        call: line.addr,
        target: line.target?,
    })
}

fn source_anchor(
    s: &ReferenceScan<'_, '_>,
    source: &[u8],
    line: u32,
    column: u32,
) -> Option<x86::CodeRef> {
    let mut anchors = Vec::new();
    for path in s.find_bytes(source) {
        for loc in s.pointers_to(path) {
            if s.read_usize(loc + 8) == Some(source.len())
                && s.read_u32(loc + 16) == Some(line)
                && s.read_u32(loc + 20) == Some(column)
            {
                anchors.extend(s.code_refs(loc..loc + 1));
            }
        }
    }
    let [anchor]: [x86::CodeRef; 1] = anchors.try_into().ok()?;
    Some(anchor)
}

fn locate_schedule(s: &ReferenceScan<'_, '_>) -> Option<Site> {
    const SOURCE: &[u8] = br"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat/src\chat\pane_pickers.rs";
    let anchor = source_anchor(s, SOURCE, 1288, 26)?;
    let picker = body(
        s,
        anchor.function,
        "5c61befb7232185250b93bb9a280d143bebcaa33da8193b3d170c09f63849acd",
    )?;
    // The penultimate call moves the menu state into a private scheduling wrapper.
    // The final call is a separate follow-up, and does not consume any return value.
    let site = callee(&picker, 25)?;
    let schedule = body(
        s,
        site.target,
        "aa485b97907f8705f36196d488b8f0bb56e75f89ea27d3e6ab5bfbf34739ed59",
    )?;
    body(
        s,
        callee(&schedule, 0)?.target,
        "b34a4f697ffcba039875a7e2ed53c947eb494ce8333f2b54af953c49a4e1d5f2",
    )?;
    Some(site)
}

fn locate(s: &ReferenceScan<'_, '_>) -> Option<[Site; 3]> {
    const SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat/src/lib.rs";
    let anchor = source_anchor(s, SOURCE, 305, 7)?;
    let module = body(
        s,
        anchor.function,
        "fc3d5ede87e976638964d230fab78bacbc85f7397118123ccc0db893fcf7595e",
    )?;
    let at = module
        .iter()
        .position(|line| line.addr == anchor.line.addr)?;
    let constructor = module.get(at.checked_sub(1)?)?.target?;
    let registrar = module.get(at + 2)?.target?;
    // lea rdx,constructor / lea r8,Location / mov rcx,rsi / call registrar.
    // Its first direct call returns the pointer tested before the conditional second call.
    let registration = body(
        s,
        registrar,
        "53d7ca5c8daa8f0012e40e1f424244de2b5c609994b9d0b507d1e103118c5c23",
    )?;
    let lookup = callee(&registration, 0)?;
    let insert = body(
        s,
        callee(&registration, 1)?.target,
        "e90701a06aa6126655d0fcf52ff1b901227a641482495e52167f07f80fa5141d",
    )?;
    let key = registration.iter().find_map(|line| line.target)?;
    if insert.iter().find_map(|line| line.target)? != key
        || s.read(key, 16)? != b"\x0f\xb9\xe5\xcb\xe4\xde\xc8\x3d\x85\xb2\x2a\x92\x02\xab\x1c\x6d"
    {
        return None;
    }
    let getter = body(
        s,
        lookup.target,
        "acdcd8910dae375597769d1d604e647e2535236040313ffae70087cfcbd71028",
    )?;
    body(
        s,
        callee(&getter, 0)?.target,
        "8a28aeb5f9470d6f5c4dac5dff84d994be1261ede7b8607647042a5b80b6800c",
    )?;
    // Factory first initializes 48 bytes via RCX, then allocates and returns RAX/RDX.
    // Observe only the initializer. The native caller retains the entire fat return.
    let factory = body(
        s,
        constructor,
        "7acb9304faf6e2095cda5e35b5a50e28379b9235ee063745801bdf7d8de41bf2",
    )?;
    let init = callee(&factory, 0)?;
    body(
        s,
        init.target,
        "bb2d99b043b4c2898151a1c9e7b6f45d3a20d9ee6918912ed75de2ac416dd303",
    )?;
    let table = factory
        .iter()
        .find(|line| line.text.starts_with("lea rdx,"))?
        .target?;
    if s.read_usize(table + 8)? != 48 || s.read_usize(table + 16)? != 8 {
        return None;
    }
    // First component method: after __chkstk, its first ordinary call takes only RCX/RDX
    // and returns a packed scalar in RAX. No conditional branch precedes this witness.
    let method = body(
        s,
        s.read_usize(table + 24)?,
        "f1c6a09f60085f69937a42a6e490a2b3b5214bcf637a4331bf42ce9e1214c786",
    )?;
    let flags = callee(&method, 1)?;
    body(
        s,
        flags.target,
        "87efe2b5ec1d682feb8c5ec1b8b75d0a3c0533cef6b7083c415f2ed38b1d5096",
    )?;
    Some([lookup, init, flags])
}

pub(crate) fn prepare(s: &ReferenceScan<'_, '_>) -> Result<Option<Prepared>, String> {
    let enabled = |key: &str| std::env::var_os(key).is_some_and(|v| v == "1");
    if !enabled("EMBERCORD_MESSAGE_CLICK_DIAGNOSTICS") {
        return Ok(None);
    }
    let factory = enabled("EMBERCORD_MESSAGE_ROW_SELECTION")
        .then(|| locate(s).ok_or("MessageRow selection diagnostic preparation refused"))
        .transpose()?;
    let schedule = enabled("EMBERCORD_MESSAGE_MENU_SCHEDULE")
        .then(|| locate_schedule(s).ok_or("Message menu schedule diagnostic preparation refused"))
        .transpose()?;
    Ok((factory.is_some() || schedule.is_some()).then_some(Prepared { factory, schedule }))
}

type Lookup = unsafe extern "C" fn(*const c_void, *const c_void) -> *const c_void;
type Init = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type Flags = unsafe extern "C" fn(*const c_void, u64) -> u64;
static ORIGINAL: OnceLock<(Lookup, Init, Flags)> = OnceLock::new();
static ATTACHED: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicU8 = AtomicU8::new(0);
const VACANT: u8 = 1;
const OCCUPIED: u8 = 2;
const FACTORY: u8 = 4;
const COMPONENT: u8 = 8;
const RETRY_WRITE: u8 = 16;

unsafe extern "C" fn lookup(registry: *const c_void, key: *const c_void) -> *const c_void {
    // SAFETY: original published before the first site is attached. Only test nullness.
    let result = unsafe { (ORIGINAL.get().unwrap().0)(registry, key) };
    PENDING.fetch_or(
        if result.is_null() { VACANT } else { OCCUPIED },
        Ordering::Release,
    );
    result
}
unsafe extern "C" fn init(out: *mut c_void) -> *mut c_void {
    PENDING.fetch_or(FACTORY, Ordering::Release);
    // SAFETY: native out pointer is immediately forwarded unchanged, with no reads.
    unsafe { (ORIGINAL.get().unwrap().1)(out) }
}
unsafe extern "C" fn flags(receiver: *const c_void, word: u64) -> u64 {
    PENDING.fetch_or(COMPONENT, Ordering::Release);
    // SAFETY: pass both native input words through without inspecting or storing them.
    unsafe { (ORIGINAL.get().unwrap().2)(receiver, word) }
}

pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if let Some(sites) = prepared.factory {
        attach_factory(image, sites)?;
    }
    if let Some(site) = prepared.schedule {
        menu::attach_schedule(image, site)?;
    }
    Ok(())
}

fn attach_factory(image: &Image<'static>, sites: [Site; 3]) -> Result<(), String> {
    let refused = "MessageRow selection diagnostic attachment refused";
    for site in sites {
        let code = image.read(site.call, 5).ok_or(refused)?;
        if x86::call_target(image, code, site.call) != Some((5, site.target)) {
            return Err(refused.into());
        }
    }
    // SAFETY: complete callees and their specific callers proved above. Suspended startup
    // excludes execution/writes. Even partial installation can always forward natively.
    let originals = unsafe {
        (
            std::mem::transmute::<usize, Lookup>(sites[0].target),
            std::mem::transmute::<usize, Init>(sites[1].target),
            std::mem::transmute::<usize, Flags>(sites[2].target),
        )
    };
    ORIGINAL.set(originals).map_err(|_| refused)?;
    for (site, observer) in
        sites
            .into_iter()
            .zip([lookup as *const (), init as *const (), flags as *const ()])
    {
        // SAFETY: each observer forwards this specific call's exact ABI once.
        if unsafe { image.hook_call(site.call, &[], observer as usize) }.map_err(|_| refused)?
            != site.target
        {
            return Err(refused.into());
        }
    }
    ATTACHED.store(true, Ordering::Release);
    Ok(())
}

#[derive(Default)]
struct Receipt {
    lookup: u8,
    constructors: u8,
    reactive: u8,
    checks: u8,
    writes: u8,
    failures: u8,
}

// Existing UI reconciliation only. Coalesce repeated calls into one presence bit per batch.
// Preference reconciliation supplies an explicit control even if neither method was reached.
pub(crate) fn flush(check: bool) {
    const LIMIT: u8 = 16;
    static RECEIPT: OnceLock<Mutex<Receipt>> = OnceLock::new();
    if !ATTACHED.load(Ordering::Acquire) || (!check && PENDING.load(Ordering::Acquire) == 0) {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let Ok(mut r) = RECEIPT.get_or_init(Default::default).try_lock() else {
            return;
        };
        if !ATTACHED.load(Ordering::Acquire) {
            return;
        }
        let bits = PENDING.swap(0, Ordering::AcqRel);
        r.lookup |= bits & (VACANT | OCCUPIED);
        r.constructors += u8::from(bits & FACTORY != 0);
        r.reactive += u8::from(bits & COMPONENT != 0);
        r.checks += u8::from(check);
        let data = serde_json::json!({
            "attached": true, "lookup_vacant": r.lookup & VACANT != 0,
            "lookup_occupied": r.lookup & OCCUPIED != 0,
            "constructor_batches": r.constructors, "reactive_batches": r.reactive,
            "ui_checks": r.checks, "capped": r.writes + 1 == LIMIT
        });
        if embercord_core::data_directory().is_ok_and(|dir| {
            std::fs::write(dir.join("message-row-selection.json"), data.to_string()).is_ok()
        }) {
            r.writes += 1;
        } else {
            r.failures += 1;
            // Retry the already accumulated snapshot, never re-count its observed batches.
            PENDING.fetch_or(RETRY_WRITE, Ordering::Release);
        }
        if r.writes == LIMIT || r.failures == 3 {
            ATTACHED.store(false, Ordering::Release);
        }
    });
}

/// Native stack receipts at verified message UI boundaries. They contain only offsets
/// in the signed host's executable sections.
pub(crate) mod menu {
    use super::{Image, Mutex, OnceLock, Site, c_void, x86};
    use std::{ops::Range, ptr};
    use windows_sys::Win32::System::Diagnostics::Debug::RtlCaptureStackBackTrace;

    struct Witness<const N: usize> {
        image_base: usize,
        code: Vec<Range<usize>>,
        returns: [usize; N],
        filename: &'static str,
        samples: Mutex<Vec<Vec<u32>>>,
    }
    static WITNESS: OnceLock<Witness<2>> = OnceLock::new();
    static SCHEDULE: OnceLock<Witness<1>> = OnceLock::new();
    static CHAT_ROW: OnceLock<Witness<1>> = OnceLock::new();
    static OLDEST_ROW: OnceLock<Witness<1>> = OnceLock::new();

    fn write(filename: &str, samples: &[Vec<u32>]) {
        if let Ok(directory) = embercord_core::data_directory() {
            let data = serde_json::json!({"attached": true, "host_return_rvas": samples});
            let _ = std::fs::write(directory.join(filename), data.to_string());
        }
    }

    pub(crate) fn arm(image: &Image<'_>, returns: [usize; 2]) {
        if std::env::var_os("EMBERCORD_MESSAGE_MENU_WITNESS").as_deref()
            != Some(std::ffi::OsStr::new("1"))
        {
            return;
        }
        let filename = "message-menu-witness.json";
        if let Some(witness) = prepare_witness(image, returns, filename)
            && WITNESS.set(witness).is_ok()
        {
            write(filename, &[]);
        }
    }

    fn prepare_witness<const N: usize>(
        image: &Image<'_>,
        returns: [usize; N],
        filename: &'static str,
    ) -> Option<Witness<N>> {
        let (image_base, _, _) = image.pdata?;
        if !returns.iter().all(|&address| image.is_code(address)) {
            return None;
        }
        let code = image
            .segments
            .iter()
            .filter(|section| section.executable)
            .map(|section| section.addr..section.addr + section.bytes.len())
            .collect();
        Some(Witness {
            image_base,
            code,
            returns,
            filename,
            samples: Mutex::new(Vec::new()),
        })
    }

    // RCX = pane, RDX = moved 0xc0-byte state, R8 and R9 = native context pointers.
    // The verified wrapper performs the copy, then calls its helper with RCX/R8/R9/copy.
    // No stack arguments, FP inputs or consumed return values at this private site.
    type Schedule = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void);
    static ORIGINAL_SCHEDULE: OnceLock<Schedule> = OnceLock::new();

    unsafe extern "C" fn schedule(
        pane: *mut c_void,
        state: *mut c_void,
        first: *mut c_void,
        second: *mut c_void,
    ) {
        let _ = std::panic::catch_unwind(|| capture(SCHEDULE.get()));
        // SAFETY: published before patching. Forward ownership exactly once, with no reads.
        unsafe { (ORIGINAL_SCHEDULE.get().unwrap())(pane, state, first, second) }
    }

    pub(super) fn attach_schedule(image: &Image<'static>, site: Site) -> Result<(), String> {
        let refused = "Message menu schedule diagnostic attachment refused";
        let filename = "message-menu-schedule.json";
        let code = image.read(site.call, 5).ok_or(refused)?;
        if x86::call_target(image, code, site.call) != Some((5, site.target)) {
            return Err(refused.into());
        }
        let witness = prepare_witness(image, [site.call + 5], filename).ok_or(refused)?;
        // SAFETY: both full bodies were validated on the immutable image. Suspended startup
        // excludes concurrent calls and writes. The original remains available on refusal.
        let original = unsafe { std::mem::transmute::<usize, Schedule>(site.target) };
        ORIGINAL_SCHEDULE.set(original).map_err(|_| refused)?;
        // SAFETY: schedule forwards exactly this call's four opaque Win64 arguments.
        if unsafe { image.hook_call(site.call, &[], schedule as *const () as usize) }
            .map_err(|_| refused)?
            != site.target
        {
            return Err(refused.into());
        }
        SCHEDULE.set(witness).map_err(|_| refused)?;
        write(filename, &[]);
        Ok(())
    }

    pub(crate) fn observe() {
        capture(WITNESS.get());
    }

    pub(crate) fn arm_chat_row(image: &Image<'_>, return_address: usize) {
        if !std::env::var_os("EMBERCORD_OFFICIAL_CHAT_ROW_STACK").is_some_and(|value| value == "1")
        {
            return;
        }
        let filename = "official-chat-row-stack.json";
        if let Some(witness) = prepare_witness(image, [return_address], filename)
            && CHAT_ROW.set(witness).is_ok()
        {
            write(filename, &[]);
        }
    }

    pub(crate) fn observe_chat_row() {
        capture(CHAT_ROW.get());
    }

    pub(crate) fn arm_oldest_row(image: &Image<'_>, return_address: usize) {
        if !crate::message_logger_window::requested()
            || !std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_OLDEST_STACK")
                .is_some_and(|value| value == "1")
        {
            return;
        }
        let filename = "message-logger-oldest-row-stack.json";
        if let Some(witness) = prepare_witness(image, [return_address], filename)
            && OLDEST_ROW.set(witness).is_ok()
        {
            write(filename, &[]);
        }
    }

    pub(crate) fn oldest_row_armed() -> bool {
        OLDEST_ROW.get().is_some()
    }

    pub(crate) fn observe_oldest_row() {
        capture(OLDEST_ROW.get());
    }

    fn capture<const N: usize>(witness: Option<&Witness<N>>) {
        let Some(witness) = witness else { return };
        let Ok(mut samples) = witness.samples.try_lock() else {
            return;
        };
        if samples.len() >= 2 {
            return;
        }
        // Retain enough frames to find the native caller past any dispatch wrappers.
        let mut frames = [ptr::null_mut::<c_void>(); 32];
        // SAFETY: the OS writes at most the specified number of entries to this local array.
        let count = unsafe {
            RtlCaptureStackBackTrace(0, frames.len() as u32, frames.as_mut_ptr(), ptr::null_mut())
        } as usize;
        let offsets = frames[..count.min(frames.len())]
            .iter()
            .map(|&frame| frame as usize)
            // A sample starts at the known native call return. An empty sample records only
            // that the selected-message boundary ran without a usable unwind.
            .skip_while(|address| !witness.returns.contains(address))
            .take_while(|address| witness.code.iter().any(|range| range.contains(address)))
            .filter_map(|address| u32::try_from(address.checked_sub(witness.image_base)?).ok())
            .collect();
        samples.push(offsets);
        write(witness.filename, &samples);
    }
}


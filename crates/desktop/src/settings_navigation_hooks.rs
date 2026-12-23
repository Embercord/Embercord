//! Strict official navigation invalidation at native call sites. Attachment is not invoked here.
//! Native argument/result transport belongs to the shared pre-call assembly observer.
#![cfg(all(windows, target_arch = "x86_64"))]
use serde::{Deserialize, Serialize};
use crate::{
    native_call_observer::{self, Arguments},
    native_entities::{RawContext, RawEntity},
    reference_scan::ReferenceScan,
    settings_entity_locators::Metadata,
    settings_official_runtime,
};
use phoenix_hook::{
    image::Image,
    x86::{self, Abi},
};
use std::sync::atomic::{AtomicBool, Ordering};

mod split_setter;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum OwnerArgument {
    ContextR8,
    ContextR9,
    EntityRdx,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Site {
    pub call: usize,
    pub target: usize,
    pub slot: usize,
    pub owner: OwnerArgument,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    pub sites: Vec<Site>,
    pub targets: [usize; 6],
}
static READY: AtomicBool = AtomicBool::new(false);

fn fail(label: &str) -> String {
    format!("official settings navigation: {label}")
}
fn has(b: &[x86::Line], text: &str) -> bool {
    b.iter().any(|l| l.text == text)
}
fn require(b: &[x86::Line], expected: &[&str], label: &str) -> Result<(), String> {
    if expected.iter().all(|l| has(b, l)) {
        Ok(())
    } else {
        Err(fail(label))
    }
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, cap: usize) -> Result<Vec<x86::Line>, String> {
    let (a, b) = s
        .function_bounds(at)
        .ok_or_else(|| fail("native body has no unwind metadata"))?;
    if a != at || b <= a || b - a > cap {
        return Err(fail("native body extent changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("unmapped body"))?,
        a,
        usize::MAX,
    ))
}
fn calls(b: &[x86::Line]) -> Vec<usize> {
    b.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn one(mut v: Vec<usize>, label: &str) -> Result<usize, String> {
    v.sort_unstable();
    v.dedup();
    match v.as_slice() {
        [at] => Ok(*at),
        _ => Err(fail(&format!("{label}: {} candidates", v.len()))),
    }
}
fn tail(b: &[x86::Line]) -> Option<usize> {
    b.last()
        .filter(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
}

/// Exhaust the exact current near-call family, including raw displacement hits lacking pdata.
/// Absolute function pointers or a newly found tail/address use refuse the entire preparation.
fn direct_calls(
    s: &ReferenceScan<'_, '_>,
    target: usize,
    count: usize,
) -> Result<Vec<(usize, usize)>, String> {
    if !s.find_bytes(&target.to_le_bytes()).is_empty() {
        return Err(fail("navigation helper is address-taken"));
    }
    let decoded = s.code_refs(target..target + 1);
    let mut result = Vec::new();
    for r in &decoded {
        if r.line.target != Some(target) {
            continue;
        }
        if r.line.len != 5
            || s.read(r.line.addr, 1) != Some(&[0xe8])
            || !r.line.text.starts_with("call ")
        {
            return Err(fail("navigation helper has a non-call reference"));
        }
        result.push((r.line.addr, r.function));
    }
    for (field, _) in s.rip_refs(target..target + 1) {
        let Some(site) = field.checked_sub(1) else {
            continue;
        };
        if !matches!(s.read(site, 1), Some([0xe8]) | Some([0xe9])) {
            continue;
        }
        let raw = x86::disasm(
            s.read(site, 5).ok_or_else(|| fail("raw navigation edge"))?,
            site,
            1,
        );
        if raw.first().and_then(|l| l.target) != Some(target) {
            continue;
        }
        let Some((a, b)) = s.function_bounds(site) else {
            return Err(fail("unclassified leaf navigation edge"));
        };
        let lines = x86::disasm(
            s.read(a, b - a).ok_or_else(|| fail("edge owner body"))?,
            a,
            usize::MAX,
        );
        if let Some(line) = lines.iter().find(|l| l.addr == site) {
            if line.target == Some(target) && !result.iter().any(|&(p, _)| p == site) {
                return Err(fail("unindexed navigation edge"));
            }
        }
    }
    result.sort_unstable();
    result.dedup();
    if result.len() != count {
        return Err(fail(&format!(
            "navigation caller count: expected {count}, found {}",
            result.len()
        )));
    }
    Ok(result)
}
fn check_call(s: &Image<'_>, site: usize, target: usize) -> Result<(), String> {
    let b = s.read(site, 5).ok_or_else(|| fail("call site unmapped"))?;
    if b[0] != 0xe8 || x86::disasm(b, site, 1).first().and_then(|l| l.target) != Some(target) {
        return Err(fail("call site target drift"));
    }
    Ok(())
}

fn row_update(cb: &[x86::Line], m: &Metadata) -> Result<usize, String> {
    let row_first = cb
        .iter()
        .find(|l| l.text.starts_with("call ") && l.target == Some(m.update))
        .ok_or_else(|| fail("row first update"))?;
    let before = cb.iter().position(|l| l.addr == row_first.addr).unwrap();
    require(
        &cb[..before],
        &[
            "lea rdx,[rbp-40h]",
            "movups [rdx+10h],xmm0",
            "mov [rdx],eax",
            "mov [rdx+4],ecx",
            "mov [rdx+8],r8",
            "mov rcx,rsi",
        ],
        "row first update live Entity argument",
    )?;
    if !cb[before..]
        .windows(2)
        .any(|p| p[0].text == "lea rcx,[rbp-40h]" && p[1].target == Some(m.strong_drop))
    {
        return Err(fail("row first update retained Entity lifetime"));
    }
    Ok(row_first.addr)
}

/// Callback vtable must come from the strict official-sidebar source/capture locator; page offset
/// must agree with the section/shared-setter locator. This performs only immutable image reads.
pub(crate) fn prepare_scanned(
    s: &ReferenceScan<'_, '_>,
    m: &Metadata,
    callback_vtable: usize,
    page_offset: usize,
) -> Result<Prepared, String> {
    if Abi::of(s) != Abi::Win64
        || s.read_usize(callback_vtable + 8) != Some(0x60)
        || s.read_usize(callback_vtable + 16) != Some(8)
    {
        return Err(fail("official Win64 callback required"));
    }
    let click = s
        .read_usize(callback_vtable + 32)
        .ok_or_else(|| fail("native callback slot"))?;
    let cb = body(s, click, 0x1800)?;
    require(
        &cb,
        &[
            "mov rsi,r8",
            "mov rdi,rdx",
            "mov rbx,rcx",
            "lea rdx,[rcx+38h]",
            "lea r14,[rbx+58h]",
        ],
        "native row owner ABI",
    )?;
    if !calls(&cb).contains(&m.upgrade)
        || calls(&cb).iter().filter(|&&c| c == m.update).count() != 3
    {
        return Err(fail("native row ownership/update chain"));
    }
    let mut typed = Vec::new();
    for l in &cb {
        let Some(t) = l.target.filter(|_| l.text.starts_with("lea rax,[")) else {
            continue;
        };
        if s.read_usize(t) != Some(0)
            || s.read_usize(t + 8) != Some(24)
            || s.read_usize(t + 16) != Some(8)
        {
            continue;
        }
        let Some(f) = s.read_usize(t + 32) else {
            continue;
        };
        let Ok(b) = body(s, f, 0x400) else { continue };
        if has(&b, "mov r14b,[r12]")
            && has(&b, "mov rax,[r8+18h]")
            && calls(&b).contains(&m.downgrade)
        {
            typed.push(f);
        }
    }
    let row_inner = one(typed, "native typed row route")?;
    let row = body(s, row_inner, 0x400)?;
    let mut setters = Vec::new();
    let mut attempts = Vec::new();
    for f in calls(&row) {
        let Ok(b) = body(s, f, 0x800) else { continue };
        if has(&b, &format!("mov [rcx+{page_offset:X}h],dl"))
            && has(&b, "mov rsi,r8")
            && tail(&b) == Some(m.notify)
        {
            setters.push(f);
        }
        if has(&b, "lea rdx,[rcx+188h]") && has(&b, "mov sil,dl") && has(&b, "mov bl,2") {
            attempts.push(f);
        }
    }
    let row_first = row_update(&cb, m)?;
    if setters.is_empty()
        && let Some(prepared) = split_setter::prepare(s, m, &row, row_first, page_offset)?
    {
        return Ok(prepared);
    }
    let setter = one(setters, "shared native page setter")?;
    let setter_body = body(s, setter, 0x100)?;
    require(
        &setter_body,
        &[
            "mov rdi,rcx",
            "mov byte ptr [rcx+65Bh],0",
            "mov byte ptr [rcx+659h],1",
            "mov rdx,rsi",
            "mov rcx,rsi",
        ],
        "shared setter Context/side effects",
    )?;
    let setter_calls = direct_calls(s, setter, 6)?;
    let attempt = one(attempts, "native row route attempt")?;
    let attempt_body = body(s, attempt, 0x800)?;
    let route_apply = one(
        calls(&attempt_body)
            .into_iter()
            .filter(|&f| {
                body(s, f, 0x800).is_ok_and(|b| {
                    has(&b, &format!("mov [rbx+{page_offset:X}h],r14b"))
                        && has(&b, "mov rsi,r8")
                        && calls(&b).contains(&m.notify)
                })
            })
            .collect(),
        "native route application",
    )?;

    let mut histories = Vec::new();
    let mut search_candidates = Vec::new();
    for &(_, owner) in &setter_calls {
        let b = body(s, owner, 0x1000)?;
        if has(&b, "mov rsi,r9")
            && has(&b, "mov rdi,rdx")
            && has(&b, "mov [rbp+20h],r8")
            && has(&b, "mov byte ptr [r9+18h],0FEh")
            && calls(&b).contains(&m.update)
        {
            histories.push(owner);
        }
        if has(&b, "cmp cl,1")
            && has(&b, &format!("mov cl,[r15+{page_offset:X}h]"))
            && has(&b, "mov rdi,r9")
            && calls(&b).contains(&m.downgrade)
        {
            search_candidates.push(owner);
        }
    }
    let history = one(histories, "history dispatch")?;
    let hb = body(s, history, 0x1000)?;
    let history_route = one(
        calls(&hb)
            .into_iter()
            .filter(|&f| {
                body(s, f, 0x400).is_ok_and(|b| {
                    has(&b, "mov rbx,r9")
                        && has(&b, &format!("mov [r14+{page_offset:X}h],al"))
                        && tail(&b) == Some(m.notify)
                })
            })
            .collect(),
        "history route application",
    )?;
    let search = one(search_candidates, "same-page navigation dispatch")?;
    let sb = body(s, search, 0x1000)?;
    let same_page = one(
        calls(&sb)
            .into_iter()
            .filter(|&f| {
                body(s, f, 0x400).is_ok_and(|b| {
                    has(&b, "mov rsi,[r8]")
                        && has(&b, "cmp r14d,0FFFFFFFFh")
                        && has(&b, "setne al")
                        && has(&b, "lea rax,[rdi+418h]")
                })
            })
            .collect(),
        "same-page navigation shortcut",
    )?;
    let history_snapshot = calls(&hb)
        .first()
        .copied()
        .ok_or_else(|| fail("history first operation"))?;
    let snapshot = body(s, history_snapshot, 0x400)?;
    require(
        &snapshot,
        &["mov rbx,rdx", "mov rdi,rcx", "mov rsi,[r8]"],
        "history first operation Context",
    )?;
    let history_first = hb
        .iter()
        .position(|l| l.text.starts_with("call "))
        .ok_or_else(|| fail("history first call"))?;
    require(
        &hb[..history_first],
        &["mov rcx,rdx", "mov rdx,r8", "mov r8,r9"],
        "history first Context argument provenance",
    )?;

    let targets = [
        setter,
        route_apply,
        history_route,
        same_page,
        m.update,
        history_snapshot,
    ];
    finish(
        s,
        targets,
        [6, 3, 5, 3],
        row_first,
        hb[history_first].addr,
        OwnerArgument::ContextR8,
    )
}

fn finish(
    s: &ReferenceScan<'_, '_>,
    targets: [usize; 6],
    counts: [usize; 4],
    row_first: usize,
    history_first: usize,
    history_owner: OwnerArgument,
) -> Result<Prepared, String> {
    let mut unique = targets.to_vec();
    unique.sort_unstable();
    unique.dedup();
    if unique.len() != 6 {
        return Err(fail("navigation helper families alias"));
    }
    let owners = [
        OwnerArgument::ContextR8,
        OwnerArgument::ContextR8,
        OwnerArgument::ContextR9,
        OwnerArgument::ContextR8,
    ];
    let mut sites = Vec::new();
    for (slot, (count, owner)) in counts.into_iter().zip(owners).enumerate() {
        let target = targets[slot];
        for (call, _) in direct_calls(s, target, count)? {
            sites.push(Site {
                call,
                target,
                slot,
                owner,
            });
        }
    }
    sites.push(Site {
        call: row_first,
        target: targets[4],
        slot: 4,
        owner: OwnerArgument::EntityRdx,
    });
    sites.push(Site {
        call: history_first,
        target: targets[5],
        slot: 5,
        owner: history_owner,
    });
    sites.sort_unstable_by_key(|s| s.call);
    if sites.len() != counts.into_iter().sum::<usize>() + 2
        || sites.windows(2).any(|p| p[0].call == p[1].call)
    {
        return Err(fail("navigation observation group changed"));
    }
    for site in &sites {
        check_call(s, site.call, site.target)?;
    }
    Ok(Prepared { sites, targets })
}

unsafe fn context_r8(a: &Arguments) {
    if !READY.load(Ordering::Acquire) || a.r8 == 0 {
        return;
    }
    // SAFETY: this observer is attached only to proved Context-in-argument-three call sites.
    unsafe {
        settings_official_runtime::native_navigation(&*(a.r8 as *const RawContext));
    }
}
unsafe fn context_r9(a: &Arguments) {
    if !READY.load(Ordering::Acquire) || a.r9 == 0 {
        return;
    }
    // SAFETY: history routes take Context in R9. The split history snapshot also
    // retains the same live Context in R9 through its first operation.
    unsafe {
        settings_official_runtime::native_navigation(&*(a.r9 as *const RawContext));
    }
}
unsafe fn entity_rdx(a: &Arguments) {
    if !READY.load(Ordering::Acquire) || a.rdx == 0 {
        return;
    }
    // SAFETY: this exact first row-update call retains its full strong Entity until native cleanup.
    unsafe {
        settings_official_runtime::native_navigation_entity(&*(a.rdx as *const RawEntity));
    }
}

fn history_owner(sites: &[Site]) -> Result<native_call_observer::Observer, String> {
    let mut history = sites.iter().filter(|s| s.slot == 5);
    match (history.next().map(|s| s.owner), history.next()) {
        (Some(OwnerArgument::ContextR8), None) => Ok(context_r8),
        (Some(OwnerArgument::ContextR9), None) => Ok(context_r9),
        _ => Err(fail("ambiguous history snapshot Context")),
    }
}

/// Attach only during one suspended pre-entry commit, after every official settings surface and
/// runtime owner has been prepared. On partial failure observers remain disabled and bridges only
/// tail-forward; patched call sites/native entries/unwind information retain normal behavior.
/// # Safety
/// The caller excludes execution while patching and pins all native/Embercord code for process life.
pub(crate) unsafe fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if READY.load(Ordering::Acquire) {
        return Err(fail("navigation observers already active"));
    }
    for site in &prepared.sites {
        check_call(image, site.call, site.target)?;
    }
    let history = history_owner(&prepared.sites)?;
    let observers: [native_call_observer::Observer; 6] = [
        context_r8, context_r8, context_r9, context_r8, entity_rdx, history,
    ];
    let mut entries = [0usize; 6];
    for (slot, &target) in prepared.targets.iter().enumerate() {
        // SAFETY: immutable discovery proves each family's original target and observed argument.
        entries[slot] = unsafe { native_call_observer::configure(slot, target, observers[slot]) }?;
    }
    for site in &prepared.sites {
        // SAFETY: caller excludes execution and discovery checks exact E8 native targets. The
        // bridge restores original RSP/arguments and tail-jumps without interpreting any return.
        let target = unsafe { image.hook_call(site.call, &[], entries[site.slot]) }
            .map_err(|e| e.to_string())?;
        if target != site.target {
            return Err(fail("native observation call target changed"));
        }
    }
    READY.store(true, Ordering::Release);
    Ok(())
}


//! Scoped Escape-only keybinding discovery. No runtime hook or key interception.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Symbols {
    pub new_cancel: usize,
    pub extend_one: usize,
    pub emit: usize,
    pub keymap: usize,
    pub borrow: usize,
    pub data: usize,
    pub emitter: usize,
    pub binding_bytes: usize,
    pub registrar: usize,
}
fn body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(address)?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|l| l.text == text)
}
fn displacement(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    usize::from_str_radix(
        text.strip_prefix(prefix)?
            .strip_suffix(suffix)?
            .trim_end_matches('h'),
        16,
    )
    .ok()
}
fn action_id(image: &Image<'_>, ctor: usize) -> Option<[u64; 2]> {
    let mut ids = Vec::new();
    for table in body(image, ctor)?
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
    {
        if image.read_usize(table) != Some(0)
            || image.read_usize(table + 8) != Some(0)
            || image.read_usize(table + 16) != Some(1)
        {
            continue;
        }
        let method = image.read_usize(table + 24)?;
        let lines = x86::disasm(image.read(method, 14)?, method, 4);
        let Some(target) = lines
            .iter()
            .find(|l| l.text.starts_with("movups xmm0,["))
            .and_then(|l| l.target)
        else {
            continue;
        };
        let bytes = image.read(target, 16)?;
        ids.push([
            u64::from_le_bytes(bytes[..8].try_into().ok()?),
            u64::from_le_bytes(bytes[8..].try_into().ok()?),
        ]);
    }
    ids.sort_unstable();
    ids.dedup();
    (ids.len() == 1).then(|| ids[0])
}
#[allow(
    dead_code,
    reason = "Original scanner entry retained for offline locator checks"
)]
pub fn locate(image: &Image<'_>, cancel_id: [u64; 2]) -> Result<Symbols, String> {
    locate_scanned(&ReferenceScan::legacy(image), cancel_id)
}
pub fn locate_scanned(
    image: &ReferenceScan<'_, '_>,
    cancel_id: [u64; 2],
) -> Result<Symbols, String> {
    // The native Sheet initialization registers exactly one Escape binding. Dialog independently
    // uses the same constructor and borrow/emitter layout, but also binds Enter; we never copy it.
    let mut choices = Vec::new();
    for anchor in image.find_bytes(b"Sheetescape") {
        for reference in image.code_refs(anchor..anchor + 1) {
            let Some(lines) = body(image, reference.function) else {
                continue;
            };
            if !has(&lines, "mov rsi,rcx")
                || !has(&lines, "mov qword ptr [rsp+20h],5")
                || !has(&lines, "mov r8d,6")
            {
                continue;
            }
            if !lines
                .iter()
                .any(|l| l.text.starts_with("lea rdx,[") && l.target == Some(anchor + 5))
                || !lines
                    .iter()
                    .any(|l| l.text.starts_with("lea r9,[") && l.target == Some(anchor))
            {
                continue;
            }
            let c = calls(&lines);
            if c.len() != 4 {
                continue;
            }
            let ctor = c[0];
            let extend = c[1];
            let emit = c[2];
            if action_id(image, ctor) != Some(cancel_id) {
                continue;
            }
            let Some(cb) = body(image, ctor) else {
                continue;
            };
            if !has(&cb, "mov r8,[rbp+150h]") || !has(&cb, "mov rdx,r9") || !has(&cb, "mov rax,rsi")
            {
                continue;
            }
            let sizes = cb
                .iter()
                .filter_map(|l| displacement(&l.text, "mov r8d,", ""))
                .collect::<Vec<_>>();
            if sizes.last() != Some(&0xf0) {
                continue;
            }
            let Some(keymap) = lines
                .iter()
                .find_map(|l| displacement(&l.text, "mov rcx,[rsi+", "]"))
            else {
                continue;
            };
            let Some(borrow) = lines
                .iter()
                .find_map(|l| displacement(&l.text, "mov rax,[rcx+", "]"))
            else {
                continue;
            };
            let Some(data) = lines
                .iter()
                .find_map(|l| displacement(&l.text, "add rcx,", ""))
            else {
                continue;
            };
            let Some(emitter) = lines
                .iter()
                .find_map(|l| displacement(&l.text, "add rsi,", ""))
            else {
                continue;
            };
            if !has(&lines, "test rax,rax")
                || !has(
                    &lines,
                    &format!("mov qword ptr [rcx+{borrow:X}h],0FFFFFFFFFFFFFFFFh"),
                )
                || !has(&lines, &format!("inc qword ptr [rax+{borrow:X}h]"))
                || data != borrow + 8
                || !has(&lines, "mov dword ptr [rbp+0A0h],2")
            {
                continue;
            }
            let Some(eb) = body(image, extend) else {
                continue;
            };
            // This is extend([binding;1]), not a two-element iterator or raw Vec append. It consumes
            // the F0-byte input, indexes its actual Action TypeId, then increments keymap generation.
            if !has(&eb, "mov rsi,rcx")
                || !has(&eb, "mov qword ptr [rbp+190h],1")
                || !has(&eb, "mov r8d,0F0h")
                || !has(&eb, "imul rcx,rdi,0F0h")
                || !has(&eb, "mov rax,[rdi+18h]")
                || !has(&eb, "inc qword ptr [rsi+50h]")
            {
                continue;
            }
            let Some(event) = body(image, emit) else {
                continue;
            };
            if ![
                "movups xmm0,[rdx]",
                "movups xmm1,[rdx+10h]",
                "movups xmm2,[rdx+20h]",
                "movups xmm3,[rdx+30h]",
                "shl rcx,6",
            ]
            .iter()
            .all(|s| has(&event, s))
            {
                continue;
            }
            // The separate native Dialog registrar proves the identical App keymap/borrow/emitter
            // semantics and constructor independently of the singleton Sheet path.
            let dialog = image.code_refs(ctor..ctor + 1).into_iter().any(|r| {
                let Some(d) = body(image, r.function) else {
                    return false;
                };
                d.iter().any(|l| {
                    l.target
                        .is_some_and(|t| image.read(t, 13) == Some(b"DialogPopover"))
                }) && has(&d, &format!("mov rcx,[rsi+{keymap:X}h]"))
                    && has(
                        &d,
                        &format!("mov qword ptr [rcx+{borrow:X}h],0FFFFFFFFFFFFFFFFh"),
                    )
                    && has(&d, &format!("inc qword ptr [rax+{borrow:X}h]"))
                    && has(&d, &format!("add rsi,{emitter:X}h"))
                    && has(&d, "mov r8d,1E0h")
                    && calls(&d).contains(&emit)
            });
            if !dialog {
                continue;
            }
            choices.push(Symbols {
                new_cancel: ctor,
                extend_one: extend,
                emit,
                keymap,
                borrow,
                data,
                emitter,
                binding_bytes: 0xf0,
                registrar: reference.function,
            });
        }
    }
    choices.sort_by_key(|s| s.registrar);
    choices.dedup();
    match choices.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(format!(
            "scoped Escape registration has {} validated singleton groups",
            choices.len()
        )),
    }
}

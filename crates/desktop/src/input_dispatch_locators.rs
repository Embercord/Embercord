//! Immutable proof of the shared native mouse dispatch lifetime, never a stored-address fallback.
//! The bridge preserves native integer/SSE return channels without assigning a source result type.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    pattern::Pattern,
    x86::{self, Line},
};
use phoenix_sigs::desktop::Dismiss;
use std::collections::BTreeSet;
#[path = "input_dispatch_locators/official.rs"]
mod official;

pub const PROLOGUE_LEN: usize = 19;
pub const PROLOGUE: Pattern =
    Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??");

#[derive(Clone, Copy, Debug)]
pub struct Metadata {
    pub entry: usize,
    pub end: usize,
    pub capture_phase_witness: usize,
    pub bubble_stride_witness: usize,
}

fn normalize(text: &str) -> String {
    let mut result = text.to_owned();
    for (from, to) in [
        ("+0A", "+A"),
        ("+0B", "+B"),
        ("+0C", "+C"),
        ("+0D", "+D"),
        ("+0E", "+E"),
        ("+0F", "+F"),
    ] {
        result = result.replace(from, to);
    }
    result
}
fn one_sequence(code: &[Line], expected: &[&str]) -> Option<usize> {
    let mut matches = code
        .windows(expected.len())
        .enumerate()
        .filter_map(|(i, window)| {
            window
                .iter()
                .zip(expected)
                .all(|(line, text)| line.text == *text)
                .then_some(i)
        });
    let first = matches.next()?;
    matches.next().is_none().then_some(first)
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
fn direct_call(line: &Line) -> bool {
    line.text.starts_with("call ") && line.target.is_some()
}
fn branch(line: &Line, mnemonic: &str, target: usize) -> bool {
    line.text.starts_with(mnemonic) && line.target == Some(target)
}

fn candidate(
    scan: &ReferenceScan<'_, '_>,
    entry: usize,
    propagate: usize,
    rejected: &mut &'static str,
) -> Option<Metadata> {
    let (start, end) = scan.function_bounds(entry)?;
    if start != entry || !(0x600..=0x1800).contains(&end.checked_sub(start)?) {
        return None;
    }
    let prefix = scan.read(entry, PROLOGUE_LEN)?;
    if prefix[..15]
        != [
            0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x81,
            0xec,
        ]
    {
        return None;
    }
    let allocation = u32::from_le_bytes(prefix[15..19].try_into().ok()?) as usize;
    *rejected = "incoming ABI";
    let mut code = x86::disasm(scan.read(entry, end - entry)?, entry, usize::MAX);
    for line in &mut code {
        line.text = normalize(&line.text);
    }
    // Four incoming arguments; no hidden return buffer. These saved arguments feed both loops.
    one_sequence(
        &code,
        &[
            "mov rbx,r9",
            "mov [rbp+88h],r8",
            "mov [rbp+70h],rdx",
            "mov rsi,rcx",
        ],
    )?;
    *rejected = "Vec take";
    let mut takes = Vec::new();
    for (i, line) in code.iter().enumerate() {
        let Some(capacity) = displacement(&line.text, "lea rcx,[rsi+", "]") else {
            continue;
        };
        let expected = [
            format!("lea rcx,[rsi+{capacity:X}h]"),
            format!("mov rax,[rsi+{:X}h]", capacity + 16),
            "mov [rbp+50h],rax".into(),
            format!("movdqu xmm0,[rsi+{capacity:X}h]"),
            "movdqa [rbp+40h],xmm0".into(),
            format!("mov qword ptr [rsi+{capacity:X}h],0"),
            format!("mov qword ptr [rsi+{:X}h],8", capacity + 8),
            format!("mov qword ptr [rsi+{:X}h],0", capacity + 16),
        ];
        if capacity < 0x10000
            && code.get(i..i + expected.len()).is_some_and(|window| {
                window
                    .iter()
                    .zip(&expected)
                    .all(|(l, expected)| l.text == *expected)
            })
        {
            takes.push(i);
        }
    }
    let [take] = takes.as_slice() else {
        return None;
    };
    *rejected = "Capture traversal";
    let setup = one_sequence(
        &code,
        &[
            "mov r14,[rbp+48h]",
            "mov r15,[rbp+50h]",
            "shl r15,4",
            "add r15,r14",
        ],
    )?;
    let saved = one_sequence(
        &code,
        &[
            "mov [rbp-48h],r14",
            "mov [rbp+90h],rbx",
            "mov [rbp+78h],rsi",
            "mov rdi,rcx",
        ],
    )?;
    // RCX still names the taken Vec when saved into RDI. No call or intervening write may
    // replace that address with another object's storage before the restoring loop scope.
    if code[*take + 1..saved + 3].iter().any(|line| {
        line.text.starts_with("call ")
            || line
                .text
                .split_once(' ')
                .and_then(|(_, operands)| operands.split_once(','))
                .is_some_and(|(destination, _)| {
                    matches!(destination, "rcx" | "ecx" | "cx" | "cl" | "ch")
                })
    }) {
        return None;
    }
    let capture = one_sequence(
        &code,
        &[
            "mov rax,r14",
            "mov rdx,r13",
            "add r14,10h",
            "inc r13",
            "cmp qword ptr [rax],0",
        ],
    )?;
    let capture_head = capture.checked_sub(2)?;
    if !(*take < setup && setup < saved && saved < capture_head)
        || code[capture_head].text != "cmp r14,r15"
        || !code[capture_head + 1].text.starts_with("je ")
        || !branch(&code[capture + 5], "je ", code[capture_head].addr)
    {
        return None;
    }
    *rejected = "phase call forwarding";
    let capture_call = one_sequence(
        &code,
        &[
            "mov [rsp+28h],rbx",
            "mov [rsp+20h],rsi",
            "mov rdx,[rbp+70h]",
            "mov r8,[rbp+88h]",
            "mov r9b,1",
            "call r10",
        ],
    )?;
    let bubble_call = one_sequence(
        &code,
        &[
            "mov [rsp+28h],rbx",
            "mov [rsp+20h],rsi",
            "mov rdx,[rbp+70h]",
            "mov r8,[rbp+88h]",
            "xor r9d,r9d",
            "call r10",
        ],
    )?;
    // The wrapper fat pointer's mutable-call slot is identical in Capture and Bubble.
    *rejected = "wrapper ownership slot";
    let capture_wrapper = one_sequence(
        &code,
        &["mov rcx,[rax]", "mov rax,[rax+8]", "mov rax,[rax+20h]"],
    )?;
    let bubble_wrapper = one_sequence(
        &code,
        &["mov rcx,[rax-10h]", "mov rax,[rax-8]", "mov rax,[rax+20h]"],
    )?;
    let capture_guard = &code[capture_wrapper + 3];
    let bubble_guard = &code[bubble_wrapper + 3];
    if capture_guard.text != bubble_guard.text
        || !capture_guard.text.starts_with("mov r10,[")
        || capture_guard.target.is_none()
        || capture_wrapper + 6 != capture_call
        || bubble_wrapper + 6 != bubble_call
    {
        return None;
    }
    *rejected = "Bubble traversal";
    let bubble = one_sequence(
        &code,
        &[
            "mov rax,r15",
            "add r15,0FFFFFFFFFFFFFFF0h",
            "cmp qword ptr [rax-10h],0",
        ],
    )?;
    let bubble_head = bubble.checked_sub(2)?;
    if code[bubble_head].text != "cmp [rbp-48h],r15"
        || !code[bubble_head + 1].text.starts_with("je ")
        || !branch(&code[bubble + 3], "je ", code[bubble_head].addr)
        || !(capture < capture_wrapper && capture_call < bubble_head && bubble < bubble_wrapper)
    {
        return None;
    }
    *rejected = "propagation and loop joins";
    let stop = format!("cmp byte ptr [rbx+{propagate:X}h],0");
    for (call, head) in [(capture_call, capture_head), (bubble_call, bubble_head)] {
        let after = code.get(call + 6..call + 10)?;
        if after[0].text != "nop"
            || after[1].text != stop
            || after[2].text != "mov rcx,rdi"
            || !branch(&after[3], "jne ", code[head].addr)
        {
            return None;
        }
    }
    let cleanup = code[bubble_head + 1].target?;
    if code[capture_call + 10].target != Some(cleanup) || code[bubble_call + 10].addr != cleanup {
        return None;
    }
    // Restoration uses the original Vec address held in RDI across both loops, not a new Vec.
    *rejected = "Vec restore";
    let restore = one_sequence(
        &code,
        &[
            "mov rax,[rbp+50h]",
            "mov rcx,[rbp+88h]",
            "mov [rcx+10h],rax",
            "movdqa xmm0,[rbp+40h]",
            "movdqu [rcx],xmm0",
        ],
    )?;
    let restore_address = code.iter().position(|l| l.addr == cleanup)?;
    if restore_address >= restore
        || code[restore_address + 1].text != "mov [rbp+88h],rcx"
        || !direct_call(&code[restore_address + 2])
    {
        return None;
    }
    // The event data/vtable slots remain the original incoming pair until both loops end.
    for line in &code[saved..restore_address] {
        if line.text.starts_with("mov [rbp+70h],") || line.text.starts_with("mov [rbp+88h],") {
            return None;
        }
    }
    *rejected = "return epilogue";
    let epilogue = [
        "movaps xmm6,[rbp+B0h]".to_owned(),
        format!("add rsp,{allocation:X}h"),
        "pop rbx".into(),
        "pop rdi".into(),
        "pop rsi".into(),
        "pop r12".into(),
        "pop r13".into(),
        "pop r14".into(),
        "pop r15".into(),
        "pop rbp".into(),
        "ret".into(),
    ];
    let epilogue_refs = epilogue.iter().map(String::as_str).collect::<Vec<_>>();
    let epilogue_at = one_sequence(&code, &epilogue_refs)?;
    if restore >= epilogue_at || code.iter().filter(|l| l.text == "ret").count() != 1 {
        return None;
    }
    *rejected = "entry unwind";
    #[cfg(all(windows, target_arch = "x86_64"))]
    scan.validate_entry_unwind_plan(entry, PROLOGUE, PROLOGUE_LEN)
        .ok()?;
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    return None;
    Some(Metadata {
        entry,
        end,
        capture_phase_witness: code[capture_call + 4].addr + code[capture_call + 4].len - 1,
        bubble_stride_witness: code[bubble + 1].addr + code[bubble + 1].len - 1,
    })
}

pub fn locate(scan: &ReferenceScan<'_, '_>, dismiss: Dismiss) -> Result<Metadata, String> {
    if dismiss.propagate_event == 0
        || dismiss.propagate_event > 0xffff
        || !scan.is_function(dismiss.listener_push)
        || !scan.is_function(dismiss.hitbox_is_hovered)
    {
        return Err("mouse dispatch independent input proof unavailable".into());
    }
    // Native App is saved in RBX by this validated ABI family. Search its independently
    // discovered propagation displacement, not a native address or a CFGuard reference fan-out.
    let mut bytes = vec![0x80, 0xbb];
    bytes.extend_from_slice(&(dismiss.propagate_event as u32).to_le_bytes());
    bytes.push(0);
    let hits = scan
        .find_bytes(&bytes)
        .into_iter()
        .filter(|at| scan.is_code(*at))
        .collect::<Vec<_>>();
    if hits.len() > 512 {
        return Err("mouse dispatch propagation candidate bound exceeded".into());
    }
    let mut entries = hits
        .into_iter()
        .filter_map(|at| scan.function_bounds(at).map(|b| b.0))
        .collect::<Vec<_>>();
    entries.sort_unstable();
    entries.dedup();
    let mut stages = BTreeSet::new();
    let found = entries
        .into_iter()
        .filter_map(|entry| {
            let mut rejected = "candidate family";
            let found =
                candidate(scan, entry, dismiss.propagate_event, &mut rejected).or_else(|| {
                    official::candidate(scan, entry, dismiss.propagate_event, &mut rejected)
                });
            if found.is_none() && rejected != "candidate family" {
                stages.insert(rejected);
            }
            found
        })
        .collect::<Vec<_>>();
    match found.as_slice() {
        [metadata] => Ok(*metadata),
        _ => Err(format!(
            "mouse dispatch expected one complete lifetime proof, found {}; refused at {stages:?}",
            found.len()
        )),
    }
}

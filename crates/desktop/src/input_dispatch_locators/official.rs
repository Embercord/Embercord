//! Current native dispatcher: the four incoming arguments are unchanged, but each listener
//! now restores its dispatch-node state before invocation. Keep that native work inside the
//! original call; only certify its outer synchronous lifetime and restored listener storage.
use super::*;

pub(super) fn candidate(
    scan: &ReferenceScan<'_, '_>,
    entry: usize,
    propagate: usize,
    rejected: &mut &'static str,
) -> Option<Metadata> {
    let (start, end) = scan.function_bounds(entry)?;
    if start != entry || !(0x600..=0x1800).contains(&(end - start)) {
        return None;
    }
    let prefix = scan.read(entry, PROLOGUE_LEN)?;
    if PROLOGUE.find_in(prefix) != [0] {
        return None;
    }
    let allocation = u32::from_le_bytes(prefix[15..19].try_into().ok()?) as usize;
    let mut code = x86::disasm(scan.read(entry, end - entry)?, entry, usize::MAX);
    for line in &mut code {
        line.text = normalize(&line.text);
    }
    let incoming = one_sequence(
        &code,
        &[
            "mov rbx,r9",
            "mov [rbp+70h],r8",
            "mov rdi,rdx",
            "mov rsi,rcx",
        ],
    )?;
    *rejected = "current Vec take";
    let mut takes = Vec::new();
    for (i, line) in code.iter().enumerate() {
        let Some(cap) = displacement(&line.text, "lea rax,[rsi+", "]") else {
            continue;
        };
        let expected = [
            format!("lea rax,[rsi+{cap:X}h]"),
            "mov [rbp+60h],rax".into(),
            format!("mov rax,[rsi+{:X}h]", cap + 16),
            "mov [rbp-10h],rax".into(),
            format!("movdqu xmm0,[rsi+{cap:X}h]"),
            "movdqa [rbp-20h],xmm0".into(),
            format!("mov qword ptr [rsi+{cap:X}h],0"),
            format!("mov qword ptr [rsi+{:X}h],8", cap + 8),
            format!("mov qword ptr [rsi+{:X}h],0", cap + 16),
        ];
        if cap < 0x10000
            && code.get(i..i + expected.len()).is_some_and(|window| {
                window
                    .iter()
                    .zip(expected)
                    .all(|(line, expected)| line.text == expected)
            })
        {
            takes.push(i);
        }
    }
    let [take] = takes.as_slice() else {
        return None;
    };
    if incoming >= *take || code[take.checked_sub(1)?].text != "mov [rbp+80h],rdi" {
        return None;
    }
    let setup = one_sequence(
        &code,
        &[
            "mov r14,[rbp-18h]",
            "mov r15,[rbp-10h]",
            "shl r15,4",
            "add r15,r14",
        ],
    )?;
    let saved = one_sequence(
        &code,
        &["mov [rbp-50h],r14", "mov [rbp+88h],rbx", "mov rdi,rsi"],
    )?;
    *rejected = "current phase forwarding";
    let capture_call = one_sequence(
        &code,
        &[
            "mov [rsp+28h],rbx",
            "mov [rsp+20h],rsi",
            "mov rdx,[rbp+80h]",
            "mov r8,[rbp+70h]",
            "mov r9b,1",
        ],
    )?;
    let bubble_call = one_sequence(
        &code,
        &[
            "mov [rsp+28h],rbx",
            "mov [rsp+20h],rsi",
            "mov rdx,[rbp+80h]",
            "mov r8,[rbp+70h]",
            "xor r9d,r9d",
        ],
    )?;
    // Both calls use the same validated fat-pointer FnMut slot and CFGuard dispatcher.
    let capture_wrapper = one_sequence(
        &code,
        &["mov rcx,[rax]", "mov rax,[rax+8]", "mov rax,[rax+20h]"],
    )?;
    let bubble_wrapper = one_sequence(
        &code,
        &["mov rcx,[rax-10h]", "mov rax,[rax-8]", "mov rax,[rax+20h]"],
    )?;
    let guard = &code[capture_call + 5];
    if capture_wrapper + 5 != capture_call
        || bubble_wrapper + 5 != bubble_call
        || !guard.text.starts_with("call qword ptr [")
        || guard.target.is_none()
        || code[bubble_call + 5].text != guard.text
    {
        return None;
    }
    *rejected = "current Capture traversal";
    let capture = one_sequence(
        &code,
        &[
            "mov rdx,r13",
            "mov rax,r14",
            "add r14,10h",
            "inc r13",
            "cmp qword ptr [rax],0",
        ],
    )?;
    let capture_head = capture.checked_sub(2)?;
    if !(*take < setup && setup < saved && saved < capture_head && capture < capture_wrapper)
        || code[capture_head].text != "cmp r14,r15"
        || !branch(&code[capture + 5], "je ", code[capture_head].addr)
    {
        return None;
    }
    *rejected = "current Bubble traversal";
    let bubble = one_sequence(
        &code,
        &[
            "mov rax,r15",
            "add r15,0FFFFFFFFFFFFFFF0h",
            "cmp qword ptr [rax-10h],0",
        ],
    )?;
    let bubble_head = bubble.checked_sub(2)?;
    if code[bubble_head].text != "cmp [rbp-50h],r15"
        || !branch(&code[bubble + 3], "je ", code[bubble_head].addr)
    {
        return None;
    }
    let stop = format!("cmp byte ptr [rbx+{propagate:X}h],0");
    let cap_after = code.get(capture_call + 6..capture_call + 9)?;
    let bub_after = code.get(bubble_call + 6..bubble_call + 9)?;
    let cleanup = cap_after[2].addr + cap_after[2].len;
    if cap_after[0].text != "nop"
        || cap_after[1].text != stop
        || !branch(&cap_after[2], "jne ", code[capture_head].addr)
        || bub_after[0].text != "nop"
        || bub_after[1].text != stop
        || !branch(&bub_after[2], "je ", cleanup)
        || !branch(&code[capture_head + 1], "je ", bub_after[1].addr)
        || !branch(&code[bubble_head + 1], "je ", cleanup)
        || bub_after[2].addr + bub_after[2].len != code[bubble_head].addr
    {
        return None;
    }
    *rejected = "current Vec restore";
    let restore = one_sequence(
        &code,
        &[
            "mov rax,[rbp-10h]",
            "mov rcx,[rbp+60h]",
            "mov [rcx+10h],rax",
            "movdqa xmm0,[rbp-20h]",
            "movdqu [rcx],xmm0",
        ],
    )?;
    let cleanup_at = code.iter().position(|line| line.addr == cleanup)?;
    if !(capture_call < cleanup_at && cleanup_at < restore && restore < bubble_call)
        || restore - cleanup_at > 12
        || code[cleanup_at..restore + 5]
            .iter()
            .any(|line| line.text.starts_with('j') || matches!(line.text.as_str(), "ret" | "ud2"))
    {
        return None;
    }
    *rejected = "current listener argument and Vec ownership";
    if !listener_arguments(
        &code,
        incoming,
        *take,
        restore + 5,
        &[capture_call, bubble_call],
    ) {
        return None;
    }
    *rejected = "current return ABI";
    let epilogue = [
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
    let epilogue_at = one_sequence(
        &code,
        &epilogue.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    if restore >= epilogue_at || code.iter().filter(|line| line.text == "ret").count() != 1 {
        return None;
    }
    *rejected = "current entry unwind";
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

// Prove original Window/App aliases at both listener calls across every native node-lookup
// path. Registers may temporarily hold search cursors; only native nonvolatile state and
// explicitly saved aliases survive calls. This proof executes no native code.
fn listener_arguments(
    code: &[Line],
    start: usize,
    take: usize,
    restored: usize,
    sinks: &[usize],
) -> bool {
    use std::collections::BTreeMap;
    const REGS: [&str; 18] = [
        "rax",
        "rcx",
        "rdx",
        "r8",
        "r9",
        "r10",
        "r11",
        "rbx",
        "rsi",
        "rdi",
        "r12",
        "r13",
        "r14",
        "r15",
        "[rbp+88h]",
        "[rbp+60h]",
        "[rbp+80h]",
        "[rbp+70h]",
    ];
    let indexes = code
        .iter()
        .enumerate()
        .map(|(i, line)| (line.addr, i))
        .collect::<BTreeMap<_, _>>();
    let mut initial = [0u8; 18];
    // Only the actual incoming Win64 registers begin with identities. Stack saves and
    // nonvolatile aliases must be established by the decoded native instructions.
    initial[1] = 1; // Window
    initial[2] = 4; // event data
    initial[3] = 5; // event vtable
    initial[4] = 2; // App
    let mut states = vec![None; code.len()];
    states[start] = Some(initial);
    let mut pending = vec![start];
    let mut reached = BTreeSet::new();
    let mut steps = 0;
    while let Some(i) = pending.pop() {
        steps += 1;
        if steps > code.len() * 32 {
            return false;
        }
        let mut state = states[i].unwrap();
        let line = &code[i];
        if i == restored {
            // The original Vec address survived until its complete native restoration.
            if state[15] != 3 || state[1] != 3 {
                return false;
            }
            continue;
        }
        if sinks.contains(&i) {
            if state[7] != 2
                || state[8] != 1
                || state[9] != 1
                || state[14] != 2
                || state[15] != 3
                || state[16] != 4
                || state[17] != 5
            {
                return false;
            }
            reached.insert(i);
        }
        if let Some((op, operands)) = line.text.split_once(' ') {
            let (dest, src) = operands.split_once(',').unwrap_or((operands, ""));
            if !matches!(op, "cmp" | "test" | "push" | "nop") && !op.starts_with('j') {
                let full_dest = REGS.iter().position(|r| *r == dest);
                if let Some(dest_index) = full_dest.or_else(|| register(dest)) {
                    state[dest_index] = if op == "mov" && full_dest.is_some() {
                        REGS.iter()
                            .position(|r| *r == src)
                            .map_or(0, |src| state[src])
                    } else {
                        0
                    };
                }
                // Qualified and overlapping writes cannot leave a stale saved identity.
                if let Some((offset, width)) = stack_write(dest, op, src) {
                    // The taken Vec representation and its original destination stay untouched
                    // through both loops AND cleanup. Include partial/qualified negative stores.
                    if i >= take + 9
                        && [(-0x20, -8), (0x60, 0x68)]
                            .iter()
                            .any(|(start, end)| offset < *end && offset + width as isize > *start)
                    {
                        return false;
                    }
                    let copied = if op == "mov" && width == 8 {
                        REGS.iter()
                            .position(|r| *r == src)
                            .map_or(0, |src| state[src])
                    } else {
                        0
                    };
                    for (slot, native_offset) in [(14, 0x88), (15, 0x60), (16, 0x80), (17, 0x70)] {
                        if offset < native_offset + 8 && offset + width as isize > native_offset {
                            state[slot] = if offset == native_offset && width == 8 {
                                copied
                            } else {
                                0
                            };
                        }
                    }
                }
                if op == "xchg" {
                    if let Some(other) = register(src) {
                        state[other] = 0;
                    }
                }
                if matches!(op, "mul" | "div" | "idiv" | "cmpxchg") {
                    state[0] = 0;
                    state[2] = 0;
                }
            }
        }
        if i == take {
            // This exact LEA is the independently validated address of the taken Vec.
            if state[8] != 1 {
                return false;
            }
            state[0] = 3;
        }
        if line.text.starts_with("call ") {
            state[..7].fill(0);
        }
        if matches!(line.text.as_str(), "ret" | "ud2") {
            return false;
        }
        let mut next = Vec::new();
        if line.text.starts_with('j') {
            let Some(target) = line.target.and_then(|target| indexes.get(&target)).copied() else {
                return false;
            };
            next.push(target);
        }
        if !line.text.starts_with("jmp ") {
            next.push(i + 1);
        }
        for target in next {
            if target >= code.len() {
                return false;
            }
            let merged = states[target].map_or(state, |old| {
                std::array::from_fn(|r| if old[r] == state[r] { old[r] } else { 0 })
            });
            if states[target] != Some(merged) {
                states[target] = Some(merged);
                pending.push(target);
            }
        }
    }
    reached.len() == sinks.len()
}

fn register(operand: &str) -> Option<usize> {
    [
        &["rax", "eax", "ax", "al", "ah"][..],
        &["rcx", "ecx", "cx", "cl", "ch"],
        &["rdx", "edx", "dx", "dl", "dh"],
        &["r8", "r8d", "r8w", "r8b"],
        &["r9", "r9d", "r9w", "r9b"],
        &["r10", "r10d", "r10w", "r10b"],
        &["r11", "r11d", "r11w", "r11b"],
        &["rbx", "ebx", "bx", "bl", "bh"],
        &["rsi", "esi", "si", "sil"],
        &["rdi", "edi", "di", "dil"],
        &["r12", "r12d", "r12w", "r12b"],
        &["r13", "r13d", "r13w", "r13b"],
        &["r14", "r14d", "r14w", "r14b"],
        &["r15", "r15d", "r15w", "r15b"],
    ]
    .iter()
    .position(|aliases| aliases.contains(&operand))
}
fn stack_write(operand: &str, op: &str, source: &str) -> Option<(isize, usize)> {
    let (operand, width) = if let Some(v) = operand.strip_prefix("byte ptr ") {
        (v, 1)
    } else if let Some(v) = operand.strip_prefix("word ptr ") {
        (v, 2)
    } else if let Some(v) = operand.strip_prefix("dword ptr ") {
        (v, 4)
    } else if let Some(v) = operand.strip_prefix("qword ptr ") {
        (v, 8)
    } else {
        (
            operand,
            if matches!(op, "movdqa" | "movdqu" | "movups" | "movaps") {
                16
            } else if op == "movss" || op == "movd" {
                4
            } else if op == "movq" || op == "movsd" {
                8
            } else if let Some(register) = register(source) {
                if [
                    "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "rbx", "rsi", "rdi", "r12",
                    "r13", "r14", "r15",
                ][register]
                    == source
                {
                    8
                } else if source.starts_with('e') || source.ends_with('d') {
                    4
                } else if source.ends_with('l') || source.ends_with('h') || source.ends_with('b') {
                    1
                } else {
                    2
                }
            } else {
                16 // Unknown unqualified width cannot preserve an overlapping identity.
            },
        )
    };
    let raw = operand.strip_prefix("[rbp")?.strip_suffix(']')?;
    let (sign, raw) = if let Some(raw) = raw.strip_prefix('+') {
        (1, raw)
    } else if let Some(raw) = raw.strip_prefix('-') {
        (-1, raw)
    } else {
        return None;
    };
    Some((
        sign * isize::from_str_radix(raw.trim_end_matches('h'), 16).ok()?,
        width,
    ))
}

//! Canonical ChannelMap owned guild-ID collection, witnessed by its native UI consumer.
use crate::{message_action_locators, reference_scan::ReferenceScan};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};

#[derive(Clone, Copy, Debug)]
pub struct CanonicalGuildChannels {
    pub collect: usize,
    pub drop: usize,
    pub id: usize,
    pub position: usize,
}
fn body(image: &Image<'_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(at)?;
    (a == at && b - a <= limit).then_some(())?;
    Some(x86::disasm(image.read(a, b - a)?, a, usize::MAX))
}
fn imm(n: usize) -> String {
    if n < 10 {
        return n.to_string();
    }
    let s = format!("{n:X}");
    format!(
        "{}{s}h",
        if s.as_bytes()[0].is_ascii_alphabetic() {
            "0"
        } else {
            ""
        }
    )
}
fn sequence(lines: &[Line], expected: &[&str]) -> Option<usize> {
    let hits = lines
        .windows(expected.len())
        .enumerate()
        .filter_map(|(i, w)| {
            w.iter()
                .zip(expected)
                .all(|(l, e)| l.text == *e)
                .then_some(i)
        })
        .collect::<Vec<_>>();
    match hits.as_slice() {
        [i] => Some(*i),
        _ => None,
    }
}
fn call(line: &Line) -> Option<usize> {
    line.text
        .starts_with("call ")
        .then_some(line.target)
        .flatten()
}
fn jump_to(line: &Line, mnemonic: &str, target: &Line) -> bool {
    line.text.starts_with(mnemonic) && line.target == Some(target.addr)
}

/// Optional only: failure must not disable existing Store/message actions.
pub fn locate(
    scan: &ReferenceScan<'_, '_>,
    found: &message_action_locators::Symbols,
    scalar: Option<&super::GuildChannels>,
) -> Option<CanonicalGuildChannels> {
    let scalar = scalar?;
    let lookup = body(scan, found.policy.channel_lookup, 1024)?;
    // Independent canonical lookup indexes its dense backing; never walk hash buckets.
    sequence(
        &lookup,
        &["mov ecx,[rbp-8]", "mov rdx,[rsi+10h]", "cmp rdx,rcx"],
    )?;
    sequence(
        &lookup,
        &["lea rcx,[rcx+rcx*2]", "shl rcx,6", "add rcx,[rsi+8]"],
    )?;
    let pointer = found.policy.channels.checked_add(8)?;
    let length = found.policy.channels.checked_add(16)?;
    let mut pattern = vec![0x48, 0x8b, 0x82]; // mov rax,[rdx+backing pointer]
    pattern.extend_from_slice(&u32::try_from(pointer).ok()?.to_le_bytes());
    let mut candidates = Vec::new();
    for hit in scan.find_bytes(&pattern) {
        let Some((start, _)) = scan.function_bounds(hit) else {
            continue;
        };
        let Some(lines) = body(scan, start, 128) else {
            continue;
        };
        let expected = [
            "push rsi".into(),
            "sub rsp,40h".into(),
            "mov rsi,rcx".into(),
            "mov [rsp+20h],r8".into(),
            format!("mov rax,[rdx+{}]", imm(pointer)),
            format!("mov rcx,[rdx+{}]", imm(length)),
            "lea rcx,[rcx+rcx*2]".into(),
            "shl rcx,6".into(),
            "add rcx,rax".into(),
            "mov [rsp+28h],rax".into(),
            "mov [rsp+30h],rcx".into(),
            "lea rax,[rsp+20h]".into(),
            "mov [rsp+38h],rax".into(),
            "lea rdx,[rsp+28h]".into(),
            "mov rcx,rsi".into(),
            "CALL".into(),
            "mov rax,rsi".into(),
            "add rsp,40h".into(),
            "pop rsi".into(),
            "ret".into(),
        ];
        if lines.len() != expected.len()
            || !lines
                .iter()
                .zip(&expected)
                .all(|(l, e)| e == "CALL" || l.text == *e)
        {
            continue;
        }
        let Some(collector) = call(&lines[15]) else {
            continue;
        };
        let Some(inner) = body(scan, collector, 1024) else {
            continue;
        };
        if !collector_matches(&inner, found, scalar.channel_id) {
            continue;
        }
        let mut drops = Vec::new();
        // A real immutable Store reader consumes this exact returned Vec and drops it.
        for reference in scan.code_refs(start..start + 1) {
            let Some(caller) = body(scan, reference.function, 128 * 1024) else {
                continue;
            };
            let Some(i) = caller.iter().position(|l| l.addr == reference.line.addr) else {
                continue;
            };
            if i < 2
                || !caller[..i]
                    .iter()
                    .any(|l| call(l) == Some(found.store.read))
            {
                continue;
            }
            let Some(out) = caller[i - 1].text.strip_prefix("lea rcx,") else {
                continue;
            };
            // The onboarding caller keeps RCX output immediately before this collection call.
            for w in caller[i + 1..].windows(2) {
                if w[0].text != format!("lea rcx,{out}") {
                    continue;
                }
                let Some(drop) = call(&w[1]) else { continue };
                if native_vec_drop(scan, drop) {
                    drops.push(drop);
                }
            }
        }
        drops.sort_unstable();
        drops.dedup();
        if let [drop] = drops.as_slice() {
            candidates.push(CanonicalGuildChannels {
                collect: start,
                drop: *drop,
                id: scalar.channel_id,
                position: scalar.position,
            });
        }
    }
    candidates.sort_unstable_by_key(|c| c.collect);
    candidates.dedup_by_key(|c| c.collect);
    match candidates.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

fn collector_matches(lines: &[Line], found: &message_action_locators::Symbols, id: usize) -> bool {
    if !complete_collector_shape(lines, found.policy.guild_tag, found.policy.guild_id, id) {
        return false;
    }
    let tag = found.policy.guild_tag;
    let guild = imm(found.policy.guild_id);
    let id = imm(id);
    // Exact two row-scan blocks, including their conditional edges: no hidden eligibility filter.
    let first_tag = format!("cmp dword ptr [rax],{tag}");
    let first_guild = format!("mov rcx,[rax+{guild}]");
    let first_id = format!("mov rdi,[rax+{id}]");
    let next_tag = format!("cmp dword ptr [r15],{tag}");
    let next_guild = format!("mov rax,[r15+{guild}]");
    let next_id = format!("mov r13,[r15+{id}]");
    let Some(first) = lines.iter().position(|l| l.text == first_tag) else {
        return false;
    };
    let Some(next) = lines.iter().position(|l| l.text == next_tag) else {
        return false;
    };
    if first < 3 || first + 7 >= lines.len() || next + 9 >= lines.len() {
        return false;
    }
    let initial = &lines[first - 3..first];
    if initial[0].text != "add rax,0C0h" || initial[1].text != "cmp rax,rbx" {
        return false;
    }
    let a = &lines[first..first + 8];
    let b = &lines[next..next + 10];
    if !jump_to(&a[1], "jne ", &initial[0])
        || a[2].text != first_guild
        || a[3].text != "cmp rcx,[r14]"
        || !jump_to(&a[4], "jne ", &initial[0])
        || a[5].text != "lea r15,[rax+0C0h]"
        || a[6].text != "mov [rdx],r15"
        || a[7].text != first_id
        || !jump_to(&b[1], "jne ", &b[5])
        || b[2].text != next_guild
        || b[3].text != "cmp rax,[r14]"
        || !jump_to(&b[4], "je ", &b[9])
        || b[5].text != "add r15,0C0h"
        || b[6].text != "cmp r15,rbx"
        || !jump_to(&b[7], "jne ", &b[0])
        || !b[8].text.starts_with("jmp ")
        || b[9].text != next_id
    {
        return false;
    }
    let Some(push) = sequence(
        lines,
        &[
            "add r15,0C0h",
            "mov rax,[rbp-10h]",
            "mov [rax+r12*8],r13",
            "inc r12",
            "mov [rbp-8],r12",
            "cmp r15,rbx",
        ],
    ) else {
        return false;
    };
    if !jump_to(&lines[push + 6], "jne ", &b[0]) {
        return false;
    }
    // Canonical Vec output/empty ABI and exactly allocation, growth and panic calls.
    sequence(
        lines,
        &[
            "mov rax,[rbp-8]",
            "mov [rsi+10h],rax",
            "mov rax,[rbp-18h]",
            "mov [rsi],rax",
            "mov rax,[rbp-10h]",
            "mov [rsi+8],rax",
        ],
    )
    .is_some()
        && sequence(
            lines,
            &[
                "mov qword ptr [rsi],0",
                "mov qword ptr [rsi+8],8",
                "mov qword ptr [rsi+10h],0",
            ],
        )
        .is_some()
        && lines.iter().filter(|l| call(l).is_some()).count() == 3
        && lines
            .iter()
            .filter(|l| l.text.starts_with("cmp dword ptr ["))
            .count()
            == 3
        && sequence(lines, &["mov rax,[rdx]", "mov rbx,[rdx+8]", "cmp rax,rbx"]).is_some()
        && lines.iter().any(|l| l.text == "mov r14,[rdx+10h]")
}
// Full instruction/control-flow shape: an inserted permission/type predicate must fail closed.
// Branch labels are instruction indices, and call destinations are dynamically followed above.
fn complete_collector_shape(lines: &[Line], tag: u32, guild: usize, id: usize) -> bool {
    let expected = r#"push rbp
push r15
push r14
push r13
push r12
push rsi
push rdi
push rbx
sub rsp,48h
lea rbp,[rsp+40h]
mov qword ptr [rbp],0FFFFFFFFFFFFFFFEh
mov rsi,rcx
mov rax,[rdx]
mov rbx,[rdx+8]
cmp rax,rbx
je @79
mov r14,[rdx+10h]
jmp @22
nop [rax+rax]
add rax,0C0h
cmp rax,rbx
je @79
cmp dword ptr [rax],TAG
jne @19
mov rcx,[rax+GUILD]
cmp rcx,[r14]
jne @19
lea r15,[rax+0C0h]
mov [rdx],r15
mov rdi,[rax+ID]
mov qword ptr [rsp+20h],8
lea rcx,[rbp-18h]
mov edx,4
mov r9d,8
xor r8d,r8d
CALL
mov rcx,[rbp-10h]
cmp dword ptr [rbp-18h],1
je @93
mov rax,[rbp-8]
mov [rax],rdi
mov [rbp-18h],rcx
mov [rbp-10h],rax
mov qword ptr [rbp-8],1
cmp r15,rbx
je @72
mov r12d,1
lea rdi,[rbp-18h]
nop
cmp dword ptr [r15],TAG
jne @54
mov rax,[r15+GUILD]
cmp rax,[r14]
je @58
add r15,0C0h
cmp r15,rbx
jne @49
jmp @72
mov r13,[r15+ID]
cmp r12,[rbp-18h]
jne @65
mov edx,1
mov rcx,rdi
CALL
nop
add r15,0C0h
mov rax,[rbp-10h]
mov [rax+r12*8],r13
inc r12
mov [rbp-8],r12
cmp r15,rbx
jne @49
mov rax,[rbp-8]
mov [rsi+10h],rax
mov rax,[rbp-18h]
mov [rsi],rax
mov rax,[rbp-10h]
mov [rsi+8],rax
jmp @82
mov qword ptr [rsi],0
mov qword ptr [rsi+8],8
mov qword ptr [rsi+10h],0
mov rax,rsi
add rsp,48h
pop rbx
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
pop rbp
ret
mov rdx,[rbp-8]
CALL
ud2"#
        .replace("TAG", &tag.to_string())
        .replace("GUILD", &imm(guild))
        .replace("ID", &imm(id));
    let expected = expected.lines().collect::<Vec<_>>();
    lines.len() == expected.len()
        && lines.iter().zip(expected).all(|(line, expected)| {
            if expected == "CALL" {
                return call(line).is_some();
            }
            if let Some((mnemonic, index)) = expected.split_once(" @") {
                return index
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| lines.get(i))
                    .is_some_and(|target| jump_to(line, &format!("{mnemonic} "), target));
            }
            line.text == expected
        })
}
fn native_vec_drop(image: &Image<'_>, at: usize) -> bool {
    let Some(lines) = body(image, at, 96) else {
        return false;
    };
    let calls = lines.iter().filter_map(call).collect::<Vec<_>>();
    let Some(last) = lines.last() else {
        return false;
    };
    let shape = [
        "push rbp",
        "sub rsp,30h",
        "lea rbp,[rsp+30h]",
        "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
        "mov [rbp-10h],rcx",
        "CALL",
        "nop",
        "mov rcx,[rbp-10h]",
        "add rsp,30h",
        "pop rbp",
        "JMP",
    ];
    if lines.len() != shape.len()
        || !lines.iter().zip(shape).all(|(l, e)| {
            e == "CALL" && call(l).is_some()
                || e == "JMP" && l.text.starts_with("jmp ")
                || l.text == e
        })
    {
        return false;
    }
    if calls.len() != 1
        || image.read(calls[0], 1) != Some(&[0xc3])
        || !last.text.starts_with("jmp ")
    {
        return false;
    }
    if sequence(&lines, &["mov [rbp-10h],rcx"]).is_none()
        || sequence(&lines, &["mov rcx,[rbp-10h]", "add rsp,30h", "pop rbp"]).is_none()
    {
        return false;
    }
    let Some(raw) = last.target else { return false };
    // This tiny monomorphized deallocation shim can share an unwind extent with neighbors.
    let Some(bytes) = image.read(raw, 16) else {
        return false;
    };
    let raw = x86::disasm(bytes, raw, 3);
    raw.len() == 3
        && raw[0].text == "mov edx,8"
        && raw[1].text == "mov r8d,8"
        && raw[2].text.starts_with("jmp ")
        && raw[2].target.is_some_and(|p| image.is_code(p))
}

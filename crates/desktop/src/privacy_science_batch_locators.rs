//! Immutable queued-science ownership evidence only. Never invokes native code or installs hooks.
//! The disposal sink's persistence/replay and dependent completion effects remain unproved.
use serde::{Deserialize, Serialize};
use crate::{
    privacy_science_locators::ScienceProducer, reference_scan::ReferenceScan, register_flow,
};
use phoenix_hook::{image::Image, x86};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchRoute {
    pub preparation: usize,
    pub builder_call: usize,
    pub expected: [u8; 5],
    pub outer: usize,
    pub preparation_call: usize,
    pub absent_branch: usize,
    pub native_empty_completion: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueueLayout {
    pub activation_tag: usize,
    pub state_from_owner: usize,
    pub descriptor: usize,
    pub capacity: usize,
    pub data: usize,
    pub head: usize,
    pub length: usize,
    pub record_stride: usize,
    pub name_pointer: usize,
    pub name_length: usize,
    pub properties: usize,
}

/// An indirect owned-update operation, not a proved persistent deletion/completion API.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisposalSink {
    pub call_site: usize,
    pub instance_offset: usize,
    pub table_offset: usize,
    pub method_offset: usize,
    pub dispatch_slot: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BuilderAbi {
    LegacySeven,
    CurrentFour,
}

/// Addresses are structural witnesses, not callable function pointers or permission to mutate.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScienceBatchPrune {
    pub abi: BuilderAbi,
    pub builder: usize,
    /// Ordinary flush first, bound/immediate preparation second.
    pub routes: [BatchRoute; 2],
    pub queue: QueueLayout,
    pub native_remove: usize,
    pub native_collect: usize,
    pub native_dispose: usize,
    pub vector_drop: usize,
    pub overflow_witness: usize,
    pub absent_discriminant: u64,
    pub record_drop: usize,
    pub present_drop_entry: usize,
    pub sink: DisposalSink,
}

fn require(value: bool, label: &str) -> Result<(), String> {
    value
        .then_some(())
        .ok_or_else(|| format!("science batch: {label}"))
}

fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    require(values.len() == 1, label)?;
    Ok(values.remove(0))
}

fn body(image: &Image<'_>, address: usize) -> Result<Vec<x86::Line>, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or("science batch: missing unwind bounds")?;
    require(
        start == address && end > start && end - start <= 0x5000 && image.is_code(start),
        "invalid function extent",
    )?;
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("science batch: code mapping")?,
        start,
        usize::MAX,
    ))
}

fn shape(line: &x86::Line, expected: &str) -> bool {
    match expected {
        "@cfg" => line.text.starts_with("call qword ptr [") && line.target.is_some(),
        "@call" => line.len == 5 && line.text.starts_with("call ") && line.target.is_some(),
        "@jmp" | "@je" | "@jne" | "@js" | "@jns" | "@ja" | "@jae" | "@jb" | "@jbe" => {
            line.text.starts_with(&format!("{} ", &expected[1..])) && line.target.is_some()
        }
        "@lea-rdx" => line.text.starts_with("lea rdx,[") && line.target.is_some(),
        "@lea-rax" => line.text.starts_with("lea rax,[") && line.target.is_some(),
        "@mov-r8-global" => line.text.starts_with("mov r8,[") && line.target.is_some(),
        _ => line.text == expected,
    }
}

fn seq(code: &[x86::Line], expected: &[&str], label: &str) -> Result<usize, String> {
    one(
        code.windows(expected.len())
            .enumerate()
            .filter_map(|(i, lines)| {
                lines
                    .iter()
                    .zip(expected)
                    .all(|(l, s)| shape(l, s))
                    .then_some(i)
            })
            .collect(),
        label,
    )
}

fn target(line: &x86::Line) -> Result<usize, String> {
    line.target
        .ok_or_else(|| "science batch: decoded target".into())
}

fn at(code: &[x86::Line], address: usize) -> Result<usize, String> {
    one(
        code.iter()
            .enumerate()
            .filter_map(|(i, line)| (line.addr == address).then_some(i))
            .collect(),
        "unique instruction boundary",
    )
}

fn constant(image: &Image<'_>, address: usize, bytes: &[u8]) -> bool {
    image.segments.iter().any(|segment| {
        !segment.executable
            && !segment.writable
            && segment.contains(address)
            && address
                .checked_add(bytes.len())
                .zip(segment.addr.checked_add(segment.bytes.len()))
                .is_some_and(|(end, segment_end)| end <= segment_end)
    }) && image.read(address, bytes.len()) == Some(bytes)
}

fn callers(scan: &ReferenceScan<'_, '_>, callee: usize) -> Vec<(usize, usize)> {
    scan.code_refs(callee..callee + 1)
        .into_iter()
        .filter(|reference| {
            shape(&reference.line, "@call") && reference.line.target == Some(callee)
        })
        .map(|reference| (reference.function, reference.line.addr))
        .collect()
}

// Complete supported instruction extents. Every direct branch is also checked against an
// instruction-index relationship; changing a displacement while retaining an opcode fails.
struct Pattern {
    instructions: &'static str,
    edges: &'static [(usize, Option<usize>)],
}

fn full(image: &Image<'_>, code: &[x86::Line], pattern: &Pattern) -> bool {
    let instructions = pattern.instructions.lines().collect::<Vec<_>>();
    if code.len() != instructions.len()
        || !code
            .iter()
            .zip(instructions)
            .all(|(line, expected)| shape(line, expected))
    {
        return false;
    }
    let branches = code
        .iter()
        .enumerate()
        .filter(|(_, line)| line.text.starts_with('j'))
        .collect::<Vec<_>>();
    if branches.len() != pattern.edges.len() {
        return false;
    }
    branches
        .iter()
        .zip(pattern.edges)
        .all(|((index, line), (from, to))| {
            if index != from {
                return false;
            }
            match to {
                Some(to) => code
                    .get(*to)
                    .is_some_and(|destination| line.target == Some(destination.addr)),
                None => line
                    .target
                    .is_some_and(|to| image.is_code(to) && !code.iter().any(|l| l.addr == to)),
            }
        })
}

fn call_bytes(image: &Image<'_>, site: usize, callee: usize) -> Result<[u8; 5], String> {
    let bytes: [u8; 5] = image
        .read(site, 5)
        .ok_or("science batch: call mapping")?
        .try_into()
        .map_err(|_| "science batch: call width")?;
    require(
        x86::call_target(image, &bytes, site).map(|(_, target)| target) == Some(callee),
        "call target relationship",
    )?;
    Ok(bytes)
}

const OVERFLOW: Pattern = Pattern {
    instructions: "push rbp
push r15
push r14
push rsi
push rdi
push rbx
sub rsp,108h
lea rbp,[rsp+80h]
mov qword ptr [rbp+80h],0FFFFFFFFFFFFFFFEh
lea rdi,[rbp+60h]
and qword ptr [rdi],0
mov qword ptr [rdi+8],8
and qword ptr [rdi+10h],0
mov rsi,rcx
lea rbx,[rcx+148h]
lea r14,[rbp+40h]
lea r15,[rbp-60h]
cmp qword ptr [rsi+160h],2711h
@jb
mov byte ptr [rbp+7Fh],1
mov rcx,r14
mov rdx,rbx
@call
nop
and qword ptr [rbp-60h],0
mov byte ptr [rbp+7Fh],1
mov rcx,r14
mov rdx,r15
@call
nop
test al,1
@je
mov r8,rdx
mov rcx,r15
mov rdx,rbx
@call
mov byte ptr [rbp+7Fh],1
mov rcx,rdi
mov rdx,r15
@call
nop
@jmp
mov rax,[rbp+70h]
add [rsi+210h],rax
mov rax,[rbp+70h]
lea rdx,[rbp-60h]
mov [rdx+10h],rax
movups xmm0,[rbp+60h]
movaps [rdx],xmm0
mov byte ptr [rbp+7Fh],0
mov rcx,rsi
@call
nop
add rsp,108h
pop rbx
pop rdi
pop rsi
pop r14
pop r15
pop rbp
ret",
    edges: &[(18, Some(42)), (31, Some(42)), (41, Some(17))],
};

const REMOVE: Pattern = Pattern {
    instructions: "push r15
push r14
push rsi
push rdi
push rbx
sub rsp,0C0h
mov rbx,rcx
mov r15,[rdx+18h]
cmp r15,r8
@jbe
mov rax,r8
mov r14,rdx
mov r10,[rdx]
mov rdx,[rdx+10h]
add r8,rdx
xor ecx,ecx
cmp r8,r10
cmovae rcx,r10
sub r8,rcx
imul rsi,r8,0A0h
add rsi,[r14+8]
lea rdi,[rsp+20h]
mov ecx,0A0h
rep movsb [rdi],[rsi]
mov r9,rax
not r9
add r9,r15
cmp r9,rax
@jae
lea rax,[r8+1]
xor ecx,ecx
cmp rax,r10
cmovae rcx,r10
neg rcx
lea rdx,[r8+rcx]
inc rdx
mov rcx,r14
@jmp
mov qword ptr [rbx],2
@jmp
lea rcx,[rdx+1]
xor r8d,r8d
cmp rcx,r10
cmovae r8,r10
neg r8
add r8,rdx
inc r8
mov [r14+10h],r8
mov rcx,r14
mov r9,rax
@call
dec r15
mov [r14+18h],r15
lea rsi,[rsp+20h]
mov ecx,0A0h
mov rdi,rbx
rep movsb [rdi],[rsi]
mov rax,rbx
add rsp,0C0h
pop rbx
pop rdi
pop rsi
pop r14
pop r15
ret",
    edges: &[
        (9, Some(38)),
        (28, Some(40)),
        (37, Some(50)),
        (39, Some(57)),
    ],
};

const COLLECT: Pattern = Pattern {
    instructions: "push rbp
push rsi
push rdi
push rbx
sub rsp,0D8h
lea rbp,[rsp+80h]
mov qword ptr [rbp+50h],0FFFFFFFFFFFFFFFEh
mov rax,rdx
mov rbx,rcx
xor edx,edx
mov [rbp+40h],rax
cmp dword ptr [rax],2
setne dl
mov byte ptr [rbp+4Fh],1
@call
nop
mov r9,[rbx+8]
mov r8,[rbx+10h]
lea rdx,[rbp-60h]
mov ecx,0A0h
mov rdi,rdx
mov rax,[rbp+40h]
mov rsi,rax
rep movsb [rdi],[rsi]
mov rcx,[rdx]
add rax,8
mov qword ptr [rdx],2
imul rdx,r8,0A0h
add rdx,r9
add rdx,8
push 2
pop r9
cmp rcx,2
@je
mov [rdx-8],rcx
mov ecx,98h
mov rdi,rdx
mov rsi,rax
rep movsb [rdi],[rsi]
inc r8
add rdx,0A0h
mov rcx,r9
@jmp
mov [rbx+10h],r8
mov byte ptr [rbp+4Fh],0
lea rcx,[rbp-60h]
@call
nop
add rsp,0D8h
pop rbx
pop rdi
pop rsi
pop rbp
ret",
    edges: &[(33, Some(43)), (42, Some(32))],
};

const DISPOSE: Pattern = Pattern {
    instructions: "push rbp
push r15
push r14
push r13
push r12
push rsi
push rdi
push rbx
sub rsp,1F8h
lea rbp,[rsp+80h]
mov qword ptr [rbp+170h],0FFFFFFFFFFFFFFFEh
cmp qword ptr [rcx+188h],0FFFFFFFFFFFFFFFEh
@jne
mov rcx,rdx
add rsp,1F8h
pop rbx
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
pop rbp
@jmp
mov rbx,rcx
lea rax,[rbp+150h]
and qword ptr [rax],0
mov qword ptr [rax+8],8
and qword ptr [rax+10h],0
mov rcx,[rdx]
mov rsi,[rdx+8]
imul rax,[rdx+10h],0A0h
add rax,rsi
mov [rbp+130h],rsi
mov [rbp+138h],rsi
mov [rbp+140h],rcx
mov [rbp+148h],rax
lea r15,[rbp+48h]
lea r14,[rbp+0E8h]
lea r13,[rbp-58h]
lea r12,[rbp+0E0h]
cmp rsi,rax
@je
lea rax,[rsi+0A0h]
mov [rbp+138h],rax
mov rax,[rsi]
add rsi,8
mov ecx,98h
mov rdi,r13
rep movsb [rdi],[rsi]
cmp rax,2
@je
mov [rbp+40h],rax
mov ecx,98h
mov rdi,r15
mov rsi,r13
rep movsb [rdi],[rsi]
cmp byte ptr [rbp+0D8h],1
@jne
test al,1
@je
mov rax,[rbp+48h]
cmp rax,[rbx+1B0h]
@jne
mov rdx,[rbp+58h]
mov r8,[rbp+60h]
mov byte ptr [rbp+16Eh],1
lea rcx,[rbp+118h]
@call
nop
mov rax,[rbp+128h]
mov [r14+10h],rax
movups xmm0,[rbp+118h]
movups [r14],xmm0
or qword ptr [rbp+0E0h],0FFFFFFFFFFFFFFFFh
mov byte ptr [rbp+16Eh],1
lea rcx,[rbp+150h]
mov rdx,r12
@call
nop
lea rcx,[rbp+50h]
mov rax,[rcx+10h]
mov [rbp+0F0h],rax
movups xmm0,[rcx]
movaps [rbp+0E0h],xmm0
mov byte ptr [rbp+16Eh],0
mov r8d,2710h
lea rcx,[rbx+1C0h]
mov rdx,r12
@call
nop
@jmp
lea rcx,[rbp+50h]
@call
nop
lea rcx,[rbp+68h]
@call
nop
lea rcx,[rbp+80h]
@call
nop
mov rsi,[rbp+138h]
mov rax,[rbp+148h]
@jmp
mov byte ptr [rbp+16Fh],1
lea rcx,[rbp+130h]
@call
nop
cmp qword ptr [rbp+160h],0
@je
mov rax,[rbx+1A0h]
mov r8,[rbx+1A8h]
mov rcx,[r8+10h]
dec rcx
and rcx,0FFFFFFFFFFFFFFF0h
add rcx,rax
add rcx,10h
mov rax,[rbp+160h]
lea rdx,[rbp+40h]
mov [rdx+10h],rax
movups xmm0,[rbp+150h]
movaps [rdx],xmm0
mov rax,[r8+28h]
@mov-r8-global
mov byte ptr [rbp+16Fh],0
call r8
nop
@jmp
lea rcx,[rbp+150h]
@call
nop
add rsp,1F8h
pop rbx
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
pop rbp
ret",
    edges: &[
        (12, Some(24)),
        (23, None),
        (42, Some(104)),
        (51, Some(104)),
        (58, Some(92)),
        (60, Some(92)),
        (63, Some(92)),
        (91, Some(95)),
        (103, Some(41)),
        (109, Some(128)),
        (127, Some(131)),
    ],
};

const ORDINARY: Pattern = Pattern {
    instructions: "push rbp
push r15
push r14
push r13
push r12
push rsi
push rdi
push rbx
sub rsp,0E8h
lea rbp,[rsp+80h]
mov qword ptr [rbp+60h],0FFFFFFFFFFFFFFFEh
mov r14d,r9d
mov rdi,r8
mov rbx,rdx
mov rsi,rcx
lea r15,[rdx+438h]
mov rcx,r15
@call
mov rax,[rbx+460h]
push 2
pop r13
cmp rax,2
@jne
@jmp
xor ecx,ecx
mov rdx,rdi
sub rdx,[rbx+488h]
cmovae rcx,rdx
cmp rcx,1B773Fh
@ja
movups xmm0,[rbx+470h]
movaps [rbp-10h],xmm0
mov r12,[rbx+468h]
mov r13,rax
mov rcx,r15
@call
lea r15,[rbx+0F0h]
mov rcx,r15
@call
cmp byte ptr [rbx+430h],1
@jne
or qword ptr [rsi],0FFFFFFFFFFFFFFFFh
@jmp
mov [rbp+58h],r15
add rbx,0F8h
mov rcx,rbx
mov rdx,rdi
@call
nop
test rax,rax
@je
or qword ptr [rsi],0FFFFFFFFFFFFFFFFh
mov r15,[rbp+58h]
mov rcx,r15
@call
mov rax,rsi
add rsp,0E8h
pop rbx
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
pop rbp
ret
lea rcx,[rbp+28h]
mov rdx,rbx
@call
nop
mov rdx,[rbp+28h]
cmp rdx,0FFFFFFFFFFFFFFFFh
@je
movups xmm0,[rbp+30h]
movups xmm1,[rbp+40h]
movups [rbp+18h],xmm1
movups [rbp+8],xmm0
mov [rbp],rdx
push 2
pop rcx
lea rax,[rbp+50h]
cmp r13d,2
@je
test rdx,rdx
@js
test r13b,1
@je
cmp r12,[rbp+20h]
@jne
movaps xmm0,[rbp-10h]
movaps [rbp-20h],xmm0
mov qword ptr [rbp+50h],1
lea rax,[rbp-28h]
mov rcx,r12
mov [rax],rcx
cmp dword ptr [rbp+50h],2
@jne
or qword ptr [rbp+28h],0FFFFFFFFFFFFFFFFh
xor eax,eax
@jmp
movaps xmm0,[rbp-20h]
lea rdx,[rbp-40h]
movaps [rdx],xmm0
lea rcx,[rbp+28h]
@call
nop
cmp qword ptr [rbp+28h],0FFFFFFFFFFFFFFFFh
@je
mov rax,[rbp+30h]
@jmp
xor eax,eax
mov rcx,[rbp+38h]
mov [rsp+30h],r14b
mov [rsp+28h],rcx
mov [rsp+20h],rax
mov r8,rbp
mov rcx,rsi
mov rdx,rbx
mov r9,rdi
@call
nop
lea rcx,[rbp+28h]
@call
nop
mov rcx,rbp
@call
nop
mov rcx,[rbp+58h]
@jmp",
    edges: &[
        (22, Some(24)),
        (23, Some(34)),
        (29, Some(34)),
        (40, Some(43)),
        (42, Some(53)),
        (50, Some(66)),
        (72, Some(51)),
        (82, Some(94)),
        (84, Some(94)),
        (86, Some(94)),
        (88, Some(94)),
        (96, Some(100)),
        (99, Some(112)),
        (107, Some(110)),
        (109, Some(111)),
        (128, Some(54)),
    ],
};

const BOUND: Pattern = Pattern {
    instructions: "push rbp
push r15
push r14
push rsi
push rdi
push rbx
sub rsp,68h
lea rbp,[rsp+60h]
mov qword ptr [rbp],0FFFFFFFFFFFFFFFEh
mov rsi,rcx
mov rax,8000000000000001h
cmp [r8],rax
@jne
mov rdi,r9
mov rbx,r8
mov r14,rdx
mov r15,[r8+20h]
mov rcx,rdx
mov rdx,r15
@call
test al,al
@je
lea rcx,[r14+438h]
mov [rbp-8],rcx
@call
mov rax,[r14+460h]
cmp rax,2
@je
xor ecx,ecx
mov rdx,rdi
sub rdx,[r14+488h]
cmovae rcx,rdx
cmp rcx,1B7740h
setb cl
and al,cl
cmp al,1
@jne
cmp [r14+468h],r15
@jne
lea rdx,[r14+470h]
lea rcx,[rbp-20h]
@call
nop
@jmp
or qword ptr [rsi],0FFFFFFFFFFFFFFFFh
@jmp
or qword ptr [rbp-20h],0FFFFFFFFFFFFFFFFh
lea rcx,[r14+438h]
@call
nop
lea r15,[r14+0F0h]
mov rcx,r15
@call
nop
cmp byte ptr [r14+430h],1
@jne
or qword ptr [rsi],0FFFFFFFFFFFFFFFFh
mov rcx,r15
@call
nop
@jmp
mov al,[rbp+60h]
add r14,0F8h
mov rcx,[rbp-10h]
cmp qword ptr [rbp-20h],0FFFFFFFFFFFFFFFFh
mov [rbp-8],r15
@je
mov rdx,[rbp-18h]
@jmp
xor edx,edx
mov [rsp+30h],al
mov [rsp+28h],rcx
mov [rsp+20h],rdx
mov rcx,rsi
mov rdx,r14
mov r8,rbx
mov r9,rdi
@call
nop
mov rcx,[rbp-8]
@call
nop
lea rcx,[rbp-20h]
@call
mov rax,rsi
add rsp,68h
pop rbx
pop rdi
pop rsi
pop r14
pop r15
pop rbp
ret",
    edges: &[
        (12, Some(44)),
        (21, Some(44)),
        (27, Some(46)),
        (36, Some(46)),
        (38, Some(46)),
        (43, Some(47)),
        (45, Some(84)),
        (55, Some(61)),
        (60, Some(82)),
        (66, Some(69)),
        (68, Some(70)),
    ],
};

const RING_MOVE: Pattern = Pattern {
    instructions: "push r15
push r14
push r13
push r12
push rsi
push rdi
push rbp
push rbx
sub rsp,28h
mov rdi,rdx
mov rdx,r8
sub rdx,rdi
@je
mov rbx,r9
test r9,r9
@je
mov rsi,r8
mov rbp,[rcx]
mov rax,rbp
add rax,rdx
cmovae rax,rdx
mov r12,rbp
sub r12,rdi
mov r15,rbp
sub r15,r8
mov r13,rbx
sub r13,r12
@jbe
cmp rax,rbx
@jae
cmp rbx,r15
@jbe
sub r12,r15
mov rbx,[rcx+8]
imul r14,r12,0A0h
lea rcx,[rbx+r14]
imul r8,r13,0A0h
mov rdx,rbx
@call
sub rbp,r12
imul rdx,rbp,0A0h
add rdx,rbx
mov rcx,rbx
mov r8,r14
@call
imul rdx,rdi,0A0h
add rdx,rbx
imul rcx,rsi,0A0h
add rcx,rbx
imul r8,r15,0A0h
@jmp
add rsp,28h
pop rbx
pop rbp
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
ret
mov r12,rbx
sub r12,r15
@jbe
cmp rax,rbx
@jae
mov rbx,[rcx+8]
imul rdi,0A0h
add rdi,rbx
imul r14,r15,0A0h
lea rdx,[rdi+r14]
imul r8,r12,0A0h
mov rcx,rbx
@call
imul rcx,rsi,0A0h
add rcx,rbx
mov rdx,rdi
@jmp
sub rbx,r15
@jbe
sub r15,r12
mov r14,[rcx+8]
imul rdx,rdi,0A0h
add rdx,r14
imul rsi,0A0h
add rsi,r14
imul rdi,r12,0A0h
mov rcx,rsi
mov r8,rdi
@call
add rsi,rdi
imul rdi,r15,0A0h
mov rcx,rsi
mov rdx,r14
mov r8,rdi
@call
add rdi,r14
imul r8,rbx,0A0h
mov rcx,r14
@jmp
mov rax,[rcx+8]
imul rdx,rdi,0A0h
add rdx,rax
imul rcx,rsi,0A0h
add rcx,rax
imul r8,rbx,0A0h
@jmp
mov rbx,[rcx+8]
imul rsi,0A0h
add rsi,rbx
imul r14,r12,0A0h
lea rcx,[rsi+r14]
imul r8,r13,0A0h
mov rdx,rbx
@call
imul rdx,rdi,0A0h
add rdx,rbx
mov rcx,rsi
mov r8,r14
@jmp
mov rbx,[rcx+8]
imul rdi,0A0h
add rdi,rbx
imul rcx,rsi,0A0h
add rcx,rbx
imul rsi,r15,0A0h
mov rdx,rdi
mov r8,rsi
@call
add rdi,rsi
imul r8,r12,0A0h
mov rcx,rbx
mov rdx,rdi
@jmp
mov rbx,[rcx+8]
imul rdx,rdi,0A0h
add rdx,rbx
imul rsi,0A0h
add rsi,rbx
imul rdi,r12,0A0h
mov rcx,rsi
mov r8,rdi
@call
add rsi,rdi
imul r8,r13,0A0h
mov rcx,rsi
mov rdx,rbx
add rsp,28h
pop rbx
pop rbp
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
@jmp",
    edges: &[
        (12, Some(51)),
        (15, Some(51)),
        (27, Some(61)),
        (29, Some(78)),
        (31, Some(107)),
        (50, Some(147)),
        (63, Some(100)),
        (65, Some(120)),
        (77, Some(118)),
        (79, Some(134)),
        (99, Some(132)),
        (106, Some(147)),
        (119, Some(147)),
        (133, Some(147)),
        (156, None),
    ],
};

const ITERATOR: Pattern = Pattern {
    instructions: "push rsi
push rdi
push rbx
sub rsp,40h
mov rsi,rdx
mov rdi,rcx
mov r8,[rdx+18h]
lea rbx,[rsp+20h]
mov rcx,rbx
@call
imul rax,[rbx],0A0h
imul rcx,[rbx+10h],0A0h
imul rdx,[rbx+8],0A0h
imul r8,[rbx+18h],0A0h
mov r9,[rsi+8]
add rax,r9
add rcx,r9
add rdx,r9
add r8,r9
mov [rdi],rax
mov [rdi+8],rdx
mov [rdi+10h],rcx
mov [rdi+18h],r8
mov rax,rdi
add rsp,40h
pop rbx
pop rdi
pop rsi
ret",
    edges: &[],
};

const ELEMENTS_DROP: Pattern = Pattern {
    instructions: "push rbp
push rsi
push rdi
sub rsp,40h
lea rbp,[rsp+40h]
mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh
mov rax,rcx
mov rcx,[rcx+8]
mov rax,[rax+10h]
mov [rbp-10h],rax
mov rax,[rbp-10h]
test rax,rax
@je
lea rsi,[rcx+0A0h]
dec rax
mov [rbp-10h],rax
mov [rbp-18h],rsi
@call
nop
mov rcx,rsi
@jmp
add rsp,40h
pop rdi
pop rsi
pop rbp
ret",
    edges: &[(12, Some(21)), (20, Some(10))],
};

const VECTOR_DROP: Pattern = Pattern {
    instructions: "push rbp
sub rsp,30h
lea rbp,[rsp+30h]
mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh
mov [rbp-10h],rcx
@call
nop
mov rcx,[rbp-10h]
add rsp,30h
pop rbp
@jmp",
    edges: &[(10, None)],
};

/// Reuse an already discovered producer; this function adds no second producer scan.
fn locate_legacy(
    scan: &ReferenceScan<'_, '_>,
    producer: ScienceProducer,
) -> Result<ScienceBatchPrune, String> {
    require(scan.pointer_width == 8, "requires 64-bit image")?;
    let builder = locate_builder(scan, producer)?;
    let routes = locate_routes(scan, builder)?;
    let producer_code = body(scan, producer.producer)?;
    let enqueue = seq(
        &producer_code,
        &["mov rdx,rbp", "mov rcx,r13", "@call", "nop"],
        "unique producer enqueue call",
    )?;
    let enqueuer = target(&producer_code[enqueue + 2])?;
    let state = seq(
        &producer_code[..enqueue],
        &[
            "lea r13,[r14+0F8h]",
            "mov rcx,r13",
            "@call",
            "mov [rbp-30h],rax",
            "mov [rbp-28h],rdx",
        ],
        "producer queue state from original owner",
    )?;
    require(
        state < enqueue,
        "queue state established before owned enqueue",
    )?;
    let enqueue_code = body(scan, enqueuer)?;
    seq(
        &enqueue_code,
        &[
            "mov rbx,rcx",
            "lea rax,[rbp+40h]",
            "mov ecx,98h",
            "mov rdi,rax",
            "mov rsi,rdx",
            "rep movsb [rdi],[rsi]",
            "and word ptr [rax+98h],0",
        ],
        "owned record transfer into enqueuer",
    )?;
    let overflow_call = seq(
        &enqueue_code,
        &[
            "mov byte ptr [rbp+0EFh],0",
            "mov rcx,rbx",
            "@call",
            "nop",
            "add rsp,178h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ],
        "enqueuer overflow before complete return",
    )?;
    let overflow_witness = target(&enqueue_code[overflow_call + 2])?;
    let overflow = body(scan, overflow_witness)?;
    require(
        full(scan, &overflow, &OVERFLOW),
        "complete native overflow ownership path",
    )?;
    let builder_code = body(scan, builder)?;
    let iterator = seq(
        &builder_code,
        &[
            "lea rsi,[r14+148h]",
            "lea rcx,[rbp+70h]",
            "mov rdx,rsi",
            "@call",
            "nop",
        ],
        "builder queue iterator relationship",
    )?;
    require(
        target(&builder_code[iterator + 3])? == target(&overflow[22])?,
        "builder and overflow share the same ring descriptor iterator",
    )?;
    let native_remove = target(&overflow[35])?;
    let native_collect = target(&overflow[39])?;
    let native_dispose = target(&overflow[51])?;
    let remove = body(scan, native_remove)?;
    require(full(scan, &remove, &REMOVE), "complete ring record removal")?;
    require(
        register_flow::proves_local_definitions(
            &remove,
            |text| {
                Some(match text {
                    "mov r9,rax" => (0, 7),
                    "not r9" | "add r9,r15" => (7, 7),
                    "cmp r9,rax" => (7, 0),
                    other if !other.contains("r9") => (0, 0),
                    _ => return None,
                })
            },
            None,
        ),
        "remover uses only three incoming argument registers",
    )?;
    let ring_move = body(scan, target(&remove[50])?)?;
    require(
        full(scan, &ring_move, &RING_MOVE),
        "complete A0-stride wrapped ring moves",
    )?;
    let memory_move = target(&ring_move[38])?;
    require(
        ring_move
            .iter()
            .filter(|line| {
                shape(line, "@call")
                    || line.text.starts_with("jmp ")
                        && line
                            .target
                            .is_some_and(|to| !ring_move.iter().any(|l| l.addr == to))
            })
            .all(|line| line.target == Some(memory_move)),
        "ring movement shares one byte-copy primitive",
    )?;
    let collect = body(scan, native_collect)?;
    require(
        full(scan, &collect, &COLLECT),
        "complete detached-record vector transfer",
    )?;
    let record_drop = target(&collect[46])?;
    let present_drop_entry = validate_record_drop(scan, record_drop, producer.map_drop)?;
    let dispose = body(scan, native_dispose)?;
    require(
        full(scan, &dispose, &DISPOSE),
        "complete disposal and owned state-update path",
    )?;
    let string_drop =
        validate_disposal(scan, &dispose, present_drop_entry, producer.map_drop, false)?;
    let present = decode_present_drop(scan, present_drop_entry)?;
    require(
        target(&present[6])? == string_drop && target(&present[10])? == string_drop,
        "disposal and detached-record strings share native destruction",
    )?;
    validate_iterator(scan, target(&overflow[22])?)?;
    let queue = QueueLayout {
        activation_tag: 0x138,
        state_from_owner: 0xf8,
        descriptor: 0x148,
        capacity: 0,
        data: 8,
        head: 0x10,
        length: 0x18,
        record_stride: 0xa0,
        name_pointer: 0x30,
        name_length: 0x38,
        properties: 0x40,
    };
    let dispatch_slot = target(&dispose[123])?;
    require(
        scan.segments
            .iter()
            .any(|s| !s.executable && s.contains(dispatch_slot))
            && scan.read_usize(dispatch_slot).is_some(),
        "state sink dispatch slot is mapped data",
    )?;
    let found = ScienceBatchPrune {
        abi: BuilderAbi::LegacySeven,
        builder,
        routes,
        queue,
        native_remove,
        native_collect,
        native_dispose,
        vector_drop: target(&dispose[23])?,
        overflow_witness,
        absent_discriminant: 2,
        record_drop,
        present_drop_entry,
        sink: DisposalSink {
            call_site: dispose[125].addr,
            instance_offset: 0x1a0,
            table_offset: 0x1a8,
            method_offset: 0x28,
            dispatch_slot,
        },
    };
    validate_adapter(scan, found)?;
    Ok(found)
}

/// Shared immutable builder ABI proof, reused immediately before scoped attachment.
pub fn validate_adapter(image: &Image<'_>, found: ScienceBatchPrune) -> Result<(), String> {
    if found.abi == BuilderAbi::CurrentFour {
        return validate_current_adapter(image, found);
    }
    let fail = || "science batch: builder ABI or caller changed".to_owned();
    let (start, end) = image.function_bounds(found.builder).ok_or_else(fail)?;
    if image.pointer_width != 8 || start != found.builder || end <= start || end - start > 0x5000 {
        return Err(fail());
    }
    let code = x86::disasm(
        image.read(start, end - start).ok_or_else(fail)?,
        start,
        usize::MAX,
    );
    // Eight pushes and 288h local bytes put incoming RSP at RBP+248h.
    let prologue = [
        "push rbp",
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,288h",
        "lea rbp,[rsp+80h]",
    ];
    if code.len() < prologue.len() || !code.iter().zip(prologue).all(|(l, s)| l.text == s) {
        return Err(fail());
    }
    let guard = code.get(11).zip(code.get(12)).ok_or_else(fail)?;
    let absent = guard
        .1
        .target
        .and_then(|address| code.iter().position(|l| l.addr == address))
        .ok_or_else(fail)?;
    if guard.0.text != "cmp dword ptr [rdx+138h],2"
        || !guard.1.text.starts_with("jne ")
        || code[absent].text != "or qword ptr [rcx],0FFFFFFFFFFFFFFFFh"
        || code
            .get(absent + 1)
            .and_then(|l| l.target)
            .and_then(|address| code.iter().find(|l| l.addr == address))
            .is_none_or(|l| l.text != "mov rax,rcx")
    {
        return Err(fail());
    }
    let stack = code
        .iter()
        .filter(|l| {
            ["[rbp+270h]", "[rbp+278h]", "[rbp+280h]"]
                .iter()
                .any(|s| l.text.contains(s))
        })
        .map(|l| l.text.as_str())
        .collect::<Vec<_>>();
    if stack
        != [
            "cmp qword ptr [rbp+270h],0",
            "mov rdx,[rbp+270h]",
            "mov r8,[rbp+278h]",
            "cmp qword ptr [rbp+270h],0",
            "mov rdx,[rbp+270h]",
            "mov r8,[rbp+278h]",
            "cmp byte ptr [rbp+280h],0",
            "cmp qword ptr [rbp+270h],0",
            "mov rdx,[rbp+270h]",
            "mov r8,[rbp+278h]",
        ]
    {
        return Err(fail());
    }
    // The locator additionally proves complete callers, all seven argument definitions,
    // native empty/success output and the RAX=out epilogue. Recheck both actual CALL bytes.
    for route in found.routes {
        if image.function_bounds(route.builder_call).map(|v| v.0) != Some(route.preparation)
            || image.read(route.builder_call, 5) != Some(route.expected.as_slice())
            || x86::call_target(image, &route.expected, route.builder_call).map(|v| v.1)
                != Some(start)
        {
            return Err(fail());
        }
    }
    let q = found.queue;
    if (
        q.descriptor,
        q.capacity,
        q.data,
        q.head,
        q.length,
        q.record_stride,
        q.name_pointer,
        q.name_length,
        q.properties,
    ) != (0x148, 0, 8, 0x10, 0x18, 0xa0, 0x30, 0x38, 0x40)
        || q.activation_tag != 0x138
        || q.state_from_owner != 0xf8
        || found.absent_discriminant != 2
    {
        return Err("science batch: unsupported ownership layout".into());
    }
    Ok(())
}

fn locate_builder(
    scan: &ReferenceScan<'_, '_>,
    producer: ScienceProducer,
) -> Result<usize, String> {
    let wire = b"{\"type\":,\"properties\":{}}]}";
    let anchor = one(
        scan.find_bytes(wire)
            .into_iter()
            .filter(|&at| constant(scan, at, wire))
            .collect(),
        "unique immutable event wire fragments",
    )?;
    let reference = one(
        scan.code_refs(anchor..anchor + 1),
        "unique event wire writer",
    )?;
    let builder = reference.function;
    let code = body(scan, builder)?;
    seq(
        &code,
        &[
            "cmp dword ptr [rdx+138h],2",
            "@jne",
            "mov r12,r9",
            "mov rsi,r8",
            "mov r14,rdx",
            "mov [rbp+130h],rcx",
            "mov rcx,rdx",
            "mov rdx,r9",
            "@call",
            "mov rcx,rsi",
            "@call",
        ],
        "batch builder input and owned-output ABI",
    )?;
    seq(
        &code,
        &[
            "lea rsi,[r14+148h]",
            "lea rcx,[rbp+70h]",
            "mov rdx,rsi",
            "@call",
            "nop",
        ],
        "builder iterates same native queue descriptor",
    )?;
    let absent = seq(
        &code,
        &[
            "test rax,rax",
            "@je",
            "mov [rbp+1D8h],rdi",
            "mov [rbp+1E0h],r12",
        ],
        "native no-candidate decision",
    )?;
    let empty = at(&code, target(&code[absent + 1])?)?;
    require(
        seq(
            &code[empty..],
            &[
                "mov rsi,[rbp+130h]",
                "or qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
                "lea rcx,[rbp+100h]",
                "@call",
                "mov rcx,rsi",
                "@jmp",
            ],
            "native empty builder cleanup",
        )? == 0,
        "empty result remains native",
    )?;
    let epilogue = at(&code, target(&code[empty + 5])?)?;
    require(
        seq(
            &code[epilogue..],
            &[
                "mov rax,rcx",
                "add rsp,288h",
                "pop rbx",
                "pop rdi",
                "pop rsi",
                "pop r12",
                "pop r13",
                "pop r14",
                "pop r15",
                "pop rbp",
                "ret",
            ],
            "builder complete normal epilogue",
        )? == 0,
        "empty result completes normally",
    )?;
    seq(
        &code,
        &[
            "mov rdx,[rsi+30h]",
            "mov r8,[rsi+38h]",
            "mov byte ptr [rbp+1FFh],1",
            "mov rcx,r13",
            "@call",
            "nop",
        ],
        "queued name feeds exact wire writer",
    )?;
    seq(
        &code,
        &[
            "lea rcx,[rsi+40h]",
            "mov byte ptr [rbp+1FFh],1",
            "@call",
            "nop",
        ],
        "queued properties map feeds same serializer",
    )?;
    let writer = seq(
        &code,
        &[
            "@jne",
            "mov byte ptr [rbp+1FFh],1",
            "mov rcx,r13",
            "mov rdx,rdi",
            "@call",
            "nop",
            "lea rbx,[rbp+150h]",
            "@jmp",
        ],
        "batch value writer call",
    )?;
    let adapter = body(scan, target(&code[writer + 4])?)?;
    let adapter_shapes = [
        "sub rsp,38h",
        "mov rax,rdx",
        "lea rdx,[rsp+30h]",
        "mov [rdx],rcx",
        "mov rcx,rax",
        "@call",
        "lea rcx,[rsp+28h]",
        "mov [rcx],rax",
        "@call",
        "nop",
        "add rsp,38h",
        "ret",
    ];
    require(
        adapter.len() == adapter_shapes.len()
            && seq(&adapter, &adapter_shapes, "complete value writer adapter")? == 0
            && target(&adapter[5])? == producer.value_serializer,
        "batch writer shares validated value serializer",
    )?;
    Ok(builder)
}

fn locate_routes(scan: &ReferenceScan<'_, '_>, builder: usize) -> Result<[BatchRoute; 2], String> {
    let mut ordinary = Vec::new();
    let mut bound = Vec::new();
    for (address, site) in callers(scan, builder) {
        let code = body(scan, address)?;
        if full(scan, &code, &ORDINARY) && code[119].addr == site {
            ordinary.push((address, code));
        } else if full(scan, &code, &BOUND) && code[77].addr == site {
            bound.push((address, code));
        } else {
            return Err("science batch: unsupported or changed builder caller".into());
        }
    }
    let (ordinary_address, ordinary_code) =
        one(ordinary, "one complete ordinary batch preparation")?;
    let (bound_address, bound_code) = one(bound, "one complete bound batch preparation")?;
    require(
        target(&ordinary_code[17])? == target(&ordinary_code[38])?
            && target(&ordinary_code[38])? == target(&bound_code[24])?
            && target(&bound_code[24])? == target(&bound_code[52])?
            && target(&ordinary_code[35])? == target(&ordinary_code[54])?
            && target(&ordinary_code[54])? == target(&bound_code[48])?
            && target(&bound_code[48])? == target(&bound_code[58])?
            && target(&bound_code[58])? == target(&bound_code[80])?,
        "both routes retain one existing queue lock/unlock pair",
    )?;
    let ordinary_outer = outer_route(
        scan,
        ordinary_address,
        ordinary_code[119].addr,
        builder,
        false,
    )?;
    let bound_outer = outer_route(scan, bound_address, bound_code[77].addr, builder, true)?;
    Ok([ordinary_outer, bound_outer])
}

fn outer_route(
    scan: &ReferenceScan<'_, '_>,
    preparation: usize,
    builder_call: usize,
    builder: usize,
    bound: bool,
) -> Result<BatchRoute, String> {
    let mut found = Vec::new();
    let outer_callers = callers(scan, preparation);
    require(
        outer_callers.len() == 1,
        "one direct outer preparation caller",
    )?;
    for (outer, site) in outer_callers {
        let code = body(scan, outer)?;
        let call = at(&code, site)?;
        let expected: &[&str] = if bound {
            &[
                "@call",
                "nop",
                "cmp qword ptr [rbp-48h],0FFFFFFFFFFFFFFFFh",
                "@je",
            ]
        } else {
            &[
                "@call",
                "nop",
                "mov rax,[rbp+1E0h]",
                "cmp rax,0FFFFFFFFFFFFFFFFh",
                "@je",
            ]
        };
        if !code[call..]
            .iter()
            .zip(expected)
            .all(|(line, expected)| shape(line, expected))
        {
            continue;
        }
        let branch = &code[call + expected.len() - 1];
        let empty = at(&code, target(branch)?)?;
        let native_empty_completion = if bound {
            if seq(
                &code[empty..],
                &[
                    "mov rax,[rbp+958h]",
                    "mov byte ptr [rax+180h],1",
                    "xor eax,eax",
                    "@jmp",
                ],
                "bound empty terminal state",
            )? != 0
            {
                continue;
            }
            let end = at(&code, target(&code[empty + 3])?)?;
            require(
                seq(
                    &code[end..],
                    &[
                        "movaps xmm6,[rbp+970h]",
                        "add rsp,0A08h",
                        "pop rbx",
                        "pop rdi",
                        "pop rsi",
                        "pop r12",
                        "pop r13",
                        "pop r14",
                        "pop r15",
                        "pop rbp",
                        "ret",
                    ],
                    "bound complete empty epilogue",
                )? == 0,
                "bound empty normal return",
            )?;
            code[empty].addr
        } else {
            if seq(
                &code[empty..],
                &["mov rdi,0FFFFFFFFFFFFFFFFh", "@jmp"],
                "ordinary empty result",
            )? != 0
            {
                continue;
            }
            let end = at(&code, target(&code[empty + 1])?)?;
            require(
                seq(
                    &code[end..],
                    &[
                        "mov [rsi],rdi",
                        "movaps xmm0,[rbp+720h]",
                        "movups [rsi+8],xmm0",
                        "mov al,1",
                        "mov rcx,[rbp+8C8h]",
                        "mov [rcx+100h],al",
                        "movaps xmm6,[rbp+8E0h]",
                        "add rsp,978h",
                        "pop rbx",
                        "pop rdi",
                        "pop rsi",
                        "pop r12",
                        "pop r13",
                        "pop r14",
                        "pop r15",
                        "pop rbp",
                        "ret",
                    ],
                    "ordinary complete empty epilogue",
                )? == 0,
                "ordinary empty normal return",
            )?;
            code[end].addr
        };
        found.push(BatchRoute {
            preparation,
            builder_call,
            expected: call_bytes(scan, builder_call, builder)?,
            outer,
            preparation_call: site,
            absent_branch: branch.addr,
            native_empty_completion,
        });
    }
    one(
        found,
        "one outer caller with established native empty completion",
    )
}

fn decode_present_drop(image: &Image<'_>, address: usize) -> Result<Vec<x86::Line>, String> {
    let code = x86::disasm(
        image
            .read(address, 64)
            .ok_or("science batch: record drop mapping")?,
        address,
        16,
    );
    let expected = [
        "push rbp",
        "sub rsp,30h",
        "lea rbp,[rsp+30h]",
        "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
        "mov [rbp-10h],rcx",
        "add rcx,10h",
        "@call",
        "nop",
        "mov rax,[rbp-10h]",
        "lea rcx,[rax+28h]",
        "@call",
        "nop",
        "mov rcx,[rbp-10h]",
        "add rcx,40h",
        "add rsp,30h",
        "pop rbp",
    ];
    require(
        code.len() == expected.len() && seq(&code, &expected, "complete present record drop")? == 0,
        "present drop exact instruction prefix",
    )?;
    Ok(code)
}

fn validate_record_drop(
    image: &Image<'_>,
    address: usize,
    map_drop: usize,
) -> Result<usize, String> {
    let dispatch = x86::disasm(
        image
            .read(address, 16)
            .ok_or("science batch: drop dispatch mapping")?,
        address,
        3,
    );
    require(
        dispatch.len() == 3
            && seq(
                &dispatch,
                &["cmp dword ptr [rcx],2", "@jne", "ret"],
                "absent record drop dispatch",
            )? == 0,
        "exact absent/present record destruction",
    )?;
    let present = target(&dispatch[1])?;
    let code = decode_present_drop(image, present)?;
    let tail_at = code.last().ok_or("science batch: present drop end")?;
    let tail_at = tail_at
        .addr
        .checked_add(tail_at.len)
        .ok_or("science batch: drop overflow")?;
    let tail = x86::disasm(
        image
            .read(tail_at, 5)
            .ok_or("science batch: map drop tail mapping")?,
        tail_at,
        1,
    );
    require(
        tail.len() == 1 && shape(&tail[0], "@jmp") && tail[0].target == Some(map_drop),
        "present record tail-drops validated map",
    )?;
    Ok(present)
}

fn validate_disposal(
    scan: &ReferenceScan<'_, '_>,
    dispose: &[x86::Line],
    present: usize,
    map_drop: usize,
    current: bool,
) -> Result<usize, String> {
    let vector_drop = target(&dispose[23])?;
    let vector = body(scan, vector_drop)?;
    require(
        full(scan, &vector, &VECTOR_DROP),
        "complete record vector drop wrapper",
    )?;
    if current {
        current_vector_elements(scan, target(&vector[5])?, present)?;
    } else {
        let elements = body(scan, target(&vector[5])?)?;
        require(
            full(scan, &elements, &ELEMENTS_DROP) && target(&elements[17])? == present,
            "vector elements use same present record destruction",
        )?;
    }
    let free = target(&vector[10])?;
    let free = x86::disasm(
        scan.read(free, 16)
            .ok_or("science batch: vector free mapping")?,
        free,
        3,
    );
    require(
        free.len() == 3
            && seq(
                &free,
                &[
                    "mov edx,8",
                    if current {
                        "mov r8d,0C0h"
                    } else {
                        "mov r8d,0A0h"
                    },
                    "@jmp",
                ],
                "record vector free stride/alignment",
            )? == 0,
        "native record allocation disposal",
    )?;
    let key = body(scan, target(&dispose[68])?)?;
    let prefix = seq(
        &key,
        &[
            "@lea-rdx",
            "@call",
            "mov rax,rsi",
            "add rsp,40h",
            "pop rsi",
            "ret",
        ],
        "disposal key formatter",
    )?;
    // The RIP-relative operand points at a compact native formatting program, not directly at
    // its text. A positive byte introduces that many literal bytes: 02 'e' ':' C0 00. Check the
    // whole small program at the decoded operand; do not skip its header or search for a suffix.
    require(
        constant(scan, target(&key[prefix])?, b"\x02e:\xc0\x00"),
        "static disposal key format program",
    )?;
    let mut formatter = body(scan, target(&key[prefix + 1])?)?;
    if current {
        let shapes = [
            "push rsi",
            "sub rsp,20h",
            "mov rsi,rcx",
            "test r8b,1",
            "@jne",
            "mov rcx,rsi",
            "@call",
            "@jmp",
            "shr r8,1",
            "mov rcx,rsi",
            "@call",
            "mov rax,rsi",
            "add rsp,20h",
            "pop rsi",
            "ret",
        ];
        require(
            formatter.len() == shapes.len()
                && seq(
                    &formatter,
                    &shapes,
                    "current complete native formatting selector",
                )? == 0
                && target(&formatter[4])? == formatter[8].addr
                && target(&formatter[7])? == formatter[11].addr,
            "current formatting packed-pointer selector",
        )?;
        require(
            key.get(..11).is_some_and(|c| {
                c.iter()
                    .zip([
                        "push rsi",
                        "sub rsp,40h",
                        "mov rsi,rcx",
                        "lea rax,[rsp+20h]",
                        "mov [rax],rdx",
                        "mov [rax+8],r8",
                        "lea r8,[rsp+30h]",
                        "mov [r8],rax",
                        "@lea-rax",
                        "mov [r8+8],rax",
                        "@lea-rdx",
                    ])
                    .all(|(l, s)| shape(l, s))
            }),
            "current formatting argument pointer is aligned and borrowed",
        )?;
        formatter = body(scan, target(&formatter[6])?)?;
    }
    seq(
        &formatter,
        &["mov rdi,r8", "mov rbx,rdx", "mov rsi,rcx"],
        "formatter borrows its actual program and argument frame",
    )?;
    let program = seq(
        &formatter,
        &[
            "movzx edx,byte ptr [rbx]",
            "test dl,dl",
            "@je",
            "xor eax,eax",
            "mov rcx,rbx",
            "xor r14d,r14d",
            "@jmp",
        ],
        "formatter program first-byte dispatch",
    )?;
    let literal = seq(
        &formatter,
        &[
            "movzx edx,dl",
            "add r14,rdx",
            "add rcx,rdx",
            "movzx edx,byte ptr [rcx]",
            "test dl,dl",
            "@je",
            "inc rcx",
            "test dl,dl",
            "@jns",
        ],
        "formatter positive-byte literal extent",
    )?;
    require(
        target(&formatter[program + 6])? == formatter[literal + 6].addr
            && target(&formatter[literal + 8])? == formatter[literal].addr,
        "format header supplies the literal run length",
    )?;
    seq(
        &formatter,
        &[
            if current {
                "lea rcx,[rbp-18h]"
            } else {
                "lea rcx,[rbp-20h]"
            },
            "mov r8,rbx",
            "mov r9,rdi",
            "@call",
            "nop",
        ],
        "formatter forwards that same encoded program and borrowed frame",
    )?;
    let string_drop = target(&dispose[93])?;
    require(
        target(&dispose[96])? == string_drop,
        "record name and optional key string drops",
    )?;
    let map = body(scan, target(&dispose[99])?)?;
    let map_shapes = [
        "push rbp",
        "sub rsp,30h",
        "lea rbp,[rsp+30h]",
        "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
        "mov [rbp-10h],rcx",
        "add rcx,18h",
        "@call",
        "nop",
        "mov rcx,[rbp-10h]",
        "add rsp,30h",
        "pop rbp",
        "@jmp",
    ];
    require(
        map.len() == map_shapes.len()
            && seq(
                &map,
                &map_shapes,
                "complete specialized disposal map cleanup",
            )? == 0,
        "disposal map exact extent",
    )?;
    let native_map = body(scan, map_drop)?;
    let hash = seq(
        &native_map,
        &[
            "add rcx,18h",
            "mov [rbp-10h],rax",
            "lea rdx,[rax+38h]",
            "push 8",
            "pop r8",
            "push 10h",
            "pop r9",
            "@call",
        ],
        "producer's validated map hash disposal",
    )?;
    require(
        target(&map[11])? == target(native_map.last().ok_or("science batch: map cleanup tail")?)?,
        "specialized and producer maps share key/value/entry destruction",
    )?;
    let hash_drop = target(&map[6])?;
    let hash_drop = x86::disasm(
        scan.read(hash_drop, 32)
            .ok_or("science batch: map hash drop mapping")?,
        hash_drop,
        4,
    );
    require(
        hash_drop.len() == 4
            && seq(
                &hash_drop,
                &["lea rdx,[rcx+20h]", "mov r8d,8", "mov r9d,10h", "@jmp"],
                "specialized map hash disposal",
            )? == 0
            && target(&hash_drop[3])? == target(&native_map[hash + 7])?,
        "specialized map preserves native hash ownership cleanup",
    )?;
    Ok(string_drop)
}

fn validate_iterator(scan: &ReferenceScan<'_, '_>, iterator: usize) -> Result<(), String> {
    let code = body(scan, iterator)?;
    require(
        full(scan, &code, &ITERATOR),
        "complete ring iterator A0 slices",
    )?;
    Ok(())
}

const CURRENT_OVERFLOW: Pattern = Pattern {
    instructions: "push rbp
push r15
push r14
push rsi
push rdi
push rbx
sub rsp,128h
lea rbp,[rsp+80h]
mov qword ptr [rbp+0A0h],0FFFFFFFFFFFFFFFEh
lea rdi,[rbp+80h]
and qword ptr [rdi],0
mov qword ptr [rdi+8],8
and qword ptr [rdi+10h],0
mov rsi,rcx
lea rbx,[rcx+150h]
lea r14,[rbp+60h]
lea r15,[rbp-60h]
cmp qword ptr [rsi+168h],2711h
@jb
mov byte ptr [rbp+9Fh],1
mov rcx,r14
mov rdx,rbx
@call
nop
and qword ptr [rbp-60h],0
mov rcx,r14
mov rdx,r15
@call
cmp rax,1
@jne
mov r8,rdx
mov rcx,r15
mov rdx,rbx
@call
mov byte ptr [rbp+9Fh],1
mov rcx,rdi
mov rdx,r15
@call
nop
@jmp
mov rax,[rbp+90h]
add [rsi+220h],rax
mov rax,[rbp+90h]
lea rdx,[rbp-60h]
mov [rdx+10h],rax
movups xmm0,[rbp+80h]
movaps [rdx],xmm0
mov byte ptr [rbp+9Fh],0
mov rcx,rsi
@call
nop
add rsp,128h
pop rbx
pop rdi
pop rsi
pop r14
pop r15
pop rbp
ret",
    edges: &[(18, Some(40)), (29, Some(40)), (39, Some(17))],
};
const CURRENT_REMOVE: Pattern = Pattern {
    instructions: "push r15
push r14
push rsi
push rdi
push rbx
sub rsp,0E0h
mov rbx,rcx
mov r15,[rdx+18h]
cmp r8,r15
@jae
mov rax,r8
mov r14,rdx
mov r10,[rdx]
mov rdx,[rdx+10h]
add r8,rdx
xor ecx,ecx
cmp r8,r10
cmovae rcx,r10
sub r8,rcx
imul rsi,r8,0C0h
add rsi,[r14+8]
lea rdi,[rsp+20h]
mov ecx,0C0h
rep movsb [rdi],[rsi]
mov r9,rax
not r9
add r9,r15
cmp rax,r9
@jbe
lea rax,[r8+1]
xor ecx,ecx
cmp rax,r10
cmovae rcx,r10
neg rcx
lea rdx,[r8+rcx]
inc rdx
mov rcx,r14
@jmp
mov qword ptr [rbx],2
@jmp
lea rcx,[rdx+1]
xor r8d,r8d
cmp rcx,r10
cmovae r8,r10
neg r8
add r8,rdx
inc r8
mov [r14+10h],r8
mov rcx,r14
mov r9,rax
@call
dec r15
mov [r14+18h],r15
lea rsi,[rsp+20h]
mov ecx,0C0h
mov rdi,rbx
rep movsb [rdi],[rsi]
mov rax,rbx
add rsp,0E0h
pop rbx
pop rdi
pop rsi
pop r14
pop r15
ret",
    edges: &[
        (9, Some(38)),
        (28, Some(40)),
        (37, Some(50)),
        (39, Some(57)),
    ],
};
const CURRENT_COLLECT: Pattern = Pattern {
    instructions: "push rbp
push rsi
push rdi
push rbx
sub rsp,0F8h
lea rbp,[rsp+80h]
mov qword ptr [rbp+70h],0FFFFFFFFFFFFFFFEh
mov rax,rdx
mov rbx,rcx
xor edx,edx
mov [rbp+60h],rax
cmp dword ptr [rax],2
setne dl
mov byte ptr [rbp+6Fh],1
@call
nop
mov r9,[rbx+8]
mov r8,[rbx+10h]
lea rdx,[rbp-60h]
mov ecx,0C0h
mov rdi,rdx
mov rax,[rbp+60h]
mov rsi,rax
rep movsb [rdi],[rsi]
mov rcx,[rdx]
add rax,8
mov qword ptr [rdx],2
imul rdx,r8,0C0h
add rdx,r9
add rdx,8
push 2
pop r9
cmp rcx,2
@je
mov [rdx-8],rcx
mov ecx,0B8h
mov rdi,rdx
mov rsi,rax
rep movsb [rdi],[rsi]
inc r8
add rdx,0C0h
mov rcx,r9
@jmp
mov [rbx+10h],r8
mov byte ptr [rbp+6Fh],0
lea rcx,[rbp-60h]
@call
nop
add rsp,0F8h
pop rbx
pop rdi
pop rsi
pop rbp
ret",
    edges: &[(33, Some(43)), (42, Some(32))],
};
const CURRENT_DISPOSE: Pattern = Pattern {
    instructions: "push rbp
push r15
push r14
push r13
push r12
push rsi
push rdi
push rbx
sub rsp,238h
lea rbp,[rsp+80h]
mov qword ptr [rbp+1B0h],0FFFFFFFFFFFFFFFEh
cmp qword ptr [rcx+190h],0FFFFFFFFFFFFFFFEh
@jne
mov rcx,rdx
add rsp,238h
pop rbx
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
pop rbp
@jmp
mov rbx,rcx
lea rax,[rbp+190h]
and qword ptr [rax],0
mov qword ptr [rax+8],8
and qword ptr [rax+10h],0
mov rcx,[rdx]
imul rax,[rdx+10h],0C0h
mov rsi,[rdx+8]
add rax,rsi
mov [rbp+170h],rsi
mov [rbp+178h],rsi
mov [rbp+180h],rcx
mov [rbp+188h],rax
lea r15,[rbp+68h]
lea r14,[rbp+128h]
lea r13,[rbp-58h]
lea r12,[rbp+120h]
cmp rsi,rax
@je
lea rax,[rsi+0C0h]
mov [rbp+178h],rax
mov rax,[rsi]
add rsi,8
mov ecx,0B8h
mov rdi,r13
rep movsb [rdi],[rsi]
cmp rax,2
@je
mov [rbp+60h],rax
mov ecx,0B8h
mov rdi,r15
mov rsi,r13
rep movsb [rdi],[rsi]
cmp byte ptr [rbp+118h],1
@jne
test al,1
@je
mov rax,[rbp+68h]
cmp rax,[rbx+1B8h]
@jne
mov rdx,[rbp+78h]
mov r8,[rbp+80h]
mov byte ptr [rbp+1AEh],1
lea rcx,[rbp+158h]
@call
nop
mov rax,[rbp+168h]
mov [r14+10h],rax
movups xmm0,[rbp+158h]
movups [r14],xmm0
or qword ptr [rbp+120h],0FFFFFFFFFFFFFFFFh
mov byte ptr [rbp+1AEh],1
lea rcx,[rbp+190h]
mov rdx,r12
@call
nop
lea rcx,[rbp+70h]
mov rax,[rcx+10h]
mov [rbp+130h],rax
movups xmm0,[rcx]
movaps [rbp+120h],xmm0
mov byte ptr [rbp+1AEh],0
mov r8d,2710h
lea rcx,[rbx+1C8h]
mov rdx,r12
@call
nop
@jmp
lea rcx,[rbp+70h]
@call
nop
lea rcx,[rbp+88h]
@call
nop
lea rcx,[rbp+0A0h]
@call
nop
lea rcx,[rbp+0F0h]
@call
nop
mov rsi,[rbp+178h]
mov rax,[rbp+188h]
@jmp
mov byte ptr [rbp+1AFh],1
lea rcx,[rbp+170h]
@call
nop
cmp qword ptr [rbp+1A0h],0
@je
mov rax,[rbx+1A8h]
mov r8,[rbx+1B0h]
mov rcx,[r8+10h]
dec rcx
and rcx,0FFFFFFFFFFFFFFF0h
add rcx,rax
add rcx,10h
mov rax,[rbp+1A0h]
lea rdx,[rbp+60h]
mov [rdx+10h],rax
movups xmm0,[rbp+190h]
movaps [rdx],xmm0
mov rax,[r8+28h]
mov byte ptr [rbp+1AFh],0
@cfg
nop
@jmp
lea rcx,[rbp+190h]
@call
nop
add rsp,238h
pop rbx
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
pop rbp
ret",
    edges: &[
        (12, Some(24)),
        (23, None),
        (42, Some(107)),
        (51, Some(107)),
        (58, Some(92)),
        (60, Some(92)),
        (63, Some(92)),
        (91, Some(95)),
        (106, Some(41)),
        (112, Some(130)),
        (129, Some(133)),
    ],
};
const CURRENT_RING_MOVE: Pattern = Pattern {
    instructions: "push r15
push r14
push r13
push r12
push rsi
push rdi
push rbp
push rbx
sub rsp,28h
mov rdi,rdx
mov rdx,r8
sub rdx,rdi
@je
mov rbx,r9
test r9,r9
@je
mov rsi,r8
mov rbp,[rcx]
mov rax,rbp
add rax,rdx
cmovae rax,rdx
mov r12,rbp
sub r12,rdi
mov r15,rbp
sub r15,r8
mov r13,rbx
sub r13,r12
@jbe
cmp rax,rbx
@jae
cmp rbx,r15
@jbe
sub r12,r15
mov rbx,[rcx+8]
imul r14,r12,0C0h
lea rcx,[rbx+r14]
imul r8,r13,0C0h
mov rdx,rbx
@call
sub rbp,r12
imul rdx,rbp,0C0h
add rdx,rbx
mov rcx,rbx
mov r8,r14
@call
imul rdx,rdi,0C0h
add rdx,rbx
imul rcx,rsi,0C0h
add rcx,rbx
imul r8,r15,0C0h
@jmp
add rsp,28h
pop rbx
pop rbp
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
ret
mov r12,rbx
sub r12,r15
@jbe
cmp rax,rbx
@jae
mov rbx,[rcx+8]
imul r14,r15,0C0h
imul rdi,0C0h
add rdi,rbx
lea rdx,[rdi+r14]
imul r8,r12,0C0h
mov rcx,rbx
@call
imul rcx,rsi,0C0h
add rcx,rbx
mov rdx,rdi
@jmp
sub rbx,r15
@jbe
sub r15,r12
mov r14,[rcx+8]
imul rdx,rdi,0C0h
add rdx,r14
imul rsi,0C0h
add rsi,r14
imul rdi,r12,0C0h
mov rcx,rsi
mov r8,rdi
@call
add rsi,rdi
imul rdi,r15,0C0h
mov rcx,rsi
mov rdx,r14
mov r8,rdi
@call
add rdi,r14
imul r8,rbx,0C0h
mov rcx,r14
@jmp
mov rax,[rcx+8]
imul rdx,rdi,0C0h
add rdx,rax
imul rcx,rsi,0C0h
add rcx,rax
imul r8,rbx,0C0h
@jmp
mov rbx,[rcx+8]
imul r14,r12,0C0h
imul rsi,0C0h
add rsi,rbx
lea rcx,[rsi+r14]
imul r8,r13,0C0h
mov rdx,rbx
@call
imul rdx,rdi,0C0h
add rdx,rbx
mov rcx,rsi
mov r8,r14
@jmp
mov rbx,[rcx+8]
imul rdi,0C0h
add rdi,rbx
imul rcx,rsi,0C0h
add rcx,rbx
imul rsi,r15,0C0h
mov rdx,rdi
mov r8,rsi
@call
add rdi,rsi
imul r8,r12,0C0h
mov rcx,rbx
mov rdx,rdi
@jmp
mov rbx,[rcx+8]
imul rdx,rdi,0C0h
add rdx,rbx
imul rsi,0C0h
add rsi,rbx
imul rdi,r12,0C0h
mov rcx,rsi
mov r8,rdi
@call
add rsi,rdi
imul r8,r13,0C0h
mov rcx,rsi
mov rdx,rbx
add rsp,28h
pop rbx
pop rbp
pop rdi
pop rsi
pop r12
pop r13
pop r14
pop r15
@jmp",
    edges: &[
        (12, Some(51)),
        (15, Some(51)),
        (27, Some(61)),
        (29, Some(78)),
        (31, Some(107)),
        (50, Some(147)),
        (63, Some(100)),
        (65, Some(120)),
        (77, Some(118)),
        (79, Some(134)),
        (99, Some(132)),
        (106, Some(147)),
        (119, Some(147)),
        (133, Some(147)),
        (156, None),
    ],
};
const CURRENT_ITERATOR: Pattern = Pattern {
    instructions: "push rsi
push rdi
push rbx
sub rsp,40h
mov rsi,rdx
mov rdi,rcx
mov r8,[rdx+18h]
lea rbx,[rsp+20h]
mov rcx,rbx
@call
imul rax,[rbx],0C0h
imul rcx,[rbx+10h],0C0h
imul rdx,[rbx+8],0C0h
imul r8,[rbx+18h],0C0h
mov r9,[rsi+8]
add rax,r9
add rcx,r9
add rdx,r9
add r8,r9
mov [rdi],rax
mov [rdi+8],rdx
mov [rdi+10h],rcx
mov [rdi+18h],r8
mov rax,rdi
add rsp,40h
pop rbx
pop rdi
pop rsi
ret",
    edges: &[],
};
const CURRENT_ORDINARY: Pattern = Pattern {
    instructions: "push rbp
push rsi
push rdi
sub rsp,90h
lea rbp,[rsp+80h]
mov qword ptr [rbp+8],0FFFFFFFFFFFFFFFEh
mov rdi,r8
mov rsi,rcx
mov rcx,rdx
@call
lea rcx,[rbp-8]
mov [rcx],rax
mov [rcx+8],rdx
@call
nop
cmp byte ptr [rax+3A8h],0
@jne
lea rcx,[rbp-8]
@call
nop
mov rcx,rax
mov rdx,rdi
@call
nop
test rax,rax
@je
or qword ptr [rsi],0FFFFFFFFFFFFFFFFh
lea rcx,[rbp-8]
@call
mov rax,rsi
add rsp,90h
pop rdi
pop rsi
pop rbp
ret
lea rcx,[rbp-8]
@call
nop
lea rcx,[rbp-58h]
mov rdx,rax
@call
nop
mov rax,[rbp-58h]
cmp rax,0FFFFFFFFFFFFFFFFh
@je
movups xmm0,[rbp-50h]
movups xmm1,[rbp-40h]
movups [rbp-18h],xmm1
movups [rbp-28h],xmm0
mov [rbp-30h],rax
lea rcx,[rbp-8]
@call
nop
lea r8,[rbp-30h]
mov rcx,rsi
mov rdx,rax
mov r9,rdi
@call
nop
lea rcx,[rbp-30h]
@call
nop
@jmp",
    edges: &[
        (16, Some(26)),
        (25, Some(35)),
        (44, Some(26)),
        (62, Some(27)),
    ],
};
const CURRENT_BOUND: Pattern = Pattern {
    instructions: "push rbp
push rsi
push rdi
push rbx
sub rsp,38h
lea rbp,[rsp+30h]
mov qword ptr [rbp],0FFFFFFFFFFFFFFFEh
mov rdi,r9
mov rbx,r8
mov rsi,rcx
mov rcx,rdx
@call
lea rcx,[rbp-10h]
mov [rcx],rax
mov [rcx+8],rdx
@call
nop
cmp qword ptr [rax+240h],1
@jne
mov rcx,[rbx+30h]
cmp [rax+250h],rcx
@jne
lea rcx,[rbp-10h]
@call
nop
cmp byte ptr [rax+3A8h],0
@je
or qword ptr [rsi],0FFFFFFFFFFFFFFFFh
lea rcx,[rbp-10h]
@call
mov rax,rsi
add rsp,38h
pop rbx
pop rdi
pop rsi
pop rbp
ret
lea rcx,[rbp-10h]
@call
nop
mov rcx,rsi
mov rdx,rax
mov r8,rbx
mov r9,rdi
@call
nop
@jmp",
    edges: &[
        (18, Some(27)),
        (21, Some(27)),
        (26, Some(37)),
        (46, Some(28)),
    ],
};
const CURRENT_ELEMENTS: Pattern = Pattern {
    instructions: "push rbp
push rsi
push rdi
sub rsp,40h
lea rbp,[rsp+40h]
mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh
mov [rbp-10h],rdx
mov rax,[rbp-10h]
test rax,rax
@je
lea rsi,[rcx+0C0h]
dec rax
mov [rbp-10h],rax
mov [rbp-18h],rsi
@call
nop
mov rcx,rsi
@jmp
add rsp,40h
pop rdi
pop rsi
pop rbp
ret",
    edges: &[(9, Some(18)), (17, Some(7))],
};

pub fn locate_scanned(
    scan: &ReferenceScan<'_, '_>,
    producer: ScienceProducer,
) -> Result<ScienceBatchPrune, String> {
    locate_legacy(scan, producer).or_else(|legacy| {
        locate_current(scan, producer).map_err(|current| format!("{legacy}; current {current}"))
    })
}

fn current_vector_elements(
    scan: &ReferenceScan<'_, '_>,
    entry: usize,
    present: usize,
) -> Result<(), String> {
    let c = x86::disasm(
        scan.read(entry, 16)
            .ok_or("science batch: current elements alias")?,
        entry,
        4,
    );
    require(
        c.len() == 4
            && seq(
                &c,
                &[
                    "mov rax,[rcx+8]",
                    "mov rdx,[rcx+10h]",
                    "mov rcx,rax",
                    "@jmp",
                ],
                "current vector pointer/count alias",
            )? == 0
            && c[3].addr + c[3].len == entry + 16,
        "complete current vector element alias",
    )?;
    let c = body(scan, target(&c[3])?)?;
    require(
        full(scan, &c, &CURRENT_ELEMENTS) && target(&c[14])? == present,
        "current vector destroys each C0 owned record using identical present cleanup",
    )
}

fn current_present_drop(
    scan: &ReferenceScan<'_, '_>,
    entry: usize,
    dispose: &[x86::Line],
) -> Result<usize, String> {
    let d = x86::disasm(
        scan.read(entry, 10)
            .ok_or("science batch: current drop dispatch")?,
        entry,
        3,
    );
    require(
        d.len() == 3
            && seq(
                &d,
                &["cmp dword ptr [rcx],2", "@jne", "ret"],
                "current absent record drop",
            )? == 0
            && d[2].addr + d[2].len == entry + 10,
        "current complete absent record drop leaf",
    )?;
    let present = target(&d[1])?;
    let c = x86::disasm(
        scan.read(present, 81)
            .ok_or("science batch: current present drop extent")?,
        present,
        usize::MAX,
    );
    let shapes = [
        "push rbp",
        "sub rsp,30h",
        "lea rbp,[rsp+30h]",
        "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
        "mov [rbp-10h],rcx",
        "add rcx,10h",
        "@call",
        "nop",
        "mov rax,[rbp-10h]",
        "lea rcx,[rax+28h]",
        "@call",
        "nop",
        "mov rax,[rbp-10h]",
        "lea rcx,[rax+40h]",
        "@call",
        "nop",
        "mov rcx,[rbp-10h]",
        "add rcx,90h",
        "add rsp,30h",
        "pop rbp",
        "@jmp",
    ];
    require(
        c.len() == shapes.len()
            && seq(&c, &shapes, "current complete present record cleanup")? == 0
            && c.last().is_some_and(|l| l.addr + l.len == present + 81),
        "current present drop strings map and retained handle",
    )?;
    require(
        target(&c[6])? == target(&dispose[93])?
            && target(&c[10])? == target(&dispose[96])?
            && target(&c[14])? == target(&dispose[99])?
            && target(&c[20])? == target(&dispose[102])?,
        "current detached and disposal records share all four ownership fields",
    )?;
    let arc = target(&c[20])?;
    let a = x86::disasm(
        scan.read(arc, 20)
            .ok_or("science batch: current retained record handle")?,
        arc,
        usize::MAX,
    );
    require(
        a.len() == 7
            && seq(
                &a,
                &[
                    "mov rax,[rcx]",
                    "test rax,rax",
                    "@je",
                    "lock dec qword ptr [rax]",
                    "@jne",
                    "@jmp",
                    "ret",
                ],
                "current optional retained handle release",
            )? == 0
            && target(&a[2])? == a[6].addr
            && target(&a[4])? == a[6].addr
            && scan.is_code(target(&a[5])?),
        "complete native optional strong-handle release",
    )?;
    Ok(present)
}

fn current_builder(
    scan: &ReferenceScan<'_, '_>,
    producer: ScienceProducer,
) -> Result<usize, String> {
    let literal = b",\"properties\":{";
    let anchor = one(
        scan.find_bytes(literal)
            .into_iter()
            .filter(|p| constant(scan, *p, literal))
            .collect(),
        "current immutable property wire fragment",
    )?;
    let wire = one(
        scan.code_refs(anchor..anchor + 1),
        "current property writer",
    )?
    .function;
    let wire_code = body(scan, wire)?;
    let value = seq(
        &wire_code,
        &[
            "mov [rsp+38h],rsi",
            "mov rcx,rbp",
            "mov rdx,r12",
            "@call",
            "and qword ptr [rsp+30h],0",
        ],
        "current wire value ABI",
    )?;
    require(
        target(&wire_code[value + 3])? == producer.value_serializer,
        "current batch shares producer's validated native value serializer",
    )?;
    let candidates = callers(scan, wire)
        .into_iter()
        .filter_map(|(entry, site)| {
            let c = body(scan, entry).ok()?;
            let at = c.iter().position(|l| l.addr == site)?;
            (c.get(11)?.text == "cmp dword ptr [rdx+130h],2"
                && at >= 8
                && c[at - 8..at]
                    .iter()
                    .zip([
                        "mov rdx,[r13+30h]",
                        "mov r8,[r13+38h]",
                        "add r13,40h",
                        "mov byte ptr [rbp+11Fh],1",
                        "mov rax,[rbp+38h]",
                        "mov [rsp+20h],rax",
                        "lea rcx,[rbp+48h]",
                        "mov r9,r13",
                    ])
                    .all(|(l, s)| shape(l, s)))
            .then_some(entry)
        })
        .collect();
    let entry = one(
        candidates,
        "one current queue builder with identical name/map fields",
    )?;
    let c = body(scan, entry)?;
    let absent = seq(
        &c,
        &["test rax,rax", "@je", "mov [rbp+0C8h],rsi"],
        "current no-candidate decision",
    )?;
    let empty = at(&c, target(&c[absent + 1])?)?;
    require(
        seq(
            &c[empty..],
            &[
                "mov rsi,[rbp+0A8h]",
                "or qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
                "lea rcx,[rbp+70h]",
                "@call",
                "mov rcx,rsi",
                "@jmp",
            ],
            "current empty cleanup",
        )? == 0,
        "current no-candidate result retains original native cleanup",
    )?;
    let end = at(&c, target(&c[empty + 5])?)?;
    require(
        seq(
            &c[end..],
            &[
                "mov rax,rcx",
                "add rsp,1A8h",
                "pop rbx",
                "pop rdi",
                "pop rsi",
                "pop r12",
                "pop r13",
                "pop r14",
                "pop r15",
                "pop rbp",
                "ret",
                "ud2",
            ],
            "current builder return",
        )? == 0
            && end + 12 == c.len(),
        "current normal return forwards original output",
    )?;
    Ok(entry)
}

fn current_outer(
    scan: &ReferenceScan<'_, '_>,
    prep: usize,
    call: usize,
    builder: usize,
    bound: bool,
) -> Result<BatchRoute, String> {
    let (outer, site) = one(callers(scan, prep), "one current outer preparation caller")?;
    let c = body(scan, outer)?;
    let position = at(&c, site)?;
    let prefix = if bound {
        vec![
            "@call",
            "nop",
            "cmp qword ptr [rbp+7C8h],0FFFFFFFFFFFFFFFFh",
            "@je",
        ]
    } else {
        vec![
            "@call",
            "nop",
            "mov rax,[rbp+260h]",
            "cmp rax,0FFFFFFFFFFFFFFFFh",
            "@je",
        ]
    };
    require(
        c.get(position..position + prefix.len())
            .is_some_and(|s| s.iter().zip(&prefix).all(|(l, s)| shape(l, s))),
        "current native absent consumer",
    )?;
    let branch = &c[position + prefix.len() - 1];
    let empty = at(&c, target(branch)?)?;
    let completion = if bound {
        let shapes = [
            "mov rax,[rbp+0B48h]",
            "mov byte ptr [rax+120h],1",
            "xor eax,eax",
            "movaps xmm6,[rbp+0B60h]",
            "add rsp,0BF8h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r12",
            "pop r13",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ];
        require(
            c.get(empty..empty + shapes.len())
                .is_some_and(|s| s.iter().zip(shapes).all(|(l, s)| shape(l, s))),
            "current bound empty terminal state and normal return",
        )?;
        c[empty].addr
    } else {
        require(
            c.get(empty..empty + 2)
                .is_some_and(|s| s[0].text == "mov rsi,0FFFFFFFFFFFFFFFFh" && shape(&s[1], "@jmp")),
            "current ordinary native absent value",
        )?;
        let end = at(&c, target(&c[empty + 1])?)?;
        let shapes = [
            "mov rax,[rbp+0A60h]",
            "mov [rax],rsi",
            "movaps xmm0,[rbp+950h]",
            "movups [rax+8],xmm0",
            "mov al,1",
            "mov rdx,[rbp+0AE8h]",
            "mov [rdx+0A0h],al",
            "movaps xmm6,[rbp+0B00h]",
            "add rsp,0B98h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "pop r12",
            "pop r13",
            "pop r14",
            "pop r15",
            "pop rbp",
            "ret",
        ];
        require(
            c.get(end..end + shapes.len())
                .is_some_and(|s| s.iter().zip(shapes).all(|(l, s)| shape(l, s))),
            "current ordinary empty ownership and normal completion",
        )?;
        c[end].addr
    };
    Ok(BatchRoute {
        preparation: prep,
        builder_call: call,
        expected: call_bytes(scan, call, builder)?,
        outer,
        preparation_call: site,
        absent_branch: branch.addr,
        native_empty_completion: completion,
    })
}

fn validate_current_adapter(image: &Image<'_>, found: ScienceBatchPrune) -> Result<(), String> {
    require(
        image.pointer_width == 8 && found.abi == BuilderAbi::CurrentFour,
        "current four-argument profile",
    )?;
    let c = body(image, found.builder)?;
    let prefix = [
        "push rbp",
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,1A8h",
        "lea rbp,[rsp+80h]",
        "mov qword ptr [rbp+120h],0FFFFFFFFFFFFFFFEh",
        "cmp dword ptr [rdx+130h],2",
        "@jne",
        "mov rdi,rdx",
        "mov [rbp+0A8h],rcx",
        "mov rcx,rdx",
        "mov [rbp+38h],r9",
        "mov rdx,r9",
        "mov rsi,r8",
        "@call",
        "mov [rbp+0A0h],rsi",
        "mov rcx,rsi",
        "@call",
    ];
    require(
        c.get(..prefix.len())
            .is_some_and(|s| s.iter().zip(prefix).all(|(l, s)| shape(l, s))),
        "current complete register argument provenance",
    )?;
    let absent = at(&c, target(&c[12])?)?;
    require(
        c.get(absent..absent + 2).is_some_and(|s| {
            s[0].text == "or qword ptr [rcx],0FFFFFFFFFFFFFFFFh" && shape(&s[1], "@jmp")
        }) && c
            .iter()
            .find(|l| Some(l.addr) == c[absent + 1].target)
            .is_some_and(|l| l.text == "mov rax,rcx"),
        "current inactive queue returns native absent before queue enum access",
    )?;
    // Complete explicit stack/register audit: RBP is entry RSP-168h. Incoming
    // argument five would be RBP+190h; no borrowed incoming stack storage exists.
    use iced_x86::{
        Decoder, DecoderOptions, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
    };
    let (start, end) = image
        .function_bounds(found.builder)
        .ok_or("science batch: current builder extent")?;
    let mut decoder = Decoder::with_ip(
        64,
        image
            .read(start, end - start)
            .ok_or("science batch: current builder mapping")?,
        start as u64,
        DecoderOptions::NONE,
    );
    let mut factory = InstructionInfoFactory::new();
    for (index, line) in c.iter().enumerate() {
        let instruction = decoder.decode();
        require(
            !instruction.is_invalid()
                && instruction.ip() == line.addr as u64
                && instruction.len() == line.len,
            "current complete ABI instruction audit",
        )?;
        let base = instruction.memory_base();
        if matches!(base, Register::RBP | Register::RSP) {
            let displacement = instruction.memory_displacement64() as i64;
            require(
                instruction.memory_index() == Register::None
                    && if base == Register::RBP {
                        (-0x80..0x168).contains(&displacement)
                    } else {
                        (0..0x1a8).contains(&displacement)
                    },
                "current builder must not read or forward incoming stack arguments",
            )?;
        }
        for operand in 0..instruction.op_count() {
            if instruction.op_kind(operand) == OpKind::Register
                && matches!(
                    instruction.op_register(operand),
                    Register::RBP | Register::EBP | Register::BP | Register::BPL
                )
            {
                require(
                    index == 0 || index == 9 || index == c.len() - 3,
                    "current fixed frame pointer cannot escape as an argument",
                )?;
            }
        }
        for operand in 0..instruction.op_count() {
            if instruction.op_kind(operand) == OpKind::Register
                && matches!(
                    instruction.op_register(operand),
                    Register::RSP | Register::ESP | Register::SP | Register::SPL
                )
            {
                require(
                    index == 8 && line.text == "sub rsp,1A8h" || line.text == "add rsp,1A8h",
                    "current stack pointer cannot escape as an argument",
                )?;
            }
        }
        for used in factory.info(&instruction).used_registers() {
            if matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            ) {
                if matches!(
                    used.register(),
                    Register::RBP | Register::EBP | Register::BP | Register::BPL
                ) {
                    require(
                        index == 9 || index == c.len() - 3,
                        "current frame remains fixed",
                    )?;
                }
                if matches!(
                    used.register(),
                    Register::RSP | Register::ESP | Register::SP | Register::SPL
                ) {
                    require(
                        matches!(
                            instruction.mnemonic(),
                            Mnemonic::Push | Mnemonic::Pop | Mnemonic::Call | Mnemonic::Ret
                        ) || index == 8 && line.text == "sub rsp,1A8h"
                            || line.text == "add rsp,1A8h",
                        "current stack changes remain bounded native call frames",
                    )?;
                }
            }
        }
    }
    require(
        !decoder.can_decode(),
        "current complete four-argument stack audit extent",
    )?;
    let q = found.queue;
    require(
        (
            q.activation_tag,
            q.state_from_owner,
            q.descriptor,
            q.capacity,
            q.data,
            q.head,
            q.length,
            q.record_stride,
            q.name_pointer,
            q.name_length,
            q.properties,
        ) == (
            0x130, 0x178, 0x150, 0, 8, 0x10, 0x18, 0xc0, 0x30, 0x38, 0x40,
        ) && found.absent_discriminant == 2,
        "current ownership layout",
    )?;
    let mut ordinary = 0;
    let mut bound = 0;
    for route in found.routes {
        let p = body(image, route.preparation)?;
        let expected = if full(image, &p, &CURRENT_ORDINARY) {
            ordinary += 1;
            "ordinary"
        } else if full(image, &p, &CURRENT_BOUND) {
            bound += 1;
            "bound"
        } else {
            return Err("science batch: current complete held-lock caller changed".into());
        };
        let call = if expected == "ordinary" {
            p.get(57)
        } else {
            p.get(44)
        }
        .ok_or("science batch: current builder call index")?;
        require(
            call.addr == route.builder_call
                && call.target == Some(found.builder)
                && image.read(call.addr, 5) == Some(route.expected.as_slice()),
            "current exact four-argument builder CALL",
        )?;
    }
    require(
        ordinary == 1 && bound == 1,
        "current exactly two distinct builder routes",
    )
}

fn locate_current(
    scan: &ReferenceScan<'_, '_>,
    producer: ScienceProducer,
) -> Result<ScienceBatchPrune, String> {
    require(scan.pointer_width == 8, "current requires 64-bit image")?;
    let builder = current_builder(scan, producer)?;
    let mut ordinary = None;
    let mut bound = None;
    let builder_callers = callers(scan, builder);
    require(
        builder_callers.len() == 2,
        "current exactly two direct builder callers",
    )?;
    for (entry, call) in builder_callers {
        let c = body(scan, entry)?;
        if full(scan, &c, &CURRENT_ORDINARY) && c.get(57).is_some_and(|l| l.addr == call) {
            require(ordinary.is_none(), "current unique ordinary route")?;
            ordinary = Some((entry, call, c));
        } else if full(scan, &c, &CURRENT_BOUND) && c.get(44).is_some_and(|l| l.addr == call) {
            require(bound.is_none(), "current unique bound route")?;
            bound = Some((entry, call, c));
        } else {
            return Err("science batch: current complete builder caller changed".into());
        }
    }
    let (ordinary, ordinary_call, ordinary_code) =
        ordinary.ok_or("science batch: current ordinary route missing")?;
    let (bound, bound_call, bound_code) =
        bound.ok_or("science batch: current bound route missing")?;
    let p = body(scan, producer.producer)?;
    let owner = seq(
        &p,
        &[
            "mov rcx,r14",
            "@call",
            "nop",
            "lea rcx,[rbp+210h]",
            "mov [rcx],rax",
            "mov [rcx+8],rdx",
        ],
        "current producer held queue state",
    )?;
    let getter = target(&p[owner + 1])?;
    let getter_code = body(scan, getter)?;
    require(
        seq(
            &getter_code,
            &[
                "push rsi",
                "push rdi",
                "sub rsp,28h",
                "mov rsi,rcx",
                "lea rdi,[rcx+170h]",
                "mov rcx,rdi",
                "@call",
                "mov rax,rsi",
                "mov rdx,rdi",
                "add rsp,28h",
                "pop rdi",
                "pop rsi",
                "ret",
            ],
            "current native state mutex acquisition",
        )? == 0
            && getter_code.len() == 13,
        "current getter owns the native state lock",
    )?;
    require(
        target(&ordinary_code[9])? == getter && target(&bound_code[11])? == getter,
        "current producer and both preparations hold identical native mutex",
    )?;
    let lock = target(&getter_code[6])?;
    let l = x86::disasm(
        scan.read(lock, 22)
            .ok_or("science batch: current lock leaf")?,
        lock,
        usize::MAX,
    );
    require(
        l.len() == 7
            && seq(
                &l,
                &[
                    "mov dl,1",
                    "xor eax,eax",
                    "lock cmpxchg [rcx],dl",
                    "@jne",
                    "ret",
                    "mov r8d,0FFFFFFFFh",
                    "@jmp",
                ],
                "current native mutex acquisition",
            )? == 0
            && target(&l[3])? == l[5].addr
            && l[6].addr + l[6].len == lock + 22,
        "current getter acquires the native mutex or enters its slow path",
    )?;
    require(
        target(&ordinary_code[28])? == target(&bound_code[29])?,
        "current preparations retain common native guard destruction",
    )?;
    let guard_drop = body(scan, target(&ordinary_code[28])?)?;
    require(
        guard_drop.len() == 12
            && seq(
                &guard_drop,
                &[
                    "push rbp",
                    "sub rsp,30h",
                    "lea rbp,[rsp+30h]",
                    "mov qword ptr [rbp-8],0FFFFFFFFFFFFFFFEh",
                    "mov [rbp-10h],rcx",
                    "@call",
                    "nop",
                    "mov rcx,[rbp-10h]",
                    "add rcx,8",
                    "add rsp,30h",
                    "pop rbp",
                    "@jmp",
                ],
                "current complete state-guard destruction",
            )? == 0,
        "current native guard destructor keeps its owned mutex word",
    )?;
    let release = target(&guard_drop[11])?;
    let u = x86::disasm(
        scan.read(release, 13)
            .ok_or("science batch: current guard release leaf")?,
        release,
        usize::MAX,
    );
    require(
        u.len() == 4
            && seq(
                &u,
                &["mov rcx,[rcx]", "test rcx,rcx", "@jne", "ret"],
                "current optional guard unlock",
            )? == 0
            && u[3].addr + u[3].len == release + 13,
        "current native guard releases its retained mutex",
    )?;
    let unlock = target(&u[2])?;
    let u = x86::disasm(
        scan.read(unlock, 18)
            .ok_or("science batch: current mutex release leaf")?,
        unlock,
        usize::MAX,
    );
    require(
        u.len() == 7
            && seq(
                &u,
                &[
                    "xor edx,edx",
                    "mov al,1",
                    "lock cmpxchg [rcx],dl",
                    "@jne",
                    "ret",
                    "xor edx,edx",
                    "@jmp",
                ],
                "current mutex one-to-zero release",
            )? == 0
            && target(&u[3])? == u[5].addr
            && u[6].addr + u[6].len == unlock + 18,
        "current native mutex release preserves contention slow path",
    )?;
    let enqueue = seq(
        &p,
        &[
            "lea rdx,[rbp+130h]",
            "lea rsi,[rbp+40h]",
            "mov ecx,0A0h",
            "mov rdi,rdx",
            "rep movsb [rdi],[rsi]",
            "mov byte ptr [rbp+247h],0",
            "mov rcx,rax",
            "@call",
            "nop",
        ],
        "current owned A0 producer input to queue adapter",
    )?;
    let projection = target(&p[enqueue - 3])?;
    let project = body(scan, projection)?;
    require(
        seq(
            &project,
            &[
                "sub rsp,28h",
                "mov rax,[rcx+8]",
                "test rax,rax",
                "@je",
                "add rax,8",
                "add rsp,28h",
                "ret",
            ],
            "current state projection to owner+178",
        )? == 0,
        "current projected state follows owned guard",
    )?;
    require(
        project.len() == 12
            && project
                .get(7)
                .is_some_and(|l| l.text.starts_with("lea rcx,[") && l.target.is_some())
            && project
                .get(8)
                .is_some_and(|l| l.text.starts_with("lea r8,[") && l.target.is_some())
            && project[9].text == "mov edx,93h"
            && shape(&project[10], "@call")
            && project[11].text == "ud2"
            && target(&project[3])? == project[7].addr,
        "current complete guard projection and original missing-guard panic",
    )?;
    require(
        target(&ordinary_code[51])? == projection && target(&bound_code[38])? == projection,
        "current builder Q is identical projected held-lock state",
    )?;
    let wrapper = body(scan, target(&p[enqueue + 7])?)?;
    require(
        wrapper.len() == 8
            && seq(
                &wrapper,
                &[
                    "sub rsp,28h",
                    "and qword ptr [rdx],0",
                    "mov byte ptr [rsp+20h],1",
                    "xor r8d,r8d",
                    "@call",
                    "nop",
                    "add rsp,28h",
                    "ret",
                ],
                "current producer queue forwarding wrapper",
            )? == 0,
        "current queue wrapper preserves owned input",
    )?;
    let enqueuer = body(scan, target(&wrapper[4])?)?;
    require(
        enqueuer.get(9).is_some_and(|l| l.text == "mov rbx,rcx"),
        "current enqueuer retains Q",
    )?;
    let enqueuer_iterator = seq(
        &enqueuer,
        &[
            "lea r14,[rbx+150h]",
            "mov byte ptr [rbp+12Fh],1",
            "lea rcx,[rbp-60h]",
            "mov rdx,r14",
            "@call",
            "nop",
        ],
        "current enqueuer uses same ring descriptor",
    )?;
    seq(
        &enqueuer,
        &[
            "mov ecx,0A0h",
            "mov rdi,rax",
            "mov rsi,rdx",
            "rep movsb [rdi],[rsi]",
            "and word ptr [rax+0B8h],0",
            "mov [rax+0B0h],r11",
            "mov [rax+0A0h],r8",
            "mov [rax+0A8h],r9",
            "mov [rax+0BAh],r10b",
        ],
        "current queue adds metadata after owned A0 input",
    )?;
    let enqueue_tail = seq(
        &enqueuer,
        &[
            "lea r8,[rbp-60h]",
            "lea rsi,[rbp+60h]",
            "mov ecx,0C0h",
            "mov rdi,r8",
            "rep movsb [rdi],[rsi]",
            "mov byte ptr [rbp+12Fh],0",
            "mov rcx,r14",
            "mov rdx,r9",
            "@call",
            "nop",
            "mov byte ptr [rbp+12Fh],0",
            "mov rcx,rbx",
            "@call",
            "nop",
        ],
        "current native C0 ring publication then overflow",
    )?;
    let overflow_witness = target(&enqueuer[enqueue_tail + 12])?;
    let overflow = body(scan, overflow_witness)?;
    require(
        full(scan, &overflow, &CURRENT_OVERFLOW),
        "current complete native overflow ownership",
    )?;
    let native_remove = target(&overflow[33])?;
    let native_collect = target(&overflow[37])?;
    let native_dispose = target(&overflow[49])?;
    let remove = body(scan, native_remove)?;
    require(
        full(scan, &remove, &CURRENT_REMOVE),
        "current complete C0 ring removal",
    )?;
    require(
        register_flow::proves_local_definitions(
            &remove,
            |text| {
                Some(match text {
                    "mov r9,rax" => (0, 7),
                    "not r9" | "add r9,r15" => (7, 7),
                    "cmp rax,r9" => (7, 0),
                    other if !other.contains("r9") => (0, 0),
                    _ => return None,
                })
            },
            None,
        ),
        "current remover reads only three incoming argument registers",
    )?;
    let moves = body(scan, target(&remove[50])?)?;
    require(
        full(scan, &moves, &CURRENT_RING_MOVE),
        "current complete wrapped C0 ring movement",
    )?;
    let memory_move = target(&moves[38])?;
    require(
        moves
            .iter()
            .filter(|l| {
                shape(l, "@call")
                    || l.text.starts_with("jmp ")
                        && l.target.is_some_and(|t| !moves.iter().any(|i| i.addr == t))
            })
            .all(|l| l.target == Some(memory_move)),
        "current ring movement shares native byte-copy primitive",
    )?;
    let collect = body(scan, native_collect)?;
    require(
        full(scan, &collect, &CURRENT_COLLECT),
        "current complete C0 owned vector collection",
    )?;
    let record_drop = target(&collect[46])?;
    let dispose = body(scan, native_dispose)?;
    require(
        full(scan, &dispose, &CURRENT_DISPOSE),
        "current complete native disposal state-update ownership",
    )?;
    let present_drop_entry = current_present_drop(scan, record_drop, &dispose)?;
    validate_disposal(scan, &dispose, present_drop_entry, producer.map_drop, true)?;
    let iterator = target(&overflow[22])?;
    require(
        target(&enqueuer[enqueuer_iterator + 4])? == iterator,
        "current enqueuer and overflow share native ring iterator",
    )?;
    let it = body(scan, iterator)?;
    require(
        full(scan, &it, &CURRENT_ITERATOR),
        "current complete C0 ring iterator",
    )?;
    let bc = body(scan, builder)?;
    let iter = seq(
        &bc,
        &[
            "lea r15,[rdi+150h]",
            "lea rcx,[rbp-30h]",
            "mov rdx,r15",
            "@call",
        ],
        "current builder shares native ring iterator",
    )?;
    require(
        target(&bc[iter + 3])? == iterator,
        "current queue producer overflow and builder agree on descriptor",
    )?;
    let found = ScienceBatchPrune {
        abi: BuilderAbi::CurrentFour,
        builder,
        routes: [
            current_outer(scan, ordinary, ordinary_call, builder, false)?,
            current_outer(scan, bound, bound_call, builder, true)?,
        ],
        queue: QueueLayout {
            activation_tag: 0x130,
            state_from_owner: 0x178,
            descriptor: 0x150,
            capacity: 0,
            data: 8,
            head: 0x10,
            length: 0x18,
            record_stride: 0xc0,
            name_pointer: 0x30,
            name_length: 0x38,
            properties: 0x40,
        },
        native_remove,
        native_collect,
        native_dispose,
        vector_drop: target(&dispose[23])?,
        overflow_witness,
        absent_discriminant: 2,
        record_drop,
        present_drop_entry,
        sink: DisposalSink {
            call_site: dispose[127].addr,
            instance_offset: 0x1a8,
            table_offset: 0x1b0,
            method_offset: 0x28,
            dispatch_slot: target(&dispose[127])?,
        },
    };
    require(
        scan.segments
            .iter()
            .any(|segment| !segment.executable && segment.contains(found.sink.dispatch_slot))
            && scan.read_usize(found.sink.dispatch_slot).is_some(),
        "current native state-update dispatch slot is mapped data",
    )?;
    validate_adapter(scan, found)?;
    Ok(found)
}

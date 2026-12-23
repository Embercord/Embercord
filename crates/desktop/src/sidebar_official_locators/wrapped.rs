//! The renderer now calls two wrappers. Follow each to its sole indirect
//! service call, where the seven- and ten-argument native ABIs still apply.
//! The separate profile keeps ownership and argument proofs from the same
//! code generation throughout. No constants in this module are code addresses.
use super::*;

fn target(l: &Line) -> Result<usize, String> {
    l.target
        .ok_or_else(|| format!("wrapped sidebar target absent: {}", l.text))
}

fn block<'a>(lines: &'a [Line], pattern: &[&str], label: &str) -> Result<&'a [Line], String> {
    let mut found = lines.windows(pattern.len()).filter(|w| {
        w.iter().zip(pattern).all(|(l, &p)| match p {
            "call" => l.len == 5 && l.text.starts_with("call ") && l.target.is_some(),
            "je" | "jne" | "ja" | "jb" | "jae" | "jmp" => {
                l.text.starts_with(&format!("{p} ")) && l.target.is_some()
            }
            "lea rax" | "lea rdx" | "lea rcx" => {
                l.text.starts_with(&format!("{p},[")) && l.target.is_some()
            }
            _ => l.text == p,
        })
    });
    let b = found
        .next()
        .ok_or_else(|| format!("wrapped sidebar {label} missing"))?;
    if found.next().is_some() {
        return Err(format!("wrapped sidebar {label} ambiguous"));
    }
    Ok(b)
}

fn entry(image: &Image<'_>, at: usize) -> Result<Vec<Line>, String> {
    let lines = body(image, at)?;
    if lines.first().is_none_or(|l| l.addr != at) {
        return Err("wrapped sidebar call does not target a function entry".into());
    }
    Ok(lines)
}

fn leaf(image: &Image<'_>, at: usize, n: usize) -> Result<Vec<Line>, String> {
    let code = image.read(at, 64).ok_or("wrapped sidebar leaf unmapped")?;
    let lines = x86::disasm(code, at, n);
    if lines.len() != n {
        return Err("wrapped sidebar leaf truncated".into());
    }
    Ok(lines)
}

pub(super) fn render_frame(lines: &[Line], fifth: usize) -> Result<(), String> {
    block(
        lines,
        &[
            "push rbp",
            "push r15",
            "push r14",
            "push r13",
            "push r12",
            "push rsi",
            "push rdi",
            "push rbx",
            "mov eax,1EA8h",
            "call",
            "sub rsp,rax",
            "lea rbp,[rsp+80h]",
        ],
        "render stack",
    )?;
    block(
        lines,
        &[
            "mov r15,r9",
            "mov [rbp+1CF8h],r8",
            "mov [rbp+1D58h],rdx",
            "mov [rbp+1C18h],rcx",
            &format!("mov r13,{}", stack_text(fifth as isize)),
        ],
        "render arguments",
    )?;
    need(
        lines,
        &[
            "mov r12,[r13]",
            "mov [rbp+1D00h],r15",
            "mov [rbp+1C90h],r12",
            "mov r12,[rbp+1C90h]",
            "mov r15,[rbp+1D00h]",
            "mov rax,[rbp+1C18h]",
        ],
        "render Window/App and return",
    )?;
    Ok(())
}

pub(super) fn getter(
    image: &Image<'_>,
    getter: usize,
) -> Result<(Option<usize>, usize, usize, usize), String> {
    let lines = entry(image, getter)?;
    let w = block(
        &lines,
        &[
            "sub rsp,28h",
            "call",
            "lea rcx,[rax+0D88h]",
            "test rax,rax",
            "cmove rcx,rax",
            "add rcx,40h",
            "test rax,rax",
            "cmovne rax,rcx",
            "add rsp,28h",
            "ret",
        ],
        "combined nullable getter",
    )?;
    if w.len() != lines.len() {
        return Err("unexpected sidebar getter prologue".into());
    }
    Ok((None, 0x40, target(&w[1])?, 0xd88))
}

pub(super) fn publication_copy(
    publisher: &[Line],
    at: usize,
    copy: &[Line],
    bytes: usize,
) -> Result<(), String> {
    let w = block(
        &publisher[..at],
        &[
            "lea rcx,[rsp+20h]",
            &format!("mov r8d,{bytes:X}h"),
            "mov rdx,rdi",
            "call",
        ],
        "registration record move",
    )?;
    let publish = block(
        &publisher[at..],
        &["lea rcx", "lea rdx,[rsp+20h]", "call"],
        "Once record input",
    )?;
    if publish[0].addr != publisher[at].addr {
        return Err("unexpected Once record source".into());
    }
    let remain = bytes.checked_sub(8).ok_or("invalid Once extent")?;
    let size = format!("mov r8d,{remain:X}h");
    let moved = block(
        copy,
        &[
            "mov rax,[rcx]",
            "mov rdx,[rax]",
            "mov rsi,[rax+8]",
            "mov qword ptr [rax],0",
            "test rdx,rdx",
            "je",
            "mov rbx,[rdx]",
            "mov qword ptr [rdx],0",
            "test rbx,rbx",
            "je",
            "add rdx,8",
            "lea rdi,[rsp+28h]",
            &size,
            "mov rcx,rdi",
            "call",
            "mov [rsi],rbx",
            "add rsi,8",
            &size,
            "mov rcx,rsi",
            "mov rdx,rdi",
            "call",
        ],
        "Once ownership and remainder",
    )?;
    if w[3].target != moved[14].target || w[3].target != moved[20].target {
        return Err("Once record moves disagree".into());
    }
    Ok(())
}

pub(super) fn conversion(image: &Image<'_>, ctor: &[Line]) -> Result<(usize, usize), String> {
    let a = block(
        ctor,
        &[
            "lea rcx,[rbp+28h]",
            "call",
            "nop",
            "mov rax,[rbp-28h]",
            "imul rcx,[rbp-18h],0A8h",
            "mov r8,[rbp-20h]",
            "add rcx,r8",
            "lea rdx,[rbp+40h]",
            "mov [rdx],r8",
            "mov [rdx+8],r8",
            "mov [rdx+10h],rax",
            "mov [rdx+18h],rcx",
            "mov byte ptr [rbp+75h],1",
            "lea rcx,[rbp+10h]",
            "call",
        ],
        "same two Vec converters",
    )?;
    let vec = target(&a[1])?;
    if a[14].target != Some(vec) {
        return Err("different sidebar Vec converters".into());
    }
    let cv = entry(image, vec)?;
    // The compiler divides by 168 as >>3 and multiplication by the inverse of 21.
    need(
        &cv,
        &[
            "mov rax,[rdx+18h]",
            "sub rax,[rdx+8]",
            "shr rax,3",
            "mov rdx,0CF3CF3CF3CF3CF3Dh",
            "imul rdx,rax",
            "mov qword ptr [rsp+20h],0B0h",
            "mov r9d,8",
            "mov qword ptr [rax+10h],0",
            "mov [rsi+10h],rax",
            "movups [rsi],xmm0",
            "mov rax,rsi",
        ],
        "owned Vec capacity and result",
    )?;
    let iter = block(
        &cv,
        &["mov rcx,rax", "mov rdx,[rbp-10h]", "call"],
        "Vec conversion loop",
    )?;
    let body = entry(image, target(&iter[2])?)?;
    let b = block(
        &body,
        &[
            "mov r8d,0A8h",
            "mov rcx,rsi",
            "mov rdx,r14",
            "call",
            "add r14,0A8h",
            "mov [rbp+118h],r14",
            "mov rcx,rdi",
            "mov rdx,rsi",
            "call",
            "nop",
            "mov r15,[rbp+150h]",
            "imul rcx,r15,0B0h",
            "add rcx,rbx",
            "mov r8d,0B0h",
            "mov rdx,rdi",
            "call",
            "inc r15",
            "mov [rbp+150h],r15",
        ],
        "consuming A8 to B0 Item move",
    )?;
    if b[3].target != b[15].target {
        return Err("different Item copy operations".into());
    }
    need(
        &body,
        &[
            "mov r8,0CF3CF3CF3CF3CF3Dh",
            "imul r8,rax",
            "mov edx,8",
            "mov r8d,0A8h",
            "mov [rax+10h],rcx",
        ],
        "consumed Vec cleanup",
    )?;
    Ok((vec, target(&b[8])?))
}

fn grow_one(image: &Image<'_>, code: &[Line], header: usize) -> Result<usize, String> {
    let w = block(
        code,
        &[
            "mov rdx,rsi",
            "call",
            "nop",
            "mov rsi,[rbp+1D30h]",
            "cmp rsi,[rbp+1D20h]",
            "jne",
            "lea rcx,[rbp+1D20h]",
            "call",
            "nop",
            "imul rcx,rsi,0A8h",
            "add rcx,[rbp+1D28h]",
            "mov r8d,0A8h",
            "mov rdx,rbx",
            "call",
            "inc rsi",
            "mov [rbp+1D30h],rsi",
        ],
        "native Item push",
    )?;
    if w[1].target != Some(header) || w[5].target != Some(w[9].addr) {
        return Err("header Vec growth condition changed".into());
    }
    let grow = target(&w[7])?;
    let g = entry(image, grow)?;
    let f = block(
        &g,
        &[
            "sub rsp,28h",
            "mov rdx,[rcx]",
            "mov qword ptr [rsp+20h],0A8h",
            "mov r8d,1",
            "mov r9d,8",
            "call",
            "cmp rax,0FFFFFFFFFFFFFFFFh",
            "jne",
            "add rsp,28h",
            "ret",
            "mov rcx,rax",
            "call",
            "ud2",
        ],
        "grow one A8 Item at alignment eight",
    )?;
    if f.len() != g.len() || f[7].target != Some(f[10].addr) {
        return Err("unexpected grow-one return".into());
    }
    let reserve = entry(image, target(&f[5])?)?;
    // The Rust RawVec growth helper takes current capacity as length only
    // because this entry runs exclusively at len == cap.
    block(
        &reserve,
        &[
            "add r8,rdx",
            "jb",
            "mov rsi,rcx",
            "mov rcx,[rcx]",
            "add rcx,rcx",
            "cmp rcx,r8",
            "cmovbe rcx,r8",
        ],
        "checked capacity growth",
    )?;
    let result = block(
        &reserve,
        &[
            "mov [rsp+20h],rax",
            "lea rbx,[rsp+28h]",
            "mov rcx,rbx",
            "mov rdx,rsi",
            "mov r8,rdi",
            "call",
            "cmp dword ptr [rbx],1",
            "jne",
            "mov rax,[rsp+30h]",
            "mov rdx,[rsp+38h]",
            "jmp",
            "mov rax,[rsp+30h]",
            "mov [rsi+8],rax",
            "mov [rsi],rdi",
            "mov rax,0FFFFFFFFFFFFFFFFh",
            "jmp",
        ],
        "new data pointer, capacity and success sentinel",
    )?;
    if result[7].target != Some(result[11].addr) || result[10].target != result[15].target {
        return Err("growth success path changed".into());
    }
    Ok(grow)
}

/// Both wrappers must have one render-owned direct call. Shared wrappers would
/// change our attachment scope even if one call had the expected arguments.
fn wrapper(image: &ReferenceScan<'_, '_>, render: usize, site: &Line) -> Result<Vec<Line>, String> {
    let at = target(site)?;
    let references = image.code_refs(at..at + 1);
    if references.len() != 1
        || references[0].function != render
        || references[0].line.addr != site.addr
    {
        return Err("wrapped sidebar service has other callers".into());
    }
    entry(image, at)
}

struct Services {
    construct: IndirectBoundary,
    frame: IndirectBoundary,
    publication: ServicePublication,
    vec_drop: usize,
}

fn services(
    image: &ReferenceScan<'_, '_>,
    render: usize,
    lines: &[Line],
    page: usize,
) -> Result<Services, String> {
    let source = block(
        lines,
        &[
            "mov rcx,r12",
            "call",
            "nop",
            "mov rsi,rax",
            "test rax,rax",
            "je",
            "mov rax,[rsi+0D8h]",
            "mov rcx,rdi",
            "mov rdx,rbx",
        ],
        "renderer service record",
    )?;
    let record = block(
        lines,
        &[
            "xor eax,eax",
            "mov [rbp+1D08h],rax",
            "mov [rbp+1D10h],rdx",
            "mov [rbp+1D18h],rsi",
        ],
        "service table borrow",
    )?;
    let dispatch = lines
        .windows(3)
        .find(|b| b[0].addr == source[8].addr + source[8].len)
        .ok_or("missing renderer service dispatch")?;
    if !dispatch[0].text.starts_with("call qword ptr [")
        || dispatch[1].text != "nop"
        || !dispatch[2].text.starts_with("jmp ")
        || dispatch[2].target != Some(record[1].addr)
        || source[5].target != Some(record[0].addr)
    {
        return Err("renderer service table or absent path changed".into());
    }
    let transfer = block(
        lines,
        &[
            "mov rax,[rbp+1C80h]",
            "lea r8,[rbp+14D0h]",
            "mov [r8+10h],rax",
            "movups xmm0,[rbp+1C70h]",
            "movaps [r8],xmm0",
            "mov rax,[rbp+1D30h]",
            "lea r9,[rbp+0C10h]",
            "mov [r9+10h],rax",
            "movups xmm0,[rbp+1D20h]",
            "movaps [r9],xmm0",
            "mov sil,1",
            "mov [rbp+1D80h],sil",
            "mov [rbp+1D7Fh],sil",
            "mov byte ptr [rbp+1D7Eh],0",
            "mov [rsp+28h],r12",
            "mov [rsp+20h],r15",
            "lea rbx,[rbp+1B20h]",
            "lea rdx,[rbp+1D08h]",
            "mov rcx,rbx",
            "call",
            "nop",
            "mov rax,[rbp+1B20h]",
            "mov r15,[rbp+1B28h]",
            "mov [rbp+1D38h],rax",
        ],
        "two owned Vecs to constructor wrapper",
    )?;
    let ctor = wrapper(image, render, &transfer[19])?;
    let construct = indirect(&ctor, 0x118)?;
    let fail = block(
        &ctor,
        &[
            "mov rbx,r8",
            "mov rsi,rcx",
            "mov rcx,[rdx]",
            "mov rax,[rdx+10h]",
            "test rax,rax",
            "sete r8b",
            "test rcx,rcx",
            "sete r10b",
            "or r10b,r8b",
            "mov [rbp+1Fh],r10b",
            "cmp r10b,1",
            "mov [rbp+10h],rbx",
            "jne",
            "xor eax,eax",
            "mov [rsi],rax",
            "mov [rsi+10h],rax",
            "mov rcx,r9",
            "call",
            "nop",
            "mov rcx,[rbp+10h]",
            "call",
            "jmp",
            "mov r11,[rbp+78h]",
            "mov rdi,[rbp+70h]",
            "mov rax,[rax+118h]",
        ],
        "absence consumes both Vecs",
    )?;
    if fail[12].target != Some(fail[22].addr) || fail[17].target != fail[20].target {
        return Err("missing-service Vec cleanup differs".into());
    }
    let vec_drop = target(&fail[17])?;
    let args = block(
        &ctor,
        &[
            "mov rax,[rax+118h]",
            "mov r8,[rdx+8]",
            "mov rdx,[r8+10h]",
            "dec rdx",
            "and rdx,0FFFFFFFFFFFFFFF0h",
            "add rdx,rcx",
            "add rdx,10h",
            "mov rcx,[rbx+10h]",
            "lea r10,[rbp-20h]",
            "mov [r10+10h],rcx",
            "movups xmm0,[rbx]",
            "movaps [r10],xmm0",
            "mov rcx,[r9+10h]",
            "lea rbx,[rbp-40h]",
            "mov [rbx+10h],rcx",
            "movups xmm0,[r9]",
            "movaps [rbx],xmm0",
            "mov [rsp+30h],r11",
            "mov [rsp+28h],rdi",
            "mov [rsp+20h],rbx",
            "lea rcx,[rbp-8]",
            "mov r9,r10",
        ],
        "seven argument constructor dispatch",
    )?;
    let frame_args = block(
        lines,
        &[
            "mov rax,[rbp+1D58h]",
            &format!("mov al,[rax+{page:X}h]"),
            "mov [rbp+1B30h],al",
            "mov rax,[rbp+1C08h]",
            "mov [rbp+1B20h],rax",
            "mov rax,[rbp+18C8h]",
            "mov [rbp+1B28h],rax",
            "mov eax,[rbp+1CF4h]",
            "mov [rbp+1B31h],al",
            "mov byte ptr [rbp+1DA2h],0",
            "mov byte ptr [rbp+1DA1h],1",
            "mov [rsp+48h],r12",
            "mov rax,[rbp+1D00h]",
            "mov [rsp+40h],rax",
            "mov [rsp+38h],rbx",
            "movss [rsp+30h],xmm0",
            "mov [rsp+28h],r14",
            "mov [rsp+20h],r15",
            "lea rcx,[rbp+14D0h]",
            "mov r9,[rbp+1D38h]",
            "call",
        ],
        "borrowed selection, Window and App",
    )?;
    let f = wrapper(image, render, &frame_args[20])?;
    let frame = indirect(&f, 0x130)?;
    need(
        &f,
        &[
            "mov r12,r9",
            "mov rdi,r8",
            "mov rbx,rdx",
            "mov rsi,rcx",
            "mov r14,[rbp+0B8h]",
            "mov r15,[rbp+90h]",
            "mov rcx,r14",
            "test r12,r12",
            "test rax,rax",
        ],
        "typed frame service wrapper",
    )?;
    let final_args = block(
        &f,
        &[
            "mov rcx,[rbp+0B0h]",
            "mov rdx,[rbp+0A8h]",
            "movss xmm0,[rbp+0A0h]",
            "mov rax,[rax+130h]",
            "mov r8,[rbp+98h]",
            "movups xmm1,[r8]",
            "movups xmm2,[r8+10h]",
            "lea r8,[rbp-30h]",
            "movaps [r8+10h],xmm2",
            "movaps [r8],xmm1",
            "mov byte ptr [rbp+24h],0",
            "mov [rsp+48h],r14",
            "mov [rsp+40h],rcx",
            "mov [rsp+38h],rdx",
            "movss [rsp+30h],xmm0",
            "mov [rsp+28h],r8",
            "mov [rsp+20h],r15",
            "mov rcx,rsi",
            "mov rdx,rbx",
            "mov r8,rdi",
            "mov r9,r12",
        ],
        "ten argument frame dispatch",
    )?;
    let ends_at = |b: &[Line], at: usize| b.last().is_some_and(|l| l.addr + l.len == at);
    if !ends_at(args, construct.call)
        || !ends_at(final_args, frame.call)
        || dispatch[0].target != Some(construct.dispatch_pointer)
        || construct.dispatch_pointer != frame.dispatch_pointer
        || source[1].addr >= transfer[19].addr
        || transfer[19].addr >= frame_args[0].addr
    {
        return Err("inconsistent wrapped dispatch".into());
    }
    // RBX retains the selection address from constructor output to frame input.
    // R12 is App throughout. R15 carries Window until the native result replaces it.
    let mut info = iced_x86::InstructionInfoFactory::new();
    for l in lines
        .iter()
        .filter(|l| l.addr > transfer[16].addr && l.addr < frame_args[20].addr)
    {
        let bytes = image
            .read(l.addr, l.len)
            .ok_or("service transfer unmapped")?;
        let instruction = Decoder::with_ip(64, bytes, l.addr as u64, DecoderOptions::NONE).decode();
        for r in info.info(&instruction).used_registers() {
            if matches!(
                r.register().full_register(),
                Register::R12 | Register::RBX | Register::R15
            ) && !matches!(
                r.access(),
                iced_x86::OpAccess::Read | iced_x86::OpAccess::CondRead
            ) && l.addr != transfer[22].addr
            {
                return Err("service argument register changed".into());
            }
        }
    }
    let publication = service_publication(image, &f, construct, frame)?;
    if source[1].target != Some(publication.getter) {
        return Err("different constructor and frame getters".into());
    }
    Ok(Services {
        construct,
        frame,
        publication,
        vec_drop,
    })
}

fn branch(image: &Image<'_>, table: usize, slot: usize) -> Result<usize, String> {
    let delta = image
        .read_u32(table + 4 * slot)
        .ok_or("wrapped Item dispatch absent")? as i32;
    table
        .checked_add_signed(delta as isize)
        .ok_or_else(|| "wrapped Item dispatch overflow".into())
}

/// Find a callable drop implementation through native 24-byte, 8-aligned
/// vtables. Inlined ID/label drops must agree on every test and final release.
fn string_drop(image: &Image<'_>, release: usize) -> Result<usize, String> {
    let mut drops = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut size_align = [0; 16];
    size_align[0] = 24;
    size_align[8] = 8;
    for segment in image
        .segments
        .iter()
        .filter(|s| !s.executable && !s.writable)
    {
        for off in memchr::memmem::find_iter(&segment.bytes, &size_align) {
            if off < 8 || off % 8 != 0 {
                continue;
            }
            let Some(at) = image.read_usize(segment.addr + off - 8) else {
                continue;
            };
            if !seen.insert(at)
                || !image
                    .segments
                    .iter()
                    .any(|s| s.executable && s.contains(at))
                || image.read(at, 3) != Some(&[0x80, 0x39, 0x19])
            {
                continue;
            }
            let f = leaf(image, at, 8)?;
            if block(
                &f,
                &[
                    "cmp byte ptr [rcx],19h",
                    "jb",
                    "mov rax,[rcx+8]",
                    "lock dec qword ptr [rax]",
                    "jne",
                    "add rcx,8",
                    "jmp",
                    "ret",
                ],
                "SharedString drop",
            )
            .is_ok()
                && f[1].target == Some(f[7].addr)
                && f[4].target == Some(f[7].addr)
                && f[6].target == Some(release)
            {
                drops.push(at);
            }
        }
    }
    one(
        &drops,
        "standalone drop matching inline SharedString release",
    )
}

struct Ownership {
    item: usize,
    header_table: usize,
    string: usize,
    release: usize,
    optional_string: usize,
    element: usize,
    callback: usize,
}

fn item_ownership(image: &Image<'_>, vec_drop: usize) -> Result<Ownership, String> {
    let vec = entry(image, vec_drop)?;
    let v = block(
        &vec,
        &[
            "mov [rbp-10h],rcx",
            "call",
            "nop",
            "mov edx,8",
            "mov r8d,0A8h",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "jmp",
        ],
        "Vec allocation and stride",
    )?;
    let items = entry(image, target(&v[1])?)?;
    need(
        &items,
        &[
            "mov rax,[rcx+10h]",
            "mov rcx,[rcx+8]",
            "add rcx,0A8h",
            "inc rdx",
            "cmp rdx,1",
        ],
        "Item drop loop",
    )?;
    let item = one(&calls(&items), "single Item drop")?.1;
    let d = entry(image, item)?;
    let tags = block(
        &d,
        &[
            "mov edx,[rcx]",
            "sub edx,2",
            "mov eax,4",
            "cmovae eax,edx",
            "cmp eax,4",
            "ja",
            "lea rdx",
            "movsxd rax,[rdx+rax*4]",
            "add rax,rdx",
            "jmp rax",
        ],
        "Item drop tags",
    )?;
    let header_table = target(&tags[6])?;
    let h = block(
        &d,
        &[
            "cmp byte ptr [rcx+8],19h",
            "jb",
            "mov rax,[rcx+10h]",
            "lock dec qword ptr [rax]",
            "jne",
            "add rcx,10h",
            "add rsp,30h",
            "pop rbp",
            "jmp",
            "add rsp,30h",
            "pop rbp",
            "ret",
        ],
        "header and empty divider drop",
    )?;
    if branch(image, header_table, 0)? != h[0].addr
        || branch(image, header_table, 1)? != h[0].addr
        || [tags[5].target, h[1].target, h[4].target] != [Some(h[9].addr); 3]
    {
        return Err("header or divider cleanup changed".into());
    }
    let release = target(&h[8])?;
    let d0 = block(
        &d,
        &[
            "cmp byte ptr [rcx+8],19h",
            "mov [rbp-10h],rcx",
            "jb",
            "mov rax,[rbp-10h]",
            "mov rax,[rax+10h]",
            "lock dec qword ptr [rax]",
            "jne",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+10h]",
            "call",
            "nop",
            "mov rax,[rbp-10h]",
            "cmp byte ptr [rax+20h],19h",
            "jb",
            "mov rax,[rbp-10h]",
            "mov rax,[rax+28h]",
            "lock dec qword ptr [rax]",
            "jne",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+28h]",
            "call",
            "nop",
            "mov rax,[rbp-10h]",
            "cmp qword ptr [rax+70h],0",
            "je",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+70h]",
            "call",
            "nop",
            "mov rax,[rbp-10h]",
            "lea rcx,[rax+38h]",
            "call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rcx,50h",
            "add rsp,30h",
            "pop rbp",
            "jmp",
        ],
        "all ordinary Item owners",
    )?;
    if branch(image, header_table, 4)? != d0[0].addr
        || d0[9].target != Some(release)
        || d0[20].target != Some(release)
        || [(2, 11), (6, 11), (13, 22), (17, 22), (24, 29)]
            .iter()
            .any(|&(a, b)| d0[a].target != Some(d0[b].addr))
    {
        return Err("ordinary Item owner guards changed".into());
    }
    let optional_string = target(&d0[31])?;
    let opt = leaf(image, optional_string, 10)?;
    block(
        &opt,
        &[
            "mov al,[rcx]",
            "cmp al,0FFh",
            "je",
            "cmp al,19h",
            "jb",
            "mov rax,[rcx+8]",
            "lock dec qword ptr [rax]",
            "jne",
            "add rcx,8",
            "jmp",
        ],
        "optional string drop",
    )?;
    let ret = opt[9].addr + opt[9].len;
    if opt[9].target != Some(release)
        || [opt[2].target, opt[4].target, opt[7].target] != [Some(ret); 3]
        || image.read(ret, 1) != Some(&[0xc3])
    {
        return Err("optional string release or niche changed".into());
    }
    let compound = branch(image, header_table, 3)?;
    let start = d
        .iter()
        .position(|l| l.addr == compound)
        .ok_or("compound drop entry absent")?;
    let child = block(
        &d[start..],
        &["lea rcx,[rax+50h]", "call"],
        "compound child",
    )?;
    let boxed = entry(image, target(&child[1])?)?;
    let owner = block(
        &boxed,
        &[
            "mov rcx,[rcx]",
            "mov [rbp-10h],rcx",
            "call",
            "nop",
            "mov edx,0A8h",
            "mov r8d,8",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "jmp",
        ],
        "boxed Item release",
    )?;
    if owner[2].target != Some(item) {
        return Err("boxed child destructor mismatch".into());
    }
    Ok(Ownership {
        item,
        header_table,
        string: string_drop(image, release)?,
        release,
        optional_string,
        element: target(&d0[27])?,
        callback: target(&d0[37])?,
    })
}

struct Row {
    call: usize,
    constructor: usize,
    vtable: usize,
    callback: usize,
    navigation: usize,
    setter: usize,
    store: usize,
    ordinary: OrdinaryRow,
    structure: HeaderDivider,
}

fn navigation(
    image: &Image<'_>,
    click: &[Line],
    page: usize,
    optional: usize,
) -> Result<(usize, usize, usize), String> {
    let mut found = Vec::new();
    for vt in click
        .iter()
        .filter(|l| l.text.starts_with("lea rax,["))
        .filter_map(|l| l.target)
    {
        if image.read_usize(vt + 8) != Some(24) || image.read_usize(vt + 16) != Some(8) {
            continue;
        }
        let Some(update) = image.read_usize(vt + 32) else {
            continue;
        };
        let Ok(b) = entry(image, update) else {
            continue;
        };
        if !has(&b, "mov r14b,[r12]") {
            continue;
        }
        let n = block(
            &b,
            &[
                "mov r14b,[r12]",
                "lea r8,[rbp-50h]",
                "mov rcx,rdi",
                "mov edx,r14d",
                "call",
                "nop",
                "mov r15d,eax",
                "cmp al,2",
                "jne",
                "lea r8,[rbp-50h]",
                "mov rcx,rdi",
                "mov edx,r14d",
                "call",
            ],
            "native route fallback",
        )?;
        let outer = entry(image, target(&n[12])?)?;
        let wrap = block(
            &outer,
            &[
                "mov rsi,r8",
                "mov rdi,rcx",
                "call",
                "mov byte ptr [rdi+662h],0",
                "mov byte ptr [rdi+660h],1",
                "mov rcx,rdi",
                "mov rdx,rsi",
                "call",
            ],
            "page setter wrapper flags",
        )?;
        let setter = target(&wrap[2])?;
        let core = entry(image, setter)?;
        need(
            &core,
            &[
                "mov rdi,r8",
                "mov ebx,edx",
                "mov rsi,rcx",
                &format!("mov dl,[rsi+{page:X}h]"),
                "mov [rsi+663h],al",
                "mov [rsi+660h],al",
                "mov qword ptr [rsi+488h],0",
            ],
            "page setter ownership",
        )?;
        let change = block(
            &core,
            &[
                "mov qword ptr [rsi+3F0h],0",
                "mov ecx,ebx",
                "call",
                "mov [rsi+3E0h],rax",
                &format!("mov [rsi+{page:X}h],dl"),
            ],
            "page setter enum store",
        )?;
        let page_copy = entry(image, target(&change[2])?)?;
        block(
            &page_copy,
            &[
                "push rbx",
                "sub rsp,20h",
                "mov ebx,ecx",
                "call",
                "mov edx,ebx",
                "add rsp,20h",
                "pop rbx",
                "ret",
            ],
            "page builder returns input page",
        )?;
        for off in ["1B0h", "1C8h"] {
            let release = block(
                &core,
                &[
                    &format!("lea rcx,[rsi+{off}]"),
                    "mov [rbp-10h],rcx",
                    "call",
                    "nop",
                    &format!("mov byte ptr [rsi+{off}],0FFh"),
                ],
                "owned page fields",
            )?;
            if release[2].target != Some(optional) {
                return Err("page string release changed".into());
            }
        }
        found.push((update, setter, change[4].addr));
    }
    one(&found, "native wrapped row navigation")
}

fn structural(
    image: &Image<'_>,
    header: usize,
    ctor: &[Line],
    drop: &Ownership,
    convert: &[Line],
) -> Result<HeaderDivider, String> {
    let h = entry(image, header)?;
    need(
        &h,
        &[
            "lea rax,[rdx+8]",
            "add rcx,8",
            "cmp dword ptr [rdx],1",
            "mov r8,[rax+20h]",
            "mov [rdx+20h],r8",
            "movups xmm0,[rax]",
            "movups xmm1,[rax+10h]",
            "mov eax,3",
            "mov eax,2",
            "mov [rsi],eax",
            "mov rax,rsi",
        ],
        "localized header",
    )?;
    let calls = calls(&h);
    if calls.len() != 2 || calls[0].1 != calls[1].1 {
        return Err("header label branches differ".into());
    }
    let localized_label_converter = calls[0].1;
    let label = entry(image, localized_label_converter)?;
    need(
        &label,
        &[
            "mov rax,[rdx]",
            "mov r8,[rdx+8]",
            "mov r9,[rdx+20h]",
            "movups xmm0,[rdx+10h]",
            "movups [rsp+30h],xmm0",
            "mov qword ptr [rsp+40h],1",
            "mov qword ptr [rsp+48h],0",
            "mov [rsp+20h],rcx",
            "mov rdx,rax",
            "mov rax,rsi",
        ],
        "localized header translation",
    )?;
    one(&super::calls(&label), "single translation")?;
    let id = block(
        ctor,
        &[
            "mov rdx,[rdx+8]",
            "mov [rbp+60h],rax",
            "mov r8,[rax+10h]",
            "lea rcx,[rbp-58h]",
            "call",
        ],
        "row ID plain text",
    )?;
    let plain_text = target(&id[4])?;
    need(
        &entry(image, plain_text)?,
        &[
            "mov rdi,r8",
            "mov rbx,rdx",
            "mov rsi,rcx",
            "mov [rsi+10h],rax",
            "movups [rsi],xmm0",
            "mov [rsi+8],r14",
            "mov [rsi+10h],r15",
            "mov byte ptr [rsi],19h",
            "mov rdx,rbx",
            "mov r8,rdi",
            "mov rax,rsi",
        ],
        "plain-text SharedString ABI",
    )?;
    let t = block(
        convert,
        &[
            "mov rsi,rdx",
            "mov edi,[rdx]",
            "mov eax,edi",
            "sub eax,2",
            "mov edx,4",
            "cmovae edx,eax",
            "mov rbx,rcx",
            "lea rax",
            "movsxd rcx,[rax+rdx*4]",
            "add rcx,rax",
            "jmp rcx",
        ],
        "Item conversion tags",
    )?;
    let table = target(&t[7])?;
    for (index, tag) in [(0, 2), (1, 3)] {
        let w = block(
            convert,
            &[
                "mov rax,[rsi+18h]",
                "mov [rbx+18h],rax",
                "movups xmm0,[rsi+8]",
                "movups [rbx+8],xmm0",
                &format!("mov dword ptr [rbx],{tag}"),
            ],
            "header consuming move",
        )?;
        if branch(image, table, index)? != w[0].addr {
            return Err("header conversion dispatch changed".into());
        }
    }
    let divider = block(
        convert,
        &["mov dword ptr [rbx],8", "mov rax,rbx"],
        "empty divider",
    )?;
    let ordinary = block(
        convert,
        &[
            "lea rdx,[rsi+8]",
            "lea r8,[rsi+20h]",
            "movzx r9d,word ptr [rsi+0A0h]",
        ],
        "ordinary row conversion entry",
    )?;
    if branch(image, table, 5)? != divider[0].addr || branch(image, table, 4)? != ordinary[0].addr {
        return Err("ordinary or divider conversion dispatch changed".into());
    }
    let mut header_template = [0; 0xa8];
    let mut divider_template = [0; 0xa8];
    header_template[0] = 2;
    divider_template[0] = 7;
    Ok(HeaderDivider {
        header_template,
        divider_template,
        label_offset: 8,
        label_bytes: 24,
        static_string_tag: 0x18,
        header_tag: 2,
        alternate_header_tag: 3,
        divider_tag: 7,
        localized_label_bytes: 40,
        localized_label_converter,
        plain_text,
        string_drop: drop.string,
        header_drop_entry: drop.header_table,
        divider_convert_entry: table + 20,
    })
}

fn row_constructor(ctor: &[Line]) -> Result<usize, String> {
    need(
        ctor,
        &[
            "mov r14w,r9w",
            "mov [rbp+68h],r8",
            "mov rbx,rcx",
            "mov r15,[rbp+68h]",
            "mov byte ptr [rbp+8],0FFh",
            "mov [rbx+18h],rcx",
            "movups [rbx+8],xmm0",
            "mov [rbx+30h],rcx",
            "movups [rbx+20h],xmm0",
        ],
        "seven-argument ordinary row",
    )?;
    block(
        ctor,
        &[
            "lea rdi,[rbp-58h]",
            "mov ecx,0Ch",
            "mov r12,[rbp+0F0h]",
            "mov rsi,r12",
            "rep movsq [rdi],[rsi]",
            "call",
            "mov ecx,60h",
            "mov edx,8",
            "call",
            "test rax,rax",
            "je",
            "mov dl,[rbp+0E8h]",
            "mov r8b,[rbp+0E0h]",
            "mov ecx,0Ch",
            "mov rdi,rax",
            "mov rsi,r12",
            "rep movsq [rdi],[rsi]",
        ],
        "aligned capture allocation and two twelve-qword moves",
    )?;
    let defaults = block(
        ctor,
        &[
            "mov [rbx+0A0h],r14w",
            "xor ecx,ecx",
            "mov [rbx+60h],rcx",
            "mov [rbx+0A2h],r8b",
            "mov [rbx+0A3h],dl",
            "mov [rbx+70h],rcx",
            "mov dword ptr [rbx],0",
            "mov [rbx+90h],rcx",
            "mov rcx,[rbp+18h]",
            "mov [rbx+48h],rcx",
            "movups xmm0,[rbp+8]",
            "movups [rbx+38h],xmm0",
            "mov byte ptr [rbx+0A4h],2",
            "mov [rbx+50h],rax",
            "lea rax",
            "mov [rbx+58h],rax",
            "mov rax,rbx",
        ],
        "ordinary defaults and callback",
    )?;
    target(&defaults[14])
}

fn row(
    image: &Image<'_>,
    lines: &[Line],
    header: usize,
    drop: &Ownership,
    converter: usize,
    page: usize,
) -> Result<Row, String> {
    block(
        lines,
        &["mov al,[rax]", "mov [rbp+1DA3h],al"],
        "group page source",
    )?;
    let a = block(
        lines,
        &[
            "movups xmm0,[rbp+0BF0h]",
            "movups xmm1,[rbp+0C00h]",
            "lea rbx,[rbp+1508h]",
            "movups [rbx+10h],xmm1",
            "movups [rbx],xmm0",
            "mov bl,[rbp+1DA3h]",
            "mov [rbp+1528h],bl",
            "mov [rbp+14D0h],rdx",
            "mov [rbp+14D8h],rcx",
            "mov [rbp+14E0h],r10",
            "mov [rbp+14E8h],r11",
            "mov [rbp+14F0h],r8",
            "mov [rbp+14F8h],rax",
            "mov [rbp+1500h],r9",
            "xor ecx,ecx",
            "mov [rbp+1D50h],cl",
            "mov al,[rbp+1D38h]",
            "cmp [rbp+1D40h],al",
            "lea rax,[rbp+14D0h]",
            "mov [rsp+30h],rax",
            "mov [rsp+28h],cl",
            "sete [rsp+20h]",
            "lea rbx,[rbp+0C10h]",
            "mov rcx,rbx",
            "lea rdx,[rbp+1920h]",
            "lea r8,[rbp+9E0h]",
            "mov r9d,esi",
            "call",
        ],
        "row capture weak +38, page +58, seven arguments",
    )?;
    let call = &a[27];
    let constructor = target(call)?;
    let ctor = entry(image, constructor)?;
    let vtable = row_constructor(&ctor)?;
    let callback = image.read_usize(vtable + 32).ok_or("row click missing")?;
    if image.read_usize(vtable + 8) != Some(0x60)
        || image.read_usize(vtable + 16) != Some(8)
        || image.read_usize(vtable + 40) != Some(callback)
    {
        return Err("row callback ownership changed".into());
    }
    let click = entry(image, callback)?;
    need(
        &click,
        &[
            "mov rsi,r8",
            "mov rdi,rdx",
            "mov rbx,rcx",
            "lea rdx,[rcx+38h]",
            "lea r14,[rbx+58h]",
        ],
        "weak and page click capture",
    )?;
    let (navigation, setter, store) = navigation(image, &click, page, drop.optional_string)?;
    let convert = entry(image, converter)?;
    need(
        &convert,
        &[
            "mov r14,[rsi+60h]",
            "mov r15,[rsi+68h]",
            "mov al,[rsi+0A2h]",
            "mov cl,[rsi+0A3h]",
            "movups xmm0,[rsi+70h]",
            "movups xmm1,[rsi+80h]",
            "mov r12,[rsi+90h]",
            "mov r13,[rsi+98h]",
            "mov r10b,[rsi+0A4h]",
            "mov [rbp+188h],r10b",
            "movups xmm0,[rsi+50h]",
            "movups [rsp+30h],xmm0",
            "mov [rsp+28h],cl",
            "mov [rsp+20h],al",
            "mov cl,[rbp+188h]",
            "mov [rbp+11Eh],cl",
            "movzx r8d,word ptr [rbp+11Eh]",
            "mov [rbx+0AEh],r8w",
            "mov [rbx+68h],r14",
            "mov [rbx+70h],r15",
            "mov [rbx+98h],r12",
            "mov [rbx+0A0h],r13",
        ],
        "ordinary conversion, callback, flags and new default",
    )?;
    block(
        &convert,
        &[
            "test r14,r14",
            "sete cl",
            "or cl,dl",
            "je",
            "mov r14,[rbp+0D8h]",
            "mov r15,[rbp+0E0h]",
        ],
        "null optional pair",
    )?;
    let structure = structural(image, header, &ctor, drop, &convert)?;
    let mut template = [0; 0xa8];
    template[0x38] = 0xff;
    template[0xa4] = 2;
    let ordinary = OrdinaryRow {
        bytes: 0xa8,
        alignment: 8,
        tag: 0,
        template,
        static_string_tag: 0x18,
        id_offset: 8,
        label_offset: 0x20,
        optional_string_offset: 0x38,
        optional_string_none: 0xff,
        callback_data_offset: 0x50,
        callback_vtable_offset: 0x58,
        nullable_pair_offsets: [0x60, 0x90],
        optional_element_offset: 0x70,
        icon_offset: 0xa0,
        selected_offset: 0xa2,
        disabled_offset: 0xa3,
        string_drop: drop.string,
        string_payload_drop: Some(drop.release),
        optional_string_drop: drop.optional_string,
        optional_element_drop: drop.element,
        callback_drop: drop.callback,
    };
    Ok(Row {
        call: call.addr,
        constructor,
        vtable,
        callback,
        navigation,
        setter,
        store,
        ordinary,
        structure,
    })
}

fn geometry(
    image: &Image<'_>,
    lines: &[Line],
    p: &ServicePublication,
    normalize: &Line,
) -> Result<SelectionGeometry, String> {
    let index = block(
        lines,
        &[
            "mov al,[rbp+1D38h]",
            "cmp [rbp+1D40h],al",
            "lea rdi,[rbp+9E0h]",
            "jne",
            "cmpeqss xmm7,xmm10",
            "cmpeqss xmm6,xmm10",
            "andps xmm6,xmm7",
            "movd eax,xmm6",
            "and eax,1",
            "test sil,sil",
            "mov ecx,2",
            "cmove eax,ecx",
            "mov [rbp+1CF4h],eax",
            "mov rsi,[rbp+1D30h]",
            "cmp ebx,1",
            "mov r15,[rbp+1D00h]",
            "mov [rbp+18C8h],rsi",
        ],
        "selected pre-push index and mode",
    )?;
    let some = block(
        lines,
        &["mov [rbp+1D30h],rsi", "mov eax,1", "mov [rbp+1C08h],rax"],
        "Some child selected",
    )?;
    let none = block(lines, &["mov qword ptr [rbp+1C08h],0"], "no selected child")?;
    if !(none[0].addr < normalize.addr
        && normalize.addr < index[0].addr
        && index[16].addr < some[0].addr)
        || lines
            .iter()
            .filter(|l| {
                l.text.starts_with("mov [rbp+1C08h],")
                    || l.text.starts_with("mov qword ptr [rbp+1C08h],")
            })
            .count()
            != 2
    {
        return Err("invalid wrapped selection discriminants".into());
    }
    let frame = entry(image, p.frame_inner)?;
    need(
        &frame,
        &["mov rdi,r9", "cmp r8b,[rdx+10h]", "mov [rbx+10h],r8b"],
        "settings kit page change",
    )?;
    let build = block(
        &frame,
        &[
            "mov al,[rbp+188h]",
            "mov rcx,[rbp+180h]",
            "lea r8,[rbp-60h]",
            "mov rdx,[rbp+120h]",
            "mov [r8+10h],rdx",
            "mov rdx,[rbp+118h]",
            "mov [r8+18h],rdx",
            "mov [r8],rdi",
            "mov [r8+8],rcx",
            "mov [r8+20h],al",
            "xor eax,eax",
            "mov [rbp+12Eh],al",
            "mov [rbp+12Dh],al",
            "lea rcx,[rbp-38h]",
            "lea rdx,[rbp+50h]",
            "call",
        ],
        "layout selection capture",
    )?;
    let layout_builder = target(&build[15])?;
    let builder = entry(image, layout_builder)?;
    need(
        &builder,
        &[
            "mov ecx,28h",
            "mov edx,8",
            "mov rcx,[rbx+20h]",
            "mov [rax+20h],rcx",
            "movups xmm0,[rbx]",
            "movups xmm1,[rbx+10h]",
            "movups [rax+10h],xmm1",
            "movups [rax],xmm0",
        ],
        "layout callback ownership",
    )?;
    let v = block(
        &builder,
        &["mov [rdx+10h],rax", "lea rax", "mov [rdx+18h],rax"],
        "layout callback",
    )?;
    let layout_vtable = target(&v[1])?;
    let layout_callback = image
        .read_usize(layout_vtable + 32)
        .ok_or("layout callback missing")?;
    if image.read_usize(layout_vtable + 8) != Some(40)
        || image.read_usize(layout_vtable + 16) != Some(8)
        || image.read_usize(layout_vtable + 40) != Some(layout_callback)
    {
        return Err("layout capture changed".into());
    }
    let cb = entry(image, layout_callback)?;
    let forward = block(
        &cb,
        &[
            "lea rdx,[rcx+18h]",
            "mov r10,[rcx]",
            "mov r11,[rcx+8]",
            "mov cl,[rcx+20h]",
            "mov [rsp+30h],r9",
            "mov [rsp+28h],r8",
            "mov [rsp+20h],cl",
            "mov rcx,rax",
            "mov r8,r10",
            "mov r9,r11",
            "call",
        ],
        "selection forwarding",
    )?;
    let selected_layout = target(&forward[10])?;
    let layout = entry(image, selected_layout)?;
    need(
        &layout,
        &["mov r15,r8", "mov [rsp+0B8h],r9"],
        "selected layout index and presence",
    )?;
    let read = block(
        &layout,
        &[
            "test r15b,1",
            "je",
            "lea rcx,[rsp+5Ch]",
            "mov rdx,rdi",
            "call",
            "lea rbx,[rsp+70h]",
            "mov rcx,rbx",
            "mov rdx,rdi",
            "mov r8,[rsp+0B8h]",
            "call",
            "cmp dword ptr [rbx],1",
        ],
        "selected child rectangle query",
    )?;
    let rectangle_lookup = target(&read[9])?;
    let rect = entry(image, rectangle_lookup)?;
    let guard = block(
        &rect,
        &[
            "xor r9d,r9d",
            "cmp r8,[rax+28h]",
            "jae",
            "mov r9,[rax+20h]",
            "shl r8,4",
            "movups xmm0,[r9+r8]",
            "movups [rcx+4],xmm0",
            "mov r9d,1",
            "mov [rcx],r9d",
        ],
        "selected child rectangle bounds",
    )?;
    let mode = block(
        &layout,
        &["mov al,[rsp+1B0h]", "cmp al,2", "je"],
        "native mode 2",
    )?;
    if guard[2].target != Some(guard[8].addr)
        || !layout
            .iter()
            .any(|l| Some(l.addr) == mode[2].target && l.text == "mov byte ptr [rsi+0B5h],1")
    {
        return Err("selected child geometry or mode two changed".into());
    }
    Ok(SelectionGeometry {
        metadata_bytes: 24,
        present_offset: 0,
        index_offset: 8,
        page_offset: 16,
        mode_offset: 17,
        some_tag: 1,
        none_tag: 0,
        metadata_argument: 8,
        items_vec_argument: 5,
        constructor_arguments: 7,
        frame_arguments: 10,
        row_selected_offset: 0xa2,
        row_disabled_offset: 0xa3,
        normalize_page_call: normalize.addr,
        normalize_page: target(normalize)?,
        selected_index_store: index[16].addr,
        layout_builder,
        layout_vtable,
        layout_callback,
        selected_layout,
        rectangle_lookup,
        rectangle_index_guard: guard[1].addr,
    })
}

/// The normalizer result first lives in SIL. Its only non-comparison use is a
/// byte spill. Two later reloads join at one comparison through R15B. Reject
/// address escapes, overlapping reads/writes and uses of the marker as a page.
fn comparison(
    image: &Image<'_>,
    lines: &[Line],
    table: usize,
    page: usize,
) -> Result<NativeComparison, String> {
    let start = block(
        lines,
        &[
            "mov rax,[rbp+1D58h]",
            &format!("mov cl,[rax+{page:X}h]"),
            "mov byte ptr [rbp+1D7Dh],1",
            "call",
            "nop",
            "mov sil,al",
            "mov dil,[rbp+1DA3h]",
            "cmp al,dil",
            "sete r9b",
            "mov byte ptr [rbp+1D7Dh],1",
            "mov [rsp+20h],r12",
            "lea rcx,[rbp+1420h]",
            "lea rdx,[rbp+978h]",
            "mov r8d,edi",
            "call",
            "nop",
            "mov [rbp+1D40h],sil",
            "mov [rbp+1D38h],dil",
            "cmp sil,dil",
            "sete r8b",
        ],
        "native selection comparison spill",
    )?;
    let f = leaf(image, target(&start[3])?, 6)?;
    block(
        &f,
        &[
            "movzx edx,cl",
            "and cl,1Ch",
            "cmp cl,4",
            "mov eax,1",
            "cmovne eax,edx",
            "ret",
        ],
        "page canonicalization",
    )?;
    let reuse = block(lines, &["mov [rbp+1D40h],edi"], "comparison slot reuse")?[0].addr;
    let reset = block(lines, &["mov si,[rcx+rax*2]"], "row icon replaces marker")?[0].addr;
    let first = block(
        lines,
        &["mov r15b,[rbp+1D40h]", "je"],
        "first marker reload",
    )?[0]
        .addr;
    let clear = block(
        lines,
        &[
            "mov rbx,[rbp+1BE8h]",
            "test rbx,rbx",
            "je",
            "mov rsi,[rbp+1BE0h]",
            "mov r12b,[rbp+1418h]",
            "xor r15d,r15d",
        ],
        "clear before counter reuse",
    )?;
    let last = block(
        lines,
        &[
            "mov r15b,[rbp+1D40h]",
            "jmp",
            "xor edi,edi",
            "cmp r15b,[rbp+1D38h]",
            "mov ebx,[rbp+1920h]",
            "mov r15d,0",
            "cmove r15d,esi",
        ],
        "last marker comparison",
    )?;
    if clear[2].target != Some(last[2].addr)
        || last[1].target != Some(last[3].addr)
        || !(start[19].addr < reset
            && reset < first
            && first < clear[0].addr
            && clear[5].addr < last[0].addr
            && last[5].addr < reuse)
    {
        return Err("marker register lifetime changed".into());
    }
    let mut verified = vec![start[7].addr, start[18].addr, last[3].addr];
    let mut info = iced_x86::InstructionInfoFactory::new();
    for (i, l) in lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.addr > start[19].addr && l.addr < reuse)
    {
        let bytes = image
            .read(l.addr, l.len)
            .ok_or("comparison instruction unmapped")?;
        let ins = Decoder::with_ip(64, bytes, l.addr as u64, DecoderOptions::NONE).decode();
        let base = ins.memory_base();
        if matches!(base, Register::RBP | Register::RSP) && ins.memory_index() != Register::None
            || base == Register::RSP && ins.memory_displacement64() > 0x80
        {
            return Err("indexed stack access obscures marker".into());
        }
        let guard = if l.addr < reset {
            Some(Register::RSI)
        } else if (first < l.addr && l.addr < clear[5].addr)
            || (last[0].addr < l.addr && l.addr < last[3].addr)
        {
            Some(Register::R15)
        } else {
            None
        };
        if let Some(reg) = guard
            && info
                .info(&ins)
                .used_registers()
                .iter()
                .any(|r| r.register().full_register() == reg)
        {
            return Err(format!("unproved comparison register use: {}", l.text));
        }
        let off = ins.memory_displacement64() as i64;
        if base != Register::RBP
            || off > 0x1d40
            || off + ins.memory_size().size().max(1) as i64 <= 0x1d40
        {
            continue;
        }
        if l.addr == first || l.addr == last[0].addr {
            continue;
        }
        if l.text == "cmp [rbp+1D40h],al" && lines[i - 1].text == "mov al,[rbp+1D38h]"
            || l.text == "cmp [rbp+1D40h],bl" && lines[i + 1].text.starts_with("jne ")
        {
            verified.push(l.addr);
        } else {
            return Err(format!("unexpected marker use: {}", l.text));
        }
    }
    let mut native = Vec::new();
    for i in 0..6 {
        let desc = table + i * 0x40;
        let ptr = image
            .read_usize(desc + 0x30)
            .ok_or("missing native page slice")?;
        let n = image
            .read_usize(desc + 0x38)
            .ok_or("missing page slice length")?;
        native.extend_from_slice(image.read(ptr, n).ok_or("native pages unmapped")?);
    }
    let marker = (0..=u8::MAX)
        .find(|n| n & 0x1c != 4 && !native.contains(n))
        .ok_or("no marker outside native pages")?;
    verified.sort_unstable();
    Ok(NativeComparison {
        call: start[3].addr,
        result_store: start[16].addr,
        stack_offset: 0x1d40,
        comparisons: verified
            .try_into()
            .map_err(|_| "selection predicate count changed")?,
        xor_read: None,
        possible_overwrite: None,
        definite_overwrite: reuse,
        marker,
        virtual_selection_mode: 2,
    })
}

pub(super) fn locate(
    image: &ReferenceScan<'_, '_>,
    render: usize,
    group_table: usize,
    source_location: usize,
    page_offset: usize,
    lines: &[Line],
) -> Result<Sidebar, String> {
    let h = block(
        lines,
        &[
            "lea rax",
            "add rsi,rax",
            "mov byte ptr [rbp+1D89h],1",
            "mov rcx,rbx",
            "mov rdx,rsi",
            "call",
        ],
        "group header",
    )?;
    if h[0].target != Some(group_table) {
        return Err("group header table changed".into());
    }
    let header = target(&h[5])?;
    let grow = grow_one(image, lines, header)?;
    let Services {
        construct,
        frame,
        publication,
        vec_drop,
    } = services(image, render, lines, page_offset)?;
    let owned = item_ownership(image, vec_drop)?;
    let r = row(
        image,
        lines,
        header,
        &owned,
        publication.convert_item,
        page_offset,
    )?;
    let native_comparison = comparison(image, lines, group_table, page_offset)?;
    let normalize = lines
        .iter()
        .find(|l| l.addr == native_comparison.call)
        .ok_or("normalizer call missing")?;
    let geometry = geometry(image, lines, &publication, normalize)?;
    let render_abi = render_abi(image, render, r.navigation, &publication)?;
    Ok(Sidebar {
        render,
        source_location,
        group_table,
        header_call: h[5].addr,
        header,
        row_call: r.call,
        row: r.constructor,
        push: 0,
        grow: Some(grow),
        item_size: 0xa8,
        item_drop: owned.item,
        vec_drop,
        compound_child_offset: 0x50,
        callback_vtable: r.vtable,
        callback: r.callback,
        callback_bytes: 0x60,
        callback_page_offset: 0x58,
        callback_weak_entity_offset: 0x38,
        row_navigation: r.navigation,
        page_setter: r.setter,
        page_offset,
        page_setter_store: r.store,
        construct,
        frame,
        publication,
        geometry,
        native_comparison,
        ordinary_row: r.ordinary,
        header_divider: r.structure,
        render_abi,
        selection_index_offset: 8,
        selection_page_offset: 16,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed wrapped-service fixture"]
    fn wrapped_sidebar_rejects_mixed_row_and_service_abis() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit sidebar fixture");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::PeFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(&file.image);
        // Fixture input from the independently verified official section. No
        // host code, allocations or writes to the original image are involved.
        let s = locate_scanned(&scan, 0x3e8).unwrap();
        assert_eq!(s.push, 0);
        assert!(s.grow.is_some());
        assert_eq!(s.ordinary_row.template[0xa4], 2);
        assert_eq!(s.ordinary_row.template[0x38], 0xff);
        assert_eq!(s.construct.dispatch_pointer, s.frame.dispatch_pointer);
        assert_eq!(
            (s.construct.method_offset, s.frame.method_offset),
            (0x118, 0x130)
        );
        let mut ctor = entry(&scan, s.row).unwrap();
        assert_eq!(row_constructor(&ctor).unwrap(), s.callback_vtable);
        for (from, to) in [
            ("mov byte ptr [rbx+0A4h],2", "mov byte ptr [rbx+0A4h],0"),
            ("mov ecx,0Ch", "mov ecx,0Bh"),
            ("mov r12,[rbp+0F0h]", "mov r12,[rbp+0E8h]"),
        ] {
            let i = ctor.iter().position(|l| l.text == from).unwrap();
            ctor[i].text = to.to_owned();
            assert!(row_constructor(&ctor).is_err(), "{from}");
            ctor[i].text = from.to_owned();
        }
        let mut render = entry(&scan, s.render).unwrap();
        let header = render.iter().position(|l| l.addr == s.header_call).unwrap();
        let original = render[header + 3].text.clone();
        assert_eq!(original, "cmp rsi,[rbp+1D20h]");
        render[header + 3].text = "cmp rsi,[rbp+1D28h]".to_owned();
        assert!(grow_one(&scan, &render, s.header).is_err());
        render[header + 3].text = original;
        let slot = render
            .iter_mut()
            .find(|l| l.text == "mov [rsp+38h],rbx" && l.addr > s.geometry.selected_index_store)
            .unwrap();
        slot.text = "mov [rsp+38h],r15".to_owned();
        assert!(services(&scan, s.render, &render, s.page_offset).is_err());
    }
}

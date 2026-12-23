//! Optional immutable local Layers ownership/membership metadata. Never reads a live process.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Metadata {
    pub window_root: usize,
    pub root_type: [u64; 2],
    pub root_children_pointer: usize,
    pub root_children_length: usize,
    pub root_child_stride: usize,
    pub layers_type: [u64; 2],
    pub modal_body_type: [u64; 2],
    pub records_capacity: usize,
    pub records_pointer: usize,
    pub records_length: usize,
    pub record_stride: usize,
    pub body_entity: usize,
    pub closing: usize,
    pub clone: usize,
    pub app_map: usize,
    pub map_lookup: usize,
    pub type_method: usize,
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b.checked_sub(a)? <= limit).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn has(c: &[Line], t: &str) -> bool {
    c.iter().any(|l| l.text == t)
}
fn calls(c: &[Line]) -> Vec<usize> {
    c.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
        .collect()
}
fn num(t: &str, p: &str, z: &str) -> Option<usize> {
    let t = t.strip_prefix(p)?.strip_suffix(z)?;
    if let Some(h) = t.strip_suffix('h') {
        usize::from_str_radix(h, 16).ok()
    } else {
        t.parse().ok()
    }
}
fn id(s: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    Some([s.read_usize(at)? as u64, s.read_usize(at + 8)? as u64])
}
fn types(s: &ReferenceScan<'_, '_>, c: &[Line]) -> Vec<[u64; 2]> {
    c.iter()
        .filter(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .filter_map(|l| id(s, l.target?))
        .collect()
}
fn named(s: &ReferenceScan<'_, '_>, name: &[u8]) -> BTreeSet<usize> {
    s.find_bytes(name)
        .into_iter()
        .flat_map(|a| s.code_refs(a..a + name.len()))
        .map(|r| r.function)
        .collect()
}
fn one<T: Ord>(v: impl IntoIterator<Item = T>, what: &str) -> Result<T, String> {
    let mut v = v.into_iter().collect::<BTreeSet<_>>();
    if v.len() != 1 {
        return Err(format!("Local Layers {what}: {} proven paths", v.len()));
    }
    Ok(v.pop_first().unwrap())
}
fn owning_clone(s: &ReferenceScan<'_, '_>, at: usize) -> bool {
    body(s, at, 1024).is_some_and(|c| {
        [
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov rbx,[rdx+8]",
            "mov eax,[rdi+4]",
            "mov edx,[rdi]",
            "cmp [rcx+rax+8],edx",
            "lock xadd [rcx],rax",
            "lock inc qword ptr [rbx+8]",
            "movlps [rsi],xmm0",
            "movups [rsi+10h],xmm0",
            "mov [rsi+8],rbx",
        ]
        .iter()
        .all(|t| has(&c, t))
    })
}
/// The independently supplied shared Entity destructor must pair native slot/owner drops.
pub(crate) fn drop_pair(s: &ReferenceScan<'_, '_>, strong_drop: usize) -> Option<(usize, usize)> {
    let c = x86::disasm(s.read(strong_drop, 64)?, strong_drop, 24);
    let tail = c.iter().position(|l| l.text.starts_with("jmp "))?;
    let c = &c[..=tail];
    if !has(c, "mov [rbp-10h],rcx")
        || !has(c, "mov rcx,[rbp-10h]")
        || !has(c, "add rcx,8")
        || calls(c).len() != 1
    {
        return None;
    }
    Some((calls(c)[0], c.last()?.target?))
}
#[derive(Clone, Copy)]
struct Logical {
    layers: [u64; 2],
    modal_body: [u64; 2],
    pointer: usize,
    length: usize,
    stride: usize,
    body_entity: usize,
    closing: usize,
    clone: usize,
    map: usize,
    app_map: usize,
    method: usize,
}
fn logical_reader(s: &ReferenceScan<'_, '_>, at: usize, drops: (usize, usize)) -> Option<Logical> {
    let c = body(s, at, 1024)?;
    let [layers, modal_body] = types(s, &c).try_into().ok()?;
    if !calls(&c).contains(&drops.0)
        || !calls(&c).contains(&drops.1)
        || !has(&c, "mov rbx,rax")
        || !has(&c, "mov rdi,rax")
        || !has(&c, "movups [rsi+10h],xmm1")
        || !has(&c, "movups [rsi],xmm0")
    {
        return None;
    }
    let (length, pointer, stride) = c.windows(5).find_map(|w| {
        let length = num(&w[0].text, "mov rax,[rbx+", "]")?;
        let pointer = num(&w[3].text, "mov r15,[rbx+", "]")?;
        let stride = num(&w[4].text, "imul r14,rax,", "")?;
        (w[1].text == "test rax,rax"
            && w[2].text.starts_with("je ")
            && pointer.checked_add(8) == Some(length))
        .then_some((length, pointer, stride))
    })?;
    if !(64..4096).contains(&stride)
        || stride % 8 != 0
        || !has(
            &c,
            &format!("add r14,0{:X}h", 0u64.wrapping_sub(stride as u64)),
        )
    {
        return None;
    }
    let closing_back = c
        .iter()
        .find_map(|l| num(&l.text, "cmp byte ptr [r14-", "],1"))?;
    let body_back = c.windows(4).find_map(|w| {
        let n = num(&w[0].text, "mov edx,[r14-", "]")?;
        (w[1].text == "test edx,edx"
            && w[2].text.starts_with("je ")
            && num(&w[3].text, "mov r8d,[r14-", "]")?.checked_add(4) == Some(n))
        .then_some(n)
    })?;
    let clone = c.windows(3).find_map(|w| {
        (w[0].text.starts_with("lea rcx,[rbp-")
            && w[1].text == "mov rdx,rdi"
            && w[2].text.starts_with("call ")
            && owning_clone(s, w[2].target?))
        .then_some(w[2].target?)
    })?;
    let maps = c
        .windows(2)
        .filter_map(|w| {
            (w[0].text == "mov rcx,rdi" && w[1].text.starts_with("call ")).then_some(w[1].target?)
        })
        .collect::<BTreeSet<_>>();
    let map = one(maps, "logical reader map").ok()?;
    let app_map = c.iter().find_map(|l| num(&l.text, "add rdi,", ""))?;
    let methods = c.iter().filter_map(|l| num(&l.text, "mov rax,[rdx+", "]"));
    Some(Logical {
        layers,
        modal_body,
        pointer,
        length,
        stride,
        body_entity: stride.checked_sub(body_back)?,
        closing: stride.checked_sub(closing_back)?,
        clone,
        map,
        app_map,
        method: one(methods, "actual type method").ok()?,
    })
}
fn allocated_body(s: &ReferenceScan<'_, '_>, kind: [u64; 2]) -> bool {
    let name = b"mana_gpui::components::layers::ModalBody";
    let bytes = kind
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect::<Vec<_>>();
    s.find_bytes(&bytes).into_iter().any(|a| {
        s.read(a + 16, name.len()) == Some(name)
            && s.code_refs(a..a + 1).into_iter().any(|r| {
                body(s, r.function, 256).is_some_and(|c| {
                    [
                        "mov [rsi],ebx",
                        "mov [rsi+4],r14d",
                        "mov [rsi+8],rax",
                        "movups [rsi+10h],xmm0",
                    ]
                    .iter()
                    .all(|t| has(&c, t))
                        && c.iter()
                            .any(|l| l.text.starts_with("movups xmm0,[") && l.target == Some(a))
                })
            })
    })
}
fn publication(s: &ReferenceScan<'_, '_>, logical: Logical) -> Option<usize> {
    let bytes = logical
        .layers
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect::<Vec<_>>();
    let callbacks = s
        .find_bytes(&bytes)
        .into_iter()
        .flat_map(|a| s.code_refs(a..a + 1))
        .map(|r| r.function)
        .collect::<BTreeSet<_>>();
    let mut capacities = Vec::new();
    for callback in callbacks {
        let Some(cb) = body(s, callback, 1024) else {
            continue;
        };
        if types(s, &cb) != [logical.layers] || !has(&cb, "mov rdi,rdx") {
            continue;
        }
        for (index, line) in cb
            .iter()
            .enumerate()
            .filter(|(_, l)| l.text.starts_with("call "))
        {
            if !cb[index.saturating_sub(3)..index]
                .iter()
                .any(|l| l.text == "mov rdx,rdi")
            {
                continue;
            }
            let Some(c) = line.target.and_then(|at| body(s, at, 4096)) else {
                continue;
            };
            if !has(&c, "mov r14,rdx")
                || !has(&c, &format!("mov rcx,[r14+{:X}h]", logical.pointer))
                || !has(
                    &c,
                    &format!("imul rsi,[r14+{:X}h],{:X}h", logical.length, logical.stride),
                )
            {
                continue;
            }
            let moved = c.windows(7).any(|w| {
                w[0].text == format!("imul rcx,r12,{:X}h", logical.stride)
                    && w[1].text == format!("add rcx,[r14+{:X}h]", logical.pointer)
                    && w[2].text.starts_with("lea rdx,[rbp-")
                    && w[3].text == format!("mov r8d,{:X}h", logical.stride)
                    && w[4].text.starts_with("call ")
                    && w[5].text == "inc r12"
                    && w[6].text == format!("mov [r14+{:X}h],r12", logical.length)
            });
            if !moved {
                continue;
            }
            let bases = c.windows(3).filter_map(|w| {
                let base = num(&w[0].text, "lea rdx,[rbp+", "]")?;
                (w[1].text == format!("mov r8d,{:X}h", logical.stride)
                    && w[2].text.starts_with("call "))
                .then_some(base)
            });
            let Ok(base) = one(bases, "published record buffer") else {
                continue;
            };
            if !has(
                &c,
                &format!("mov byte ptr [rbp+{:X}h],0", base + logical.closing),
            ) || !c.windows(5).any(|w| {
                w[0].text.starts_with("mov rsi,[rbp+")
                    && w[1].text == "movups xmm0,[rsi]"
                    && w[2].text == "movups xmm1,[rsi+10h]"
                    && w[3].text == format!("movups [rbp+{:X}h],xmm0", base + logical.body_entity)
                    && w[4].text
                        == format!("movups [rbp+{:X}h],xmm1", base + logical.body_entity + 16)
            }) {
                continue;
            }
            for cap in c.iter().filter_map(|l| num(&l.text, "lea r15,[r14+", "]")) {
                if cap.checked_add(8) == Some(logical.pointer) && has(&c, "cmp r12,[rsi]") {
                    capacities.push(cap);
                }
            }
        }
    }
    one(capacities, "publication/read agreement").ok()
}
fn root_children(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    l: Logical,
    drops: (usize, usize),
) -> Option<(usize, usize, usize)> {
    let c = body(s, at, 512)?;
    if !has(&c, "mov rsi,rcx")
        || !c.windows(3).any(|w| {
            w[0].text == "mov rcx,rbx"
                && w[1].text == "mov rdx,rdi"
                && w[2].text.starts_with("call ")
                && w[2].target == Some(l.clone)
        })
        || !calls(&c).contains(&drops.0)
        || !calls(&c).contains(&drops.1)
        || !has(&c, "pcmpeqb xmm0,xmm6")
        || !has(&c, "cmp eax,0FFFFh")
        || !has(&c, "cmp dword ptr [rsi],0")
        || !has(&c, "movups [rsi+10h],xmm1")
        || !c.iter().any(|r| {
            r.text.starts_with("movdqa xmm6,[") && r.target.and_then(|a| id(s, a)) == Some(l.layers)
        })
    {
        return None;
    }
    let length = c.iter().find_map(|r| num(&r.text, "mov rax,[rdx+", "]"))?;
    let pointer = c.iter().find_map(|r| num(&r.text, "mov rdi,[rdx+", "]"))?;
    let stride = c.iter().find_map(|r| num(&r.text, "imul r15,rax,", ""))?;
    if pointer.checked_add(8) != Some(length)
        || !(32..512).contains(&stride)
        || stride % 8 != 0
        || !has(&c, &format!("add rdi,{stride:X}h"))
        || !has(
            &c,
            &format!("add r15,0{:X}h", 0u64.wrapping_sub(stride as u64)),
        )
    {
        return None;
    }
    Some((pointer, length, stride))
}
/// Optional local metadata only. `strong_drop` is the existing validated shared Entity drop.
/// A caller must require a unique currently typed Layers child; the native finder selects first.
pub fn locate(s: &ReferenceScan<'_, '_>, strong_drop: usize) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 {
        return Err("Local Layers needs Win64 ABI".into());
    }
    let drops = drop_pair(s, strong_drop).ok_or("Local Layers Entity drop ABI changed")?;
    let logical = named(s, b"mana_gpui::components::layers::ModalBody")
        .into_iter()
        .filter_map(|at| logical_reader(s, at, drops))
        .collect::<Vec<_>>();
    let mut found = Vec::new();
    for l in logical {
        if !allocated_body(s, l.modal_body)
            || l.body_entity % 8 != 0
            || l.body_entity + 32 > l.stride
            || l.closing >= l.stride
        {
            continue;
        }
        let Some(capacity) = publication(s, l) else {
            continue;
        };
        for at in named(s, b"gpui_base::root::Root") {
            let Some(c) = body(s, at, 1024) else { continue };
            let Some(root) = c
                .iter()
                .find_map(|r| num(&r.text, "cmp dword ptr [rdx+", "],0"))
            else {
                continue;
            };
            let ids = types(s, &c);
            let [root_type, actual_root_type] = ids.as_slice() else {
                continue;
            };
            if root_type != actual_root_type
                || !has(&c, "mov rsi,rcx")
                || !has(&c, "mov rdi,r8")
                || !has(&c, &format!("add rdx,{root:X}h"))
                || calls(&c).first() != Some(&l.clone)
                || !calls(&c).contains(&l.map)
                || !calls(&c).contains(&drops.0)
                || !calls(&c).contains(&drops.1)
                || !has(&c, &format!("add rdi,{:X}h", l.app_map))
                || !has(&c, &format!("mov rax,[rdx+{:X}h]", l.method))
            {
                continue;
            }
            for w in c.windows(3) {
                if w[0].text != "mov rcx,rsi"
                    || w[1].text != "mov rdx,rdi"
                    || !w[2].text.starts_with("call ")
                {
                    continue;
                }
                let Some((pointer, length, stride)) =
                    w[2].target.and_then(|a| root_children(s, a, l, drops))
                else {
                    continue;
                };
                found.push(Metadata {
                    window_root: root,
                    root_type: *root_type,
                    root_children_pointer: pointer,
                    root_children_length: length,
                    root_child_stride: stride,
                    layers_type: l.layers,
                    modal_body_type: l.modal_body,
                    records_capacity: capacity,
                    records_pointer: l.pointer,
                    records_length: l.length,
                    record_stride: l.stride,
                    body_entity: l.body_entity,
                    closing: l.closing,
                    clone: l.clone,
                    app_map: l.app_map,
                    map_lookup: l.map,
                    type_method: l.method,
                });
            }
        }
    }
    one(found, "current Root/logical membership chain")
}

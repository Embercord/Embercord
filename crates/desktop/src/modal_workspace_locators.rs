//! Optional immutable current-Workspace layer routing metadata. No runtime read or activation.
use crate::{modal_layers_locators, reference_scan::ReferenceScan};
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Metadata {
    pub default_layers: usize,
    pub destinations_pointer: usize,
    pub destinations_length: usize,
    pub destination_stride: usize,
    pub destination_owner: usize,
    pub pending_capacity: usize,
    pub pending_pointer: usize,
    pub pending_length: usize,
    pub pending_stride: usize,
    /// Original pending dialog/view AnyView56, not an allocated ModalBody.
    pub pending_view: usize,
    pub weak_clone: usize,
    pub weak_upgrade: usize,
}
fn body(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b.checked_sub(a)? <= limit).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn head(s: &ReferenceScan<'_, '_>, at: usize) -> Option<Vec<Line>> {
    let mut c = x86::disasm(s.read(at, 96)?, at, 32);
    let end = c.iter().position(|l| l.text == "ret")?;
    c.truncate(end + 1);
    Some(c)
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
fn hex(n: usize) -> String {
    let digits = format!("{n:X}");
    if digits.as_bytes()[0].is_ascii_alphabetic() {
        format!("0{digits}h")
    } else {
        format!("{digits}h")
    }
}
fn types(s: &ReferenceScan<'_, '_>, c: &[Line]) -> Vec<[u64; 2]> {
    c.iter()
        .filter(|l| l.text.starts_with("pcmpeqb xmm0,["))
        .filter_map(|l| {
            let a = l.target?;
            Some([s.read_usize(a)? as u64, s.read_usize(a + 8)? as u64])
        })
        .collect()
}
fn refs(s: &ReferenceScan<'_, '_>, at: usize) -> BTreeSet<usize> {
    s.code_refs(at..at + 1)
        .into_iter()
        .map(|r| r.function)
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
        return Err(format!("Workspace Layers {what}: {} proven paths", v.len()));
    }
    Ok(v.pop_first().unwrap())
}
fn weak_clone(s: &ReferenceScan<'_, '_>, at: usize) -> bool {
    head(s, at).is_some_and(|c| {
        [
            "mov eax,[rdx]",
            "mov r8d,[rdx+4]",
            "mov r9,[rdx+8]",
            "cmp r9,0FFFFFFFFFFFFFFFFh",
            "lock inc qword ptr [r9+8]",
            "movups xmm0,[rdx+10h]",
            "movups [rcx+10h],xmm0",
            "mov [rcx],eax",
            "mov [rcx+4],r8d",
            "mov [rcx+8],r9",
            "mov rax,rcx",
            "ret",
        ]
        .iter()
        .all(|t| has(&c, t))
    })
}
fn optional_clone(s: &ReferenceScan<'_, '_>, at: usize, cloned: usize) -> bool {
    head(s, at).is_some_and(|c| {
        has(&c, "test rdx,rdx")
            && has(&c, "mov eax,[rdx]")
            && has(&c, "lock inc qword ptr [r9+8]")
            && has(&c, "and dword ptr [rcx],0")
            && has(&c, "movups [rcx+10h],xmm0")
            && weak_clone(s, cloned)
    })
}
fn layer_predicate(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    l: &modal_layers_locators::Metadata,
) -> Option<usize> {
    let c = body(s, at, 512)?;
    if types(s, &c) != [l.layers_type]
        || !has(&c, "mov rsi,r9")
        || !has(&c, &format!("add rsi,{:X}h", l.app_map))
        || !calls(&c).contains(&l.map_lookup)
        || !has(&c, &format!("mov rax,[rdx+{:X}h]", l.type_method))
        || !has(&c, &format!("mov rax,[rsi+{:X}h]", l.records_length))
        || !has(&c, &format!("mov rdi,[rsi+{:X}h]", l.records_pointer))
        || !has(&c, &format!("imul rbx,rax,{:X}h", l.record_stride))
        || !has(&c, &format!("cmp byte ptr [rdi+{:X}h],1", l.closing))
        || !has(&c, "mov sil,1")
        || !has(&c, "xor esi,esi")
    {
        return None;
    }
    // Native weak upgrade is followed by a nonzero key test before the agreeing native map read.
    let upgrade = *calls(&c).first()?;
    let index = c
        .iter()
        .position(|line| line.target == Some(upgrade) && line.text.starts_with("call "))?;
    let next = c.get(index + 1..index + 4)?;
    (next[0].text.starts_with("mov edx,[rbp-")
        && next[1].text == "test edx,edx"
        && next[2].text.starts_with("je "))
    .then_some(upgrade)
}
#[derive(Clone, Copy)]
struct Routing {
    at: usize,
    default: usize,
    pointer: usize,
    length: usize,
    stride: usize,
    owner: usize,
    clone: usize,
    upgrade: usize,
}
fn routing(s: &ReferenceScan<'_, '_>, predicate: usize, upgrade: usize) -> Vec<Routing> {
    let mut found = Vec::new();
    for iter in refs(s, predicate) {
        let Some(c) = body(s, iter, 256) else {
            continue;
        };
        let stride = c.iter().find_map(|l| num(&l.text, "lea r13,[rcx+", "]"));
        let Some(stride) = stride.filter(|v| (32..1024).contains(v) && v % 8 == 0) else {
            continue;
        };
        let owner = c.windows(5).find_map(|w| {
            let owner = num(&w[0].text, "add rcx,", "")?;
            (w[1].text == "mov rdx,rbx"
                && w[2].text == "mov r8,r14"
                && w[3].text == "mov r9,r15"
                && w[4].target == Some(predicate)
                && w[4].text.starts_with("call "))
            .then_some(owner)
        });
        let Some(owner) = owner.filter(|o| o + 32 <= stride) else {
            continue;
        };
        if !has(&c, "mov [rdi],r13")
            || !has(
                &c,
                &format!("add r13,0{:X}h", 0u64.wrapping_sub((stride - owner) as u64)),
            )
        {
            continue;
        }
        for selector in refs(s, iter) {
            let Some(c) = body(s, selector, 256) else {
                continue;
            };
            let default = c.iter().find_map(|l| num(&l.text, "lea r10,[rdx+", "]"));
            let pointer = c.iter().find_map(|l| num(&l.text, "mov rdx,[rdx+", "]"));
            let length = c.iter().find_map(|l| {
                let suffix = format!("],{stride:X}h");
                num(&l.text, "imul r10,[rdx+", &suffix)
            });
            let (Some(default), Some(pointer), Some(length)) = (default, pointer, length) else {
                continue;
            };
            if pointer.checked_add(8) != Some(length)
                || !has(&c, "mov rsi,rcx")
                || !has(&c, &format!("cmp dword ptr [rdx+{default:X}h],0"))
                || !has(&c, "cmovne rcx,r10")
                || !has(&c, "mov rcx,rdi")
            {
                continue;
            }
            let clone = c.windows(3).find_map(|w| {
                if w[0].text != "mov rcx,rsi"
                    || w[1].text != "mov rdx,rbx"
                    || !w[2].text.starts_with("call ")
                {
                    return None;
                }
                let clone = w[2].target?;
                let cc = head(s, clone)?;
                let required = [
                    "test rdx,rdx",
                    "mov eax,[rdx]",
                    "mov r8d,[rdx+4]",
                    "mov r9,[rdx+8]",
                    "lock inc qword ptr [r9+8]",
                    "movups [rcx+10h],xmm0",
                    "and dword ptr [rcx],0",
                ];
                required.iter().all(|t| has(&cc, t)).then_some(clone)
            });
            let Some(clone) = clone else { continue };
            // The fallback predicate adapter must forward the unmodified weak owner and label/App.
            let adapter = calls(&c).into_iter().any(|a| {
                let Some(bytes) = s.read(a, 22) else {
                    return false;
                };
                let a = x86::disasm(bytes, a, 7);
                a.len() == 6
                    && a[0].text == "mov rax,[rcx]"
                    && a[1].text == "mov rcx,[rdx]"
                    && a[2].text == "mov rdx,[rax]"
                    && a[3].text == "mov r8,[rax+8]"
                    && a[4].text == "mov r9,[rax+10h]"
                    && a[5].text.starts_with("jmp ")
                    && a[5].target == Some(predicate)
            });
            if adapter {
                found.push(Routing {
                    at: selector,
                    default,
                    pointer,
                    length,
                    stride,
                    owner,
                    clone,
                    upgrade,
                });
            }
        }
    }
    found
}
fn logical_body_reader(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    l: &modal_layers_locators::Metadata,
) -> bool {
    body(s, at, 1024).is_some_and(|c| {
        types(s, &c) == [l.layers_type, l.modal_body_type]
            && calls(&c).contains(&l.clone)
            && calls(&c).contains(&l.map_lookup)
            && has(&c, &format!("mov r15,[rbx+{:X}h]", l.records_pointer))
            && has(&c, &format!("mov rax,[rbx+{:X}h]", l.records_length))
            && has(&c, &format!("imul r14,rax,{:X}h", l.record_stride))
            && has(
                &c,
                &format!("mov edx,[r14-{}]", hex(l.record_stride - l.body_entity)),
            )
    })
}
#[derive(Clone, Copy)]
struct Pending {
    pointer: usize,
    length: usize,
    stride: usize,
    view: usize,
}
fn pending_reader(s: &ReferenceScan<'_, '_>, r: Routing, logical: usize) -> Vec<Pending> {
    refs(s, logical)
        .into_iter()
        .filter_map(|at| {
            let c = body(s, at, 512)?;
            if !calls(&c).contains(&r.at) || !has(&c, "mov rsi,rcx") || !has(&c, "mov rdx,rsi") {
                return None;
            }
            let pointer = c.iter().find_map(|l| num(&l.text, "mov rbx,[rsi+", "]"))?;
            let (length, stride) = c.iter().find_map(|l| {
                let rest = l.text.strip_prefix("imul r14,[rsi+")?;
                let (offset, stride) = rest.split_once("],")?;
                Some((num(offset, "", "")?, num(stride, "", "")?))
            })?;
            let view = c.windows(2).find_map(|w| {
                let view = num(&w[0].text, "mov esi,[rbx+r14+", "]")?;
                (num(&w[1].text, "mov edi,[rbx+r14+", "]")? == view.checked_add(4)?).then_some(view)
            })?;
            if pointer.checked_add(8) != Some(length)
                || !(64..1024).contains(&stride)
                || view + 56 > stride
                || !has(
                    &c,
                    &format!("mov r15,0{:X}h", 0u64.wrapping_sub(stride as u64)),
                )
            {
                return None;
            }
            Some(Pending {
                pointer,
                length,
                stride,
                view,
            })
        })
        .collect()
}
fn queue_push(s: &ReferenceScan<'_, '_>, at: usize, p: Pending) -> Option<usize> {
    let c = body(s, at, 256)?;
    let length = c.iter().find_map(|l| num(&l.text, "mov r14,[rcx+", "]"))?;
    let pointer = c.iter().find_map(|l| num(&l.text, "add rdi,[rbx+", "]"))?;
    if !has(&c, "mov rbx,rcx")
        || !has(&c, "cmp r14,[rcx]")
        || !has(&c, &format!("imul rdi,r14,{}", hex(p.stride)))
        || !has(&c, &format!("mov ecx,{}", hex(p.stride)))
        || !has(&c, "rep movsb [rdi],[rsi]")
        || !has(&c, "inc r14")
        || !has(&c, &format!("mov [rbx+{length:X}h],r14"))
        || pointer.checked_add(8) != Some(length)
        || p.pointer.checked_add(length - pointer) != Some(p.length)
    {
        return None;
    }
    p.pointer.checked_sub(pointer)
}
fn allocates_body(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    l: &modal_layers_locators::Metadata,
) -> bool {
    body(s, at, 256).is_some_and(|c| {
        has(&c, "mov [rsi],ebx")
            && has(&c, "mov [rsi+4],r14d")
            && has(&c, "mov [rsi+8],rax")
            && c.iter().any(|line| {
                line.text.starts_with("movups xmm0,[")
                    && line.target.is_some_and(|a| {
                        s.read_usize(a) == Some(l.modal_body_type[0] as usize)
                            && s.read_usize(a + 8) == Some(l.modal_body_type[1] as usize)
                    })
            })
    })
}
fn body_constructor(
    s: &ReferenceScan<'_, '_>,
    at: usize,
    l: &modal_layers_locators::Metadata,
) -> bool {
    body(s, at, 4096).is_some_and(|c| {
        calls(&c).into_iter().any(|a| allocates_body(s, a, l))
            && calls(&c).into_iter().any(|a| {
                body(s, a, 4096).is_some_and(|c| {
                    types(s, &c).contains(&l.layers_type)
                        && c.iter().any(|line| {
                            line.text.starts_with("lea r8,[")
                                && line.target.is_some_and(|p| {
                                    s.read(p, b"mana_gpui::components::layers::Layers".len())
                                        == Some(b"mana_gpui::components::layers::Layers")
                                })
                        })
                })
            })
    })
}
fn writer(
    s: &ReferenceScan<'_, '_>,
    r: Routing,
    p: Pending,
    l: &modal_layers_locators::Metadata,
) -> Vec<Metadata> {
    // Search only the dynamically derived pending descriptor address in native Workspace code.
    let Some(base) = p.pointer.checked_sub(8) else {
        return Vec::new();
    };
    let mut pattern = vec![0x49, 0x8d, 0x86];
    let Ok(offset) = u32::try_from(base) else {
        return Vec::new();
    };
    pattern.extend(offset.to_le_bytes());
    let functions = s
        .find_bytes(&pattern)
        .into_iter()
        .filter_map(|at| s.function_bounds(at).map(|v| v.0))
        .collect::<BTreeSet<_>>();
    let mut found = Vec::new();
    for at in functions {
        let Some(c) = body(s, at, 4096) else { continue };
        if !has(&c, "mov r14,rcx")
            || !has(&c, &format!("lea rax,[r14+{base:X}h]"))
            || !has(&c, &format!("lea rdx,[r14+{:X}h]", r.default))
            || !calls(&c).into_iter().any(|a| body_constructor(s, a, l))
        {
            continue;
        }
        let incoming = c
            .iter()
            .take(30)
            .find_map(|line| num(&line.text, "mov [rbp+", "],r8"));
        let Some(incoming) = incoming else { continue };
        let copied = c.windows(9).any(|w| {
            w[0].text == format!("mov r8,[rbp+{incoming:X}h]")
                && w[1].text == "mov rcx,[r8+30h]"
                && w[2].text == format!("mov [rdx+{}],rcx", hex(p.view + 48))
                && w[3].text == "movups xmm0,[r8]"
                && w[4].text == "movups xmm1,[r8+10h]"
                && w[5].text == "movups xmm2,[r8+20h]"
                && w[6].text == format!("movups [rdx+{}],xmm2", hex(p.view + 32))
                && w[7].text == format!("movups [rdx+{}],xmm1", hex(p.view + 16))
                && w[8].text == format!("movups [rdx+{}],xmm0", hex(p.view))
        });
        if !copied {
            continue;
        }
        let queue = c.windows(2).find_map(|w| {
            (w[0].text == "mov rcx,rax" && w[1].text.starts_with("call "))
                .then(|| queue_push(s, w[1].target?, p))
                .flatten()
        });
        if queue != Some(base) {
            continue;
        }
        // A separate destination selector reads the same Workspace collection; open clones +owner.
        let destination = calls(&c).into_iter().any(|a| {
            body(s, a, 256).is_some_and(|cc| {
                has(&cc, &format!("mov rdx,[rcx+{:X}h]", r.pointer))
                    && has(
                        &cc,
                        &format!("imul rbx,[rcx+{:X}h],{:X}h", r.length, r.stride),
                    )
            })
        });
        if !destination || !has(&c, &format!("add rax,{:X}h", r.owner)) {
            continue;
        }
        let clones = calls(&c)
            .into_iter()
            .filter_map(|a| body(s, a, 64))
            .filter_map(|cc| {
                if !has(&cc, "cmp dword ptr [rdx],0") || !has(&cc, "and dword ptr [rsi],0") {
                    return None;
                }
                calls(&cc).into_iter().find(|&a| weak_clone(s, a))
            })
            .collect::<BTreeSet<_>>();
        let Ok(clone) = one(clones, "fallback weak clone") else {
            continue;
        };
        if !optional_clone(s, r.clone, clone) || !calls(&c).contains(&clone) {
            continue;
        }
        found.push(Metadata {
            default_layers: r.default,
            destinations_pointer: r.pointer,
            destinations_length: r.length,
            destination_stride: r.stride,
            destination_owner: r.owner,
            pending_capacity: base,
            pending_pointer: p.pointer,
            pending_length: p.length,
            pending_stride: p.stride,
            pending_view: p.view,
            weak_clone: clone,
            weak_upgrade: r.upgrade,
        });
    }
    found
}
/// Caller later leases the authoritative current Workspace, not a render-history pointer.
/// Nonzero pending is unsupported; zero describes this local queue only.
pub fn locate(
    s: &ReferenceScan<'_, '_>,
    layers: &modal_layers_locators::Metadata,
) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 {
        return Err("Workspace Layers needs Win64 ABI".into());
    }
    let functions = named(s, b"mana_gpui::components::layers::Layers");
    let logical = named(s, b"mana_gpui::components::layers::ModalBody")
        .into_iter()
        .filter(|&a| logical_body_reader(s, a, layers))
        .collect::<Vec<_>>();
    let mut found = Vec::new();
    for predicate in functions {
        let Some(upgrade) = layer_predicate(s, predicate, layers) else {
            continue;
        };
        for r in routing(s, predicate, upgrade) {
            for logical in &logical {
                for p in pending_reader(s, r, *logical) {
                    found.extend(writer(s, r, p, layers));
                }
            }
        }
    }
    one(found, "default/destination/pending chain")
}

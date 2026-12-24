//! File-only discovery of the official Workspace's narrow mode-zero channel query.
//! This does not publish a service, call native code or claim Place/Page/Favorites parity.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    pattern::Pattern,
    x86::{self, Line},
};
use std::collections::BTreeSet;

#[path = "selected_channel_official_locators/current.rs"]
mod current;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub query: usize,
    pub checked_model_getter: usize,
    pub workspace_model_data: usize,
    pub workspace_model_vtable: usize,
    pub model_vtable: usize,
    pub model_bytes: usize,
    pub model_alignment: usize,
    pub model_constructor: usize,
    pub model_any: usize,
    pub model_any_vtable: usize,
    pub model_type_leaf: usize,
    pub model_type: [u64; 2],
    pub model_tag: usize,
    pub model_channel: usize,
    pub service_table: usize,
    pub service_bytes: usize,
    pub query_slot: usize,
    pub service_register: usize,
    pub service_copy: usize,
    pub service_vtable: usize,
    pub service_type: [u64; 2],
    pub service_getter: usize,
    pub context_getter: usize,
}
fn fail(label: &str) -> String {
    format!("official selected channel: {label}")
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    if values.len() == 1 {
        Ok(values.remove(0))
    } else {
        Err(fail(&format!("{label}: {} candidates", values.len())))
    }
}
fn unique(values: impl IntoIterator<Item = usize>, label: &str) -> Result<usize, String> {
    one(
        values
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        label,
    )
}
fn body(s: &ReferenceScan<'_, '_>, at: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b - a <= 0x10000).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn leaf(s: &ReferenceScan<'_, '_>, at: usize, n: usize) -> Option<Vec<Line>> {
    let mut code = x86::disasm(s.read(at, n)?, at, usize::MAX);
    let end = code.iter().position(|line| line.text == "ret")?;
    code.truncate(end + 1);
    Some(code)
}
fn has(code: &[Line], text: &str) -> bool {
    code.iter().any(|line| line.text == text)
}
fn calls(code: &[Line]) -> Vec<usize> {
    code.iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .collect()
}
fn number(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let text = text.strip_prefix(prefix)?.strip_suffix(suffix)?;
    match text.strip_suffix('h') {
        Some(hex) => usize::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}
fn pair(s: &ReferenceScan<'_, '_>, at: usize) -> Option<[u64; 2]> {
    Some([
        s.read_usize(at)? as u64,
        s.read_usize(at.checked_add(8)?)? as u64,
    ])
}
fn pair_bytes(value: [u64; 2]) -> Vec<u8> {
    value.into_iter().flat_map(u64::to_le_bytes).collect()
}
fn operand(value: usize) -> String {
    if value < 10 {
        return value.to_string();
    }
    let hex = format!("{value:X}");
    if hex.as_bytes()[0].is_ascii_alphabetic() {
        format!("0{hex}h")
    } else {
        format!("{hex}h")
    }
}
fn references(s: &ReferenceScan<'_, '_>, at: usize) -> BTreeSet<usize> {
    s.code_refs(at..at + 1)
        .into_iter()
        .map(|reference| reference.function)
        .collect()
}

struct Service {
    service_table: usize,
    service_bytes: usize,
    query_slot: usize,
    service_register: usize,
    service_copy: usize,
    service_vtable: usize,
    service_type: [u64; 2],
    service_getter: usize,
    context_getter: usize,
}

/// Native query returns its optional scalar through Rust RAX/RDX, NOT a Win64-C struct.
/// Mode zero is the ordinary channel; mode one includes a separately proved Message Requests
/// preview in the inclusive getter and is deliberately absent here. Never read an inactive ID.
pub fn locate_scanned(s: &ReferenceScan<'_, '_>) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 || s.pointer_width != 8 {
        return Err(fail("requires Win64"));
    }
    let anchor = b"the app makes the workspace with chat's pane views";
    let getters = s
        .find_bytes(anchor)
        .into_iter()
        .flat_map(|at| s.code_refs(at..at + anchor.len()))
        .map(|r| r.function)
        .collect::<BTreeSet<_>>();
    let mut models = Vec::new();
    for getter in getters {
        let Some(g) = body(s, getter) else { continue };
        if g.len() > 40
            || ![
                "mov rcx,rdx",
                "mov rsi,rax",
                "mov rax,[rdx+18h]",
                "mov rdx,rsi",
                "mov rax,rsi",
                "cmp eax,0FFFFh",
                "ud2",
            ]
            .iter()
            .all(|text| has(&g, text))
        {
            continue;
        }
        let Some(data) = g.iter().find_map(|l| number(&l.text, "mov rdx,[rcx+", "]")) else {
            continue;
        };
        let Some(vtable) = g.iter().find_map(|l| number(&l.text, "mov rax,[rcx+", "]")) else {
            continue;
        };
        let Some(any_slot) = g.iter().find_map(|l| number(&l.text, "mov rax,[rax+", "]")) else {
            continue;
        };
        let Some(type_at) = g
            .iter()
            .find(|l| l.text.starts_with("pcmpeqb xmm0,["))
            .and_then(|l| l.target)
        else {
            continue;
        };
        let Some(expected) = pair(s, type_at) else {
            continue;
        };
        if vtable != data + 8 || expected == [0, 0] {
            continue;
        }
        models.push((getter, data, vtable, any_slot, expected));
    }
    // Both immutable and mutable Any getters share this native panic text. Select by the
    // actual scalar reader, rather than assuming either vtable slot denotes immutability.
    models.retain(|(getter, ..)| {
        references(s, *getter).into_iter().any(|caller| {
            body(s, caller).is_some_and(|q| {
                q.len() <= 16
                    && calls(&q) == [*getter]
                    && ["xor ecx,ecx", "sete cl", "mov rax,rcx", "ret"]
                        .iter()
                        .all(|text| has(&q, text))
            })
        })
    });
    let (checked_model_getter, workspace_model_data, workspace_model_vtable, any_slot, model_type) =
        one(models, "typed Workspace panes model")?;
    let mut queries = Vec::new();
    for caller in references(s, checked_model_getter) {
        let Some(q) = body(s, caller) else { continue };
        if q.len() > 16
            || calls(&q) != [checked_model_getter]
            || !["xor ecx,ecx", "sete cl", "mov rax,rcx", "ret"]
                .iter()
                .all(|text| has(&q, text))
        {
            continue;
        }
        let Some(tag) = q
            .iter()
            .find_map(|l| number(&l.text, "cmp byte ptr [rax+", "],0"))
        else {
            continue;
        };
        let Some(channel) = q.iter().find_map(|l| number(&l.text, "mov rdx,[rax+", "]")) else {
            continue;
        };
        queries.push((caller, tag, channel));
    }
    let (query, model_tag, model_channel) = one(queries, "mode-zero Rust pair query")?;
    let current = current::query(s, query, checked_model_getter);

    // Unwind-free TypeId/Any leaves are decoded at exact pattern matches, never by assuming
    // a containing function's unwind record starts at these tiny independent leaf entries.
    let mut model_tables = Vec::new();
    for at in s.scan(Pattern::new("48 89 C8 0F 10 05 ?? ?? ?? ?? 0F 11 01 C3")) {
        let Some(t) = leaf(s, at, 16) else { continue };
        if t.len() != 4 || t[0].text != "mov rax,rcx" || t[2].text != "movups [rcx],xmm0" {
            continue;
        }
        let Some(type_at) = t[1].target else { continue };
        if pair(s, type_at) != Some(model_type) {
            continue;
        }
        for pointer in s.find_bytes(&at.to_le_bytes()) {
            let Some(any_vtable) = pointer.checked_sub(0x18) else {
                continue;
            };
            let (Some(extent), Some(alignment)) =
                (s.read_usize(any_vtable + 8), s.read_usize(any_vtable + 16))
            else {
                continue;
            };
            if extent == 0
                || extent > 0x1000
                || alignment != 8
                || model_tag >= extent
                || model_channel.checked_add(8).is_none_or(|end| end > extent)
            {
                continue;
            }
            for any in s.scan(Pattern::new("48 89 C8 48 8D 15 ?? ?? ?? ?? C3")) {
                let Some(a) = leaf(s, any, 16) else { continue };
                if a.len() != 3 || a[0].text != "mov rax,rcx" || a[1].target != Some(any_vtable) {
                    continue;
                }
                for slot in s.find_bytes(&any.to_le_bytes()) {
                    let Some(table) = slot.checked_sub(any_slot) else {
                        continue;
                    };
                    if s.read_usize(table + 8) != Some(extent)
                        || s.read_usize(table + 16) != Some(alignment)
                        || s.read_usize(table) != s.read_usize(any_vtable)
                    {
                        continue;
                    }
                    for constructor in references(s, table) {
                        let Some(c) = body(s, constructor) else {
                            continue;
                        };
                        let constructed = if let Some(profile) = current {
                            current::constructed(
                                s,
                                profile,
                                constructor,
                                &c,
                                table,
                                extent,
                                model_tag,
                            )
                        } else {
                            has(&c, &format!("mov byte ptr [r8+{}],2", operand(model_tag)))
                                && has(&c, &format!("mov ecx,{}", operand(extent)))
                                && has(&c, &format!("mov edx,{}", operand(extent)))
                                && has(&c, "mov [rbx+8],rsi")
                                && has(&c, "mov [rbx],rcx")
                        };
                        if !constructed {
                            continue;
                        }
                        model_tables.push((
                            table,
                            extent,
                            alignment,
                            constructor,
                            any,
                            any_vtable,
                            at,
                        ));
                    }
                }
            }
        }
    }
    model_tables.sort_unstable();
    model_tables.dedup();
    let (
        model_vtable,
        model_bytes,
        model_alignment,
        model_constructor,
        model_any,
        model_any_vtable,
        model_type_leaf,
    ) = one(model_tables, "constructed concrete model/Any identity")?;

    let Service {
        service_table,
        service_bytes,
        query_slot,
        service_register,
        service_copy,
        service_vtable,
        service_type,
        service_getter,
        context_getter,
    } = if let Some(profile) = current {
        current::service(s, profile, query, model_constructor, workspace_model_data)?
    } else {
        legacy_service(s, query)?
    };
    Ok(Metadata {
        query,
        checked_model_getter,
        workspace_model_data,
        workspace_model_vtable,
        model_vtable,
        model_bytes,
        model_alignment,
        model_constructor,
        model_any,
        model_any_vtable,
        model_type_leaf,
        model_type,
        model_tag,
        model_channel,
        service_table,
        service_bytes,
        query_slot,
        service_register,
        service_copy,
        service_vtable,
        service_type,
        service_getter,
        context_getter,
    })
}

fn legacy_service(s: &ReferenceScan<'_, '_>, query: usize) -> Result<Service, String> {
    // The query is a function-table entry, not a directly called native C wrapper. Derive
    // its actual registered table extent: adjacent tables in .rdata are NOT one aggregate.
    let mut services = Vec::new();
    for slot in s.find_bytes(&query.to_le_bytes()) {
        for reference in s.code_refs(slot.saturating_sub(0x200)..slot + 1) {
            if !reference.line.text.starts_with("lea rdx,[") {
                continue;
            }
            let Some(table) = reference
                .line
                .target
                .filter(|&table| table <= slot && (slot - table) % 8 == 0)
            else {
                continue;
            };
            let Some(publication) = body(s, reference.function) else {
                continue;
            };
            let Some(index) = publication
                .iter()
                .position(|l| l.addr == reference.line.addr)
            else {
                continue;
            };
            let Some(register) = publication
                .get(index + 1..)
                .and_then(|tail| tail.iter().take(4).find(|l| l.text.starts_with("call ")))
                .and_then(|l| l.target)
            else {
                continue;
            };
            let Some(r) = body(s, register) else { continue };
            let rc = calls(&r);
            if rc.len() != 2 || !has(&r, "test rax,rax") {
                continue;
            }
            let Some(key) = r
                .iter()
                .find(|l| l.text.starts_with("movups xmm0,["))
                .and_then(|l| l.target)
                .and_then(|at| pair(s, at))
            else {
                continue;
            };
            let Some(insert) = body(s, rc[1]) else {
                continue;
            };
            let ic = calls(&insert);
            if ic.len() != 2
                || !insert.iter().any(|l| {
                    l.text.starts_with("movups xmm0,[")
                        && l.target.and_then(|at| pair(s, at)) == Some(key)
                })
            {
                continue;
            }
            let Some(vtable) = insert
                .iter()
                .find(|l| l.text.starts_with("lea r9,["))
                .and_then(|l| l.target)
            else {
                continue;
            };
            let (Some(0), Some(extent), Some(8)) = (
                s.read_usize(vtable),
                s.read_usize(vtable + 8),
                s.read_usize(vtable + 16),
            ) else {
                continue;
            };
            if extent == 0 || extent > 0x1000 || slot - table >= extent {
                continue;
            }
            let Some(copy) = body(s, ic[0]) else { continue };
            if !has(&copy, &format!("mov ecx,{}", operand(extent)))
                || !has(&copy, &format!("mov edx,{}", operand(extent + 16)))
                || ![
                    "mov [rax],rcx",
                    "mov [rax+8],rcx",
                    "lea rdi,[rax+10h]",
                    "rep movsb [rdi],[rsi]",
                ]
                .iter()
                .all(|text| has(&copy, text))
            {
                continue;
            }
            if !(0..extent)
                .step_by(8)
                .all(|offset| s.read_usize(table + offset).is_some_and(|p| s.is_code(p)))
            {
                continue;
            }
            services.push((table, extent, slot - table, register, ic[0], vtable, key));
        }
    }
    services.sort_unstable();
    services.dedup();
    let (
        service_table,
        service_bytes,
        query_slot,
        service_register,
        service_copy,
        service_vtable,
        service_type,
    ) = one(services, "registered query service and exact owned extent")?;
    let mut readers = Vec::new();
    for at in s.find_bytes(&pair_bytes(service_type)) {
        for f in references(s, at) {
            let Some(r) = body(s, f) else { continue };
            if r.len() > 45
                || ![
                    "mov rax,rdx",
                    "mov rbx,rcx",
                    "mov rax,[rdx+18h]",
                    "cmp eax,0FFFFh",
                    "and qword ptr [rbx],0",
                    "mov rax,rbx",
                    "rep movsb [rdi],[rsi]",
                ]
                .iter()
                .all(|text| has(&r, text))
                || !has(&r, &format!("mov ecx,{}", operand(service_bytes)))
            {
                continue;
            }
            if !r.iter().any(|l| {
                l.text.starts_with("pcmpeqb xmm0,[")
                    && l.target.and_then(|at| pair(s, at)) == Some(service_type)
            }) {
                continue;
            }
            readers.push(f);
        }
    }
    let service_getter = unique(readers, "typed service reader with niche-only None")?;
    let context_getter = unique(
        references(s, service_getter).into_iter().filter(|&f| {
            body(s, f).is_some_and(|c| {
                c.len() < 24
                    && calls(&c).len() == 3
                    && has(&c, "mov rcx,rdx")
                    && has(&c, "mov rsi,rcx")
                    && has(&c, "mov rdx,rax")
                    && has(&c, "mov rax,rsi")
            })
        }),
        "source context service wrapper",
    )?;
    Ok(Service {
        service_table,
        service_bytes,
        query_slot,
        service_register,
        service_copy,
        service_vtable,
        service_type,
        service_getter,
        context_getter,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn current_query_model_and_service_refuse_changed_witnesses() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable image");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let metadata = locate_scanned(&ReferenceScan::new(image)).unwrap();
        let query = body(&ReferenceScan::new(image), metadata.query).unwrap();
        let condition = query.iter().find(|line| line.text == "sete cl").unwrap();
        assert_eq!(
            image.read(condition.addr, condition.len),
            Some(&[0x0f, 0x94, 0xc1][..])
        );
        let copy = body(&ReferenceScan::new(image), metadata.service_copy).unwrap();
        let extent = operand(metadata.service_bytes);
        let extent = copy
            .iter()
            .find_map(|line| {
                if line.text == format!("mov ecx,{extent}") {
                    assert_eq!(image.read(line.addr, 1), Some(&[0xb9][..]));
                    Some(line.addr + 1)
                } else if line.text == format!("mov r8d,{extent}") {
                    assert_eq!(image.read(line.addr, 2), Some(&[0x41, 0xb8][..]));
                    Some(line.addr + 2)
                } else {
                    None
                }
            })
            .unwrap();
        let constructor = body(&ReferenceScan::new(image), metadata.model_constructor).unwrap();
        let none = constructor
            .iter()
            .find(|line| {
                ["r8", "rdx"].into_iter().any(|reg| {
                    line.text == format!("mov byte ptr [{reg}+{}],2", operand(metadata.model_tag))
                })
            })
            .unwrap();
        for (address, value, label) in [
            (condition.addr + 1, 0x95, "query condition"),
            (
                extent,
                (metadata.service_bytes as u8).wrapping_add(1),
                "service copy extent",
            ),
            (none.addr + none.len - 1, 3, "model absence tag"),
        ] {
            // Replace the full containing segment. A short overlapping overlay can leave the
            // original function/literals visible to scans and is not a valid refusal fixture.
            let segments = image
                .segments
                .iter()
                .map(|segment| {
                    let bytes = if segment.contains(address) {
                        let mut copy = segment.bytes.to_vec();
                        copy[address - segment.addr] = value;
                        std::borrow::Cow::Owned(copy)
                    } else {
                        std::borrow::Cow::Borrowed(segment.bytes.as_ref())
                    };
                    phoenix_hook::image::Segment {
                        addr: segment.addr,
                        bytes,
                        executable: segment.executable,
                        writable: segment.writable,
                    }
                })
                .collect();
            let changed = phoenix_hook::image::Image {
                path: image.path.clone(),
                build_id: None,
                segments,
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
            };
            let error = locate_scanned(&ReferenceScan::new(&changed)).unwrap_err();
            println!("changed {label}: REFUSED {error}");
        }
    }
}

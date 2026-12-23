//! Immutable native App Window-slot lifecycle proof. No runtime read or modal policy.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86::{self, Line};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Metadata {
    pub registry_pointer: usize,
    pub registry_length: usize,
    /// u32 occupied count; includes occupied slots whose Window pointer is borrowed/zero.
    pub registry_count: usize,
    pub slot_stride: usize,
    pub slot_generation: usize,
    pub slot_pointer: usize,
    pub first_slot: usize,
    pub occupied_mask: u32,
    pub window_key: usize,
    pub context_capacity: usize,
    pub context_pointer: usize,
    pub context_length: usize,
    pub context_stride: usize,
    pub context_key: usize,
}

fn body(s: &ReferenceScan<'_, '_>, at: usize, limit: usize) -> Option<Vec<Line>> {
    let (a, b) = s.function_bounds(at)?;
    (a == at && b.checked_sub(a)? <= limit).then_some(())?;
    Some(x86::disasm(s.read(a, b - a)?, a, usize::MAX))
}
fn number(value: &str) -> Option<usize> {
    value.strip_suffix('h').map_or_else(
        || value.parse().ok(),
        |value| usize::from_str_radix(value, 16).ok(),
    )
}
fn field(c: &[Line], prefix: &str, suffix: &str) -> Option<usize> {
    let values: BTreeSet<_> = c
        .iter()
        .filter_map(|l| number(l.text.strip_prefix(prefix)?.strip_suffix(suffix)?))
        .collect();
    (values.len() == 1).then(|| *values.first().unwrap())
}
fn has(c: &[Line], text: &str) -> bool {
    c.iter().any(|l| l.text == text)
}
fn calls(c: &[Line]) -> impl Iterator<Item = usize> + '_ {
    c.iter()
        .filter(|l| l.text.starts_with("call "))
        .filter_map(|l| l.target)
}
fn mem(prefix: &str, offset: usize, suffix: &str) -> String {
    if offset < 10 {
        format!("{prefix}{offset}{suffix}")
    } else {
        format!("{prefix}{offset:X}h{suffix}")
    }
}

/// `window_key` must come from the existing independently validated lifecycle Window identity.
/// The diagnostic finds native entry wrappers; take/restore/actual close and an independent
/// occupied-generation iterator must agree before any offsets are returned. No fixed RVA path.
pub fn locate(s: &ReferenceScan<'_, '_>, window_key: usize) -> Result<Metadata, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 || window_key == 0 {
        return Err("Window scope requires validated Win64 Window identity".into());
    }
    let mut entries = BTreeSet::new();
    for label in s.find_bytes(b"window not found") {
        for r in s.code_refs(label..label + 1) {
            let Some(wrapper) = body(s, r.function, 2048) else {
                continue;
            };
            for entry in calls(&wrapper) {
                entries.insert(entry);
            }
        }
    }
    let mut choices = BTreeSet::new();
    for entry in entries {
        let Some(c) = body(s, entry, 4096) else {
            continue;
        };
        // Native generational index validation and Option<Window> take. Crucially, taking
        // a pointer does not update the occupied count or generation.
        let (Some(registry_length), Some(registry_pointer), Some(slot_generation)) = (
            field(&c, "cmp [rcx+", "],rdi"),
            field(&c, "mov rax,[rcx+", "]"),
            field(&c, "cmp [rax+rsi+", "],edx"),
        ) else {
            continue;
        };
        if !has(&c, "shl rsi,4")
            || !c.windows(4).any(|w| {
                w[0].text == "add rax,rsi"
                    && w[1].text == "mov r15,[rax]"
                    && w[2].text == "mov qword ptr [rax],0"
                    && w[3].text == "test r15,r15"
            })
            || !has(&c, &mem("movq xmm6,[r15+", window_key, "]"))
        {
            continue;
        }
        // Close is distinct from the pointer take: it frees this same generational slot,
        // decrements native occupied count, and increments generation. Repeated reads of
        // the slot descriptor must agree across take, restore and close paths.
        let (Some(registry_count), Some(free_head)) = (
            field(&c, "dec dword ptr [r8+", "]"),
            field(&c, "mov edx,[r8+", "]"),
        ) else {
            continue;
        };
        if free_head.checked_add(4) != Some(registry_count)
            || !has(&c, &mem("mov [r8+", free_head, "],edx"))
            || !has(&c, "mov [rax],edx")
            || !has(&c, "lea edx,[r15+1]")
            || !has(&c, &mem("mov [rax+", slot_generation, "],edx"))
            || !has(&c, &mem("cmp [r12+", registry_length, "],rdi"))
            || !has(&c, &mem("mov rax,[r12+", registry_pointer, "]"))
            || !has(&c, &mem("cmp [rax+rsi+", slot_generation, "],r15d"))
            || !has(&c, "mov rdx,rcx")
            || !has(&c, "mov rcx,[rax]")
            || !has(&c, "mov [rax],rdx")
        {
            continue;
        }
        let Some(close_flag) = c
            .iter()
            .position(|l| l.text.starts_with("movzx edx,byte ptr [rcx+") && l.text.ends_with(']'))
        else {
            continue;
        };
        let restore = c
            .iter()
            .position(|l| l.text == mem("cmp [r12+", registry_length, "],rdi"));
        // The branch on the live borrowed Window's close byte must lead to the validated
        // restoration path. Presence of unrelated generation/count writes is insufficient.
        if !c
            .get(close_flag + 1)
            .is_some_and(|l| l.text == "test dl,dl")
            || !c.get(close_flag + 2).is_some_and(|l| {
                l.text.starts_with("je ") && restore.is_some_and(|at| l.target == Some(c[at].addr))
            })
        {
            continue;
        }
        let (Some(context_length), Some(context_capacity)) = (
            field(&c, "mov r15,[rax+", "]"),
            field(&c, "cmp r15,[rax+", "]"),
        ) else {
            continue;
        };
        let Some(context_pointer) = context_capacity.checked_add(8) else {
            continue;
        };
        if context_pointer.checked_add(8) != Some(context_length)
            || !has(&c, &mem("mov rax,[r12+", context_pointer, "]"))
            || !has(&c, "lea rcx,[r15+r15*2]")
            || !has(&c, "shl rcx,4")
            || !has(&c, "movq [rax+rcx+10h],xmm6")
            || !has(&c, &mem("mov [r12+", context_length, "],r15"))
            || !has(&c, &mem("mov rax,[r12+", context_length, "]"))
            || !has(&c, "dec rax")
            || !has(&c, &mem("mov [r12+", context_length, "],rax"))
        {
            continue;
        }
        // Independent App iterator caller: construct native occupied-slot iterator before
        // entering each key through the same with_window. Its collector keeps occupied
        // generations even when their pointer is zero, then joins a separate association.
        let mut independent = false;
        for r in s.code_refs(entry..entry + 1) {
            let Some(w) = body(s, r.function, 2048) else {
                continue;
            };
            if !has(&w, &mem("mov rax,[rcx+", registry_pointer, "]"))
                || !has(&w, &mem("mov rcx,[rcx+", registry_length, "]"))
                || !has(&w, &mem("mov eax,[rsi+", registry_count, "]"))
                || !has(&w, "mov edx,[r14]")
                || !has(&w, "mov r8d,[r14+4]")
                || !has(&w, "test rcx,rcx")
                || !has(&w, "setne r8b")
                || !has(&w, "shl ecx,4")
            {
                continue;
            }
            for collect in calls(&w).filter(|at| *at != entry) {
                let Some(i) = body(s, collect, 1024) else {
                    continue;
                };
                if has(&i, "add r13,10h")
                    && has(&i, "mov edx,[r13-8]")
                    && has(&i, "test dl,1")
                    && has(&i, "dec rsi")
                    && has(&i, "mov rsi,[rdx+78h]")
                    && slot_generation == 8
                    && i.windows(5).any(|w| {
                        w[0].text == "test dl,1"
                            && w[1].text.starts_with("je ")
                            && w[2].text.starts_with("call ")
                            && w[3].text == "mov [rbp+14h],edx"
                            && w[4].text == "dec rsi"
                            && w[2].target.is_some_and(|at| {
                                // This tiny key entry shares a larger unwind range. Decode
                                // only its instructions through the first return.
                                s.read(at, 8).is_some_and(|bytes| {
                                    x86::disasm(bytes, at, 4)
                                        .iter()
                                        .map(|l| l.text.as_str())
                                        .eq(["mov eax,edx", "or eax,1", "mov edx,ecx", "ret"])
                                })
                            })
                    })
                {
                    independent = true;
                }
            }
        }
        if independent {
            choices.insert(Metadata {
                registry_pointer,
                registry_length,
                registry_count,
                slot_stride: 1 << 4, // Both entry indexing and independent iterator stride.
                slot_generation,
                slot_pointer: 0,  // Exact take and restore instructions above.
                first_slot: 1, // setne from nonempty slot length; shifted into the first address.
                occupied_mask: 1, // Independent iterator's actual generation-bit test.
                window_key,
                context_capacity,
                context_pointer,
                context_length,
                context_stride: 3 << 4, // Native context index arithmetic above.
                context_key: 0x10,      // Actual movq of independently proved Window key above.
            });
        }
    }
    let choices = choices.into_iter().collect::<Vec<_>>();
    let [metadata] = choices.as_slice() else {
        return Err(
            "Window scope: native take/restore/close and independent iterator disagree".into(),
        );
    };
    Ok(*metadata)
}

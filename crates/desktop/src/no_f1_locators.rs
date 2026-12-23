//! NoF1: identify the native Help default slice and its borrowed-pair accessor.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, pattern::Pattern, x86};
use std::collections::BTreeSet;

#[path = "no_f1/current.rs"]
mod current;
pub const PARSER_PROLOGUE: Pattern =
    Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 08 01 00 00");
pub const PARSER_PROLOGUE_BYTES: usize = 19;

pub const GETTER: Pattern = Pattern::new(
    "89 D0 48 8B 51 ?? 48 85 D2 41 0F 95 C0 41 20 C0 45 0F B6 C0 44 89 C0 C1 E0 04 48 8B 44 08 ?? 45 84 C0 75 ?? 48 8B 51 ?? C3",
);
pub const PROLOGUE: Pattern = Pattern::new("89 D0 48 8B 51 ?? 48 85 D2 41 0F 95 C0 41 20 C0");

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelpDefaults {
    pub getter: usize,
    pub descriptor: usize,
    pub primary: usize,
    pub primary_field: usize,
    pub primary_len_field: usize,
    pub alternate_len_field: usize,
    pub registry: usize,
    pub registry_len: usize,
    pub descriptor_size: usize,
    pub help_action_vtable: usize,
    pub binding_parser: usize,
    /// Registration reads the default pair inside the parser on this profile.
    pub inline_parser: bool,
    pub registrar: usize,
    /// Current native defaults expose a second coupled query/registration descriptor.
    /// Legacy discovery must continue to resolve exactly one and leaves this absent.
    pub secondary: Option<HelpDefinition>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelpDefinition {
    pub descriptor: usize,
    pub primary: usize,
    pub registry: usize,
    pub registry_len: usize,
    pub descriptor_size: usize,
    pub help_action_vtable: usize,
}

fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(format!(
            "NoF1 {label}: expected one, found {}",
            values.len()
        ));
    }
    Ok(values.remove(0))
}
fn hex(text: &str) -> Option<usize> {
    usize::from_str_radix(text.strip_suffix('h')?, 16).ok()
}
fn field(text: &str, prefix: &str) -> Option<usize> {
    hex(text.strip_prefix(prefix)?.strip_suffix(']')?)
}
fn body(image: &Image<'_>, address: usize) -> Option<Vec<x86::Line>> {
    let (start, end) = image.function_bounds(address)?;
    (start == address && end - start <= 0x4000).then(|| {
        x86::disasm(
            image.read(start, end - start).unwrap_or_default(),
            start,
            usize::MAX,
        )
    })
}
fn callers(image: &ReferenceScan<'_, '_>, address: usize) -> BTreeSet<usize> {
    image
        .code_refs(address..address + 1)
        .into_iter()
        .filter_map(|reference| {
            let at = reference.line.addr;
            if reference.line.len != 5 {
                return None;
            }
            let call = x86::disasm(image.read(at, 5)?, at, 1).pop()?;
            (call.text.starts_with("call ") && call.target == Some(address))
                .then(|| image.function_bounds(at).map(|bounds| bounds.0))
                .flatten()
        })
        .collect()
}
fn string(image: &Image<'_>, pair: usize, value: &[u8]) -> bool {
    image.read_usize(pair + 8) == Some(value.len())
        && image
            .read_usize(pair)
            .is_some_and(|pointer| image.read(pointer, value.len()) == Some(value))
}
fn has(lines: &[x86::Line], text: &str) -> bool {
    lines.iter().any(|line| line.text == text)
}

pub fn locate(image: &Image<'_>) -> Result<HelpDefaults, String> {
    locate_scanned(&ReferenceScan::legacy(image))
}
pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<HelpDefaults, String> {
    match locate_legacy_scanned(image) {
        Ok(found) => Ok(found),
        Err(legacy) => locate_official_scanned(image)
            .map_err(|current| format!("{legacy}; official profile: {current}")),
    }
}
// Keep the previous profile's constructor, unique registry and registrar requirements intact.
fn locate_legacy_scanned(image: &ReferenceScan<'_, '_>) -> Result<HelpDefaults, String> {
    let getter = one(image.scan(GETTER), "default-slice getter")?;
    let code = image.read(getter, 41).ok_or("NoF1 getter bytes")?;
    if GETTER.find_in(code).first() != Some(&0) {
        return Err("NoF1 getter bytes changed".into());
    }
    let lines = x86::disasm(code, getter, 13);
    if lines.len() != 13 || lines[12].text != "ret" || lines[10].target != Some(lines[12].addr) {
        return Err("NoF1 getter control flow changed".into());
    }
    let primary_field = field(&lines[8].text, "mov rax,[rax+rcx+").ok_or("NoF1 primary field")?;
    let primary_len_field = field(&lines[11].text, "mov rdx,[rcx+").ok_or("NoF1 primary length")?;
    let alternate_len_field =
        field(&lines[1].text, "mov rdx,[rcx+").ok_or("NoF1 alternate length")?;
    if primary_len_field != primary_field + 8
        || alternate_len_field != primary_field + 24
        || !(16..=128).contains(&primary_field)
    {
        return Err("NoF1 borrowed slice layout changed".into());
    }

    let mut candidates = Vec::new();
    for name in image.find_bytes(b"TOGGLE_HELP") {
        for descriptor in image.pointers_to(name) {
            if !string(image, descriptor, b"TOGGLE_HELP") {
                continue;
            }
            let Some(primary) = image.read_usize(descriptor + primary_field) else {
                continue;
            };
            if image.read_usize(descriptor + primary_len_field) != Some(2)
                || image.read_usize(descriptor + alternate_len_field) != Some(0)
                || !string(image, primary, b"mod+shift+h")
                || !string(image, primary + 16, b"f1")
            {
                continue;
            }
            let Some(ctor) = image
                .read_usize(descriptor + 16)
                .and_then(|address| body(image, address))
            else {
                continue;
            };
            // Independent native Action metadata must name this nav::Help,
            // rather than accepting a translation label or unrelated F1 list.
            for vtable in ctor
                .iter()
                .filter(|line| line.text.starts_with("lea rdx,["))
                .filter_map(|line| line.target)
            {
                if image.read_usize(vtable + 8) != Some(0)
                    || image.read_usize(vtable + 16) != Some(1)
                {
                    continue;
                }
                let Some(name_fn) = image.read_usize(vtable + 48) else {
                    continue;
                };
                let Some(bytes) = image.read(name_fn, 13) else {
                    continue;
                };
                let named = x86::disasm(bytes, name_fn, 3);
                if named.len() == 3
                    && named[0].text.starts_with("lea rax,[")
                    && named[1].text == "mov edx,9"
                    && named[2].text == "ret"
                    && named[0]
                        .target
                        .is_some_and(|target| image.read(target, 9) == Some(b"nav::Help"))
                {
                    candidates.push((descriptor, primary, vtable));
                }
            }
        }
    }
    let (descriptor, primary, help_action_vtable) = one(candidates, "native Help descriptor")?;

    let consumers = callers(image, getter);
    if consumers.len() < 4 {
        return Err("NoF1 getter consumer witnesses missing".into());
    }
    let mut registries = BTreeSet::new();
    for address in &consumers {
        let Some(lines) = body(image, *address) else {
            continue;
        };
        let Some(stride) = lines
            .iter()
            .find_map(|line| hex(line.text.strip_prefix("add r12,")?))
        else {
            continue;
        };
        let Some(extent) = lines
            .iter()
            .find_map(|line| hex(line.text.strip_prefix("cmp r12,")?))
        else {
            continue;
        };
        for registry in lines
            .iter()
            .filter(|line| line.text.starts_with("lea r13,["))
            .filter_map(|line| line.target)
        {
            if stride >= primary_field + 32
                && extent % stride == 0
                && (8..=128).contains(&(extent / stride))
                && descriptor >= registry
                && descriptor < registry + extent
                && (descriptor - registry) % stride == 0
            {
                registries.insert((registry, extent / stride, stride));
            }
        }
    }
    let (registry, registry_len, descriptor_size) =
        one(registries.into_iter().collect(), "central registry extent")?;
    for index in 0..registry_len {
        let at = registry + index * descriptor_size;
        if !image
            .read_usize(at + 16)
            .is_some_and(|pointer| image.is_code(pointer))
        {
            return Err("NoF1 registry Action constructor changed".into());
        }
    }

    // The parser consumes the getter's RAX/RDX pair as a borrowed string range,
    // produces a Vec, and is called by native central App binding registration.
    let parsers: Vec<_> = consumers
        .iter()
        .filter_map(|address| {
            let lines = body(image, *address)?;
            (has(&lines, "mov rcx,rdx")
                && has(&lines, "mov edx,r8d")
                && has(&lines, "shl rdx,4")
                && has(&lines, "mov [rsi+10h],rax")
                && has(&lines, "movups [rsi],xmm0"))
            .then_some(*address)
        })
        .collect();
    let binding_parser = one(parsers, "binding parser")?;
    let registrars: Vec<_> = callers(image, binding_parser)
        .into_iter()
        .filter(|address| {
            let Some(lines) = body(image, *address) else {
                return false;
            };
            lines.iter().any(|line| line.target == Some(registry))
                && has(&lines, "mov rsi,rcx")
                && has(&lines, &format!("add r13,{descriptor_size:X}h"))
                && has(&lines, "mov rdx,r15")
                && has(&lines, "mov r8d,eax")
                && lines.iter().any(|line| {
                    line.text.starts_with("call ") && line.target == Some(binding_parser)
                })
        })
        .collect();
    let registrar = one(registrars, "native registration caller")?;
    Ok(HelpDefaults {
        getter,
        descriptor,
        primary,
        primary_field,
        primary_len_field,
        alternate_len_field,
        registry,
        registry_len,
        descriptor_size,
        help_action_vtable,
        binding_parser,
        registrar,
        secondary: None,
        inline_parser: false,
    })
}

fn leaf_action(image: &Image<'_>, ctor: usize) -> Option<usize> {
    // Current native ZST Action constructors are genuine leafs without pdata. Decode the
    // complete 13-byte body; never extend to a guessed 500-byte neighbouring function body.
    if !image.is_code(ctor) || image.function_bounds(ctor).is_some() {
        return None;
    }
    let b = x86::disasm(image.read(ctor, 13)?, ctor, 3);
    if b.len() != 3
        || !b[0].text.starts_with("lea rdx,[")
        || b[1].text != "mov eax,1"
        || b[2].text != "ret"
        || b[2].addr + b[2].len != ctor + 13
    {
        return None;
    }
    let table = b[0].target?;
    if image.read_usize(table) != Some(0)
        || image.read_usize(table + 8) != Some(0)
        || image.read_usize(table + 16) != Some(1)
    {
        return None;
    }
    let name = image.read_usize(table + 48)?;
    if !image.is_code(name) {
        return None;
    }
    let b = x86::disasm(image.read(name, 13)?, name, 3);
    (b.len() == 3
        && b[0].text.starts_with("lea rax,[")
        && b[1].text == "mov edx,9"
        && b[2].text == "ret"
        && b[0]
            .target
            .is_some_and(|p| image.read(p, 9) == Some(b"nav::Help")))
    .then_some(table)
}

fn locate_official_scanned(image: &ReferenceScan<'_, '_>) -> Result<HelpDefaults, String> {
    if x86::Abi::of(image) != x86::Abi::Win64 || image.pointer_width != 8 {
        return Err("NoF1 official Win64 image required".into());
    }
    let getter = one(image.scan(GETTER), "official shared default-slice getter")?;
    let code = image.read(getter, 41).ok_or("NoF1 official getter bytes")?;
    let b = x86::disasm(code, getter, 13);
    if GETTER.find_in(code).first() != Some(&0)
        || b.len() != 13
        || b[12].text != "ret"
        || b[10].target != Some(b[12].addr)
    {
        return Err("NoF1 official getter ABI/control flow changed".into());
    }
    let primary_field =
        field(&b[8].text, "mov rax,[rax+rcx+").ok_or("NoF1 official primary field")?;
    let primary_len_field =
        field(&b[11].text, "mov rdx,[rcx+").ok_or("NoF1 official primary length")?;
    let alternate_len_field =
        field(&b[1].text, "mov rdx,[rcx+").ok_or("NoF1 official alternate length")?;
    if primary_field != 24
        || primary_len_field != primary_field + 8
        || alternate_len_field != primary_field + 24
    {
        return Err("NoF1 official borrowed descriptor layout changed".into());
    }

    let consumers = callers(image, getter);
    if consumers.len() == 2 {
        return current::locate(image, getter, &consumers)
            .ok_or_else(|| "NoF1 inline default registration or Help ownership changed".into());
    }
    if consumers.len() != 6 {
        return Err("NoF1 official getter consumer family changed".into());
    }
    let mut registries = BTreeSet::new();
    for &consumer in &consumers {
        let Some(b) = body(image, consumer) else {
            continue;
        };
        let Some(stride) = b.iter().find_map(|l| hex(l.text.strip_prefix("add r12,")?)) else {
            continue;
        };
        let Some(extent) = b.iter().find_map(|l| hex(l.text.strip_prefix("cmp r12,")?)) else {
            continue;
        };
        for registry in b
            .iter()
            .filter(|l| l.text.starts_with("lea r13,["))
            .filter_map(|l| l.target)
        {
            if stride == primary_field + 48
                && extent % stride == 0
                && (8..=128).contains(&(extent / stride))
            {
                registries.insert((registry, extent / stride, stride));
            }
        }
    }
    if registries.len() != 2 {
        return Err("NoF1 official paired registry loops changed".into());
    }
    let registries: Vec<_> = registries.into_iter().collect();
    if registries[0].1 != registries[1].1 || registries[0].2 != registries[1].2 {
        return Err("NoF1 official registry layouts disagree".into());
    }
    for &(registry, len, stride) in &registries {
        for index in 0..len {
            if !image
                .read_usize(registry + index * stride + 16)
                .is_some_and(|p| image.is_code(p))
            {
                return Err("NoF1 official registry Action constructor changed".into());
            }
        }
    }

    let mut definitions = Vec::new();
    for name in image.find_bytes(b"TOGGLE_HELP") {
        for descriptor in image.pointers_to(name) {
            if !string(image, descriptor, b"TOGGLE_HELP") {
                continue;
            }
            let Some(primary) = image.read_usize(descriptor + primary_field) else {
                continue;
            };
            if image.read_usize(descriptor + primary_len_field) != Some(2)
                || image.read_usize(descriptor + alternate_len_field) != Some(0)
                || !string(image, primary, b"mod+shift+h")
                || !string(image, primary + 16, b"f1")
            {
                continue;
            }
            let Some(ctor) = image.read_usize(descriptor + 16) else {
                continue;
            };
            let Some(help_action_vtable) = leaf_action(image, ctor) else {
                continue;
            };
            let owners: Vec<_> = registries
                .iter()
                .copied()
                .filter(|&(base, len, stride)| {
                    descriptor >= base
                        && descriptor < base + len * stride
                        && (descriptor - base) % stride == 0
                })
                .collect();
            let (registry, registry_len, descriptor_size) =
                one(owners, "official Help registry ownership")?;
            definitions.push(HelpDefinition {
                descriptor,
                primary,
                registry,
                registry_len,
                descriptor_size,
                help_action_vtable,
            });
        }
    }
    definitions.sort_unstable_by_key(|d| d.registry);
    if definitions.len() != 2
        || definitions[0].registry == definitions[1].registry
        || (definitions[0].descriptor - definitions[0].registry) / definitions[0].descriptor_size
            != (definitions[1].descriptor - definitions[1].registry)
                / definitions[1].descriptor_size
    {
        return Err("NoF1 official paired native Help descriptors changed".into());
    }
    let first = definitions[0];
    let second = definitions[1];
    let canonical_ctor = image
        .read_usize(second.descriptor + 16)
        .ok_or("NoF1 official canonical Help constructor")?;
    if image.read_usize(first.help_action_vtable + 32) != Some(canonical_ctor)
        || image.read_usize(second.help_action_vtable + 32) != Some(canonical_ctor)
        || image.read_usize(first.help_action_vtable + 40)
            != image.read_usize(second.help_action_vtable + 40)
        || !image
            .read_usize(first.help_action_vtable + 40)
            .is_some_and(|p| image.is_code(p))
    {
        return Err("NoF1 official Help Action coupling changed".into());
    }

    let parsers: Vec<_> = consumers
        .iter()
        .filter_map(|&f| {
            let b = body(image, f)?;
            (has(&b, "mov rcx,rdx")
                && has(&b, "mov edx,r8d")
                && has(&b, "shl rdx,4")
                && has(&b, "mov [rsi+10h],rax")
                && has(&b, "movups [rsi],xmm0"))
            .then_some(f)
        })
        .collect();
    let binding_parser = one(parsers, "official borrowed binding parser")?;
    let mut registrar_candidates = Vec::new();
    for f in callers(image, binding_parser) {
        let Some(b) = body(image, f) else { continue };
        if has(&b, "mov rsi,rcx")
            && has(&b, &format!("add r12,{:X}h", first.descriptor_size))
            && has(
                &b,
                &format!("cmp r12,{:X}h", first.registry_len * first.descriptor_size),
            )
            && has(&b, "mov rdx,r15")
            && has(&b, "mov r8d,eax")
            && b.iter()
                .any(|l| l.text.starts_with("lea r13,[") && l.target == Some(first.registry))
        {
            // Both native App::bind_keys invocations consume an iterator in argument two.
            // They surround the derived primary-registry/default-parser loop.
            let binders: BTreeSet<_> = b
                .windows(3)
                .filter_map(|w| {
                    (w[0].text == "mov rcx,rsi"
                        && w[1].text == "mov rdx,rdi"
                        && w[2].text.starts_with("call "))
                    .then_some(w[2].target)
                    .flatten()
                })
                .collect();
            if binders.len() == 1 {
                let binder = *binders.first().unwrap();
                // Same current App keymap foundation used by native focus registration:
                // acquire the shared map's exclusive borrow, move the 24-byte iterator into
                // its extender, release the borrow, then enqueue KeymapChanged on App.
                let keymap_owner = body(image, binder).is_some_and(|owner| {
                    [
                        "mov rsi,rcx",
                        "mov rcx,[rcx+3C0h]",
                        "mov qword ptr [rcx+10h],0FFFFFFFFFFFFFFFFh",
                        "add rcx,18h",
                        "mov rax,[rdx+10h]",
                        "movups xmm0,[rdx]",
                        "movaps [rbp-60h],xmm0",
                        "inc qword ptr [rax+10h]",
                        "add rsi,120h",
                        "mov word ptr [rbp-60h],2",
                    ]
                    .iter()
                    .all(|text| has(&owner, text))
                });
                if keymap_owner
                    && b.iter()
                        .filter(|l| l.text.starts_with("call ") && l.target == Some(binder))
                        .count()
                        == 2
                {
                    registrar_candidates.push(f);
                }
            }
        }
    }
    let registrar = one(registrar_candidates, "official App key registration owner")?;
    Ok(HelpDefaults {
        getter,
        descriptor: first.descriptor,
        primary: first.primary,
        primary_field,
        primary_len_field,
        alternate_len_field,
        registry: first.registry,
        registry_len: first.registry_len,
        descriptor_size: first.descriptor_size,
        help_action_vtable: first.help_action_vtable,
        binding_parser,
        registrar,
        secondary: Some(second),
        inline_parser: false,
    })
}

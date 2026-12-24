//! Native gateway descriptor -> initialized borrowed event call-site proof for NotificationRules.
//! Immutable image only. This does not classify optimistic/server/replay events, normalize a
//! Vencord Message, expose a Store, install a hook or supply native callback ownership.
use crate::{gateway_dispatch_locators, reference_scan::ReferenceScan};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use std::collections::BTreeSet;

#[derive(Debug)]
pub struct InitializedInput {
    pub create_handler: usize,
    pub create_success_niche: u64,
    pub(crate) domains: Vec<(usize, usize)>,
    pub registry_initializer: usize,
    pub registry_builder: usize,
    pub registry_lookup: usize,
    pub registry_global: usize,
    pub constructor: usize,
    pub invoker: usize,
    pub invoke_site: usize,
    pub indirect_dispatch_slot: usize,
    /// File forwarder or current value of the independently identified loader dispatch slot.
    /// Attachment must check the executable mapping and the unchanged live slot again.
    pub indirect_dispatch_stub: usize,
    /// Four explicit initialized stack stores: borrowed name ptr/len, then JSON ptr/len.
    pub input_stores: [usize; 4],
    pub event_stack_offset: usize,
}

/// Current-build bodies, selected by the profile that matched the MESSAGE_CREATE handler.
/// Phoenix 2.0.102170 keeps lengths and instruction layout; relocated addresses differ.
struct Profile {
    builder: &'static str,
    capture: &'static str,
    once: &'static str,
    lookup: &'static str,
    constructor: &'static str,
    invoker: &'static str,
}

const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        builder: "69918cb3e04d2a43317d12bc096bafba153842ed73fe95aeb8a1418642446cd9",
        capture: "5fbeff72f0cc2c465c39dd8795571b8197d60ec8548e05a64998522526c7315f",
        once: "d28124c2fbb1275667353e4cb117ec0cf9d785f09d6189f166c68732fdc0ba4c",
        lookup: "d736a6eaafd72cc871061b7532c1ff38cd20bea8393485952584d4bfcf77d89b",
        constructor: "8cf877b09311eb941c68540c39a0f5755a129b513c2b7c21ec59100be6673008",
        invoker: "c0f0a0374c1d26315d2a157895cc48107595b909212ee8b39c48aec65931e376",
    },
    // 2.0.102170: the capture-forwarding thunk has no relocated operand and is unchanged.
    Profile {
        builder: "2233a2228a1d9d77591c730ef9448814be31df0415ca48c77f6fe712930eb37c",
        capture: "5fbeff72f0cc2c465c39dd8795571b8197d60ec8548e05a64998522526c7315f",
        once: "1dd804f37c75ea8aedd5bc555bfe642eaad36afd7b17f78dca6579e6c32f41cb",
        lookup: "2a9c6aa5f7cd7f53ecee80e05df2ca19131323d7d3df088b34277e7037205db2",
        constructor: "d4cf1bb93f160ef062e715f494ba3369201361a7a85addb48d40283a7c7657d0",
        invoker: "8aa326080abe811feaee08f3840558b964f8c6e36b7602113ccc9fbd394bc467",
    },
];

fn one(values: impl IntoIterator<Item = usize>, label: &str) -> Result<usize, String> {
    let values = values.into_iter().collect::<BTreeSet<_>>();
    if values.len() == 1 {
        Ok(*values.first().unwrap())
    } else {
        Err(format!(
            "native gateway {label}: {} candidates",
            values.len()
        ))
    }
}
fn body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (a, b) = image.function_bounds(address)?;
    (a == address && b - a <= 0x10000)
        .then(|| x86::disasm(image.read(a, b - a).unwrap(), a, usize::MAX))
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|line| line.text == text)
}
fn need(lines: &[Line], texts: &[&str], label: &str) -> Result<(), String> {
    if texts.iter().all(|text| has(lines, text)) {
        Ok(())
    } else {
        Err(format!("native gateway {label} changed"))
    }
}
fn hex(text: &str) -> Option<usize> {
    usize::from_str_radix(text.trim_end_matches('h'), 16).ok()
}
fn disp(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    hex(text.strip_prefix(prefix)?.strip_suffix(suffix)?)
}
fn asm_hex(value: usize) -> String {
    let value = format!("{value:X}");
    if value.starts_with(['A', 'B', 'C', 'D', 'E', 'F']) {
        format!("0{value}h")
    } else {
        format!("{value}h")
    }
}
fn direct_calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|line| line.text.starts_with("call ") && !line.text.starts_with("call qword "))
        .filter_map(|line| line.target)
        .collect()
}
fn refs(scan: &ReferenceScan<'_, '_>, target: usize) -> BTreeSet<usize> {
    scan.code_refs(target..target + 1)
        .into_iter()
        .map(|reference| reference.function)
        .collect()
}
fn descriptor(image: &Image<'_>, at: usize) -> bool {
    let Some(length) = image
        .read_usize(at + 8)
        .filter(|length| (1..=64).contains(length))
    else {
        return false;
    };
    image
        .read_usize(at)
        .and_then(|pointer| image.read(pointer, length))
        .is_some_and(|name| {
            name.iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
        })
        && image.read_usize(at + 16).is_some_and(|id| id < 1024)
        && image.read_usize(at + 32).is_some_and(|count| count <= 256)
}

/// Adds a caller construction proof to the independently validated MESSAGE_CREATE handler.
/// It proves that this native invocation initializes all four borrowed fields before calling the
/// exact registry-selected handler. It does not prove every possible caller obeys that contract,
/// that a receipt came from the network rather than replay, or that optimistic is false.
pub fn locate(image: &Image<'_>) -> Result<InitializedInput, String> {
    locate_scanned(&ReferenceScan::new(image))
}
pub fn locate_scanned(scan: &ReferenceScan<'_, '_>) -> Result<InitializedInput, String> {
    locate_dispatch(scan, None)
}

/// Official startup already binds this shared loader slot for the Settings policy call.
/// Match the same slot for the native gateway even when the loader replaces its file stub.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn locate_with_dispatch_slot(
    scan: &ReferenceScan<'_, '_>,
    dispatcher_slot: usize,
) -> Result<InitializedInput, String> {
    locate_dispatch(scan, Some(dispatcher_slot))
}

fn locate_dispatch(
    scan: &ReferenceScan<'_, '_>,
    expected_dispatch_slot: Option<usize>,
) -> Result<InitializedInput, String> {
    let create = gateway_dispatch_locators::locate_gateway_create(scan)?;
    let mut domains = BTreeSet::new();
    for &table in &create.table_slots {
        for pointer in scan.pointers_to(table) {
            let Some(at) = pointer.checked_sub(24) else {
                continue;
            };
            if !descriptor(scan, at)
                || scan.read_usize(at + 32) != Some(4)
                || scan.read_usize(at + 8) != Some(8)
                || scan.read_usize(at).and_then(|name| scan.read(name, 8)) != Some(b"messages")
            {
                continue;
            }
            let mut first = at;
            while first >= 40 && descriptor(scan, first - 40) {
                first -= 40;
            }
            let mut end = at + 40;
            while descriptor(scan, end) {
                end += 40;
            }
            domains.insert((first, end));
        }
    }
    let mut initializers = BTreeSet::new();
    for &(first, end) in &domains {
        for function in refs(scan, first) {
            let Some(lines) = body(scan, function) else {
                continue;
            };
            if lines
                .iter()
                .any(|line| line.target == Some(end) && line.text.starts_with("lea rdx,["))
                && has(&lines, "mov [rsi+20h],rax")
                && has(&lines, "movups [rsi],xmm0")
                && direct_calls(&lines).len() == 2
            {
                initializers.insert((function, first, end));
            }
        }
    }
    let current = initializers.is_empty();
    let build = gateway_dispatch_locators::current_build(scan, create.handler);
    let profile = match (current, build) {
        (true, Some(build)) => Some(&PROFILES[build]),
        (true, None) => return Err("current native gateway build profile unavailable".into()),
        (false, _) => None,
    };
    let (registry_initializer, registry_builder, registry_lookup, registry_global) =
        if let Some(profile) = profile {
            current_registry(scan, &domains, profile)?
        } else {
            legacy_registry(scan, &initializers)?
        };
    let constructor = one(
        refs(scan, registry_lookup).into_iter().filter(|&function| {
            body(scan, function).is_some_and(|lines| {
                direct_calls(&lines).first() == Some(&registry_lookup)
                    && direct_calls(&lines).len() == 2
                    && [
                        "mov rsi,rdx",
                        "mov rdi,rcx",
                        "mov rdx,r8",
                        "mov r8,r9",
                        "mov rax,rdi",
                    ]
                    .iter()
                    .all(|text| has(&lines, text))
                    && has(&lines, "mov [rsp+20h],r15")
                    && has(&lines, "mov r9,rbx")
                    && has(&lines, "mov rdx,rsi")
            })
        }),
        "borrowed event constructor",
    )?;
    let construction = if let Some(profile) = profile {
        current_body(scan, constructor, profile.constructor).ok_or("current native gateway borrowed event constructor changed")?
    } else {
        body(scan, constructor).unwrap()
    };
    let allocation = construction
        .iter()
        .find_map(|line| line.text.strip_prefix("sub rsp,").and_then(hex))
        .ok_or("native gateway constructor frame missing")?;
    let pushes = construction
        .iter()
        .take_while(|line| !line.text.starts_with("sub rsp,"))
        .filter(|line| line.text.starts_with("push "))
        .count();
    let fifth = allocation + pushes * 8 + 0x28;
    need(
        &construction,
        &[
            &format!("mov rbx,[rsp+{}]", asm_hex(fifth)),
            &format!("mov r15,[rsp+{}]", asm_hex(fifth + 8)),
        ],
        "constructor borrowed JSON parameters",
    )?;
    let invoker = direct_calls(&construction)[1];
    let invoke = if let Some(profile) = profile {
        current_body(scan, invoker, profile.invoker)
            .ok_or("current native gateway invoker changed")?
    } else {
        body(scan, invoker).ok_or("native gateway invoker missing")?
    };
    need(
        &invoke,
        &[
            "mov rbx,r9",
            "mov r15,r8",
            "mov rdi,rdx",
            "mov rsi,rcx",
            "mov r12,[r8+10h]",
            "mov r14,[r15]",
            "mov r15,[r15+8]",
        ],
        "invoker descriptor name/handler flow",
    )?;
    let mut sites = Vec::new();
    for window in invoke.windows(11) {
        let Some(event_stack_offset) = disp(&window[0].text, "mov [rbp+", "],r14") else {
            continue;
        };
        if window[1].text != format!("mov [rbp+{}],r15", asm_hex(event_stack_offset + 8))
            || window[2].text != format!("mov [rbp+{}],rbx", asm_hex(event_stack_offset + 16))
            || window[3].text != format!("mov [rbp+{}],r13", asm_hex(event_stack_offset + 24))
            || !window[4].text.starts_with("mov byte ptr [rbp+")
            || !window[5].text.starts_with("lea rcx,[rbp-")
            || window[6].text != format!("lea r8,[rbp+{}]", asm_hex(event_stack_offset))
            || !window[7].text.starts_with("lea r9,[rbp+")
            || window[8].text != "mov rdx,rdi"
            || window[9].text != "mov rax,r12"
            || !window[10].text.starts_with("call qword ptr [")
        {
            continue;
        }
        let Some(indirect_dispatch_slot) = window[10].target else {
            continue;
        };
        if expected_dispatch_slot.is_some_and(|expected| expected != indirect_dispatch_slot) {
            continue;
        }
        if !scan
            .segments
            .iter()
            .any(|segment| !segment.executable && segment.contains(indirect_dispatch_slot))
            || scan.read_usize(indirect_dispatch_slot).is_none()
        {
            continue;
        }
        let Some(indirect_dispatch_stub) = scan.read_usize(indirect_dispatch_slot) else {
            continue;
        };
        if scan.is_code(indirect_dispatch_stub) {
            if scan.read(indirect_dispatch_stub, 2) != Some(&[0xff, 0xe0]) {
                continue;
            }
        } else if expected_dispatch_slot.is_none() || indirect_dispatch_stub == 0 {
            continue;
        }
        sites.push((
            window[10].addr,
            indirect_dispatch_slot,
            indirect_dispatch_stub,
            event_stack_offset,
            [
                window[0].addr,
                window[1].addr,
                window[2].addr,
                window[3].addr,
            ],
        ));
    }
    if sites.len() != 1 {
        return Err(format!(
            "native gateway initialized input call: {} candidates",
            sites.len()
        ));
    }
    let (
        invoke_site,
        indirect_dispatch_slot,
        indirect_dispatch_stub,
        event_stack_offset,
        input_stores,
    ) = sites[0];
    let allocation = invoke
        .iter()
        .find_map(|line| line.text.strip_prefix("sub rsp,").and_then(hex))
        .ok_or("native gateway invoker frame missing")?;
    let pushes = invoke
        .iter()
        .take_while(|line| !line.text.starts_with("sub rsp,"))
        .filter(|line| line.text.starts_with("push "))
        .count();
    let bias = invoke
        .iter()
        .find_map(|line| disp(&line.text, "lea rbp,[rsp+", "]"))
        .ok_or("native gateway invoker frame base missing")?;
    let fifth = (allocation + pushes * 8 + 0x28)
        .checked_sub(bias)
        .ok_or("native gateway invoker frame overflow")?;
    if !has(&invoke, &format!("mov r13,[rbp+{}]", asm_hex(fifth))) {
        return Err("native gateway initialized JSON length source changed".into());
    }
    Ok(InitializedInput {
        domains: domains.into_iter().collect(),
        create_handler: create.handler,
        create_success_niche: create.success_niche,
        registry_initializer,
        registry_builder,
        registry_lookup,
        registry_global,
        constructor,
        invoker,
        invoke_site,
        indirect_dispatch_slot,
        indirect_dispatch_stub,
        input_stores,
        event_stack_offset,
    })
}

fn legacy_registry(
    scan: &ReferenceScan<'_, '_>,
    initializers: &BTreeSet<(usize, usize, usize)>,
) -> Result<(usize, usize, usize, usize), String> {
    if initializers.len() != 1 {
        return Err(format!(
            "native gateway registry initialization: {} candidates",
            initializers.len()
        ));
    }
    let (registry_initializer, first, end) = *initializers.first().unwrap();
    let init = body(scan, registry_initializer).unwrap();
    let registry_builder = *direct_calls(&init)
        .first()
        .ok_or("native gateway registry builder missing")?;
    let build =
        body(scan, registry_builder).ok_or("native gateway registry builder body missing")?;
    need(
        &build,
        &[
            "mov r15,[rdi]",
            "mov r12,[rdi+8]",
            "mov rdx,[rbx+10h]",
            "mov [rdi+rax-20h],r15",
            "mov [r8-18h],r12",
            "mov [r8-10h],rdx",
        ],
        "registry name/handler ownership",
    )?;
    let count = (end - first) / 40;
    if !has(&build, &format!("cmp r9,{}", asm_hex(count))) {
        return Err("native gateway registry domain iteration changed".into());
    }
    // The builder's duplicate-name branch advances without replacing the existing static entry.
    if !build.windows(3).any(|window| {
        window[0].text.starts_with("call ")
            && window[1].text == "test eax,eax"
            && window[2].text.starts_with("je ")
            && window[2].target.is_some_and(|target| {
                build
                    .iter()
                    .any(|line| line.addr == target && line.text == "mov rdi,[rbp-10h]")
            })
    }) {
        return Err("native gateway registry duplicate-name preservation changed".into());
    }
    let vtable = one(
        scan.pointers_to(registry_initializer)
            .into_iter()
            .filter_map(|slot| slot.checked_sub(24))
            .filter(|&table| {
                scan.read_usize(table + 8) == Some(8)
                    && scan.read_usize(table + 16) == Some(8)
                    && scan.read_usize(table + 24) == Some(registry_initializer)
                    && scan.read_usize(table + 32) == Some(registry_initializer)
            }),
        "registry initializer vtable",
    )?;
    let once = one(
        refs(scan, vtable).into_iter().filter(|&function| {
            body(scan, function).is_some_and(|lines| {
                has(&lines, "mov eax,[rcx+28h]")
                    && lines.iter().any(|line| {
                        line.target == Some(vtable) && line.text.starts_with("lea r9,[")
                    })
            })
        }),
        "registry once initializer",
    )?;
    let registry_lookup = one(
        refs(scan, once).into_iter().filter(|&function| {
            body(scan, function).is_some_and(|lines| {
                [
                    "mov [rsi],rbx",
                    "mov [rsi+8],rdi",
                    "mov [rsi+10h],r14",
                    "mov [rsi+18h],bpl",
                    "mov r14,[rax+r12-10h]",
                ]
                .iter()
                .all(|text| has(&lines, text))
            })
        }),
        "registry lookup",
    )?;
    let lookup = body(scan, registry_lookup).unwrap();
    need(
        &lookup,
        &["mov rdi,r8", "mov rbx,rdx", "mov rsi,rcx"],
        "lookup borrowed name source",
    )?;
    let registry_global = one(
        lookup
            .windows(2)
            .filter(|window| {
                window[1].target == Some(once)
                    && window[1].text.starts_with("call ")
                    && window[0].text.starts_with("lea rcx,[")
            })
            .filter_map(|window| window[0].target),
        "registry global",
    )?;
    if !lookup
        .iter()
        .any(|line| line.target == Some(registry_global) && line.text.starts_with("mov rax,["))
    {
        return Err("native gateway lookup handler map changed".into());
    }
    Ok((
        registry_initializer,
        registry_builder,
        registry_lookup,
        registry_global,
    ))
}

fn current_body(scan: &ReferenceScan<'_, '_>, f: usize, digest: &str) -> Option<Vec<Line>> {
    let (a, b) = scan.function_bounds(f)?;
    let len = b.checked_sub(a)?;
    if a != f
        || len == 0
        || len > 0x10000
        || embercord_core::install::sha256(scan.read(a, len)?) != digest
    {
        return None;
    }
    body(scan, f)
}

fn current_registry(
    scan: &ReferenceScan<'_, '_>,
    domains: &BTreeSet<(usize, usize)>,
    profile: &Profile,
) -> Result<(usize, usize, usize, usize), String> {
    let scopes = domains
        .iter()
        .flat_map(|&(begin, _)| refs(scan, begin))
        .collect::<BTreeSet<_>>();
    // The current once initializer inlines the complete registry builder. It
    // consumes the primary descriptors in 40-byte steps, maps supplemental
    // domains through a second table of the same length, and never replaces an
    // existing name. Each 32-byte entry retains name pointer, length and handler.
    let mut builders = scopes
        .into_iter()
        .filter_map(|f| current_body(scan, f, profile.builder).map(|code| (f, code)));
    let (builder, code) = builders
        .next()
        .ok_or("current native gateway registry builder changed")?;
    if builders.next().is_some() || domains.len() != 2 {
        return Err("current native gateway registry domains ambiguous".into());
    }
    let mut joined_domains = 0;
    for &(begin, end) in domains {
        if end - begin != 59 * 40 {
            return Err("current native gateway registry domain iteration changed".into());
        }
        let primary = code
            .iter()
            .any(|l| l.text.starts_with("lea rax,[") && l.target == Some(begin))
            && code
                .iter()
                .any(|l| l.text.starts_with("lea rax,[") && l.target == Some(end));
        let supplemental = code
            .iter()
            .any(|l| l.text.starts_with("lea r10,[") && l.target == Some(begin))
            && code
                .iter()
                .any(|l| l.text.starts_with("lea rsi,[") && l.target == Some(begin))
            && has(&code, "cmp r9,3Bh");
        if primary == supplemental {
            return Err("current native gateway registry domain ownership changed".into());
        }
        joined_domains += usize::from(primary);
    }
    if joined_domains != 1 {
        return Err("current native gateway primary registry changed".into());
    }

    // FnOnce reaches the same builder through its capture-forwarding thunk.
    let vtable =
        one(
            scan.pointers_to(builder)
                .into_iter()
                .filter_map(|field| field.checked_sub(32))
                .filter(|&table| {
                    scan.read_usize(table) == Some(0)
                    && scan.read_usize(table + 8) == Some(8)
                    && scan.read_usize(table + 16) == Some(8)
                    && scan.read_usize(table + 24).and_then(|f| current_body(
                        scan, f, profile.capture,
                    )).is_some_and(|b| direct_calls(&b) == [builder])
                }),
            "current registry capture table",
        )?;
    let once = one(
        refs(scan, vtable)
            .into_iter()
            .filter(|&f| current_body(scan, f, profile.once).is_some()),
        "current registry once initializer",
    )?;
    let lookup = one(
        refs(scan, once)
            .into_iter()
            .filter(|&f| current_body(scan, f, profile.lookup).is_some()),
        "current registry lookup",
    )?;
    let code = body(scan, lookup).ok_or("current registry lookup unavailable")?;
    let global = one(
        code.windows(2).filter_map(|w| {
            (w[0].text.starts_with("lea rcx,[")
                && w[1].target == Some(once)
                && w[1].text.starts_with("call "))
            .then_some(w[0].target)
            .flatten()
        }),
        "current registry global",
    )?;
    if !code
        .iter()
        .any(|l| l.text.starts_with("mov rax,[") && l.target == Some(global))
    {
        return Err("current registry lookup handler map changed".into());
    }
    Ok((builder, builder, lookup, global))
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;

    fn changed<'a>(image: &'a Image<'_>, at: usize) -> Image<'a> {
        Image {
            path: image.path.clone(),
            build_id: None,
            pdata: image.pdata,
            eh_frame_hdr: image.eh_frame_hdr,
            arm_exidx: image.arm_exidx,
            pointer_width: image.pointer_width,
            segments: image
                .segments
                .iter()
                .map(|segment| Segment {
                    addr: segment.addr,
                    executable: segment.executable,
                    writable: segment.writable,
                    bytes: if segment.contains(at) {
                        let mut bytes = segment.bytes.to_vec();
                        bytes[at - segment.addr] ^= 1;
                        Cow::Owned(bytes)
                    } else {
                        Cow::Borrowed(segment.bytes.as_ref())
                    },
                })
                .collect(),
        }
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn current_borrowed_gateway_call_and_complete_owner_checks() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable fixture");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let scan = ReferenceScan::new(image);
        let create = gateway_dispatch_locators::locate_gateway_create(image).unwrap();
        let found = locate_scanned(&scan).unwrap();
        let with_slot = locate_dispatch(&scan, Some(found.indirect_dispatch_slot)).unwrap();
        assert_eq!(found.invoke_site, with_slot.invoke_site);
        assert!(locate_dispatch(&scan, Some(found.indirect_dispatch_slot + 8)).is_err());
        assert_eq!(create.handler, found.create_handler);
        assert_eq!(create.success_niche, u64::MAX - 1);
        assert_eq!(
            (
                create.name_pointer,
                create.name_length,
                create.json_pointer,
                create.json_length
            ),
            (0, 8, 16, 24)
        );
        assert_eq!(found.registry_initializer, found.registry_builder);
        let code = body(image, create.handler).unwrap();
        let probe = direct_calls(&code)[0];
        let error = code
            .windows(4)
            .find_map(|w| {
                (w[0].text == "mov r8,[rbp+0FE8h]" && w[2].text == "mov rdx,r15")
                    .then_some(w[3].target)
                    .flatten()
            })
            .unwrap();
        let cases = [
            (probe, "register-preserving stack probe"),
            (error, "borrowed error name helper"),
            (create.parser_fields, "borrowed parser schema"),
            (found.registry_builder, "descriptor registration"),
            (found.input_stores[3], "fourth initialized field"),
            (found.indirect_dispatch_stub, "file dispatch forwarder"),
        ];
        println!("verified signed borrowed gateway call {found:#x?}");
        drop(scan);
        for (address, label) in cases {
            let altered = changed(image, address);
            let result = locate_scanned(&ReferenceScan::new(&altered));
            assert!(result.is_err(), "{label}");
            println!("{label}: {}", result.unwrap_err());
        }
    }
}

//! Immutable producer evidence only: no hook, live read, native call or image write.
//! This does not cover queued/replayed or already in-flight science submissions.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerAbi {
    /// Microsoft x64 entry RSP offset, including return address and shadow space.
    pub name_length_stack: usize,
    pub properties_stack: usize,
    pub output_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropertyLayout {
    pub map_bytes: usize,
    pub entries_pointer: usize,
    pub entries_length: usize,
    pub entry_stride: usize,
    pub key_pointer: usize,
    pub key_length: usize,
    pub value: usize,
    pub null_tag: u64,
    pub string_tag: u64,
    pub string_pointer: usize,
    pub string_length: usize,
}

/// Ordinary callsite ABI: AL nonzero rejects through the producer's original cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrecheckCall {
    pub site: usize,
    pub expected: [u8; 5],
    pub properties_frame: i32,
    pub prefix: [u8; 7],
    /// Immutable local-definition witness for the transitive added-argument proof.
    pub r9_definition: usize,
}

/// Returned addresses are evidence, not callable Rust function pointers or patch instructions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScienceProducer {
    pub producer: usize,
    pub producer_end: usize,
    pub precheck: usize,
    pub gate: PrecheckCall,
    pub decision_branch: usize,
    pub expected_branch: [u8; 2],
    /// Interior block: valid only with the producer's established stack/register state.
    pub native_reject_entry: usize,
    pub map_drop: usize,
    pub tagged_value_drop: usize,
    pub map_get: usize,
    pub value_serializer: usize,
    pub abi: ProducerAbi,
    pub properties: PropertyLayout,
    /// Exact-name event witnesses: legacy wrappers or current trait name-getter leaves.
    pub badge_wrappers: [usize; 5],
}

const BADGE_EVENTS: [&[u8]; 5] = [
    b"launch_game",
    b"running_game_heartbeat",
    b"media_session_joined",
    b"video_stream_started",
    b"video_stream_ended",
];

fn require(value: bool, label: &str) -> Result<(), String> {
    value
        .then_some(())
        .ok_or_else(|| format!("science producer: {label}"))
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    require(
        values.len() == 1,
        &format!("{label}: expected one, found {}", values.len()),
    )?;
    Ok(values.remove(0))
}
fn body(image: &Image<'_>, address: usize) -> Result<Vec<x86::Line>, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or("science producer: unwind bounds")?;
    require(
        start == address && end > start && end - start < 0x5000 && image.is_code(start),
        "function extent",
    )?;
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("science producer: code mapping")?,
        start,
        usize::MAX,
    ))
}
fn shape(line: &x86::Line, expected: &str) -> bool {
    match expected {
        "@call" => line.len == 5 && line.text.starts_with("call ") && line.target.is_some(),
        "@jmp" | "@je" | "@jne" | "@js" | "@jns" => {
            line.text.starts_with(&format!("{} ", &expected[1..])) && line.target.is_some()
        }
        "@lea-rdx" | "@lea-r9" | "@lea-rcx" => {
            line.text.starts_with(&format!("lea {},[", &expected[5..])) && line.target.is_some()
        }
        _ => line.text == expected,
    }
}
fn seq(lines: &[x86::Line], shapes: &[&str], label: &str) -> Result<usize, String> {
    one(
        lines
            .windows(shapes.len())
            .enumerate()
            .filter_map(|(i, w)| w.iter().zip(shapes).all(|(l, s)| shape(l, s)).then_some(i))
            .collect(),
        label,
    )
}
fn target(line: &x86::Line) -> Result<usize, String> {
    line.target
        .ok_or_else(|| "science producer: decoded target".into())
}
fn at(lines: &[x86::Line], address: usize) -> Result<usize, String> {
    one(
        lines
            .iter()
            .enumerate()
            .filter_map(|(i, l)| (l.addr == address).then_some(i))
            .collect(),
        "instruction boundary",
    )
}
fn readonly(image: &Image<'_>, address: usize, len: usize) -> bool {
    image.segments.iter().any(|s| {
        !s.executable
            && !s.writable
            && s.contains(address)
            && address
                .checked_add(len)
                .zip(s.addr.checked_add(s.bytes.len()))
                .is_some_and(|(a, b)| a <= b)
    })
}
fn constant(image: &Image<'_>, address: usize, value: &[u8]) -> bool {
    readonly(image, address, value.len()) && image.read(address, value.len()) == Some(value)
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

fn offset(text: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let value = text.strip_prefix(prefix)?.strip_suffix(suffix)?;
    match value.strip_suffix('h') {
        Some(hex) => usize::from_str_radix(hex, 16).ok(),
        None => value.parse().ok(),
    }
}

fn r9_access(text: &str) -> Option<(u8, u8)> {
    // Only these scalar instructions occur in this complete validated call chain. Unknown
    // implicit-control/system instructions must not masquerade as having no R9 input.
    let mnemonic = text.split_whitespace().next()?;
    if !matches!(
        mnemonic,
        "push"
            | "pop"
            | "sub"
            | "add"
            | "mov"
            | "cmp"
            | "test"
            | "shl"
            | "shr"
            | "xor"
            | "and"
            | "inc"
            | "dec"
            | "xchg"
            | "bswap"
            | "sbb"
            | "lea"
            | "setne"
            | "je"
            | "jne"
            | "jb"
            | "jmp"
            | "call"
            | "ret"
            | "nop"
    ) {
        return None;
    }
    if !text
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|word| matches!(word, "r9" | "r9d" | "r9w" | "r9b" | "r9l"))
    {
        return Some((0, 0));
    }
    match text {
        "mov r9,r8" => Some((0, 7)),
        "shr r9,3" | "shr r9,2" | "dec r9" => Some((7, 7)),
        _ => None,
    }
}

fn validate_added_argument(
    scan: &ReferenceScan<'_, '_>,
    precheck: &[x86::Line],
) -> Result<usize, String> {
    let comparator = body(scan, target(&precheck[12])?)?;
    let call = seq(
        &comparator,
        &[
            "mov rcx,[rdi+r15]",
            "mov rdx,rbx",
            "mov r8,r14",
            "@call",
            "test eax,eax",
            "@je",
        ],
        "existing precheck name comparison ABI",
    )?;
    require(
        comparator
            .iter()
            .filter(|l| l.text.starts_with("call "))
            .count()
            == 1,
        "complete precheck comparison call chain",
    )?;
    let bytes = crate::register_flow::bounded_leaf(scan, target(&comparator[call + 3])?, 1024, 256)
        .ok_or("science producer: complete bounded byte-comparison leaf")?;
    require(
        bytes.first().is_some_and(|l| l.text == "sub rdx,rcx")
            && bytes.get(1).is_some_and(|l| l.text == "cmp r8,8")
            && bytes.last().is_some_and(|l| l.text == "ret")
            && !bytes.iter().any(|l| l.text.starts_with("call ")),
        "complete native byte-comparison leaf",
    )?;
    for code in [precheck, comparator.as_slice(), bytes.as_slice()] {
        require(
            crate::register_flow::proves_local_definitions(code, r9_access, None),
            "transitive precheck must not read incoming R9",
        )?;
    }
    bytes
        .iter()
        .find(|l| l.text == "mov r9,r8")
        .map(|l| l.addr)
        .ok_or_else(|| "science producer: byte comparison R9 definition".into())
}

struct Wrapper {
    address: usize,
    precheck: usize,
    producer: usize,
    converter: usize,
    output_drop: usize,
}

fn wrapper(
    scan: &ReferenceScan<'_, '_>,
    address: usize,
    name: &[u8],
    anchor: usize,
) -> Result<Wrapper, String> {
    let code = body(scan, address)?;
    let len_r8 = format!("mov r8d,{}", imm(name.len()));
    let len_stack = format!("mov qword ptr [rsp+20h],{}", imm(name.len()));
    let expected = [
        "push rbp",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,0F8h",
        "lea rbp,[rsp+80h]",
        "mov qword ptr [rbp+70h],0FFFFFFFFFFFFFFFEh",
        "mov rdi,rdx",
        "mov rsi,rcx",
        "@lea-rdx",
        &len_r8,
        "@call",
        "test al,al",
        "@jne",
        "lea rbx,[rbp+10h]",
        "mov rcx,rbx",
        "mov rdx,rdi",
        "@call",
        "lea rdi,[rbp-38h]",
        "mov rcx,rdi",
        "mov rdx,rbx",
        "@call",
        "mov dword ptr [rbp+30h],0FFFFFFFEh",
        "mov [rsp+40h],rbx",
        "mov [rsp+28h],rdi",
        "mov byte ptr [rsp+38h],1",
        "mov byte ptr [rsp+30h],0",
        &len_stack,
        "@lea-r9",
        "lea rcx,[rbp+58h]",
        "mov rdx,rsi",
        "xor r8d,r8d",
        "@call",
        "cmp qword ptr [rbp+58h],0FFFFFFFFFFFFFFFFh",
        "@je",
        "lea rcx,[rbp+58h]",
        "@call",
        "nop",
        "lea rcx,[rbp+58h]",
        "@call",
        "nop",
        "add rsp,0F8h",
        "pop rbx",
        "pop rdi",
        "pop rsi",
        "pop rbp",
        "ret",
    ];
    require(
        code.len() == expected.len() && seq(&code, &expected, "full badge wrapper")? == 0,
        "badge wrapper complete extent",
    )?;
    require(
        target(&code[9])? == anchor
            && target(&code[28])? == anchor
            && target(&code[13])? == code[41].addr
            && target(&code[34])? == code[41].addr,
        "wrapper same event and native no-output edges",
    )?;
    Ok(Wrapper {
        address,
        precheck: target(&code[11])?,
        producer: target(&code[32])?,
        converter: target(&code[21])?,
        output_drop: target(&code[39])?,
    })
}

/// All five distinct exact-name witnesses must resolve to the same producer/precheck/converter.
/// Every later address comes from those decoded relationships or a unique static wire fragment.
fn locate_profile(scan: &ReferenceScan<'_, '_>, current: bool) -> Result<ScienceProducer, String> {
    let pick =
        |legacy: &'static str, official: &'static str| if current { official } else { legacy };
    require(scan.pointer_width == 8, "requires 64-bit image")?;
    let wrappers = if current {
        current_wrappers(scan)?
    } else {
        let mut wrappers = Vec::new();
        for name in BADGE_EVENTS {
            let mut candidates = Vec::new();
            for anchor in scan.find_bytes(name) {
                if !constant(scan, anchor, name) {
                    continue;
                }
                let functions = scan
                    .code_refs(anchor..anchor + 1)
                    .into_iter()
                    .map(|r| r.function)
                    .collect::<std::collections::BTreeSet<_>>();
                for address in functions {
                    if let Ok(found) = wrapper(scan, address, name, anchor) {
                        candidates.push(found);
                    }
                }
            }
            wrappers.push(one(candidates, "unique exact-name native wrapper")?);
        }
        wrappers
    };
    let first = &wrappers[0];
    require(
        wrappers.iter().all(|w| {
            w.precheck == first.precheck
                && w.producer == first.producer
                && w.converter == first.converter
                && w.output_drop == first.output_drop
        }),
        "shared producer ABI",
    )?;
    require(
        wrappers
            .iter()
            .map(|w| w.address)
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == 5,
        "distinct event wrappers",
    )?;
    let precheck = body(scan, first.precheck)?;
    let check_shapes = [
        "sub rsp,38h",
        "mov [rsp+28h],rdx",
        "mov [rsp+30h],r8",
        "mov al,1",
        pick("cmp byte ptr [rcx+5CCh],1", "cmp byte ptr [rcx+6B5h],1"),
        "@jne",
        pick("mov al,[rcx+5CBh]", "mov al,[rcx+6B3h]"),
        "test al,al",
        "@je",
        "@lea-rdx",
        "lea rcx,[rsp+28h]",
        "mov r8d,5",
        "@call",
        "@jmp",
        "xor eax,eax",
        "add rsp,38h",
        "ret",
    ];
    require(
        precheck.len() == check_shapes.len()
            && seq(&precheck, &check_shapes, "complete native precheck")? == 0
            && target(&precheck[5])? == precheck[15].addr
            && target(&precheck[8])? == precheck[14].addr
            && target(&precheck[13])? == precheck[15].addr,
        "precheck same return edges",
    )?;
    let r9_definition = validate_added_argument(scan, &precheck)?;
    let current_list = target(&precheck[9])?;
    verify_event_table(scan, current_list)?;
    let code = body(scan, first.producer)?;
    let mut prefix = vec![
        "push rbp",
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push rsi",
        "push rdi",
        "push rbx",
        pick("sub rsp,248h", "sub rsp,2D8h"),
        "lea rbp,[rsp+80h]",
        pick(
            "mov qword ptr [rbp+1C0h],0FFFFFFFFFFFFFFFEh",
            "mov qword ptr [rbp+250h],0FFFFFFFFFFFFFFFEh",
        ),
        "mov r12,r9",
        pick("mov [rbp+1B7h],r8b", "mov [rbp+241h],r8b"),
        "mov r14,rdx",
        "mov r15,rcx",
        pick("mov r13,[rbp+230h]", "mov r13,[rbp+2C0h]"),
        pick("mov [rbp-20h],r9", "mov [rbp-30h],r9"),
        pick("mov [rbp-18h],r13", "mov [rbp-28h],r13"),
        pick("mov byte ptr [rbp+1BCh],1", "mov byte ptr [rbp+24Ah],1"),
        "mov rcx,rdx",
        "mov rdx,r9",
        "mov r8,r13",
        "@call",
        "nop",
        "test al,al",
        "@je",
        "or qword ptr [r15],0FFFFFFFFFFFFFFFFh",
        pick("mov rcx,[rbp+238h]", "mov rcx,[rbp+2C8h]"),
        "cmp qword ptr [rcx],0",
        "@js",
        "@call",
        "@jmp",
    ];
    if current {
        prefix.truncate(29);
        prefix.extend(["@jns", "@jmp"]);
    }
    require(
        seq(&code, &prefix, "full pre-rejection prefix")? == 0
            && target(&code[22])? == first.precheck,
        "no preceding producer side effects",
    )?;
    let allocation =
        offset(&code[8].text, "sub rsp,", "").ok_or("science producer: frame allocation")?;
    let frame_base =
        offset(&code[9].text, "lea rbp,[rsp+", "]").ok_or("science producer: frame base")?;
    let entry_from_frame = (8usize * 8)
        .checked_add(allocation)
        .and_then(|n| n.checked_sub(frame_base))
        .ok_or("science producer: frame arithmetic")?;
    let properties_frame = entry_from_frame
        .checked_add(0x30)
        .and_then(|n| i32::try_from(n).ok())
        .ok_or("science producer: property slot")?;
    require(
        code[27].text == format!("mov rcx,[rbp+{}]", imm(properties_frame as usize))
            && code[15].text == format!("mov r13,[rbp+{}]", imm(entry_from_frame + 0x28)),
        "original entry arguments at the callsite",
    )?;
    let mut gate_prefix = [0x4c, 0x8b, 0x8d, 0, 0, 0, 0];
    gate_prefix[3..].copy_from_slice(&properties_frame.to_le_bytes());
    let mut cleanup_shapes = vec![
        pick("mov rcx,[rbp+238h]", "mov rcx,[rbp+2C8h]"),
        "cmp qword ptr [rcx],0",
        "@jns",
        "@call",
        "mov rax,r15",
        pick("add rsp,248h", "add rsp,2D8h"),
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
    ];
    if current {
        cleanup_shapes.pop();
    }
    let cleanup = seq(
        &code,
        &cleanup_shapes,
        "native tagged cleanup and complete epilogue",
    )?;
    let map_index = if current {
        at(&code, target(&code[29])?)?
    } else {
        30
    };
    require(
        cleanup + cleanup_shapes.len() == code.len()
            && target(&code[cleanup + 2])? == code[cleanup + 4].addr
            && target(&code[25])? == code[if current { 31 } else { 32 }].addr
            && code[if current { 31 } else { 32 }].text
                == pick("mov byte ptr [rbp+1BCh],1", "mov byte ptr [rbp+24Ah],1"),
        "reject paths converge on established native epilogue",
    )?;
    if current {
        require(
            code[map_index].text.starts_with("call ")
                && code[map_index + 1].text.starts_with("jmp ")
                && target(&code[30])? == code[cleanup + 3].addr
                && target(&code[map_index + 1])? == code[cleanup + 4].addr,
            "current out-of-line map rejection and tagged rejection reach native cleanup",
        )?;
    } else {
        require(
            target(&code[29])? == code[cleanup + 3].addr
                && target(&code[31])? == code[cleanup + 4].addr,
            "legacy rejection edges",
        )?;
    }
    let map_drop = target(&code[map_index])?;
    let value_drop = target(&code[cleanup + 3])?;
    validate_cleanup(scan, map_drop, value_drop, current)?;
    let branch = scan
        .read(code[25].addr, 2)
        .ok_or("science producer: branch bytes")?;
    require(
        code[25].len == 2 && branch[0] == 0x74,
        "short native acceptance branch",
    )?;

    let converter = body(scan, first.converter)?;
    let g = if current {
        seq(
            &converter,
            &[
                "@lea-rdx",
                "lea rcx,[rbp-18h]",
                "push 8",
                "pop r8",
                "@call",
                "nop",
                "test rax,rax",
                "@je",
                "cmp qword ptr [rax],0",
                "@js",
                "mov r15,[rax+8]",
                "imul r12,[rax+10h],68h",
            ],
            "current producer map lookup witness",
        )?
    } else {
        let g = seq(
            &converter,
            &[
                "@lea-rdx",
                "push 8",
                "pop r8",
                "mov rcx,rax",
                "@call",
                "nop",
                "test rax,rax",
                "@je",
                "cmp qword ptr [rax],0",
                "@js",
                "imul rcx,[rax+10h],68h",
                "mov rax,[rax+8]",
            ],
            "producer map lookup witness",
        )?;
        g
    };
    require(
        constant(scan, target(&converter[g])?, b"location"),
        "map key identity",
    )?;
    let map_get = target(&converter[g + 4])?;
    validate_get(scan, map_get)?;
    let serializer = if current {
        validate_wire_current(scan)?
    } else {
        validate_wire(scan)?
    };
    // The positive map path transfers exactly 0x48 owned bytes; rejection precedes that move.
    let transfer_shapes = if current {
        vec![
            "mov rsi,[rbp+2C8h]",
            "cmp qword ptr [rsi],0",
            "@js",
            "push 48h",
            "pop rcx",
            "mov rax,rdi",
            "lea rdi,[rbp+0E8h]",
            "rep movsb [rdi],[rsi]",
            "mov rdi,rax",
            "xor esi,esi",
            "@jmp",
        ]
    } else {
        vec![
            pick("mov rsi,[rbp+238h]", "mov rsi,[rbp+2C8h]"),
            "cmp qword ptr [rsi],0",
            "@js",
            "push 48h",
            "pop rcx",
            pick("lea rdi,[rbp+0C8h]", "lea rdi,[rbp+0E8h]"),
            "rep movsb [rdi],[rsi]",
            "xor esi,esi",
            "@jmp",
        ]
    };
    let transfer = seq(
        &code,
        &transfer_shapes,
        "property ownership transfer after rejection",
    )?;
    validate_nonobject_normalization(scan, &code, transfer, current)?;
    Ok(ScienceProducer {
        producer: first.producer,
        producer_end: scan
            .function_bounds(first.producer)
            .ok_or("science producer: extent")?
            .1,
        precheck: first.precheck,
        gate: PrecheckCall {
            site: code[22].addr,
            expected: scan
                .read(code[22].addr, 5)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("science producer: original gate call bytes")?,
            properties_frame,
            prefix: gate_prefix,
            r9_definition,
        },
        decision_branch: code[25].addr,
        expected_branch: [branch[0], branch[1]],
        native_reject_entry: code[26].addr,
        map_drop,
        tagged_value_drop: value_drop,
        map_get,
        value_serializer: serializer,
        abi: ProducerAbi {
            name_length_stack: 0x28,
            properties_stack: 0x30,
            output_bytes: 0x18,
        },
        properties: json_property_layout(),
        badge_wrappers: std::array::from_fn(|i| wrappers[i].address),
    })
}

fn validate_nonobject_normalization(
    scan: &ReferenceScan<'_, '_>,
    code: &[x86::Line],
    transfer: usize,
    current: bool,
) -> Result<(), String> {
    let pick =
        |legacy: &'static str, official: &'static str| if current { official } else { legacy };
    let negative = at(code, target(&code[transfer + 2])?)?;
    let expected = [
        pick("mov byte ptr [rbp+1BCh],1", "mov byte ptr [rbp+24Ah],1"),
        "mov sil,1",
        pick("lea rcx,[rbp+0C8h]", "lea rcx,[rbp+0E8h]"),
        "@call",
        "nop",
    ];
    require(
        code.get(negative..negative + expected.len())
            .is_some_and(|actual| {
                actual
                    .iter()
                    .zip(expected)
                    .all(|(line, expected)| shape(line, expected))
            })
            && target(&code[transfer + if current { 10 } else { 8 }])? == code[negative + 5].addr,
        "negative original properties build a separate empty map",
    )?;
    let constructor = body(scan, target(&code[negative + 3])?)?;
    let shapes = if current {
        vec![
            "push rsi",
            "sub rsp,20h",
            "mov rsi,rcx",
            "@lea-rcx",
            "@call",
            "mov r8,rdx",
            "mov rcx,rsi",
            "mov rdx,rax",
            "add rsp,20h",
            "pop rsi",
            "@jmp",
        ]
    } else {
        vec![
            "push rsi",
            "sub rsp,20h",
            "mov rsi,rcx",
            "@call",
            "mov r8,rdx",
            "mov rcx,rsi",
            "mov rdx,rax",
            "add rsp,20h",
            "pop rsi",
            "@jmp",
        ]
    };
    require(
        constructor.len() == shapes.len()
            && seq(&constructor, &shapes, "complete empty-map constructor")? == 0,
        "empty-map constructor forwards only its output and fresh seed",
    )?;
    if current {
        let source = target(&constructor[3])?;
        require(
            readonly(scan, source, 8) && scan.read_usize(source).is_some_and(|p| scan.is_code(p)),
            "current empty-map seed source is static function table",
        )?;
        let seed = body(scan, target(&constructor[4])?)?;
        let expected = [
            "sub rsp,28h",
            "mov rax,[rcx]",
            "xor ecx,ecx",
            "@cfg",
            "test rax,rax",
            "@je",
            "mov rcx,[rax]",
            "mov rdx,[rax+8]",
            "lea r8,[rcx+1]",
            "mov [rax],r8",
            "mov rax,rcx",
            "add rsp,28h",
            "ret",
            "@lea-rcx",
            "@call",
            "ud2",
        ];
        require(
            seed.len() == expected.len()
                && seed.iter().zip(expected).all(|(l, s)| {
                    if s == "@cfg" {
                        l.text.starts_with("call qword ptr [")
                    } else {
                        shape(l, s)
                    }
                })
                && target(&seed[5])? == seed[13].addr,
            "current seed obtains a separate native thread-local pair without property borrow",
        )?;
    }
    let initialize = crate::register_flow::bounded_leaf(
        scan,
        target(&constructor[if current { 10 } else { 9 }])?,
        128,
        32,
    )
    .ok_or("science producer: bounded empty-map initializer")?;
    let shapes = [
        "mov rax,rcx",
        "mov qword ptr [rcx],0",
        "mov qword ptr [rcx+8],8",
        "mov qword ptr [rcx+10h],0",
        "@static-xmm0",
        "movups [rcx+18h],xmm0",
        "@static-xmm0",
        "movups [rcx+28h],xmm0",
        "mov [rcx+38h],rdx",
        "mov [rcx+40h],r8",
        "ret",
    ];
    require(
        initialize.get(..shapes.len()).is_some_and(|actual| {
            actual.iter().zip(shapes).all(|(line, expected)| {
                if expected == "@static-xmm0" {
                    line.text.starts_with("movups xmm0,[")
                        && line
                            .target
                            .is_some_and(|address| readonly(scan, address, 16))
                } else {
                    shape(line, expected)
                }
            })
        }),
        "empty-map initializer has zero length/capacity and no original-property borrow",
    )
}

fn validate_cleanup(
    scan: &ReferenceScan<'_, '_>,
    map_drop: usize,
    value_drop: usize,
    current: bool,
) -> Result<(), String> {
    let map = body(scan, map_drop)?;
    let m = seq(
        &map,
        &[
            "mov rax,rcx",
            "add rcx,18h",
            "mov [rbp-10h],rax",
            "lea rdx,[rax+38h]",
            "push 8",
            "pop r8",
            "push 10h",
            "pop r9",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "map hash and owned entries cleanup",
    )?;
    require(m + 14 == map.len(), "complete map cleanup tail")?;
    let entries = body(scan, target(&map[m + 13])?)?;
    let e = seq(
        &entries,
        &[
            "mov [rbp-10h],rcx",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
            "add rsp,30h",
            "pop rbp",
            "@jmp",
        ],
        "entries cleanup pair",
    )?;
    require(e + 7 == entries.len(), "complete entries cleanup tail")?;
    let values = body(scan, target(&entries[e + 1])?)?;
    let value = if current {
        current_entry_values(&values)?
    } else {
        let v = seq(
            &values,
            &[
                "lea rcx,[rsi+18h]",
                "add rsi,68h",
                "mov [rbp-10h],rsi",
                "dec rdi",
                "mov [rbp-18h],rdi",
                "@call",
                "nop",
            ],
            "owned key/value stride",
        )?;
        target(&values[v + 5])?
    };
    let d = body(scan, value)?;
    let pick = |legacy, official| if current { official } else { legacy };
    seq(
        &d,
        &[
            "mov rsi,rcx",
            pick("mov rdx,[rcx]", "mov rax,[rcx]"),
            "mov rcx,8000000000000000h",
            pick("xor rcx,rdx", "xor rcx,rax"),
            pick("test rdx,rdx", "test rax,rax"),
            "mov eax,5",
            "cmovs rax,rcx",
            "cmp rax,3",
        ],
        "recursive native value tag dispatch",
    )?;
    require(
        d.iter()
            .any(|l| shape(l, "@call") && l.target == Some(value)),
        "recursive value drop",
    )?;
    let f = target(&entries[e + 6])?;
    require(scan.is_code(f), "entry free leaf executable")?;
    // Stackless leaf has no required unwind entry. Decode its exact 28-byte extent only.
    let free = x86::disasm(
        scan.read(f, 28)
            .ok_or("science producer: entry free leaf")?,
        f,
        usize::MAX,
    );
    require(
        free.len() == 8
            && seq(
                &free,
                &[
                    "mov rax,[rcx]",
                    "test rax,rax",
                    "@je",
                    "mov rcx,[rcx+8]",
                    "imul rdx,rax,68h",
                    "mov r8d,8",
                    "@jmp",
                    "ret",
                ],
                "capacity/stride/alignment free",
            )? == 0
            && target(&free[2])? == free[7].addr
            && free[7].addr + free[7].len == f + 28,
        "exact entry free leaf",
    )?;
    let tagged = if current {
        x86::disasm(
            scan.read(value_drop, 61)
                .ok_or("science producer: current tagged drop leaf")?,
            value_drop,
            usize::MAX,
        )
    } else {
        body(scan, value_drop)?
    };
    if current {
        validate_current_tagged_drop(scan, &tagged, map_drop)?;
    } else {
        let t = seq(
            &tagged,
            &[
                "mov rax,[rcx]",
                "mov rdx,rax",
                "btc rdx,3Fh",
                "test rax,rax",
                "push 5",
                "pop rax",
                "cmovs rax,rdx",
                "cmp rax,3",
            ],
            "tagged input ownership dispatch",
        )?;
        require(t > 0, "tagged cleanup prologue")?;
    }
    let map_edge = one(
        tagged
            .iter()
            .filter(|l| shape(l, "@jmp") && l.target == Some(map_drop))
            .collect::<Vec<_>>(),
        "tagged object cleanup",
    )?;
    require(
        map_edge.addr + map_edge.len
            == tagged.last().ok_or("science producer: tagged drop")?.addr
                + tagged.last().unwrap().len,
        "tagged object drop tail",
    )?;
    Ok(())
}

fn validate_get(scan: &ReferenceScan<'_, '_>, get: usize) -> Result<(), String> {
    let code = body(scan, get)?;
    let empty = seq(
        &code,
        &[
            "mov [rsp+20h],rdx",
            "mov rbx,[rcx+10h]",
            "test rbx,rbx",
            "@je",
            "mov rsi,r8",
            "cmp rbx,1",
            "@jne",
            "mov r12,[rcx+8]",
            "cmp rsi,[r12+10h]",
            "@jne",
            "mov rdx,[r12+8]",
            "mov rcx,[rsp+20h]",
            "mov r8,rsi",
            "@call",
            "mov ecx,eax",
            "xor eax,eax",
            "test ecx,ecx",
            "@jne",
            "xor r15d,r15d",
            "imul rax,r15,68h",
            "add rax,r12",
            "add rax,18h",
            "@jmp",
        ],
        "map empty/single-entry lookup and key equality",
    )?;
    let absent = at(&code, target(&code[empty + 3])?)?;
    require(
        code[absent].text == "xor eax,eax"
            && target(&code[empty + 9])? == code[absent].addr
            && target(&code[empty + 17])? == code[absent + 1].addr
            && target(&code[empty + 22])? == code[absent + 1].addr,
        "missing keys return null; found key returns native value",
    )?;
    seq(
        &code,
        &[
            "imul rax,r15,68h",
            "cmp rsi,[r12+rax+10h]",
            "@jne",
            "add rax,r12",
            "mov rdx,[rax+8]",
            "mov rcx,[rsp+20h]",
            "mov r8,rsi",
            "@call",
            "test eax,eax",
            "@je",
        ],
        "hash-index key comparison uses same entries",
    )?;
    Ok(())
}

fn validate_wire(scan: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    let fragments = b"{\"type\":,\"properties\":{}}]}";
    let anchor = one(scan.find_bytes(fragments), "adjacent event wire fragments")?;
    require(constant(scan, anchor, fragments), "wire fragment immutable")?;
    let reference = one(
        scan.code_refs(anchor..anchor + 1),
        "wire fragment code reference",
    )?;
    let code = body(scan, reference.function)?;
    let n = seq(
        &code,
        &[
            "mov rcx,r13",
            "@lea-rdx",
            "push 8",
            "pop r8",
            "@call",
            "nop",
            "mov rdx,[rsi+30h]",
            "mov r8,[rsi+38h]",
            "mov byte ptr [rbp+1FFh],1",
            "mov rcx,r13",
            "@call",
            "nop",
            "mov byte ptr [rbp+1FFh],1",
            "mov rcx,r13",
            "@lea-rdx",
            "push 0Fh",
            "pop r8",
            "@call",
        ],
        "queued event name and properties wire fields",
    )?;
    require(
        code[n + 1].addr == reference.line.addr
            && constant(scan, target(&code[n + 14])?, b",\"properties\":{"),
        "wire field identities",
    )?;
    seq(
        &code,
        &[
            "lea rcx,[rsi+40h]",
            "mov byte ptr [rbp+1FFh],1",
            "@call",
            "nop",
        ],
        "queued event properties map",
    )?;
    let w = seq(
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
        "generic property value serialization",
    )?;
    let adapter = body(scan, target(&code[w + 4])?)?;
    require(
        adapter.len() == 12
            && seq(
                &adapter,
                &[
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
                ],
                "value serializer adapter",
            )? == 0,
        "complete serializer adapter",
    )?;
    let serializer = target(&adapter[5])?;
    let value = body(scan, serializer)?;
    let v = seq(
        &value,
        &[
            "mov rdi,rcx",
            "mov rax,[rcx]",
            "mov rcx,rax",
            "btc rcx,3Fh",
            "test rax,rax",
            "mov eax,5",
            "cmovs rax,rcx",
            "mov rsi,rdx",
            "@lea-rcx",
            "movsxd rax,[rcx+rax*4]",
            "add rax,rcx",
            "jmp rax",
        ],
        "JSON value tag table",
    )?;
    let table = target(&value[v + 8])?;
    require(readonly(scan, table, 24), "value tag table immutable")?;
    let bytes = scan
        .read(table, 24)
        .ok_or("science producer: value tag table")?;
    let edges = bytes
        .chunks_exact(4)
        .map(|b| table.checked_add_signed(i32::from_le_bytes(b.try_into().unwrap()) as isize))
        .collect::<Option<Vec<_>>>()
        .ok_or("science producer: value dispatch overflow")?;
    require(
        edges
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == 6,
        "distinct value variants",
    )?;
    for edge in &edges {
        at(&value, *edge)?;
    }
    let string = seq(
        &value,
        &[
            "mov rdx,[rdi+10h]",
            "mov r8,[rdi+18h]",
            "mov rcx,rsi",
            "add rsp,30h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "@jmp",
        ],
        "native string pointer/length serializer",
    )?;
    require(
        edges[3] == value[string].addr,
        "string tag 0x8000000000000003",
    )?;
    let null = at(&value, edges[0])?;
    require(
        shape(&value[null], "@lea-rdx")
            && constant(scan, target(&value[null])?, b"null")
            && value[null + 1].text == "mov r8d,4",
        "JSON null tag 0x8000000000000000",
    )?;
    let boolean = at(&value, edges[1])?;
    let bool_shapes = [
        "movzx eax,byte ptr [rdi+8]",
        "mov r8,rax",
        "xor r8,5",
        "@lea-rcx",
        "@lea-rdx",
        "test rax,rax",
        "cmovne rdx,rcx",
    ];
    require(
        value
            .get(boolean..boolean + bool_shapes.len())
            .is_some_and(|actual| {
                actual
                    .iter()
                    .zip(bool_shapes)
                    .all(|(line, expected)| shape(line, expected))
            })
            && constant(scan, target(&value[boolean + 3])?, b"true")
            && constant(scan, target(&value[boolean + 4])?, b"false"),
        "known Boolean tag is not a string",
    )?;
    for (edge, first, second) in [
        (edges[2], "mov rcx,rdi", "mov rdx,rsi"),
        (edges[4], "mov rcx,rsi", "mov rdx,rdi"),
    ] {
        let index = at(&value, edge)?;
        let shapes = [
            "add rdi,8",
            first,
            second,
            "add rsp,30h",
            "pop rbx",
            "pop rdi",
            "pop rsi",
            "@jmp",
        ];
        require(
            value
                .get(index..index + shapes.len())
                .is_some_and(|actual| {
                    actual
                        .iter()
                        .zip(shapes)
                        .all(|(line, expected)| shape(line, expected))
                })
                && target(&value[index + 7])? != target(&value[string + 7])?,
            "known number/array tags use independent non-string paths",
        )?;
    }
    Ok(serializer)
}

fn current_emitter(
    scan: &ReferenceScan<'_, '_>,
    entry: usize,
    witness: usize,
) -> Result<Wrapper, String> {
    let c = body(scan, entry)?;
    let expected = [
        "push r15",
        "push r14",
        "push r12",
        "push rsi",
        "push rdi",
        "push rbx",
        "sub rsp,0D8h",
        "mov rdi,r8",
        "mov rbx,rdx",
        "mov rsi,rcx",
        "mov r14,[r8+20h]",
        "mov rcx,rdx",
        "mov rax,r14",
        "@cfg",
        "mov r8,rdx",
        "mov rcx,rsi",
        "mov rdx,rax",
        "@call",
        "test al,al",
        "@jne",
        "mov rcx,rbx",
        "mov rax,r14",
        "@cfg",
        "mov r14,rax",
        "mov r15,rdx",
        "lea r12,[rsp+90h]",
        "mov rcx,r12",
        "mov rdx,rbx",
        "mov r8,rdi",
        "@call",
        "lea rax,[rsp+60h]",
        "mov dword ptr [rax+20h],0FFFFFFFEh",
        "mov [rsp+40h],rax",
        "mov [rsp+28h],r12",
        "mov [rsp+20h],r15",
        "mov byte ptr [rsp+38h],1",
        "mov byte ptr [rsp+30h],0",
        "lea rdi,[rsp+48h]",
        "mov rcx,rdi",
        "mov rdx,rsi",
        "xor r8d,r8d",
        "mov r9,r14",
        "@call",
        "mov rcx,rdi",
        "@call",
        "nop",
        "add rsp,0D8h",
        "pop rbx",
        "pop rdi",
        "pop rsi",
        "pop r12",
        "pop r14",
        "pop r15",
        "ret",
    ];
    require(
        c.len() == expected.len()
            && c.iter().zip(expected).all(|(line, text)| {
                if text == "@cfg" {
                    line.text.starts_with("call qword ptr [")
                } else {
                    shape(line, text)
                }
            }),
        "current complete borrowed event-trait emitter",
    )?;
    require(
        c[13].target == c[22].target && target(&c[19])? == c[46].addr,
        "current name getter ABI and rejected emitter epilogue",
    )?;
    let adapter = body(scan, target(&c[42])?)?;
    let expected = [
        "push rsi",
        "sub rsp,70h",
        "mov rsi,rcx",
        "movaps xmm0,[rsp+0A0h]",
        "mov al,[rsp+0B0h]",
        "mov cl,[rsp+0B8h]",
        "mov r10,[rsp+0C0h]",
        "mov [rsp+40h],r10",
        "mov [rsp+38h],cl",
        "mov [rsp+30h],al",
        "movups [rsp+20h],xmm0",
        "and qword ptr [rsp+58h],0",
        "and qword ptr [rsp+48h],0",
        "mov rcx,rsi",
        "@call",
        "mov rax,rsi",
        "add rsp,70h",
        "pop rsi",
        "ret",
    ];
    require(
        adapter.len() == expected.len()
            && seq(
                &adapter,
                &expected,
                "current full producer forwarding adapter",
            )? == 0,
        "current adapter forwards original name length and properties in arguments five and six",
    )?;
    let converter_call = target(&c[29])?;
    let thunk = x86::disasm(
        scan.read(converter_call, 5)
            .ok_or("science producer: current converter thunk")?,
        converter_call,
        1,
    );
    require(
        thunk.len() == 1
            && thunk[0].len == 5
            && thunk[0].text.starts_with("jmp ")
            && thunk[0].target == Some(converter_call + 5),
        "current exact converter alias thunk",
    )?;
    let converter = converter_call + 5;
    let convert = body(scan, converter)?;
    seq(
        &convert,
        &[
            "mov rsi,r8",
            "mov rdi,rdx",
            "mov rbx,rcx",
            "lea r14,[rbp-18h]",
            "mov rcx,r14",
            "@call",
            "mov rax,[rsi+18h]",
            "mov rcx,rdi",
            "mov rdx,r14",
        ],
        "current converter constructs native map then invokes trait serializer slot18",
    )?;
    seq(
        &convert,
        &[
            "push 48h",
            "pop rcx",
            "lea rsi,[rbp-18h]",
            "mov rdi,rbx",
            "rep movsb [rdi],[rsi]",
            "mov rax,rbx",
        ],
        "current converter returns complete owned48-byte map",
    )?;
    let out_drop = target(&c[44])?;
    let d = x86::disasm(
        scan.read(out_drop, 11)
            .ok_or("science producer: current optional output drop")?,
        out_drop,
        usize::MAX,
    );
    require(
        d.len() == 3
            && d[0].text == "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh"
            && shape(&d[1], "@jne")
            && d[2].text == "ret"
            && d[2].addr + d[2].len == out_drop + 11,
        "current complete native absent-output no-op drop",
    )?;
    Ok(Wrapper {
        address: witness,
        precheck: target(&c[17])?,
        producer: target(&adapter[14])?,
        converter,
        output_drop: out_drop,
    })
}

fn event_emitter_use(scan: &ReferenceScan<'_, '_>, reference: &x86::CodeRef) -> Option<usize> {
    if !reference.line.text.starts_with("lea r8,[") {
        return None;
    }
    let code = body(scan, reference.function).ok()?;
    let mut at = code
        .iter()
        .position(|line| line.addr == reference.line.addr)?
        + 1;
    for _ in 0..8 {
        let line = code.get(at)?;
        if shape(line, "@call") {
            return line.target;
        }
        if shape(line, "@jmp") {
            at = code.iter().position(|l| Some(l.addr) == line.target)?;
            continue;
        }
        if !(line.text.starts_with("mov rcx,")
            || line.text.starts_with("mov rdx,")
            || line.text.starts_with("lea rcx,[")
            || line.text.starts_with("lea rdx,["))
        {
            return None;
        }
        at += 1;
    }
    None
}

#[path = "privacy_event_schema.rs"]
pub(crate) mod event_schema;

/// Data offsets only. A matching record prefix does not describe the record stride,
/// queue ownership, host lifecycle or a supported delivery callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EventFields {
    pub name_offset: usize,
    pub length_offset: usize,
    pub properties_offset: usize,
}

impl EventFields {
    pub(crate) const INLINE: Self = Self {
        name_offset: 0x30,
        length_offset: 0x38,
        properties_offset: 0x40,
    };
}

fn verify_event_table(scan: &ReferenceScan<'_, '_>, current_list: usize) -> Result<(), String> {
    require(
        readonly(scan, current_list, 80),
        "precheck static event table",
    )?;
    for (i, name) in [
        b"session_start_client".as_slice(),
        b"ready_payload_received",
        b"gateway_connected",
        b"app_opened",
        b"app_background",
    ]
    .iter()
    .enumerate()
    {
        let ptr = scan
            .read_usize(current_list + i * 16)
            .ok_or("science producer: precheck table pointer")?;
        require(
            scan.read_usize(current_list + i * 16 + 8) == Some(name.len())
                && constant(scan, ptr, name),
            "precheck exact existing event table",
        )?;
    }
    Ok(())
}

fn json_property_layout() -> PropertyLayout {
    PropertyLayout {
        map_bytes: 0x48,
        entries_pointer: 8,
        entries_length: 0x10,
        entry_stride: 0x68,
        key_pointer: 8,
        key_length: 0x10,
        value: 0x18,
        null_tag: 0x8000000000000000,
        string_tag: 0x8000000000000003,
        string_pointer: 0x10,
        string_length: 0x18,
    }
}

type EventUses = [Vec<(usize, usize)>; 5];

fn named_event_uses(scan: &ReferenceScan<'_, '_>) -> Result<EventUses, String> {
    let pattern = phoenix_hook::pattern::Pattern::new("48 8D 05 ?? ?? ?? ?? BA ?? ?? ?? ?? C3");
    let mut candidates: [Vec<(usize, usize)>; 5] = std::array::from_fn(|_| Vec::new());
    for getter in scan.scan(pattern) {
        let c = x86::disasm(
            scan.read(getter, 13)
                .ok_or("science producer: current event-name leaf extent")?,
            getter,
            3,
        );
        if c.len() != 3
            || !c[0].text.starts_with("lea rax,[")
            || c[2].text != "ret"
            || c[2].addr + c[2].len != getter + 13
        {
            continue;
        }
        for (index, name) in BADGE_EVENTS.iter().enumerate() {
            if c[1].text != format!("mov edx,{}", imm(name.len()))
                || !c[0].target.is_some_and(|p| constant(scan, p, name))
            {
                continue;
            }
            for slot in scan.pointers_to(getter) {
                let Some(table) = slot.checked_sub(32) else {
                    continue;
                };
                if !readonly(scan, table, 40)
                    || scan.read_usize(table + 16) != Some(8)
                    || !scan
                        .read_usize(table + 8)
                        .is_some_and(|size| (1..=0x20000).contains(&size))
                    || !scan
                        .read_usize(table)
                        .is_some_and(|drop| scan.is_code(drop))
                    || !scan
                        .read_usize(table + 24)
                        .is_some_and(|serialize| scan.is_code(serialize))
                {
                    continue;
                }
                for reference in scan.code_refs(table..table + 1) {
                    if let Some(emitter) = event_emitter_use(scan, &reference) {
                        candidates[index].push((getter, emitter));
                    }
                }
            }
        }
    }
    Ok(candidates)
}

fn current_wrappers(scan: &ReferenceScan<'_, '_>) -> Result<Vec<Wrapper>, String> {
    let found = named_event_uses(scan)?;
    let mut result = Vec::new();
    for uses in found {
        let candidates = uses
            .into_iter()
            .map(|(getter, emitter)| {
                current_emitter(scan, emitter, getter).map_err(|error| {
                    format!("science producer: incompatible event emitter ({error})")
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        require(
            !candidates.is_empty(),
            "current exact-name trait witness missing",
        )?;
        let first = &candidates[0];
        require(
            candidates.iter().all(|w| {
                w.precheck == first.precheck
                    && w.producer == first.producer
                    && w.converter == first.converter
                    && w.output_drop == first.output_drop
            }),
            "current same-name implementations share native producer and cleanup",
        )?;
        result.push(candidates.into_iter().min_by_key(|w| w.address).unwrap());
    }
    Ok(result)
}

fn current_entry_values(c: &[x86::Line]) -> Result<usize, String> {
    let header = seq(
        c,
        &[
            "mov rax,[rcx+10h]",
            "test rax,rax",
            "@je",
            "mov rsi,[rcx+8]",
            "add rsi,68h",
            "mov ecx,1",
            "sub rcx,rax",
        ],
        "current ordered entry pointer length and negative counter",
    )?;
    let step = seq(
        c,
        &[
            "lea rcx,[rsi-50h]",
            "mov [rbp-10h],rsi",
            "@call",
            "nop",
            "mov rsi,[rbp-10h]",
            "add rsi,68h",
            "mov rcx,[rbp-8]",
            "inc rcx",
            "cmp rcx,1",
            "@jne",
        ],
        "current owned values at entry+18 stride68",
    )?;
    let key = seq(
        c,
        &[
            "mov [rbp-8],rcx",
            "mov rdx,[rsi-68h]",
            "test rdx,rdx",
            "@je",
            "mov rcx,[rsi-60h]",
            "mov r8d,1",
            "@call",
        ],
        "current ordered entry owned key capacity and pointer",
    )?;
    require(
        header < key
            && key < step
            && target(&c[step + 9])? == c[key].addr
            && c.get(step + 10)
                .is_some_and(|end| c[header + 2].target == Some(end.addr))
            && target(&c[key + 3])? == c[step].addr,
        "current empty and repeated entry drop edges",
    )?;
    target(&c[step + 2])
}

fn validate_current_tagged_drop(
    scan: &ReferenceScan<'_, '_>,
    c: &[x86::Line],
    map_drop: usize,
) -> Result<(), String> {
    let expected = [
        "mov rax,[rcx]",
        "mov rdx,rax",
        "btc rdx,3Fh",
        "test rax,rax",
        "mov eax,5",
        "cmovs rax,rdx",
        "cmp rax,3",
        "@jae",
        "ret",
        "@je",
        "cmp rax,4",
        "@jne",
        "add rcx,8",
        "@jmp",
        "add rcx,8",
        "@jmp",
        "@jmp",
    ];
    require(
        c.len() == expected.len()
            && c.iter().zip(expected).all(|(l, s)| {
                if s == "@jae" {
                    l.text.starts_with("jae ") && l.target.is_some()
                } else {
                    shape(l, s)
                }
            })
            && c.last().is_some_and(|l| l.addr + l.len == c[0].addr + 61),
        "current complete native tagged input ownership dispatcher",
    )?;
    require(
        target(&c[7])? == c[9].addr
            && target(&c[9])? == c[14].addr
            && target(&c[11])? == c[16].addr
            && target(&c[16])? == map_drop,
        "current tagged null Boolean number array string and object ownership edges",
    )?;
    require(
        scan.is_code(target(&c[13])?)
            && scan.is_code(target(&c[15])?)
            && target(&c[13])? != target(&c[15])?,
        "current strings and arrays use distinct native owned payload drops",
    )
}

fn validate_wire_current(scan: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    let fragment = one(
        scan.find_bytes(b",\"properties\":{"),
        "current properties wire literal",
    )?;
    let wire_ref = one(
        scan.code_refs(fragment..fragment + 1),
        "current properties writer",
    )?;
    let wire = body(scan, wire_ref.function)?;
    let w = seq(
        &wire,
        &[
            "mov r14,r9",
            "mov rdi,r8",
            "mov rbx,rdx",
            "mov rsi,rcx",
            "@lea-rdx",
            "mov r8d,8",
            "@call",
            "mov rcx,rsi",
            "mov rdx,rbx",
            "mov r8,rdi",
            "@call",
            "@lea-rdx",
            "mov r8d,0Fh",
            "mov rcx,rsi",
            "@call",
        ],
        "current native name and property writer arguments",
    )?;
    require(
        constant(scan, target(&wire[w + 4])?, b"{\"type\":")
            && wire[w + 11].addr == wire_ref.line.addr,
        "current type name and properties literal identities",
    )?;
    let owners = scan.code_refs(wire_ref.function..wire_ref.function + 1);
    require(
        owners.iter().any(|r| {
            let Ok(c) = body(scan, r.function) else {
                return false;
            };
            let Some(at) = c.iter().position(|l| l.addr == r.line.addr) else {
                return false;
            };
            at >= 8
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
                    .all(|(l, s)| shape(l, s))
        }),
        "current queued event supplies native name+30/+38 and properties+40",
    )?;
    let value_call = seq(
        &wire,
        &[
            "mov [rsp+38h],rsi",
            "mov rcx,rbp",
            "mov rdx,r12",
            "@call",
            "and qword ptr [rsp+30h],0",
        ],
        "current generic property value serialization",
    )?;
    let serializer = target(&wire[value_call + 3])?;
    let c = body(scan, serializer)?;
    let v = seq(
        &c,
        &[
            "mov rdi,rcx",
            "mov rax,[rcx]",
            "mov rcx,rax",
            "btc rcx,3Fh",
            "test rax,rax",
            "mov eax,5",
            "cmovs rax,rcx",
            "mov rsi,rdx",
            "@lea-rcx",
            "movsxd rax,[rcx+rax*4]",
            "add rax,rcx",
            "jmp rax",
        ],
        "current six-variant native JSON value dispatch",
    )?;
    let table = target(&c[v + 8])?;
    require(
        readonly(scan, table, 24),
        "current native value table readonly",
    )?;
    let edges = (0..6)
        .map(|i| {
            scan.read_u32(table + i * 4)
                .and_then(|offset| table.checked_add_signed(offset as i32 as isize))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("science producer: current value table mapping")?;
    require(
        edges
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            == 6,
        "current distinct native value variants",
    )?;
    for edge in &edges {
        at(&c, *edge)?;
    }
    let string = seq(
        &c,
        &[
            "mov rdx,[rdi+10h]",
            "mov r8,[rdi+18h]",
            "mov rcx,rsi",
            "@call",
            "@jmp",
        ],
        "current string pointer length and native JSON string writer",
    )?;
    require(
        edges[3] == c[string].addr,
        "current native string tag8000000000000003",
    )?;
    let null = at(&c, edges[0])?;
    require(
        c.get(null..null + 2)
            .is_some_and(|n| n[0].text == "mov rcx,rsi" && shape(&n[1], "@call")),
        "current null serializer",
    )?;
    let n = target(&c[null + 1])?;
    let leaf = x86::disasm(
        scan.read(n, 18)
            .ok_or("science producer: current null literal writer")?,
        n,
        3,
    );
    require(
        leaf.len() == 3
            && shape(&leaf[0], "@lea-rdx")
            && constant(scan, target(&leaf[0])?, b"null")
            && leaf[1].text == "mov r8d,4"
            && shape(&leaf[2], "@jmp")
            && leaf[2].addr + leaf[2].len == n + 18,
        "current complete null literal writer",
    )?;
    let boolean = at(&c, edges[1])?;
    let b = c
        .get(boolean..boolean + 7)
        .ok_or("science producer: current Boolean serializer extent")?;
    require(
        b.iter()
            .zip([
                "movzx eax,byte ptr [rdi+8]",
                "mov r8,rax",
                "xor r8,5",
                "@lea-rcx",
                "@lea-rdx",
                "test rax,rax",
                "cmovne rdx,rcx",
            ])
            .all(|(l, s)| shape(l, s))
            && constant(scan, target(&b[3])?, b"true")
            && constant(scan, target(&b[4])?, b"false"),
        "current Boolean variant is not a string",
    )?;
    for (edge, first, second) in [
        (edges[2], "mov rcx,rdi", "mov rdx,rsi"),
        (edges[4], "mov rcx,rsi", "mov rdx,rdi"),
    ] {
        let i = at(&c, edge)?;
        require(
            c.get(i..i + 5).is_some_and(|case| {
                case.iter()
                    .zip(["add rdi,8", first, second, "@call", "@jmp"])
                    .all(|(l, s)| shape(l, s))
                    && case[3].target != c[string + 3].target
            }),
            "current numeric and array payloads are independent non-string variants",
        )?;
    }
    seq(
        &c,
        &[
            "mov rsi,[rdi+8]",
            "imul rdi,[rdi+10h],68h",
            "test rdi,rdi",
            "@je",
            "lea r8,[rsi+18h]",
        ],
        "current native object serialization uses same ordered entry/value layout",
    )?;
    Ok(serializer)
}

pub fn locate_scanned(scan: &ReferenceScan<'_, '_>) -> Result<ScienceProducer, String> {
    locate_profile(scan, false).or_else(|legacy| {
        locate_profile(scan, true).map_err(|current| format!("{legacy}; current {current}"))
    })
}

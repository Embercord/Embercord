//! Native typing dots and the separate custom typing glyph renderer.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, pattern::Pattern, x86};
use std::collections::BTreeSet;

pub const PROLOGUE: Pattern =
    Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??");
pub const CONFIG_BYTES: usize = 80;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub render: usize,
    pub call: usize,
    pub return_address: usize,
    pub config_source: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypingMotion {
    pub custom_glyph: Option<CustomGlyph>,
    pub sampler: usize,
    pub prologue_len: usize,
    pub sites: [Site; 2],
    #[serde(with = "byte_template")]
    pub config: [u8; CONFIG_BYTES],
    /// (offset, width): seconds then nanoseconds for ordinary/reduced motion.
    pub duration_fields: [(usize, usize); 4],
    pub zero_branch: usize,
    pub zero_drop_call: usize,
    pub drop_element_id: usize,
    pub static_branches: [usize; 2],
    pub child_iterators: [usize; 2],
    pub closure_vtables: [usize; 2],
    #[cfg(feature = "native-development-hooks")]
    preview_candidate: Option<(usize, usize)>,
}
fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(format!(
            "typing motion {label}: expected one, found {}",
            values.len()
        ));
    }
    Ok(values.remove(0))
}
fn hex(text: &str) -> Option<usize> {
    if let Some(hex) = text.strip_suffix('h') {
        usize::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}
fn field(text: &str, prefix: &str) -> Option<usize> {
    hex(text.strip_prefix(prefix)?.strip_suffix(']')?)
}
fn frame(text: &str) -> Option<isize> {
    if let Some(value) = text.strip_prefix("rbp+") {
        return isize::try_from(hex(value)?).ok();
    }
    text.strip_prefix("rbp-")
        .and_then(hex)
        .and_then(|n| isize::try_from(n).ok())
        .map(|n| -n)
}
fn count_setup(lines: &[x86::Line], outer: usize) -> bool {
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.text.starts_with("call ") && line.target == Some(outer))
        .any(|(at, _)| {
            let before = &lines[at.saturating_sub(14)..at];
            let Some(base) = before
                .iter()
                .rev()
                .find_map(|line| frame(line.text.strip_prefix("lea rdx,[")?.strip_suffix(']')?))
            else {
                return false;
            };
            let mut stores = std::collections::BTreeMap::new();
            for line in before {
                let Some((address, value)) = line
                    .text
                    .strip_prefix("mov qword ptr [")
                    .and_then(|t| t.split_once("],"))
                else {
                    continue;
                };
                if let (Some(address), Some(value)) = (frame(address), hex(value)) {
                    stores.insert(address, value);
                }
            }
            stores.get(&(base + 32)) == Some(&0) && stores.get(&(base + 40)) == Some(&3)
        })
}
fn body(image: &Image<'_>, address: usize) -> Option<Vec<x86::Line>> {
    let (start, end) = image.function_bounds(address)?;
    if start != address || end - start > 0x5000 {
        return None;
    }
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn targets(lines: &[x86::Line]) -> BTreeSet<usize> {
    lines
        .iter()
        .filter(|line| line.text.starts_with("call ") && line.len == 5)
        .filter_map(|line| line.target)
        .collect()
}
fn anchored(image: &ReferenceScan<'_, '_>, text: &[u8]) -> BTreeSet<usize> {
    image
        .find_bytes(text)
        .into_iter()
        .flat_map(|at| image.code_refs(at..at + 1))
        .map(|reference| reference.function)
        .collect()
}
fn source(image: &Image<'_>, lines: &[x86::Line], suffix: &[u8]) -> bool {
    lines.iter().filter_map(|line| line.target).any(|at| {
        let Some(pointer) = image.read_usize(at) else {
            return false;
        };
        let Some(len) = image
            .read_usize(at + 8)
            .filter(|len| (40..=512).contains(len))
        else {
            return false;
        };
        image
            .read(pointer, len)
            .is_some_and(|text| text.ends_with(suffix))
    })
}

#[cfg(feature = "native-development-hooks")]
fn ordinary_preview_builder(image: &Image<'_>, builder: &[x86::Line], constructor: usize) -> bool {
    if !source(image, builder, b"leyline/src\\components.rs")
        || !has_exact(builder, &["mov rdi,rdx", "mov rsi,rcx", "mov rdx,[rdx]"])
        || !builder.iter().any(|line| line.text == "mov edx,[rdi+8]")
        || !has_exact(builder, &["maxss xmm1,[rdi+10h]", "movss xmm2,[rdi+0Ch]"])
    {
        return false;
    }
    // The verified constructor creates the native Leaf in a stack scratch. The final adapter
    // consumes that Leaf and writes the caller's AnyElement through the original RCX sret.
    builder.windows(6).enumerate().any(|(index, lines)| {
        lines[0].text.starts_with("call ")
            && lines[0].target == Some(constructor)
            && lines[1].text.starts_with("lea r8,[")
            && exact(&lines[2..4], &["mov rcx,rsi", "mov rdx,rdi"])
            && lines[4].text.starts_with("call ")
            && lines[5].text == "mov rax,rsi"
            && builder[..index]
                .iter()
                .all(|line| !line.text.contains("r8") && !line.text.contains("r9"))
            && lines[4]
                .target
                .and_then(|adapter| body(image, adapter))
                .is_some_and(|adapter| {
                    adapter.iter().filter_map(|line| line.target).any(|at| {
                        image.read(at, b"mana_foundation::leaf::Leaf".len())
                            == Some(b"mana_foundation::leaf::Leaf")
                    }) && targets(&adapter).into_iter().any(|target| {
                        body(image, target).is_some_and(|arena| {
                            source(image, &arena, b"gpui-pre/src\\window.rs")
                                && has_exact(&arena, &["mov [rsi],rax", "mov [rsi+8],rcx"])
                                && has_exact(
                                    &arena,
                                    &["mov [rsi+10h],rax", "mov qword ptr [rsi+18h],0"],
                                )
                        })
                    })
                })
    })
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn preview_factory(image: &Image<'_>, found: &TypingMotion) -> Option<usize> {
    let (builder, constructor) = found.preview_candidate?;
    ordinary_preview_builder(image, &body(image, builder)?, constructor).then_some(builder)
}
fn closure(image: &Image<'_>, builder: usize) -> Option<(usize, usize)> {
    let lines = body(image, builder)?;
    let mut found = BTreeSet::new();
    for callee in targets(&lines) {
        let Some(code) = body(image, callee) else {
            continue;
        };
        for window in code.windows(2) {
            if !window[0].text.starts_with("lea rax,[")
                || !window[1].text.starts_with("mov [rsi+")
                || !window[1].text.ends_with("],rax")
            {
                continue;
            }
            let Some(vtable) = window[0].target else {
                continue;
            };
            let Some(size) = image
                .read_usize(vtable + 8)
                .filter(|size| (64..=128).contains(size))
            else {
                continue;
            };
            if image.read_usize(vtable + 16) != Some(8)
                || !image.read_usize(vtable).is_some_and(|at| image.is_code(at))
            {
                continue;
            }
            let Some(callback) = image
                .read_usize(vtable + 32)
                .filter(|at| image.is_code(*at))
            else {
                continue;
            };
            if size % 8 == 0 {
                found.insert((callback, vtable));
            }
        }
    }
    (found.len() == 1).then(|| *found.first().unwrap())
}

#[derive(Clone, Copy)]
struct Sampler {
    address: usize,
    fields: [(usize, usize); 4],
    zero_branch: usize,
    drop_call: usize,
    drop_id: usize,
}
fn sampler(image: &Image<'_>, address: usize) -> Option<Sampler> {
    sampler_registers(image, address, "rsi", "rdi")
}
fn sampler_registers(
    image: &Image<'_>,
    address: usize,
    config: &str,
    seconds: &str,
) -> Option<Sampler> {
    let code = body(image, address)?;
    if PROLOGUE.find_in(image.read(address, 19)?).first() != Some(&0) {
        return None;
    }
    let mut found = Vec::new();
    for window in code.windows(23) {
        let Some(alternate_nanos) = field(&window[0].text, &format!("mov r15d,[{config}+")) else {
            continue;
        };
        let Some(normal_nanos) = field(&window[9].text, &format!("mov r15d,[{config}+")) else {
            continue;
        };
        let Some(alternate_secs) = field(&window[15].text, &format!("lea rax,[{config}+")) else {
            continue;
        };
        if window[1].text != "mov edx,r15d"
            || window[2].text != "sub edx,3B9ACA00h"
            || window[3].text != "mov eax,2"
            || window[4].text != "cmovae eax,edx"
            || window[5].text != "test eax,eax"
            || !window[6].text.starts_with("je ")
            || window[7].text != "cmp eax,1"
            || !window[8].text.starts_with("jne ")
            || window[8].target != Some(window[15].addr)
            || window[10].text != format!("mov rax,{config}")
            || window[11].text != format!("mov {seconds},[rax]")
            || window[12].text != format!("test {seconds},{seconds}")
            || window[16].text != format!("mov {seconds},[rax]")
            || window[17].text != format!("test {seconds},{seconds}")
            || window[19].text != "test r15d,r15d"
            || !window[20].text.starts_with("je ")
            || window[20].target != window[6].target
            || normal_nanos != 8
            || alternate_secs != normal_nanos + 8
            || alternate_nanos != alternate_secs + 8
        {
            continue;
        }
        let zero = window[6].target?;
        let at = code.iter().position(|line| line.addr == zero)?;
        let branch = code.get(at..at + 3)?;
        if !branch[0].text.starts_with("call ")
            || branch[1].text != "xor eax,eax"
            || !branch[2].text.starts_with("jmp ")
        {
            continue;
        }
        let drop_id = branch[0].target?;
        let destructor = body(image, drop_id)?;
        if !destructor
            .iter()
            .any(|line| line.text == "movzx eax,byte ptr [rcx]")
            || !destructor
                .iter()
                .any(|line| line.text == "cmp byte ptr [rcx+8],19h")
            || !destructor
                .iter()
                .any(|line| line.text == "lock dec qword ptr [rax]")
        {
            continue;
        }
        // The selected-zero path has no animation-state/scheduler call before
        // this native ElementId drop; return tag zero reaches the common epilogue.
        let epilogue = code
            .iter()
            .position(|line| Some(line.addr) == branch[2].target)?;
        if code[epilogue..]
            .iter()
            .take_while(|line| line.text != "ret")
            .any(|line| line.text.starts_with("call "))
        {
            continue;
        }
        found.push(Sampler {
            address,
            fields: [
                (0, 8),
                (normal_nanos, 4),
                (alternate_secs, 8),
                (alternate_nanos, 4),
            ],
            zero_branch: window[6].addr,
            drop_call: branch[0].addr,
            drop_id,
        });
    }
    (found.len() == 1).then(|| found[0])
}

fn direct_sampler(image: &Image<'_>, callback: usize) -> Vec<(usize, usize, Sampler)> {
    let Some(code) = body(image, callback) else {
        return Vec::new();
    };
    code.iter()
        .filter(|line| line.text.starts_with("call ") && line.len == 5)
        .filter_map(|line| {
            let found = sampler(image, line.target?)?;
            Some((callback, line.addr, found))
        })
        .collect()
}
fn copied_config(lines: &[x86::Line], call: usize) -> Option<usize> {
    let index = lines.iter().position(|line| line.addr == call)?;
    let setup = lines.get(index.checked_sub(4)?..index)?;
    if !setup[0].text.starts_with("lea rcx,[rbp+") && !setup[0].text.starts_with("lea rcx,[rbp-") {
        return None;
    }
    let frame = field(&setup[1].text, "lea rdx,[rbp+")?;
    if !setup[2].text.starts_with("mov r8,") || !setup[3].text.starts_with("mov r9,") {
        return None;
    }
    let copies: Vec<_> = lines[..index - 4]
        .windows(2)
        .filter_map(|window| {
            let raw = window[1]
                .text
                .strip_prefix("movaps [rbp+")?
                .split_once("],")?
                .0;
            let offset = hex(raw)?;
            (window[0].text.starts_with("movups xmm0,[")
                && window[1].text.ends_with("],xmm0")
                && offset >= frame
                && offset < frame + CONFIG_BYTES)
                .then_some((offset, window[0].target?))
        })
        .collect();
    let base = copies.iter().find(|(offset, _)| *offset == frame)?.1;
    (copies.len() == 5 && (0..5).all(|i| copies.contains(&(frame + i * 16, base + i * 16))))
        .then_some(base)
}

fn static_child(image: &Image<'_>, render: usize, avatar: bool) -> Option<(usize, usize)> {
    let lines = body(image, render)?;
    let mut candidates = BTreeSet::new();
    for outer in targets(&lines) {
        if !count_setup(&lines, outer) {
            continue;
        }
        let Some(outer_code) = body(image, outer) else {
            continue;
        };
        for child in targets(&outer_code) {
            let Some(code) = body(image, child) else {
                continue;
            };
            for window in code.windows(2) {
                if window[0].text != "cmp dword ptr [rdx],1" || !window[1].text.starts_with("jne ")
                {
                    continue;
                }
                let at = code
                    .iter()
                    .position(|line| Some(line.addr) == window[1].target)?;
                let branch = code.get(at..at + 3)?;
                let register = if avatar { "xmm8" } else { "xmm7" };
                if branch[0].text != "mov rsi,rcx"
                    || !branch[1].text.starts_with(&format!("movaps {register},["))
                    || !branch[2].text.starts_with("jmp ")
                {
                    continue;
                }
                let constants = image.read(branch[1].target?, 16)?;
                if constants
                    != [
                        1f32.to_bits().to_le_bytes(),
                        1f32.to_bits().to_le_bytes(),
                        0f32.to_bits().to_le_bytes(),
                        0f32.to_bits().to_le_bytes(),
                    ]
                    .concat()
                {
                    continue;
                }
                if !code.iter().any(|line| Some(line.addr) == branch[2].target) {
                    continue;
                }
                candidates.insert((child, window[1].addr));
            }
        }
    }
    (candidates.len() == 1).then(|| *candidates.first().unwrap())
}

pub fn locate(image: &Image<'_>) -> Result<TypingMotion, String> {
    locate_scanned(&ReferenceScan::legacy(image))
}

fn locate_legacy_scanned(image: &ReferenceScan<'_, '_>) -> Result<TypingMotion, String> {
    let avatar_builder = one(
        anchored(image, b"typing-dots-leaf").into_iter().collect(),
        "avatar builder",
    )?;
    let (avatar_callback, avatar_vtable) =
        closure(image, avatar_builder).ok_or("typing motion avatar closure")?;
    let (_, avatar_call, found) = one(direct_sampler(image, avatar_callback), "avatar sampler")?;
    let avatar_code = body(image, avatar_callback).ok_or("typing motion avatar code")?;
    if !source(
        image,
        &avatar_code,
        b"mana-gpui/src\\components\\avatar_status.rs",
    ) {
        return Err("typing motion avatar source witness missing".into());
    }
    let avatar_index = avatar_code
        .iter()
        .position(|line| line.addr == avatar_call)
        .ok_or("typing motion avatar call")?;
    let avatar_setup = &avatar_code[avatar_index - 4..avatar_index];
    if !avatar_setup[0].text.starts_with("lea rdx,[")
        || avatar_setup[1].text != "mov rcx,r15"
        || avatar_setup[2].text != "mov r8,r14"
        || avatar_setup[3].text != "mov r9,rbx"
    {
        return Err("typing motion avatar arguments changed".into());
    }
    let avatar_config = avatar_setup[0]
        .target
        .ok_or("typing motion avatar config")?;
    let users = one(
        anchored(image, b"typing-dots")
            .into_iter()
            .filter(|address| {
                body(image, *address).is_some_and(|lines| {
                    source(
                        image,
                        &lines,
                        b"discord-desktop-features-ui/src\\features_ui\\typing_users.rs",
                    )
                })
            })
            .collect(),
        "typing users source",
    )?;
    let users_code = body(image, users).ok_or("typing motion users code")?;
    let mut ordinary = Vec::new();
    for builder in targets(&users_code) {
        let Some((callback, vtable)) = closure(image, builder) else {
            continue;
        };
        let Some(callback_code) = body(image, callback) else {
            continue;
        };
        for render in targets(&callback_code) {
            for (_, call, sample) in direct_sampler(image, render) {
                if sample.address == found.address {
                    ordinary.push((render, call, vtable));
                }
            }
        }
    }
    let (ordinary_render, ordinary_call, ordinary_vtable) =
        one(ordinary, "ordinary typing sampler")?;
    let ordinary_code = body(image, ordinary_render).ok_or("typing motion ordinary code")?;
    let ordinary_config = copied_config(&ordinary_code, ordinary_call)
        .ok_or("typing motion ordinary borrowed config copy")?;
    let immutable = |at: usize| {
        image.segments.iter().any(|segment| {
            !segment.writable
                && !segment.executable
                && at >= segment.addr
                && at + CONFIG_BYTES <= segment.addr + segment.bytes.len()
        })
    };
    if !immutable(ordinary_config) || !immutable(avatar_config) {
        return Err("typing motion config is not immutable image data".into());
    }
    let config: [u8; CONFIG_BYTES] = image
        .read(ordinary_config, CONFIG_BYTES)
        .ok_or("typing motion config extent")?
        .try_into()
        .map_err(|_| "typing motion config extent")?;
    if image.read(avatar_config, CONFIG_BYTES) != Some(config.as_slice())
        || !image
            .read_usize(ordinary_config + 32)
            .is_some_and(|at| image.is_code(at))
    {
        return Err("typing motion independent configuration witness changed".into());
    }
    let (ordinary_children, ordinary_static) =
        static_child(image, ordinary_render, false).ok_or("typing motion ordinary static dots")?;
    let (avatar_children, avatar_static) =
        static_child(image, avatar_callback, true).ok_or("typing motion avatar static dots")?;
    Ok(TypingMotion {
        custom_glyph: None,
        sampler: found.address,
        prologue_len: 19,
        sites: [
            Site {
                render: ordinary_render,
                call: ordinary_call,
                return_address: ordinary_call + 5,
                config_source: ordinary_config,
            },
            Site {
                render: avatar_callback,
                call: avatar_call,
                return_address: avatar_call + 5,
                config_source: avatar_config,
            },
        ],
        config,
        duration_fields: found.fields,
        zero_branch: found.zero_branch,
        zero_drop_call: found.drop_call,
        drop_element_id: found.drop_id,
        static_branches: [ordinary_static, avatar_static],
        child_iterators: [ordinary_children, avatar_children],
        closure_vtables: [ordinary_vtable, avatar_vtable],
        #[cfg(feature = "native-development-hooks")]
        preview_candidate: None,
    })
}

fn exact(lines: &[x86::Line], expected: &[&str]) -> bool {
    lines.len() == expected.len()
        && lines
            .iter()
            .zip(expected)
            .all(|(line, text)| line.text == *text)
}
fn has_exact(lines: &[x86::Line], expected: &[&str]) -> bool {
    lines
        .windows(expected.len())
        .any(|window| exact(window, expected))
}
fn floats(image: &Image<'_>, at: usize, expected: &[f32]) -> bool {
    let bytes: Vec<_> = expected.iter().flat_map(|f| f.to_le_bytes()).collect();
    image.segments.iter().any(|segment| {
        !segment.writable
            && !segment.executable
            && at >= segment.addr
            && at
                .checked_add(bytes.len())
                .is_some_and(|end| end <= segment.addr + segment.bytes.len())
    }) && image.read(at, bytes.len()) == Some(bytes.as_slice())
}
fn register_destination(line: &x86::Line, register: &str) -> bool {
    line.text.split_once(' ').is_some_and(|(_, operands)| {
        operands
            .split_once(',')
            .is_some_and(|(destination, _)| destination == register)
    })
}

#[derive(Clone, Copy)]
enum OfficialLayout {
    Previous,
    Current,
}

/// Chat and the native custom typing preview both hand a fresh, owned
/// layout value to this renderer. The mode here is independent of the
/// ordinary dot sampler and the emoji image's own playback state.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomGlyph {
    pub render: usize,
    pub mode_read: usize,
    pub mode_table: usize,
    pub static_path: usize,
    pub layout_copy: usize,
}

mod byte_template {
    use super::CONFIG_BYTES;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8; CONFIG_BYTES], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; CONFIG_BYTES], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes
            .try_into()
            .map_err(|_: Vec<u8>| serde::de::Error::custom("config requires 80 bytes"))
    }
}

pub const GLYPH_MODE: usize = 0x6c;
const GLYPH_MARKER: &[u8] = b"cti-motion-{}";

fn custom_glyph(scan: &ReferenceScan<'_, '_>, render: usize) -> Option<CustomGlyph> {
    let lines = body(scan, render)?;
    if PROLOGUE.find_in(scan.read(render, 19)?).first() != Some(&0)
        || !source(scan, &lines, b"features_ui\\typing_users.rs")
        || !has_exact(
            &lines,
            &[
                "mov r14,r9",
                "mov r12,r8",
                "mov rbx,rcx",
                "mov r13b,[rdx+6Ch]",
            ],
        )
        || !has_exact(&lines, &["mov rax,[rbp+178h]", "movss xmm6,[rax+68h]"])
        || !lines.windows(3).any(|w| {
            w[0].text == "mov rcx,r13"
                && w[1].text.starts_with("call ")
                && w[2].text == "mov rax,rbx"
        })
    {
        return None;
    }
    let at = lines
        .iter()
        .position(|l| field(&l.text, "mov r13b,[rdx+") == Some(GLYPH_MODE))?;
    let dispatch = lines.get(at..at + 6)?;
    if dispatch[1].text != "movzx eax,r13b"
        || !dispatch[2].text.starts_with("lea rcx,[")
        || !exact(&dispatch[4..], &["add rax,rcx", "jmp rax"])
        || !dispatch[3].text.starts_with("movsxd rax,[rcx+rax*4]")
    {
        return None;
    }
    let table = dispatch[2].target?;
    let mut arms = [0; 4];
    for (i, arm) in arms.iter_mut().enumerate() {
        let relative = i32::from_le_bytes(scan.read(table + i * 4, 4)?.try_into().ok()?);
        let target = table.checked_add_signed(relative as isize)?;
        *arm = lines.iter().position(|line| line.addr == target)?;
    }
    // None skips the animation clock. Pulse and Wave share a duration.
    // Ring has its own duration. All four keep drawing the original row.
    let [still, pulse, ring, wave] = arms;
    let off = lines.get(still..still + 3)?;
    let motion = lines.iter().position(|l| l.text == "test sil,sil")?;
    let skip = lines.get(motion..motion + 7)?;
    let joined = lines.iter().position(|l| Some(l.addr) == skip[6].target)?;
    if pulse != wave
        || pulse == ring
        || !lines[pulse].text.starts_with("lea rsi,[")
        || !lines[ring].text.starts_with("lea rsi,[")
        || !off[0]
            .text
            .starts_with("mov dword ptr [rbp+180h],0FFFFFFFFh")
        || off[1].text != "mov sil,1"
        || !off[2].text.starts_with("jmp ")
        || !lines
            .windows(2)
            .any(|w| w[0].text == "xor esi,esi" && Some(w[1].addr) == off[2].target)
        || !skip[1].text.starts_with("je ")
        || skip[1].target != Some(lines.get(motion + 7)?.addr)
        || skip[2].text != "lea rcx,[rbp+40h]"
        || !skip[3].text.starts_with("call ")
        || skip[4].text != "nop"
        || skip[5].text != "mov esi,0FFFFFFFFh"
        || !skip[6].text.starts_with("jmp ")
        || joined <= motion + 7
        || lines[joined].text != "mov rax,[rbp+178h]"
        || !lines[motion + 7..joined]
            .iter()
            .any(|l| l.text.starts_with("call "))
        || !has_exact(
            &lines[joined..],
            &["mov r12b,[rax+6Ch]", "cmp byte ptr [rax+20h],19h"],
        )
    {
        return None;
    }
    // The renderer owns the by-value scratch. Neither the saved preference
    // nor the shared source data may ever be used as a mutable argument.
    let calls = scan
        .code_refs(render..render + 1)
        .into_iter()
        .filter(|r| r.line.text.starts_with("call ") && r.line.len == 5)
        .collect::<Vec<_>>();
    let [caller] = calls.as_slice() else {
        return None;
    };
    let factory = body(scan, caller.function)?;
    let pos = factory.iter().position(|l| l.addr == caller.line.addr)?;
    let setup = factory.get(pos.checked_sub(15)?..pos)?;
    let copy = setup.iter().position(|l| l.text == "mov [rdx+6Ch],al")?;
    if !has_exact(&factory[..pos], &["lea rdx,[rbp+30h]", "mov [rdx+58h],r10"])
        || !exact(
            &setup[copy..],
            &[
                "mov [rdx+6Ch],al",
                "movss [rdx+60h],xmm0",
                "movss [rdx+64h],xmm1",
                "movss [rdx+68h],xmm2",
                "mov [rdx+6Dh],cl",
                "mov [rdx],r8",
                "mov [rdx+8],r9",
                "mov rcx,r15",
                "mov r8,r14",
                "mov r9,rbx",
            ],
        )
    {
        return None;
    }
    Some(CustomGlyph {
        render,
        mode_read: lines[at].addr,
        mode_table: table,
        static_path: off[1].addr,
        layout_copy: setup[copy].addr,
    })
}

fn current_avatar_id_clone(image: &Image<'_>, clone: usize, drop: usize) -> Option<()> {
    let copy = body(image, clone)?;
    let destroy = body(image, drop)?;
    let copy_table = copy.windows(6).find_map(|w| {
        (exact(&w[..2], &["mov rsi,rcx", "movzx eax,byte ptr [rdx]"])
            && w[2].text.starts_with("lea rcx,[")
            && exact(
                &w[3..],
                &["movsxd rax,[rcx+rax*4]", "add rax,rcx", "jmp rax"],
            ))
        .then_some(w[2].target)
        .flatten()
    })?;
    let drop_table = destroy.windows(8).find_map(|w| {
        (exact(
            &w[..3],
            &[
                "movzx eax,byte ptr [rcx]",
                "add eax,0FFFFFFFEh",
                "cmp eax,6",
            ],
        ) && w[3].text.starts_with("ja ")
            && w[4].text.starts_with("lea rdx,[")
            && exact(
                &w[5..],
                &["movsxd rax,[rdx+rax*4]", "add rax,rdx", "jmp rax"],
            ))
        .then_some(w[4].target)
        .flatten()
    })?;
    // Both refcounted ElementId variants must retain the same payload the
    // zero-duration sampler branch destroys. Follow the actual discriminants.
    let entry = |table: usize, index: usize| {
        let address = table.checked_add(index * 4)?;
        if !image.segments.iter().any(|segment| {
            !segment.writable
                && !segment.executable
                && address >= segment.addr
                && address
                    .checked_add(4)
                    .is_some_and(|end| end <= segment.addr + segment.bytes.len())
        }) {
            return None;
        }
        let offset = i32::from_le_bytes(image.read(address, 4)?.try_into().ok()?);
        table.checked_add_signed(offset as isize)
    };
    for tag in [6, 8] {
        let copy_at = entry(copy_table, tag)?;
        let drop_at = entry(drop_table, tag - 2)?;
        let copied = copy.iter().position(|line| line.addr == copy_at)?;
        let dropped = destroy.iter().position(|line| line.addr == drop_at)?;
        if !exact(
            copy.get(copied..copied + 2)?,
            &["mov rax,[rdx+8]", "lock inc qword ptr [rax]"],
        ) || !exact(
            destroy.get(dropped..dropped + 2)?,
            &["mov rax,[rcx+8]", "lock dec qword ptr [rax]"],
        ) {
            return None;
        }
    }
    Some(())
}

/// Official iterators carry native static opacity/scale instead of loading the
/// legacy constant vector inside each child. Prove the phase and static capture
/// separately, the complete 56-byte iterator copy, and its 0..3 bounds.
fn current_static_child(
    image: &Image<'_>,
    render: usize,
    sample_call: usize,
    avatar: bool,
    layout: OfficialLayout,
) -> Option<(usize, usize)> {
    let lines = body(image, render)?;
    let sample = lines.iter().position(|line| line.addr == sample_call)?;
    let (capture, setup, phase): (&[&str], &[&str], &[&str]) = match (layout, avatar) {
        (OfficialLayout::Previous, true) => (
            &[
                "mov qword ptr [rbp+188h],0",
                "mov qword ptr [rbp+190h],3",
                "mov [rbp+160h],r12d",
                "movss [rbp+164h],xmm6",
                "movlps [rbp+168h],xmm7",
            ],
            &["lea rcx,[rbp+230h]", "lea rdx,[rbp+160h]"],
            &["mov r12d,eax", "movaps xmm6,xmm0"],
        ),
        (OfficialLayout::Previous, false) => (
            &[
                "mov qword ptr [rbp-30h],0",
                "mov qword ptr [rbp-28h],3",
                "lea rcx,[rbp+0C0h]",
                "mov [rbp-58h],rcx",
                "lea rcx,[rbp+0B8h]",
                "mov [rbp-50h],rcx",
            ],
            &["lea rcx,[rbp+70h]", "lea rdx,[rbp-58h]"],
            &["nop", "mov [rbp+0C0h],eax", "movss [rbp+0C4h],xmm0"],
        ),
        (OfficialLayout::Current, true) => (
            &[
                "mov [rbp+150h],r15d",
                "movss [rbp+154h],xmm6",
                "movlps [rbp+158h],xmm7",
                "movss [rbp+160h],xmm0",
                "movss [rbp+164h],xmm8",
                "movss [rbp+168h],xmm1",
                "movss [rbp+16Ch],xmm9",
                "mov [rbp+170h],esi",
                "movss [rbp+174h],xmm2",
                "mov qword ptr [rbp+178h],0",
                "mov qword ptr [rbp+180h],3",
            ],
            &["lea rcx,[rbp+240h]", "lea rdx,[rbp+150h]"],
            &["mov r15d,eax", "movaps xmm6,xmm0"],
        ),
        (OfficialLayout::Current, false) => (
            &[
                "lea rax,[rdi+30h]",
                "add rdi,48h",
                "lea rcx,[rbp+0C0h]",
                "mov [rbp-58h],rcx",
                "lea rcx,[rbp+0B8h]",
                "mov [rbp-50h],rcx",
                "lea rcx,[rbp+0D4h]",
                "mov [rbp-48h],rcx",
                "mov [rbp-40h],rax",
                "mov [rbp-38h],rdi",
                "mov qword ptr [rbp-30h],0",
                "mov qword ptr [rbp-28h],3",
            ],
            &["lea rcx,[rbp+70h]", "lea rdx,[rbp-58h]"],
            &["nop", "mov [rbp+0C0h],eax", "movss [rbp+0C4h],xmm0"],
        ),
    };
    if !exact(lines.get(sample + 1..sample + 1 + phase.len())?, phase) {
        return None;
    }
    let capture_at: Vec<_> = lines
        .windows(capture.len())
        .enumerate()
        .filter_map(|(i, w)| exact(w, capture).then_some(i))
        .collect();
    let [capture_at] = capture_at.as_slice() else {
        return None;
    };
    if *capture_at < sample + 1 + phase.len() {
        return None;
    }
    if avatar {
        // XMM7 is nonvolatile across the native calls. Its only assignments
        // before capture are immutable native appearance pairs, never phase.
        let writes: Vec<_> = lines[sample + 3..*capture_at]
            .iter()
            .filter(|line| register_destination(line, "xmm7"))
            .collect();
        let phase_tag = match layout {
            OfficialLayout::Previous => ["r12", "r12d"],
            OfficialLayout::Current => ["r15", "r15d"],
        };
        if writes.len() != 2
            || !writes[0].text.starts_with("movaps xmm7,[")
            || !writes[1].text.starts_with("movsd xmm7,[")
            || !floats(image, writes[0].target?, &[1.0, 1.0])
            || !floats(image, writes[1].target?, &[0.32, 0.8])
            || !lines[sample + 3..*capture_at].windows(2).any(|w| {
                w[0].text == "cmp eax,1"
                    && w[1].text.starts_with("je ")
                    && w[1]
                        .target
                        .is_some_and(|at| at > writes[1].addr && at < lines[*capture_at].addr)
            })
            || lines[sample + 3..*capture_at].iter().any(|line| {
                register_destination(line, "xmm6")
                    || phase_tag.iter().any(|r| register_destination(line, r))
            })
        {
            return None;
        }
    } else {
        // Native None-state appearance is selected from immutable opacity and
        // the component's static scale, with a boolean Window/App policy query.
        let appearance = lines[sample + 4..*capture_at].windows(20).any(|w| {
            exact(&w[..3], &["test eax,eax", "sete al", "and al,[rdi]"])
                && w[3].text.starts_with("movss xmm6,[")
                && w[3].target.is_some_and(|at| floats(image, at, &[1.0]))
                && w[4].text == "cmp al,1"
                && w[5].text.starts_with("jne ")
                && w[5].target == Some(w[17].addr)
                && exact(
                    &w[6..9],
                    &["movss xmm7,[rdi+4]", "mov rcx,r14", "mov rdx,rbx"],
                )
                && w[9].text.starts_with("call ")
                && w[9].len == 5
                && exact(&w[10..13], &["nop", "movaps xmm0,xmm6", "test al,al"])
                && w[13].text.starts_with("je ")
                && w[13].target == Some(w[18].addr)
                && w[14].text.starts_with("movss xmm6,[")
                && w[14].target.is_some_and(|at| floats(image, at, &[0.32]))
                && w[15].text == "movaps xmm0,xmm7"
                && w[16].text.starts_with("jmp ")
                && w[16].target == Some(w[18].addr)
                && exact(
                    &w[17..],
                    &[
                        "movaps xmm0,xmm6",
                        "movss [rbp+0B8h],xmm6",
                        "movss [rbp+0BCh],xmm0",
                    ],
                )
        });
        if !appearance {
            return None;
        }
    }
    let mut candidates = BTreeSet::new();
    for window in lines[*capture_at..lines.len().min(*capture_at + 24)].windows(3) {
        if !exact(&window[..2], setup) || !window[2].text.starts_with("call ") || window[2].len != 5
        {
            continue;
        }
        let outer = body(image, window[2].target?)?;
        if !has_exact(
            &outer,
            &[
                "movups xmm0,[rdx]",
                "movups xmm1,[rdx+10h]",
                "movups xmm2,[rdx+20h]",
                "movaps [rbp+40h],xmm2",
                "mov rax,[rdx+30h]",
                "mov [rbp+50h],rax",
                "movaps [rbp+30h],xmm1",
                "movaps [rbp+20h],xmm0",
            ],
        ) || !has_exact(
            &outer,
            &[
                "mov rax,[rbp+50h]",
                "mov [rbp-10h],rax",
                "movaps xmm0,[rbp+20h]",
                "movaps xmm1,[rbp+30h]",
                "movaps xmm2,[rbp+40h]",
                "movaps [rbp-20h],xmm2",
                "movaps [rbp-30h],xmm1",
                "movaps [rbp-40h],xmm0",
            ],
        ) || !has_exact(&outer, &["lea rbx,[rbp+20h]"])
            || !has_exact(&outer, &["lea rdi,[rbp+60h]", "lea rbx,[rbp-40h]"])
        {
            continue;
        }
        for child in targets(&outer) {
            let Some(code) = body(image, child) else {
                continue;
            };
            let source_suffix = if avatar {
                b"mana-gpui/src\\components\\avatar_status.rs".as_slice()
            } else {
                b"leyline/src\\typing_dots_native.rs".as_slice()
            };
            if !source(image, &code, source_suffix) {
                continue;
            }
            let bounds: &[&str] = if avatar {
                &["mov r14,[rdx+28h]", "cmp r14,[rdx+30h]"]
            } else {
                &["mov rax,[rdx+28h]", "cmp rax,[rdx+30h]"]
            };
            if !has_exact(&code, bounds) {
                continue;
            }
            if matches!(layout, OfficialLayout::Current)
                && !code.windows(3).any(|w| {
                    exact(&w[..2], bounds)
                        && w[2].text.starts_with("jae ")
                        && code.iter().any(|line| {
                            Some(line.addr) == w[2].target && line.text == "mov qword ptr [rcx],0"
                        })
                })
            {
                continue;
            }
            for (at, w) in code.windows(2).enumerate() {
                if w[0].text != "cmp dword ptr [rdx],1" || !w[1].text.starts_with("jne ") {
                    continue;
                }
                let fallback = code
                    .iter()
                    .position(|line| Some(line.addr) == w[1].target)?;
                if fallback <= at + 1 {
                    continue;
                }
                let valid = if avatar {
                    let static_pair = match layout {
                        OfficialLayout::Previous => "movsd xmm9,[rdi+8]",
                        OfficialLayout::Current => "movsd xmm8,[rdi+8]",
                    };
                    exact(
                        code.get(at.checked_sub(3)?..at)?,
                        &["mov rdi,rdx", "lea rax,[r14+1]", "mov [rdx+28h],rax"],
                    ) && exact(
                        code.get(fallback..fallback + 2)?,
                        &["mov rsi,rcx", static_pair],
                    ) && code.get(fallback + 2).is_some_and(|line| {
                        line.text.starts_with("jmp ")
                            && line.target.is_some_and(|join| {
                                join > line.addr
                                    && code.iter().any(|entry| {
                                        entry.addr == join && entry.text == "movss xmm10,[rdi+10h]"
                                    })
                            })
                    })
                } else {
                    exact(
                        code.get(at.checked_sub(4)?..at)?,
                        &[
                            "mov rdi,rdx",
                            "lea rdx,[rax+1]",
                            "mov [rdi+28h],rdx",
                            "mov rdx,[rdi]",
                        ],
                    ) && exact(
                        code.get(fallback..fallback + 4)?,
                        &[
                            "mov rsi,rcx",
                            "mov rax,[rdi+8]",
                            "movss xmm6,[rax]",
                            "movss xmm7,[rax+4]",
                        ],
                    ) && code[at + 2..fallback].iter().any(|line| {
                        line.text.starts_with("jmp ")
                            && line.target == code.get(fallback + 4).map(|join| join.addr)
                    })
                };
                // Every child invocation receives the same copied iterator.
                let forwarded = outer
                    .iter()
                    .enumerate()
                    .filter(|(_, line)| {
                        line.text.starts_with("call ") && line.target == Some(child)
                    })
                    .all(|(i, _)| {
                        i >= 2 && exact(&outer[i - 2..i], &["mov rcx,rdi", "mov rdx,rbx"])
                            || i >= 2
                                && exact(
                                    &outer[i - 2..i],
                                    &["lea rcx,[rbp+60h]", "lea rdx,[rbp-40h]"],
                                )
                    });
                if valid && forwarded {
                    candidates.insert((child, w[1].addr));
                }
            }
        }
    }
    (candidates.len() == 1).then(|| *candidates.first().unwrap())
}

fn current_direct_sampler(image: &Image<'_>, callback: usize) -> Vec<(usize, usize, Sampler)> {
    body(image, callback)
        .into_iter()
        .flatten()
        .filter_map(|line| {
            if !line.text.starts_with("call ") || line.len != 5 {
                return None;
            }
            let callee = body(image, line.target?)?;
            if !has_exact(&callee, &["mov r14,r9", "mov rdi,r8", "mov rbx,rdx"])
                || !has_exact(&callee, &["mov [rbp+68h],rcx"])
            {
                return None;
            }
            Some((
                callback,
                line.addr,
                sampler_registers(image, line.target?, "rbx", "rsi")?,
            ))
        })
        .collect()
}

/// Official Leyline component profile; legacy discovery remains exact.
fn locate_current_scanned(image: &ReferenceScan<'_, '_>) -> Result<TypingMotion, String> {
    let avatar_builder = one(
        anchored(image, b"typing-dots-leaf").into_iter().collect(),
        "current avatar builder",
    )?;
    let (avatar_callback, avatar_vtable) =
        closure(image, avatar_builder).ok_or("typing motion current avatar closure")?;
    let (_, avatar_call, found) = one(
        current_direct_sampler(image, avatar_callback),
        "current avatar sampler",
    )?;
    let avatar_code = body(image, avatar_callback).ok_or("typing motion current avatar code")?;
    if !source(
        image,
        &avatar_code,
        b"mana-gpui/src\\components\\avatar_status.rs",
    ) {
        return Err("typing motion current avatar source".into());
    }
    let at = avatar_code
        .iter()
        .position(|line| line.addr == avatar_call)
        .ok_or("typing motion current avatar call")?;
    let args = avatar_code
        .get(
            at.checked_sub(4)
                .ok_or("typing motion current avatar arguments")?..at,
        )
        .ok_or("typing motion current avatar arguments")?;
    if !args[0].text.starts_with("lea rdx,[") {
        return Err("typing motion current avatar arguments".into());
    }
    let layout = if exact(&args[1..], &["mov rcx,r12", "mov r8,r15", "mov r9,r14"]) {
        OfficialLayout::Previous
    } else if exact(&args[1..], &["mov rcx,r15", "mov r8,r14", "mov r9,rbx"]) {
        let setup = at
            .checked_sub(8)
            .and_then(|start| avatar_code.get(start..at - 4))
            .ok_or("typing motion current avatar ElementId ownership")?;
        if !has_exact(
            &avatar_code[..at - 8],
            &["mov rbx,r9", "mov r14,r8", "mov rdi,rdx"],
        ) || !exact(
            &setup[..3],
            &["lea r15,[rbp+200h]", "mov rcx,r15", "mov rdx,rdi"],
        ) || !setup[3].text.starts_with("call ")
            || setup[3].len != 5
            || setup[3]
                .target
                .and_then(|clone| current_avatar_id_clone(image, clone, found.drop_id))
                .is_none()
        {
            return Err("typing motion current avatar ElementId ownership".into());
        }
        OfficialLayout::Current
    } else {
        return Err("typing motion current avatar arguments".into());
    };
    let avatar_config = args[0]
        .target
        .ok_or("typing motion current avatar config")?;
    let suffix = b"leyline/src\\typing_dots_native.rs";
    let mut ordinary = BTreeSet::new();
    #[cfg(feature = "native-development-hooks")]
    let mut previews = BTreeSet::new();
    // The string-owned component builder calls the source-owned constructor;
    // its RenderOnce closure then calls the source-owned concrete render.
    for builder in anchored(image, b"typing-dots") {
        let Some(builder_code) = body(image, builder) else {
            continue;
        };
        for constructor in targets(&builder_code) {
            let Some(constructor_code) = body(image, constructor) else {
                continue;
            };
            if !source(image, &constructor_code, suffix) {
                continue;
            }
            let Some((callback, vtable)) = closure(image, constructor) else {
                continue;
            };
            let Some(callback_code) = body(image, callback) else {
                continue;
            };
            for render in targets(&callback_code) {
                let Some(render_code) = body(image, render) else {
                    continue;
                };
                if !source(image, &render_code, suffix) {
                    continue;
                }
                if !has_exact(
                    &callback_code,
                    &["mov rdi,r9", "mov r14,r8", "mov r15,rdx", "mov rsi,rcx"],
                ) || !callback_code.iter().enumerate().any(|(i, line)| {
                    i >= 4
                        && line.text.starts_with("call ")
                        && line.target == Some(render)
                        && exact(
                            &callback_code[i - 4..i],
                            &[
                                "lea rdx,[rsp+28h]",
                                "mov rcx,r15",
                                "mov r8,r14",
                                "mov r9,rdi",
                            ],
                        )
                }) {
                    continue;
                }
                for (_, call, sample) in current_direct_sampler(image, render) {
                    if sample.address == found.address {
                        ordinary.insert((render, call, vtable));
                        #[cfg(feature = "native-development-hooks")]
                        previews.insert((builder, constructor, render, call, vtable));
                    }
                }
            }
        }
    }
    let (ordinary_render, ordinary_call, ordinary_vtable) = one(
        ordinary.into_iter().collect(),
        "current source-owned ordinary sampler",
    )?;
    #[cfg(feature = "native-development-hooks")]
    let preview_candidate = one(
        previews
            .into_iter()
            .filter_map(|(builder, constructor, render, call, vtable)| {
                ((render, call, vtable) == (ordinary_render, ordinary_call, ordinary_vtable))
                    .then_some((builder, constructor))
            })
            .collect(),
        "ordinary preview factory",
    )
    .ok();
    let ordinary_code =
        body(image, ordinary_render).ok_or("typing motion current ordinary code")?;
    let ordinary_config =
        copied_config(&ordinary_code, ordinary_call).ok_or("typing motion current config copy")?;
    let immutable = |at: usize| {
        image.segments.iter().any(|segment| {
            !segment.writable
                && !segment.executable
                && at >= segment.addr
                && at
                    .checked_add(CONFIG_BYTES)
                    .is_some_and(|end| end <= segment.addr + segment.bytes.len())
        })
    };
    if !immutable(ordinary_config) || !immutable(avatar_config) {
        return Err("typing motion current immutable config".into());
    }
    let config: [u8; CONFIG_BYTES] = image
        .read(ordinary_config, CONFIG_BYTES)
        .ok_or("typing motion current config extent")?
        .try_into()
        .map_err(|_| "typing motion current config extent")?;
    if image.read(avatar_config, CONFIG_BYTES) != Some(config.as_slice())
        || !image
            .read_usize(ordinary_config + 32)
            .is_some_and(|at| image.is_code(at))
    {
        return Err("typing motion current independent config".into());
    }
    let (ordinary_children, ordinary_static) =
        current_static_child(image, ordinary_render, ordinary_call, false, layout)
            .ok_or("typing motion current ordinary captured static appearance")?;
    let (avatar_children, avatar_static) =
        current_static_child(image, avatar_callback, avatar_call, true, layout)
            .ok_or("typing motion current avatar captured static appearance")?;
    let custom_glyph = match layout {
        OfficialLayout::Previous => None,
        OfficialLayout::Current => Some(one(
            anchored(image, GLYPH_MARKER)
                .into_iter()
                .filter_map(|render| custom_glyph(image, render))
                .collect(),
            "custom typing glyph static layout",
        )?),
    };
    Ok(TypingMotion {
        custom_glyph,
        sampler: found.address,
        prologue_len: 19,
        sites: [
            Site {
                render: ordinary_render,
                call: ordinary_call,
                return_address: ordinary_call + 5,
                config_source: ordinary_config,
            },
            Site {
                render: avatar_callback,
                call: avatar_call,
                return_address: avatar_call + 5,
                config_source: avatar_config,
            },
        ],
        config,
        duration_fields: found.fields,
        zero_branch: found.zero_branch,
        zero_drop_call: found.drop_call,
        drop_element_id: found.drop_id,
        static_branches: [ordinary_static, avatar_static],
        child_iterators: [ordinary_children, avatar_children],
        closure_vtables: [ordinary_vtable, avatar_vtable],
        #[cfg(feature = "native-development-hooks")]
        preview_candidate,
    })
}

pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<TypingMotion, String> {
    locate_legacy_scanned(image).or_else(|legacy| {
        locate_current_scanned(image).map_err(|current| format!("{legacy}; {current}"))
    })
}

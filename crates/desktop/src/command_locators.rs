//! Offline-validated command research surfaces. This module never writes code or installs hooks.
//! A discovered preparser is NOT a safe interception surface: preview callers may send fallback text.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, pattern::Pattern, x86};
/// Validated initialized context extent of the native collector/fold environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EnumerationLayout {
    Words8,
    Words9,
    Words10,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSurfaces {
    pub enumeration_layout: EnumerationLayout,
    pub executor: usize,
    pub preparser: usize,
    pub submit_candidates: Vec<usize>,
    pub gif_descriptor: usize,
    pub option_validator: usize,
    pub builtin_table: usize,
    pub builtin_table_end: usize,
    pub enumerate: usize,
    pub collect: usize,
    /// Native iterator fold: appends owned 0x238-byte commands to an existing native Vec.
    pub append: usize,
    pub builtin_factories: Vec<NativeFutureAbi>,
    pub status_converter: usize,
    pub composer: ComposerSubmit,
    pub descriptor_builder: DescriptorBuilder,
    pub builtin_id_lookup: BuiltinIdLookup,
    pub builtin_name_query: BuiltinNameQuery,
    pub selected_draft: SelectedDraft,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedDraft {
    pub lookup: usize,
    pub prepare: usize,
    pub format: usize,
    pub apply: usize,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltinNameQuery {
    pub entry: usize,
    pub trim: usize,
    pub size: usize,
    pub tail_pointer_offset: usize,
    pub tail_length_offset: usize,
    pub drop_command: usize,
    pub extra_string_offset: usize,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltinIdLookup {
    pub entry: usize,
    pub descriptor_table: usize,
    pub access_check: usize,
    pub template_descriptor: usize,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescriptorBuilder {
    pub entry: usize,
    pub id_offset: usize,
    pub name_offset: usize,
    pub drop_string: usize,
    pub id_format_call: usize,
    pub id_format_constructor: usize,
    pub id_format_template: usize,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposerSubmit {
    pub entry: usize,
    pub selection_mode_offset: usize,
    pub selection_count_offset: usize,
    pub selection_confirm_offset: usize,
    pub selection_dispatch: usize,
    pub entity_read: usize,
    pub entity_offset: usize,
    pub text_pointer_offset: usize,
    pub text_length_offset: usize,
    pub wrappers: [usize; 2],
    pub clear: usize,
    pub rich_text_set: usize,
    pub clone_string: usize,
    pub pending_edits: usize,
    pub pending_notify: usize,
    pub context_notify: usize,
    pub autocomplete: Autocomplete,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Autocomplete {
    pub component_get: usize,
    pub component_table: usize,
    pub confirm: usize,
    pub apply: usize,
    pub row_dispatch: usize,
    pub select_extension: usize,
    pub row_text: usize,
    pub row_build: usize,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFutureAbi {
    pub factory: usize,
    pub vtable: usize,
    pub drop_future: usize,
    pub drop_captured: usize,
    pub poll: usize,
    pub size: usize,
    pub state_offset: usize,
}
fn lea_target(image: &ReferenceScan<'_, '_>, at: usize) -> Option<usize> {
    let bytes = image.read(at, 7)?;
    if bytes[0..3] != [0x48, 0x8d, 0x15] {
        return None;
    }
    let displacement = i32::from_le_bytes(bytes[3..7].try_into().ok()?);
    (at + 7).checked_add_signed(displacement as isize)
}

fn unique(mut values: Vec<usize>, label: &str) -> Result<usize, String> {
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [value] => Ok(*value),
        _ => Err(format!(
            "{label}: expected one validated candidate, found {}",
            values.len()
        )),
    }
}
fn matches(
    image: &ReferenceScan<'_, '_>,
    start: usize,
    length: usize,
    pattern: &'static str,
) -> bool {
    image
        .read(start, length)
        .is_some_and(|b| Pattern::new(pattern).find_in(b) == [0])
}
fn anchored_functions(image: &ReferenceScan<'_, '_>, anchor: &[u8]) -> Vec<usize> {
    let mut result = Vec::new();
    for at in image.find_bytes(anchor) {
        result.extend(image.literal_loads(at).into_iter().map(|r| r.function));
    }
    result.sort_unstable();
    result.dedup();
    result
}
/// The fixed native descriptor stores borrowed process-lifetime strings and option slices.
/// Returning these observations does not authorize calling any unproven native function ABI.
pub fn locate(image: &Image<'_>) -> Result<CommandSurfaces, String> {
    let scan = ReferenceScan::new(image);
    locate_scanned(&scan)
}

pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<CommandSurfaces, String> {
    if image.pointer_width != 8 || image.pdata.is_none() {
        return Err("native commands require a PE x64 unwind table".into());
    }
    let executor = unique(
        anchored_functions(image, b"unknown command /")
            .into_iter()
            .filter(|start| {
                let Some((_, end)) = image.function_bounds(*start) else {
                    return false;
                };
                let Some(code) = image.read(*start, end - start) else {
                    return false;
                };
                (2400..2900).contains(&(end - start))
                    && matches(
                        image,
                        *start,
                        17,
                        "55 41 57 41 56 41 54 56 57 53 48 81 EC A0 01 00 00",
                    )
                    && Pattern::new("48 C7 06 FF FF FF FF").find_in(code).len() >= 2
                    && Pattern::new("48 89 7E 10 48 89 5E 18 4C 89 66 20")
                        .find_in(code)
                        .len()
                        == 1
            })
            .collect(),
        "native command executor",
    )?;
    let preparser = unique(
        image
            .code_refs(executor..executor + 1)
            .into_iter()
            .filter_map(|r| {
                let (start, end) = image.function_bounds(r.function)?;
                (matches(
                    image,
                    start,
                    17,
                    "55 41 57 41 56 41 54 56 57 53 48 81 EC 50 05 00 00",
                ) && (650..850).contains(&(end - start)))
                .then_some(start)
            })
            .collect(),
        "native command preparser",
    )?;
    let mut submit_candidates = Vec::new();
    for function in anchored_functions(image, b"isn't a built-in offered here") {
        let Some((start, end)) = image.function_bounds(function) else {
            continue;
        };
        if !matches(
            image,
            start,
            19,
            "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 18 0A 00 00",
        ) {
            continue;
        }
        for r in image
            .code_refs(preparser..preparser + 1)
            .into_iter()
            .filter(|r| r.function == function)
        {
            // These branches prove errors leave the command-operation constructor. They do not
            // prove a successful no-op variant or that all typed composer paths reach this call.
            let after = r.line.addr + r.line.len;
            let Some(code) = image.read(after, (end - after).min(130)) else {
                continue;
            };
            if Pattern::new("48 83 F8 FF 0F 84 ?? ?? ?? ?? 83 F8 FE 0F 85")
                .find_in(code)
                .len()
                == 1
            {
                submit_candidates.push(r.line.addr);
            }
        }
    }
    submit_candidates.sort_unstable();
    submit_candidates.dedup();
    if submit_candidates.len() != 2 {
        return Err(format!(
            "native submit ABI requires two matching async callers, found {}",
            submit_candidates.len()
        ));
    }
    let mut descriptors = Vec::new();
    for description in image.find_bytes(b"COMMAND_GIPHY_DESCRIPTION") {
        for reference in image.pointers_to(description) {
            let Some(base) = reference.checked_sub(0x20) else {
                continue;
            };
            let (Some(name), Some(length), Some(fallback), Some(fallback_len)) = (
                image.read_usize(base + 0x10),
                image.read_usize(base + 0x18),
                image.read_usize(base + 0x30),
                image.read_usize(base + 0x38),
            ) else {
                continue;
            };
            if length == 3
                && image.read(name, length) == Some(b"gif")
                && fallback_len == 31
                && image.read(fallback, fallback_len) == Some(b"Search Animated GIFs on the Web")
                && image.read(base, 0x58).is_some()
            {
                descriptors.push(base);
            }
        }
    }
    let mut enumerators = Vec::new();
    for descriptor in &descriptors {
        for reference in image.code_refs(*descriptor..*descriptor + 1) {
            let start = reference.function;
            let Some((_, end)) = image.function_bounds(start) else {
                continue;
            };
            if end - start != 104 || !matches(image, start, 8, "56 48 83 EC 70 48 89 CE") {
                continue;
            }
            let Some(code) = image.read(start, 104) else {
                continue;
            };
            if Pattern::new("48 89 44 24 30 48 8D 05 ?? ?? ?? ?? 48 89 44 24 38 48 8D 44 24 27 48 89 44 24 40 48 89 54 24 48 48 8D 44 24 28 48 89 44 24 50 48 89 54 24 58 0F 11 44 24 60 48 8D 54 24 30 E8").find_in(code).len()!=1 {continue;}
            let Some(tail) = image.read(start + 0x26, 7) else {
                continue;
            };
            let displacement = i32::from_le_bytes(
                tail[3..7]
                    .try_into()
                    .map_err(|_| "invalid end displacement")?,
            );
            let Some(table_end) = (start + 0x2d).checked_add_signed(displacement as isize) else {
                continue;
            };
            if table_end != descriptor + 17 * 0x58 || image.read(*descriptor, 17 * 0x58).is_none() {
                continue;
            }
            let Some((_, collect)) = image
                .read(start + 0x5a, 5)
                .and_then(|b| x86::call_target(image, b, start + 0x5a))
            else {
                continue;
            };
            if image
                .function_bounds(collect)
                .is_none_or(|(s, e)| s != collect || e - s != 462)
                || !matches(
                    image,
                    collect,
                    19,
                    "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC C8 04 00 00",
                )
                || !image.read(collect, 462).is_some_and(|body| {
                    let lines = x86::disasm(body, collect, usize::MAX);
                    [
                        "mov [rdi],rsi",
                        "lea rsi,[rbx+58h]",
                        "movups xmm3,[rdi+30h]",
                        "mov r8d,238h",
                        "mov qword ptr [rax+8],8",
                    ]
                    .iter()
                    .all(|text| lines.iter().any(|line| line.text == *text))
                })
            {
                continue;
            }
            enumerators.push((*descriptor, table_end, start, collect));
        }
    }
    enumerators.sort_unstable();
    enumerators.dedup();
    let [(builtin_table, builtin_table_end, enumerate, collect)] = enumerators.as_slice() else {
        return Err(format!(
            "native builtin enumeration ABI: expected one, found {}",
            enumerators.len()
        ));
    };
    let (builtin_table, builtin_table_end, enumerate, collect) =
        (*builtin_table, *builtin_table_end, *enumerate, *collect);
    let mut pairs = Vec::new();
    for gif_descriptor in descriptors {
        let validators: Vec<_> = image
            .code_refs(gif_descriptor..gif_descriptor + 1)
            .into_iter()
            .filter_map(|r| {
                let (start, end) = image.function_bounds(r.function)?;
                let code = image.read(start, end - start)?;
                (matches(
                    image,
                    start,
                    16,
                    "41 57 41 56 41 55 41 54 56 57 55 53 48 83 EC 28",
                ) && Pattern::new("0F B6 68 51").find_in(code).len() == 1
                    && Pattern::new("49 83 C4 58").find_in(code).len() == 1)
                    .then_some(start)
            })
            .collect();
        for validator in validators {
            pairs.push((gif_descriptor, validator));
        }
    }
    pairs.sort_unstable();
    pairs.dedup();
    let [(gif_descriptor, option_validator)] = pairs.as_slice() else {
        return Err(format!(
            "native builtin option-validator pair: expected one, found {}",
            pairs.len()
        ));
    };
    let (gif_descriptor, option_validator) = (*gif_descriptor, *option_validator);

    let status_converter = unique(
        anchored_functions(image, b"unabledoneforbiddenfailed")
            .into_iter()
            .filter(|start| {
                matches(image, *start, 11, "56 48 83 EC 20 48 89 CE 0F B6 02")
                    && image
                        .function_bounds(*start)
                        .is_some_and(|(_, end)| end - start == 110)
                    && image.read(*start, 110).is_some_and(|code| {
                        Pattern::new("48 B8 03 00 00 00 00 00 00 80 48 89 06")
                            .find_in(code)
                            .len()
                            == 1
                    })
            })
            .collect(),
        "native builtin status converter",
    )?;
    let mut builtin_factories = Vec::new();
    for name in image.find_bytes(b"run_builtin") {
        for slot in image.pointers_to(name) {
            if image.read_usize(slot + 8) != Some(11) {
                continue;
            }
            let Some(factory) = image.read_usize(slot + 16) else {
                continue;
            };
            if !matches(image, factory, 10, "55 56 57 48 81 EC 90 06 00 00")
                || image
                    .function_bounds(factory)
                    .is_none_or(|(_, end)| end - factory != 105)
            {
                continue;
            }
            let Some(vtable) = lea_target(image, factory + 0x57) else {
                continue;
            };
            let (Some(drop_future), Some(size), Some(align), Some(poll)) = (
                image.read_usize(vtable),
                image.read_usize(vtable + 8),
                image.read_usize(vtable + 16),
                image.read_usize(vtable + 24),
            ) else {
                continue;
            };
            if size != 0x660
                || align != 8
                || !submit_candidates.iter().any(|call| {
                    image
                        .function_bounds(*call)
                        .is_some_and(|(start, _)| start == poll)
                })
            {
                continue;
            }
            if !matches(image, drop_future, 9, "55 48 83 EC 30 48 8D 6C 24") {
                continue;
            }
            if image
                .function_bounds(drop_future)
                .is_none_or(|(_, end)| end - drop_future != 82)
            {
                continue;
            }
            let Some(drop_code) = image.read(drop_future, 82) else {
                continue;
            };
            let offsets = Pattern::new("0F B6 81 ?? ?? ?? ?? 83 F8 03").find_in(drop_code);
            if offsets.len() != 1 {
                continue;
            }
            let off = offsets[0];
            let state_offset = u32::from_le_bytes(
                drop_code[off + 3..off + 7]
                    .try_into()
                    .map_err(|_| "invalid state offset")?,
            ) as usize;
            if state_offset != size - 8 {
                continue;
            }
            let Some(drop_captured) = x86::jump_target(image, &drop_code[77..82], drop_future + 77)
            else {
                continue;
            };
            if !matches(image, drop_captured, 11, "48 8B 01 48 89 C2 48 0F BA FA 3F") {
                continue;
            }
            let Some(poll_code) = image
                .function_bounds(poll)
                .and_then(|(_, end)| image.read(poll, end - poll))
            else {
                continue;
            };
            if image
                .code_refs(status_converter..status_converter + 1)
                .iter()
                .all(|r| r.function != poll)
                || Pattern::new("6A FF 41 5C EB ??").find_in(poll_code).len() != 1
            {
                continue;
            }
            builtin_factories.push(NativeFutureAbi {
                factory,
                vtable,
                drop_future,
                drop_captured,
                poll,
                size,
                state_offset,
            });
        }
    }
    builtin_factories.sort_by_key(|f| f.factory);
    builtin_factories.dedup_by_key(|f| f.factory);
    if builtin_factories.len() != 2 {
        return Err(format!(
            "native builtin future ABI: expected two, found {}",
            builtin_factories.len()
        ));
    }
    let composer = locate_composer(image, preparser)?;
    let descriptor_builder = locate_descriptor_builder(image, collect)?;
    let builtin_id_lookup = locate_builtin_id_lookup(
        image,
        descriptor_builder.entry,
        builtin_table,
        builtin_table_end,
        collect,
    )?;
    let append = locate_collection_append(image, collect, builtin_id_lookup.access_check)?;
    let builtin_name_query = locate_builtin_name_query(
        image,
        descriptor_builder.entry,
        descriptor_builder.drop_string,
        builtin_table,
    )?;
    let selected_draft =
        locate_selected_draft(image, &composer, &descriptor_builder, &builtin_id_lookup)?;
    Ok(CommandSurfaces {
        enumeration_layout: EnumerationLayout::Words8,
        executor,
        preparser,
        submit_candidates,
        gif_descriptor,
        option_validator,
        builtin_table,
        builtin_table_end,
        enumerate,
        collect,
        append,
        builtin_factories,
        status_converter,
        composer,
        descriptor_builder,
        builtin_id_lookup,
        builtin_name_query,
        selected_draft,
    })
}

fn locate_collection_append(
    image: &ReferenceScan<'_, '_>,
    collector: usize,
    access: usize,
) -> Result<usize, String> {
    let collector_calls = calls(image, collector);
    let adapters: Vec<_> = collector_calls
        .iter()
        .copied()
        .filter(|address| {
            image
                .function_bounds(*address)
                .is_some_and(|(s, e)| s == *address && e - s == 175)
        })
        .collect();
    let [adapter] = adapters.as_slice() else {
        return Err("native collection descriptor adapter is ambiguous".into());
    };
    unique(
        collector_calls
            .into_iter()
            .filter(|address| {
                let Some((s, e)) = image.function_bounds(*address) else {
                    return false;
                };
                if s != *address || e - s != 389 {
                    return false;
                }
                let Some(body) = image.read(s, e - s) else {
                    return false;
                };
                let lines = x86::disasm(body, s, usize::MAX);
                let targets = calls(image, s);
                targets.contains(adapter)
                    && targets.contains(&access)
                    && [
                        "mov rbx,[rdx]",
                        "mov r15,[rdx+8]",
                        "mov rsi,rdx",
                        "mov rax,rcx",
                        "lea r13,[rbx+58h]",
                        "mov [rsi],r13",
                        "mov r8,rbx",
                        "mov rcx,[rdx+28h]",
                        "mov rcx,[rdx+30h]",
                        "mov rcx,[rdx+38h]",
                        "cmp qword ptr [rbp+1E8h],2",
                        "imul rcx,r13,238h",
                        "add rcx,[rax+8]",
                        "mov r8d,238h",
                        "inc r13",
                        "mov [rdi+10h],r13",
                    ]
                    .iter()
                    .all(|text| lines.iter().any(|line| line.text == *text))
            })
            .collect(),
        "native command collection append fold",
    )
}

fn locate_composer(
    image: &ReferenceScan<'_, '_>,
    preparser: usize,
) -> Result<ComposerSubmit, String> {
    let mut candidates = Vec::new();
    for reference in image.code_refs(preparser..preparser + 1) {
        let (entry, end) = image
            .function_bounds(reference.function)
            .ok_or("composer unwind bounds missing")?;
        if end - entry != 4082
            || !matches(
                image,
                entry,
                19,
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 48 07 00 00",
            )
        {
            continue;
        }
        let code = image
            .read(entry, end - entry)
            .ok_or("composer code missing")?;
        let selection = Pattern::new("49 83 BF ?? ?? ?? ?? 00 74 ?? 41 80 BF ?? ?? ?? ?? 00 0F 84 ?? ?? ?? ?? 4C 89 F9 4C 89 E2 4D 89 F0 48 81 C4").find_in(code);
        let mode = Pattern::new("83 B9 ?? ?? ?? ?? 02 75").find_in(code);
        if selection.len() != 1 || mode.len() != 1 {
            continue;
        }
        let selection = selection[0];
        let mode = mode[0];
        let selection_mode_offset =
            u32::from_le_bytes(code[mode + 2..mode + 6].try_into().unwrap()) as usize;
        let selection_count_offset =
            u32::from_le_bytes(code[selection + 3..selection + 7].try_into().unwrap()) as usize;
        let selection_confirm_offset =
            u32::from_le_bytes(code[selection + 13..selection + 17].try_into().unwrap()) as usize;
        if selection_mode_offset != 0x668
            || selection_count_offset != 0x6b0
            || selection_confirm_offset != 0x71c
        {
            continue;
        }
        let reads = Pattern::new(
            "49 8B 16 48 89 F9 E8 ?? ?? ?? ?? 48 8B 90 ?? ?? ?? ?? 4C 8B 80 ?? ?? ?? ??",
        )
        .find_in(code);
        if reads.len() != 1
            || Pattern::new("49 8D BF ?? ?? ?? ?? 4D 8B 06 48 89 F9 4C 89 E2 E8")
                .find_in(code)
                .len()
                != 1
            || Pattern::new("48 81 C4 48 07 00 00 5B 5F 5E 41 5C 41 5D 41 5E 41 5F 5D C3")
                .find_in(code)
                .len()
                != 1
        {
            continue;
        }
        let at = reads[0];
        let (_, entity_read) = x86::call_target(image, &code[at + 6..at + 11], entry + at + 6)
            .ok_or("composer entity read call invalid")?;
        if image
            .function_bounds(entity_read)
            .is_none_or(|(s, e)| s != entity_read || e - s != 130)
            || !matches(
                image,
                entity_read,
                24,
                "56 57 48 83 EC 48 48 8D 42 28 8B 11 44 8B 41 04 48 89 C1 E8 ?? ?? ?? ??",
            )
            || !image.read(entity_read, 130).is_some_and(|body| {
                x86::disasm(body, entity_read, usize::MAX)
                    .iter()
                    .any(|line| {
                        let anchor = b"mana_gpui::components::rich_text::state::RichTextState";
                        line.target
                            .is_some_and(|target| image.read(target, anchor.len()) == Some(anchor))
                    })
            })
        {
            continue;
        }
        let entity_site =
            Pattern::new("49 8D BF ?? ?? ?? ?? 4D 8B 06 48 89 F9 4C 89 E2 E8").find_in(code)[0];
        let read_u32 = |offset| -> Result<usize, String> {
            Ok(u32::from_le_bytes(
                code[offset..offset + 4]
                    .try_into()
                    .map_err(|_| "bad composer offset")?,
            ) as usize)
        };
        let mut wrapper_candidates = [Vec::new(), Vec::new()];
        for (field, _) in image.rip_refs(entry..entry + 1) {
            let Some(start) = field.checked_sub(9) else {
                continue;
            };
            let Some(wrapper) = image.read(start, 13) else {
                continue;
            };
            if wrapper[..6] != [0x4d, 0x89, 0xc1, 0x49, 0x89, 0xd0]
                || x86::jump_target(image, &wrapper[8..], start + 8) != Some(entry)
            {
                continue;
            }
            let kind = match &wrapper[6..8] {
                [0x31, 0xd2] => 0,
                [0xb2, 0x01] => 1,
                _ => continue,
            };
            // Tail adapters have no unwind record. Their callers still decode into real functions.
            if image.code_refs(start..start + 1).is_empty() {
                continue;
            }
            wrapper_candidates[kind].push(start);
        }
        if wrapper_candidates.iter().any(|v| v.len() != 1) {
            continue;
        }
        let wrappers = [wrapper_candidates[0][0], wrapper_candidates[1][0]];
        let (_, clone_text) = x86::call_target(image, &code[at + 32..at + 37], entry + at + 32)
            .ok_or("composer native text clone missing")?;
        let (clear, rich_text_set) = locate_clear(image, code, entry, clone_text)?;
        let autocomplete = locate_autocomplete(image, code, entry, wrappers[1])?;
        let selection_dispatch = x86::disasm(
            &code[selection..selection + 0x40],
            entry + selection,
            usize::MAX,
        )
        .into_iter()
        .find(|line| line.text.starts_with("jmp "))
        .and_then(|line| line.target)
        .ok_or("native autocomplete selection dispatch missing")?;
        if image
            .function_bounds(selection_dispatch)
            .is_none_or(|(start, end)| start != selection_dispatch || end - start != 77)
            || !matches(
                image,
                selection_dispatch,
                12,
                "41 56 56 57 53 48 81 EC B8 00 00 00",
            )
            || !calls(image, selection_dispatch).contains(&autocomplete.component_get)
            || !image.read(selection_dispatch, 77).is_some_and(|body| {
                Pattern::new("48 8B 44 24 48 48 89 D9 48 89 FA 49 89 F0")
                    .find_in(body)
                    .len()
                    == 1
            })
        {
            return Err("native autocomplete selection dispatch changed".into());
        }
        let (pending_edits, pending_notify) =
            locate_pending_edits(image, entry, autocomplete.component_get)?;
        let context_notify = unique(
            calls(image, clear)
                .into_iter()
                .filter(|target| {
                    matches(
                        image,
                        *target,
                        18,
                        "48 8B 01 8B 51 08 44 8B 41 0C 48 89 C1 E9 ?? ?? ?? ??",
                    ) && x86::disasm(code, entry, usize::MAX)
                        .iter()
                        .any(|line| line.text.starts_with("jmp ") && line.target == Some(*target))
                })
                .collect(),
            "native composer Context notification",
        )?;
        candidates.push(ComposerSubmit {
            entry,
            selection_mode_offset,
            selection_count_offset,
            selection_confirm_offset,
            selection_dispatch,
            entity_read,
            entity_offset: read_u32(entity_site + 3)?,
            text_pointer_offset: read_u32(at + 14)?,
            text_length_offset: read_u32(at + 21)?,
            wrappers,
            clear,
            rich_text_set,
            clone_string: clone_text,
            pending_edits,
            pending_notify,
            context_notify,
            autocomplete,
        });
    }
    if candidates.len() != 1 {
        return Err(format!(
            "native composer submit: expected one validated candidate, found {}",
            candidates.len()
        ));
    }
    Ok(candidates.remove(0))
}

fn locate_clear(
    image: &ReferenceScan<'_, '_>,
    code: &[u8],
    entry: usize,
    clone_text: usize,
) -> Result<(usize, usize), String> {
    let mut candidates = Vec::new();
    for line in x86::disasm(code, entry, usize::MAX) {
        if !line.text.starts_with("call ") {
            continue;
        }
        let Some(clear) = line.target else {
            continue;
        };
        if image
            .function_bounds(clear)
            .is_none_or(|(s, e)| s != clear || e - s != 223)
            || !matches(image, clear, 9, "41 56 56 57 53 48 83 EC 78")
        {
            continue;
        }
        let Some(body) = image.read(clear, 223) else {
            continue;
        };
        let mut setters = Vec::new();
        for instruction in x86::disasm(body, clear, usize::MAX) {
            let Some(vtable) = instruction.target else {
                continue;
            };
            if image.read_usize(vtable) != Some(0)
                || image.read_usize(vtable + 8) != Some(24)
                || image.read_usize(vtable + 16) != Some(8)
            {
                continue;
            }
            let Some(thunk) = image.read_usize(vtable + 24) else {
                continue;
            };
            let Some(closure) = image
                .read(thunk, 5)
                .and_then(|b| x86::jump_target(image, b, thunk))
            else {
                continue;
            };
            if image
                .function_bounds(closure)
                .is_none_or(|(s, e)| s != closure || e - s != 175)
            {
                continue;
            }
            let Some(closure_body) = image.read(closure, 175) else {
                continue;
            };
            let lines = x86::disasm(closure_body, closure, usize::MAX);
            for pair in lines.windows(2) {
                if pair[0].text != "xor r8d,r8d" || !pair[1].text.starts_with("call ") {
                    continue;
                }
                let Some(setter) = pair[1].target else {
                    continue;
                };
                if image
                    .function_bounds(setter)
                    .is_none_or(|(s, e)| s != setter || e - s != 501)
                    || !matches(image, setter, 11, "55 56 57 53 48 81 EC B8 00 00 00")
                {
                    continue;
                }
                let Some(setter_body) = image.read(setter, 501) else {
                    continue;
                };
                let setter_lines = x86::disasm(setter_body, setter, usize::MAX);
                if setter_lines
                    .iter()
                    .find(|l| l.text.starts_with("call "))
                    .and_then(|l| l.target)
                    != Some(clone_text)
                    || !setter_lines.iter().any(|l| l.text == "mov [rdi+360h],rax")
                    || !setter_lines.iter().any(|l| l.text == "mov [rdi+368h],rax")
                    || !setter_lines
                        .iter()
                        .any(|l| l.text == "and qword ptr [rdi],0")
                {
                    continue;
                }
                setters.push(setter);
            }
        }
        let setter = unique(setters, "native composer clear text setter")?;
        candidates.push((clear, setter));
    }
    candidates.sort_unstable();
    candidates.dedup();
    if candidates.len() != 1 {
        return Err(format!(
            "native composer clear: expected one validated candidate, found {}",
            candidates.len()
        ));
    }
    Ok(candidates[0])
}

fn locate_autocomplete(
    image: &ReferenceScan<'_, '_>,
    code: &[u8],
    entry: usize,
    submit: usize,
) -> Result<Autocomplete, String> {
    let mut candidates = Vec::new();
    for branch in x86::disasm(code, entry, usize::MAX) {
        if !branch.text.starts_with("jmp ") {
            continue;
        }
        let Some(adapter) = branch.target else {
            continue;
        };
        let Some((_, end)) = image.function_bounds(adapter) else {
            continue;
        };
        if end - adapter != 77
            || !matches(image, adapter, 12, "41 56 56 57 53 48 81 EC B8 00 00 00")
        {
            continue;
        }
        let adapter_code = image
            .read(adapter, 77)
            .ok_or("autocomplete adapter truncated")?;
        let adapter_lines = x86::disasm(adapter_code, adapter, usize::MAX);
        let Some(component_get) = adapter_lines
            .iter()
            .find(|l| l.text.starts_with("call "))
            .and_then(|l| l.target)
        else {
            continue;
        };
        if image
            .function_bounds(component_get)
            .is_none_or(|(s, e)| s != component_get || e - s != 48)
            || !adapter_lines.iter().any(|l| l.text == "mov rax,[rsp+48h]")
        {
            continue;
        }
        let getter_code = image
            .read(component_get, 48)
            .ok_or("component getter truncated")?;
        for getter_call in x86::disasm(getter_code, component_get, usize::MAX) {
            if !getter_call.text.starts_with("call ") {
                continue;
            }
            let Some(typed_get) = getter_call.target else {
                continue;
            };
            if image
                .function_bounds(typed_get)
                .is_none_or(|(s, e)| s != typed_get || e - s != 140)
            {
                continue;
            }
            let typed_code = image
                .read(typed_get, 140)
                .ok_or("typed component getter truncated")?;
            let typed_lines = x86::disasm(typed_code, typed_get, usize::MAX);
            if !typed_lines.iter().any(|l| l.text == "mov ecx,98h") {
                continue;
            }
            let Some(type_id) = typed_lines
                .iter()
                .find(|l| l.text.starts_with("movdqu xmm0,["))
                .and_then(|l| l.target)
            else {
                continue;
            };
            let type_bytes = image.read(type_id, 16).ok_or("component TypeId missing")?;
            for copy in image.find_bytes(type_bytes) {
                for reference in image.code_refs(copy..copy + 1) {
                    let registration = reference.function;
                    if image
                        .function_bounds(registration)
                        .is_none_or(|(s, e)| s != registration || e - s != 95)
                        || !matches(image, registration, 7, "56 57 53 48 83 EC 60")
                    {
                        continue;
                    }
                    for ensure_ref in image.code_refs(registration..registration + 1) {
                        let ensure = ensure_ref.function;
                        if image
                            .function_bounds(ensure)
                            .is_none_or(|(s, e)| s != ensure || e - s != 64)
                        {
                            continue;
                        }
                        for init_ref in image.code_refs(ensure..ensure + 1) {
                            let Some((init, end)) = image.function_bounds(init_ref.function) else {
                                continue;
                            };
                            let lines = x86::disasm(
                                image
                                    .read(init, end - init)
                                    .ok_or("component initialization truncated")?,
                                init,
                                usize::MAX,
                            );
                            let Some(call) =
                                lines.iter().position(|l| l.addr == init_ref.line.addr)
                            else {
                                continue;
                            };
                            let Some(table_line) = call.checked_sub(3).and_then(|n| lines.get(n))
                            else {
                                continue;
                            };
                            if !table_line.text.starts_with("lea rdx,[") {
                                continue;
                            }
                            let Some(table) = table_line.target else {
                                continue;
                            };
                            if (0..19).any(|i| {
                                image
                                    .read_usize(table + i * 8)
                                    .is_none_or(|p| !image.is_code(p))
                            }) {
                                continue;
                            }
                            let Some(thunk) = image.read_usize(table + 0x28) else {
                                continue;
                            };
                            let Some(confirm) = image
                                .read(thunk, 5)
                                .and_then(|b| x86::jump_target(image, b, thunk))
                            else {
                                continue;
                            };
                            if image
                                .function_bounds(confirm)
                                .is_none_or(|(s, e)| s != confirm || e - s != 448)
                            {
                                continue;
                            }
                            let confirm_code = image
                                .read(confirm, 448)
                                .ok_or("autocomplete confirm truncated")?;
                            if !matches(
                                image,
                                confirm,
                                15,
                                "55 41 57 41 56 56 57 53 48 81 EC 78 03 00 00",
                            ) || !image
                                .code_refs(submit..submit + 1)
                                .iter()
                                .any(|r| r.function == confirm)
                            {
                                continue;
                            }
                            let applies = x86::disasm(confirm_code, confirm, usize::MAX)
                                .into_iter()
                                .filter_map(|l| {
                                    let p = l.target?;
                                    (l.text.starts_with("call ")
                                        && image
                                            .function_bounds(p)
                                            .is_some_and(|(s, e)| s == p && e - s == 505))
                                    .then_some(p)
                                })
                                .collect();
                            let apply = unique(applies, "native autocomplete apply")?;
                            if !matches(
                                image,
                                apply,
                                17,
                                "55 41 57 41 56 41 54 56 57 53 48 81 EC 40 03 00 00",
                            ) {
                                continue;
                            }
                            let rows = x86::disasm(
                                image
                                    .read(apply, 505)
                                    .ok_or("autocomplete apply truncated")?,
                                apply,
                                usize::MAX,
                            )
                            .into_iter()
                            .filter_map(|l| {
                                let p = l.target?;
                                (l.text.starts_with("call ")
                                    && image
                                        .function_bounds(p)
                                        .is_some_and(|(s, e)| s == p && e - s == 2482)
                                    && matches(
                                        image,
                                        p,
                                        19,
                                        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 88 01 00 00",
                                    ))
                                .then_some(p)
                            })
                            .collect();
                            let row_dispatch = unique(rows, "native autocomplete row dispatcher")?;
                            let (select_extension, row_text, row_build) =
                                locate_row_helpers(image, apply, row_dispatch)?;
                            candidates.push(Autocomplete {
                                component_get,
                                component_table: table,
                                confirm,
                                apply,
                                row_dispatch,
                                select_extension,
                                row_text,
                                row_build,
                            });
                        }
                    }
                }
            }
        }
    }
    candidates.sort_by_key(|c| c.component_table);
    candidates.dedup_by_key(|c| c.component_table);
    if candidates.len() != 1 {
        return Err(format!(
            "native autocomplete component: expected one validated candidate, found {}",
            candidates.len()
        ));
    }
    Ok(candidates.remove(0))
}

fn calls(image: &ReferenceScan<'_, '_>, function: usize) -> Vec<usize> {
    let Some((start, end)) = image.function_bounds(function) else {
        return Vec::new();
    };
    let Some(body) = image.read(start, end - start) else {
        return Vec::new();
    };
    x86::disasm(body, start, usize::MAX)
        .into_iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .collect()
}
fn locate_selected_draft(
    image: &ReferenceScan<'_, '_>,
    composer: &ComposerSubmit,
    builder: &DescriptorBuilder,
    id_lookup: &BuiltinIdLookup,
) -> Result<SelectedDraft, String> {
    let sized = |target: usize, length| {
        image
            .function_bounds(target)
            .is_some_and(|(start, end)| start == target && end - start == length)
    };
    let lookup = unique(
        calls(image, composer.autocomplete.row_dispatch)
            .into_iter()
            .filter(|target| {
                sized(*target, 558)
                    && matches(
                        image,
                        *target,
                        17,
                        "55 41 57 41 56 41 54 56 57 53 48 81 EC 20 05 00 00",
                    )
            })
            .collect(),
        "selected command draft lookup",
    )?;
    let prepare = unique(
        calls(image, lookup)
            .into_iter()
            .filter(|target| {
                sized(*target, 481)
                    && matches(
                        image,
                        *target,
                        17,
                        "55 41 57 41 56 41 54 56 57 53 48 81 EC F0 04 00 00",
                    )
            })
            .collect(),
        "selected command draft preparation",
    )?;
    let lookup_bridge = unique(
        calls(image, prepare)
            .into_iter()
            .filter(|target| {
                sized(*target, 647) && calls(image, *target).contains(&id_lookup.entry)
            })
            .collect(),
        "selected command ID bridge",
    )?;
    if !calls(image, lookup_bridge).contains(&id_lookup.entry) {
        return Err("selected command ID route changed".into());
    }
    let format = unique(
        calls(image, prepare)
            .into_iter()
            .filter(|target| {
                sized(*target, 2569)
                    && matches(
                        image,
                        *target,
                        19,
                        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 58 01 00 00",
                    )
            })
            .collect(),
        "selected command full text formatter",
    )?;
    let code = image
        .read(format, 2569)
        .ok_or("selected command formatter truncated")?;
    let lines = x86::disasm(code, format, usize::MAX);
    let required = [
        "lea rcx,[rax+1D8h]",
        "imul rbx,[rax+230h],128h",
        "mov byte ptr [rax+rsi],20h",
        "movups [rcx],xmm0",
        "mov [rcx+10h],rax",
    ];
    if !required
        .iter()
        .all(|required| lines.iter().any(|line| &line.text == required))
        || !calls(image, format).contains(&builder.id_format_constructor)
    {
        return Err("selected command formatter no longer retains full command text".into());
    }
    let slash_template = lines.windows(4).any(|window| {
        window[0].text.starts_with("lea rdx,[")
            && window[0]
                .target
                .is_some_and(|target| image.read(target, 4) == Some(&[1, b'/', 0xc0, 0]))
            && window[3].text.starts_with("call ")
            && window[3].target == Some(builder.id_format_constructor)
    });
    if !slash_template {
        return Err("selected command slash/name formatter changed".into());
    }
    let apply_bridge = unique(
        calls(image, composer.autocomplete.row_dispatch)
            .into_iter()
            .filter(|target| {
                sized(*target, 143) && matches(image, *target, 10, "55 48 83 EC 70 48 8D 6C 24 70")
            })
            .collect(),
        "selected draft String apply bridge",
    )?;
    let (start, end) = image
        .function_bounds(apply_bridge)
        .ok_or("selected apply bridge missing")?;
    let mut applies = Vec::new();
    for line in x86::disasm(
        image
            .read(start, end - start)
            .ok_or("selected apply bridge truncated")?,
        start,
        usize::MAX,
    ) {
        let Some(table) = line.target else {
            continue;
        };
        if image.read_usize(table) != Some(0)
            || image.read_usize(table + 8) != Some(24)
            || image.read_usize(table + 16) != Some(8)
        {
            continue;
        }
        let Some(thunk) = image.read_usize(table + 24) else {
            continue;
        };
        let Some(apply) = image
            .read(thunk, 5)
            .and_then(|bytes| x86::jump_target(image, bytes, thunk))
        else {
            continue;
        };
        if !sized(apply, 285) {
            continue;
        }
        let body = image
            .read(apply, 285)
            .ok_or("selected draft apply closure truncated")?;
        let lines = x86::disasm(body, apply, usize::MAX);
        if [
            "mov r14,[rdi+120h]",
            "mov r15,[r13+8]",
            "mov r13,[r13+10h]",
            "mov rcx,[rdi+118h]",
            "mov r8,r14",
            "mov r9,r15",
        ]
        .iter()
        .all(|required| lines.iter().any(|line| &line.text == required))
        {
            applies.push(apply);
        }
    }
    let apply = unique(applies, "selected draft whole String replacement")?;
    Ok(SelectedDraft {
        lookup,
        prepare,
        format,
        apply,
    })
}

fn locate_pending_edits(
    image: &ReferenceScan<'_, '_>,
    composer: usize,
    component_get: usize,
) -> Result<(usize, usize), String> {
    let pending = unique(
        calls(image, composer)
            .into_iter()
            .filter(|target| {
                image
                    .function_bounds(*target)
                    .is_some_and(|(s, e)| s == *target && e - s == 275)
                    && matches(
                        image,
                        *target,
                        18,
                        "41 57 41 56 41 55 41 54 56 57 53 48 81 EC 80 00 00 00",
                    )
                    && image.read(*target, 275).is_some_and(|body| {
                        let lines = x86::disasm(body, *target, usize::MAX);
                        ["shl rdx,4", "test r12,r12", "setne al"]
                            .iter()
                            .all(|text| lines.iter().any(|line| line.text == *text))
                    })
            })
            .collect(),
        "native composer pending edit barrier",
    )?;
    let body = image.read(composer, 4082).ok_or("composer truncated")?;
    let lines = x86::disasm(body, composer, usize::MAX);
    let at = lines
        .iter()
        .position(|line| line.text.starts_with("call ") && line.target == Some(pending))
        .ok_or("native pending edit call missing")?;
    if lines
        .get(at + 1)
        .is_none_or(|line| line.text != "test al,al")
        || lines
            .get(at + 2)
            .is_none_or(|line| !line.text.starts_with("je "))
    {
        return Err("native composer pending barrier result changed".into());
    }
    let notify = lines
        .iter()
        .skip(at + 3)
        .find(|line| line.text.starts_with("call "))
        .and_then(|line| line.target)
        .ok_or("native pending edit notification missing")?;
    if image
        .function_bounds(notify)
        .is_none_or(|(s, e)| s != notify || e - s != 64)
        || !matches(image, notify, 10, "56 57 53 48 81 EC C0 00 00 00")
        || !calls(image, notify).contains(&component_get)
    {
        return Err("native pending edit notification changed".into());
    }
    Ok((pending, notify))
}

fn locate_row_helpers(
    image: &ReferenceScan<'_, '_>,
    apply: usize,
    dispatch: usize,
) -> Result<(usize, usize, usize), String> {
    let apply_calls = calls(image, apply);
    let dispatch_calls = calls(image, dispatch);
    let extension = unique(
        dispatch_calls
            .iter()
            .copied()
            .filter(|target| apply_calls.contains(target))
            .filter(|target| {
                image
                    .function_bounds(*target)
                    .is_some_and(|(s, e)| s == *target && e - s == 97)
                    && matches(image, *target, 11, "41 57 41 56 56 57 53 48 83 EC 40")
                    && image.read(*target, 97).is_some_and(|body| {
                        Pattern::new("4C 89 F1 48 89 DA 49 89 F8 49 89 F1")
                            .find_in(body)
                            .len()
                            == 1
                            && Pattern::new("49 FF E2 31 C0 48 83 C4 40")
                                .find_in(body)
                                .len()
                                == 1
                    })
            })
            .collect(),
        "native borrowed autocomplete selection extension",
    )?;
    // Both callers test the boolean immediately. True bypasses native application and each caller
    // retains responsibility for destroying its own row/snapshot. The wrapper owns neither.
    for caller in [apply, dispatch] {
        let (start, end) = image.function_bounds(caller).ok_or("row caller missing")?;
        let lines = x86::disasm(
            image
                .read(start, end - start)
                .ok_or("row caller truncated")?,
            start,
            usize::MAX,
        );
        let position = lines
            .iter()
            .position(|line| line.text.starts_with("call ") && line.target == Some(extension))
            .ok_or("row extension call missing")?;
        let after = lines[position + 1..].iter().find(|line| line.text != "nop");
        if after.is_none_or(|line| line.text != "test al,al") {
            return Err("row extension result is not checked".into());
        }
    }
    let formatter = unique(
        dispatch_calls
            .into_iter()
            .filter(|target| {
                image
                    .function_bounds(*target)
                    .is_some_and(|(s, e)| s == *target && e - s == 403)
                    && matches(image, *target, 7, "55 56 57 48 83 EC 70")
            })
            .collect(),
        "native autocomplete row text",
    )?;
    let body = image.read(formatter, 403).ok_or("row text truncated")?;
    let lines = x86::disasm(body, formatter, usize::MAX);
    let table = lines
        .iter()
        .find(|line| line.text.starts_with("lea rcx,["))
        .and_then(|line| line.target)
        .ok_or("row text jump table missing")?;
    let relative = image
        .read_u32(table + 7 * 4)
        .ok_or("row text tag8 missing")? as i32;
    let tag8 = table
        .checked_add_signed(relative as isize)
        .ok_or("row text tag8 overflow")?;
    if !matches(image, tag8, 4, "48 83 C2 30")
        || !lines
            .iter()
            .any(|line| line.text == "adc rax,0FFFFFFFFFFFFFFFFh")
    {
        return Err("native command row text layout changed".into());
    }
    let row_build = unique(
        image
            .scan(Pattern::new("4D 8B A9 80 01 00 00 49 8D 91 90 01 00 00"))
            .into_iter()
            .filter_map(|at| image.function_bounds(at).map(|b| b.0))
            .filter(|start| {
                image
                    .function_bounds(*start)
                    .is_some_and(|(s, e)| s == *start && e - s == 299)
                    && matches(
                        image,
                        *start,
                        19,
                        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC D8 00 00 00",
                    )
                    && image.read(*start, 299).is_some_and(|body| {
                        let lines = x86::disasm(body, *start, usize::MAX);
                        [
                            "lea rdx,[r14+1D8h]",
                            "lea rdx,[r14+208h]",
                            "movups [rsi+18h],xmm0",
                            "movups [rsi+30h],xmm0",
                            "movups [rsi+48h],xmm0",
                            "mov qword ptr [rsi],8",
                        ]
                        .iter()
                        .all(|required| lines.iter().any(|line| line.text == *required))
                    })
            })
            .collect(),
        "native command autocomplete row constructor",
    )?;
    Ok((extension, formatter, row_build))
}

fn locate_descriptor_builder(
    image: &ReferenceScan<'_, '_>,
    collector: usize,
) -> Result<DescriptorBuilder, String> {
    let mut builders = Vec::new();
    for adapter in calls(image, collector) {
        if image
            .function_bounds(adapter)
            .is_none_or(|(s, e)| s != adapter || e - s != 175)
        {
            continue;
        }
        for entry in calls(image, adapter) {
            if image
                .function_bounds(entry)
                .is_none_or(|(s, e)| s != entry || e - s != 1707)
                || !matches(
                    image,
                    entry,
                    19,
                    "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC A8 06 00 00",
                )
            {
                continue;
            }
            let body = image
                .read(entry, 1707)
                .ok_or("descriptor builder truncated")?;
            let lines = x86::disasm(body, entry, usize::MAX);
            // Final native ID is formatted from the descriptor kind, then replaces an owned String
            // in the 0x238-byte output. Its +0x190 offset is derived from these two frame addresses.
            if !lines.iter().any(|line| line.text == "add rdi,51h")
                || !lines.iter().any(|line| line.text == "lea rcx,[rbp+510h]")
                || !lines.iter().any(|line| line.text == "lea rdx,[rbp+380h]")
                || !lines.iter().any(|line| line.text == "mov r8d,238h")
                || !lines.iter().any(|line| line.text == "mov [rbp+230h],rbx")
            {
                continue;
            }
            let kind = lines
                .iter()
                .position(|line| line.text == "add rdi,51h")
                .ok_or("descriptor kind format missing")?;
            let numeric_display = lines
                .get(kind + 2)
                .and_then(|line| line.target)
                .ok_or("descriptor numeric formatter missing")?;
            let id_format_template = lines
                .get(kind + 4)
                .and_then(|line| line.target)
                .ok_or("descriptor ID format template missing")?;
            let call = lines
                .get(kind + 7)
                .ok_or("descriptor ID format call missing")?;
            let id_format_constructor = call.target.ok_or("descriptor ID format target missing")?;
            if !call.text.starts_with("call ")
                || call.len != 5
                || lines
                    .get(kind + 1)
                    .is_none_or(|line| line.text != "mov [rbp-40h],rdi")
                || lines
                    .get(kind + 3)
                    .is_none_or(|line| line.text != "mov [rbp-38h],rax")
                || lines
                    .get(kind + 6)
                    .is_none_or(|line| line.text != "lea r8,[rbp-40h]")
                || image.read(id_format_template, 4) != Some(&[1, b'-', 0xc0, 0])
                || image
                    .function_bounds(numeric_display)
                    .is_none_or(|(s, e)| s != numeric_display || e - s != 168)
                || image
                    .function_bounds(id_format_constructor)
                    .is_none_or(|(s, e)| s != id_format_constructor || e - s != 412)
                || !matches(
                    image,
                    id_format_constructor,
                    12,
                    "55 41 57 41 56 56 57 53 48 83 EC 58",
                )
            {
                continue;
            }
            let drop_string = unique(
                calls(image, entry)
                    .into_iter()
                    .filter(|target| {
                        matches(
                            image,
                            *target,
                            16,
                            "BA 01 00 00 00 41 B8 01 00 00 00 E9 ?? ?? ?? ??",
                        )
                    })
                    .collect(),
                "native descriptor String drop",
            )?;
            builders.push(DescriptorBuilder {
                entry,
                id_offset: 0x510 - 0x380,
                name_offset: 0x1d8,
                drop_string,
                id_format_call: call.addr,
                id_format_constructor,
                id_format_template,
            });
        }
    }
    builders.sort_by_key(|builder| builder.entry);
    builders.dedup_by_key(|builder| builder.entry);
    if builders.len() != 1 {
        return Err(format!(
            "native descriptor builder: expected one, found {}",
            builders.len()
        ));
    }
    // Name starts at +0x1d8 after normalization, independently checked by the row constructor below.
    Ok(builders.remove(0))
}

fn locate_builtin_id_lookup(
    image: &ReferenceScan<'_, '_>,
    builder: usize,
    descriptors: usize,
    descriptors_end: usize,
    collector: usize,
) -> Result<BuiltinIdLookup, String> {
    let mut candidates = Vec::new();
    for reference in image.code_refs(builder..builder + 1) {
        let lookup = reference.function;
        if image
            .function_bounds(lookup)
            .is_none_or(|(s, e)| s != lookup || e - s != 418)
            || !matches(image, lookup, 11, "41 57 41 56 56 57 53 48 83 EC 40")
        {
            continue;
        }
        let body = image
            .read(lookup, 418)
            .ok_or("builtin ID lookup truncated")?;
        let lines = x86::disasm(body, lookup, usize::MAX);
        if ["mov ecx,23E7Fh", "cmp al,12h", "mov qword ptr [rsi],2"]
            .iter()
            .any(|text| !lines.iter().any(|line| line.text == *text))
        {
            continue;
        }
        let table = unique(
            lines
                .iter()
                .filter(|line| line.text.starts_with("lea rcx,["))
                .filter_map(|line| line.target)
                .filter(|table| {
                    image
                        .read_usize(*table)
                        .is_some_and(|p| (descriptors..descriptors_end).contains(&p))
                })
                .filter(|table| {
                    (0..19).all(|index| {
                        0x23e7fu32 & (1 << index) == 0
                            || image.read_usize(*table + index * 8).is_some_and(|pointer| {
                                (descriptors..descriptors_end).contains(&pointer)
                                    && (pointer - descriptors).is_multiple_of(0x58)
                            })
                    })
                })
                .collect(),
            "builtin ID descriptor index",
        )?;
        // The native ID parser accepts -1..-19 and checks this exact occupancy mask before indexing.
        // Every occupied entry must be a complete descriptor inside the already validated slice.
        for index in 0..19 {
            let pointer = image
                .read_usize(table + index * 8)
                .ok_or("builtin ID table truncated")?;
            if (0x23e7fu32 & (1 << index) != 0)
                && (!(descriptors..descriptors_end).contains(&pointer)
                    || !(pointer - descriptors).is_multiple_of(0x58))
            {
                return Err("builtin ID table points outside native descriptors".into());
            }
        }
        let template = image
            .read_usize(table + 4 * 8)
            .ok_or("native Me ID missing")?;
        let name_pointer = image
            .read_usize(template + 0x10)
            .ok_or("native Me name missing")?;
        if image.read_usize(template + 0x18) != Some(2)
            || image.read(name_pointer, 2) != Some(b"me")
            || image.read(template + 0x50, 2) != Some(&[1, 5])
        {
            return Err("builtin ID five does not map to the validated Me template".into());
        }
        let shared = calls(image, collector);
        let access_check = unique(
            calls(image, lookup)
                .into_iter()
                .filter(|target| shared.contains(target))
                .collect(),
            "builtin descriptor access check",
        )?;
        candidates.push(BuiltinIdLookup {
            entry: lookup,
            descriptor_table: table,
            access_check,
            template_descriptor: template,
        });
    }
    candidates.sort_by_key(|c| c.entry);
    candidates.dedup_by_key(|c| c.entry);
    if candidates.len() != 1 {
        return Err(format!(
            "builtin command ID lookup: expected one, found {}",
            candidates.len()
        ));
    }
    Ok(candidates.remove(0))
}

fn locate_builtin_name_query(
    image: &ReferenceScan<'_, '_>,
    builder: usize,
    drop_string: usize,
    table: usize,
) -> Result<BuiltinNameQuery, String> {
    let mut candidates = Vec::new();
    for reference in image.code_refs(builder..builder + 1) {
        let entry = reference.function;
        if image
            .function_bounds(entry)
            .is_none_or(|(s, e)| s != entry || e - s != 1441)
            || !matches(
                image,
                entry,
                19,
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 68 05 00 00",
            )
        {
            continue;
        }
        let body = image
            .read(entry, 1441)
            .ok_or("builtin name query truncated")?;
        let lines = x86::disasm(body, entry, usize::MAX);
        if !lines
            .iter()
            .any(|line| line.text.starts_with("lea rbx,[") && line.target == Some(table))
            || [
                "cmp rsi,5D8h",
                "mov [r14+258h],rsi",
                "mov [r14+260h],rbx",
                "mov byte ptr [r14+250h],0",
                "mov r8d,250h",
            ]
            .iter()
            .any(|text| !lines.iter().any(|line| line.text == *text))
        {
            continue;
        }
        let trim = calls(image, entry)
            .into_iter()
            .next()
            .ok_or("query trim missing")?;
        if image
            .function_bounds(trim)
            .is_none_or(|(s, e)| s != trim || e - s != 88)
            || !matches(image, trim, 7, "56 57 53 48 83 EC 60")
            || !image.read(trim, 88).is_some_and(|body| {
                let lines = x86::disasm(body, trim, usize::MAX);
                ["sub rsi,rax", "add rdi,rax", "mov rax,rdi", "mov rdx,rsi"]
                    .iter()
                    .all(|text| lines.iter().any(|line| line.text == *text))
            })
        {
            continue;
        }
        let callers = image
            .code_refs(entry..entry + 1)
            .into_iter()
            .map(|reference| reference.function)
            .collect();
        let caller = unique(callers, "native name query result consumer")?;
        if image
            .function_bounds(caller)
            .is_none_or(|(s, e)| s != caller || e - s != 833)
        {
            return Err("native name query result consumer changed".into());
        }
        let caller_lines = x86::disasm(
            image.read(caller, 833).ok_or("query consumer truncated")?,
            caller,
            usize::MAX,
        );
        if ["lea rcx,[rbp+488h]", "lea rcx,[rbp+6C0h]"]
            .iter()
            .any(|text| !caller_lines.iter().any(|line| line.text == *text))
        {
            return Err("native name query extra String cleanup changed".into());
        }
        let drop_command = unique(
            calls(image, caller)
                .into_iter()
                .filter(|target| {
                    image
                        .function_bounds(*target)
                        .is_some_and(|(s, e)| s == *target && e - s == 249)
                        && matches(image, *target, 5, "55 48 83 EC 40")
                        && calls(image, *target)
                            .iter()
                            .filter(|callee| **callee == drop_string)
                            .count()
                            == 5
                })
                .collect(),
            "native command object destructor",
        )?;
        candidates.push(BuiltinNameQuery {
            entry,
            trim,
            size: 0x268,
            tail_pointer_offset: 0x258,
            tail_length_offset: 0x260,
            drop_command,
            extra_string_offset: 0x6c0 - 0x488,
        });
    }
    if candidates.len() != 1 {
        return Err(format!(
            "native builtin name query: expected one, found {}",
            candidates.len()
        ));
    }
    Ok(candidates.remove(0))
}

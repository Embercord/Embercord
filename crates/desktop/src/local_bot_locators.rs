//! Shared client-local bot response surfaces, resolved from the existing builtin command path.
use serde::{Deserialize, Serialize};
use crate::command_locators::CommandSurfaces;
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, pattern::Pattern, x86};
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotSurfaces {
    pub entry: usize,
    pub operation: usize,
    pub json_constructor: usize,
    pub format_call: usize,
    pub format_original: usize,
    pub format_template: usize,
    pub author_display: usize,
    pub window_context: usize,
    pub clone_context: usize,
    pub store_ref: usize,
    pub drop_context: usize,
}
fn unique(mut list: Vec<usize>, name: &str) -> Result<usize, String> {
    list.sort_unstable();
    list.dedup();
    match list.as_slice() {
        [one] => Ok(*one),
        _ => Err(format!(
            "{name}: expected one validated candidate, found {}",
            list.len()
        )),
    }
}
fn sized(image: &ReferenceScan<'_, '_>, at: usize, length: usize) -> bool {
    image
        .function_bounds(at)
        .is_some_and(|(start, end)| start == at && end - start == length)
}
fn matches(image: &ReferenceScan<'_, '_>, at: usize, length: usize, pattern: &'static str) -> bool {
    image
        .read(at, length)
        .is_some_and(|bytes| Pattern::new(pattern).find_in(bytes) == [0])
}
fn lines(image: &ReferenceScan<'_, '_>, at: usize) -> Vec<x86::Line> {
    let Some((start, end)) = image.function_bounds(at) else {
        return vec![];
    };
    image
        .read(start, end - start)
        .map(|bytes| x86::disasm(bytes, start, usize::MAX))
        .unwrap_or_default()
}
fn calls(image: &ReferenceScan<'_, '_>, at: usize) -> Vec<usize> {
    lines(image, at)
        .into_iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .collect()
}
pub fn locate(image: &Image<'_>, commands: &CommandSurfaces) -> Result<BotSurfaces, String> {
    let scan = ReferenceScan::new(image);
    locate_scanned(&scan, commands)
}

pub fn locate_scanned(
    image: &ReferenceScan<'_, '_>,
    commands: &CommandSurfaces,
) -> Result<BotSurfaces, String> {
    let mut operations = Vec::new();
    for anchor in image.find_bytes(b"bot message didn't parse") {
        operations.extend(
            image
                .literal_loads(anchor)
                .into_iter()
                .map(|reference| reference.function)
                .filter(|target| sized(image, *target, 2227)),
        );
    }
    let operation = unique(operations, "native local bot Store operation")?;
    if !matches(
        image,
        operation,
        19,
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 68 0B 00 00",
    ) {
        return Err("native bot operation prologue changed".into());
    }
    let mut wrappers: Vec<_> = image
        .code_refs(operation..operation + 1)
        .into_iter()
        .map(|reference| reference.function)
        .filter(|target| sized(image, *target, 695))
        .collect();
    wrappers.retain(|target| {
        commands
            .builtin_factories
            .iter()
            .all(|future| calls(image, future.poll).contains(target))
    });
    let entry = unique(
        wrappers,
        "native local bot wrapper shared by builtin futures",
    )?;
    let wrapper = lines(image, entry);
    if !matches(
        image,
        entry,
        15,
        "55 41 57 41 56 56 57 53 48 81 EC 28 04 00 00",
    ) || ![
        "mov rsi,rcx",
        "mov [rbp+268h],r8",
        "mov [rbp+270h],r9",
        "mov eax,1",
        "mov rdx,rdi",
    ]
    .iter()
    .all(|required| wrapper.iter().any(|line| &line.text == required))
    {
        return Err("native local bot wrapper register/return ABI changed".into());
    }
    let json_constructor = unique(
        calls(image, operation)
            .into_iter()
            .filter(|target| {
                sized(image, *target, 505)
                    && matches(image, *target, 9, "55 56 48 81 EC C8 00 00 00")
            })
            .collect(),
        "native bot JSON constructor",
    )?;
    let constructor = lines(image, json_constructor);
    let format_original = commands.descriptor_builder.id_format_constructor;
    let mut templates = Vec::new();
    for window in constructor.windows(4) {
        if !window[0].text.starts_with("lea rdx,[")
            || !window[3].text.starts_with("call ")
            || window[3].target != Some(format_original)
        {
            continue;
        }
        let Some(template) = window[0].target else {
            continue;
        };
        if image.read(template, 8) == Some(&[7, b'{', b'"', b'i', b'd', b'"', b':', b'"'])
            && image.read(template, 300).is_some_and(|bytes| {
                Pattern::new("66 6C 61 67 73 22 3A 36 34")
                    .find_in(bytes)
                    .len()
                    == 1
            })
        {
            templates.push((template, window[3].addr));
        }
    }
    if templates.len() != 1 {
        return Err("native local bot JSON format call/template changed".into());
    }
    let (format_template, format_call) = templates[0];
    let author_display = constructor
        .windows(2)
        .find_map(|window| {
            (window[0].text.starts_with("lea rcx,[") && window[1].text == "mov [rbp-10h],rcx")
                .then_some(window[0].target)
                .flatten()
        })
        .ok_or("native bot author formatter missing")?;
    if !matches(
        image,
        author_display,
        13,
        "49 89 D0 48 8B 01 48 8B 51 08 48 89 C1",
    ) {
        return Err("native bot author borrowed-str layout changed".into());
    }
    let composer = lines(image, commands.composer.entry);
    let window_context = unique(
        composer
            .iter()
            .filter(|line| line.text.starts_with("call "))
            .filter_map(|line| line.target)
            .filter(|target| {
                sized(image, *target, 117) && matches(image, *target, 7, "56 57 53 48 83 EC 50")
            })
            .collect(),
        "native Window command context",
    )?;
    let clone_context = unique(
        composer
            .iter()
            .filter(|line| line.text.starts_with("call "))
            .filter_map(|line| line.target)
            .filter(|target| {
                matches(
                    image,
                    *target,
                    24,
                    "83 3A 01 75 ?? 48 8B 42 08 F0 48 FF 00 41 B8 01 00 00 00 7F ?? EB ?? 48",
                )
            })
            .collect(),
        "native owned command context clone",
    )?;
    if !image.read(clone_context, 85).is_some_and(|body| {
        [
            "4C 8B 4A 20 F0 49 FF 01",
            "4C 89 49 20",
            "4C 89 51 28",
            "4C 89 59 10",
            "48 89 51 18",
            "48 89 C8 C3",
        ]
        .iter()
        .all(|pattern| Pattern::new(pattern).find_in(body).len() == 1)
    }) {
        return Err("native context clone no longer owns both reference counts".into());
    }
    let store_ref = unique(
        composer
            .iter()
            .filter(|line| line.text.starts_with("call "))
            .filter_map(|line| line.target)
            .filter(|target| matches(image, *target, 5, "48 8D 41 20 C3"))
            .collect(),
        "native command Store field accessor",
    )?;
    let drop_context = unique(
        composer
            .iter()
            .filter(|line| line.text.starts_with("call "))
            .filter_map(|line| line.target)
            .filter(|target| {
                sized(image, *target, 84)
                    && matches(image, *target, 10, "55 48 83 EC 30 48 8D 6C 24 30")
                    && image.read(*target, 84).is_some_and(|body| {
                        Pattern::new("48 83 C1 20").find_in(body).len() == 1
                            && Pattern::new("F0 48 FF 08").find_in(body).len() == 2
                    })
            })
            .collect(),
        "native owned command context destructor",
    )?;
    let flow: Vec<_> = composer.iter().filter(|line| line.text != "nop").collect();
    let lease_flow = flow
        .windows(8)
        .filter(|window| {
            window[0].text.starts_with("call ")
                && window[0].target == Some(window_context)
                && window[1].text == "lea r14,[rbp+550h]"
                && window[2].text == "mov rcx,r14"
                && window[3].text == "mov rdx,rax"
                && window[4].text.starts_with("call ")
                && window[4].target == Some(clone_context)
                && window[5].text == "mov rcx,r14"
                && window[6].text.starts_with("call ")
                && window[6].target == Some(store_ref)
                && window[7].text == "mov r13,rax"
        })
        .count();
    let drops = flow
        .windows(2)
        .filter(|window| {
            window[0].text == "lea rcx,[rbp+550h]"
                && window[1].text.starts_with("call ")
                && window[1].target == Some(drop_context)
        })
        .count();
    if lease_flow != 1 || drops < 2 {
        return Err("native Window/context/Store ownership flow changed".into());
    }
    Ok(BotSurfaces {
        entry,
        operation,
        json_constructor,
        format_call,
        format_original,
        format_template,
        author_display,
        window_context,
        clone_context,
        store_ref,
        drop_context,
    })
}

//! Locate only Phoenix's asynchronous SendTo shortcut worker. Static image inspection only.
use serde::{Deserialize, Serialize};
use crate::{input_locators, reference_scan::ReferenceScan};
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};

#[path = "send_to_locators/current.rs"]
mod current;

// FOLDERID_SendTo in native GUID byte order.
const SEND_TO_FOLDER: [u8; 16] = [
    0x6c, 0x03, 0x83, 0x89, 0xc0, 0x27, 0x4b, 0x40, 0x8f, 0x08, 0x10, 0x2d, 0x10, 0xdc, 0xfd, 0x74,
];

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendTo {
    pub call: usize,
    pub worker: usize,
    pub writer: usize,
    pub thread_factory: usize,
}
fn body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(address)?;
    if start != address || end - start > 0x2000 {
        return None;
    }
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|line| line.text == text)
}
fn calls(lines: &[Line]) -> impl Iterator<Item = usize> + '_ {
    lines
        .iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
}
fn unique<T: Ord + Copy>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [value] => Ok(*value),
        _ => Err(format!(
            "SendTo {label}: expected one validated native path"
        )),
    }
}
pub fn locate(scan: &ReferenceScan<'_, '_>) -> Result<SendTo, String> {
    let image: &Image<'_> = scan;
    let folders = image.find_bytes(&SEND_TO_FOLDER);
    let names = image.find_bytes(b"Discord Phoenix.lnk");
    let wide_args = "--share-files\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let args = image.find_bytes(&wide_args);
    let folder_api = input_locators::import_slot(image, "shell32.dll", "SHGetKnownFolderPath")?;
    let com_init = input_locators::import_slot(image, "ole32.dll", "CoInitializeEx")?;
    let com_end = input_locators::import_slot(image, "ole32.dll", "CoUninitialize")?;
    let thread_api = input_locators::import_slot(image, "KERNEL32.dll", "CreateThread")?;
    let mut writers = Vec::new();
    for folder in folders {
        for reference in scan.code_refs(folder..folder + 1) {
            let Some(lines) = body(image, reference.function) else {
                continue;
            };
            if !reference.line.text.starts_with("lea rcx,[")
                || ![folder_api, com_init, com_end]
                    .iter()
                    .all(|target| calls(&lines).any(|f| f == *target))
                || !lines
                    .iter()
                    .any(|line| line.target.is_some_and(|target| names.contains(&target)))
            {
                continue;
            }
            let args_call = lines.windows(3).find_map(|w| {
                (w[0].text.starts_with("lea rdx,[")
                    && w[0].target.is_some_and(|target| args.contains(&target))
                    && w[1].text == "lea rcx,[rbp+30h]"
                    && w[2].text.starts_with("call "))
                .then_some(w[2].target)
                .flatten()
            });
            if !args_call
                .and_then(|f| body(image, f))
                .is_some_and(|b| has(&b, "mov rdi,[rax+58h]"))
                || !calls(&lines)
                    .filter_map(|f| body(image, f))
                    .any(|b| has(&b, "mov rax,[rax+0A0h]"))
                || !calls(&lines)
                    .filter_map(|f| body(image, f))
                    .any(|b| has(&b, "mov rax,[rax+30h]") && has(&b, "movzx r8d,r8b"))
            {
                continue;
            }
            writers.push(reference.function);
        }
    }
    let writer = unique(writers, "KnownFolder/name/arguments/COM writer")?;
    let logs = image.find_bytes(b"share: Send To shortcuts");
    let mut workers = Vec::new();
    for reference in scan.code_refs(writer..writer + 1) {
        let Some(lines) = body(image, reference.function) else {
            continue;
        };
        if reference.line.text.starts_with("call ")
            && [
                "mov [rbp+38h],rcx",
                "mov cl,[rcx+20h]",
                "mov rcx,[rbp+8]",
                "mov rdx,[rbp+10h]",
                "test edx,edx",
            ]
            .iter()
            .all(|text| has(&lines, text))
            && lines
                .iter()
                .any(|line| line.target.is_some_and(|target| logs.contains(&target)))
        {
            workers.push(reference.function);
        }
    }
    let worker = unique(workers, "owned worker")?;
    let mut sites = Vec::new();
    for reference in scan.code_refs(worker..worker + 1) {
        if reference.line.len != 5
            || !reference.line.text.starts_with("call ")
            || image.read(reference.line.addr, 1) != Some(&[0xe8][..])
        {
            continue;
        }
        let Some(lines) = body(image, reference.function) else {
            continue;
        };
        let Some(index) = lines
            .iter()
            .position(|line| line.addr == reference.line.addr)
        else {
            continue;
        };
        // A single opaque owning environment is moved to RCX; the worker result is unit, ignored
        // before its thread-completion packet is filled. No App/Window/Context is borrowed here.
        if !has(&lines[..index], "lea rcx,[rbp-60h]")
            || !has(&lines[..index], "mov [rcx+20h],rax")
            || !has(&lines[..index], "movaps [rcx+10h],xmm1")
            || !has(&lines[..index], "movaps [rcx],xmm0")
            || !has(&lines[index + 1..], "mov qword ptr [rbp+78h],0")
        {
            continue;
        }
        let mut factories = Vec::new();
        for slot in image.pointers_to(reference.function) {
            let Some(table) = slot.checked_sub(24) else {
                continue;
            };
            if image.read_usize(table + 8) != Some(0x50) || image.read_usize(table + 16) != Some(8)
            {
                continue;
            }
            for factory_ref in scan.code_refs(table..table + 1) {
                let Some(factory) = body(image, factory_ref.function) else {
                    continue;
                };
                if !factory_ref.line.text.starts_with("lea rax,[") {
                    continue;
                }
                if calls(&factory).filter_map(|f| body(image, f)).any(|spawn| {
                    calls(&spawn).any(|f| f == thread_api) && has(&spawn, "mov r9,rdi")
                }) {
                    factories.push(factory_ref.function);
                }
            }
        }
        if let Ok(thread_factory) = unique(factories, "native thread factory") {
            sites.push(SendTo {
                call: reference.line.addr,
                worker,
                writer,
                thread_factory,
            });
        }
    }
    match sites.as_slice() {
        [found] => Ok(*found),
        _ => Err("SendTo unit-worker callsite unavailable or ambiguous".into()),
    }
}

/// Official startup owns a unit worker with an inline legacy fallback. A separate client-switch
/// worker calls the same stable shortcut writer with a different signature.
pub fn locate_official(scan: &ReferenceScan<'_, '_>) -> Result<SendTo, String> {
    let image: &Image<'_> = scan;
    let folders = image.find_bytes(&SEND_TO_FOLDER);
    let fallback_names = image.find_bytes(b"Discord Phoenix.lnk");
    let arguments = image.find_bytes(b"--share-files");
    let description = image.find_bytes(b"D\0i\0s\0c\0o\0r\0d\0\0\0");
    let folder_api = input_locators::import_slot(image, "shell32.dll", "SHGetKnownFolderPath")?;
    let com_init = input_locators::import_slot(image, "ole32.dll", "CoInitializeEx")?;
    let com_end = input_locators::import_slot(image, "ole32.dll", "CoUninitialize")?;
    let thread_api = input_locators::import_slot(image, "KERNEL32.dll", "CreateThread")?;
    let has_reference = |lines: &[Line], targets: &[usize]| {
        lines
            .iter()
            .any(|line| line.target.is_some_and(|target| targets.contains(&target)))
    };
    let has_folder_lookup = |lines: &[Line]| {
        has_reference(lines, &folders)
            && calls(lines)
                .filter_map(|target| body(image, target))
                .any(|lookup| calls(&lookup).any(|target| target == folder_api))
    };
    let is_writer = |target, direct: Option<usize>| {
        body(image, target).is_some_and(|writer| {
            has_reference(&writer, &arguments)
                && has_reference(&writer, &description)
                && [com_init, com_end]
                    .iter()
                    .all(|slot| calls(&writer).any(|target| target == *slot))
                && (if let Some(profile) = direct {
                    current::writer_lookup(scan, profile, target, &folders, folder_api)
                } else {
                    calls(&writer)
                        .filter_map(|target| body(image, target))
                        .any(|lookup| has_folder_lookup(&lookup))
                })
                && [
                    "mov rdi,[rax+0A0h]",
                    "mov rdi,[rax+58h]",
                    "mov rdi,[rax+30h]",
                ]
                .iter()
                .all(|instruction| {
                    calls(&writer)
                        .filter_map(|target| body(image, target))
                        .any(|setter| has(&setter, instruction))
                })
        })
    };
    let mut workers = Vec::new();
    for anchor in image.find_bytes(b"share: Send To shortcuts") {
        for reference in scan.code_refs(anchor..anchor + 1) {
            let Some(worker) = body(image, reference.function) else {
                continue;
            };
            if !has(&worker, "mov cl,[rcx+20h]") || !has_reference(&worker, &fallback_names) {
                continue;
            }
            let direct = current::worker(scan, reference.function, &worker, &folders, folder_api);
            if direct.is_some()
                || (has(&worker, "mov [rbp+50h],rcx") && has_folder_lookup(&worker))
            {
                workers.push((reference.function, direct));
            }
        }
    }
    let (worker, direct) = unique(workers, "official startup worker")?;
    let worker_body = body(image, worker).ok_or("Official SendTo worker body unavailable")?;
    let writer = unique(
        calls(&worker_body)
            .filter(|target| is_writer(*target, direct))
            .collect(),
        "official installed shortcut writer",
    )?;
    let mut sites = Vec::new();
    for reference in scan.code_refs(worker..worker + 1) {
        if let Some(profile) = direct {
            if let Some(site) = current::site(
                scan,
                profile,
                reference.function,
                reference.line.addr,
                worker,
                writer,
                thread_api,
            ) {
                sites.push(site);
            }
            continue;
        }
        let Some(wrapper) = body(image, reference.function) else {
            continue;
        };
        let Some(index) = wrapper
            .iter()
            .position(|line| line.addr == reference.line.addr)
        else {
            continue;
        };
        let setup = [
            "mov rax,[rbp+58h]",
            "lea rcx,[rbp-60h]",
            "mov [rcx+20h],rax",
            "movups xmm0,[rbp+38h]",
            "movups xmm1,[rbp+48h]",
            "movaps [rcx+10h],xmm1",
            "movaps [rcx],xmm0",
            "mov byte ptr [rbp+67h],0",
        ];
        if index < setup.len()
            || reference.line.len != 5
            || !reference.line.text.starts_with("call ")
            || image.read(reference.line.addr, 1) != Some(&[0xe8])
            || !wrapper[index - setup.len()..index]
                .iter()
                .map(|line| line.text.as_str())
                .eq(setup)
            || !wrapper[index + 1..]
                .iter()
                .map(|line| line.text.as_str())
                .eq([
                    "nop",
                    "add rsp,0F0h",
                    "pop rdi",
                    "pop rsi",
                    "pop rbp",
                    "ret",
                ])
        {
            continue;
        }
        if let Ok(thread_factory) = official_thread_factory(scan, reference.function, thread_api) {
            sites.push(SendTo {
                call: reference.line.addr,
                worker,
                writer,
                thread_factory,
            });
        }
    }
    match sites.as_slice() {
        [found] => Ok(*found),
        _ => Err("Official SendTo unit-worker callsite unavailable or ambiguous".into()),
    }
}

fn official_thread_factory(
    scan: &ReferenceScan<'_, '_>,
    wrapper: usize,
    thread_api: usize,
) -> Result<usize, String> {
    let image: &Image<'_> = scan;
    let mut factories = Vec::new();
    for reference in scan.code_refs(wrapper..wrapper + 1) {
        let Some(invoker) = body(image, reference.function) else {
            continue;
        };
        // The unwind shim passes the captured argument in RCX to the callback held in RAX.
        let has_unit_callback = invoker.windows(3).any(|lines| {
            lines[0].addr == reference.line.addr
                && lines[0].text.starts_with("lea rcx,[")
                && lines[1].text.starts_with("lea r8,[")
                && lines[2].text.starts_with("call ")
                && lines[2]
                    .target
                    .and_then(|target| body(image, target))
                    .is_some_and(|shim| {
                        has(&shim, "mov rax,rcx")
                            && has(&shim, "mov rcx,rdx")
                            && has(&shim, "mov dword ptr [rbp-18h],0")
                    })
        });
        if !has_unit_callback {
            continue;
        }
        for slot in image.pointers_to(reference.function) {
            let Some(table) = slot.checked_sub(24) else {
                continue;
            };
            if image.read_usize(table + 8) != Some(0x50) || image.read_usize(table + 16) != Some(8)
            {
                continue;
            }
            for factory_ref in scan.code_refs(table..table + 1) {
                let Some(factory) = body(image, factory_ref.function) else {
                    continue;
                };
                if factory_ref.line.text.starts_with("lea rax,[")
                    && calls(&factory)
                        .filter_map(|target| body(image, target))
                        .any(|spawn| {
                            has(&spawn, "mov r9,rbx")
                                && calls(&spawn).any(|target| target == thread_api)
                        })
                {
                    factories.push(factory_ref.function);
                }
            }
        }
    }
    unique(factories, "official startup thread factory")
}


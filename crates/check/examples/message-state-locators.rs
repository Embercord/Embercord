//! Offline independent corruption checks. This never loads the runtime or invokes native code.
#[path = "../../desktop/src/message_action_locators.rs"]
mod message_action_locators;
#[path = "../../desktop/src/message_event_legacy_locators.rs"]
mod message_event_locators;
use message_action_locators::message_state;
use phoenix_hook::{
    image::{Image, Segment},
    x86,
};
use std::borrow::Cow;

fn patch<'a>(image: &'a Image<'_>, address: usize, bytes: Vec<u8>) -> Image<'a> {
    let mut segments = vec![Segment {
        addr: address,
        bytes: Cow::Owned(bytes),
        executable: false,
        writable: false,
    }];
    segments.extend(image.segments.iter().map(|s| Segment {
        addr: s.addr,
        bytes: Cow::Borrowed(s.bytes.as_ref()),
        executable: s.executable,
        writable: s.writable,
    }));
    Image {
        path: image.path.clone(),
        build_id: image.build_id,
        segments,
        eh_frame_hdr: image.eh_frame_hdr,
        arm_exidx: image.arm_exidx,
        pdata: image.pdata,
        pointer_width: image.pointer_width,
    }
}
fn instruction_patch<'a>(
    image: &'a Image<'_>,
    function: usize,
    text: &str,
    change: u8,
) -> Result<Image<'a>, String> {
    let (start, end) = image
        .function_bounds(function)
        .unwrap_or((function, function + 0x100));
    let mut bytes = image
        .read(start, end - start)
        .ok_or("fixture function")?
        .to_vec();
    let line = x86::disasm(&bytes, start, usize::MAX)
        .into_iter()
        .find(|l| l.text == text)
        .ok_or_else(|| format!("fixture instruction unavailable: {text}"))?;
    let at = line.addr - start;
    match change {
        0 => bytes[at + line.len - 1] ^= 1,
        1 => bytes[at + line.len - 4] ^= 8,
        2 => {
            // Replace a stack home with an equal-sized non-stack write plus NOP.
            bytes[at..at + 5].copy_from_slice(&[0x48, 0x89, 0x51, 0x28, 0x90]);
        }
        _ => return Err("fixture mutation".into()),
    }
    Ok(patch(image, start, bytes))
}
fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("expected stock executable path")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = file.image();
    let a = message_action_locators::locate(image)?;
    let found = &a.messages;
    println!("validated live lookup/status and delete/pending/outbox proof");
    let e = &found.evidence;
    let mut count = 0;
    for (function, text, change, name) in [
        (
            found.lookup,
            "add rcx,10h".into(),
            0,
            "borrowed Message Arc header",
        ),
        (
            found.lookup,
            format!("cmp [rcx+{:X}h],rsi", found.message_id + 16),
            1,
            "lookup Message identity",
        ),
        (
            found.lookup,
            "mov [rsp+28h],rdx".into(),
            2,
            "immutable lookup side effects",
        ),
        (found.status, "mov al,[rax+8]".into(), 0, "delivery field"),
        (
            found.status,
            format!("lea rbx,[rdx+{:X}h]", found.channel_id),
            1,
            "delivery channel identity",
        ),
        (
            found.status,
            "xor eax,eax".into(),
            0,
            "missing-message result",
        ),
        (
            e.status_scan,
            format!("cmp r10,[rdx+{:X}h]", found.message_id),
            1,
            "independent pair scan identity",
        ),
        (
            e.delete_core,
            format!("cmp [r10+{:X}h],rsi", found.message_id + 16),
            1,
            "delete Message identity",
        ),
        (
            e.ring_remove,
            "mov [rsi+240h],rbx".into(),
            1,
            "delete ring length update",
        ),
        (
            e.create_core,
            "mov byte ptr [rbp+248h],0".into(),
            0,
            "normal sent insertion",
        ),
        (
            e.pending_mapper,
            "sete bl".into(),
            0,
            "pending failed-state condition",
        ),
        (
            e.pending_mapper,
            format!("cmp byte ptr [rax+{:X}h],2", e.action_state),
            1,
            "pending state field",
        ),
        (
            e.pending_mapper,
            "inc bl".into(),
            0,
            "pending/sending discriminant",
        ),
        (
            e.error_writer,
            format!("mov byte ptr [r12+{:X}h],2", e.action_state),
            0,
            "outbox failure state write",
        ),
        (
            e.restore,
            "movzx r8d,byte ptr [rsi+2A0h]".into(),
            1,
            "restored status forwarding",
        ),
    ] {
        let changed = instruction_patch(image, function, &text, change)?;
        let error = message_state::locate(&changed, a.policy.flags, a.store.fresh)
            .expect_err("independent live-message corruption must fail closed");
        println!("rejected {name}: {error}");
        count += 1;
    }
    let changed = patch(image, e.table + 40, e.create.to_le_bytes().to_vec());
    let error = message_state::locate(&changed, a.policy.flags, a.store.fresh)
        .expect_err("delete handler substitution must fail closed");
    println!("rejected event handler substitution: {error}");
    count += 1;
    let (start, end) = image
        .function_bounds(e.error_wrapper)
        .ok_or("outbox wrapper bounds")?;
    let location = x86::disasm(
        image.read(start, end - start).ok_or("outbox wrapper")?,
        start,
        usize::MAX,
    )
    .into_iter()
    .filter_map(|l| l.target)
    .find_map(|at| {
        let path = image.read_usize(at)?;
        let len = image.read_usize(at + 8)?;
        (len < 512
            && image
                .read(path, len)?
                .ends_with(b"client/src\\ops\\outbox.rs"))
        .then_some((path, len))
    })
    .ok_or("outbox fixture source path")?;
    let mut changed_path = image
        .read(location.0, location.1)
        .ok_or("outbox fixture path")?
        .to_vec();
    changed_path[location.1 - 1] = b'x';
    let changed = patch(image, location.0, changed_path);
    let error = message_state::locate(&changed, a.policy.flags, a.store.fresh)
        .expect_err("outbox source correspondence must fail closed");
    println!("rejected unrelated error writer: {error}");
    count += 1;
    println!("{count} independent live-message mutations rejected");
    Ok(())
}
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;

//! Offline corruption checks for scoped modal Escape registration. No native code is invoked.
#[path = "../../desktop/src/focus_binding_locators.rs"]
mod bindings;
#[path = "../../desktop/src/focus_locators.rs"]
mod focus;
#[path = "../../desktop/src/focus_keymap_official.rs"]
mod focus_keymap_official;
#[path = "../../desktop/src/focus_escape_locators.rs"]
mod focus_escape_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/native_layout_read.rs"]
mod native_layout_read;
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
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
fn instruction<'a>(image: &'a Image<'_>, function: usize, text: &str) -> Result<Image<'a>, String> {
    let (start, end) = image.function_bounds(function).ok_or("function")?;
    let mut bytes = image
        .read(start, end - start)
        .ok_or("function bytes")?
        .to_vec();
    let line = x86::disasm(&bytes, start, usize::MAX)
        .into_iter()
        .find(|l| l.text == text)
        .ok_or_else(|| format!("instruction {text}"))?;
    bytes[line.addr - start + line.len - 1] ^= 1;
    Ok(patch(image, start, bytes))
}
fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).ok_or("stock executable path")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = file.image();
    let g = phoenix_sigs::desktop::gpui(image)?;
    let l = phoenix_sigs::desktop::gpui_layouts(image, &g)?;
    let f = focus::locate(
        image,
        phoenix_sigs::desktop::settings_layer(image)?,
        g.div_into_any,
        l.div.size,
    )?;
    let s = bindings::locate(image, f.cancel_id)?;
    let cases = [
        (s.registrar, "mov qword ptr [rsp+20h],5", "context length"),
        (s.registrar, "mov r8d,6", "keystroke length"),
        (s.registrar, "mov rcx,[rsi+3C0h]", "App keymap"),
        (s.registrar, "mov rax,[rcx+10h]", "borrow flag"),
        (
            s.registrar,
            "mov qword ptr [rcx+10h],0FFFFFFFFFFFFFFFFh",
            "exclusive borrow",
        ),
        (s.registrar, "inc qword ptr [rax+10h]", "paired release"),
        (s.registrar, "add rcx,18h", "keymap data"),
        (s.registrar, "add rsi,120h", "event emitter"),
        (
            s.registrar,
            "mov dword ptr [rbp+0A0h],2",
            "KeymapChanged tag",
        ),
        (s.new_cancel, "mov r8,[rbp+150h]", "fifth context argument"),
        (s.new_cancel, "mov r8d,0F0h", "owned binding size"),
        (
            s.extend_one,
            "mov qword ptr [rbp+190h],1",
            "singleton length",
        ),
        (s.extend_one, "imul rcx,rdi,0F0h", "binding stride"),
        (s.extend_one, "mov rax,[rdi+18h]", "action type method"),
        (s.extend_one, "inc qword ptr [rsi+50h]", "keymap generation"),
        (s.emit, "movups xmm3,[rdx+30h]", "owned event width"),
    ];
    for (function, text, label) in cases {
        let changed = instruction(image, function, text)?;
        if bindings::locate(&changed, f.cancel_id).is_ok() {
            return Err(format!("accepted {label} corruption"));
        }
        println!("rejected {label}");
    }
    let mut wrong_id = f.cancel_id;
    wrong_id[0] ^= 1;
    if bindings::locate(image, wrong_id).is_ok() {
        return Err("accepted wrong Action TypeId".into());
    }
    println!(
        "{} independent scoped-binding mutations rejected",
        cases.len() + 1
    );
    Ok(())
}

#[path = "../../desktop/src/switch_locators.rs"]
mod switch_locators;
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
fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).ok_or("expected Discord.exe path")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let gpui = phoenix_sigs::desktop::gpui(image)?;
    let layout = phoenix_sigs::desktop::gpui_layouts(image, &gpui)?;
    let found = switch_locators::state(image, &gpui, &layout.switch)?;
    println!("{found:#x?}");
    if std::env::args().any(|arg| arg == "--negative") {
        for (function, text, mutation, name) in [
            (
                gpui.switch_new,
                format!("and word ptr [rbx+{:X}h],0", found.disabled),
                0u8,
                "constructor default",
            ),
            (
                found.hosted_render,
                format!("mov r13b,[rdx+{:X}h]", found.disabled),
                1,
                "hosted field",
            ),
            (
                found.hosted_render,
                "mov [rbp+4C3h],r13b".into(),
                1,
                "ActionRow propagation",
            ),
            (
                found.action_row_render,
                "mov [rbp+544h],dl".into(),
                1,
                "inner props propagation",
            ),
            (
                found.input_builder,
                "cmp dl,1".into(),
                0,
                "activation comparison",
            ),
            (
                found.input_builder,
                "xor eax,eax".into(),
                2,
                "callback None",
            ),
            (
                found.primitive_render,
                "xor cl,1".into(),
                0,
                "primitive hover inversion",
            ),
        ] {
            let (start, end) = image.function_bounds(function).ok_or("fixture function")?;
            let mut code = image
                .read(start, end - start)
                .ok_or("fixture body")?
                .to_vec();
            let line = x86::disasm(&code, start, usize::MAX)
                .into_iter()
                .find(|line| line.text == text)
                .ok_or_else(|| format!("fixture instruction: {text}"))?;
            let at = line.addr - start;
            match mutation {
                0 => code[at + line.len - 1] ^= 1,
                1 => code[at + line.len - 4] ^= 1,
                2 => {
                    code[at] = 0x31;
                    code[at + 1] = 0xc9;
                }
                _ => unreachable!(),
            }
            let changed = patch(image, start, code);
            let error = switch_locators::state(&changed, &gpui, &layout.switch)
                .expect_err("changed Switch state proof must fail closed");
            println!("rejected changed {name}: {error}");
        }
    }
    Ok(())
}

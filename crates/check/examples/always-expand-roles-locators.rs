#[cfg(test)]
#[path = "../../desktop/src/always_expand_roles.rs"]
mod always_expand_roles;
#[path = "../../desktop/src/always_expand_roles_locators.rs"]
mod always_expand_roles_locators;
#[path = "../../desktop/src/native_layout_read.rs"]
#[allow(dead_code)]
mod native_layout_read;
#[path = "../../desktop/src/reference_scan.rs"]
#[allow(dead_code)]
mod reference_scan;
#[cfg(test)]
mod config {
    pub struct Preference {
        pub requested_enabled: bool,
    }
    pub fn preference(_: &str) -> Preference {
        Preference {
            requested_enabled: false,
        }
    }
}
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
    segments.extend(image.segments.iter().map(|segment| Segment {
        addr: segment.addr,
        bytes: Cow::Borrowed(segment.bytes.as_ref()),
        executable: segment.executable,
        writable: segment.writable,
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
    let path = std::env::args().nth(1).ok_or("expected Discord.exe")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let found = always_expand_roles_locators::locate(image)?;
    println!("{found:#x?}");
    if std::env::args().any(|arg| arg == "--negative") {
        for (address, text, last, name) in [
            (
                found.render,
                if found.view_size == 0x2c80 {
                    "mov cl,[r14+2C65h]".to_owned()
                } else {
                    "cmovne rax,rsi".to_owned()
                },
                true,
                "full versus collapsed count selection",
            ),
            (
                found.toggle,
                format!("xor byte ptr [rbx+{:X}h],1", found.expanded),
                true,
                "manual native toggle",
            ),
            (
                found.constructor,
                if found.view_size == 0x2c80 {
                    format!("mov r8d,{:X}h", found.view_size)
                } else {
                    format!("mov ecx,{:X}h", found.view_size)
                },
                true,
                "independent completed-view extent",
            ),
            (
                found.initialize_call,
                "".into(),
                false,
                "constructor-only setup call",
            ),
            (
                found.default_write,
                "".into(),
                false,
                "constructor default assignment",
            ),
        ] {
            let (start, end) = image.function_bounds(address).ok_or("fixture function")?;
            let mut code = image
                .read(start, end - start)
                .ok_or("fixture bytes")?
                .to_vec();
            let line = x86::disasm(&code, start, usize::MAX)
                .into_iter()
                .find(|line| {
                    if text.is_empty() {
                        line.addr == address
                    } else {
                        line.text == text
                    }
                })
                .ok_or("fixture instruction")?;
            code[line.addr - start + if last { line.len - 1 } else { 0 }] ^= 1;
            let changed = patch(image, start, code);
            println!(
                "rejected changed {name}: {}",
                always_expand_roles_locators::locate(&changed)
                    .expect_err("roles ABI drift must fail closed")
            );
        }
        let changed = patch(
            image,
            found.type_vtable + 8,
            (found.view_size + 8).to_le_bytes().to_vec(),
        );
        println!(
            "rejected changed ProfileView TypeId size metadata: {}",
            always_expand_roles_locators::locate(&changed)
                .expect_err("type metadata drift must fail closed")
        );
    }
    Ok(())
}

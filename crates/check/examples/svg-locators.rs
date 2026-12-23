#[path = "../../desktop/src/svg_locators.rs"]
mod svg_locators;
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
    let path = std::env::args().nth(1).ok_or("expected Discord.exe")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let gpui = phoenix_sigs::desktop::gpui(image)?;
    let layout = phoenix_sigs::desktop::gpui_layouts(image, &gpui)?;
    let svg = svg_locators::svg(image, &layout.style)?;
    println!("SVG {svg:#x?}");
    if std::env::args().any(|arg|arg=="--assignments") {
        let mut functions=std::collections::BTreeSet::new();
        for offset in [svg.renderer_field,svg.renderer_field+8] {
            for hit in image.find_bytes(&(offset as u32).to_le_bytes()) {
                if let Some(bounds)=image.function_bounds(hit){if bounds.1-bounds.0<0x40000{functions.insert(bounds);}}
            }
        }
        for (start,end) in functions {
            let lines=x86::disasm(image.read(start,end-start).ok_or("candidate function")?,start,usize::MAX);
            for (index,line) in lines.iter().enumerate() {
                if !line.text.starts_with("mov ") && !line.text.starts_with("movups ") && !line.text.starts_with("movdqu "){continue;}
                if !line.text.split(',').next().is_some_and(|head|head.contains(&format!("+{:X}h]",svg.renderer_field)) || head.contains(&format!("+{:X}h]",svg.renderer_field+8))){continue;}
                if line.text.contains("[rbp+") || line.text.contains("[rsp+"){continue;}
                println!("candidate {start:#x}..{end:#x}");
                for nearby in &lines[index.saturating_sub(4)..(index+3).min(lines.len())]{println!("{:#x} {}",nearby.addr,nearby.text);}
            }
        }
    }
    if std::env::args().any(|arg| arg == "--negative") {
        for (address, text, name) in [
            (
                svg.builders.new,
                format!("mov byte ptr [rsi+{:X}h],0FFh", svg.path_field),
                "path constructor default",
            ),
            (
                svg.builders.path,
                format!("mov r8d,{:X}h", svg.builders.size),
                "full path-setter move size",
            ),
            (
                svg.drop_svg,
                format!("movzx eax,byte ptr [rax+{:X}h]", svg.path_field),
                "owned path destructor",
            ),
            (
                svg.paint,
                format!("cmp byte ptr [rsi+{:X}h],0", layout.style.text_color),
                "native text-color gate",
            ),
            (
                svg.raster,
                "mulss xmm9,[r15+0Ch]".into(),
                "tint alpha raster",
            ),
        ] {
            let (start, end) = image.function_bounds(address).ok_or("fixture function")?;
            let mut code = image
                .read(start, end - start)
                .ok_or("fixture bytes")?
                .to_vec();
            let line = x86::disasm(&code, start, usize::MAX)
                .into_iter()
                .find(|line| line.text == text)
                .ok_or("fixture instruction")?;
            code[line.addr - start + line.len - 1] ^= 1;
            let changed = patch(image, start, code);
            println!(
                "rejected changed {name}: {}",
                svg_locators::svg(&changed, &layout.style)
                    .expect_err("Svg ABI drift must fail closed")
            );
        }
        let changed = patch(
            image,
            svg.any_vtable + 8,
            (svg.builders.size + 0x70).to_le_bytes().to_vec(),
        );
        println!(
            "rejected changed boxed ownership size: {}",
            svg_locators::svg(&changed, &layout.style)
                .expect_err("Svg vtable size drift must fail closed")
        );
    }
    Ok(())
}

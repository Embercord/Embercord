#[path = "../../desktop/src/sidebar_locators.rs"]
mod sidebar_locators;
#[path = "../../desktop/src/reference_scan.rs"]
#[allow(dead_code)]
mod reference_scan;
use phoenix_hook::image::{Image, Segment};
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
    let path = std::env::args().nth(1).ok_or("expected Discord.exe path")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = file.image();
    let found = sidebar_locators::locate(image)?;
    println!("{found:#x?}");
    println!("validated icons: {:?}", sidebar_locators::icons(image)?);
    let page_offset = phoenix_sigs::desktop::settings_section(image)?.page_offset;
    let scroll = sidebar_locators::scroll(image, &found, page_offset)?;
    println!("{scroll:#x?}");
    if std::env::args().any(|arg| arg == "--buttons") {
        let gpui = phoenix_sigs::desktop::gpui(image)?;
        let layout = phoenix_sigs::desktop::gpui_layouts(image, &gpui)?;
        println!(
            "button ctor={:#x} divchild={:#x} layout={:#x?}",
            gpui.button_new, gpui.div_child_button, layout.button
        );
        let mut style_debug = Vec::new();
        for anchor in image.find_bytes(b"min_width") {
            for (field, _) in image.rip_refs(anchor..anchor + 1) {
                if let Some(bounds) = image.function_bounds(field) {
                    style_debug.push(bounds);
                }
            }
        }
        style_debug.sort_unstable();
        style_debug.dedup();
        for (start, end) in style_debug {
            let Some(code) = image.read(start, end - start) else {
                continue;
            };
            let fields =
                phoenix_hook::x86::debug_fields(phoenix_hook::x86::Abi::Win64, code, start);
            if fields
                .iter()
                .any(|f| image.read(f.name, f.name_len) == Some(b"min_width") && f.offset < 0x190)
            {
                println!("Button style debug candidate {start:#x}");
                for field in fields {
                    println!(
                        "  {:?} offset {:#x}",
                        image
                            .read(field.name, field.name_len)
                            .map(String::from_utf8_lossy),
                        field.offset
                    );
                }
            }
        }
        let mut functions = Vec::new();
        for anchor in image.find_bytes(b"IconOnly") {
            for (field, _) in image.rip_refs(anchor.saturating_sub(160)..anchor + 160) {
                if let Some(bounds) = image.function_bounds(field) {
                    functions.push(bounds);
                }
            }
        }
        functions.sort_unstable();
        functions.dedup();
        for pattern in ["0F B6 ?? 23 03 00 00", "8A ?? 23 03 00 00"] {
            for hit in image.scan(phoenix_hook::pattern::Pattern::new(pattern)) {
                if let Some(bounds) = image.function_bounds(hit) {
                    functions.push(bounds);
                }
            }
        }
        functions.sort_unstable();
        functions.dedup();
        for (start, end) in functions {
            let Some(code) = image.read(start, end - start) else {
                continue;
            };
            let lines = phoenix_hook::x86::disasm(code, start, usize::MAX);
            if lines.iter().any(|line| line.text.contains("+323h]"))
                && lines.iter().any(|line| line.text.contains("+31Dh]"))
            {
                println!("Button variant/size renderer candidate {start:#x}..{end:#x}");
                for line in lines
                    .iter()
                    .filter(|line| line.text.contains("+323h]") || line.text.contains("+31Dh]"))
                {
                    println!("{:#x} {}", line.addr, line.text);
                }
            }
        }
    }
    if std::env::args().any(|arg| arg == "--assets") {
        println!(
            "asset loader: {:#x}",
            phoenix_sigs::desktop::asset_load(image)?
        );
        println!(
            "SVG builders: {:#x?}",
            phoenix_sigs::desktop::svg_builders(image)?
        );
    }
    if std::env::args().any(|arg| arg == "--row-renderers") {
        let mut functions = Vec::new();
        for hit in image.scan(phoenix_hook::pattern::Pattern::new("0F B7 ?? A0 00 00 00")) {
            let Some((start, end)) = image.function_bounds(hit) else {
                continue;
            };
            if end - start > 0x8000 {
                continue;
            }
            let Some(code) = image.read(start, end - start) else {
                continue;
            };
            let lines = phoenix_hook::x86::disasm(code, start, usize::MAX);
            if lines.iter().any(|l| l.text.contains("+0A2h]"))
                && lines.iter().any(|l| l.text.contains("+0A3h]"))
            {
                functions.push((start, end));
            }
        }
        functions.sort_unstable();
        functions.dedup();
        println!("native sidebar row renderer candidates: {functions:#x?}");
    }
    if std::env::args().any(|arg| arg == "--negative") {
        let mut vtable = image
            .read(found.callback_vtable, 48)
            .ok_or("vtable unmapped")?
            .to_vec();
        vtable[8..16].copy_from_slice(&0x59usize.to_le_bytes());
        let changed = patch(image, found.callback_vtable, vtable);
        let error = sidebar_locators::locate(&changed)
            .expect_err("changed callback layout must be rejected");
        println!("rejected changed callback layout: {error}");
        let (start, end) = image
            .function_bounds(found.push)
            .ok_or("push unwind missing")?;
        let mut code = image
            .read(start, end - start)
            .ok_or("push unmapped")?
            .to_vec();
        let stride = phoenix_hook::x86::disasm(&code, start, usize::MAX)
            .into_iter()
            .find(|line| line.text == "imul rdi,r14,0A8h")
            .ok_or("stride missing")?;
        code[stride.addr - start + stride.len - 4] = 0xb0;
        let changed = patch(image, start, code);
        let error =
            sidebar_locators::locate(&changed).expect_err("changed item stride must be rejected");
        println!("rejected changed item stride: {error}");
        let (start, end) = image
            .function_bounds(found.callback)
            .ok_or("callback unwind missing")?;
        let mut code = image
            .read(start, end - start)
            .ok_or("callback unmapped")?
            .to_vec();
        let expected = format!("lea r13,[rcx+{:0X}h]", found.callback_page_offset);
        let field = phoenix_hook::x86::disasm(&code, start, usize::MAX)
            .into_iter()
            .find(|line| line.text == expected)
            .ok_or("native page reference missing")?;
        code[field.addr - start + field.len - 1] ^= 1;
        let changed = patch(image, start, code);
        let error = sidebar_locators::locate(&changed)
            .expect_err("changed native page capture must be rejected");
        println!("rejected changed navigation capture: {error}");
        let (start, end) = image
            .function_bounds(found.item_drop)
            .ok_or("item drop unwind missing")?;
        let mut code = image
            .read(start, end - start)
            .ok_or("item drop unmapped")?
            .to_vec();
        let field = phoenix_hook::x86::disasm(&code, start, usize::MAX)
            .into_iter()
            .find(|line| line.text == "lea rcx,[rax+50h]")
            .ok_or("compound child field missing")?;
        code[field.addr - start + field.len - 1] ^= 8;
        let changed = patch(image, start, code);
        let error = sidebar_locators::locate(&changed)
            .expect_err("changed compound child must be rejected");
        println!("rejected changed compound ownership: {error}");
        let target = phoenix_hook::x86::disasm(
            image.read(found.row_call, 5).ok_or("row call unmapped")?,
            found.row_call,
            1,
        )[0]
        .target
        .ok_or("row call has no target")?;
        let (start, end) = image
            .function_bounds(target)
            .ok_or("row constructor unwind missing")?;
        let mut code = image
            .read(start, end - start)
            .ok_or("row constructor unmapped")?
            .to_vec();
        let field = phoenix_hook::x86::disasm(&code, start, usize::MAX)
            .into_iter()
            .find(|line| line.text == "mov r15,[rbp+0F0h]")
            .ok_or("row environment argument missing")?;
        code[field.addr - start + field.len - 4] ^= 8;
        let changed = patch(image, start, code);
        let error =
            sidebar_locators::locate(&changed).expect_err("changed row ABI must be rejected");
        println!("rejected changed row constructor ABI: {error}");
        let (start, end) = image
            .function_bounds(found.render)
            .ok_or("render unwind missing")?;
        let mut code = image
            .read(start, end - start)
            .ok_or("render unmapped")?
            .to_vec();
        let field = phoenix_hook::x86::disasm(&code, start, usize::MAX)
            .into_iter()
            .rev()
            .find(|line| line.addr < found.row_push_calls[0] && line.text == "lea rcx,[rbp+0FE8h]")
            .ok_or("row Vec argument missing")?;
        code[field.addr - start + field.len - 4] ^= 8;
        let changed = patch(image, start, code);
        let error = sidebar_locators::locate(&changed)
            .expect_err("changed row Vec argument must be rejected");
        println!("rejected changed row Vec argument: {error}");
        let (start, end) = image
            .function_bounds(scroll.rectangle_lookup)
            .ok_or("rectangle lookup unwind missing")?;
        let mut code = image
            .read(start, end - start)
            .ok_or("rectangle lookup unmapped")?
            .to_vec();
        let stride = phoenix_hook::x86::disasm(&code, start, usize::MAX)
            .into_iter()
            .find(|line| line.text == "shl r8,4")
            .ok_or("rectangle stride missing")?;
        code[stride.addr - start + stride.len - 1] ^= 1;
        let changed = patch(image, start, code);
        let error = sidebar_locators::scroll(&changed, &found, page_offset)
            .expect_err("changed scroll index stride must be rejected");
        println!("rejected changed scroll child layout: {error}");
        let (start, end) = image
            .function_bounds(found.render)
            .ok_or("render unwind missing")?;
        let mut code = image
            .read(start, end - start)
            .ok_or("render unmapped")?
            .to_vec();
        let argument = phoenix_hook::x86::disasm(&code, start, usize::MAX)
            .into_iter()
            .rev()
            .find(|line| line.addr < scroll.call && line.text == "mov [rsp+38h],rbx")
            .ok_or("selection metadata argument missing")?;
        code[argument.addr - start + argument.len - 1] ^= 8;
        let changed = patch(image, start, code);
        let error = sidebar_locators::scroll(&changed, &found, page_offset)
            .expect_err("changed final frame ABI must be rejected");
        println!("rejected changed scroll metadata argument: {error}");
        assert!(
            sidebar_locators::locate(&changed).is_ok(),
            "optional scroll rejection must preserve sidebar ownership fallback"
        );
    }
    Ok(())
}

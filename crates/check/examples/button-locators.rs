#[path = "../../desktop/src/button_locators.rs"]
mod button_locators;
#[path = "../../desktop/src/icon_locators.rs"]
mod icon_locators;
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
#[path = "../../desktop/src/switch_locators.rs"]
mod switch_locators;
use phoenix_hook::image::{Image, Segment};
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
    println!("Button constructor: {:#x}", gpui.button_new);
    println!(
        "Div new/into/size: {:#x}/{:#x}/{:#x}",
        gpui.div_new, gpui.div_into_any, layout.div.size
    );
    let found = button_locators::compact(image, &gpui, &layout.button)?;
    println!("{found:#x?}");
    let glyphs = button_locators::glyphs(image, &gpui, &layout.button, &found)?;
    println!("{glyphs:#x?}");
    if std::env::args().any(|arg| arg == "--compact-switch") {
        let control = switch_locators::compact_control(image, &gpui, &layout.switch)?;
        println!("Compact Switch {control:#x?}");
        let (start, end) = image
            .function_bounds(control.default_witness)
            .ok_or("compact Switch initializer bounds")?;
        let mut bytes = image
            .read(start, end - start)
            .ok_or("compact Switch initializer bytes")?
            .to_vec();
        bytes[control.default_witness - start] ^= 1;
        let changed = patch(image, start, bytes);
        println!(
            "rejected changed compact default: {}",
            switch_locators::compact_control(&changed, &gpui, &layout.switch)
                .expect_err("native compact bool initialization drift must refuse")
        );
    }
    if std::env::args().any(|arg| arg == "--icon-art") {
        let scan = reference_scan::ReferenceScan::new(image);
        println!("IconArt {:#x?}", icon_locators::locate(&scan, &found)?);
    }
    if std::env::args().any(|arg| arg == "--negative") {
        let (start, end) = image.function_bounds(found.render).ok_or("render unwind")?;
        let body = phoenix_hook::x86::disasm(
            image.read(start, end - start).ok_or("render bytes")?,
            start,
            usize::MAX,
        );
        let table = body
            .windows(5)
            .find(|w| {
                w[0].text == format!("movzx eax,byte ptr [rdx+{:0X}h]", layout.button.scale)
                    && w[1].text == format!("cmp byte ptr [rdx+{:0X}h],9", layout.button.variant)
                    && w[4].text == "cmove rdx,rcx"
            })
            .and_then(|w| w[3].target)
            .ok_or("height table")?;
        let changed = patch(
            image,
            table,
            [25f32, 32f32, 40f32]
                .into_iter()
                .flat_map(f32::to_le_bytes)
                .collect(),
        );
        println!(
            "rejected changed height table: {}",
            button_locators::compact(&changed, &gpui, &layout.button)
                .expect_err("height drift must fail closed")
        );
        let mut ctor = image
            .read(gpui.button_new, 0x200)
            .ok_or("ctor bytes")?
            .to_vec();
        let target = format!("and dword ptr [rax+{:0X}h],0", found.min_width);
        let field = phoenix_hook::x86::disasm(&ctor, gpui.button_new, usize::MAX)
            .into_iter()
            .find(|l| l.text == target || l.text == format!("mov [rax+{:X}h],r8d", found.min_width))
            .ok_or("constructor min width initialization")?;
        ctor[field.addr - gpui.button_new + field.len - 1] = 1;
        let changed = patch(image, gpui.button_new, ctor);
        println!(
            "rejected changed float initialization: {}",
            button_locators::compact(&changed, &gpui, &layout.button)
                .expect_err("float option drift must fail closed")
        );
        let wanted = "PrimarySecondaryCriticalPrimaryCriticalSecondaryActiveOverlayPrimaryOverlaySecondaryExpressiveIconOnlyColorMixInputAccessory";
        let mut rejected = false;
        for anchor in image.find_bytes(wanted.as_bytes()) {
            for table in image.find_bytes(&anchor.to_le_bytes()) {
                let slot = table + 8 * 8;
                if image.read_usize(slot)
                    != Some(anchor + wanted.find("IconOnly").ok_or("metadata label")?)
                {
                    continue;
                }
                let changed = patch(image, slot, (anchor + 1).to_le_bytes().to_vec());
                let error = button_locators::compact(&changed, &gpui, &layout.button)
                    .expect_err("IconOnly metadata drift must fail closed");
                println!("rejected changed IconOnly metadata: {error}");
                rejected = true;
                break;
            }
            if rejected {
                break;
            }
        }
        if !rejected {
            let spaced = "Primary Secondary CriticalPrimary CriticalSecondary Active OverlayPrimary OverlaySecondary Expressive IconOnly ColorMix InputAccessory";
            let anchors = image.find_bytes(spaced.as_bytes());
            assert!(!anchors.is_empty(), "current variant metadata fixture");
            let segments = image
                .segments
                .iter()
                .map(|segment| Segment {
                    addr: segment.addr,
                    bytes: if anchors.iter().any(|at| segment.contains(*at)) {
                        let mut bytes = segment.bytes.to_vec();
                        for at in anchors.iter().filter(|at| segment.contains(**at)) {
                            bytes[*at - segment.addr] ^= 1;
                        }
                        Cow::Owned(bytes)
                    } else {
                        Cow::Borrowed(segment.bytes.as_ref())
                    },
                    executable: segment.executable,
                    writable: segment.writable,
                })
                .collect();
            let changed = Image {
                path: image.path.clone(),
                build_id: image.build_id,
                segments,
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
            };
            let error = button_locators::compact(&changed, &gpui, &layout.button)
                .expect_err("current complete metadata drift must fail closed");
            println!("rejected changed current variant metadata: {error}");
        }
        let mut ctor = image
            .read(gpui.button_new, 0x200)
            .ok_or("glyph constructor bytes")?
            .to_vec();
        let field = phoenix_hook::x86::disasm(&ctor, gpui.button_new, usize::MAX)
            .into_iter()
            .find(|line| {
                line.text == format!("or word ptr [rax+{:0X}h],0FFFFh", glyphs.icon_field)
                    || line.text == format!("mov [rax+{:X}h],dx", glyphs.icon_field)
            })
            .ok_or("glyph None initialization")?;
        ctor[field.addr - gpui.button_new + field.len - 2] ^= 1;
        let changed = patch(image, gpui.button_new, ctor);
        println!(
            "rejected changed glyph default: {}",
            button_locators::glyphs(&changed, &gpui, &layout.button, &found)
                .expect_err("glyph default drift must fail closed")
        );
        assert!(
            button_locators::compact(&changed, &gpui, &layout.button).is_ok(),
            "optional glyph rejection must preserve compact fallback"
        );
        let mut ctor = image
            .read(gpui.button_new, 0x200)
            .ok_or("glyph mode constructor bytes")?
            .to_vec();
        let field = phoenix_hook::x86::disasm(&ctor, gpui.button_new, usize::MAX)
            .into_iter()
            .find(|line| {
                line.text == format!("mov [rax+{:0X}h],dl", glyphs.mode_field)
                    || line.text == format!("mov [rax+{:X}h],r8b", glyphs.mode_field)
            })
            .ok_or("glyph mode initialization")?;
        // Change the destination offset without corrupting the next instruction.
        ctor[field.addr - gpui.button_new + field.len - 4] ^= 0x08;
        let changed = patch(image, gpui.button_new, ctor);
        println!(
            "rejected changed glyph mode: {}",
            button_locators::glyphs(&changed, &gpui, &layout.button, &found)
                .expect_err("glyph mode drift must fail closed")
        );
        assert!(
            button_locators::compact(&changed, &gpui, &layout.button).is_ok(),
            "mode rejection must preserve compact fallback"
        );
    }
    Ok(())
}

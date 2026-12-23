#[path = "../../desktop/src/reference_scan.rs"]
#[allow(dead_code)]
mod reference_scan;
#[cfg(test)]
#[path = "../../desktop/src/typing_motion.rs"]
mod typing_motion;
#[path = "../../desktop/src/typing_motion_locators.rs"]
mod typing_motion_locators;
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
fn changed<'a>(image: &'a Image<'_>, at: usize, bytes: Vec<u8>) -> Image<'a> {
    let mut segments = vec![Segment {
        addr: at,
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
fn instruction_change(
    image: &Image<'_>,
    address: usize,
    last: bool,
) -> Result<(usize, Vec<u8>), String> {
    let (start, end) = image.function_bounds(address).ok_or("fixture function")?;
    let mut code = image
        .read(start, end - start)
        .ok_or("fixture bytes")?
        .to_vec();
    let line = x86::disasm(&code, start, usize::MAX)
        .into_iter()
        .find(|line| line.addr == address)
        .ok_or("fixture instruction")?;
    code[address - start + if last { line.len - 1 } else { 0 }] ^= 1;
    Ok((start, code))
}
fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).ok_or("expected Discord.exe")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let found = typing_motion_locators::locate(image)?;
    println!("Custom typing layout: {:?}", found.custom_glyph);
    if std::env::args().any(|arg| arg == "--require-custom") && found.custom_glyph.is_none() {
        return Err("Missing custom typing glyph support".into());
    }
    println!(
        "sampler {:#x}; sites {:#x?}; fields {:?}; ElementId drop {:#x}; static branches {:#x?}",
        found.sampler,
        found.sites,
        found.duration_fields,
        found.drop_element_id,
        found.static_branches
    );
    if std::env::args().any(|arg| arg == "--negative") {
        let (_, end) = image
            .function_bounds(found.sampler)
            .ok_or("sampler bounds")?;
        let lines = x86::disasm(
            image
                .read(found.sampler, end - found.sampler)
                .ok_or("sampler bytes")?,
            found.sampler,
            usize::MAX,
        );
        let mut cases = Vec::new();
        if let Some(glyph) = found.custom_glyph {
            for (at, label) in [
                (glyph.mode_read, "custom mode read"),
                (glyph.static_path, "custom stationary path"),
                (glyph.layout_copy, "custom layout copy"),
            ] {
                let (at, bytes) = instruction_change(image, at, true)?;
                cases.push((at, bytes, label));
            }
            let mut table = image
                .read(glyph.mode_table, 16)
                .ok_or("custom modes")?
                .to_vec();
            table.copy_within(4..8, 0);
            cases.push((
                glyph.mode_table,
                table,
                "custom stationary mode remapped to Pulse",
            ));
        }
        for (suffix, label) in [
            ("+8]", "ordinary duration layout"),
            ("+18h]", "reduced-motion duration layout"),
        ] {
            let line = lines
                .iter()
                .find(|line| {
                    ["rsi", "rbx"]
                        .into_iter()
                        .any(|reg| line.text == format!("mov r15d,[{reg}{suffix}"))
                })
                .ok_or("fixture field")?;
            let (at, bytes) = instruction_change(image, line.addr, true)?;
            cases.push((at, bytes, label));
        }
        for (address, label) in [
            (found.zero_branch, "zero-duration branch"),
            (found.zero_drop_call, "native ElementId drop"),
            (found.sites[0].call, "ordinary sampler call"),
            (found.sites[1].call, "avatar sampler call"),
            (found.static_branches[0], "ordinary static dot branch"),
            (found.static_branches[1], "avatar static dot branch"),
        ] {
            let (at, bytes) = instruction_change(image, address, false)?;
            cases.push((at, bytes, label));
        }
        let mut config = found.config.to_vec();
        config[0] ^= 1;
        cases.push((
            found.sites[0].config_source,
            config,
            "independent borrowed configuration",
        ));
        cases.push((
            found.closure_vtables[1] + 32,
            0usize.to_le_bytes().to_vec(),
            "avatar closure ownership metadata",
        ));
        let (start, end) = image
            .function_bounds(found.sites[0].render)
            .ok_or("ordinary bounds")?;
        let ordinary = x86::disasm(
            image.read(start, end - start).ok_or("ordinary bytes")?,
            start,
            usize::MAX,
        );
        let count = ordinary
            .iter()
            .find(|line| line.text.starts_with("mov qword ptr [rbp") && line.text.ends_with(",3"))
            .ok_or("native three-dot count")?;
        let (at, bytes) = instruction_change(image, count.addr, true)?;
        cases.push((at, bytes, "native three-dot extent"));
        for (at, bytes, label) in cases {
            let modified = changed(image, at, bytes);
            println!(
                "rejected changed {label}: {}",
                typing_motion_locators::locate(&modified)
                    .expect_err("typing motion ABI drift must fail closed")
            );
        }
    }
    Ok(())
}

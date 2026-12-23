#[cfg(test)]
#[path = "../../desktop/src/no_f1.rs"]
mod no_f1;
#[path = "../../desktop/src/no_f1_locators.rs"]
mod no_f1_locators;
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
use phoenix_hook::image::{Image, Segment};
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
fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).ok_or("expected Discord.exe")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let found = if std::env::args().any(|arg| arg == "--shared") {
        let scan = reference_scan::ReferenceScan::new(image);
        let started = std::time::Instant::now();
        let found = no_f1_locators::locate_scanned(&scan)?;
        eprintln!(
            "NoF1 shared locator: {:.3} ms",
            started.elapsed().as_secs_f64() * 1e3
        );
        found
    } else {
        no_f1_locators::locate(image)?
    };
    println!("{found:#x?}");
    if std::env::args().any(|arg| arg == "--negative") {
        let mut getter = image.read(found.getter, 41).ok_or("getter bytes")?.to_vec();
        getter[15] ^= 1;
        let first = image.read_usize(found.primary).ok_or("first combo")?;
        let (start, end) = image
            .function_bounds(found.registrar)
            .ok_or("registrar bounds")?;
        let mut registrar = image
            .read(start, end - start)
            .ok_or("registrar bytes")?
            .to_vec();
        let call = phoenix_hook::x86::disasm(&registrar, start, usize::MAX)
            .into_iter()
            .find(|line| line.target == Some(found.binding_parser))
            .ok_or("parser call")?;
        registrar[call.addr - start] ^= 1;
        for (at, bytes, label) in [
            (found.getter, getter, "borrowed getter ABI"),
            (
                found.descriptor + found.primary_len_field,
                3usize.to_le_bytes().to_vec(),
                "Help slice extent",
            ),
            (
                found.primary + 16,
                first.to_le_bytes().to_vec(),
                "F1 combo identity",
            ),
            (
                found.help_action_vtable + 48,
                0usize.to_le_bytes().to_vec(),
                "native Help action name",
            ),
            (
                found.descriptor + found.alternate_len_field,
                1usize.to_le_bytes().to_vec(),
                "unexpected alternate-platform binding",
            ),
            (found.registrar, registrar, "native registration caller"),
        ] {
            let modified = changed(image, at, bytes);
            println!(
                "rejected changed {label}: {}",
                no_f1_locators::locate(&modified)
                    .expect_err("NoF1 metadata drift must fail closed")
            );
        }
    }
    Ok(())
}

#[path = "../../desktop/src/asset_locators.rs"]
mod asset_locators;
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
    let found = asset_locators::embedded(image)?;
    assert_eq!(found.borrowed_tag, usize::MAX);
    assert_eq!(found.missing_tag, usize::MAX - 1);
    println!("{found:#x?}");
    if std::env::args().any(|arg| arg == "--negative") {
        let missing = x86::disasm(
            image.read(found.drop_result, 11).ok_or("missing guard")?,
            found.drop_result,
            3,
        );
        let borrowed_drop = missing[1].target.ok_or("borrowed guard")?;
        for (address, text, name) in [
            (found.load, "mov r14,r8", "loader path length ABI"),
            (found.load, "mov [rbx+10h],rax", "three-word result copy"),
            (
                found.borrowed_producer,
                "or qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
                "borrowed producer",
            ),
            (
                found.drop_result,
                "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFEh",
                "missing destructor sentinel",
            ),
            (
                borrowed_drop,
                "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh",
                "borrowed destructor sentinel",
            ),
        ] {
            let length = image
                .function_bounds(address)
                .filter(|bounds| bounds.0 == address)
                .map_or(11, |bounds| bounds.1 - address);
            let mut code = image.read(address, length).ok_or("fixture bytes")?.to_vec();
            let line = x86::disasm(&code, address, usize::MAX)
                .into_iter()
                .find(|line| line.text == text)
                .ok_or("fixture instruction")?;
            code[line.addr - address + line.len - 1] ^= 1;
            let changed = patch(image, address, code);
            println!(
                "rejected changed {name}: {}",
                asset_locators::embedded(&changed).expect_err("asset ABI drift must fail closed")
            );
        }
    }
    Ok(())
}

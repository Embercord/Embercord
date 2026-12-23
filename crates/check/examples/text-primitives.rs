//! Offline inspection of public native text primitives, with no process access or hooks.
use phoenix_sigs::{desktop, file::BinaryFile};
fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).ok_or("expected executable path")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let gpui = desktop::gpui(image)?;
    for marker in image.find_bytes(b"StyleRefinement") {
        for (reference, _) in image.rip_refs(marker..marker+1) {
            let Some((start,end)) = image.function_bounds(reference) else { continue };
            for field in phoenix_hook::x86::debug_fields(phoenix_hook::x86::Abi::of(image), image.read(start,end-start).ok_or("debug body")?,start) {
                if image.read(field.name,field.name_len)==Some(&b"text"[..]) {
                    let Some(formatter)=field.vtable.and_then(|table|image.read_usize(table+0x18)) else {continue};
                    let Some((_,end))=image.function_bounds(formatter) else {continue};
                    for child in phoenix_hook::x86::debug_fields(phoenix_hook::x86::Abi::of(image),image.read(formatter,end-formatter).ok_or("text debug")?,formatter) {
                        let name=String::from_utf8_lossy(image.read(child.name,child.name_len).ok_or("field name")?);
                        println!("text.{name} at {:#x}, debug vtable {:x?}",field.offset+child.offset,child.vtable);
                        if name=="font_weight" {
                            if let Some(formatter)=child.vtable.and_then(|table|image.read_usize(table+0x18)) {
                                let (_,end)=image.function_bounds(formatter).ok_or("font weight debug")?;
                                for line in phoenix_hook::x86::disasm(image.read(formatter,end-formatter).ok_or("weight code")?,formatter,60) {println!("{:#x}: {}",line.addr,line.text)}
                            }
                        }
                    }
                }
            }
        }
    }
    for (name, address) in [
        ("SharedString into element", gpui.str_into_any),
        ("TextBlock", Some(gpui.text_block)),
    ] {
        if let Some(address) = address {
            let (_, end) = image.function_bounds(address).ok_or("function bounds")?;
            println!("{name}: {address:#x}, {} bytes", end - address);
            for line in phoenix_hook::x86::disasm(
                image.read(address, end - address).ok_or("code")?,
                address,
                90,
            ) {
                println!("{:#x}: {}", line.addr, line.text);
            }
        }
    }
    Ok(())
}

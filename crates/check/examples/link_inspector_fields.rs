#[path = "../../desktop/src/field_events.rs"]
mod field_events;
// Offline native field research; prints binary code/metadata only, no process memory.
use phoenix_hook::x86;
use phoenix_sigs::{desktop, file::BinaryFile};
fn main() -> Result<(), String> {
    let args = std::env::args().collect::<Vec<_>>();
    let path = args.get(1).ok_or("exe")?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let binary = BinaryFile::parse(path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let fields = desktop::text_fields(image)?;
    println!(
        "input_new={:#x} input_into={:#x} layout={:?}",
        fields.text_input_new, fields.text_input_into_any, fields.layout
    );
    println!(
        "change_emitter={:#x}",
        field_events::locate(image, fields.text_get)?
    );
    println!(
        "text_get={:#x} update={:#x} set={:#x}",
        fields.text_get, fields.update_entity_dyn, fields.set_value
    );
    let address = match args.get(2).map(String::as_str) {
        Some("text") => fields.text_get,
        Some("update") => fields.update_entity_dyn,
        Some(s) => {
            usize::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?
        }
        None => return Ok(()),
    };
    let (start, end) = image
        .function_bounds(address)
        .unwrap_or((address, address + 0x600));
    println!("function {start:#x}..{end:#x}");
    for line in x86::disasm(image.read(start, end - start).ok_or("read")?, start, 600) {
        println!("{:#x} {}", line.addr, line.text);
    }
    println!("References:");
    for reference in x86::code_refs(image, address..address + 1) {
        println!("{:#x} -> {:#x}", reference.function, reference.line.addr);
    }
    Ok(())
}

#[allow(dead_code)]
#[path = "../../desktop/src/command_locators.rs"]
mod command_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/commands.rs"]
mod commands;
#[allow(dead_code)]
#[path = "../../desktop/src/local_bot.rs"]
mod local_bot;
#[allow(dead_code)]
#[path = "../../desktop/src/local_bot_locators.rs"]
mod local_bot_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("Pass Discord.exe for read-only local bot preflight")?;
    let bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
    let mut binary =
        phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|error| error.to_string())?;
    let commands = command_locators::locate(binary.image())?;
    let bot = local_bot_locators::locate(binary.image(), &commands)?;
    println!("Read-only local bot/Store lease surfaces: {bot:#x?}; no native calls or hooks.");
    if std::env::args().nth(2).as_deref() == Some("--negative-check") {
        let image = match &mut binary {
            phoenix_sigs::file::BinaryFile::Pe(pe) => &mut pe.image,
            _ => return Err("expected PE".into()),
        };
        for (name, address) in [
            ("wrapper", bot.entry),
            ("Store operation", bot.operation),
            ("JSON constructor", bot.json_constructor),
            ("format call", bot.format_call),
            ("format template", bot.format_template),
            ("author display", bot.author_display),
            ("Window context", bot.window_context),
            ("context clone", bot.clone_context),
            ("Store field", bot.store_ref),
            ("context drop", bot.drop_context),
        ] {
            let segment = image
                .segments
                .iter_mut()
                .find(|segment| segment.contains(address))
                .ok_or("negative segment missing")?;
            let offset = address - segment.addr;
            let original = segment.bytes[offset];
            segment.bytes.to_mut()[offset] = 0xcc;
            let rejected = local_bot_locators::locate(image, &commands).is_err();
            image
                .segments
                .iter_mut()
                .find(|segment| segment.contains(address))
                .unwrap()
                .bytes
                .to_mut()[offset] = original;
            if !rejected {
                return Err(format!("modified local bot {name} was accepted"));
            }
            println!("Rejected changed local bot {name}.");
        }
    }
    Ok(())
}

use phoenix_sigs::{desktop, file::BinaryFile};
#[path = "../../desktop/src/locators.rs"]
mod locators;
fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: embercord-check Discord.exe")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    if std::env::args().nth(2).as_deref() == Some("read") {
        let text = std::env::args().nth(3).ok_or("provide an RVA to read")?;
        let address =
            usize::from_str_radix(text.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
        let base = image.pdata.map_or(0, |(base, ..)| base);
        let address = if address < base {
            base + address
        } else {
            address
        };
        let count = std::env::args()
            .nth(4)
            .map(|text| text.parse::<usize>())
            .transpose()
            .map_err(|e| e.to_string())?
            .unwrap_or(8)
            .min(128);
        let data = image
            .read(address, count * 8)
            .ok_or("read is outside the binary")?;
        for (index, word) in data.chunks_exact(8).enumerate() {
            let value = u64::from_le_bytes(word.try_into().map_err(|_| "invalid word")?);
            let ascii: String = word
                .iter()
                .map(|byte| {
                    if byte.is_ascii_graphic() || *byte == b' ' {
                        char::from(*byte)
                    } else {
                        '.'
                    }
                })
                .collect();
            println!("{:#x}: {value:#018x} {ascii}", address + index * 8);
        }
        return Ok(());
    }
    let section = desktop::settings_section(image)?;
    let visibility = desktop::settings_visibility(image)?;
    let gpui = desktop::gpui(image)?;
    let layout = desktop::gpui_layouts(image, &gpui)?;
    let fields = desktop::text_fields(image)?;
    let label = locators::settings_label_call(image)?;
    let title = locators::settings_title_call(image, section.page_offset)?;
    println!(
        "validated native settings @ {:#x}; page +{:#x}; visibility @ {:#x}",
        section.func, section.page_offset, visibility
    );
    println!(
        "validated widgets: Div {:#x}, Switch {:#x}, TextInput {:#x}",
        layout.div.size, layout.switch.size, fields.text_input_new
    );
    println!("validated Embercord sidebar label call @ {label:#x}");
    println!("validated Embercord panel title call @ {title:#x}");
    Ok(())
}

//! Public installed-image metadata only; no live client or account access.
fn main() -> Result<(), String> {
    let path = std::env::args().nth(1).ok_or("expected Discord.exe")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let term = std::env::args().nth(2).unwrap_or("f1".into());
    for address in image
        .find_bytes(term.as_bytes())
        .into_iter()
        .filter(|address| {
            image
                .segments
                .iter()
                .any(|s| !s.executable && s.addr <= *address && *address < s.addr + s.bytes.len())
        })
        .filter(|address| {
            let context = image
                .read(address.saturating_sub(24), 96)
                .unwrap_or_default();
            let forward = image.read(*address, 40).unwrap_or_default();
            let hex = image
                .read(address.saturating_sub(6), 14)
                .unwrap_or_default();
            !context.windows(6).any(|bytes| bytes == b"/rustc")
                && !hex
                    .windows(10)
                    .any(|part| part.iter().all(u8::is_ascii_hexdigit))
                && image
                    .read(*address, 10)
                    .unwrap_or_default()
                    .iter()
                    .filter(|b| b.is_ascii_hexdigit())
                    .count()
                    < 8
                && image
                    .read(address.saturating_sub(6), 6)
                    .unwrap_or_default()
                    .iter()
                    .filter(|b| b.is_ascii_hexdigit())
                    .count()
                    < 5
                && forward
                    .iter()
                    .filter(|b| b.is_ascii_graphic() || **b == b' ')
                    .count()
                    >= 34
        })
        .take(100)
    {
        let context = image
            .read(address.saturating_sub(24), 96)
            .unwrap_or_default();
        let context: String = context
            .iter()
            .map(|b| {
                if b.is_ascii_graphic() || *b == b' ' {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        println!("{address:#x}: {context}");
    }
    Ok(())
}

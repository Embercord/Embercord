//! Offline public executable analysis only. No hooks, process reads, or client writes.
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
use phoenix_hook::x86;
use phoenix_sigs::file::BinaryFile;
#[path = "../../desktop/src/masked_field.rs"]
mod masked_field;
#[path = "../../desktop/src/masked_field_locators.rs"]
mod masked_field_locators;
#[path = "../../desktop/src/native_control_locators.rs"]
mod native_control_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/native_layout_read.rs"]
mod native_layout_read;
#[path = "../../desktop/src/native_entities.rs"]
mod native_entities;
#[path = "../../desktop/src/native_slider_locators.rs"]
mod native_slider_locators;
#[path = "../../desktop/src/searchable_select_locators.rs"]
mod searchable_select_locators;
#[path = "../../desktop/src/text_layout_locators.rs"]
mod text_layout_locators;
fn main() -> Result<(), String> {
    let args = std::env::args().collect::<Vec<_>>();
    let path = args.get(1).ok_or("expected executable path")?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let mut binary = BinaryFile::parse(path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let query = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("mana-gpui/src\\components\\slider.rs");
    if query == "--text-layout" || query == "--text-layout-negative-check" {
        let layout = text_layout_locators::locate(image)?;
        println!("{:x?}", layout);
        if query == "--text-layout-negative-check" {
            let image = match &mut binary {
                BinaryFile::Pe(pe) => &mut pe.image,
                _ => return Err("expected PE".into()),
            };
            for (name, address) in ["whitespace Option formatter", "overflow Option formatter"]
                .into_iter()
                .zip(layout.validation_sites)
            {
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                let offset = address - segment.addr;
                let saved = segment.bytes[offset];
                segment.bytes.to_mut()[offset] = 0xcc;
                let rejected = text_layout_locators::locate(image).is_err();
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                segment.bytes.to_mut()[offset] = saved;
                if !rejected {
                    return Err(format!("changed text layout {name} accepted"));
                }
                println!("changed text layout {name}: rejected");
            }
        }
        return Ok(());
    }
    if query == "--text-style" {
        let mut functions = std::collections::BTreeSet::new();
        for address in image.find_bytes(b"StyleRefinement") {
            for reference in x86::code_refs(image, address..address + 15) {
                functions.insert(reference.function);
            }
        }
        for function in functions {
            let Some((_, end)) = image.function_bounds(function) else {
                continue;
            };
            let Some(bytes) = image.read(function, end - function) else {
                continue;
            };
            let fields = x86::debug_fields(x86::Abi::of(image), bytes, function);
            for field in fields {
                let Some(name) = image
                    .read(field.name, field.name_len)
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                else {
                    continue;
                };
                if !["text", "overflow"].contains(&name) {
                    continue;
                }
                let Some(formatter) = field.vtable.and_then(|table| image.read_usize(table + 24))
                else {
                    continue;
                };
                println!("{name} offset={:#x} fmt={formatter:#x}", field.offset);
                let Some((_, end)) = image.function_bounds(formatter) else {
                    continue;
                };
                let Some(bytes) = image.read(formatter, end - formatter) else {
                    continue;
                };
                for child in x86::debug_fields(x86::Abi::of(image), bytes, formatter) {
                    let Some(name) = image
                        .read(child.name, child.name_len)
                        .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    else {
                        continue;
                    };
                    if ["white_space", "x", "y", "line_height"].contains(&name) {
                        println!(
                            "  {name} offset={:#x} fmt={:#x?}",
                            field.offset + child.offset,
                            child.vtable.and_then(|table| image.read_usize(table + 24))
                        );
                    }
                }
            }
        }
        return Ok(());
    }
    if let Some(address) = query.strip_prefix("rip:") {
        let address = usize::from_str_radix(address.trim_start_matches("0x"), 16)
            .map_err(|error| error.to_string())?;
        for (field, target) in image.rip_refs(
            address
                ..address
                    + args
                        .get(3)
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(100),
        ) {
            println!(
                "rip field {field:#x} -> {target:#x}; function {:?}",
                image.function_bounds(field)
            );
            let start = field.saturating_sub(3);
            for line in x86::disasm(image.read(start, 20).ok_or("read")?, start, 4) {
                println!("{:#x} {}", line.addr, line.text);
            }
        }
        return Ok(());
    }
    if query == "--masked" || query == "--masked-negative-check" {
        let masked = masked_field_locators::locate(image)?;
        println!("{:x?}", masked);
        if query == "--masked-negative-check" {
            let image = match &mut binary {
                BinaryFile::Pe(pe) => &mut pe.image,
                _ => return Err("expected PE".into()),
            };
            for (name, address) in [
                ("wrapper", masked.set_masked),
                ("callback", masked.callback),
                ("masking implementation", masked.mask_text),
                ("original-text getter", masked.text_get),
            ] {
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                let offset = address - segment.addr;
                let saved = segment.bytes[offset];
                segment.bytes.to_mut()[offset] = 0xcc;
                let rejected = masked_field_locators::locate(image).is_err();
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                segment.bytes.to_mut()[offset] = saved;
                if !rejected {
                    return Err(format!("changed masked {name} accepted"));
                }
                println!("changed masked {name}: rejected");
            }
        }
        return Ok(());
    }
    if let Some(address) = query.strip_prefix("ptr:") {
        let address = usize::from_str_radix(address.trim_start_matches("0x"), 16)
            .map_err(|error| error.to_string())?;
        for slot in image.find_bytes(&address.to_le_bytes()) {
            println!("pointer {slot:#x}");
            for base in [slot.saturating_sub(24), slot.saturating_sub(32)] {
                for reference in x86::code_refs(image, base..base + 1) {
                    println!(
                        "base {base:#x}: function {:#x} -> {:#x}",
                        reference.function, reference.line.addr
                    );
                }
            }
        }
        return Ok(());
    }
    if let Some(address) = query.strip_prefix("bytes:") {
        let address = usize::from_str_radix(address.trim_start_matches("0x"), 16)
            .map_err(|error| error.to_string())?;
        let bytes = image
            .read(
                address,
                args.get(3)
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(256),
            )
            .ok_or("unreadable bytes")?;
        for (index, part) in bytes.chunks(32).enumerate() {
            println!(
                "{:#x}: {}",
                address + index * 32,
                part.iter()
                    .map(|byte| if (32..127).contains(byte) {
                        char::from(*byte)
                    } else {
                        '.'
                    })
                    .collect::<String>()
            );
        }
        return Ok(());
    }
    if let Some(field) = query.strip_prefix("cover:") {
        let offset = u32::from_str_radix(field, 16).map_err(|error| error.to_string())?;
        let mut functions = std::collections::BTreeSet::new();
        for displacement in offset.saturating_sub(31)..=offset {
            for address in image.find_bytes(&displacement.to_le_bytes()) {
                if let Some((function, _)) = image.function_bounds(address) {
                    functions.insert(function);
                }
            }
        }
        for function in functions {
            let Some((_, end)) = image.function_bounds(function) else {
                continue;
            };
            let Some(bytes) = image.read(function, end - function) else {
                continue;
            };
            let code = x86::disasm(bytes, function, usize::MAX);
            for (index, line) in code.iter().enumerate() {
                let Some((destination, source)) = line.text.split_once("],") else {
                    continue;
                };
                if !destination.starts_with("mov")
                    || destination.contains("[rbp")
                    || destination.contains("[rsp")
                {
                    continue;
                }
                let Some(displacement) = destination
                    .rsplit_once('+')
                    .and_then(|(_, value)| value.strip_suffix('h'))
                    .and_then(|value| u32::from_str_radix(value, 16).ok())
                else {
                    continue;
                };
                let width = if source.starts_with("xmm") {
                    16
                } else if destination.contains("qword ptr")
                    || (source.starts_with('r') && !source.ends_with(['b', 'w', 'd']))
                {
                    8
                } else if destination.contains("dword ptr") || source.starts_with('e') {
                    4
                } else if destination.contains("word ptr") {
                    2
                } else {
                    1
                };
                if displacement <= offset && displacement + width > offset {
                    println!("function {function:#x}, covering write {:#x}", line.addr);
                    for line in &code[index.saturating_sub(4)..code.len().min(index + 5)] {
                        println!("{:#x} {}", line.addr, line.text);
                    }
                }
            }
        }
        return Ok(());
    }
    if let Some(fields) = query.strip_prefix("pair:") {
        let (first, second) = fields
            .split_once(',')
            .ok_or("pair expects two hex offsets")?;
        let offset = u32::from_str_radix(first, 16).map_err(|error| error.to_string())?;
        let other = u32::from_str_radix(second, 16).map_err(|error| error.to_string())?;
        let mut functions = std::collections::BTreeSet::new();
        for address in image.find_bytes(&offset.to_le_bytes()) {
            if let Some((function, _)) = image.function_bounds(address) {
                functions.insert(function);
            }
        }
        for function in functions {
            let Some((_, end)) = image.function_bounds(function) else {
                continue;
            };
            let Some(bytes) = image.read(function, end - function) else {
                continue;
            };
            let code = x86::disasm(bytes, function, usize::MAX);
            if !code.iter().any(|line| {
                (line.text.contains(&format!("+{other:X}h]"))
                    || line.text.contains(&format!("+0{other:X}h]")))
            }) {
                continue;
            }
            for (index, line) in code.iter().enumerate().filter(|(_, line)| {
                (line.text.contains(&format!("+{offset:X}h]"))
                    || line.text.contains(&format!("+0{offset:X}h]")))
                    || (line.text.contains(&format!("+{other:X}h]"))
                        || line.text.contains(&format!("+0{other:X}h]")))
            }) {
                println!("function {function:#x}, field access {:#x}", line.addr);
                for line in &code[index.saturating_sub(3)..code.len().min(index + 7)] {
                    println!("{:#x} {}", line.addr, line.text);
                }
            }
        }
        return Ok(());
    }
    if let Some(address) = query.strip_prefix("data:") {
        let address = usize::from_str_radix(address.trim_start_matches("0x"), 16)
            .map_err(|error| error.to_string())?;
        for index in 0..args
            .get(3)
            .and_then(|value| value.parse().ok())
            .unwrap_or(16)
        {
            let at = address + index * 8;
            let value = image.read_usize(at).ok_or("unreadable data")?;
            let string = image
                .read(value, 100)
                .map(|bytes| {
                    bytes
                        .iter()
                        .take_while(|byte| (32u8..127).contains(*byte))
                        .map(|byte| char::from(*byte))
                        .collect::<String>()
                })
                .unwrap_or_default();
            println!("{at:#x}: {value:#x} {string}");
        }
        return Ok(());
    }
    if query == "--searchable" || query == "--searchable-negative-check" {
        let searchable = searchable_select_locators::locate(image)?;
        println!("{:x?}", searchable);
        if query == "--searchable-negative-check" {
            let image = match &mut binary {
                BinaryFile::Pe(pe) => &mut pe.image,
                _ => return Err("expected PE".into()),
            };
            for (name, address) in [
                ("constructor", searchable.new),
                ("converter", searchable.into_any),
                ("choice ownership", searchable.extend_choices),
                ("values ownership", searchable.drop_values),
            ] {
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                let offset = address - segment.addr;
                let saved = segment.bytes[offset];
                segment.bytes.to_mut()[offset] = 0xcc;
                let rejected = searchable_select_locators::locate(image).is_err();
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                segment.bytes.to_mut()[offset] = saved;
                if !rejected {
                    return Err(format!("changed searchable {name} accepted"));
                }
                println!("changed searchable {name}: rejected");
            }
        }
        return Ok(());
    }
    if let Some(field) = query.strip_prefix("field:") {
        let offset = u32::from_str_radix(field, 16).map_err(|error| error.to_string())?;
        let mut functions = std::collections::BTreeSet::new();
        for address in image.find_bytes(&offset.to_le_bytes()) {
            if let Some((function, _)) = image.function_bounds(address) {
                functions.insert(function);
            }
        }
        for function in functions {
            let Some((_, end)) = image.function_bounds(function) else {
                continue;
            };
            let Some(bytes) = image.read(function, end - function) else {
                continue;
            };
            let code = x86::disasm(bytes, function, usize::MAX);
            for (index, line) in code.iter().enumerate().filter(|(_, line)| {
                (line.text.contains(&format!("+{offset:X}h]"))
                    || line.text.contains(&format!("+0{offset:X}h]")))
            }) {
                println!("function {function:#x}, field access {:#x}", line.addr);
                for line in &code[index.saturating_sub(4)..code.len().min(index + 8)] {
                    println!("{:#x} {}", line.addr, line.text);
                }
            }
        }
        return Ok(());
    }
    if query == "--locators" || query == "--negative-check" || query == "--slider-negative-check" {
        let select = native_control_locators::select(image)?;
        println!("{:x?}", select);
        println!(
            "slider converter {:x?}",
            native_control_locators::converter(image, "mana_gpui::components::slider::Slider")?
        );
        let slider = native_slider_locators::locate(image)?;
        println!("slider {:x?}", slider);
        if query == "--slider-negative-check" {
            let image = match &mut binary {
                BinaryFile::Pe(pe) => &mut pe.image,
                _ => return Err("expected PE".into()),
            };
            for (name, address) in [
                ("widget constructor", slider.new),
                ("element converter", slider.into_any),
                ("state entity constructor", slider.new_entity),
                ("state range constructor", slider.state_new),
                ("state value setter", slider.state_set),
            ] {
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                let offset = address - segment.addr;
                let saved = segment.bytes[offset];
                segment.bytes.to_mut()[offset] = 0xcc;
                let rejected = native_slider_locators::locate(image).is_err();
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                segment.bytes.to_mut()[offset] = saved;
                if !rejected {
                    return Err(format!("changed slider {name} accepted"));
                }
                println!("changed slider {name}: rejected");
            }
        }
        if query == "--negative-check" {
            let image = match &mut binary {
                BinaryFile::Pe(pe) => &mut pe.image,
                _ => return Err("expected PE".into()),
            };
            for (name, address) in [
                ("constructor", select.new),
                ("conversion", select.into_any),
                ("options builder", select.options),
                ("value builder", select.value),
                ("string ownership", select.string_drop),
            ] {
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                let offset = address - segment.addr;
                let saved = segment.bytes[offset];
                segment.bytes.to_mut()[offset] = 0xcc;
                let rejected = native_control_locators::select(image).is_err();
                let segment = image
                    .segments
                    .iter_mut()
                    .find(|segment| segment.contains(address))
                    .ok_or("segment")?;
                segment.bytes.to_mut()[offset] = saved;
                if !rejected {
                    return Err(format!("changed {name} accepted"));
                }
                println!("changed {name}: rejected");
            }
        }
        return Ok(());
    }
    if let Some(address) = query.strip_prefix("0x") {
        let address = usize::from_str_radix(address, 16).map_err(|e| e.to_string())?;
        let (start, end) = image
            .function_bounds(address)
            .unwrap_or((address, address + 0x100));
        println!("function {start:#x}..{end:#x}");
        for line in x86::disasm(
            image.read(start, end - start).ok_or("read")?,
            start,
            args.get(3)
                .and_then(|value| value.parse().ok())
                .unwrap_or(1600),
        ) {
            println!("{:#x} {}", line.addr, line.text);
        }
        println!("References:");
        for reference in x86::code_refs(image, address..address + 1) {
            println!("{:#x} -> {:#x}", reference.function, reference.line.addr);
        }
    } else {
        for segment in &image.segments {
            let mut from = 0;
            while let Some(offset) = segment.bytes[from..]
                .windows(query.len())
                .position(|bytes| bytes == query.as_bytes())
            {
                let address = segment.addr + from + offset;
                println!("string {address:#x}");
                let mut references = x86::code_refs(image, address..address + query.len());
                // Rust panic locations keep the source-file pointer in a data record.
                for record in image.find_bytes(&address.to_le_bytes()) {
                    if image.read(record + 8, 8).is_some_and(|length| {
                        usize::from_le_bytes(length.try_into().unwrap_or([0; 8])) == query.len()
                    }) {
                        references.extend(x86::code_refs(image, record..record + 1));
                    }
                }
                for reference in references {
                    let size = image
                        .function_bounds(reference.function)
                        .map_or(0, |(start, end)| end - start);
                    println!(
                        "{:#x} size {size:#x} -> {:#x} {}",
                        reference.function, reference.line.addr, reference.line.text
                    );
                }
                from += offset + query.len();
            }
        }
    }
    Ok(())
}

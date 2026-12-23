#[path = "../../desktop/src/command_locators.rs"]
mod command_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/composer_ui_locators.rs"]
mod composer_ui_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
use phoenix_sigs::file::BinaryFile;
fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: command-locators Discord.exe [--negative-check]")?;
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    let mut binary = BinaryFile::parse(&path, &bytes).map_err(|e| e.to_string())?;
    let surfaces = command_locators::locate(binary.image())?;
    if std::env::args().nth(2).as_deref() == Some("--composer-ui") {
        let scan = reference_scan::ReferenceScan::new(binary.image());
        let gpui = phoenix_sigs::desktop::gpui(&scan)?;
        let layout = phoenix_sigs::desktop::gpui_layouts(&scan, &gpui)?;
        let row = composer_ui_locators::locate(&scan, &surfaces.composer, &gpui, &layout)?;
        println!(
            "{:#x?}",
            (
                row,
                composer_ui_locators::locate_tooltip(&scan, &gpui, &layout)?,
                composer_ui_locators::locate_children(&scan, &gpui, &layout)?,
                composer_ui_locators::locate_placement(&scan, &row)?
            )
        );
        return Ok(());
    }
    if matches!(
        std::env::args().nth(2).as_deref(),
        Some("--raw-refs" | "--type-refs")
    ) {
        let text = std::env::args().nth(3).ok_or("missing reference address")?;
        let target =
            usize::from_str_radix(text.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
        let image = binary.image();
        if std::env::args().nth(2).as_deref() == Some("--type-refs") {
            let bytes = image.read(target, 16).ok_or("type identifier unreadable")?;
            for copy in image.find_bytes(bytes) {
                println!("type identifier copy {copy:#x}");
                for reference in phoenix_hook::x86::code_refs(image, copy..copy + 1) {
                    println!(
                        "type code reference {:#x}, function {:#x}",
                        reference.line.addr, reference.function
                    );
                }
            }
            return Ok(());
        }
        for (field, _) in image.rip_refs(target..target + 1) {
            println!(
                "raw field {field:#x}, bounds {:x?}",
                image.function_bounds(field)
            );
        }
        return Ok(());
    }
    println!(
        "Research only: executor {:#x}, preparser {:#x}, submit calls {:x?}, descriptor {:#x}, option validator {:#x}; no hooks installed",
        surfaces.executor,
        surfaces.preparser,
        surfaces.submit_candidates,
        surfaces.gif_descriptor,
        surfaces.option_validator
    );
    println!(
        "Native builtin table [{:#x},{:#x}), enumeration {:#x}, collector {:#x}",
        surfaces.builtin_table, surfaces.builtin_table_end, surfaces.enumerate, surfaces.collect
    );
    println!("Native status converter {:#x}", surfaces.status_converter);
    println!(
        "Selected draft lookup {:#x}, preparation {:#x}, full text formatter {:#x}, whole String apply {:#x}",
        surfaces.selected_draft.lookup,
        surfaces.selected_draft.prepare,
        surfaces.selected_draft.format,
        surfaces.selected_draft.apply
    );
    println!(
        "Composer submit {:#x}, entity read {:#x}, entity +{:#x}, text +{:#x}/+{:#x}, wrappers {:x?}",
        surfaces.composer.entry,
        surfaces.composer.entity_read,
        surfaces.composer.entity_offset,
        surfaces.composer.text_pointer_offset,
        surfaces.composer.text_length_offset,
        surfaces.composer.wrappers
    );
    println!(
        "Composer clear {:#x}, native richtext setter {:#x}",
        surfaces.composer.clear, surfaces.composer.rich_text_set
    );
    println!(
        "Composer selection barrier mode +{:#x}, count +{:#x}, confirm +{:#x}, dispatcher {:#x}",
        surfaces.composer.selection_mode_offset,
        surfaces.composer.selection_count_offset,
        surfaces.composer.selection_confirm_offset,
        surfaces.composer.selection_dispatch
    );
    println!(
        "Descriptor builder {:#x}, ID +{:#x}, name +{:#x}, String clone {:#x}, String drop {:#x}",
        surfaces.descriptor_builder.entry,
        surfaces.descriptor_builder.id_offset,
        surfaces.descriptor_builder.name_offset,
        surfaces.composer.clone_string,
        surfaces.descriptor_builder.drop_string,
    );
    println!(
        "Native pending edit barrier {:#x}, notification {:#x}, Context notify {:#x}",
        surfaces.composer.pending_edits,
        surfaces.composer.pending_notify,
        surfaces.composer.context_notify,
    );
    println!(
        "Descriptor ID format call {:#x}, constructor {:#x}, template {:#x}",
        surfaces.descriptor_builder.id_format_call,
        surfaces.descriptor_builder.id_format_constructor,
        surfaces.descriptor_builder.id_format_template,
    );
    println!(
        "Autocomplete borrowed selection {:#x}, row text {:#x}, row constructor {:#x}",
        surfaces.composer.autocomplete.select_extension,
        surfaces.composer.autocomplete.row_text,
        surfaces.composer.autocomplete.row_build,
    );
    println!(
        "Builtin ID lookup {:#x}, descriptor index {:#x}, access check {:#x}, validated Me template {:#x}",
        surfaces.builtin_id_lookup.entry,
        surfaces.builtin_id_lookup.descriptor_table,
        surfaces.builtin_id_lookup.access_check,
        surfaces.builtin_id_lookup.template_descriptor,
    );
    println!(
        "Builtin name query {:#x}, trim {:#x}, output {:#x}, borrowed tail +{:#x}/+{:#x}, command drop {:#x}, extra String +{:#x}",
        surfaces.builtin_name_query.entry,
        surfaces.builtin_name_query.trim,
        surfaces.builtin_name_query.size,
        surfaces.builtin_name_query.tail_pointer_offset,
        surfaces.builtin_name_query.tail_length_offset,
        surfaces.builtin_name_query.drop_command,
        surfaces.builtin_name_query.extra_string_offset,
    );
    println!(
        "Autocomplete component getter {:#x}, table {:#x}, confirm {:#x}, apply {:#x}, row dispatcher {:#x}",
        surfaces.composer.autocomplete.component_get,
        surfaces.composer.autocomplete.component_table,
        surfaces.composer.autocomplete.confirm,
        surfaces.composer.autocomplete.apply,
        surfaces.composer.autocomplete.row_dispatch
    );
    for future in &surfaces.builtin_factories {
        println!(
            "Native factory {:#x}, vtable {:#x}, poll {:#x}, drop {:#x}, captured drop {:#x}, size {:#x}, state {:#x}",
            future.factory,
            future.vtable,
            future.poll,
            future.drop_future,
            future.drop_captured,
            future.size,
            future.state_offset
        );
    }
    if std::env::args().nth(2).as_deref() == Some("--option-records") {
        let image = binary.image();
        for base in (surfaces.builtin_table..surfaces.builtin_table_end).step_by(0x58) {
            let name = image
                .read_usize(base + 0x10)
                .ok_or("command name missing")?;
            let length = image
                .read_usize(base + 0x18)
                .ok_or("command name length missing")?;
            let name =
                String::from_utf8_lossy(image.read(name, length).ok_or("command name unreadable")?);
            let options = image.read_usize(base + 0x40).ok_or("options missing")?;
            let count = image
                .read_usize(base + 0x48)
                .ok_or("option count missing")?;
            if count > 64 {
                return Err("native option count exceeds research bounds".into());
            }
            for index in 0..count {
                let option = options + index * 0x58;
                let pointer = image
                    .read_usize(option + 0x20)
                    .ok_or("option name missing")?;
                let length = image
                    .read_usize(option + 0x28)
                    .ok_or("option name length missing")?;
                let option_name = String::from_utf8_lossy(
                    image
                        .read(pointer, length)
                        .ok_or("option name unreadable")?,
                );
                println!(
                    "{name}/{option_name} at {option:#x}: head {:x?}, tail {:x?}",
                    image.read(option, 0x10).ok_or("option head missing")?,
                    image.read(option + 0x50, 8).ok_or("option tail missing")?
                );
            }
        }
    }
    if std::env::args().nth(2).as_deref() == Some("--descriptor-refs") {
        let image = binary.image();
        for base in (surfaces.builtin_table..surfaces.builtin_table_end).step_by(0x58) {
            let name = image.read_usize(base + 0x10).unwrap();
            let len = image.read_usize(base + 0x18).unwrap();
            let name = String::from_utf8_lossy(image.read(name, len).unwrap());
            println!(
                "{base:#x}: name={name}, id={}, flags={:x?}",
                image.read_usize(base).unwrap(),
                image.read(base + 0x50, 8).unwrap()
            );
        }
    }
    if std::env::args().nth(2).as_deref() == Some("--descriptor-refs") {
        let image = binary.image();
        for (field, target) in
            image.rip_refs(surfaces.gif_descriptor..surfaces.gif_descriptor + 17 * 0x58)
        {
            let Some(site) = field.checked_sub(3) else {
                continue;
            };
            if image.read(site, 2) != Some(&[0x48, 0x8d]) {
                continue;
            }
            println!(
                "descriptor {target:#x} reference {site:#x} bounds {:x?}",
                image.function_bounds(site)
            );
        }
    }
    if std::env::args().nth(2).as_deref() == Some("--negative-check") {
        // The owned mapped image is modified only in memory, never the installed executable.
        let image = match &mut binary {
            BinaryFile::Pe(pe) => &mut pe.image,
            _ => return Err("expected PE".into()),
        };
        let filter = std::env::args().nth(3);
        let mut checked = 0;
        for (label, address) in [
            ("executor prologue", surfaces.executor),
            (
                "selected draft full text formatter",
                surfaces.selected_draft.format,
            ),
            ("descriptor collection cursor", surfaces.collect),
            ("builtin ID lookup", surfaces.builtin_id_lookup.entry),
            (
                "builtin ID descriptor index",
                surfaces.builtin_id_lookup.descriptor_table + 4 * 8,
            ),
            ("builtin name query", surfaces.builtin_name_query.entry),
            (
                "builtin command destructor",
                surfaces.builtin_name_query.drop_command,
            ),
            ("composer prologue", surfaces.composer.entry),
            (
                "composer autocomplete selection dispatch",
                surfaces.composer.selection_dispatch,
            ),
            ("composer entity reader", surfaces.composer.entity_read),
            ("composer submit adapter", surfaces.composer.wrappers[0]),
            ("composer clear", surfaces.composer.clear),
            ("composer richtext setter", surfaces.composer.rich_text_set),
            (
                "composer Context notification",
                surfaces.composer.context_notify,
            ),
            (
                "composer pending edit barrier",
                surfaces.composer.pending_edits,
            ),
            (
                "composer pending notification",
                surfaces.composer.pending_notify,
            ),
            ("descriptor builder", surfaces.descriptor_builder.entry),
            (
                "descriptor ID format call",
                surfaces.descriptor_builder.id_format_call,
            ),
            (
                "descriptor ID format template",
                surfaces.descriptor_builder.id_format_template,
            ),
            (
                "descriptor ID String drop",
                surfaces.descriptor_builder.drop_string,
            ),
            (
                "autocomplete selected callback",
                surfaces.composer.autocomplete.component_table + 0x28,
            ),
            (
                "autocomplete confirmation",
                surfaces.composer.autocomplete.confirm,
            ),
            (
                "autocomplete row dispatcher",
                surfaces.composer.autocomplete.row_dispatch,
            ),
            (
                "autocomplete selection extension",
                surfaces.composer.autocomplete.select_extension,
            ),
            (
                "autocomplete row text",
                surfaces.composer.autocomplete.row_text,
            ),
            (
                "autocomplete row constructor",
                surfaces.composer.autocomplete.row_build,
            ),
        ] {
            if filter
                .as_ref()
                .is_some_and(|filter| !label.contains(filter))
            {
                continue;
            }
            checked += 1;
            let segment = image
                .segments
                .iter_mut()
                .find(|s| s.contains(address))
                .ok_or("negative-check segment missing")?;
            let offset = address - segment.addr;
            let original = segment.bytes[offset];
            segment.bytes.to_mut()[offset] = 0xcc;
            let rejected = command_locators::locate(image).is_err();
            let segment = image
                .segments
                .iter_mut()
                .find(|s| s.contains(address))
                .unwrap();
            segment.bytes.to_mut()[offset] = original;
            if !rejected {
                return Err(format!("changed {label} was accepted"));
            }
            println!("Rejected changed {label}.");
        }
        if checked == 0 {
            return Err("negative-check filter matched no cases".into());
        }
    }
    Ok(())
}

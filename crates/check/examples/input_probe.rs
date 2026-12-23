#[allow(dead_code)]
#[path = "../../desktop/src/chat_child_prepaint_locators.rs"]
mod chat_child_prepaint_locators;
#[path = "../../desktop/src/chat_container_locators.rs"]
mod chat_container_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/chat_hitbox_frame_locators.rs"]
mod chat_hitbox_frame_locators;
#[path = "../../desktop/src/composer_channel_locators.rs"]
mod composer_channel_locators;
#[path = "../../desktop/src/composer_focus_event_locators.rs"]
mod composer_focus_event_locators;
#[path = "../../desktop/src/composer_focus_locators.rs"]
mod composer_focus_locators;
#[path = "../../desktop/src/composer_lifecycle_locators.rs"]
mod composer_lifecycle_locators;
#[path = "../../desktop/src/composer_ui_locators.rs"]
mod composer_ui_locators;
#[path = "../../desktop/src/context_menu_official_locators.rs"]
mod context_menu_official_locators;
#[path = "../../desktop/src/field_events.rs"]
mod field_events;
#[path = "../../desktop/src/focus_binding_locators.rs"]
mod focus_binding_locators;
#[path = "../../desktop/src/focus_escape_locators.rs"]
mod focus_escape_locators;
#[path = "../../desktop/src/focus_keymap_official.rs"]
mod focus_keymap_official;
#[path = "../../desktop/src/focus_locators.rs"]
mod focus_locators;
#[path = "../../desktop/src/guild_member_pending_locators.rs"]
mod guild_member_pending_locators;
#[path = "../../desktop/src/input_dispatch_locators.rs"]
mod input_dispatch_locators;
#[path = "../../desktop/src/input_locators.rs"]
mod input_locators;
#[path = "../../desktop/src/input_mouse_current.rs"]
mod input_mouse_current;
#[path = "../../desktop/src/input_mouse_down_locators.rs"]
mod input_mouse_down_locators;
#[path = "../../desktop/src/message_action_locators.rs"]
mod message_action_locators;
#[path = "../../desktop/src/message_event_legacy_locators.rs"]
mod message_event_locators;
#[path = "../../desktop/src/message_operation_locators.rs"]
mod message_operation_locators;
#[path = "../../desktop/src/message_state_locators.rs"]
mod message_state_locators;
#[path = "../../desktop/src/modal_layers_locators.rs"]
mod modal_layers_locators;
#[path = "../../desktop/src/modal_options.rs"]
mod modal_options;
#[path = "../../desktop/src/modal_workspace_locators.rs"]
mod modal_workspace_locators;
#[path = "../../desktop/src/native_effect_locators.rs"]
mod native_effect_locators;
#[path = "../../desktop/src/privacy_crash_locators.rs"]
mod privacy_crash_locators;
#[path = "../../desktop/src/privacy_metrics_locators.rs"]
mod privacy_metrics_locators;
#[path = "../../desktop/src/privacy_science_batch_locators.rs"]
mod privacy_science_batch_locators;
#[path = "../../desktop/src/privacy_science_locators.rs"]
mod privacy_science_locators;
#[path = "../../desktop/src/privacy_sentry_locators.rs"]
mod privacy_sentry_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/native_layout_read.rs"]
mod native_layout_read;
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
#[path = "../../desktop/src/register_flow.rs"]
mod register_flow;
#[path = "../../desktop/src/send_to_locators.rs"]
mod send_to_locators;
#[path = "../../desktop/src/settings_entity_locators.rs"]
mod settings_entity_locators;
#[path = "../../desktop/src/sidebar_official_locators.rs"]
mod sidebar_official_locators;
#[path = "../../desktop/src/window_scope_locators.rs"]
mod window_scope_locators;
#[path = "../../desktop/src/workspace_route_locators.rs"]
mod workspace_route_locators;
// Offline GPUI input ABI research. Reads only the on-disk executable, never a user's process.
use phoenix_hook::x86::{self, Abi};
use phoenix_sigs::file::BinaryFile;
fn reject_changed_byte(
    image: &phoenix_hook::image::Image<'_>,
    address: usize,
    label: &str,
    locate: impl FnOnce(&phoenix_hook::image::Image<'_>) -> Result<(), String>,
) -> Result<(), String> {
    // Ordinary owned file-derived bytes only: never loaded, attached, saved or executable.
    let mut changed = false;
    let segments = image
        .segments
        .iter()
        .map(|s| {
            let bytes = if s.contains(address) {
                let mut copy = s.bytes.to_vec();
                copy[address - s.addr] ^= 1;
                changed = true;
                std::borrow::Cow::Owned(copy)
            } else {
                std::borrow::Cow::Borrowed(s.bytes.as_ref())
            };
            phoenix_hook::image::Segment {
                addr: s.addr,
                bytes,
                executable: s.executable,
                writable: s.writable,
            }
        })
        .collect();
    if !changed {
        return Err("negative witness unmapped".into());
    }
    let negative = phoenix_hook::image::Image {
        path: image.path.clone(),
        build_id: None,
        segments,
        eh_frame_hdr: image.eh_frame_hdr,
        arm_exidx: image.arm_exidx,
        pdata: image.pdata,
        pointer_width: image.pointer_width,
    };
    match locate(&negative) {
        Err(reason) => {
            println!("negative {label}: rejected ({reason})");
            Ok(())
        }
        Ok(()) => Err(format!("negative {label}: incorrectly accepted")),
    }
}
fn main() -> Result<(), String> {
    let args = std::env::args().collect::<Vec<_>>();
    let path = args.get(1).ok_or("exe")?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let binary = BinaryFile::parse(path, &bytes).map_err(|e| e.to_string())?;
    let image = binary.image();
    let mode = args.get(2).map(String::as_str).unwrap_or("str");
    if mode == "message-menu-official" {
        let scan = reference_scan::ReferenceScan::new(image);
        let metadata = context_menu_official_locators::locate_scanned(&scan)?;
        println!("{metadata:#x?}");
        println!(
            "runtime_implementation={:?}",
            metadata.require_runtime_implementation()
        );
        return Ok(());
    }
    if mode == "sidebar-official" || mode == "settings-entity" {
        let scan = reference_scan::ReferenceScan::new(image);
        let section = phoenix_sigs::desktop::settings_section(&scan)?;
        let metadata = sidebar_official_locators::locate_scanned(&scan, section.page_offset)?;
        if mode == "settings-entity" {
            let entity = settings_entity_locators::locate_scanned(&scan, metadata.callback_vtable)?;
            let context =
                settings_entity_locators::locate_render_context(&scan, section.func, &entity)?;
            println!("{entity:#x?}\n{context:#x?}");
            return Ok(());
        }
        println!("{metadata:#x?}");
        println!(
            "consumer_implementation={:?}",
            metadata.require_consumer_implementation()
        );
        if args.iter().any(|arg| arg == "--negative") {
            let at = metadata.page_setter_store;
            let code = image.read(at, 15).ok_or("page setter instruction")?;
            let instruction = x86::disasm(code, at, 1)
                .into_iter()
                .next()
                .ok_or("page setter decode")?;
            let hits = code[..instruction.len]
                .windows(4)
                .enumerate()
                .filter_map(|(i, b)| (b == (section.page_offset as u32).to_le_bytes()).then_some(i))
                .collect::<Vec<_>>();
            let [offset] = hits.as_slice() else {
                return Err("page setter displacement witness ambiguous".into());
            };
            reject_changed_byte(image, at + offset, "native page setter field", |changed| {
                sidebar_official_locators::locate_scanned(
                    &reference_scan::ReferenceScan::new(changed),
                    section.page_offset,
                )
                .map(|_| ())
            })?;
        }
        return Ok(());
    }
    if mode == "mouse-current" {
        let scan = reference_scan::ReferenceScan::new(image);
        let metadata = input_mouse_current::locate_scanned(&scan)?;
        println!("{metadata:#x?}");
        if args.iter().any(|arg| arg == "--negative") {
            reject_changed_byte(
                image,
                metadata.count_store_witness,
                "native click-count spill",
                |changed| {
                    input_mouse_current::locate_scanned(&reference_scan::ReferenceScan::new(
                        changed,
                    ))
                    .map(|_| ())
                },
            )?;
        }
        return Ok(());
    }
    if mode == "escape-keymap" {
        let scan = reference_scan::ReferenceScan::new(image);
        let metadata = focus_keymap_official::locate_scanned(&scan)?;
        println!("{metadata:#x?}");
        let precedence = focus_keymap_official::locate_precedence(&scan, &metadata)?;
        println!("{precedence:#x?}");
        if args.iter().any(|arg| arg == "--negative") {
            reject_changed_byte(
                image,
                metadata.ui_cancel.vtable + 16,
                "Cancel Action alignment",
                |changed| {
                    focus_keymap_official::locate_scanned(&reference_scan::ReferenceScan::new(
                        changed,
                    ))
                    .map(|_| ())
                },
            )?;
            reject_changed_byte(
                image,
                precedence.depth_sort_witness + 1,
                "binding depth priority",
                |changed| {
                    focus_keymap_official::locate_precedence(
                        &reference_scan::ReferenceScan::new(changed),
                        &metadata,
                    )
                    .map(|_| ())
                },
            )?;
        }
        return Ok(());
    }
    if mode == "focus-scope" || mode == "escape-context" {
        let scan = reference_scan::ReferenceScan::new(image);
        let builders = phoenix_sigs::desktop::gpui(&scan)?;
        let div = phoenix_sigs::desktop::gpui_layouts(&scan, &builders)?.div;
        let settings = phoenix_sigs::desktop::settings_layer(&scan)?;
        let scope = focus_locators::locate_scope_scanned(&scan, settings, div.size)?;
        if mode == "focus-scope" {
            println!("{scope:#x?}");
            println!(
                "key_context_setter={:#x}",
                focus_locators::key_context_setter(&scan, div.size)?
            );
        } else {
            let context = focus_escape_locators::locate_context(
                &scan,
                div.size,
                scope.interactivity_accessor,
            )?;
            println!("{context:#x?}");
            let route = focus_escape_locators::locate_route_witnesses(&scan, &context)?;
            println!("{route:#x?}");
            if args.iter().any(|arg| arg == "--negative") {
                let reset = x86::disasm(
                    image
                        .read(route.claim_reset, 16)
                        .ok_or("claim reset bytes")?,
                    route.claim_reset,
                    1,
                )
                .into_iter()
                .next()
                .ok_or("claim reset instruction")?;
                reject_changed_byte(
                    image,
                    reset.addr + reset.len - 1,
                    "Escape dispatch claim reset",
                    |changed| {
                        focus_escape_locators::locate_route_witnesses(
                            &reference_scan::ReferenceScan::new(changed),
                            &context,
                        )
                        .map(|_| ())
                    },
                )?;
                reject_changed_byte(
                    image,
                    route.root_guard_branch,
                    "root OwnsEscape exemption branch",
                    |changed| {
                        focus_escape_locators::locate_route_witnesses(
                            &reference_scan::ReferenceScan::new(changed),
                            &context,
                        )
                        .map(|_| ())
                    },
                )?;
            }
        }
        return Ok(());
    }
    if mode == "window-focus" {
        let metadata = focus_locators::activation(image)?;
        println!("{metadata:#x?}");
        if args.iter().any(|arg| arg == "--negative") {
            let (start, end) = image.function_bounds(metadata.0).ok_or("focus bounds")?;
            let mut witnesses = Vec::new();
            for prefix in [vec![0x44, 0x89, 0x89], vec![0x89, 0x8e]] {
                let mut pattern = prefix.clone();
                pattern.extend_from_slice(&(metadata.3.current_key as u32).to_le_bytes());
                for at in image
                    .find_bytes(&pattern)
                    .into_iter()
                    .filter(|at| *at >= start && *at < end)
                {
                    witnesses.push(at + prefix.len());
                }
            }
            let [witness] = witnesses.as_slice() else {
                return Err("focus write witness ambiguous".into());
            };
            reject_changed_byte(image, *witness, "Window focus key write", |changed| {
                focus_locators::activation(changed).map(|_| ())
            })?;
        }
        return Ok(());
    }
    if mode == "window-refresh" {
        let metadata = phoenix_sigs::desktop::official_window::locate(image)?;
        println!("{metadata:#x?}");
        if args.iter().any(|arg| arg == "--negative") {
            reject_changed_byte(
                image,
                metadata.ownership_slot_witness,
                "WndProc Rc owner slot",
                |changed| phoenix_sigs::desktop::official_window::locate(changed).map(|_| ()),
            )?;
        }
        return Ok(());
    }
    if mode == "gpui" {
        let builders = phoenix_sigs::desktop::gpui(image)?;
        let layout = phoenix_sigs::desktop::gpui_layouts(image, &builders)?;
        println!(
            "Div={:#x?} Switch={:#x?} Button={:#x?} style_bytes={:#x}",
            layout.div, layout.switch, layout.button, layout.style.bytes
        );
        println!(
            "new={:#x} flex={:#x} column={:#x} button={:#x} row={:#x}",
            builders.div_new,
            builders.div_flex,
            builders.div_flex_col,
            builders.button_new,
            builders.action_row
        );
        if args.get(3).is_some_and(|arg| arg == "--negative") {
            if image.function_bounds(builders.button_new).is_some() {
                return Err("leaf-return refusal requires the current leaf constructor".into());
            }
            let leaf = x86::disasm(
                image
                    .read(builders.button_new, 0x800)
                    .ok_or("button leaf bytes")?,
                builders.button_new,
                256,
            );
            let ret = leaf
                .iter()
                .find(|line| line.text == "ret")
                .ok_or("button leaf return")?;
            // C3 -> C2 is an unsupported ret-with-stack-adjustment. This copy
            // is never written to disk, attached, loaded or executed.
            reject_changed_byte(image, ret.addr, "Button leaf return", |changed| {
                let builders = phoenix_sigs::desktop::gpui(changed)?;
                phoenix_sigs::desktop::gpui_layouts(changed, &builders).map(|_| ())
            })?;
        }
        return Ok(());
    }
    if mode == "official-div" {
        let scan = reference_scan::ReferenceScan::new(image);
        let metadata = phoenix_sigs::desktop::official_gpui::locate_div(&scan)?;
        println!("{metadata:#x?}");
        if args.get(3).is_some_and(|arg| arg == "--negative") {
            reject_changed_byte(
                image,
                metadata.child_size_witness + 2,
                "independent Div copy extent",
                |changed| {
                    let scan = reference_scan::ReferenceScan::new(changed);
                    phoenix_sigs::desktop::official_gpui::locate_div(&scan).map(|_| ())
                },
            )?;
        }
        return Ok(());
    }
    if mode == "settings-section" {
        // This locator is independently useful before GPUI/visibility support.
        let section = phoenix_sigs::desktop::settings_section(image)?;
        println!(
            "settings_section={:#x} page_offset={:#x} navigation={:?}",
            section.func, section.page_offset, section.navigation
        );
        if args.get(3).is_some_and(|arg| arg == "--negative") {
            let (start, end) = image
                .function_bounds(section.func)
                .ok_or("section bounds")?;
            let body = image.read(start, end - start).ok_or("section bytes")?;
            let mut dispatches = x86::disasm(body, start, usize::MAX)
                .into_iter()
                .filter(|line| {
                    image.read(line.addr, 4) == Some(&[0x41, 0x0F, 0xB6, 0x87])
                        && image.read_u32(line.addr + 4).map(|value| value as usize)
                            == Some(section.page_offset)
                        && image.read(line.addr + 8, 3) == Some(&[0x48, 0x8D, 0x0D])
                });
            let dispatch = dispatches
                .next()
                .ok_or("official section dispatch for negative")?;
            if dispatches.next().is_some() {
                return Err("ambiguous official section dispatch for negative".into());
            }
            reject_changed_byte(
                image,
                dispatch.addr + 4,
                "settings dispatch field displacement",
                |changed| phoenix_sigs::desktop::settings_section(changed).map(|_| ()),
            )?;
        }
        return Ok(());
    }
    if mode == "hitbox-frame" || mode == "child-prepaint" {
        let scan = reference_scan::ReferenceScan::new(image);
        let draw = composer_lifecycle_locators::locate_draw_frame(&scan)?;
        let gpui = phoenix_sigs::desktop::gpui(&scan)?;
        let div = phoenix_sigs::desktop::gpui_layouts(&scan, &gpui)?.div;
        let dismiss = phoenix_sigs::desktop::modal(&scan, gpui.div_into_any, &div)?.dismiss;
        let dispatch = input_dispatch_locators::locate(&scan, dismiss)?;
        let metadata = chat_hitbox_frame_locators::locate(&scan, draw, dispatch, dismiss)?;
        if mode == "child-prepaint" {
            let commands = command_locators::locate_scanned(&scan)?;
            let layout = phoenix_sigs::desktop::gpui_layouts(&scan, &gpui)?;
            let row = composer_ui_locators::locate(&scan, &commands.composer, &gpui, &layout)?;
            let placement = composer_ui_locators::locate_placement(&scan, &row)?;
            let children = composer_ui_locators::locate_children(&scan, &gpui, &layout)?;
            let container =
                chat_container_locators::locate(&scan, &placement, &children, &gpui, &layout)?;
            let child = chat_child_prepaint_locators::locate(&scan, container, metadata)?;
            println!("{child:#x?}");
            if args.get(3).is_some_and(|arg| arg == "negative") {
                for (witness, label) in [
                    (
                        child.structural_witness,
                        "owned Div child collection displacement",
                    ),
                    (
                        child.returned.hitbox_witness,
                        "typed prepaint returned Hitbox displacement",
                    ),
                ] {
                    reject_changed_byte(image, witness, label, |changed| {
                        chat_child_prepaint_locators::locate(
                            &reference_scan::ReferenceScan::new(changed),
                            container,
                            metadata,
                        )
                        .map(|_| ())
                    })?;
                }
            }
            return Ok(());
        }
        println!("{metadata:#x?}");
        if args.get(3).is_some_and(|arg| arg == "negative") {
            reject_changed_byte(
                image,
                metadata.sequence_witness,
                "hitbox frame draw sequence displacement",
                |changed| {
                    chat_hitbox_frame_locators::locate(
                        &reference_scan::ReferenceScan::new(changed),
                        draw,
                        dispatch,
                        dismiss,
                    )
                    .map(|_| ())
                },
            )?;
        }
        return Ok(());
    }
    if mode == "focus-event" {
        let scan = reference_scan::ReferenceScan::new(image);
        let draw = composer_lifecycle_locators::locate_draw_frame(&scan)?;
        let gpui = phoenix_sigs::desktop::gpui(&scan)?;
        let div = phoenix_sigs::desktop::gpui_layouts(&scan, &gpui)?.div;
        let focus = focus_locators::locate_scanned(
            &scan,
            phoenix_sigs::desktop::settings_layer(&scan)?,
            gpui.div_into_any,
            div.size,
        )?
        .state;
        let metadata = composer_focus_event_locators::locate(&scan, draw, focus)?;
        println!("{metadata:#x?}");
        if args.get(3).is_some_and(|arg| arg == "negative") {
            for (witness, label) in [
                (
                    metadata.capture_witness,
                    "focus event App capture displacement",
                ),
                (
                    metadata.map_witness,
                    "focus map full-key bucket displacement",
                ),
            ] {
                reject_changed_byte(image, witness, label, |changed| {
                    composer_focus_event_locators::locate(
                        &reference_scan::ReferenceScan::new(changed),
                        draw,
                        focus,
                    )
                    .map(|_| ())
                })?;
            }
        }
        return Ok(());
    }
    if mode == "mouse-dispatch" {
        let scan = reference_scan::ReferenceScan::new(image);
        let gpui = phoenix_sigs::desktop::gpui(&scan)?;
        let div = phoenix_sigs::desktop::gpui_layouts(&scan, &gpui)?.div;
        let dismiss = phoenix_sigs::desktop::modal(&scan, gpui.div_into_any, &div)?.dismiss;
        let metadata = input_dispatch_locators::locate(&scan, dismiss)?;
        println!("{metadata:#x?}");
        if args.get(3).is_some_and(|arg| arg == "negative") {
            for (address, xor, label) in [
                (
                    metadata.capture_phase_witness,
                    1u8,
                    "mouse dispatch Capture phase 1 to 0",
                ),
                (
                    metadata.bubble_stride_witness,
                    8u8,
                    "mouse dispatch Bubble stride -16 to -8",
                ),
            ] {
                // Independent immutable image copies only; never change the installed binary.
                let mut changed = false;
                let segments = image
                    .segments
                    .iter()
                    .map(|segment| {
                        let bytes = if segment.contains(address) {
                            let mut bytes = segment.bytes.to_vec();
                            bytes[address - segment.addr] ^= xor;
                            changed = true;
                            std::borrow::Cow::Owned(bytes)
                        } else {
                            std::borrow::Cow::Borrowed(segment.bytes.as_ref())
                        };
                        phoenix_hook::image::Segment {
                            addr: segment.addr,
                            bytes,
                            executable: segment.executable,
                            writable: segment.writable,
                        }
                    })
                    .collect();
                if !changed {
                    return Err("mouse dispatch negative witness unmapped".into());
                }
                let negative = phoenix_hook::image::Image {
                    path: image.path.clone(),
                    build_id: None,
                    segments,
                    eh_frame_hdr: image.eh_frame_hdr,
                    arm_exidx: image.arm_exidx,
                    pdata: image.pdata,
                    pointer_width: image.pointer_width,
                };
                let negative_scan = reference_scan::ReferenceScan::new(&negative);
                match input_dispatch_locators::locate(&negative_scan, dismiss) {
                    Err(reason) => println!("negative {label}: rejected ({reason})"),
                    Ok(_) => return Err(format!("negative {label}: incorrectly accepted")),
                }
            }
        }
        return Ok(());
    }
    if mode == "chat-container" {
        let scan = reference_scan::ReferenceScan::new(image);
        let commands = command_locators::locate_scanned(&scan)?;
        let gpui = phoenix_sigs::desktop::gpui(&scan)?;
        let layout = phoenix_sigs::desktop::gpui_layouts(&scan, &gpui)?;
        let row = composer_ui_locators::locate(&scan, &commands.composer, &gpui, &layout)?;
        let placement = composer_ui_locators::locate_placement(&scan, &row)?;
        let children = composer_ui_locators::locate_children(&scan, &gpui, &layout)?;
        let metadata =
            chat_container_locators::locate(&scan, &placement, &children, &gpui, &layout)?;
        println!("{metadata:#x?}");
        if args.get(3).is_some_and(|arg| arg == "negative") {
            let (start, end) = scan
                .function_bounds(metadata.render)
                .ok_or("container render bounds")?;
            let code = x86::disasm(
                scan.read(start, end - start)
                    .ok_or("container render body")?,
                start,
                usize::MAX,
            );
            let modes = code
                .iter()
                .filter(|line| {
                    line.text
                        == format!(
                            "cmp byte ptr [r12+{:X}h],{}",
                            metadata.owner_mode_offset, metadata.main_mode
                        )
                })
                .collect::<Vec<_>>();
            let [mode] = modes.as_slice() else {
                return Err("container main-mode refusal witness ambiguous".into());
            };
            let mode_witness = mode.addr + mode.len - 1;
            // Detach the concrete ComposerView conversion from its MessagesView sibling factory.
            // This changes a real relative-call operand, not a synthetic mirror of the locator.
            let wrapper = |name: &[u8]| -> Result<usize, String> {
                let mut found = Vec::new();
                for literal in scan.find_bytes(name) {
                    for reference in scan.code_refs(literal..literal + 1) {
                        let Some((a, b)) = scan.function_bounds(reference.function) else {
                            continue;
                        };
                        if b - a != 0x74 || !reference.line.text.starts_with("lea rax,[") {
                            continue;
                        }
                        let body = x86::disasm(
                            scan.read(a, b - a).ok_or("typed View refusal body")?,
                            a,
                            usize::MAX,
                        );
                        if body.len() == 22
                            && body.iter().any(|l| l.text == "movups [rdx+2A0h],xmm0")
                        {
                            found.push(a);
                        }
                    }
                }
                found.sort_unstable();
                found.dedup();
                match found.as_slice() {
                    [value] => Ok(*value),
                    _ => Err("typed View refusal witness ambiguous".into()),
                }
            };
            let messages = wrapper(b"discord_desktop::chat::pane_parts::MessagesView")?;
            let composer = wrapper(b"discord_desktop::chat::pane_parts::ComposerView")?;
            let mut joins = Vec::new();
            let references = scan.code_refs(composer..composer + 1);
            if references.len() > 32 {
                return Err("ComposerView refusal caller bound".into());
            }
            for reference in references {
                if !reference.line.text.starts_with("call ") {
                    continue;
                }
                let Some((a, b)) = scan.function_bounds(reference.function) else {
                    continue;
                };
                if b - a > 0x600 {
                    continue;
                }
                let body = x86::disasm(
                    scan.read(a, b - a).ok_or("sibling refusal body")?,
                    a,
                    usize::MAX,
                );
                if body
                    .iter()
                    .any(|l| l.text.starts_with("call ") && l.target == Some(messages))
                {
                    joins.push(reference.line.addr + 1);
                }
            }
            let [composer_witness] = joins.as_slice() else {
                return Err("ComposerView refusal join ambiguous".into());
            };
            let composer_witness = *composer_witness;
            drop(scan);
            for (address, label) in [
                (mode_witness, "chat container main-mode comparison operand"),
                (
                    composer_witness,
                    "chat container detached typed ComposerView sibling conversion",
                ),
            ] {
                reject_changed_byte(image, address, label, |negative| {
                    let negative_scan = reference_scan::ReferenceScan::new(negative);
                    chat_container_locators::locate(
                        &negative_scan,
                        &placement,
                        &children,
                        &gpui,
                        &layout,
                    )
                    .map(|_| ())
                })?;
            }
        }
        return Ok(());
    }
    if mode == "mouse-down-owned" {
        let gpui = phoenix_sigs::desktop::gpui(image)?;
        let div = phoenix_sigs::desktop::gpui_layouts(image, &gpui)?.div;
        let modal = phoenix_sigs::desktop::modal(image, gpui.div_into_any, &div)?;
        let proof = input_mouse_down_locators::locate(image, &gpui, &div, modal.dismiss)?;
        println!("{proof:#x?}");
        if args.get(3).is_some_and(|arg| arg == "negative") {
            reject_changed_byte(
                image,
                proof.deallocator_global_witness,
                "owned mouse-down deallocator allocator-global operand",
                |image| {
                    input_mouse_down_locators::locate(image, &gpui, &div, modal.dismiss).map(|_| ())
                },
            )?;
            reject_changed_byte(
                image,
                proof.drop_dispatch_witness,
                "owned mouse-down Box destructor guarded-dispatch operand",
                |image| {
                    input_mouse_down_locators::locate(image, &gpui, &div, modal.dismiss).map(|_| ())
                },
            )?;
        }
        return Ok(());
    }
    if mode == "native-effects" || mode == "native-effects-unwind" {
        let scan = reference_scan::ReferenceScan::new(image);
        let actions = message_action_locators::locate_scanned(&scan)?;
        let layers = modal_layers_locators::locate(&scan, actions.strong_drop)?;
        let effects = native_effect_locators::locate(&scan, &layers)?;
        if mode == "native-effects-unwind" {
            image
                .validate_entry_unwind_plan(
                    effects.drain,
                    phoenix_hook::pattern::Pattern::new(
                        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ?? ?? ?? ??",
                    ),
                    effects.prologue.len(),
                )
                .map_err(|error| error.to_string())?;
            println!("native effects original unwind plan: supported");
        } else {
            println!("{effects:#x?}");
        }
        return Ok(());
    }
    if mode == "modal-workspace" {
        let scan = reference_scan::ReferenceScan::new(image);
        let actions = message_action_locators::locate_scanned(&scan)?;
        let layers = modal_layers_locators::locate(&scan, actions.strong_drop)?;
        println!("{:#x?}", modal_workspace_locators::locate(&scan, &layers)?);
        return Ok(());
    }
    if mode == "window-scope" {
        let scan = reference_scan::ReferenceScan::new(image);
        let actions = message_action_locators::locate_scanned(&scan)?;
        let operations =
            message_operation_locators::locate(image, &actions.actions, &actions.store)?;
        let lifecycle = composer_lifecycle_locators::locate(
            &scan,
            &actions,
            &composer_lifecycle_locators::EditorSubscription {
                factory: operations.raw_edit.factory,
                subscribe: operations.raw_edit.subscribe,
                editor_type: operations.raw_edit.editor_type,
                editor_drop: operations.raw_edit.editor_drop,
            },
        )?;
        println!(
            "{:#x?}",
            window_scope_locators::locate(&scan, lifecycle.window_id)?
        );
        return Ok(());
    }
    if mode == "modal-layers" {
        let scan = reference_scan::ReferenceScan::new(image);
        let actions = message_action_locators::locate_scanned(&scan)?;
        println!(
            "{:#x?}",
            modal_layers_locators::locate(&scan, actions.strong_drop)?
        );
        return Ok(());
    }
    if mode == "composer-focus" {
        let scan = reference_scan::ReferenceScan::new(image);
        let commands = command_locators::locate_scanned(&scan)?;
        let insertion = composer_locators::locate(&scan, &commands.composer)?;
        let gpui = phoenix_sigs::desktop::gpui(&scan)?;
        let div = phoenix_sigs::desktop::gpui_layouts(&scan, &gpui)?.div;
        let focus = focus_locators::locate_scanned(
            &scan,
            phoenix_sigs::desktop::settings_layer(&scan)?,
            gpui.div_into_any,
            div.size,
        )?;
        let render =
            composer_lifecycle_locators::locate_mounted_render(&scan, insertion.model_type)?;
        println!("window: {:#x?}", focus.state);
        println!(
            "model: {:#x?}",
            composer_focus_locators::locate(
                &scan,
                &insertion,
                render,
                focus.focus,
                focus.clone_focus,
            )?
        );
        return Ok(());
    }
    if mode == "guild-member-pending" {
        let actions = message_action_locators::locate(image)?;
        let scan = reference_scan::ReferenceScan::new(image);
        println!(
            "{:#x?}",
            guild_member_pending_locators::locate(&scan, &actions.roles)?
        );
        return Ok(());
    }
    if mode == "thread-permissions" {
        let scan = reference_scan::ReferenceScan::new(image);
        println!(
            "{:#x?}",
            message_action_locators::ThreadPermissions::locate_scanned(&scan)?
        );
        return Ok(());
    }
    if mode == "sentry-transport" {
        let scan = reference_scan::ReferenceScan::new(image);
        let found = privacy_sentry_locators::locate_scanned(&scan)?;
        println!("{found:#x?}");
        drop(scan);
        if args.get(3).is_some_and(|s| s == "negative") {
            reject_changed_byte(
                image,
                found.call,
                "Sentry nullable-copy CALL drift",
                |image| {
                    let scan = reference_scan::ReferenceScan::new(image);
                    privacy_sentry_locators::locate_scanned(&scan).map(|_| ())
                },
            )?;
        }
        return Ok(());
    }
    if mode == "crash-client" {
        let scan = reference_scan::ReferenceScan::new(image);
        let found = privacy_crash_locators::locate_scanned(&scan)?;
        println!("{found:#x?}");
        drop(scan);
        if args.get(3).is_some_and(|s| s == "negative") {
            reject_changed_byte(
                image,
                found.sites[0].call,
                "crash client construction CALL drift",
                |image| {
                    let scan = reference_scan::ReferenceScan::new(image);
                    privacy_crash_locators::locate_scanned(&scan).map(|_| ())
                },
            )?;
        }
        return Ok(());
    }
    if mode == "science-batch" {
        let scan = reference_scan::ReferenceScan::new(image);
        let producer = privacy_science_locators::locate_scanned(&scan)?;
        let batch = privacy_science_batch_locators::locate_scanned(&scan, producer)?;
        println!("{batch:#x?}");
        drop(scan);
        if args.get(3).is_some_and(|s| s == "negative") {
            reject_changed_byte(
                image,
                batch.routes[0].builder_call,
                "batch builder CALL drift",
                |image| {
                    let scan = reference_scan::ReferenceScan::new(image);
                    let producer = privacy_science_locators::locate_scanned(&scan)?;
                    privacy_science_batch_locators::locate_scanned(&scan, producer).map(|_| ())
                },
            )?;
        }
        return Ok(());
    }
    if mode == "science-producer" {
        let scan = reference_scan::ReferenceScan::new(image);
        let found = privacy_science_locators::locate_scanned(&scan)?;
        println!("{found:#x?}");
        drop(scan);
        if args.get(3).is_some_and(|s| s == "negative") {
            let (a, b) = image
                .function_bounds(found.value_serializer)
                .ok_or("serializer bounds")?;
            let tag = x86::disasm(
                image.read(a, b - a).ok_or("serializer bytes")?,
                a,
                usize::MAX,
            )
            .into_iter()
            .find(|l| l.text == "btc rcx,3Fh")
            .ok_or("serializer tag witness")?;
            for (label, address) in [
                ("reject branch drift", found.decision_branch),
                ("JSON tag dispatch drift", tag.addr + tag.len - 1),
                ("precheck R9 definition drift", found.gate.r9_definition + 2),
            ] {
                reject_changed_byte(image, address, label, |image| {
                    let scan = reference_scan::ReferenceScan::new(image);
                    privacy_science_locators::locate_scanned(&scan).map(|_| ())
                })?;
            }
        }
        return Ok(());
    }
    if mode == "metrics-discard" {
        let scan = reference_scan::ReferenceScan::new(image);
        println!("{:#x?}", privacy_metrics_locators::locate_scanned(&scan)?);
        return Ok(());
    }
    let unused_query = String::new();
    let query = args
        .get(3)
        .or_else(|| (mode == "--actions").then_some(&unused_query))
        .ok_or("query")?;
    if mode == "workspace-owner" {
        let scan = reference_scan::ReferenceScan::new(image);
        println!("{:#x?}", workspace_route_locators::owner_scanned(&scan)?);
        return Ok(());
    }
    if mode == "workspace-route" {
        let scan = reference_scan::ReferenceScan::new(image);
        println!("{:#x?}", workspace_route_locators::locate_scanned(&scan)?);
        return Ok(());
    }
    if mode == "composer-retained" {
        let actions = message_action_locators::locate(image)?;
        let operations =
            message_operation_locators::locate(image, &actions.actions, &actions.store)?;
        let scan = reference_scan::ReferenceScan::new(image);
        let mounted = composer_lifecycle_locators::locate_mounted_render(
            &scan,
            operations.raw_edit.editor_type,
        )?;
        let frame = composer_lifecycle_locators::locate_draw_frame(&scan)?;
        println!(
            "{:#x?}",
            composer_lifecycle_locators::retained::locate(
                &scan,
                mounted,
                frame,
                actions.downgrade,
                actions.weak_drop
            )?
        );
        return Ok(());
    }
    if mode == "composer-lifecycle" {
        let frame_scan = reference_scan::ReferenceScan::new(image);
        println!(
            "{:#x?}",
            composer_lifecycle_locators::locate_draw_frame(&frame_scan)?
        );
        let commands = command_locators::locate_scanned(&frame_scan)?;
        let gpui = phoenix_sigs::desktop::gpui(&frame_scan)?;
        let layout = phoenix_sigs::desktop::gpui_layouts(&frame_scan, &gpui)?;
        let row = composer_ui_locators::locate(&frame_scan, &commands.composer, &gpui, &layout)?;
        let placement = composer_ui_locators::locate_placement(&frame_scan, &row)?;
        println!(
            "disabled: {:#x?}",
            composer_ui_locators::disabled::locate(&frame_scan, &row)?
        );
        println!(
            "primary pane offset: {:#x}",
            composer_lifecycle_locators::locate_primary_pane(
                &frame_scan,
                placement.owner_constructor,
                placement.secondary_presence - placement.panes_field
            )?
        );
        drop(frame_scan);
        let actions = message_action_locators::locate(image)?;
        let operations =
            message_operation_locators::locate(image, &actions.actions, &actions.store)?;
        let scan = reference_scan::ReferenceScan::new(image);
        println!(
            "{:#x?}",
            composer_lifecycle_locators::locate_mounted_render(
                &scan,
                operations.raw_edit.editor_type
            )?
        );
        let lifecycle = composer_lifecycle_locators::locate(
            &scan,
            &actions,
            &composer_lifecycle_locators::EditorSubscription {
                factory: operations.raw_edit.factory,
                subscribe: operations.raw_edit.subscribe,
                editor_type: operations.raw_edit.editor_type,
                editor_drop: operations.raw_edit.editor_drop,
            },
        )?;
        let domains = composer_lifecycle_locators::domains::locate(
            &scan,
            &lifecycle,
            &composer_lifecycle_locators::EditorSubscription {
                factory: operations.raw_edit.factory,
                subscribe: operations.raw_edit.subscribe,
                editor_type: operations.raw_edit.editor_type,
                editor_drop: operations.raw_edit.editor_drop,
            },
            actions.update,
        )?;
        println!(
            "search: {:#x?}",
            composer_lifecycle_locators::search::locate(
                &scan,
                &lifecycle,
                domains.native_fields[1]
            )?
        );
        println!(
            "{:#x?}",
            composer_lifecycle_locators::domains::locate(
                &scan,
                &lifecycle,
                &composer_lifecycle_locators::EditorSubscription {
                    factory: operations.raw_edit.factory,
                    subscribe: operations.raw_edit.subscribe,
                    editor_type: operations.raw_edit.editor_type,
                    editor_drop: operations.raw_edit.editor_drop
                },
                actions.update
            )?
        );
        println!("{lifecycle:#x?}");
        return Ok(());
    }
    if mode == "composer" {
        let scan = reference_scan::ReferenceScan::new(image);
        let commands = command_locators::locate_scanned(&scan)?;
        println!(
            "{:#x?}",
            composer_locators::locate(&scan, &commands.composer)?
        );
        return Ok(());
    }
    if mode == "send-to" {
        let scan = reference_scan::ReferenceScan::new(image);
        println!("{:#x?}", send_to_locators::locate(&scan)?);
        return Ok(());
    }
    if mode == "same-data-refs" {
        let at =
            usize::from_str_radix(query.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
        let value = image.read(at, 16).ok_or("data bytes")?;
        let addresses = image
            .find_bytes(value)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        if let (Some(&first), Some(&last)) = (addresses.first(), addresses.last()) {
            for (field, target) in image
                .rip_refs(first..last + 1)
                .into_iter()
                .filter(|(_, target)| addresses.contains(target))
            {
                println!(
                    "data={target:#x} field={field:#x} function={:x?}",
                    image.function_bounds(field)
                );
            }
        }
        return Ok(());
    }
    if mode == "file-lines" {
        let mut locations = std::collections::BTreeMap::new();
        for end in image.find_bytes(query.as_bytes()) {
            let before = end.saturating_sub(180);
            let Some(prefix) = image.read(before, end - before) else {
                continue;
            };
            let Some(start) = prefix.windows(9).rposition(|s| s == b"external/") else {
                continue;
            };
            let path = before + start;
            let length = end + query.len() - path;
            for at in image.find_bytes(&path.to_le_bytes()) {
                if image.read_usize(at + 8) == Some(length)
                    && let (Some(line), Some(column)) =
                        (image.read_u32(at + 16), image.read_u32(at + 20))
                    && line < 100_000
                    && column < 100_000
                {
                    locations.insert(at, (line, column));
                }
            }
        }
        if let (Some((&first, _)), Some((&last, _))) =
            (locations.first_key_value(), locations.last_key_value())
        {
            for (field, target) in image.rip_refs(first..last + 1) {
                if let Some((line, column)) = locations.get(&target)
                    && let Some((function, _)) = image.function_bounds(field)
                {
                    println!(
                        "line={line}:{column} fn={function:#x} at={field:#x} location={target:#x}"
                    );
                }
            }
        }
        return Ok(());
    }
    if mode == "disp8-stores" {
        let value =
            u8::from_str_radix(query.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
        let mut bounds = std::collections::BTreeSet::new();
        for opcode in [0x88u8, 0xc6] {
            for (text, sib) in [
                (format!("{opcode:02X} ?? {value:02X}"), false),
                (format!("{opcode:02X} ?? ?? {value:02X}"), true),
            ] {
                let pattern = phoenix_hook::pattern::Pattern::new(Box::leak(text.into_boxed_str()));
                for at in image.scan(pattern) {
                    if image
                        .read(at + 1, 1)
                        .is_some_and(|b| b[0] & 0xc0 == 0x40 && (b[0] & 7 == 4) == sib)
                        && let Some(range) = image.function_bounds(at)
                    {
                        bounds.insert(range);
                    }
                }
            }
        }
        for (a, b) in bounds {
            let lines = x86::disasm(image.read(a, b - a).unwrap(), a, usize::MAX);
            if args.get(4).is_some_and(|s| s == "failed-state") {
                for (i, l) in lines.iter().enumerate().filter(|(_, l)| {
                    l.text.starts_with("mov byte ptr [")
                        && l.text.contains(&format!("+{value:X}h]"))
                        && l.text.ends_with(",2")
                }) {
                    println!("function {a:#x}");
                    for line in &lines[i.saturating_sub(10)..lines.len().min(i + 8)] {
                        println!("{:#x} {}", line.addr, line.text);
                    }
                    let _ = l;
                }
                continue;
            }
            if args
                .get(4)
                .is_some_and(|needle| !lines.iter().any(|l| l.text.contains(needle)))
            {
                continue;
            }
            let suffix = if value < 10 {
                format!("+{value}]")
            } else {
                format!("+{value:X}h]")
            };
            for l in lines.iter().filter(|l| {
                l.text.starts_with("mov ")
                    && l.text
                        .split(',')
                        .next()
                        .is_some_and(|s| s.contains(&suffix))
            }) {
                println!("fn={a:#x} at={:#x} {}", l.addr, l.text);
            }
        }
        return Ok(());
    }
    if mode == "string-context" {
        let minimum = args
            .get(4)
            .and_then(|s| usize::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let limit = args
            .get(5)
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(150);
        for at in image
            .find_bytes(query.as_bytes())
            .into_iter()
            .filter(|&at| at >= minimum)
            .take(limit)
        {
            if let Some(bytes) = image.read(at.saturating_sub(40), 180) {
                let text = bytes
                    .iter()
                    .map(|&b| {
                        if b.is_ascii_graphic() || b == b' ' {
                            b as char
                        } else {
                            '.'
                        }
                    })
                    .collect::<String>();
                println!("{at:#x} {text}");
            }
        }
        return Ok(());
    }
    if mode == "offset-users" {
        let value =
            u32::from_str_radix(query.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
        let pattern = value
            .to_le_bytes()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let pattern = phoenix_hook::pattern::Pattern::new(Box::leak(pattern.into_boxed_str()));
        let bounds = image
            .scan(pattern)
            .into_iter()
            .filter_map(|a| image.function_bounds(a))
            .collect::<std::collections::BTreeSet<_>>();
        for (a, b) in bounds {
            let lines = x86::disasm(image.read(a, b - a).unwrap(), a, usize::MAX);
            if args.get(4).is_some_and(|s| s == "failed-state") {
                for (i, _) in lines.iter().enumerate().filter(|(_, l)| {
                    l.text.starts_with("mov byte ptr [")
                        && l.text.contains(&format!("+{value:X}h]"))
                        && l.text.ends_with(",2")
                }) {
                    println!("function {a:#x}");
                    for line in &lines[i.saturating_sub(10)..lines.len().min(i + 8)] {
                        println!("{:#x} {}", line.addr, line.text);
                    }
                }
                continue;
            }
            if args.get(4).is_some_and(|s| s == "status-stores") {
                let hits = lines
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| {
                        l.text.starts_with("mov byte ptr [")
                            && (l.text.ends_with("+8],0")
                                || l.text.ends_with("+8],1")
                                || l.text.ends_with("+8],2"))
                    })
                    .collect::<Vec<_>>();
                if !hits.is_empty() {
                    println!("function {a:#x}");
                    for (i, _) in hits {
                        for l in &lines[i.saturating_sub(8)..lines.len().min(i + 5)] {
                            println!("{:#x} {}", l.addr, l.text);
                        }
                    }
                }
                continue;
            }
            for l in lines.iter().filter(|l| {
                l.text.contains(&format!("+{value:X}h]"))
                    || l.text.contains(&format!("+0{value:X}h]"))
            }) {
                println!("fn={a:#x} at={:#x} {}", l.addr, l.text);
            }
        }
        return Ok(());
    }
    if mode == "jump-table" {
        let address =
            usize::from_str_radix(query.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
        let data = image.read(address, 128).ok_or("jump table unmapped")?;
        for (index, word) in data.chunks_exact(4).enumerate() {
            let relative = i32::from_le_bytes(word.try_into().unwrap());
            println!(
                "{index}: {:#x}",
                address.wrapping_add_signed(relative as isize)
            );
        }
        return Ok(());
    }
    if mode == "message-json" {
        let s = phoenix_sigs::desktop::message_json(image)?;
        println!("to_value={:#x} drop={:#x}", s.to_value, s.drop_value);
        let (a, b) = image
            .function_bounds(s.to_value)
            .ok_or("serializer bounds")?;
        let lines = x86::disasm(image.read(a, b - a).unwrap(), a, usize::MAX);
        for (i, l) in lines.iter().enumerate() {
            let Some(t) = l.target.filter(|_| l.text.starts_with("lea ")) else {
                continue;
            };
            let Some(bytes) = image.read(t, 16) else {
                continue;
            };
            if [
                b"state".as_slice(),
                b"pinned",
                b"tts",
                b"flags",
                b"author",
                b"type",
                b"mention_everyone",
                b"id",
                b"content",
            ]
            .iter()
            .any(|s| bytes.starts_with(s))
            {
                println!("field {}", String::from_utf8_lossy(bytes));
                for p in &lines[i.saturating_sub(6)..lines.len().min(i + 14)] {
                    println!("{:#x} {}", p.addr, p.text)
                }
            }
        }
        return Ok(());
    }
    if mode == "message-operations" {
        let actions = message_action_locators::locate(image)?;
        println!(
            "{:#x?}",
            message_operation_locators::locate(image, &actions.actions, &actions.store)?
        );
        return Ok(());
    }
    if mode == "message-actions" || mode == "--actions" {
        let s = message_action_locators::locate(image)?;
        println!(
            "reply={:#x} edit={:#x} delete={:#x}",
            s.reply, s.edit, s.delete
        );
        println!(
            "direct reply={:#x} edit={:#x} delete={:#x}",
            s.actions.reply, s.actions.edit, s.actions.delete
        );
        println!("roles={:?} policy={:?}", s.roles, s.policy);
        println!("store={:#x?}", s.store);
        println!("ordinary_reply={:#x?}", s.ordinary_reply);
        let scalar_channels = composer_channel_locators::locate(
            image,
            &s,
            &message_action_locators::SourcePolicy::locate(image, &s.policy)?,
        );
        println!(
            "canonical_guild_channels={:#x?}",
            composer_channel_locators::canonical::locate(
                &reference_scan::ReferenceScan::legacy(image),
                &s,
                scalar_channels.as_ref()
            )
        );
        println!(
            "ordered_channels={:#x?}",
            composer_channel_locators::locate(
                image,
                &s,
                &message_action_locators::SourcePolicy::locate(image, &s.policy)?
            )
        );
        println!(
            "source_policy={:#x?}",
            message_action_locators::SourcePolicy::locate(image, &s.policy)?
        );
        return Ok(());
    }
    if mode == "message-state" {
        let a = message_action_locators::locate(image)?;
        println!(
            "{:#x?}",
            message_state_locators::locate(image, a.policy.flags, a.store.fresh)?
        );
        return Ok(());
    }
    if mode == "click-lists" {
        let g = phoenix_sigs::desktop::gpui(image)?;
        let d = phoenix_sigs::desktop::gpui_layouts(image, &g)?.div;
        let f = focus_locators::locate(
            image,
            phoenix_sigs::desktop::settings_layer(image)?,
            g.div_into_any,
            d.size,
        )?;
        for r in x86::code_refs(
            image,
            f.interactivity_accessor..f.interactivity_accessor + 1,
        ) {
            let Some((a, b)) = image.function_bounds(r.function) else {
                continue;
            };
            let lines = x86::disasm(image.read(a, b - a).unwrap(), a, usize::MAX);
            let at = lines.iter().position(|l| l.addr == r.line.addr).unwrap();
            let slice = &lines[at..lines.len().min(at + 90)];
            if slice.iter().any(|l| l.text.starts_with("lea r14,["))
                && slice.iter().any(|l| l.text.contains("+2E8h]"))
            {
                println!("function {a:#x}");
                for l in slice {
                    println!("{:#x} {}", l.addr, l.text)
                }
                break;
            }
        }
        return Ok(());
    }
    if mode == "focus-search" {
        let mut candidates = std::collections::BTreeSet::new();
        for at in image.scan(phoenix_hook::pattern::Pattern::new("80 ?? ?? ?? ?? ?? ??")) {
            let b = image.read(at + 2, 4).unwrap();
            let offset = u32::from_le_bytes(b.try_into().unwrap());
            if (0x3880..0x38e8).contains(&offset) {
                if let Some((a, b)) = image.function_bounds(at) {
                    if b - a < 0x800 {
                        candidates.insert((a, b));
                    }
                }
            }
        }
        for (a, b) in candidates {
            println!("function {a:#x}..{b:#x}");
            for line in x86::disasm(image.read(a, b - a).unwrap(), a, usize::MAX)
                .iter()
                .take(35)
            {
                println!("{:#x} {}", line.addr, line.text);
            }
        }
        return Ok(());
    }
    if mode == "message-events" {
        let s = message_event_locators::locate(image)?;
        println!(
            "row={:#x} id={:#x} context_arg5_offset={:#x} clone={:#x} drop={:#x}",
            s.row, s.message_id, s.context_offset, s.clone_context, s.drop_context
        );
        return Ok(());
    }
    if mode == "pattern" {
        let pattern =
            phoenix_hook::pattern::Pattern::new(Box::leak(query.clone().into_boxed_str()));
        for at in image.scan(pattern) {
            println!("at={at:#x} function={:x?}", image.function_bounds(at));
        }
        return Ok(());
    }
    if mode == "str" {
        for address in image.find_bytes(query.as_bytes()) {
            println!("anchor {address:#x}");
            for r in x86::code_refs(image, address..address + query.len()) {
                println!("fn={:#x} at={:#x} {}", r.function, r.line.addr, r.line.text);
            }
        }
        return Ok(());
    }
    if mode == "clicksetters" {
        let g = phoenix_sigs::desktop::gpui(image)?;
        let l = phoenix_sigs::desktop::gpui_layouts(image, &g)?;
        let m = phoenix_sigs::desktop::modal(image, g.div_into_any, &l.div)?;
        println!(
            "explicit_width={:#x}",
            modal_options::width(image, m.modal_new, m.layout.scale, m.layout.size)?
        );
        for r in x86::code_refs(image, m.dismiss.listener_push..m.dismiss.listener_push + 1) {
            let Some((a, b)) = image.function_bounds(r.function) else {
                continue;
            };
            let lines = x86::disasm(image.read(a, b - a).unwrap(), a, usize::MAX);
            let Some(at) = lines.iter().position(|line| line.addr == r.line.addr) else {
                continue;
            };
            let context = &lines[at.saturating_sub(60)..=at];
            if !context
                .iter()
                .any(|line| line.text.starts_with("mov qword ptr [rax+8],1"))
            {
                continue;
            }
            println!("fn={a:#x}");
            for line in context {
                println!("{:#x} {}", line.addr, line.text);
            }
        }
        return Ok(());
    }
    if mode == "listeners" {
        let g = phoenix_sigs::desktop::gpui(image)?;
        let l = phoenix_sigs::desktop::gpui_layouts(image, &g)?;
        let m = phoenix_sigs::desktop::modal(image, g.div_into_any, &l.div)?;
        let mut offsets = std::collections::BTreeMap::<String, Vec<(usize, usize)>>::new();
        for r in x86::code_refs(image, m.dismiss.listener_push..m.dismiss.listener_push + 1) {
            let Some((a, b)) = image.function_bounds(r.function) else {
                continue;
            };
            if b - a > 0x150 {
                continue;
            }
            let lines = x86::disasm(image.read(a, b - a).unwrap(), a, usize::MAX);
            let Some(add) = lines.iter().rev().find(|line| {
                line.text.starts_with("add ")
                    && !line.text.starts_with("add rsp,")
                    && line.text.ends_with("h")
            }) else {
                continue;
            };
            let table = lines
                .iter()
                .rev()
                .find(|line| line.text.starts_with("lea r8,["))
                .and_then(|l| l.target)
                .unwrap_or(0);
            offsets
                .entry(add.text.clone())
                .or_default()
                .push((a, table));
        }
        for (key, values) in offsets {
            println!(
                "{key} count={} sample={:x?}",
                values.len(),
                &values[..values.len().min(3)]
            );
        }
        return Ok(());
    }
    if mode == "focus" || mode == "focus-binding" {
        let scan = reference_scan::ReferenceScan::new(image);
        let g = phoenix_sigs::desktop::gpui(&scan)?;
        let l = phoenix_sigs::desktop::gpui_layouts(&scan, &g)?;
        let f = focus_locators::locate_scanned(
            &scan,
            phoenix_sigs::desktop::settings_layer(&scan)?,
            g.div_into_any,
            l.div.size,
        )?;
        if mode == "focus-binding" {
            if let Some(official) = &f.official_escape {
                println!("{:#x?}", official.keys);
            } else {
                println!(
                    "{:#x?}",
                    focus_binding_locators::locate(image, f.cancel_id)?
                );
            }
            return Ok(());
        }
        let m = phoenix_sigs::desktop::modal(image, g.div_into_any, &l.div)?;
        println!(
            "element_id={:x?}",
            input_locators::element_id(
                image,
                m.div_id,
                f.interactivity_accessor,
                l.div.size,
                l.div.interactivity_size
            )?
        );
        println!("{f:x?}");
        println!(
            "default_prevented={:#x}",
            input_locators::default_prevented(&scan, m.dismiss.propagate_event)?
        );
        println!(
            "click={:x?}",
            input_locators::clicks_scanned(
                &scan,
                f.interactivity_accessor,
                l.div.interactivity_size,
                input_locators::mouse_scanned(&scan)?
            )?
        );
        return Ok(());
    }
    if mode == "fieldmeta" {
        let f = phoenix_sigs::desktop::text_fields(image)?;
        println!(
            "new={:#x} multiline={:#x}",
            f.cx_new_single, f.cx_new_multiline
        );
        println!(
            "layout={:#x?} string_from={:#x?} shared_setter={} placeholder={:#x?}",
            f.layout, f.shared_string_from, f.set_shared_string, f.placeholder_builder
        );
        if args.iter().any(|arg| arg == "--negative") {
            let builder = f
                .placeholder_builder
                .ok_or("native placeholder builder required for this refusal")?;
            let (start, end) = image
                .function_bounds(builder)
                .ok_or("placeholder builder bounds")?;
            let code = image
                .read(start, end - start)
                .ok_or("placeholder builder bytes")?;
            let pattern =
                phoenix_hook::pattern::Pattern::new("B9 E8 00 00 00 48 89 DF F3 A4 48 89 D8");
            let hits = pattern.find_in(code);
            if hits.len() != 1 {
                return Err("placeholder size witness changed".into());
            }
            reject_changed_byte(
                image,
                start + hits[0] + 1,
                "FieldState consuming move extent",
                |changed| phoenix_sigs::desktop::text_fields(changed).map(|_| ()),
            )?;
        }
        if args.iter().any(|arg| arg == "--emitter") {
            println!(
                "change_emitter={:#x}",
                field_events::locate(image, f.text_get)?
            );
        }
        return Ok(());
    }
    if mode == "modalmeta" {
        let g = phoenix_sigs::desktop::gpui(image)?;
        let l = phoenix_sigs::desktop::gpui_layouts(image, &g)?;
        let m = phoenix_sigs::desktop::modal(image, g.div_into_any, &l.div)?;
        println!(
            "new={:#x} into={:#x} scale={:#x} close={:#x} id={:#x}",
            m.modal_new, m.modal_into_any, m.layout.scale, m.layout.on_close, m.div_id
        );
        return Ok(());
    }
    if mode == "settings" {
        println!("{:#x}", phoenix_sigs::desktop::settings_layer(image)?);
        return Ok(());
    }
    if mode == "layout" {
        println!("{:x?}", input_locators::mouse(image)?);
        return Ok(());
    }
    if mode == "mousewrappers" {
        let g = phoenix_sigs::desktop::gpui(image)?;
        let l = phoenix_sigs::desktop::gpui_layouts(image, &g)?;
        let m = phoenix_sigs::desktop::modal(image, g.div_into_any, &l.div)?;
        let mut seen = std::collections::HashSet::new();
        for r in x86::code_refs(image, m.dismiss.listener_push..m.dismiss.listener_push + 1) {
            let Some((start, end)) = image.function_bounds(r.function) else {
                continue;
            };
            let lines = x86::disasm(image.read(start, end - start).unwrap(), start, usize::MAX);
            if !lines.iter().any(|line| {
                line.text.starts_with("add ")
                    && line
                        .text
                        .ends_with(&format!(",{:X}h", m.dismiss.mouse_down_listeners))
            }) {
                continue;
            }
            for line in lines
                .iter()
                .filter(|line| line.text.starts_with("lea r8,["))
            {
                let Some(table) = line.target else {
                    continue;
                };
                let Some(call) = image.read_usize(table + 0x28) else {
                    continue;
                };
                if !image.is_code(call) || !seen.insert(call) {
                    continue;
                }
                println!("setter={start:#x} table={table:#x} call={call:#x}");
                let Some((a, b)) = image.function_bounds(call) else {
                    continue;
                };
                for line in x86::disasm(image.read(a, b - a).unwrap(), a, 25) {
                    println!("{:#x} {}", line.addr, line.text);
                }
            }
        }
        return Ok(());
    }
    if mode == "surface" {
        let g = phoenix_sigs::desktop::gpui(image)?;
        let l = phoenix_sigs::desktop::gpui_layouts(image, &g)?;
        let m = phoenix_sigs::desktop::modal(image, g.div_into_any, &l.div)?;
        println!(
            "push={:#x} hovered={:#x} down_list={:#x} propagate={:#x} interactivity={:#x}",
            m.dismiss.listener_push,
            m.dismiss.hitbox_is_hovered,
            m.dismiss.mouse_down_listeners,
            m.dismiss.propagate_event,
            l.div.interactivity
        );
        for r in x86::code_refs(image, m.dismiss.listener_push..m.dismiss.listener_push + 1) {
            println!("fn={:#x} at={:#x} {}", r.function, r.line.addr, r.line.text);
        }
        return Ok(());
    }
    let address =
        usize::from_str_radix(query.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
    if mode == "data-refs" {
        for at in image.find_bytes(&address.to_le_bytes()) {
            println!("reference={at:#x}");
            for index in 0..8 {
                let slot = at.saturating_sub(16) + index * 8;
                println!("{slot:#x} {:#x?}", image.read_usize(slot));
            }
        }
        return Ok(());
    }
    if mode == "range" {
        let length =
            usize::from_str_radix(args.get(4).ok_or("length")?.trim_start_matches("0x"), 16)
                .map_err(|e| e.to_string())?;
        for line in x86::disasm(
            image.read(address, length).ok_or("range unmapped")?,
            address,
            usize::MAX,
        ) {
            println!("{:#x} {}", line.addr, line.text);
        }
        return Ok(());
    }
    if mode == "bytes" {
        println!(
            "{}",
            String::from_utf8_lossy(image.read(address, 256).ok_or("static bytes unmapped")?)
        );
        return Ok(());
    }
    if mode == "near" {
        for r in x86::code_refs(image, address.saturating_sub(512)..address + 8) {
            println!(
                "target={:#x?} fn={:#x} at={:#x} {}",
                r.line.target, r.function, r.line.addr, r.line.text
            );
        }
        return Ok(());
    }
    if mode == "refs" {
        for r in x86::code_refs(image, address..address + 1) {
            println!("fn={:#x} at={:#x} {}", r.function, r.line.addr, r.line.text);
        }
        return Ok(());
    }
    if mode == "ptr" {
        for i in 0..16 {
            let at = address + i * 8;
            println!("{at:#x} {:#x?}", image.read_usize(at));
        }
        return Ok(());
    }
    let (start, end) = image
        .function_bounds(address)
        .unwrap_or((address, address + 0x500));
    let code = image.read(start, end - start).ok_or("read")?;
    println!("function {start:#x}..{end:#x}");
    if mode == "debug" {
        for f in x86::debug_fields(Abi::of(image), code, start) {
            let name = image
                .read(f.name, f.name_len)
                .and_then(|b| str::from_utf8(b).ok())
                .unwrap_or("?");
            println!("{name} +{:#x} vtable={:#x?}", f.offset, f.vtable);
        }
        return Ok(());
    }
    for line in x86::disasm(code, start, usize::MAX) {
        println!("{:#x} {}", line.addr, line.text);
    }
    Ok(())
}
#[allow(dead_code)]
#[path = "../../desktop/src/command_locators.rs"]
mod command_locators;
#[path = "../../desktop/src/composer_locators.rs"]
mod composer_locators;

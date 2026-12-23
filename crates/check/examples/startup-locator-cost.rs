//! Time real offline locators without installing hooks or opening a client.
#[path = "../../desktop/src/always_expand_roles_locators.rs"]
#[allow(dead_code)]
mod always_expand_roles_locators;
#[path = "../../desktop/src/focus_binding_locators.rs"]
mod focus_binding_locators;
#[path = "../../desktop/src/focus_locators.rs"]
mod focus_locators;
#[path = "../../desktop/src/focus_keymap_official.rs"]
mod focus_keymap_official;
#[path = "../../desktop/src/focus_escape_locators.rs"]
mod focus_escape_locators;
#[path = "../../desktop/src/input_locators.rs"]
mod input_locators;
#[path = "../../desktop/src/native_layout_read.rs"]
mod native_layout_read;
#[path = "../../desktop/src/input_mouse_current.rs"]
mod input_mouse_current;
#[path = "../../desktop/src/message_action_locators.rs"]
#[allow(dead_code)]
mod message_action_locators;
#[path = "../../desktop/src/message_event_legacy_locators.rs"]
#[allow(dead_code)]
mod message_event_locators;
#[path = "../../desktop/src/modal_options.rs"]
mod modal_options;
#[path = "../../desktop/src/no_f1_locators.rs"]
#[allow(dead_code)]
mod no_f1_locators;
#[allow(dead_code)]
#[path = "../../desktop/src/reference_scan.rs"]
mod reference_scan;
#[path = "../../desktop/src/register_flow.rs"]
mod register_flow;
#[path = "../../desktop/src/sidebar_locators.rs"]
#[allow(dead_code)]
mod sidebar_locators;
#[path = "../../desktop/src/typing_motion_locators.rs"]
#[allow(dead_code)]
mod typing_motion_locators;

use std::time::Instant;

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let path = args.first().ok_or("expected public Discord.exe path")?;
    let iterations = args
        .iter()
        .find_map(|arg| arg.strip_prefix("--iterations="))
        .map_or(Ok(1), |raw| raw.parse::<usize>().map_err(|e| e.to_string()))?;
    if !(1..=5).contains(&iterations) {
        return Err("iterations must be in 1..=5".into());
    }
    let started = Instant::now();
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let read = started.elapsed();
    let started = Instant::now();
    let binary = phoenix_sigs::file::BinaryFile::parse(path, &bytes).map_err(|e| e.to_string())?;
    let parse = started.elapsed();
    let image = binary.image();
    let executable: usize = image
        .segments
        .iter()
        .filter(|s| s.executable)
        .map(|s| s.bytes.len())
        .sum();
    let readable: usize = image.segments.iter().map(|s| s.bytes.len()).sum();
    println!(
        "file_read_ms={:.3} parse_ms={:.3} executable_bytes={executable} readable_bytes={readable}",
        read.as_secs_f64() * 1e3,
        parse.as_secs_f64() * 1e3
    );
    if args.iter().any(|arg| arg == "--modal") {
        let g = phoenix_sigs::desktop::gpui(image)?;
        let l = phoenix_sigs::desktop::gpui_layouts(image, &g)?;
        let started = Instant::now();
        let m = phoenix_sigs::desktop::modal(image, g.div_into_any, &l.div)?;
        let settings = phoenix_sigs::desktop::settings_layer(image)?;
        let scan = if args.iter().any(|a| a == "--legacy") {
            reference_scan::ReferenceScan::legacy(image)
        } else {
            reference_scan::ReferenceScan::new(image)
        };
        let width =
            modal_options::width_scanned(&scan, m.modal_new, m.layout.scale, m.layout.size)?;
        let f = focus_locators::locate_scanned(&scan, settings, g.div_into_any, l.div.size)?;
        let b = focus_binding_locators::locate_scanned(&scan, f.cancel_id)?;
        let mouse = input_locators::mouse_scanned(&scan)?;
        let click = input_locators::clicks_scanned(
            &scan,
            f.interactivity_accessor,
            l.div.interactivity_size,
            mouse,
        )?;
        let id = input_locators::element_id(
            image,
            m.div_id,
            f.interactivity_accessor,
            l.div.size,
            l.div.interactivity_size,
        )?;
        let prevented = input_locators::default_prevented(&scan, m.dismiss.propagate_event)?;
        println!("index={:?}", scan.stats());
        drop(scan);
        println!("modal_ms={:.3}", started.elapsed().as_secs_f64() * 1e3);
        println!(
            "modal={:?}\nlayout={:?} dismiss={:?}\nwidth={width:x} settings={settings:x}\nfocus={f:?}\nbinding={b:?}\nmouse={mouse:?}\nclick={click:?}\nid={id:?}\nprevented={prevented:x}",
            [
                m.overlay_render,
                m.vec_push_any,
                m.modal_new,
                m.modal_into_any,
                m.modal_child_div,
                m.modal_footer_button,
                m.div_id,
                m.window_validation_offset
            ],
            m.layout,
            m.dismiss
        );
        return Ok(());
    }
    if args.iter().any(|arg| arg == "--actions-shared") {
        let scan = if args.iter().any(|arg| arg == "--legacy") {
            reference_scan::ReferenceScan::legacy(image)
        } else {
            reference_scan::ReferenceScan::new(image)
        };
        let started = Instant::now();
        let actions = message_action_locators::locate_scanned(&scan)?;
        let policy = message_action_locators::SourcePolicy::locate_scanned(&scan, &actions.policy)?;
        println!(
            "actions_ms={:.3} index={:?}",
            started.elapsed().as_secs_f64() * 1e3,
            scan.stats()
        );
        println!("BEGIN_ACTIONS\n{actions:#x?}\n{policy:#x?}\nEND_ACTIONS");
        return Ok(());
    }
    if args
        .iter()
        .any(|arg| arg == "--roles-shared" || arg == "--shared-ports")
    {
        let scan = reference_scan::ReferenceScan::new(image);
        let started = Instant::now();
        let roles = always_expand_roles_locators::locate_scanned(&scan)?;
        println!(
            "roles_shared_ms={:.3} index={:?}\nBEGIN_ROLES\n{roles:#x?}\nEND_ROLES",
            started.elapsed().as_secs_f64() * 1e3,
            scan.stats()
        );
        if args.iter().any(|arg| arg == "--shared-ports") {
            let started = Instant::now();
            let typing = typing_motion_locators::locate_scanned(&scan)?;
            println!(
                "typing_shared_ms={:.3}\nBEGIN_TYPING\n{typing:#x?}\nEND_TYPING",
                started.elapsed().as_secs_f64() * 1e3
            );
            let started = Instant::now();
            let sidebar = sidebar_locators::locate_scanned(&scan)?;
            let icons = sidebar_locators::icons_scanned(&scan)?;
            println!(
                "sidebar_shared_ms={:.3}\nBEGIN_SIDEBAR\n{sidebar:#x?}\nEND_SIDEBAR\nicons={icons:?}",
                started.elapsed().as_secs_f64() * 1e3
            );
        }
        return Ok(());
    }
    for iteration in 0..iterations {
        let started = Instant::now();
        let help = no_f1_locators::locate(image)?;
        println!(
            "iteration={iteration} locator=NoF1 elapsed_ms={:.3}",
            started.elapsed().as_secs_f64() * 1e3
        );
        let started = Instant::now();
        let _roles = always_expand_roles_locators::locate(image)?;
        println!(
            "iteration={iteration} locator=AlwaysExpandRoles elapsed_ms={:.3}",
            started.elapsed().as_secs_f64() * 1e3
        );
        if args.iter().any(|arg| arg == "--typing") {
            let started = Instant::now();
            let _typing = typing_motion_locators::locate(image)?;
            println!(
                "iteration={iteration} locator=NoTypingAnimation elapsed_ms={:.3}",
                started.elapsed().as_secs_f64() * 1e3
            );
        }
        if args.iter().any(|arg| arg == "--primitives") {
            let started = Instant::now();
            let refs = image.rip_refs(help.getter..help.getter + 1);
            println!(
                "iteration={iteration} primitive=rip_refs elapsed_ms={:.3} candidate_count={}",
                started.elapsed().as_secs_f64() * 1e3,
                refs.len()
            );
            let started = Instant::now();
            let names = image.find_bytes(b"TOGGLE_HELP");
            println!(
                "iteration={iteration} primitive=find_bytes elapsed_ms={:.3} candidate_count={}",
                started.elapsed().as_secs_f64() * 1e3,
                names.len()
            );
        }
    }
    Ok(())
}

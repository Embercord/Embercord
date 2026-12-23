//! Embercord-specific locators. Refuse changed call/return shapes instead of guessing an ABI.

use phoenix_hook::{image::Image, pattern::Pattern, x86::call_target};

pub fn settings_label_call(image: &Image<'_>) -> Result<usize, String> {
    let label = phoenix_sigs::desktop::settings_label_parts(image)?;
    let mut candidates = Vec::new();
    for (field, _) in image.rip_refs(label.name..label.name + 1) {
        let Some(site) = field.checked_sub(3) else {
            continue;
        };
        if image.read(site, 3) != Some(&[0x48, 0x8d, 0x05]) {
            continue;
        }
        let Some((start, end)) = image.function_bounds(site) else {
            continue;
        };
        if Pattern::new("56 48 83 EC ?? 48 89 CE 0F B6 C2")
            .find_in(image.read(start, 11).unwrap_or_default())
            != [0]
        {
            continue;
        }
        let Some(tail) = end.checked_sub(17) else {
            continue;
        };
        if image.read(tail, 17).is_some_and(|bytes| {
            Pattern::new("48 89 F1 E8 ?? ?? ?? ?? 48 89 F0 48 83 C4 ?? 5E C3").find_in(bytes) == [0]
        }) {
            let call = tail + 3;
            if let Some((_, target)) = image
                .read(call, 5)
                .and_then(|code| call_target(image, code, call))
            {
                let Some((_, target_end)) = image.function_bounds(target) else {
                    continue;
                };
                // The translation callee returns the 24-byte native SharedString through its sret.
                let from = target_end.saturating_sub(96).max(target);
                if image.read(from, target_end - from).is_some_and(|code| {
                    Pattern::new("48 89 46 10 ?? ?? ?? ?? ?? ?? ?? 0F 11 06")
                        .find_in(code)
                        .len()
                        == 1
                }) {
                    candidates.push(call);
                }
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    match candidates.as_slice() {
        [site] => Ok(*site),
        _ => Err(format!(
            "settings label ABI did not validate ({} candidates)",
            candidates.len()
        )),
    }
}

/// The settings panel title's label call, separate from the sidebar's item-label construction.
pub fn settings_title_call(image: &Image<'_>, page_offset: usize) -> Result<usize, String> {
    let translation = settings_label_call(image)?;
    let getter = image
        .function_bounds(translation)
        .ok_or("settings label getter is unmapped")?
        .0;
    let mut found = Vec::new();
    for reference in phoenix_hook::x86::code_refs(image, getter..getter + 1) {
        let Some((start, end)) = image.function_bounds(reference.function) else {
            continue;
        };
        if !(0x180..=0x380).contains(&(end - start)) {
            continue;
        }
        let Some(code) = image.read(start, end - start) else {
            continue;
        };
        let lines = phoenix_hook::x86::disasm(code, start, usize::MAX);
        if !lines
            .iter()
            .any(|line| line.text == format!("mov r15b,[rdx+{page_offset:X}h]"))
            || !lines.iter().any(|line| line.text == "cmp r15b,9")
            || !lines.iter().any(|line| line.text == "cmp al,0FFh")
        {
            continue;
        }
        let calls: Vec<_> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.text.starts_with("call ") && line.target == Some(getter))
            .collect();
        if let [_, (index, call)] = calls.as_slice()
            && lines
                .get(index.saturating_sub(1))
                .is_some_and(|line| line.text == "mov edx,r15d")
        {
            found.push(call.addr);
        }
    }
    found.sort_unstable();
    found.dedup();
    match found.as_slice() {
        [call] => Ok(*call),
        _ => Err(format!(
            "settings title label has {} validated callers",
            found.len()
        )),
    }
}

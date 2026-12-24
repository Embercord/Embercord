//! Native compact Button controls. Resolve and validate before writing any enum or float option.
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop::{ButtonLayout, Gpui};

#[path = "button_locators/hosted.rs"]
mod hosted;

#[derive(Clone, Copy, Debug)]
pub struct CompactButton {
    pub render: usize,
    pub variant_field: usize,
    pub size_field: usize,
    pub icon_only: u8,
    // Current-file work corroborates IconOnly through native full Button wrappers.
    // Critical variants retain their metadata positions; their current palette/behavior
    // is not independently established by this compact-icon adapter.
    pub critical_secondary: u8,
    pub critical_primary: u8,
    pub disabled: Option<usize>,
    pub extra_small: u8,
    /// Native Option<f32>, with a u32 Some=1 followed by the pixel value.
    pub min_width: usize,
    pub height: usize,
}

/// Optional ordinary-Button icon fields. This validation is separate from compact geometry.
#[derive(Clone, Copy, Debug)]
pub struct ButtonGlyphs {
    pub icon_field: usize,
    /// Match the native Close button's mode byte; its text label remains owned for accessibility.
    pub mode_field: usize,
    pub icon_mode: u8,
    pub settings: u16,
    pub info: u16,
    pub document: Option<u16>,
    pub chevron_right: Option<u16>,
    pub chat: ChatGlyphs,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChatGlyphs {
    pub calendar: Option<u16>,
    pub keyboard: Option<u16>,
    pub controller: Option<u16>,
    pub wrench: Option<u16>,
    /// Optional IconArt size field and the host's own Medium symbol preset.
    pub medium: Option<(usize, u32)>,
}

fn icon_names(image: &Image<'_>) -> Result<([u16; 3], Option<u16>, Option<u16>), String> {
    const FORMATTER: phoenix_hook::pattern::Pattern = phoenix_hook::pattern::Pattern::new(
        "48 89 D0 0F B7 09 C1 E1 03 48 8D 15 ?? ?? ?? ?? 4C 8B 04 11 48 8D 15 ?? ?? ?? ?? 48 8B 14 11 48 89 C1 E9 ?? ?? ?? ??",
    );
    let mut maps = Vec::new();
    for anchor in image.find_bytes(b"PaintbrushThickPaintbrushThickMinus") {
        for slot in image.find_bytes(&anchor.to_le_bytes()) {
            let mut base = slot;
            for _ in 0..4096 {
                let Some(previous) = base.checked_sub(8) else {
                    break;
                };
                let Some(pointer) = image.read_usize(previous) else {
                    break;
                };
                if !image
                    .read(pointer, 1)
                    .is_some_and(|bytes| bytes[0].is_ascii_alphabetic())
                {
                    break;
                }
                base = previous;
            }
            for (field, _) in image.rip_refs(base..base + 1) {
                let Some(start) = field.checked_sub(32) else {
                    continue;
                };
                let Some(code) = image.read(start, 72) else {
                    continue;
                };
                for at in FORMATTER.find_in(code) {
                    let address = start + at;
                    let body = x86::disasm(
                        image.read(address, 39).ok_or("icon formatter unmapped")?,
                        address,
                        9,
                    );
                    if body.len() != 9 || body[5].target != Some(base) {
                        continue;
                    }
                    let Some(lengths) = body[3].target else {
                        continue;
                    };
                    let Some(span) = base.checked_sub(lengths) else {
                        continue;
                    };
                    if span % 8 != 0 || !(32..=4096).contains(&(span / 8)) {
                        continue;
                    }
                    let mut wanted = [None; 5];
                    let mut valid = true;
                    for index in 0..span / 8 {
                        let Some(pointer) = image.read_usize(base + index * 8) else {
                            valid = false;
                            break;
                        };
                        let Some(len) = image
                            .read_usize(lengths + index * 8)
                            .filter(|len| (1..=64).contains(len))
                        else {
                            valid = false;
                            break;
                        };
                        let Some(name) = image
                            .read(pointer, len)
                            .filter(|name| name.iter().all(u8::is_ascii_alphanumeric))
                        else {
                            valid = false;
                            break;
                        };
                        if index == 0 && name != b"A" {
                            valid = false;
                            break;
                        }
                        for (wanted_index, expected) in [
                            b"Settings".as_slice(),
                            b"CircleInformation",
                            b"XLarge",
                            b"File",
                            b"ChevronSmallRight",
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            if name == expected {
                                if wanted[wanted_index].replace(index as u16).is_some() {
                                    valid = false;
                                }
                            }
                        }
                    }
                    if valid {
                        if let [
                            Some(settings),
                            Some(info),
                            Some(close),
                            document,
                            chevron_right,
                        ] = wanted
                        {
                            maps.push(([settings, info, close], document, chevron_right));
                        }
                    }
                }
            }
        }
    }
    maps.sort_unstable();
    maps.dedup();
    one("native glyph name map", &maps)
}

fn legacy_glyphs(
    image: &Image<'_>,
    gpui: &Gpui,
    layout: &ButtonLayout,
    compact: &CompactButton,
) -> Result<ButtonGlyphs, String> {
    if compact.variant_field != layout.variant || compact.size_field != layout.scale {
        return Err("Button compact layout mismatch".into());
    }
    let ([settings, info, close], document, chevron_right) = icon_names(image)?;
    let body = lines(image, compact.render).ok_or("Button glyph renderer unmapped")?;
    let mut fields = Vec::new();
    for window in body.windows(3) {
        let Some(mode) = disp(&window[0].text, "movzx eax,byte ptr [rdx+") else {
            continue;
        };
        let Some(icon) = disp(&window[2].text, "movzx ebx,word ptr [rdx+") else {
            continue;
        };
        if window[1].text.starts_with("mov [rbp+")
            && window[1].text.ends_with(",al")
            && mode == icon + 2
        {
            fields.push((icon, mode));
        }
    }
    let (icon_field, mode_field) = one("icon and mode fields", &fields)?;
    if icon_field + 2 > layout.size || mode_field >= layout.size {
        return Err("Button glyph fields exceed allocation".into());
    }
    if !body
        .iter()
        .any(|line| line.text == format!("movzx eax,word ptr [r14+{icon_field:0X}h]"))
        || !body.iter().any(|line| line.text == "cmp ax,0FFFFh")
    {
        return Err("Button optional native glyph branch changed".into());
    }
    let ctor = x86::disasm(
        image
            .read(gpui.button_new, 0x200)
            .ok_or("Button constructor unmapped")?,
        gpui.button_new,
        usize::MAX,
    );
    if !ctor
        .iter()
        .any(|line| line.text == format!("or word ptr [rax+{icon_field:0X}h],0FFFFh"))
        || !ctor.windows(2).any(|pair| {
            pair[0].text == "xor edx,edx"
                && pair[1].text == format!("mov [rax+{mode_field:0X}h],dl")
        })
    {
        return Err("Button native glyph defaults changed".into());
    }
    let setter = [
        &[0xc6, 0x86][..],
        &(layout.variant as u32).to_le_bytes(),
        &[compact.icon_only],
    ]
    .concat();
    let mut witnesses = Vec::new();
    for site in image.find_bytes(&setter) {
        let Some((start, _)) = image.function_bounds(site) else {
            continue;
        };
        let Some(body) = lines(image, start) else {
            continue;
        };
        if body.windows(2).any(|pair| {
            pair[0].text == format!("mov word ptr [rdx+{icon_field:0X}h],{close:X}h")
                && pair[1].text == format!("mov byte ptr [rdx+{mode_field:0X}h],1")
        }) && body
            .iter()
            .any(|line| line.text == format!("mov ecx,{:0X}h", layout.size))
            && body.iter().any(|line| line.text == "rep movsb [rdi],[rsi]")
            && body.iter().any(|line| {
                line.target
                    .is_some_and(|target| image.read(target, 5) == Some(b"CLOSE"))
            })
        {
            witnesses.push(start);
        }
    }
    witnesses.sort_unstable();
    witnesses.dedup();
    if witnesses.is_empty() {
        return Err("Button native Close glyph witness missing".into());
    }
    Ok(ButtonGlyphs {
        icon_field,
        mode_field,
        icon_mode: 1,
        settings,
        info,
        document,
        chevron_right,
        chat: ChatGlyphs::default(),
    })
}
fn one<T: Copy>(name: &str, values: &[T]) -> Result<T, String> {
    match values {
        [value] => Ok(*value),
        _ => Err(format!("native Button {name}: {} candidates", values.len())),
    }
}
fn lines(image: &Image<'_>, start: usize) -> Option<Vec<x86::Line>> {
    let (start, end) = image.function_bounds(start)?;
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn disp(text: &str, prefix: &str) -> Option<usize> {
    usize::from_str_radix(
        text.strip_prefix(prefix)?
            .strip_suffix(']')?
            .trim_end_matches('h'),
        16,
    )
    .ok()
}
fn floats(image: &Image<'_>, at: usize, expected: &[f32]) -> bool {
    expected
        .iter()
        .enumerate()
        .all(|(index, value)| image.read_u32(at + index * 4) == Some(value.to_bits()))
}

fn compact_profile(
    image: &Image<'_>,
    gpui: &Gpui,
    layout: &ButtonLayout,
    current: bool,
) -> Result<CompactButton, String> {
    // The native variant name array is kept with its enum metadata. Match the complete ordered
    // list, not a lone occurrence of an unrelated IconOnly string.
    const NAMES: [&str; 11] = [
        "Primary",
        "Secondary",
        "CriticalPrimary",
        "CriticalSecondary",
        "Active",
        "OverlayPrimary",
        "OverlaySecondary",
        "Expressive",
        "IconOnly",
        "ColorMix",
        "InputAccessory",
    ];
    if current {
        current_variants(image, &NAMES)?;
    } else {
        let joined = NAMES.join("");
        let mut enum_maps = Vec::new();
        for anchor in image.find_bytes(joined.as_bytes()) {
            for table in image.find_bytes(&anchor.to_le_bytes()) {
                let mut offset = 0;
                if NAMES.iter().enumerate().all(|(index, name)| {
                    let wanted = anchor + offset;
                    offset += name.len();
                    image.read_usize(table + index * 8) == Some(wanted)
                }) {
                    enum_maps.push(table);
                }
            }
        }
        enum_maps.sort_unstable();
        enum_maps.dedup();
        one("complete variant enum metadata", &enum_maps)?;
    }
    let icon_only = u8::try_from(
        NAMES
            .iter()
            .position(|name| *name == "IconOnly")
            .ok_or("IconOnly metadata missing")?,
    )
    .map_err(|e| e.to_string())?;
    let critical_secondary = u8::try_from(
        NAMES
            .iter()
            .position(|name| *name == "CriticalSecondary")
            .ok_or("CriticalSecondary metadata missing")?,
    )
    .map_err(|e| e.to_string())?;
    let critical_primary = u8::try_from(
        NAMES
            .iter()
            .position(|name| *name == "CriticalPrimary")
            .ok_or("CriticalPrimary metadata missing")?,
    )
    .map_err(|e| e.to_string())?;
    let displacement = u32::try_from(layout.variant)
        .map_err(|e| e.to_string())?
        .to_le_bytes();
    let mut candidates = Vec::new();
    for hit in image.find_bytes(&displacement) {
        let movzx = hit.checked_sub(3).and_then(|at| image.read(at, 2)) == Some(&[0x0f, 0xb6]);
        let mov = hit.checked_sub(2).and_then(|at| image.read(at, 1)) == Some(&[0x8a]);
        if !movzx && !mov {
            continue;
        }
        let Some((start, end)) = image.function_bounds(hit) else {
            continue;
        };
        if !(0x2000..=0x10000).contains(&(end - start)) {
            continue;
        }
        let Some(body) = lines(image, start) else {
            continue;
        };
        let has = |text: &str| body.iter().any(|line| line.text == text);
        if has(&format!("mov sil,[rdx+{:0X}h]", layout.variant))
            && has(&format!("movzx eax,byte ptr [rdx+{:0X}h]", layout.scale))
            && if current {
                current_saved_source(&body, layout.variant)
            } else {
                has("mov [rbp+7AD8h],rdx")
            }
        {
            candidates.push(start);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    let render = one("variant/size renderer", &candidates)?;
    let body = lines(image, render).ok_or("Button renderer unmapped")?;
    // The same bool gates the native disabled palette and discards the native
    // callback instead of registering it. Derive it from that branch, not proximity.
    let disabled_fields: Vec<_> = body
        .windows(18)
        .filter_map(|w| {
            let field = disp(
                w[0].text
                    .strip_prefix("test byte ptr ")?
                    .strip_suffix(",1")?,
                "[rdx+",
            )?;
            (w[1].text.starts_with("mov [rbp+")
                && w[2].text.starts_with("mov [rbp+")
                && w[3].text.starts_with("jne ")
                && w[4].text == "test al,1"
                && w[5].target == w[3].target
                && w[3].target.is_some_and(|target| {
                    body.iter()
                        .any(|line| line.addr == target && line.text == "dec qword ptr [rbx]")
                })
                && body
                    .iter()
                    .any(|line| line.text == format!("movzx r15d,byte ptr [rdx+{field:0X}h]")))
            .then_some(field)
        })
        .collect();
    let disabled = one("disabled callback-discard field", &disabled_fields).ok();
    let height_tables = body
        .windows(5)
        .filter_map(|window| {
            if window[0].text != format!("movzx eax,byte ptr [rdx+{:0X}h]", layout.scale)
                || window[1].text != format!("cmp byte ptr [rdx+{:0X}h],9", layout.variant)
                || !window[2].text.starts_with("lea rcx,[")
                || !window[3].text.starts_with("lea rdx,[")
                || window[4].text != "cmove rdx,rcx"
            {
                return None;
            }
            let default = window[3].target?;
            let color_mix = window[2].target?;
            (floats(image, default, &[24.0, 32.0, 40.0])
                && floats(image, color_mix, &[22.0, 30.0, 38.0]))
            .then_some(default)
        })
        .collect::<Vec<_>>();
    one("24/32/40 size table", &height_tables)?;
    if let Some(build) = current.then(|| hosted::renderer(image, render)).flatten() {
        hosted::validate(image, build, gpui, layout, &body)?;
        return Ok(CompactButton {
            render,
            variant_field: layout.variant,
            size_field: layout.scale,
            icon_only,
            critical_secondary,
            critical_primary,
            disabled: Some(0x33d),
            extra_small: 0,
            min_width: 0x28,
            height: 0x78,
        });
    }
    let mut heights = Vec::new();
    for window in body.windows(3) {
        let Some(operand) = window[0]
            .text
            .strip_prefix("cmp dword ptr ")
            .and_then(|s| s.strip_suffix(",1"))
        else {
            continue;
        };
        let Some(field) = disp(operand, "[rdx+") else {
            continue;
        };
        if window[1].text.starts_with("jne ")
            && window[2].text == format!("movss xmm10,[rdx+{:0X}h]", field + 4)
        {
            heights.push(field);
        }
    }
    let height = one("height override", &heights)?;
    let mut minimums = Vec::new();
    for window in body.windows(2) {
        let Some(field) = disp(&window[0].text, "mov ebx,[rax+") else {
            continue;
        };
        if window[1].text == format!("movss xmm8,[rax+{:0X}h]", field + 4) {
            minimums.push(field);
        }
    }
    let min_width = one("minimum width override", &minimums)?;
    let min_tables = body
        .windows(2)
        .filter_map(|pair| {
            if !pair[0].text.starts_with("lea rcx,[") || pair[1].text != "movss xmm9,[rax+rcx]" {
                return None;
            }
            pair[0]
                .target
                .filter(|at| floats(image, *at, &[60.0, 60.0, 100.0]))
        })
        .collect::<Vec<_>>();
    one("60/60/100 minimum width defaults", &min_tables)?;
    if !body.windows(4).any(|w| {
        w[0].text == "test ebx,ebx"
            && if current {
                w[1].text.starts_with("jne ")
                    && w[2].text == "mulss xmm9,xmm0"
                    && w[3].text == "movaps xmm8,xmm9"
            } else {
                w[2].text.starts_with("jne ") && w[3].text == "mulss xmm9,xmm0"
            }
    }) {
        return Err("Button minimum-width option branch changed".into());
    }
    // Cross-check constructor initialization: None for the two float options, native size2 default.
    let ctor = x86::disasm(
        image
            .read(gpui.button_new, 0x200)
            .ok_or("Button ctor unmapped")?,
        gpui.button_new,
        usize::MAX,
    );
    let disabled = disabled.filter(|field| {
        *field < layout.size
            && ctor
                .iter()
                .any(|line| line.text == format!("and dword ptr [rax+{field:0X}h],0"))
    });
    for field in [height, min_width] {
        if !ctor
            .iter()
            .any(|l| l.text == format!("and dword ptr [rax+{field:0X}h],0"))
        {
            return Err("Button float override initialization changed".into());
        }
    }
    // Existing native accessibility wrappers on ordinary Button values use this exact IconOnly
    // enum value. Validate their full-sized return and ordinary size field as a second ABI witness.
    let setter = [&[0xc6, 0x86][..], &displacement, &[icon_only]].concat();
    let witnesses = image
        .find_bytes(&setter)
        .into_iter()
        .filter(|site| {
            lines(image, *site).is_some_and(|lines| {
                lines
                    .iter()
                    .any(|l| l.text == format!("mov byte ptr [rsi+{:0X}h],2", layout.scale))
                    && lines
                        .iter()
                        .any(|l| l.text == format!("mov ecx,{:0X}h", layout.size))
                    && lines.iter().any(|l| l.text == "rep movsb [rdi],[rsi]")
            })
        })
        .count();
    if witnesses < 2 {
        return Err("Button IconOnly native wrapper witnesses missing".into());
    }
    if min_width + 8 > layout.size || height + 8 > layout.size {
        return Err("Button override fields exceed native allocation".into());
    }
    Ok(CompactButton {
        render,
        variant_field: layout.variant,
        size_field: layout.scale,
        icon_only,
        critical_secondary,
        critical_primary,
        disabled,
        extra_small: 0,
        min_width,
        height,
    })
}

pub fn compact(
    image: &Image<'_>,
    gpui: &Gpui,
    layout: &ButtonLayout,
) -> Result<CompactButton, String> {
    compact_profile(image, gpui, layout, false).or_else(|legacy| {
        compact_profile(image, gpui, layout, true)
            .map_err(|current| format!("{legacy}; current: {current}"))
    })
}

pub fn glyphs(
    image: &Image<'_>,
    gpui: &Gpui,
    layout: &ButtonLayout,
    compact: &CompactButton,
) -> Result<ButtonGlyphs, String> {
    legacy_glyphs(image, gpui, layout, compact).or_else(|legacy| {
        current_glyphs(image, gpui, layout, compact)
            .map_err(|current| format!("{legacy}; current: {current}"))
    })
}

// Additive current-file profile. These are native metadata/code validators, not RVAs.
fn current_variants(image: &Image<'_>, names: &[&str]) -> Result<(), String> {
    let joined = names.join(" ");
    let mut witnesses = Vec::new();
    for anchor in image.find_bytes(joined.as_bytes()) {
        if image.read(anchor, joined.len()) != Some(joined.as_bytes()) {
            continue;
        }
        for (field, _) in image.rip_refs(anchor..anchor + 1) {
            let Some(start) = field.checked_sub(3) else {
                continue;
            };
            let Some(bytes) = image.read(start, 21) else {
                continue;
            };
            let code = x86::disasm(bytes, start, 4);
            if code.len() == 4
                && code[0].text.starts_with("lea rdx,[")
                && code[0].target == Some(anchor)
                && code[1].text == format!("mov r8d,{:X}h", joined.len())
                && code[2].text == "mov rcx,rax"
                && code[3].text.starts_with("jmp ")
                && code[3].target.is_some()
            {
                witnesses.push(start);
            }
        }
    }
    witnesses.sort_unstable();
    witnesses.dedup();
    if witnesses.len() < 2 {
        return Err("current Button complete variant metadata missing".into());
    }
    Ok(())
}

fn current_saved_source(body: &[x86::Line], variant: usize) -> bool {
    // The complete renderer saves the incoming Button immediately before reading
    // its decoded variant. Derive the frame slot and require a reload from it.
    body.windows(2).any(|w| {
        let Some(slot) = w[0]
            .text
            .strip_prefix("mov [rbp+")
            .and_then(|s| s.strip_suffix("],rdx"))
        else {
            return false;
        };
        w[1].text == format!("mov sil,[rdx+{variant:X}h]")
            && body
                .iter()
                .any(|line| line.text == format!("mov rdx,[rbp+{slot}]"))
            && body
                .iter()
                .any(|line| line.text == format!("mov rax,[rbp+{slot}]"))
    })
}

fn current_icon_names(
    image: &Image<'_>,
) -> Result<([u16; 3], Option<u16>, Option<u16>, ChatGlyphs), String> {
    let names = [
        b"Settings".as_slice(),
        b"CircleInformation",
        b"XLarge",
        b"File",
        b"ChevronSmallRight",
        b"Calendar",
        b"Keyboard",
        b"GameController",
        b"Wrench",
    ];
    let mut maps = current_icon_tables(image)
        .into_iter()
        .filter_map(|table| {
            let [Some(settings), Some(info), Some(close), document, chevron, calendar, keyboard, controller, wrench] =
                read_current_icon_values(image, table, &names, 5)?
            else {
                return None;
            };
            Some((
                [settings, info, close],
                document,
                chevron,
                ChatGlyphs {
                    calendar,
                    keyboard,
                    controller,
                    wrench,
                    medium: None,
                },
            ))
        })
        .collect::<Vec<_>>();
    maps.sort_unstable();
    maps.dedup();
    one("current native glyph descriptor/parser map", &maps)
}

/// Reuse the current image's proven Icon table. Missing or unmatched SVGs are optional per tab.
pub(crate) fn sidebar_icons(image: &Image<'_>) -> Option<[Option<u16>; 6]> {
    let names = [
        b"Settings".as_slice(),
        b"PuzzlePiece",
        b"PaintPalette",
        b"Download",
        b"Cloud",
        b"File",
    ];
    if let Some(icons) =
        hosted::icon_table(image).and_then(|table| read_current_icon_values(image, table, &names, 0))
    {
        return Some(icons);
    }
    let mut maps = current_icon_tables(image)
        .into_iter()
        .filter_map(|table| read_current_icon_values(image, table, &names, 0))
        .collect::<Vec<_>>();
    maps.sort_unstable();
    maps.dedup();
    one("current sidebar glyph descriptor/parser map", &maps).ok()
}

fn current_icon_tables(image: &Image<'_>) -> Vec<(usize, usize, usize)> {
    // Current native icons use an 80-byte descriptor table, not the legacy
    // Debug formatter's separate u64 pointer/length arrays. The native accessor
    // proves u16 discriminant * 80; the native parser proves the complete count
    // and its returned u16 values. Validate every descriptor and mapping entry.
    let prefix = [0x0f, 0xb7, 0xc1, 0x48, 0x6b, 0xc0, 0x50];
    let mut tables = Vec::new();
    if let Some(table) = hosted::icon_table(image) {
        tables.push(table);
    }
    for accessor in image.find_bytes(&prefix) {
        let Some(bytes) = image.read(accessor, 32) else {
            continue;
        };
        let code = x86::disasm(bytes, accessor, 7);
        if code.len() != 7
            || code[0].text != "movzx eax,cx"
            || code[1].text != "imul rax,50h"
            || !code[2].text.starts_with("lea rcx,[")
            || code[3].text != "mov rcx,[rax+rcx+10h]"
            || code[4].text != "mov rax,[rcx+18h]"
            || code[5].text != "mov rdx,[rcx+20h]"
            || code[6].text != "ret"
        {
            continue;
        }
        let Some(table) = code[2].target else {
            continue;
        };
        let mut parsers = Vec::new();
        for (field, _) in image.rip_refs(table..table + 1) {
            let Some((function, end)) = image.function_bounds(field) else {
                continue;
            };
            if end - function > 0x200 {
                continue;
            }
            let Some(body) = lines(image, function) else {
                continue;
            };
            if !body
                .iter()
                .any(|l| l.target == Some(table) && l.text.starts_with("lea rsi,["))
                || !body.iter().any(|l| l.text == "imul rdx,r12,50h")
                || !body.iter().any(|l| l.text == "imul rax,rbx,50h")
                || !body.iter().any(|l| l.text == "mov ax,0FFFFh")
                || !body.iter().any(|l| l.text == "cmp al,0FFh")
            {
                continue;
            }
            let counts: Vec<_> = body
                .iter()
                .filter_map(|l| l.text.strip_prefix("mov r14d,"))
                .filter_map(|n| usize::from_str_radix(n.trim_end_matches('h'), 16).ok())
                .filter(|n| (32..=4096).contains(n))
                .collect();
            let [count] = counts.as_slice() else { continue };
            if !body.iter().any(|l| l.text == format!("cmp rbx,{count:X}h")) {
                continue;
            }
            let values: Vec<_> = body
                .windows(2)
                .filter_map(|w| {
                    (w[0].text.starts_with("lea rax,[")
                        && w[1].text == "movzx eax,word ptr [rax+rbx*2]")
                        .then_some(w[0].target)
                        .flatten()
                })
                .collect();
            let [values] = values.as_slice() else {
                continue;
            };
            parsers.push((*count, *values));
        }
        parsers.sort_unstable();
        parsers.dedup();
        let [(count, values)] = parsers.as_slice() else {
            continue;
        };
        tables.push((table, *count, *values));
    }
    tables
}

fn read_current_icon_values<const N: usize>(
    image: &Image<'_>,
    (table, count, values): (usize, usize, usize),
    names: &[&[u8]; N],
    strict_paths: usize,
) -> Option<[Option<u16>; N]> {
    let mut wanted = [None; N];
    let mut previous: &[u8] = &[];
    for index in 0..count {
        let entry = table + index * 80;
        let pointer = image.read_usize(entry)?;
        let length = image.read_usize(entry + 8).filter(|n| (1..=64).contains(n))?;
        let name = image
            .read(pointer, length)
            .filter(|name| name.iter().all(u8::is_ascii_alphanumeric))?;
        let bytes = image.read(values + index * 2, 2)?;
        let value = u16::from_le_bytes([bytes[0], bytes[1]]);
        if usize::from(value) != index
            || (index == 0 && name != b"A")
            || (!previous.is_empty() && previous >= name)
        {
            return None;
        }
        previous = name;
        let Some(slot) = names.iter().position(|&expected| name == expected) else {
            continue;
        };
        // The native accessor returns this record's primary SVG path.
        let path = (|| {
            let asset = image.read_usize(entry + 16)?;
            let pointer = image.read_usize(asset + 24)?;
            let length = image.read_usize(asset + 32)?;
            image.read(pointer, length)
        })();
        let expected_path = format!("icons/{}.svg", String::from_utf8_lossy(name));
        if path == Some(expected_path.as_bytes()) {
            wanted[slot] = Some(value);
        } else if slot < strict_paths {
            return None;
        }
    }
    Some(wanted)
}

// Keep the Small hit area and take the glyph value from the Medium button.
// Both sizes remain host presets. No custom floating-point size or DPI math.
fn composer_icon_size(
    image: &Image<'_>,
    layout: &ButtonLayout,
    body: &[x86::Line],
    ctor: &[x86::Line],
) -> Option<(usize, u32)> {
    let mappings = body
        .windows(4)
        .enumerate()
        .filter_map(|(i, w)| {
            if w[0].text != format!("movzx eax,byte ptr [rdx+{:X}h]", layout.scale)
                || !w[1].text.starts_with("lea rcx,[")
                || w[2].text != "movzx edi,byte ptr [rax+rcx]"
                || w[3].text != "shl eax,2"
            {
                return None;
            }
            let presets = image.read(w[1].target?, 3)?;
            (presets == [0, 1, 5]).then_some((i, u32::from(presets[2])))
        })
        .collect::<Vec<_>>();
    let (begin, medium) = one("symbol presets", &mappings).ok()?;
    let overrides = body
        .get(begin..begin + 64)?
        .windows(4)
        .filter_map(|w| {
            let field = disp(&w[0].text, "mov eax,[rdx+")?;
            (field.checked_add(8)? <= layout.size
                && field % 4 == 0
                && w[1].text == "cmp eax,0FFFFFFFFh"
                && w[2].text == format!("movss xmm13,[rdx+{:X}h]", field + 4)
                && w[3].text == "cmovne edi,eax"
                && ctor
                    .iter()
                    .any(|l| l.text == format!("or dword ptr [rax+{field:X}h],0FFFFFFFFh")))
            .then_some((field, w[3].addr))
        })
        .collect::<Vec<_>>();
    let (field, after) = one("symbol override", &overrides).ok()?;
    // Both icon branches copy this exact saved value and its payload to
    // IconArt's size slot. The glyph is 0x30 bytes after the discriminant.
    let slots = body
        .iter()
        .filter(|l| l.addr > after)
        .filter_map(|l| {
            let slot = disp(l.text.strip_suffix(",edi")?, "mov [rbp+")?;
            let load = format!("mov eax,[rbp+{slot:X}h]");
            let copies = body
                .windows(8)
                .filter_map(|w| {
                    if w[0].addr <= l.addr || w[0].text != load {
                        return None;
                    }
                    let size = disp(w[1].text.strip_suffix(",eax")?, "mov [rbp+")?;
                    (w[2].text == format!("movss [rbp+{:X}h],xmm13", size + 4)
                        && w[3].text == format!("mov byte ptr [rbp+{:X}h],0FFh", size + 8)
                        && w[6]
                            .text
                            .starts_with(&format!("mov [rbp+{:X}h],", size + 0x30))
                        && w[7].text == format!("mov byte ptr [rbp+{:X}h],0", size + 0x32))
                    .then_some(size)
                })
                .collect::<Vec<_>>();
            matches!(&copies[..], [a, b] if a != b).then_some(slot)
        })
        .collect::<Vec<_>>();
    one("shared symbol size", &slots).ok()?;
    Some((field, medium))
}

fn current_glyphs(
    image: &Image<'_>,
    gpui: &Gpui,
    layout: &ButtonLayout,
    compact: &CompactButton,
) -> Result<ButtonGlyphs, String> {
    if compact.variant_field != layout.variant || compact.size_field != layout.scale {
        return Err("current Button compact layout mismatch".into());
    }
    if let Some(build) = hosted::renderer(image, compact.render) {
        let body = lines(image, compact.render).ok_or("hosted Button renderer unavailable")?;
        hosted::validate(image, build, gpui, layout, &body)?;
        return hosted::glyphs(image, build, gpui, &body);
    }
    let ([settings, info, close], document, chevron_right, mut chat) = current_icon_names(image)?;
    let body = lines(image, compact.render).ok_or("current Button renderer unmapped")?;
    let fields: Vec<_> = body
        .windows(3)
        .filter_map(|w| {
            let mode = disp(&w[0].text, "movzx eax,byte ptr [rdx+")?;
            let icon = disp(&w[2].text, "movzx r14d,word ptr [rdx+")?;
            let slot = w[1].text.strip_prefix("mov [rbp+")?.strip_suffix("],al")?;
            (mode == icon + 2
                && body
                    .iter()
                    .any(|l| l.text == format!("cmp byte ptr [rbp+{slot}],0")))
            .then_some((icon, mode))
        })
        .collect();
    let (icon_field, mode_field) = one("current Button icon/mode fields", &fields)?;
    if icon_field + 2 > layout.size
        || mode_field >= layout.size
        || !body.windows(2).any(|w| {
            w[0].text == format!("movzx esi,word ptr [rdi+{icon_field:X}h]")
                && w[1].text == "cmp si,0FFFFh"
        })
    {
        return Err("current Button optional glyph branch changed".into());
    }
    let ctor = x86::disasm(
        image
            .read(gpui.button_new, 0x200)
            .ok_or("current Button ctor unmapped")?,
        gpui.button_new,
        usize::MAX,
    );
    let ctor: Vec<_> = ctor.into_iter().take_while(|l| l.text != "ret").collect();
    if !ctor
        .iter()
        .any(|l| l.text == format!("or word ptr [rax+{icon_field:X}h],0FFFFh"))
        || !ctor.windows(2).any(|w| {
            w[0].text == "xor edx,edx" && w[1].text == format!("mov [rax+{mode_field:X}h],dl")
        })
    {
        return Err("current Button glyph defaults changed".into());
    }
    let setter = [
        &[0xc6, 0x86][..],
        &(layout.variant as u32).to_le_bytes(),
        &[compact.icon_only],
    ]
    .concat();
    let mut witnesses = Vec::new();
    for site in image.find_bytes(&setter) {
        let Some((start, _)) = image.function_bounds(site) else {
            continue;
        };
        let Some(code) = lines(image, start) else {
            continue;
        };
        if code.windows(2).any(|w| {
            w[0].text == format!("mov word ptr [rdx+{icon_field:X}h],{close:X}h")
                && w[1].text == format!("mov byte ptr [rdx+{mode_field:X}h],1")
        }) && code
            .iter()
            .any(|l| l.target == Some(gpui.button_new) && l.text.starts_with("call "))
            && code
                .iter()
                .any(|l| l.text == format!("mov byte ptr [rsi+{:X}h],2", layout.scale))
            && code
                .iter()
                .any(|l| l.text == format!("mov ecx,{:X}h", layout.size))
            && code.iter().any(|l| l.text == "rep movsb [rdi],[rsi]")
            && code
                .iter()
                .any(|l| l.target.is_some_and(|p| image.read(p, 5) == Some(b"CLOSE")))
        {
            witnesses.push(start);
        }
    }
    if witnesses.is_empty() {
        return Err("current Button native Close glyph witness missing".into());
    }
    chat.medium = composer_icon_size(image, layout, &body, &ctor);
    Ok(ButtonGlyphs {
        icon_field,
        mode_field,
        icon_mode: 1,
        settings,
        info,
        document,
        chevron_right,
        chat,
    })
}

#[cfg(test)]
mod signed_tests {
    use super::*;
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn signed_compact_button_and_chat_glyphs() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let gpui = phoenix_sigs::desktop::gpui(image).unwrap();
        let layout = phoenix_sigs::desktop::gpui_layouts(image, &gpui).unwrap();
        let compact = compact(image, &gpui, &layout.button).expect("compact native Button");
        let glyphs = glyphs(image, &gpui, &layout.button, &compact).expect("native Button glyphs");
        // The chat bar button API requires the document glyph and the Medium preset.
        assert!(glyphs.document.is_some());
        assert!(glyphs.chat.calendar.is_some() && glyphs.chat.medium.is_some());
        assert!(sidebar_icons(image).is_some());
    }
}

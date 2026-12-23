//! Native text wrapping/clipping enum values, decoded from their own Debug variant tables.
use serde::{Deserialize, Serialize};
use crate::native_control_locators::{lines, one, starts};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextLayout {
    pub white_space: usize,
    pub overflow: [usize; 2],
    pub normal: u8,
    pub hidden: u8,
    pub preview: Option<Preview>,
    #[cfg(target_arch = "x86_64")]
    pub width_limit: Option<(usize, usize)>,
    pub wrap_row: Option<(usize, u8)>,
    pub validation_sites: [usize; 2],
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub break_spaces: u8,
    pub scroll: u8,
    pub max_height: usize,
}
fn fields(image: &Image<'_>, formatter: usize) -> Option<Vec<x86::DebugField>> {
    let (_, end) = image.function_bounds(formatter)?;
    Some(x86::debug_fields(
        x86::Abi::of(image),
        image.read(formatter, end - formatter)?,
        formatter,
    ))
}
fn field(image: &Image<'_>, formatter: usize, name: &[u8]) -> Option<(usize, usize)> {
    fields(image, formatter)?
        .into_iter()
        .filter(|field| image.read(field.name, field.name_len) == Some(name))
        .find_map(|item| Some((item.offset, image.read_usize(item.vtable? + 24)?)))
}
// Current compiler stores string lengths as bytes. Validate the complete leaf and
// its padding before deriving the variant count; the native names prove the values.
fn byte_variants(image: &Image<'_>, code: &[x86::Line]) -> Option<Vec<String>> {
    if !starts(
        code,
        &["mov rax,rdx", "mov rcx,[rcx]", "movzx ecx,byte ptr [rcx]"],
    ) || code.get(4)?.text != "movzx r8d,byte ptr [rcx+rdx]"
    {
        return None;
    }
    if !code.get(3)?.text.starts_with("lea rdx,[") {
        return None;
    }
    let lengths = code.get(3)?.target?;
    let pointers = code.get(5)?.target?;
    let relative = code.get(5)?.text.starts_with("lea r9,[")
        && code.get(6)?.text == "movsxd rdx,[r9+rcx*4]"
        && code.get(7)?.text == "add rdx,r9"
        && code.get(8)?.text == "mov rcx,rax"
        && code.get(9)?.text.starts_with("jmp ")
        && code.get(9)?.target.is_some();
    let absolute = code.get(5)?.text.starts_with("lea rdx,[")
        && code.get(6)?.text == "mov rdx,[rdx+rcx*8]"
        && code.get(7)?.text == "mov rcx,rax"
        && code.get(8)?.text.starts_with("jmp ")
        && code.get(8)?.target.is_some();
    if !relative && !absolute {
        return None;
    }
    let span = pointers.checked_sub(lengths)?;
    if !(2..=16).contains(&span) {
        return None;
    }
    let raw = image.read(lengths, span)?;
    let count = raw.iter().position(|byte| *byte == 0).unwrap_or(span);
    let alignment = if relative { 4 } else { 8 };
    if count < 2
        || count.next_multiple_of(alignment) != span
        || raw[count..].iter().any(|byte| *byte != 0)
    {
        return None;
    }
    let names: Vec<String> = (0..count)
        .map(|index| {
            let length = usize::from(raw[index]);
            if !(1..=64).contains(&length) {
                return None;
            }
            let address = if relative {
                let displacement =
                    i32::from_le_bytes(image.read(pointers + index * 4, 4)?.try_into().ok()?);
                pointers.checked_add_signed(displacement as isize)?
            } else {
                image.read_usize(pointers + index * 8)?
            };
            let name = std::str::from_utf8(image.read(address, length)?).ok()?;
            name.bytes()
                .all(|byte| byte.is_ascii_alphabetic())
                .then(|| name.to_owned())
        })
        .collect::<Option<_>>()?;
    // These are the complete tables reached through these source-owned Debug fields.
    let expected: &[&str] = if relative {
        &["NoWrap", "Wrap", "WrapReverse"]
    } else if names.first().map(String::as_str) == Some("Normal") {
        &["Normal", "Nowrap", "BreakSpaces"]
    } else {
        &["Visible", "Clip", "Hidden", "Scroll"]
    };
    names
        .iter()
        .map(String::as_str)
        .eq(expected.iter().copied())
        .then_some(names)
}
fn variants(image: &Image<'_>, option: usize) -> Option<Vec<String>> {
    let code = lines(image, option)?;
    if !starts(
        &code,
        &["sub rsp,38h", "mov rax,rdx", "cmp byte ptr [rcx],0FFh"],
    ) {
        return None;
    }
    let vtable = code.windows(2).find_map(|window| {
        (window[0].text.starts_with("lea rcx,[") && window[1].text == "mov [rsp+20h],rcx")
            .then_some(window[0].target)
            .flatten()
    })?;
    let formatter = image.read_usize(vtable + 24)?;
    // These small, leaf enum formatters have no PE unwind record. Decode their complete
    // straight-line table lookup, rather than borrowing the preceding function's bounds.
    let code = x86::disasm(image.read(formatter, 64)?, formatter, 10);
    if code.get(4)?.text == "movzx r8d,byte ptr [rcx+rdx]" {
        return byte_variants(image, &code);
    }
    if !starts(
        &code,
        &["mov rax,rdx", "mov rcx,[rcx]", "movzx ecx,byte ptr [rcx]"],
    ) || code.get(4)?.text != "mov r8,[rdx+rcx*8]"
        || code.get(6)?.text != "movsxd rdx,[r9+rcx*4]"
        || code.get(7)?.text != "add rdx,r9"
    {
        return None;
    }
    let lengths = code.get(3)?.target?;
    let offsets = code.get(5)?.target?;
    let count = offsets.checked_sub(lengths)?.checked_div(8)?;
    if !(2..=16).contains(&count) || lengths + count * 8 != offsets {
        return None;
    }
    (0..count)
        .map(|index| {
            let length = image.read_usize(lengths + index * 8)?;
            if !(1..=64).contains(&length) {
                return None;
            }
            let displacement =
                i32::from_le_bytes(image.read(offsets + index * 4, 4)?.try_into().ok()?);
            let address = offsets.checked_add_signed(displacement as isize)?;
            let name = std::str::from_utf8(image.read(address, length)?).ok()?;
            name.bytes()
                .all(|byte| byte.is_ascii_alphabetic())
                .then(|| name.to_owned())
        })
        .collect()
}
pub fn locate(image: &Image<'_>) -> Result<TextLayout, String> {
    let scan = ReferenceScan::new(image);
    locate_scanned(&scan)
}

pub fn locate_scanned(image: &ReferenceScan<'_, '_>) -> Result<TextLayout, String> {
    if x86::Abi::of(image) != x86::Abi::Win64 {
        return Err("text layout requires Win64".into());
    }
    let mut candidates = BTreeSet::new();
    for address in image.find_bytes(b"StyleRefinement") {
        candidates.extend(
            image
                .code_refs(address..address + 15)
                .into_iter()
                .map(|reference| reference.function),
        );
    }
    let mut matches = Vec::new();
    for formatter in candidates {
        let Some((text_offset, text)) = field(image, formatter, b"text") else {
            continue;
        };
        let Some((overflow_offset, overflow)) = field(image, formatter, b"overflow") else {
            continue;
        };
        let Some((white_space, white_option)) = field(image, text, b"white_space") else {
            continue;
        };
        let Some((x, x_option)) = field(image, overflow, b"x") else {
            continue;
        };
        let Some((y, y_option)) = field(image, overflow, b"y") else {
            continue;
        };
        if x_option != y_option || x == y {
            continue;
        }
        let Some(white) = variants(image, white_option) else {
            continue;
        };
        let Some(overflow_variants) = variants(image, x_option) else {
            continue;
        };
        let Some(normal) = white.iter().position(|name| name == "Normal") else {
            continue;
        };
        let Some(hidden) = overflow_variants.iter().position(|name| name == "Hidden") else {
            continue;
        };
        let preview = (|| {
            let break_spaces = white.iter().position(|name| name == "BreakSpaces")?;
            let scroll = overflow_variants.iter().position(|name| name == "Scroll")?;
            let (_, size) = field(image, formatter, b"size")?;
            let (_, height_option) = field(image, size, b"height")?;
            let (maximum, maximum_size) = field(image, formatter, b"max_size")?;
            let (height, maximum_option) = field(image, maximum_size, b"height")?;
            // Reuse the validated Option<Length> encoding only for identical formatters.
            (height_option == maximum_option).then_some(Preview {
                break_spaces: break_spaces as u8,
                scroll: scroll as u8,
                max_height: maximum.checked_add(height)?,
            })
        })();
        let wrap_row = (|| {
            let (offset, option) = field(image, formatter, b"flex_wrap")?;
            let names = variants(image, option)?;
            Some((offset, names.iter().position(|name| name == "Wrap")? as u8))
        })();
        #[cfg(target_arch = "x86_64")]
        let width_limit = (|| {
            // Resolve width independently of the preview's height. Require
            // identical native Length option formatters for both fields.
            let (base, size) = field(image, formatter, b"size")?;
            let (width, option) = field(image, size, b"width")?;
            let (maximum, maximum_size) = field(image, formatter, b"max_size")?;
            let (limit, maximum_option) = field(image, maximum_size, b"width")?;
            let (height, _) = field(image, maximum_size, b"height")?;
            if option != maximum_option || limit.abs_diff(height) < 8 || base == maximum {
                return None;
            }
            Some((base.checked_add(width)?, maximum.checked_add(limit)?))
        })();
        matches.push(TextLayout {
            white_space: text_offset + white_space,
            overflow: [overflow_offset + x, overflow_offset + y],
            normal: normal as u8,
            hidden: hidden as u8,
            preview,
            #[cfg(target_arch = "x86_64")]
            width_limit,
            wrap_row,
            validation_sites: [white_option, x_option],
        });
    }
    one(matches, "text wrapping/clipping layout")
}


//! Optional shared Svg construction, ownership and explicit native tint proof.
//! Resolving this module does not install an asset hook or draw an element.
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop::{StyleOffsets, SvgBuilders};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug)]
pub struct NativeSvg {
    pub builders: SvgBuilders,
    /// Drops a complete, unconverted Svg in place (without freeing its scratch).
    pub drop_svg: usize,
    pub path_field: usize,
    pub any_vtable: usize,
    pub paint: usize,
    pub raster: usize,
    /// Native App's borrowed SvgRenderer trait pair; metadata inspection only.
    pub renderer_field: usize,
    pub renderer_method_slot: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct RendererMetadata {
    pub vtable: usize,
    pub drop: usize,
    pub bytes: usize,
    pub align: usize,
    pub render: usize,
}

/// Read public implementation metadata only. Never invokes the renderer.
///
/// # Safety
/// `native_app` must be the live native App argument borrowed during a native
/// render callback on its UI thread. It must not be a Window or Context pointer.
pub unsafe fn renderer_metadata(
    image: &Image<'_>,
    capability: &NativeSvg,
    native_app: *const u8,
) -> Result<RendererMetadata, String> {
    if native_app.is_null() {
        return Err("Svg renderer App is null".into());
    }
    // SAFETY: caller supplies the live native App; field and pair shape are
    // derived from this Svg's own raster cache callback and trait dispatcher.
    let vtable = unsafe {
        native_app
            .add(capability.renderer_field + size_of::<usize>())
            .cast::<usize>()
            .read_unaligned()
    };
    let drop = image
        .read_usize(vtable)
        .ok_or("Svg renderer vtable unmapped")?;
    let bytes = image
        .read_usize(vtable + 8)
        .filter(|value| *value <= 0x100000)
        .ok_or("Svg renderer size invalid")?;
    let align = image
        .read_usize(vtable + 16)
        .filter(|value| value.is_power_of_two() && *value <= 0x1000)
        .ok_or("Svg renderer alignment invalid")?;
    let render = image
        .read_usize(vtable + capability.renderer_method_slot)
        .filter(|address| image.is_code(*address))
        .ok_or("Svg renderer method outside image")?;
    if drop != 0 && !image.is_code(drop) {
        return Err("Svg renderer destructor outside image".into());
    }
    Ok(RendererMetadata {
        vtable,
        drop,
        bytes,
        align,
        render,
    })
}

fn body(image: &Image<'_>, address: usize, limit: usize) -> Result<Vec<x86::Line>, String> {
    if let Some((start, end)) = image.function_bounds(address) {
        if start != address || end - start > limit {
            return Err("Svg function bounds changed".into());
        }
        return Ok(x86::disasm(
            image
                .read(start, end - start)
                .ok_or("Svg function unmapped")?,
            start,
            usize::MAX,
        ));
    }
    let mut lines = x86::disasm(
        image.read(address, 0x80).ok_or("Svg leaf unmapped")?,
        address,
        32,
    );
    let end = lines
        .iter()
        .position(|line| line.text == "ret" || line.text.starts_with("jmp "))
        .ok_or("Svg leaf end missing")?;
    lines.truncate(end + 1);
    Ok(lines)
}
fn has(lines: &[x86::Line], wanted: &str) -> bool {
    lines.iter().any(|line| line.text == wanted)
}
fn need(lines: &[x86::Line], wanted: &str) -> Result<(), String> {
    has(lines, wanted)
        .then_some(())
        .ok_or_else(|| format!("Svg proof missing: {wanted}"))
}
fn only<T>(mut values: Vec<T>, what: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(format!(
            "Svg {what}: expected one match, got {}",
            values.len()
        ));
    }
    Ok(values.remove(0))
}
fn calls(lines: &[x86::Line]) -> BTreeSet<usize> {
    lines
        .iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .collect()
}
fn next(
    image: &Image<'_>,
    parent: &[x86::Line],
    limit: usize,
    profile: &[&str],
    what: &str,
) -> Result<(usize, Vec<x86::Line>), String> {
    only(
        calls(parent)
            .into_iter()
            .filter_map(|address| {
                let lines = body(image, address, limit).ok()?;
                profile
                    .iter()
                    .all(|wanted| has(&lines, wanted))
                    .then_some((address, lines))
            })
            .collect(),
        what,
    )
}

pub fn svg(image: &Image<'_>, style: &StyleOffsets) -> Result<NativeSvg, String> {
    let builders = phoenix_sigs::desktop::svg_builders(image)?;
    let new = body(image, builders.new, 0x1000)?;
    let path = body(image, builders.path, 0x1000)?;
    let into = body(image, builders.into_any, 0x1000)?;
    let path_field = only(
        path.iter()
            .filter_map(|line| {
                usize::from_str_radix(
                    line.text
                        .strip_prefix("lea rcx,[rax+")?
                        .strip_suffix("h]")?,
                    16,
                )
                .ok()
            })
            .filter(|offset| has(&new, &format!("mov byte ptr [rsi+{offset:X}h],0FFh")))
            .collect(),
        "path field",
    )?;
    if path_field + 24 > builders.size
        || builders.style_box + 8 > path_field
        || builders.size > 0x1000
    {
        return Err("Svg object layout relation changed".into());
    }
    need(&new, &format!("mov byte ptr [rsi+{path_field:X}h],0FFh"))?;
    need(&path, &format!("mov r8d,{:X}h", builders.size))?;
    for wanted in [
        "mov rdx,r8",
        "mov r8,r9",
        "mov [rcx+10h],rax",
        "movups [rcx],xmm0",
        "mov rcx,rsi",
        "mov rdx,[rbp-8]",
    ] {
        need(&path, wanted)?;
    }
    need(&into, &format!("mov r8d,{:X}h", builders.size))?;
    let (_, base) = next(
        image,
        &new,
        0x2000,
        &[
            &format!("mov ecx,{:X}h", style.bytes),
            &format!("mov [rsi+{:X}h],rdi", builders.style_box),
        ],
        "style constructor",
    )?;
    need(&base, &format!("mov r8d,{:X}h", style.bytes))?;
    // Follow the ordinary native AnyElement conversion, including its boxed
    // ownership witness. The arena-optimized branch uses the same Svg payload.
    let generic = into
        .iter()
        .rev()
        .find(|line| line.text.starts_with("call "))
        .and_then(|line| line.target)
        .ok_or("Svg AnyElement conversion target")?;
    let generic = body(image, generic, 0x3000)?;
    let mut boxed = Vec::new();
    for address in calls(&generic) {
        let Ok(lines) = body(image, address, 0x3000) else {
            continue;
        };
        if !has(
            &lines,
            &format!("mov byte ptr [rdi+{:X}h],0", builders.size),
        ) || !has(&lines, "mov [rsi+18h],rbx")
        {
            continue;
        }
        for w in lines.windows(2) {
            if !w[0].text.starts_with("lea rax,[") || w[1].text != "mov [rsi+10h],rax" {
                continue;
            }
            let Some(table) = w[0].target else {
                continue;
            };
            if image.read_usize(table + 8) == Some(builders.size + 0x68)
                && image.read_usize(table + 16) == Some(8)
            {
                boxed.push((table, address));
            }
        }
    }
    let (any_vtable, boxed) = only(boxed, "boxed AnyElement ownership")?;
    let boxed = body(image, boxed, 0x3000)?;
    need(&boxed, &format!("mov r8d,{:X}h", builders.size + 0x68))?;
    let owner_drop = image
        .read_usize(any_vtable)
        .ok_or("Svg element drop vtable")?;
    let owner_drop = body(image, owner_drop, 0x1000)?;
    need(
        &owner_drop,
        &format!("movzx eax,byte ptr [rcx+{:X}h]", builders.size),
    )?;
    let (drop_svg, drop) = next(
        image,
        &owner_drop,
        0x2000,
        &[
            &format!("movzx eax,byte ptr [rax+{path_field:X}h]"),
            "lock dec qword ptr [rax]",
        ],
        "Svg destructor",
    )?;
    let (_, base_drop) = next(
        image,
        &drop,
        0x4000,
        &[&format!("mov rcx,[rax+{:X}h]", builders.style_box)],
        "style ownership drop",
    )?;
    let (_, style_drop) = next(
        image,
        &base_drop,
        0x1000,
        &[&format!("mov edx,{:X}h", style.bytes), "mov r8d,8"],
        "boxed style deallocation",
    )?;
    need(&style_drop, "mov rcx,[rbp-10h]")?;
    // Dynamic vtable method → native paint wrapper → Svg capture. Every stage
    // is reached from this element's actual conversion, not a global byte hit.
    let paint_wrapper = image
        .read_usize(any_vtable + 6 * 8)
        .ok_or("Svg paint method")?;
    let paint_wrapper = body(image, paint_wrapper, 0x1000)?;
    let (_, paint_wrapper) = next(
        image,
        &paint_wrapper,
        0x3000,
        &[
            &format!("movups xmm0,[rdx+{:X}h]", builders.size),
            "mov rdi,rdx",
        ],
        "element paint wrapper",
    )?;
    let (_, capture) = next(
        image,
        &paint_wrapper,
        0x1000,
        &[
            &format!("lea rdi,[rsi+{path_field:X}h]"),
            "mov [rsp+68h],rdi",
        ],
        "Svg paint capture",
    )?;
    let (_, interactivity) = next(
        image,
        &capture,
        0x2000,
        &["mov rdi,r8", "mov rsi,rcx", "mov rdx,rsi"],
        "Svg interactivity paint",
    )?;
    let (_, refine) = next(
        image,
        &interactivity,
        0x2000,
        &[
            "mov r12,[rbx]",
            "mov r13,[rbx+8]",
            "mov r14,[rbx+10h]",
            "mov [rbp+258h],rax",
        ],
        "Svg style refinement paint",
    )?;
    let (_, frame) = next(
        image,
        &refine,
        0x2000,
        &["mov r15,[r12]", "add r12,38h", "mov [rsp+110h],r15"],
        "Svg paint frame",
    )?;
    let (_, clip) = next(
        image,
        &frame,
        0x2000,
        &["mov rdi,r8", "mov rbx,[rdi]", "movups xmm6,[rdi+30h]"],
        "Svg clip frame",
    )?;
    let (_, clip) = next(
        image,
        &clip,
        0x2000,
        &["movups xmm2,[r8+58h]", "movaps [rbp-10h],xmm2"],
        "Svg clipped paint",
    )?;
    let (paint, paint_body) = next(
        image,
        &clip,
        0x3000,
        &[
            "mov rsi,[r14+18h]",
            "mov r10,[r14+50h]",
            "mov r12,[r14+58h]",
        ],
        "Svg tinted paint",
    )?;
    // Cross-check the independently decoded StyleRefinement text.color offset.
    need(
        &paint_body,
        &format!("cmp byte ptr [rsi+{:X}h],0", style.text_color),
    )?;
    need(
        &paint_body,
        &format!("movups xmm0,[rsi+{:X}h]", style.text_color + 4),
    )?;
    need(&paint_body, "movaps [rbp+80h],xmm0")?;
    let (raster, raster_body) = next(
        image,
        &paint_body,
        0x3000,
        &["mov rdi,r8", "mov rsi,rcx", "mulss xmm9,[r15+0Ch]"],
        "Svg color raster",
    )?;
    if !paint_body.windows(20).any(|w| {
        w[19].target == Some(raster)
            && w[..19]
                .iter()
                .any(|line| line.text == "lea rcx,[rbp+80h]" || line.text == "lea rax,[rbp+80h]")
            && w[..19]
                .iter()
                .any(|line| line.text == "mov [rsp+30h],rcx" || line.text == "mov [rsp+30h],rax")
    }) {
        return Err("Svg native tint argument forwarding changed".into());
    }
    // The forwarded stack color argument points to Hsla. Its alpha multiplies the
    // native opacity and its channels are retained in the raster primitive.
    need(&raster_body, "mov r15,[rbp+1E0h]")?;
    need(&raster_body, "movss xmm1,[r15+8]")?;
    need(&raster_body, "movsd xmm0,[r15]")?;
    // The cache miss callback captures the native App and delegates to its
    // SvgRenderer trait. This derives the pair for a read-only runtime witness;
    // it does not assume which concrete renderer is installed there.
    let mut renderer_fields = Vec::new();
    for line in &raster_body {
        let Some(table) = line.target.filter(|_| line.text.starts_with("lea rcx,[")) else {
            continue;
        };
        if image.read_usize(table) != Some(0)
            || image.read_usize(table + 8) != Some(24)
            || image.read_usize(table + 16) != Some(8)
        {
            continue;
        }
        let Some(callback) = image.read_usize(table + 24) else {
            continue;
        };
        if image.read_usize(table + 32) != Some(callback) {
            continue;
        }
        let Ok(callback) = body(image, callback, 0x1000) else {
            continue;
        };
        let Some(field) = callback.windows(2).find_map(|w| {
            if w[1].text != "add rax,[rdx]" {
                return None;
            }
            usize::from_str_radix(w[0].text.strip_prefix("mov eax,")?.strip_suffix('h')?, 16).ok()
        }) else {
            continue;
        };
        if !has(&callback, "mov r8,[rdx+8]") || !has(&callback, "mov rcx,[rdx+10h]") {
            continue;
        }
        let Ok((_, cache)) = next(
            image,
            &callback,
            0x2000,
            &["mov rax,[rdx]", "mov r15,[rdx+8]", "mov r10,[r15+18h]"],
            "Svg renderer trait dispatch",
        ) else {
            continue;
        };
        need(&cache, "mov rdx,r14")?;
        need(&cache, "mov rax,r10")?;
        renderer_fields.push(field);
    }
    let renderer_field = only(renderer_fields, "renderer trait field")?;
    if !(0x100..0x2000).contains(&renderer_field) {
        return Err("Svg renderer trait field outside bounded App prefix".into());
    }
    Ok(NativeSvg {
        builders,
        drop_svg,
        path_field,
        any_vtable,
        paint,
        raster,
        renderer_field,
        renderer_method_slot: 24,
    })
}

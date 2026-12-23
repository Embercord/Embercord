//! Optional shared embedded-asset ABI. Discovery only: this module installs no hook.
use phoenix_hook::{image::Image, x86};

#[derive(Clone, Copy, Debug)]
pub struct EmbeddedAssets {
    /// `(out: *mut [usize; 3], path: *const u8, len: usize)`.
    pub load: usize,
    pub drop_result: usize,
    pub borrowed_producer: usize,
    /// Native borrowed byte slice representation: [borrowed_tag, static_ptr, len].
    pub borrowed_tag: usize,
    pub missing_tag: usize,
}

fn body(image: &Image<'_>, address: usize, limit: usize) -> Result<Vec<x86::Line>, String> {
    let (start, end) = image
        .function_bounds(address)
        .ok_or("asset function unwind missing")?;
    if start != address || end - start > limit {
        return Err("asset function bounds changed".into());
    }
    Ok(x86::disasm(
        image
            .read(start, end - start)
            .ok_or("asset function unmapped")?,
        start,
        usize::MAX,
    ))
}
fn has(lines: &[x86::Line], wanted: &str) -> bool {
    lines.iter().any(|line| line.text == wanted)
}
fn need(lines: &[x86::Line], wanted: &str) -> Result<(), String> {
    has(lines, wanted)
        .then_some(())
        .ok_or_else(|| format!("asset proof missing: {wanted}"))
}
fn only<T>(mut values: Vec<T>, what: &str) -> Result<T, String> {
    if values.len() != 1 {
        return Err(format!(
            "asset {what}: expected one match, got {}",
            values.len()
        ));
    }
    Ok(values.remove(0))
}

/// Validate a shared loader service that may return embedded static bytes by
/// borrowing them. Original loader results must be forwarded unchanged.
pub fn embedded(image: &Image<'_>) -> Result<EmbeddedAssets, String> {
    let load = phoenix_sigs::desktop::asset_load(image)?;
    let loader = body(image, load, 0x4000)?;
    // Win64 three-argument ABI and the complete three-word success return.
    for wanted in [
        "mov r14,r8",
        "mov r15,rdx",
        "mov rbx,rcx",
        "mov rax,[rbp+60h]",
        "mov [rbx+10h],rax",
        "movaps xmm0,[rbp+50h]",
        "movups [rbx],xmm0",
        "mov rax,rbx",
        "cmp qword ptr [rbp+50h],0FFFFFFFFFFFFFFFEh",
    ] {
        need(&loader, wanted)?;
    }
    let fallback = only(
        loader
            .windows(5)
            .filter_map(|w| {
                (w[0].text.starts_with("lea rdx,[")
                    && w[1].text == "mov rcx,rbx"
                    && w[2].text == "mov r8,r15"
                    && w[3].text == "mov r9,r14"
                    && w[4].text.starts_with("call "))
                .then_some(w[4].target)
                .flatten()
            })
            .collect(),
        "bundle fallback",
    )?;
    let bundle = body(image, fallback, 0x2000)?;
    for wanted in [
        "mov rdi,rdx",
        "mov rsi,rcx",
        "mov qword ptr [rsi],0FFFFFFFFFFFFFFFEh",
        "mov [rsi+10h],rax",
        "mov [rsi],rax",
        "mov [rsi+8],rax",
    ] {
        need(&bundle, wanted)?;
    }
    let producers = bundle
        .iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .filter_map(|address| {
            let lines = body(image, address, 0x2000).ok()?;
            lines
                .windows(3)
                .any(|w| {
                    w[0].text == "or qword ptr [rsi],0FFFFFFFFFFFFFFFFh"
                        && w[1].text == "mov [rsi+8],rdx"
                        && w[2].text == "mov [rsi+10h],r8"
                })
                .then_some((address, lines))
        })
        .collect();
    let (borrowed_producer, producer) = only(producers, "borrowed result producer")?;
    need(&producer, "mov rsi,rcx")?;
    need(&producer, "mov qword ptr [rsi],0FFFFFFFFFFFFFFFEh")?;
    // First guard skips missing, second skips borrowed; only owned bytes reach
    // the Vec destructor. These tiny thunks do not have unwind-table entries.
    let drop_result = only(
        loader
            .windows(2)
            .filter_map(|w| {
                if w[0].text != "lea rcx,[rbp+50h]" || !w[1].text.starts_with("call ") {
                    return None;
                }
                let target = w[1].target?;
                let lines = x86::disasm(image.read(target, 11)?, target, 3);
                (lines.len() == 3
                    && lines[0].text == "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFEh"
                    && lines[1].text.starts_with("jne ")
                    && lines[2].text == "ret")
                    .then_some(target)
            })
            .collect(),
        "result drop guard",
    )?;
    let missing_drop = x86::disasm(
        image.read(drop_result, 11).ok_or("missing drop bytes")?,
        drop_result,
        3,
    );
    let borrowed_drop = missing_drop[1].target.ok_or("borrowed drop target")?;
    let borrowed_drop = x86::disasm(
        image.read(borrowed_drop, 11).ok_or("borrowed drop bytes")?,
        borrowed_drop,
        3,
    );
    if borrowed_drop.len() != 3
        || borrowed_drop[0].text != "cmp qword ptr [rcx],0FFFFFFFFFFFFFFFFh"
        || !borrowed_drop[1].text.starts_with("jne ")
        || borrowed_drop[2].text != "ret"
        || borrowed_drop[1].target.is_none()
    {
        return Err("borrowed asset drop guard changed".into());
    }
    Ok(EmbeddedAssets {
        load,
        drop_result,
        borrowed_producer,
        borrowed_tag: usize::MAX,
        missing_tag: usize::MAX - 1,
    })
}

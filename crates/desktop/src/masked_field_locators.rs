//! Offline masked-FieldState proof. Not installed or exposed to sensitive settings yet.
use crate::native_control_locators::{calls, lines, one, starts};
use phoenix_hook::{image::Image, x86};
use phoenix_sigs::desktop;
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug)]
pub struct MaskedField {
    pub set_masked: usize,
    pub callback: usize,
    pub mask_text: usize,
    pub original_offset: usize,
    pub text_get: usize,
}
fn hex(value: &str) -> Option<usize> {
    usize::from_str_radix(value.strip_suffix('h')?, 16).ok()
}
pub fn locate(image: &Image<'_>) -> Result<MaskedField, String> {
    if x86::Abi::of(image) != x86::Abi::Win64 {
        return Err("masked fields require Win64".into());
    }
    let fields = desktop::text_fields(image)?;
    let getter = lines(image, fields.text_get).ok_or("field text getter unreadable")?;
    if !starts(
        &getter,
        &[
            "push rbp", "push r15", "push r14", "push rsi", "push rdi", "push rbx",
        ],
    ) {
        return Err("field text getter entry changed".into());
    }
    let field_type = one(
        getter
            .iter()
            .filter(|line| line.text.starts_with("pcmpeqb xmm0,["))
            .filter_map(|line| line.target)
            .collect(),
        "masked field type check",
    )?;
    let original_offset = one(
        getter
            .iter()
            .filter_map(|line| {
                line.text
                    .strip_prefix("cmp qword ptr [rdi+")
                    .and_then(|value| value.strip_suffix("],0FFFFFFFFFFFFFFFFh"))
                    .and_then(hex)
            })
            .collect(),
        "masked original-text slot",
    )?;
    if !getter
        .iter()
        .any(|line| line.text == format!("lea rdx,[rdi+{:X}h]", original_offset + 8))
        || !getter
            .iter()
            .any(|line| line.text == format!("lea rax,[rdi+{:X}h]", original_offset + 16))
        || !getter.iter().any(|line| line.text == "cmovne r8,rdx")
        || !getter.iter().any(|line| line.text == "cmove rax,rcx")
    {
        return Err("field getter no longer selects original masked text".into());
    }
    let functions = x86::code_refs(image, field_type..field_type + 16)
        .into_iter()
        .map(|reference| reference.function)
        .collect::<BTreeSet<_>>();
    let mut matches = Vec::new();
    for function in functions {
        let Some(code) = lines(image, function) else {
            continue;
        };
        if !starts(
            &code,
            &["push r14", "push rsi", "push rdi", "push rbp", "push rbx"],
        ) || !code.iter().any(|line| {
            line.text == format!("cmp qword ptr [r14+{original_offset:X}h],0FFFFFFFFFFFFFFFFh")
        }) || !code.iter().any(|line| line.text == "mov rsi,r9")
            || !code.iter().any(|line| line.text == "mov rdi,[r9]")
            || !code.iter().any(|line| line.text == "xor al,bpl")
            || !calls(&code).contains(&fields.update_entity_dyn)
        {
            continue;
        }
        let vtables = code
            .windows(2)
            .filter_map(|pair| {
                (pair[0].text.starts_with("lea rax,[") && pair[1].text == "mov [rsp+28h],rax")
                    .then_some(pair[0].target)
                    .flatten()
            })
            .collect::<Vec<_>>();
        let Ok(vtable) = one(vtables, "masked field callback vtable") else {
            continue;
        };
        if image.read_usize(vtable) != Some(0)
            || image.read_usize(vtable + 8) != Some(24)
            || image.read_usize(vtable + 16) != Some(8)
        {
            continue;
        }
        let Some(callback) = image.read_usize(vtable + 32) else {
            continue;
        };
        let Some(callback_code) = lines(image, callback) else {
            continue;
        };
        if !starts(
            &callback_code,
            &["push rbp", "push r14", "push rsi", "push rdi", "push rbx"],
        ) || !callback_code
            .iter()
            .any(|line| line.text.starts_with("pcmpeqb xmm0,[") && line.target == Some(field_type))
        {
            continue;
        }
        let mask = callback_code.windows(4).find_map(|window| {
            (window[0].text == "movzx edx,byte ptr [r14]"
                && window[1].text.starts_with("lea r8,[")
                && window[2].text == "mov rcx,rdi"
                && window[3].text.starts_with("call "))
            .then_some(window[3].target)
            .flatten()
        });
        let Some(mask_text) = mask else {
            continue;
        };
        let Some(mask) = lines(image, mask_text) else {
            continue;
        };
        if !starts(
            &mask,
            &[
                "push rbp", "push r15", "push r14", "push r12", "push rsi", "push rdi", "push rbx",
            ],
        ) || !mask.iter().any(|line| {
            line.text == format!("cmp qword ptr [rcx+{original_offset:X}h],0FFFFFFFFFFFFFFFFh")
        }) || !mask.iter().any(|line| line.text == "xor al,dl")
            || !mask.iter().any(|line| line.text == "test bl,bl")
            || !mask.iter().any(|line| line.text == "or r8d,2022h")
            || !mask.iter().any(|line| {
                line.text == format!("mov qword ptr [rdi+{original_offset:X}h],0FFFFFFFFFFFFFFFFh")
            })
            || !mask
                .iter()
                .any(|line| line.text == format!("lea rcx,[rdi+{original_offset:X}h]"))
        {
            continue;
        }
        matches.push(MaskedField {
            set_masked: function,
            callback,
            mask_text,
            original_offset,
            text_get: fields.text_get,
        });
    }
    one(matches, "masked FieldState setter")
}

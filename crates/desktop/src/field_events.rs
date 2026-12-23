//! Fail-closed locator for FieldState's native text-change emitter.
use phoenix_hook::{image::Image, pattern::Pattern, x86};
pub const HEAD: Pattern = Pattern::new("55 41 57 41 56 56 57 53 48 83 EC ?? 48 8D 6C 24 ??");
pub const HEAD_BYTES: usize = 17;
pub fn locate(image: &Image<'_>, text_get: usize) -> Result<usize, String> {
    let mut candidates = Vec::new();
    for reference in x86::code_refs(image, text_get..text_get + 1) {
        let Some((start, end)) = image.function_bounds(reference.function) else {
            continue;
        };
        if end - start > 0x200
            || image
                .read(start, HEAD_BYTES)
                .is_none_or(|head| HEAD.find_in(head).first() != Some(&0))
        {
            continue;
        }
        let Some(bytes) = image.read(start, end - start) else {
            continue;
        };
        let lines = x86::disasm(bytes, start, usize::MAX);
        let calls = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.text.starts_with("call "))
            .collect::<Vec<_>>();
        if calls
            .first()
            .is_none_or(|(_, line)| line.target != Some(text_get))
        {
            continue;
        }
        if !lines.iter().any(|line| line.text == "mov rdi,rdx")
            || !lines.iter().any(|line| line.text == "mov rbx,rcx")
            || !lines.iter().any(|line| line.text == "mov rsi,[rdx]")
        {
            continue;
        }
        let Some((compare, _)) = calls.get(1).copied() else {
            continue;
        };
        if lines
            .get(compare + 2)
            .is_none_or(|line| line.text != "test al,al")
        {
            continue;
        }
        // Native equality short-circuit followed by SharedString replacement, event 2,
        // and Context.notify(entity.lo, entity.hi). No field offset is assumed by our hook.
        let Some(emit) = lines.iter().position(|line| line.text == "mov dl,2") else {
            continue;
        };
        if !lines[..emit]
            .iter()
            .any(|line| line.text == "lock dec qword ptr [rax]")
        {
            continue;
        }
        let tail = &lines[emit + 1..];
        if !tail.iter().any(|line| line.text == "mov edx,[rdi+8]")
            || !tail.iter().any(|line| line.text == "mov r8d,[rdi+0Ch]")
            || !tail.iter().any(|line| line.text == "mov rcx,rsi")
        {
            continue;
        }
        if tail
            .iter()
            .filter(|line| line.text.starts_with("call "))
            .count()
            != 2
        {
            continue;
        }
        candidates.push(start);
    }
    candidates.sort_unstable();
    candidates.dedup();
    match candidates.as_slice() {
        [address] => Ok(*address),
        _ => Err(format!(
            "FieldState change emitter has {} validated candidates",
            candidates.len()
        )),
    }
}

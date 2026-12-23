//! Official Win64 FieldState's structured placeholder ABI; all addresses remain image-derived.
use super::*;

pub(super) fn shared_setter(image: &Image<'_>, func: usize) -> bool {
   let Ok(code) = function_code(image, func, "official SharedString setter") else { return false; };
   // Arg0 = field, arg1 = owned SharedString, arg2 = Context. The SharedString is
   // moved to the stack, then Context's App is passed to the located text getter.
   Pattern::new("4C 89 C7 49 89 CC 48 8B 42 10 48 89 45 F0 F3 0F 6F 02 66 0F 7F 45 E0 49 8B 30 48 89 E9 4C 89 E2 49 89 F0 E8")
      .find_in(code).len() == 1
      && none_stores(code) == [0x40]
      && Pattern::new("49 8D 96 B0 00 00 00").find_in(code).len() == 1
}

/// Distinguish the structured layout from the legacy three SharedString Options.
/// The constructor retains its multiline byte, initializes an empty SharedString,
/// one pending SharedString Option, and two qword-discriminated RichText Options.
pub(super) fn state_slots(image: &Image<'_>, inner: usize) -> Option<Vec<usize>> {
   if Abi::of(image) != Abi::Win64 { return None; }
   let code = function_code(image, inner, "official FieldState constructor").ok()?;
   let lines = phoenix_hook::x86::disasm(code, inner, usize::MAX);
   let stores: Vec<_> = lines.iter().filter(|l| l.text.starts_with("mov ") && l.text.contains("[rsi")).collect();
   let pending = none_stores(code);
   let [pending] = pending[..] else { return None; };
   // Whole-instruction witnesses, not byte matches inside call displacements.
   let has = |s: &str| stores.iter().any(|l| l.text == s);
   let bool_store = lines.iter().find_map(|l| l.text.strip_prefix("mov ")?.strip_suffix(",dl"));
   let Some(bool_store) = bool_store.filter(|s| s.starts_with("[rbp+")) else { return None; };
   if !lines.iter().any(|l| l.text == format!("movzx eax,byte ptr {bool_store}")) { return None; }
   if !has("mov [rsi+0E0h],al") || !has("mov byte ptr [rsi+98h],18h")
      || !has("mov qword ptr [rsi+0A0h],1") || !has("mov qword ptr [rsi+0A8h],0")
      || !has("mov qword ptr [rsi],0") || !has("mov qword ptr [rsi+58h],0")
      || pending != 0x40 { return None; }
   Some(vec![0, pending, 0x58])
}

pub(super) fn placeholder_builder(
   image: &Image<'_>, ctor: usize, inner: usize, pending: usize, slots: [usize; 2],
) -> Found<(usize, usize, usize)> {
   if state_slots(image, inner) != Some(vec![slots[0], pending, slots[1]]) {
      return Err("official FieldState constructor/placeholder layout disagrees".into());
   }
   // A native settings field's source call chain is `.new().value("customSounds")
   // .placeholder("Perk ID")`. Follow its actual ctor call and both literal loads;
   // neither an orphan type name nor a bare constructor-shaped function suffices.
   let leas = string_leas(image, &[b"customSounds", b"Perk ID"]);
   let mut candidates = Vec::new();
   for literal in image.find_bytes(b"Perk ID") {
      for &site in leas.get(&literal).into_iter().flatten() {
         let Some((start, end)) = image.function_bounds(site) else { continue; };
         let end = first_ret(image, start, end);
         if end - start > 0x100 { continue; }
         let calls = decoded_calls(image, start, end, 100);
         let [(_, new), (_, value), (_, placeholder)] = calls[..] else { continue; };
         if new != ctor { continue; }
         let body = image.read(start, end - start).ok_or("official field source unmapped")?;
         if !rip_leas(body, start).any(|(_, target)| image.read(target, 12) == Some(b"customSounds")) {
            continue;
         }
         let chain = Pattern::new("E8 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? 48 8D 5C 24 ?? 41 B9 0C 00 00 00 48 89 D9 48 89 FA E8 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? 41 B9 07 00 00 00 48 89 F1 48 89 DA E8");
         if chain.find_in(body).len() != 1 { continue; }
         let value_code = function_code(image, value, "official field value builder")?;
         let placeholder_code = function_code(image, placeholder, "official field placeholder builder")?;
         let value_calls = decoded_calls(image, value, value + value_code.len(), 150);
         let Some(&(_, from)) = value_calls.first() else { continue; };
         if !owned_string_from(image, from) { continue; }
         // The older consuming builders inline their copy. The current builders
         // call the same byte-copy routine as SharedString::from.
         let move_state = Pattern::new("B9 E8 00 00 00 48 89 DF F3 A4 48 89 D8");
         let inline_moves = [value_code, placeholder_code].map(|code| move_state.find_in(code).len());
         if inline_moves != [1, 1] {
            if inline_moves == [0, 0]
               && current_placeholder(image, value, value_code, placeholder, placeholder_code, from)
            {
               candidates.push((placeholder, 0xE8, from));
            }
            continue;
         }
         if Pattern::new("48 8D 8E 98 00 00 00").find_in(value_code).len() != 2
            || Pattern::new("48 8D 4E 40").find_in(value_code).len() != 2 { continue; }
         // Plain RichText is built from a static SharedString view in args2/3.
         // Native conversion clones it; the two existing rich options are dropped
         // by the same helper before their Some(1) discriminants/payloads replace them.
         let input = Pattern::new("48 89 55 60 48 89 CB 48 8D 55 A8 C6 42 08 18 4C 89 42 10 4C 89 4A 18 48 83 22 00");
         let second = Pattern::new("48 8B 4D 60 48 C7 41 58 01 00 00 00");
         let first = Pattern::new("48 8B 75 60 48 C7 06 01 00 00 00");
         if input.find_in(placeholder_code).len() != 1 || second.find_in(placeholder_code).len() != 1
            || first.find_in(placeholder_code).len() != 1 { continue; }
         let p_calls = decoded_calls(image, placeholder, placeholder + placeholder_code.len(), 200);
         let [(_, convert), (_, drop_second), (_, drop_first)] = p_calls[..] else { continue; };
         if drop_second != drop_first || !plain_rich_clone(image, convert) { continue; }
         let stores = phoenix_hook::x86::sret_stores(Abi::Win64, value_code, value);
         if stores.iter().any(|&(offset, len)| offset + len > 0xE8) { continue; }
         candidates.push((placeholder, 0xE8, from));
      }
   }
   candidates.sort_unstable();
   candidates.dedup();
   one("official FieldState RichText placeholder builder", &candidates)
}

/// Current Win64 settings keep the same FieldState and RichText layouts,
/// constructing the static view in place and copying the consumed state out.
fn current_placeholder(
   image: &Image<'_>, value: usize, value_code: &[u8], placeholder: usize,
   code: &[u8], from: usize,
) -> bool {
   // value(out, self, str_ptr, str_len) builds the same owned SharedString
   // used by text_get before writing the current and pending value slots.
   let value_input = Pattern::new("48 89 55 C0 48 89 CE 48 8D 4D C8 4C 89 C2 4D 89 C8 E8");
   let value_moves = Pattern::new("41 B8 E8 00 00 00 48 89 F1 48 89 FA E8 ?? ?? ?? ?? 48 89 F0");
   let [input] = value_input.find_in(value_code)[..] else { return false; };
   let [value_move] = value_moves.find_in(value_code)[..] else { return false; };
   let value_calls = decoded_calls(image, value, value + value_code.len(), 200);
   if value_calls.first() != Some(&(value + input + 17, from))
      || Pattern::new("48 8B 7D C0 48 8D 87 98 00 00 00").find_in(value_code).len() != 1
      || Pattern::new("48 8D 8F 98 00 00 00 48 89 41 10").find_in(value_code).len() != 1
      || Pattern::new("48 8D 4F 40").find_in(value_code).len() != 2
   {
      return false;
   }

   // The input view is tagged as static and directly keeps the provided
   // pointer and length. Each initialized option drops its old payload before
   // installing the new tag and moving that view into the native RichText.
   let input = Pattern::new("48 89 CE 48 8D 45 B8 C6 00 18 4C 89 40 08 4C 89 48 10 48 C7 40 F8 00 00 00 00 48 89 55 F0");
   let second = Pattern::new("48 83 7A 58 00 74 0E 48 8B 45 F0 48 8D 48 60 E8 ?? ?? ?? ?? 90 48 8B 4D F0 48 C7 41 58 01 00 00 00 48 C7 41 60 00 00 00 00 48 8D 55 B8 8A 02 88 41 68");
   let second_view = Pattern::new("48 8B 42 08 48 89 41 70 48 8B 42 10 48 89 41 78");
   let first = Pattern::new("48 83 39 00 74 12 48 8B 45 F0 48 8D 48 08 48 89 4D E8 E8 ?? ?? ?? ?? 90 48 8B 55 F0 48 C7 02 01 00 00 00 0F 10 45 B0 0F 10 4D C0 0F 10 55 D0 0F 11 42 08 0F 11 4A 18 0F 11 52 28 48 8B 45 E0 48 89 42 38");
   let moves = Pattern::new("41 B8 E8 00 00 00 48 89 F1 E8 ?? ?? ?? ?? 48 89 F0");
   let [a] = input.find_in(code)[..] else { return false; };
   let [b] = second.find_in(code)[..] else { return false; };
   let [c] = second_view.find_in(code)[..] else { return false; };
   let [d] = first.find_in(code)[..] else { return false; };
   let [e] = moves.find_in(code)[..] else { return false; };
   let boundaries: HashSet<_> = phoenix_hook::x86::disasm(code, placeholder, usize::MAX)
      .into_iter().map(|line| line.addr).collect();
   if !(a < b && b < c && c < d && d < e)
      || [a, b, c, d, e].iter().any(|offset| !boundaries.contains(&(placeholder + offset)))
   {
      return false;
   }

   let p_calls = decoded_calls(image, placeholder, placeholder + code.len(), 200);
   let [second_drop, first_drop, move_out] = p_calls[..] else { return false; };
   if second_drop.0 != placeholder + b + 15 || first_drop.0 != placeholder + d + 18
      || second_drop.1 != first_drop.1 || move_out.0 != placeholder + e + 9
      || !value_calls.contains(&(value + value_move + 12, move_out.1))
   {
      return false;
   }
   let Some(drop_code) = image.read(first_drop.1, 0x33) else { return false; };
   let drop = Pattern::new("48 83 39 00 74 13 48 8B 41 28 F0 48 FF 08 75 22 48 83 C1 28 E9 ?? ?? ?? ?? 80 79 08 19 72 13 48 8B 41 10 F0 48 FF 08 75 09 48 83 C1 10 E9 ?? ?? ?? ?? C3");
   let Ok(string_code) = function_code(image, from, "current owned SharedString constructor")
   else { return false; };
   drop.find_in(drop_code).as_slice() == [0]
      && decoded_calls(image, from, from + string_code.len(), 100)
         .last().is_some_and(|&(_, copy)| copy == move_out.1)
      && [(value, value_code), (placeholder, code)].iter().all(|&(addr, code)| {
         phoenix_hook::x86::sret_stores(Abi::Win64, code, addr)
            .into_iter().map(|(offset, len)| offset + len).max() == Some(0xE8)
      })
}

fn owned_string_from(image: &Image<'_>, func: usize) -> bool {
   let Ok(code) = function_code(image, func, "owned SharedString constructor") else { return false; };
   // Native compact-string construction precedes the Arc allocation path. Long
   // arbitrary input is copied into Arc storage rather than retained as a str view.
   let calls = decoded_calls(image, func, func + code.len(), 100);
   let Some(&(_, compact)) = calls.first() else { return false; };
   let Ok(short) = function_code(image, compact, "compact SharedString constructor") else { return false; };
   // Short input is inline. The compact helper may intern whitespace as tag18,
   // but that view must point into immutable image data, never the incoming str.
   let short_limit = Pattern::new("49 83 F8 18").find_in(short).len() == 1
      || Pattern::new("4C 89 C7 49 89 D0 48 89 CE 48 83 FF 18 73 ??").find_in(short).len() == 1;
   let short_inline = short_limit
      && Pattern::new("0F 11 46 01 40 88 3E").find_in(short).len() == 1;
   let intern = phoenix_hook::x86::disasm(short, compact, usize::MAX).windows(3).any(|lines| {
      lines[0].text.starts_with("lea rax,[")
         && lines[1].text == "add rax,r8"
         && lines[2].text == "mov byte ptr [rsi],18h"
         && lines[0].target.is_some_and(|target| image.segments.iter().any(|segment| {
            segment.contains(target) && !segment.writable && !segment.executable
         }))
   });
   short_inline && intern
      && Pattern::new("4C 89 C7 48 89 D3 48 89 CE").find_in(code).len() == 1
      && Pattern::new("48 8D 48 10 48 89 DA 49 89 F8 E8").find_in(code).len() == 1
      && Pattern::new("4C 89 76 08 4C 89 7E 10 C6 06 19").find_in(code).len() == 1
}

fn plain_rich_clone(image: &Image<'_>, func: usize) -> bool {
   let Ok(code) = function_code(image, func, "RichText clone") else { return false; };
   Pattern::new("48 83 3A 00").find_in(code).len() == 1
      && Pattern::new("48 8D 42 08 80 7A 08 19").find_in(code).len() == 1
      && Pattern::new("0F 11 46 08 48 83 26 00 48 89 F0").find_in(code).len() == 1
}

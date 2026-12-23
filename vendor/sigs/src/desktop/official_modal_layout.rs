//! Typed Modal setters that return through the shared Win64 copy routine.

use super::*;
use phoenix_hook::x86;

fn typed_copy(image: &Image<'_>, into_any: usize, size: usize) -> Found<usize> {
   let code = function_code(image, into_any, "Modal element conversion")?;
   let size = format!("mov r8d,{size:X}h");
   let entries: Vec<_> = x86::disasm(code, into_any, usize::MAX)
      .windows(2)
      .filter_map(|w| {
         (w[0].text == size && w[1].len == 5 && w[1].text.starts_with("call "))
            .then_some(w[1].target)
            .flatten()
      })
      .filter(|&entry| image.is_function(entry))
      .collect();
   one("Modal typed return copy", &entries)
}

pub(super) fn subtitle(image: &Image<'_>, size: usize, into_any: usize) -> Found<usize> {
   // The direct setter moves its SharedString argument. The String adapter
   // constructs one on the stack, then performs the same drop and overwrite.
   const DIRECT: Pattern = Pattern::new(concat!(
      "55 56 48 83 EC 48 48 8D 6C 24 40 48 C7 45 00 FE FF FF FF 4C 89 45 E8 48 89 CE ",
      "48 8D 82 ?? ?? ?? ?? 48 89 45 F0 48 89 55 F8 0F B6 82 ?? ?? ?? ?? 3C FF 74 26 ",
      "3C 19 72 22 48 8B 45 F8 48 8B 80 ?? ?? ?? ?? F0 48 FF 08 75 11 48 8B 45 F8 ",
      "48 8D 88 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 48 8B 4D E8 48 8B 41 10 48 8B 55 F0 ",
      "48 89 42 10 0F 10 01 0F 11 02 41 B8 ?? ?? ?? ?? 48 89 F1 48 8B 55 F8 ",
      "E8 ?? ?? ?? ?? 48 89 F0 48 83 C4 48 5E 5D C3"
   ));
   const ADAPTER: Pattern = Pattern::new(concat!(
      "48 8B 55 C8 48 8D 82 ?? ?? ?? ?? 48 89 45 F0 0F B6 82 ?? ?? ?? ?? 3C FF 74 23 3C 19 72 1F ",
      "48 8B 82 ?? ?? ?? ?? F0 48 FF 08 75 12 48 8D 8A ?? ?? ?? ?? 48 89 D7 E8 ?? ?? ?? ?? ",
      "48 89 FA 48 8B 45 E0 48 8B 4D F0 48 89 41 10 0F 28 45 D0 0F 11 01 ",
      "41 B8 ?? ?? ?? ?? 48 89 F1 E8 ?? ?? ?? ?? 48 89 F0 48 83 C4 70 5F 5E 5D C3"
   ));
   let copy = typed_copy(image, into_any, size)?;
   let calls = call_index(image);
   let mut direct = Vec::new();
   let mut adapters = HashSet::new();
   for (start, end) in copy_returners(image, size, 0x180) {
      let Some(code) = image.read(start, end - start) else {
         continue;
      };
      let (adapted, base, displacements, release, transfer) =
         if code.len() == 0x8c && DIRECT.find_in(code) == [0] {
            (false, start, [0x1d, 0x2c, 0x3f, 0x50], 0x55, 0x7e)
         } else if code.len() == 0xce && ADAPTER.find_in(code) == [0x65] {
            (true, start + 0x65, [7, 0x12, 0x21, 0x2e], 0x36, 0x5a)
         } else {
            continue;
         };
      let [offset, tag, heap, drop_arg] = displacements.map(|d| imm32(image, base + d));
      let (Some(field), Some(drop)) = (offset, rel32_target(image, base + release)) else {
         continue;
      };
      if field + 24 > size
         || field % 8 != 0
         || tag != Some(field)
         || heap != Some(field + 8)
         || drop_arg != heap
         || !image.is_function(drop)
         || rel32_target(image, base + transfer) != Some(copy)
         || imm32(image, start + if adapted { 0xb7 } else { 0x72 }) != Some(size)
      {
         continue;
      }
      let count = calls.sites(start).count();
      if !adapted {
         direct.push((count, (field, drop)));
      } else if count > 0 {
         adapters.insert((field, drop));
      }
   }
   direct.sort_unstable_by(|a, b| b.cmp(a));
   if let [(count, witness), rest @ ..] = direct.as_slice()
      && *count > 0
      && rest.first().is_none_or(|(second, _)| *count >= 4 * second)
      && adapters.len() == 1
      && adapters.contains(witness)
   {
      return Ok(witness.0);
   }
   Err("Modal subtitle setter and String adapter did not agree".to_owned())
}

pub(super) fn on_close(image: &Image<'_>, size: usize, into_any: usize) -> Found<usize> {
   // Release the former Rc, replace both halves of the incoming Rc<dyn Fn>,
   // and return the same typed Modal through the caller's result pointer.
   const STORE: Pattern = Pattern::new(concat!(
      "48 85 C0 74 16 48 FF 08 75 11 48 8B 45 ?? 48 8D 88 ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 ",
      "48 8B 55 ?? 48 8B 45 ?? 48 89 82 ?? ?? ?? ?? 48 8D 05 ?? ?? ?? ?? ",
      "48 89 82 ?? ?? ?? ?? 41 B8 ?? ?? ?? ?? 48 89 F1 E8 ?? ?? ?? ?? 48 89 F0"
   ));

   let copy = typed_copy(image, into_any, size)?;
   let mut votes = HashMap::new();
   for (start, end) in copy_returners(image, size, 0x180) {
      let Some(code) = image.read(start, end - start) else {
         continue;
      };
      let hits = STORE.find_in(code);
      let [hit] = hits.as_slice() else { continue };
      let at = start + hit;
      let Some(field) = imm32(image, at + 38) else {
         continue;
      };
      let Some(vtable) = rel32_target(image, at + 45) else {
         continue;
      };
      let Some(f) = image.read_usize(vtable + 0x28) else {
         continue;
      };
      if field + 16 > size
         || field % 8 != 0
         || code[hit + 13] != code[hit + 30]
         || imm32(image, at + 17) != Some(field)
         || imm32(image, at + 52) != Some(field + 8)
         || imm32(image, at + 58) != Some(size)
         || rel32_target(image, at + 66) != Some(copy)
         || image.read_usize(vtable + 0x20) != Some(f)
         || !image.is_code(f)
      {
         continue;
      }
      let lines = x86::disasm(code, start, usize::MAX);
      let Ok(boundary) = lines.binary_search_by_key(&at, |line| line.addr) else {
         continue;
      };
      let slot = format!("mov [rbp-{:X}h],rdi", 256 - usize::from(code[hit + 30]));
      let old = format!("mov rax,[rdi+{field:X}h]");
      if !lines[..boundary].iter().any(|line| line.text == slot)
         || !lines[..boundary]
            .last()
            .is_some_and(|line| line.text == old)
         || !lines[..boundary]
            .windows(2)
            .any(|w| w[0].text == "mov rdi,rdx" && w[1].text == "mov rsi,rcx")
      {
         continue;
      }
      *votes.entry(field).or_default() += 1;
   }
   let mut ranked: Vec<_> = votes
      .into_iter()
      .map(|(field, count)| (count, field))
      .collect();
   ranked.sort_unstable_by(|a, b| b.cmp(a));
   clear_winner("Modal on_close copied Rc", &ranked, 4)
}

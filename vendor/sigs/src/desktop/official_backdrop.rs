//! Win64 backdrop registration when rustc inlines the listener vector append.

use super::*;
use phoenix_hook::x86;

const REGISTRATION: Pattern = Pattern::new(concat!(
   // Keep Interactivity in RSI, and move the capture and button into Box storage.
   "55 41 56 56 57 53 48 83 EC 60 48 8D 6C 24 60 48 C7 45 F8 FE FF FF FF ",
   "48 89 CE 88 55 E8 41 0F 10 00 41 0F 10 48 10 0F 29 45 C0 0F 29 4D D0 ",
   "49 8B 40 20 48 89 45 E0 E8 ?? ?? ?? ?? B9 30 00 00 00 BA 08 00 00 00 ",
   "E8 ?? ?? ?? ?? 48 85 C0 74 72 48 89 C7 0F 28 45 C0 0F 28 4D D0 ",
   "0F 28 55 E0 0F 11 50 20 0F 11 48 10 0F 11 00 48 89 45 C0 ",
   // Append the data and vtable together, growing only when len equals cap.
   "4C 8D 35 ?? ?? ?? ?? 4C 89 75 C8 48 8B 9E ?? ?? ?? ?? 48 3B 9E ?? ?? ?? ?? ",
   "75 0D 48 8D 8E ?? ?? ?? ?? E8 ?? ?? ?? ?? 90 48 8B 86 ?? ?? ?? ?? ",
   "48 89 D9 48 C1 E1 04 48 89 3C 08 4C 89 74 08 08 48 FF C3 48 89 9E ?? ?? ?? ?? ",
   "48 83 C4 60 5B 5F 5E 41 5E 5D C3 B9 08 00 00 00 BA 30 00 00 00 E8 ?? ?? ?? ?? 90 0F 0B"
));

const GROW_ONE: Pattern = Pattern::new(concat!(
   "48 83 EC 28 48 8B 11 48 C7 44 24 20 10 00 00 00 41 B8 01 00 00 00 ",
   "41 B9 08 00 00 00 E8 ?? ?? ?? ?? 48 83 F8 FF 75 05 48 83 C4 28 C3 ",
   "48 89 C1 E8 ?? ?? ?? ?? 0F 0B"
));

const BOX_PUSH: Pattern = Pattern::new(concat!(
   "55 41 56 56 57 53 48 83 EC 40 48 8D 6C 24 40 48 C7 45 F8 FE FF FF FF ",
   "4C 89 C7 48 89 D3 48 89 CE 48 89 55 E8 4C 89 45 F0 4C 8B 71 10 4C 3B 31 ",
   "75 09 48 89 F1 E8 ?? ?? ?? ?? 90 48 8B 46 08 4C 89 F1 48 C1 E1 04 ",
   "48 89 1C 08 48 89 7C 08 08 49 FF C6 4C 89 76 10 48 83 C4 40 5B 5F 5E 41 5E 5D C3"
));

// Bubble, compare the event and captured button, then call is_hovered with
// the incoming hitbox (R9) and fifth argument. Both forms clear the event
// propagation byte on the sixth argument using the stack frame they opened.
macro_rules! listener_guard {
   ($prologue:literal, $event_args:literal, $capture:literal, $dispatch:literal) => {
      Pattern::new(concat!(
         $prologue,
         " 45 84 C0 0F 85 ?? ?? ?? ?? ",
         $event_args,
         " 8A 42 10 89 C1 80 E9 02 0F B6 D1 41 B8 03 00 00 00 41 0F 42 D0 ",
         $capture,
         " 41 89 CA 41 80 EA 02 45 0F B6 D2 45 0F 42 D0 44 38 D2 ",
         "75 ?? 80 FA 03 75 07 30 C1 F6 C1 01 75 ?? ",
         $dispatch
      ))
   };
}

const LISTENER: Pattern = listener_guard!(
   "56 57 48 83 EC 48",
   "48 89 D7 48 89 CE",
   "8A 4E 28",
   "48 8B 94 24 80 00 00 00 4C 89 C9 E8 ?? ?? ?? ?? 84 C0 74 ?? 48 8B 94 24 88 00 00 00 31 C0 88 82 ?? ?? ?? ??"
);
const LISTENER_WITH_FOCUS: Pattern = listener_guard!(
   "41 57 41 56 56 57 55 53 48 83 EC 48",
   "48 89 D6 48 89 CF",
   "8A 4F 28",
   "48 8B 9C 24 A0 00 00 00 4C 89 C9 48 89 DA E8 ?? ?? ?? ?? 84 C0 74 ?? 4C 8B B4 24 A8 00 00 00 31 ED 41 88 AE ?? ?? ?? ??"
);

fn call(image: &Image<'_>, at: usize) -> Option<usize> {
   let op = image.read(at, 5)?;
   (op[0] == 0xe8)
      .then(|| rel32_target(image, at + 1))
      .flatten()
      .filter(|&target| image.is_function(target))
}

fn entry_code<'a>(image: &'a Image<'_>, entry: usize, max: usize) -> Option<&'a [u8]> {
   let (start, end) = image.function_bounds(entry)?;
   (start == entry && end - start <= max)
      .then(|| image.read(start, end - start))
      .flatten()
}

fn typed_listener(image: &Image<'_>, table: usize) -> Option<(usize, usize)> {
   if image.read_usize(table + 8)? != 0x30 || image.read_usize(table + 16)? != 8 {
      return None;
   }
   let entry = image.read_usize(table + 0x28)?;
   if image.read_usize(table + 0x20)? != entry {
      return None;
   }
   let code = entry_code(image, entry, 0x100)?;
   let (phase, button, hover, app, return_path, epilogue): (_, _, _, _, _, &[u8]) =
      if LISTENER.find_in(code) == [0] {
         (
            0x09,
            0x3f,
            0x58,
            0x6d,
            0x95,
            &[0x48, 0x83, 0xc4, 0x48, 0x5f, 0x5e, 0xc3],
         )
      } else if LISTENER_WITH_FOCUS.find_in(code) == [0] {
         (
            0x0f,
            0x45,
            0x61,
            0x77,
            0xb6,
            &[
               0x48, 0x83, 0xc4, 0x48, 0x5b, 0x5d, 0x5f, 0x5e, 0x41, 0x5e, 0x41, 0x5f, 0xc3,
            ],
         )
      } else {
         return None;
      };
   let skip = |offset: usize| {
      let displacement = image.read(entry + offset + 1, 1)?[0].cast_signed();
      (offset + 2).checked_add_signed(isize::from(displacement))
   };
   if code.get(return_path..) != Some(epilogue)
      || rel32_target(image, entry + phase + 2)? != entry + return_path
      || skip(button)? != return_path
      || skip(button + 0xc)? != return_path
      || skip(hover + 7)? != return_path
   {
      return None;
   }
   let hitbox_is_hovered = call(image, entry + hover)?;
   let propagate_event = imm32(image, entry + app)?;
   (propagate_event < 0x10000).then_some((hitbox_is_hovered, propagate_event))
}

fn registration(
   image: &Image<'_>,
   entry: usize,
   div: &DivLayout,
) -> Option<(usize, usize, usize, usize)> {
   let code = entry_code(image, entry, 0xd3)?;
   if code.len() != 0xd3 || REGISTRATION.find_in(code) != [0] {
      return None;
   }
   let vector = imm32(image, entry + 0x82)?;
   if vector + 0x18 > div.interactivity_size
      || vector % 8 != 0
      || imm32(image, entry + 0x7b)? != vector + 0x10
      || imm32(image, entry + 0x8b)? != vector
      || imm32(image, entry + 0x98)? != vector + 8
      || imm32(image, entry + 0xb2)? != vector + 0x10
   {
      return None;
   }
   let grow = call(image, entry + 0x8f)?;
   let grow_code = entry_code(image, grow, 0x36)?;
   if grow_code.len() != 0x36 || GROW_ONE.find_in(grow_code) != [0] {
      return None;
   }
   let (hover, propagate) = typed_listener(image, rel32_target(image, entry + 0x70)?)?;
   Some((vector, grow, hover, propagate))
}

fn stack_operand<'a>(line: &'a x86::Line, register: &str) -> Option<&'a str> {
   line
      .text
      .strip_prefix("lea ")?
      .strip_prefix(register)?
      .strip_prefix(',')
      .filter(|operand| operand.starts_with("[rbp") && operand.ends_with(']'))
}

// The ElementId setter moves the same Div into its return storage. Its
// Interactivity accessor must be the one used by all three registrations.
fn backdrop_identity(image: &Image<'_>, entry: usize, div: &DivLayout) -> Option<(usize, usize)> {
   const ID: Pattern = Pattern::new(concat!(
      "55 56 48 83 EC 78 48 8D 6C 24 70 48 C7 45 00 FE FF FF FF 48 89 CE ",
      "49 8B 40 20 48 89 45 D0 41 0F 10 00 4C 89 45 E8 41 0F 10 48 10 ",
      "0F 29 4D C0 0F 29 45 B0 C6 45 FF 01 48 89 55 E0 48 89 D1 E8 ?? ?? ?? ?? ",
      "90 48 89 C1 48 05 ?? ?? ?? ?? 48 89 45 F0 80 B9 ?? ?? ?? ?? FF 74 0A ",
      "48 8B 4D F0 E8 ?? ?? ?? ?? 90 48 8B 4D E8 48 8B 41 20 48 8B 55 F0 ",
      "48 89 42 20 0F 10 01 0F 10 49 10 0F 11 4A 10 0F 11 02"
   ));
   // Match the final copy separately to validate the Div size and its routine.
   const MOVE: Pattern = Pattern::new(
      "41 B8 ?? ?? ?? ?? 48 89 F1 48 8B 55 E0 E8 ?? ?? ?? ?? 48 89 F0 48 83 C4 78 5E 5D C3",
   );
   let code = entry_code(image, entry, 0x9e)?;
   let accessor = call(image, entry + 0x3e)?;
   let field = imm32(image, entry + 0x49)?;
   if code.len() != 0x9e
      || ID.find_in(&code[..0x82]) != [0]
      || MOVE.find_in(code) != [0x82]
      || imm32(image, entry + 0x53)? != field
      || field + 0x28 > div.interactivity_size
      || imm32(image, entry + 0x84)? != div.size
      || !interactivity_accessor(image, accessor, div)
   {
      return None;
   }
   Some((accessor, call(image, entry + 0x8f)?))
}

fn bind(
   image: &Image<'_>,
   entry: usize,
   div: &DivLayout,
   accessor: usize,
   copy: usize,
) -> Option<(usize, usize, usize, usize)> {
   const FORWARD: Pattern = Pattern::new(
      "48 89 ?? E8 ?? ?? ?? ?? 90 C6 85 ?? ?? ?? ?? 00 4C 8D 85 ?? ?? ?? ?? 48 89 C1 B2 ?? E8 ?? ?? ?? ??",
   );
   let code = entry_code(image, entry, 0x400)?;
   let lines = x86::disasm(code, entry, usize::MAX);
   let registers = FORWARD.find_in(code);
   if registers.len() != 3 {
      return None;
   }

   let mut buttons = 0u8;
   let mut verified = None;
   for offset in registers {
      let at = entry + offset;
      let first = lines.binary_search_by_key(&at, |line| line.addr).ok()?;
      let owner = match lines[first].text.as_str() {
         "mov rcx,rbx" => "rbx",
         "mov rcx,rdi" => "rdi",
         _ => return None,
      };
      // Each Interactivity lookup receives the original Div moved by the
      // same native copy routine and with the validated Div extent.
      let move_size = format!("mov r8d,{:X}h", div.size);
      let dest = format!("mov rcx,{owner}");
      let moved = lines[..first]
         .iter()
         .rposition(|line| line.target == Some(copy))?;
      let move_args = lines.get(moved.checked_sub(3)?..moved)?;
      if call(image, at + 3)? != accessor
         || !move_args.iter().any(|line| line.text == move_size)
         || !move_args.iter().any(|line| line.text == dest)
      {
         return None;
      }
      let button = code[offset + 27];
      if !(2..=4).contains(&button) || buttons & (1 << button) != 0 {
         return None;
      }
      buttons |= 1 << button;
      let found = registration(image, call(image, at + 28)?, div)?;
      if verified.is_some_and(|previous| previous != found) {
         return None;
      }
      verified = Some(found);
   }
   verified
}

pub(super) fn locate(
   image: &Image<'_>,
   overlay: usize,
   overlay_end: usize,
   anchor: usize,
   div: &DivLayout,
) -> Found<Dismiss> {
   const ELEMENT_ID: Pattern =
      Pattern::new("41 C6 40 10 18 48 8D 05 ?? ?? ?? ?? 49 89 40 18 49 C7 40 20 08 00 00 00");
   const CAPTURE: Pattern = Pattern::new(concat!(
      "4C 8D 85 ?? ?? ?? ?? 49 89 40 28 0F 28 85 ?? ?? ?? ?? 0F 28 8D ?? ?? ?? ?? ",
      "41 0F 11 48 18 41 0F 11 40 08 44 88 BD ?? ?? ?? ?? 49 89 30"
   ));
   let end = overlay_end.min(anchor + 0x400);
   let code = image
      .read(overlay, end - overlay)
      .ok_or("backdrop owner unreadable")?;
   let lines = x86::disasm(code, overlay, usize::MAX);
   let index = lines
      .binary_search_by_key(&anchor, |line| line.addr)
      .map_err(|_| "backdrop literal is not a decoded instruction")?;
   let id_setup = (anchor - overlay)
      .checked_sub(5)
      .ok_or("backdrop ElementId is truncated")?;
   if ELEMENT_ID.find_in(&code[id_setup..]).first() != Some(&0) {
      return Err("backdrop ElementId materialization not found".to_owned());
   }

   let call_index = lines[index..]
      .iter()
      .position(|line| line.text.starts_with("call "))
      .map(|offset| index + offset)
      .ok_or("backdrop ElementId setter not called")?;
   let output =
      stack_operand(&lines[call_index - 2], "rcx").ok_or("backdrop Div output missing")?;
   let input = stack_operand(&lines[call_index - 1], "rdx").ok_or("backdrop Div input missing")?;
   let id = call(image, lines[call_index].addr).ok_or("backdrop setter is not a native entry")?;
   let (accessor, copy) =
      backdrop_identity(image, id, div).ok_or("backdrop Div ID ownership unverified")?;
   let mut hits = Vec::new();
   for window in lines[call_index + 1..].windows(18) {
      let Some(start) = stack_operand(&window[0], "r8") else {
         continue;
      };
      if start != input
         || stack_operand(&window[16], "rdx") != Some(output)
         || stack_operand(&window[15], "rcx").is_none()
         || CAPTURE
            .find_in(&code[window[0].addr - overlay..window[15].addr - overlay])
            .first()
            != Some(&0)
         || !window[8..15].iter().all(|line| {
            line.text.starts_with("mov byte ptr [rbp")
               || (line.text.starts_with("mov [rbp") && line.text.ends_with("],al"))
               || line.text == "mov al,1"
         })
      {
         continue;
      }
      if let Some(entry) = call(image, window[17].addr)
         && let Some(proof) = bind(image, entry, div, accessor, copy)
      {
         hits.push(proof);
      }
   }
   let (mouse_down_listeners, grow, hitbox_is_hovered, propagate_event) =
      one("backdrop inline mouse-down registrations", &hits)?;

   // Identical standalone instantiations share the same grow call. Any of
   // these bodies has the three-argument fat-pointer ABI, so use the first.
   let listener_push = callers(image, grow)
      .into_iter()
      .filter(|&entry| {
         entry_code(image, entry, 0x60).is_some_and(|code| {
            code.len() == 0x60
               && BOX_PUSH.find_in(code) == [0]
               && call(image, entry + 0x34) == Some(grow)
         })
      })
      .min()
      .ok_or("backdrop boxed listener push not found")?;
   Ok(Dismiss {
      mouse_down_listeners,
      listener_push,
      hitbox_is_hovered,
      propagate_event,
   })
}

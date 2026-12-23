//! Narrow Windows-x64 relocated-prefix unwind registration. No generic relocation fallback.
use super::{Image, absolute_jump, alloc_exec, windows_flush, windows_protect};
use crate::pattern::Pattern;
use std::{ffi::c_void, mem, ptr};

const PREFIX_LEN: usize = 19;
const CONTINUATION_LEN: usize = 13;
const PUSHES: [u8; 12] = [
   0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53,
];
const SAVES: [(u8, u8); 8] = [
   (1, 5),
   (3, 15),
   (5, 14),
   (7, 13),
   (9, 12),
   (10, 6),
   (11, 7),
   (12, 3),
];
const DIRECT_PREFIX: [u8; 16] = [
   0x56, 0x48, 0x83, 0xec, 0x70, 0x48, 0x89, 0xce, 0x48, 0x8b, 0x84, 0x24, 0xa0, 0x00, 0x00, 0x00,
];
const DIRECT_SAVES: [(u8, u8); 1] = [(1, 6)];
const EIGHT_BOUNDARIES: [usize; 11] = [0, 1, 3, 5, 7, 9, 10, 11, 12, 19, 29];
const DIRECT_BOUNDARIES: [usize; 6] = [0, 1, 5, 8, 16, 26];

#[derive(Clone, Copy)]
struct PrefixProfile {
   len: usize,
   allocation: u32,
   allocation_end: u8,
   saves: &'static [(u8, u8)],
   boundaries: &'static [usize],
   direct: bool,
}
impl PrefixProfile {
   fn parse(prefix: &[u8]) -> Result<Self, &'static str> {
      if prefix == DIRECT_PREFIX {
         return Ok(Self {
            len: DIRECT_PREFIX.len(),
            allocation: 0x70,
            allocation_end: 5,
            saves: &DIRECT_SAVES,
            boundaries: &DIRECT_BOUNDARIES,
            direct: true,
         });
      }
      // Preserve the original eight-push family's exact bytes and allocation restrictions.
      if prefix.len() != PREFIX_LEN
         || prefix[..12] != PUSHES
         || prefix[12..15] != [0x48, 0x81, 0xec]
      {
         return Err("unsupported push/stack prefix family");
      }
      let allocation = word(prefix, 15)?;
      if allocation == 0 || allocation >= 4096 || allocation % 16 != 8 {
         return Err("unsupported fixed stack allocation");
      }
      Ok(Self {
         len: PREFIX_LEN,
         allocation,
         allocation_end: PREFIX_LEN as u8,
         saves: &SAVES,
         boundaries: &EIGHT_BOUNDARIES,
         direct: false,
      })
   }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RuntimeFunction {
   begin: u32,
   end: u32,
   unwind: u32,
}
// SDK x64 CONTEXT integer block at 0x78, RIP at 0xf8, size 0x4d0/alignment16.
// Only integer push/allocation unwind operations are registered by this helper.
#[repr(C, align(16))]
struct Context {
   prefix: [u8; 0x78],
   registers: [u64; 17],
   tail: [u8; 0x3d0],
}
const _: () = assert!(size_of::<Context>() == 0x4d0);
const _: () = assert!(std::mem::offset_of!(Context, registers) == 0x78);
#[link(name = "kernel32")]
unsafe extern "system" {
   fn RtlAddFunctionTable(table: *mut RuntimeFunction, count: u32, base: u64) -> u8;
   fn RtlDeleteFunctionTable(table: *mut RuntimeFunction) -> u8;
   fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> i32;
   fn RtlLookupFunctionEntry(pc: u64, base: *mut u64, history: *mut c_void)
   -> *mut RuntimeFunction;
   fn RtlVirtualUnwind(
      kind: u32,
      base: u64,
      pc: u64,
      entry: *const RuntimeFunction,
      context: *mut Context,
      data: *mut *mut c_void,
      frame: *mut u64,
      pointers: *mut c_void,
   ) -> *mut c_void;
}
fn continuation(to: usize) -> [u8; CONTINUATION_LEN] {
   let mut code = [0u8; CONTINUATION_LEN];
   code[..2].copy_from_slice(&[0x49, 0xbb]); // MOV R11, imm64.
   code[2..10].copy_from_slice(&to.to_le_bytes());
   code[10..].copy_from_slice(&[0x41, 0xff, 0xe3]); // JMP R11 (REX.B, no REX.W).
   code
}
fn error(addr: usize, text: &str) -> crate::Error {
   crate::Error::Attach {
      backend: "inline-unwind",
      target: addr,
      message: text.to_owned(),
   }
}
fn mapped(image: &Image<'_>, addr: usize, len: usize) -> Result<Vec<u8>, &'static str> {
   let expected = image
      .read(addr, len)
      .ok_or("unwind range unavailable in image")?;
   let actual = crate::x86::read_memory(addr, len)
      .filter(|b| b.len() == len)
      .ok_or("unwind range unavailable in live mapping")?;
   if actual != expected {
      return Err("live code/unwind bytes differ from image");
   }
   Ok(actual)
}
fn word(bytes: &[u8], at: usize) -> Result<u32, &'static str> {
   Ok(u32::from_le_bytes(
      bytes
         .get(at..at.checked_add(4).ok_or("unwind offset overflow")?)
         .ok_or("truncated unwind field")?
         .try_into()
         .map_err(|_| "unwind field width")?,
   ))
}
fn add(base: usize, delta: usize) -> Result<usize, &'static str> {
   base.checked_add(delta).ok_or("unwind address overflow")
}

/// The original array is walked only to validate/truncate v1 operations. The relocated prefix
/// supports PUSH_NONVOL and one canonical ALLOC_SMALL/LARGE only; later original operations
/// are never copied. Chains, machine frames, v2/v3 opcodes and malformed operands are rejected.
fn plan(
   image: &Image<'_>,
   addr: usize,
   prefix: &[u8],
   mut read: impl FnMut(usize, usize) -> Result<Vec<u8>, &'static str>,
) -> Result<Vec<u8>, &'static str> {
   if image.pointer_width != 8 {
      return Err("requires PE64 unwind metadata");
   }
   let profile = PrefixProfile::parse(prefix)?;
   let allocation = profile.allocation;
   let (base, pdata, bytes) = image
      .pdata
      .ok_or("original PE unwind directory unavailable")?;
   // The pinned Phoenix exception directory is 24,326,772 bytes (2,027,231 entries).
   // Keep a bounded scan without rejecting that independently measured valid directory size.
   if bytes == 0 || bytes % 12 != 0 || bytes > 32 * 1024 * 1024 || pdata % 4 != 0 {
      return Err("unsupported original PE unwind directory");
   }
   let table = read(pdata, bytes)?;
   let rva = u32::try_from(
      addr
         .checked_sub(base)
         .ok_or("original function before image")?,
   )
   .map_err(|_| "original function RVA exceeds 32 bits")?;
   let mut found = None;
   let mut previous = None;
   for entry in table.chunks_exact(12) {
      let begin = word(entry, 0)?;
      let end = word(entry, 4)?;
      // Native Phoenix contains duplicate begins for unrelated entries (e.g. RVA1329B040).
      // Sorted means nondecreasing; target containment below must still be exactly unique.
      if begin >= end || previous.is_some_and(|p| begin < p) {
         return Err("ambiguous or unsorted original unwind table");
      }
      previous = Some(begin);
      if begin <= rva && rva < end {
         if begin != rva || found.is_some() {
            return Err("ambiguous original function boundary");
         }
         found = Some((end, word(entry, 8)?));
      }
   }
   let (end, unwind) = found.ok_or("exact original unwind entry unavailable")?;
   if unwind % 4 != 0 || end - rva < profile.len as u32 {
      return Err("unsupported original unwind address/range");
   }
   let unwind_addr = add(base, unwind as usize)?;
   let header = read(unwind_addr, 4)?;
   let flags = header[0] >> 3;
   if profile.direct {
      // File-derived exact direct-row form: no EH handler/frame register, a five-byte
      // native prologue, ALLOC_SMALL112 and PUSH RSI. The two copied MOVs are stack-neutral.
      if header != [1, 5, 2, 0] {
         return Err("direct-row original unwind header changed");
      }
   } else if header[0] & 7 != 1
      || flags & !3 != 0
      || header[1] < PREFIX_LEN as u8
      || u32::from(header[1]) > end - rva
   {
      return Err("unsupported original unwind version/chain/prologue");
   }
   let codes = read(add(unwind_addr, 4)?, usize::from(header[2]) * 2)?;
   let mut selected = Vec::new();
   let mut index = 0;
   let mut last = u8::MAX;
   let mut frame_seen = false;
   while index < codes.len() {
      let offset = codes[index];
      let op = codes[index + 1] & 15;
      let info = codes[index + 1] >> 4;
      if offset == 0 || offset > header[1] || offset > last {
         return Err("invalid unwind code ordering");
      }
      last = offset;
      let slots = match (op, info) {
         (0, 3 | 5 | 6 | 7 | 12..=15) | (2, _) => 1,
         (1, 0) | (4, 3 | 5 | 6 | 7 | 12..=15) | (8, 6..=15) => 2,
         (1, 1) | (5, 3 | 5 | 6 | 7 | 12..=15) | (9, 6..=15) => 3,
         (3, 0) if header[3] & 15 != 0 && offset > profile.len as u8 && !frame_seen => {
            frame_seen = true;
            1
         }
         _ => return Err("unsupported original unwind operation"),
      };
      let end = index + slots * 2;
      let operation = codes.get(index..end).ok_or("truncated unwind operation")?;
      if offset <= profile.len as u8 {
         selected.extend_from_slice(operation);
      }
      index = end;
   }
   if (header[3] & 15 != 0) != frame_seen || header[3] & 15 == 0 && header[3] >> 4 != 0 {
      return Err("original frame-register metadata disagrees");
   }
   let mut expected = vec![profile.allocation_end];
   if allocation <= 128 {
      expected.push((((allocation / 8 - 1) as u8) << 4) | 2);
   } else {
      expected.push(1);
      expected.extend_from_slice(&((allocation / 8) as u16).to_le_bytes());
   }
   for (offset, reg) in profile.saves.iter().rev() {
      expected.extend_from_slice(&[*offset, reg << 4]);
   }
   if selected != expected {
      return Err("original unwind codes disagree with exact prefix");
   }
   // FF25 failed native verification even with the whole fragment marked as prologue.
   // Use only the explicit R11-scratch continuation, and verify it natively below.
   let length = profile.len + CONTINUATION_LEN;
   let mut output = vec![
      1,
      u8::try_from(length).map_err(|_| "trampoline prologue exceeds 255 bytes")?,
      u8::try_from(selected.len() / 2).map_err(|_| "too many trampoline unwind slots")?,
      0,
   ];
   output.extend(selected);
   while output.len() % 4 != 0 {
      output.push(0);
   }
   Ok(output)
}

struct Registered {
   base: usize,
   continuation: usize,
   table: *mut RuntimeFunction,
   registered: bool,
}
impl Drop for Registered {
   fn drop(&mut self) {
      // Before publication only: unregister failure must retain all addresses the OS may read.
      if self.registered && unsafe { RtlDeleteFunctionTable(self.table) } == 0 {
         return;
      }
      unsafe { VirtualFree(self.base as *mut c_void, 0, 0x8000) };
   }
}
impl Registered {
   fn new(image: &Image<'_>, addr: usize, prefix: &[u8]) -> Result<Self, &'static str> {
      let unwind = plan(image, addr, prefix, |at, len| mapped(image, at, len))?;
      let mut code = prefix.to_vec();
      let continuation_at = add(addr, prefix.len())?;
      code.extend(continuation(continuation_at));
      let unwind_at = code.len().next_multiple_of(4);
      let table_at = add(unwind_at, unwind.len())?.next_multiple_of(4);
      let total = add(table_at, size_of::<RuntimeFunction>())?;
      let end = u32::try_from(code.len()).map_err(|_| "trampoline end RVA overflow")?;
      let unwind_rva = u32::try_from(unwind_at).map_err(|_| "trampoline unwind RVA overflow")?;
      let base = alloc_exec(0, total).ok_or("trampoline allocation failed")?;
      let mut value = Self {
         base,
         continuation: continuation_at,
         table: ptr::null_mut(),
         registered: false,
      };
      value.table = add(base, table_at)? as *mut RuntimeFunction;
      // SAFETY: fresh allocation is writable and contains each checked, aligned subrange.
      unsafe {
         ptr::copy_nonoverlapping(code.as_ptr(), base as *mut u8, code.len());
         ptr::copy_nonoverlapping(unwind.as_ptr(), (base + unwind_at) as *mut u8, unwind.len());
         value.table.write(RuntimeFunction {
            begin: 0,
            end,
            unwind: unwind_rva,
         });
      }
      windows_flush(base, code.len()).map_err(|_| "trampoline instruction-cache flush failed")?;
      windows_protect(base, total, 0x20).map_err(|_| "trampoline RX protection failed")?;
      // SAFETY: code, table and unwind data are immutable and stay mapped until successful
      // unregister before publication, or for process lifetime after any patch attempt.
      if unsafe { RtlAddFunctionTable(value.table, 1, base as u64) } == 0 {
         return Err("trampoline function-table registration failed");
      }
      value.registered = true;
      verify(&value, PrefixProfile::parse(prefix)?)?;
      Ok(value)
   }
}

/// A bounded synthetic context check before any original-entry patch. Both exact families
/// cover every displaced instruction boundary and their MOV R11/JMP R11 continuation.
fn verify(value: &Registered, profile: PrefixProfile) -> Result<(), &'static str> {
   let allocation = profile.allocation;
   if allocation >= 4096 {
      return Err("unwind self-check allocation unsupported");
   }
   let saved = [0x505u64, 0xf0f, 0xe0e, 0xd0d, 0xc0c, 0x606, 0x707, 0x303];
   let registers = [5usize, 15, 14, 13, 12, 6, 7, 3];
   for &offset in profile.boundaries {
      let mut image_base = 0;
      if unsafe {
         RtlLookupFunctionEntry(
            (value.base + offset) as u64,
            &raw mut image_base,
            ptr::null_mut(),
         )
      } != value.table
         || image_base != value.base as u64
      {
         return Err("registered trampoline lookup mismatch");
      }
      // 4800 bytes below the synthetic entry cover every supported allocation (<4096),
      // eight pushes and the caller's return slot. No native/client stack is inspected.
      let mut stack = [0u64; 640];
      let entry = unsafe { stack.as_mut_ptr().add(600) } as usize;
      unsafe { (entry as *mut u64).write(0x1234_5678_9abc_def0) };
      let pushed = profile
         .saves
         .iter()
         .take_while(|(end, _)| usize::from(*end) <= offset)
         .count();
      for (index, (_, reg)) in profile.saves.iter().take(pushed).enumerate() {
         let value = saved[registers
            .iter()
            .position(|r| *r == usize::from(*reg))
            .unwrap()];
         unsafe { ((entry - (index + 1) * 8) as *mut u64).write(value) };
      }
      let mut context = Context {
         prefix: [0; 0x78],
         registers: [0; 17],
         tail: [0; 0x3d0],
      };
      context.prefix[0x30..0x34].copy_from_slice(&0x0010_0003u32.to_le_bytes());
      for index in 0..8 {
         if !profile.saves[..pushed]
            .iter()
            .any(|(_, reg)| usize::from(*reg) == registers[index])
         {
            context.registers[registers[index]] = saved[index];
         }
      }
      context.registers[4] = (entry
         - pushed * 8
         - if offset >= usize::from(profile.allocation_end) {
            allocation as usize
         } else {
            0
         }) as u64;
      context.registers[16] = (value.base + offset) as u64;
      // At JMP, model the MOV's actual result rather than an arbitrary volatile register.
      context.registers[11] = if offset >= profile.len + 10 {
         value.continuation as u64
      } else {
         0x1111
      };
      let mut data = ptr::null_mut();
      let mut frame = 0;
      let handler = unsafe {
         RtlVirtualUnwind(
            0,
            value.base as u64,
            context.registers[16],
            value.table,
            &raw mut context,
            &raw mut data,
            &raw mut frame,
            ptr::null_mut(),
         )
      };
      if !handler.is_null()
         || context.registers[16] != 0x1234_5678_9abc_def0
         || context.registers[4] != (entry + 8) as u64
         || (0..8).any(|i| context.registers[registers[i]] != saved[i])
      {
         return Err("native trampoline unwind boundary verification failed");
      }
   }
   Ok(())
}

pub(super) unsafe fn attach(
   image: &Image<'static>,
   addr: usize,
   prologue: Pattern,
   prologue_len: usize,
   detour: usize,
) -> Result<usize, crate::Error> {
   if !matches!(prologue_len, PREFIX_LEN | 16) || detour == 0 {
      return Err(error(addr, "unsupported entry hook request"));
   }
   let prefix = mapped(image, addr, prologue_len).map_err(|e| error(addr, e))?;
   if prologue.find_in(&prefix).first() != Some(&0) || !crate::x86::relocatable(&prefix, addr) {
      return Err(error(
         addr,
         "entry prefix does not match or is not relocatable",
      ));
   }
   let registration = Registered::new(image, addr, &prefix).map_err(|e| error(addr, e))?;
   let trampoline = registration.base;
   // Keep registration/allocation after ANY patch attempt, even completely recovered errors.
   mem::forget(registration);
   unsafe { image.write_code_checked(addr, &absolute_jump(detour)) }
      .map_err(crate::Error::CodeWrite)?;
   Ok(trampoline)
}

/// Immutable parser preflight only. No memory query, allocation of executable code,
/// registration or patch; live attachment still uses mapped-byte comparisons above.
pub(super) fn validate(
   image: &Image<'_>,
   addr: usize,
   prologue: Pattern,
   prologue_len: usize,
) -> Result<(), crate::Error> {
   if !matches!(prologue_len, PREFIX_LEN | 16) {
      return Err(error(addr, "unsupported entry prefix length"));
   }
   let prefix = image
      .read(addr, prologue_len)
      .ok_or(crate::Error::Unmapped { addr })?;
   if prologue.find_in(prefix).first() != Some(&0) || !crate::x86::relocatable(prefix, addr) {
      return Err(error(
         addr,
         "immutable entry prefix does not match or is not relocatable",
      ));
   }
   plan(image, addr, prefix, |at, len| {
      image
         .read(at, len)
         .map(<[u8]>::to_vec)
         .ok_or("unwind range unavailable in image")
   })
   .map(drop)
   .map_err(|e| error(addr, e))
}

#[cfg(test)]
mod tests {
   use super::*;
   use crate::image::Segment;
   use std::borrow::Cow;

   struct Page(usize);
   impl Drop for Page {
      fn drop(&mut self) {
         unsafe { VirtualFree(self.0 as *mut c_void, 0, 0x8000) };
      }
   }

   fn immutable_fixture(prefix: &[u8], unwind: &[u8]) -> Image<'static> {
      let base = 0x1000_0000usize;
      let mut bytes = vec![0u8; 4096];
      bytes[0x100..0x100 + prefix.len()].copy_from_slice(prefix);
      bytes[0x200..0x200 + unwind.len()].copy_from_slice(unwind);
      bytes[0x300..0x304].copy_from_slice(&0x100u32.to_le_bytes());
      bytes[0x304..0x308].copy_from_slice(&0x180u32.to_le_bytes());
      bytes[0x308..0x30c].copy_from_slice(&0x200u32.to_le_bytes());
      Image {
         path: String::new(),
         build_id: None,
         segments: vec![Segment {
            addr: base,
            bytes: Cow::Owned(bytes),
            executable: true,
            writable: false,
         }],
         eh_frame_hdr: None,
         arm_exidx: None,
         pdata: Some((base, base + 0x300, 12)),
         pointer_width: 8,
      }
   }

   fn immutable_plan(prefix: &[u8], unwind: &[u8]) -> Result<Vec<u8>, &'static str> {
      let image = immutable_fixture(prefix, unwind);
      plan(&image, 0x1000_0100, prefix, |at, len| {
         image
            .read(at, len)
            .map(<[u8]>::to_vec)
            .ok_or("fixture read")
      })
   }

   #[test]
   fn strict_two_profiles_require_matching_native_unwind() {
      let direct_unwind = [1, 5, 2, 0, 5, 0xd2, 1, 0x60];
      let direct = immutable_plan(&DIRECT_PREFIX, &direct_unwind).unwrap();
      assert_eq!(direct, [1, 29, 2, 0, 5, 0xd2, 1, 0x60]);
      assert_eq!(
         PrefixProfile::parse(&DIRECT_PREFIX).unwrap().allocation_end,
         5
      );
      for at in [0, 4, 7, 12] {
         let mut changed = DIRECT_PREFIX;
         changed[at] ^= 1;
         assert!(immutable_plan(&changed, &direct_unwind).is_err());
      }
      assert!(immutable_plan(&DIRECT_PREFIX[..5], &direct_unwind).is_err());
      for at in [0, 1, 2, 3, 4, 5, 6, 7] {
         let mut changed = direct_unwind;
         changed[at] ^= 1;
         assert!(immutable_plan(&DIRECT_PREFIX, &changed).is_err());
      }
      let mut eight = PUSHES.to_vec();
      eight.extend([0x48, 0x81, 0xec]);
      eight.extend(0x2b8u32.to_le_bytes());
      let mut eight_unwind = vec![1, 19, 10, 0, 19, 1, 0x57, 0];
      for (offset, register) in SAVES.iter().rev() {
         eight_unwind.extend([*offset, register << 4]);
      }
      let existing = immutable_plan(&eight, &eight_unwind).unwrap();
      assert_eq!(&existing[..4], &[1, 32, 10, 0]);
      assert_eq!(&existing[4..], &eight_unwind[4..]);
      assert!(immutable_plan(&eight, &direct_unwind).is_err());
      assert!(immutable_plan(&DIRECT_PREFIX, &eight_unwind).is_err());
      eight_unwind[7] = 1;
      assert!(immutable_plan(&eight, &eight_unwind).is_err());
   }

   #[test]
   fn registered_direct_row_prefix_unwinds_each_exact_boundary() {
      let page = Page(alloc_exec(0, 4096).expect("fixture page"));
      let mut image = immutable_fixture(&DIRECT_PREFIX, &[1, 5, 2, 0, 5, 0xd2, 1, 0x60]);
      let bytes = image.segments[0].bytes.as_ref();
      unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), page.0 as *mut u8, bytes.len()) };
      image.segments[0].addr = page.0;
      image.pdata = Some((page.0, page.0 + 0x300, 12));
      // Registration invokes the same native boundary verification as live attachment:
      // offsets0/1/5/8/16/26 restore caller RIP/RSP and every nonvolatile register.
      let registered = Registered::new(&image, page.0 + 0x100, &DIRECT_PREFIX)
         .expect("register direct-row prefix");
      let mut base = 0;
      assert_eq!(
         unsafe { RtlLookupFunctionEntry(registered.base as u64, &raw mut base, ptr::null_mut()) },
         registered.table
      );
      assert_eq!(base, registered.base as u64);
      let address = registered.base;
      drop(registered);
      assert!(
         unsafe { RtlLookupFunctionEntry(address as u64, &raw mut base, ptr::null_mut()) }
            .is_null()
      );
   }

   #[test]
   fn registered_prefix_unwinds_each_boundary_including_absolute_jump() {
      assert_eq!(size_of::<Context>(), 0x4d0);
      assert_eq!(std::mem::offset_of!(Context, registers), 0x78);
      for allocation in [0x2b8u32, 0xff8] {
         let page = Page(alloc_exec(0, 4096).expect("fixture page"));
         let mut bytes = vec![0u8; 4096];
         let code_at = 0x100;
         let mut prefix = PUSHES.to_vec();
         prefix.extend([0x48, 0x81, 0xec]);
         prefix.extend(allocation.to_le_bytes());
         bytes[code_at..code_at + PREFIX_LEN].copy_from_slice(&prefix);
         // Same later SET_FPREG/SAVE_XMM and handler flags as the real family. None belongs to
         // the relocated prefix; no handler code/data is copied or invoked by this fixture.
         let mut original = [
            0x19, 0x22, 0x0d, 0x85, 0x22, 0x68, 0x2a, 0x00, 0x1b, 0x03, 0x13, 0x01, 0x57, 0x00,
            0x0c, 0x30, 0x0b, 0x70, 0x0a, 0x60, 0x09, 0xc0, 0x07, 0xd0, 0x05, 0xe0, 0x03, 0xf0,
            0x01, 0x50,
         ];
         original[12..14].copy_from_slice(&((allocation / 8) as u16).to_le_bytes());
         bytes[0x200..0x200 + original.len()].copy_from_slice(&original);
         bytes[0x300..0x304].copy_from_slice(&(code_at as u32).to_le_bytes());
         bytes[0x304..0x308].copy_from_slice(&0x180u32.to_le_bytes());
         bytes[0x308..0x30c].copy_from_slice(&0x200u32.to_le_bytes());
         unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), page.0 as *mut u8, bytes.len()) };
         let image = Image {
            path: String::new(),
            build_id: None,
            segments: vec![Segment {
               addr: page.0,
               bytes: Cow::Owned(bytes),
               executable: true,
               writable: false,
            }],
            eh_frame_hdr: None,
            arm_exidx: None,
            pdata: Some((page.0, page.0 + 0x300, 12)),
            pointer_width: 8,
         };
         let registered =
            Registered::new(&image, page.0 + code_at, &prefix).expect("register prefix");
         let mut unwind_base = 0;
         assert_eq!(
            unsafe {
               RtlLookupFunctionEntry(
                  registered.base as u64,
                  &raw mut unwind_base,
                  ptr::null_mut(),
               )
            },
            registered.table
         );
         assert_eq!(unwind_base, registered.base as u64);
         let saved = [0x505u64, 0xf0f, 0xe0e, 0xd0d, 0xc0c, 0x606, 0x707, 0x303];
         // Integer-register block indices match Windows CONTEXT's RAX..R15 order.
         let regs = [5usize, 15, 14, 13, 12, 6, 7, 3];
         for offset in [0usize, 1, 3, 5, 7, 9, 10, 11, 12, 19, 29] {
            let mut stack = [0u64; 640];
            let entry = unsafe { stack.as_mut_ptr().add(600) } as usize;
            unsafe { (entry as *mut u64).write(0x1234_5678_9abc_def0) };
            let pushed = SAVES
               .iter()
               .take_while(|(end, _)| usize::from(*end) <= offset)
               .count();
            for index in 0..pushed {
               unsafe { ((entry - (index + 1) * 8) as *mut u64).write(saved[index]) };
            }
            let mut context = Context {
               prefix: [0; 0x78],
               registers: [0; 17],
               tail: [0; 0x3d0],
            };
            for index in pushed..8 {
               context.registers[regs[index]] = saved[index];
            }
            context.registers[4] =
               (entry - pushed * 8 - if offset >= 19 { allocation as usize } else { 0 }) as u64;
            context.registers[16] = (registered.base + offset) as u64;
            context.registers[11] = if offset >= 29 {
               (page.0 + code_at + PREFIX_LEN) as u64
            } else {
               0x1111
            };
            let mut data = ptr::null_mut();
            let mut frame = 0;
            assert!(
               unsafe {
                  RtlVirtualUnwind(
                     0,
                     registered.base as u64,
                     context.registers[16],
                     registered.table,
                     &raw mut context,
                     &raw mut data,
                     &raw mut frame,
                     ptr::null_mut(),
                  )
               }
               .is_null()
            );
            assert_eq!(
               context.registers[16], 0x1234_5678_9abc_def0,
               "RIP at {offset}"
            );
            assert_eq!(context.registers[4], (entry + 8) as u64, "RSP at {offset}");
            for index in 0..8 {
               assert_eq!(
                  context.registers[regs[index]], saved[index],
                  "nonvolatile at {offset}"
               );
            }
         }
         let base = registered.base;
         drop(registered); // Never published/patched: unregister before freeing this fixture only.
         assert!(
            unsafe { RtlLookupFunctionEntry(base as u64, &raw mut unwind_base, ptr::null_mut()) }
               .is_null()
         );
      }
   }
}

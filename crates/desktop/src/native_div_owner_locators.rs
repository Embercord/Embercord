//! Complete current Div ownership, derived from accepted GPUI conversion and native PE EH data.
//! Immutable preparation only. No constructor, destructor, allocator or native UI is invoked.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86::{self, Line};
use phoenix_sigs::desktop::{DivLayout, Gpui};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub constructor: usize,
    pub conversion_entry: usize,
    pub converter: usize,
    pub div_size: usize,
    pub div_drop: usize,
    pub input_move: usize,
    pub tagged_move: usize,
    pub normal_drop: usize,
    pub closure_table: usize,
    pub closure: usize,
    pub tag_clear: usize,
    pub closure_move: usize,
    pub drawable_table: usize,
    pub drawable_drop: usize,
    pub drawable_size: usize,
    pub drawable_alignment: usize,
    pub drawable_offset: usize,
    pub drawable_drop_call: usize,
    pub runtime_function: usize,
    pub unwind_info: usize,
    pub function_info: usize,
    pub unwind_map: usize,
    pub ip_map: usize,
    pub cleanup: usize,
    pub cleanup_guard: usize,
    pub cleanup_drop: usize,
}
fn fail(why: &str) -> String {
    format!("current native Div owner: {why}")
}
fn body(s: &ReferenceScan<'_, '_>, entry: usize, limit: usize) -> Result<Vec<Line>, String> {
    let (a, b) = s
        .function_bounds(entry)
        .ok_or_else(|| fail("unwind body absent"))?;
    if a != entry || b <= a || b - a > limit || !s.is_code(entry) {
        return Err(fail("function boundary changed"));
    }
    Ok(x86::disasm(
        s.read(a, b - a).ok_or_else(|| fail("body unmapped"))?,
        a,
        usize::MAX,
    ))
}
fn sequence(code: &[Line], expected: &[&str], why: &str) -> Result<usize, String> {
    let matches = code
        .windows(expected.len())
        .enumerate()
        .filter_map(|(i, lines)| {
            lines
                .iter()
                .zip(expected)
                .all(|(line, expected)| match *expected {
                    "@call" => line.text.starts_with("call ") && line.target.is_some(),
                    "@lea" => line.text.starts_with("lea ") && line.target.is_some(),
                    "@je" => line.text.starts_with("je ") && line.target.is_some(),
                    "@jne" => line.text.starts_with("jne ") && line.target.is_some(),
                    text => line.text == text,
                })
                .then_some(i)
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [i] => Ok(*i),
        _ => Err(fail(why)),
    }
}
fn u32_at(s: &ReferenceScan<'_, '_>, at: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        s.read(at, 4)
            .ok_or_else(|| fail("PE metadata unmapped"))?
            .try_into()
            .unwrap(),
    ))
}
fn rva(s: &ReferenceScan<'_, '_>, base: usize, at: usize) -> Result<usize, String> {
    base.checked_add(u32_at(s, at)? as usize)
        .ok_or_else(|| fail("PE RVA overflow"))
}
fn eh_cleanup(
    s: &ReferenceScan<'_, '_>,
    converter: usize,
    invoke: usize,
    normal_drop: usize,
    div_drop: usize,
) -> Result<(usize, usize, usize, usize, usize, usize, usize, usize), String> {
    let (base, pdata, bytes) = s
        .pdata
        .ok_or_else(|| fail("PE exception directory absent"))?;
    if s.pointer_width != 8 || bytes == 0 || bytes % 12 != 0 {
        return Err(fail("PE64 exception table changed"));
    }
    let (mut lo, mut hi) = (0, bytes / 12);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if rva(s, base, pdata + mid * 12)? < converter {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == bytes / 12 {
        return Err(fail("converter runtime function absent"));
    }
    let runtime = pdata + lo * 12;
    let end = rva(s, base, runtime + 4)?;
    if rva(s, base, runtime)? != converter || s.function_bounds(converter) != Some((converter, end))
    {
        return Err(fail("converter runtime function mismatch"));
    }
    let unwind = rva(s, base, runtime + 8)?;
    let header = s
        .read(unwind, 4)
        .ok_or_else(|| fail("unwind header absent"))?;
    // EHANDLER|UHANDLER, version1, native RBP frame. Chained/adjacent funclets are not evidence.
    if header[0] != 0x19 || header[2] > 32 || header[3] != 0x85 {
        return Err(fail("converter EH ownership header changed"));
    }
    let handler_at = unwind
        .checked_add((4 + 2 * usize::from(header[2]) + 3) & !3)
        .ok_or_else(|| fail("unwind header overflow"))?;
    if !s.is_code(rva(s, base, handler_at)?) {
        return Err(fail("native EH handler absent"));
    }
    let info = rva(s, base, handler_at + 4)?;
    if u32_at(s, info)? != 0x19930522
        || u32_at(s, info + 4)? != 2
        || u32_at(s, info + 12)? != 0
        || u32_at(s, info + 16)? != 0
        || u32_at(s, info + 20)? != 8
    {
        return Err(fail("converter FuncInfo ownership map changed"));
    }
    let map = rva(s, base, info + 8)?;
    if u32_at(s, map)? != u32::MAX || u32_at(s, map + 8)? != u32::MAX {
        return Err(fail("converter unwind state transitions changed"));
    }
    let cleanup = rva(s, base, map + 4)?;
    let other_cleanup = rva(s, base, map + 12)?;
    if cleanup == other_cleanup || !s.is_function(other_cleanup) {
        return Err(fail("distinct native unwind owners changed"));
    }
    let ip_map = rva(s, base, info + 24)?;
    let mut states = Vec::new();
    for i in 0..8 {
        let at = rva(s, base, ip_map + i * 8)?;
        let state = u32_at(s, ip_map + i * 8 + 4)? as i32;
        if at < converter
            || at >= end
            || !matches!(state, -1..=1)
            || states.last().is_some_and(|(previous, _)| *previous >= at)
        {
            return Err(fail("converter IP ownership states changed"));
        }
        states.push((at, state));
    }
    let state_at = |at| {
        states
            .iter()
            .rev()
            .find(|(ip, _)| *ip <= at)
            .map(|(_, state)| *state)
    };
    if states.first() != Some(&(converter, -1))
        || state_at(invoke) != Some(0)
        || state_at(normal_drop) != Some(0)
    {
        return Err(fail(
            "conversion and leftover drop do not own unwind state zero",
        ));
    }
    let code = body(s, cleanup, 0x100)?;
    let guard = sequence(
        &code,
        &[
            "cmp qword ptr [rbp-58h],0",
            "sete al",
            "or bl,al",
            "test bl,1",
            "@jne",
            "lea rcx,[rbp-50h]",
            "@call",
            "nop",
            "add rsp,20h",
            "pop rbx",
            "pop rsi",
            "pop rbp",
            "ret",
        ],
        "native unwind leftover Div ownership guard changed",
    )?;
    let flags = sequence(
        &code,
        &[
            "lea rbp,[rdx+80h]",
            "movzx ebx,byte ptr [rbp+0E6h]",
            "cmp byte ptr [rbp+0E7h],0",
            "@je",
        ],
        "native unwind frame/ownership flags changed",
    )?;
    if code[guard + 4].target != Some(code[guard + 8].addr)
        || code[flags + 3].target != Some(code[guard].addr)
        || code[guard + 6].target != Some(div_drop)
    {
        return Err(fail("native unwind conditional full-Div disposal changed"));
    }
    let owner = sequence(
        &code,
        &[
            "mov rax,[rbp+0D0h]",
            "test rax,rax",
            "@je",
            "dec qword ptr [rax]",
            "@jne",
            "lea rcx,[rbp+0D0h]",
            "@call",
        ],
        "native unwind pending Drawable owner changed",
    )?;
    if code[owner + 2].target != Some(code[guard].addr)
        || code[owner + 4].target != Some(code[guard].addr)
    {
        return Err(fail("native unwind pending owner branch changed"));
    }
    let other = body(s, other_cleanup, 0x100)?;
    let other_owner = sequence(
        &other,
        &[
            "lea rbp,[rdx+80h]",
            "mov rax,[rbp+0C8h]",
            "dec qword ptr [rax]",
            "@jne",
            "lea rcx,[rbp+38h]",
            "@call",
            "nop",
            "add rsp,20h",
            "pop rbx",
            "pop rsi",
            "pop rbp",
            "ret",
        ],
        "second native unwind state owner changed",
    )?;
    if other[other_owner + 3].target != Some(other[other_owner + 7].addr)
        || other[other_owner + 5].target != code[owner + 6].target
    {
        return Err(fail("native unwind Drawable owner disposal disagrees"));
    }
    let converter_code = body(s, converter, 0x400)?;
    let retained_owner = sequence(
        &converter_code,
        &["mov [rbp+0C8h],rcx", "@lea", "@lea", "mov edx,81h", "@call"],
        "converter secondary native unwind owner changed",
    )?;
    if state_at(converter_code[retained_owner].addr) != Some(1) {
        return Err(fail(
            "secondary native owner is not associated with unwind state one",
        ));
    }
    Ok((
        runtime,
        unwind,
        info,
        map,
        ip_map,
        cleanup,
        code[guard].addr,
        code[guard + 6].addr,
    ))
}

pub fn locate_scanned(
    s: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    div: &DivLayout,
) -> Result<Metadata, String> {
    if s.pointer_width != 8
        || div.size != 0x88
        || div.children != 0x40
        || div.interactivity != 8
        || !matches!(div.interactivity_size, 0x4f0 | 0x4f8)
        || !s.is_function(gpui.div_new)
    {
        return Err(fail("accepted current complete Div layout changed"));
    }
    // This accepted entry is a single leaf jump, not the surrounding unwind extent.
    let entry = x86::disasm(
        s.read(gpui.div_into_any, 16)
            .ok_or_else(|| fail("conversion leaf absent"))?,
        gpui.div_into_any,
        1,
    );
    let [jump] = entry.as_slice() else {
        return Err(fail("conversion leaf changed"));
    };
    if !jump.text.starts_with("jmp ") || jump.len != 5 {
        return Err(fail("conversion is not the accepted leaf jump"));
    }
    let converter = jump.target.ok_or_else(|| fail("conversion jump absent"))?;
    let code = body(s, converter, 0x400)?;
    let input = sequence(
        &code,
        &[
            "lea rcx,[rbp-50h]",
            "mov r8d,88h",
            "@call",
            "mov qword ptr [rbp-58h],1",
        ],
        "complete Div input move/tag changed",
    )?;
    let tagged = sequence(
        &code,
        &[
            "lea rcx,[rbp+38h]",
            "lea rdx,[rbp-58h]",
            "mov r8d,90h",
            "@call",
            "cmp qword ptr [rbp+38h],0",
            "@je",
            "lea rcx,[rbp+40h]",
            "mov byte ptr [rbp+0E7h],1",
            "mov byte ptr [rbp+0E6h],1",
            "@call",
            "nop",
            "test bl,bl",
        ],
        "normal unconsumed full Div ownership changed",
    )?;
    if code[tagged + 5].target != Some(code[tagged + 11].addr)
        || code[input + 2].target != code[tagged + 3].target
    {
        return Err(fail("tagged/complete Div moves disagree"));
    }
    let div_drop = code[tagged + 9].target.unwrap();
    let invoke = sequence(
        &code,
        &["@lea", "lea rcx,[rbp+38h]", "@call", "nop", "mov ebx,eax"],
        "unique conversion closure input changed",
    )?;
    if !code[invoke].text.starts_with("lea rdx,[") {
        return Err(fail("conversion closure table input changed"));
    }
    let closure_table = code[invoke].target.unwrap();
    if s.read_usize(closure_table) != Some(0)
        || s.read_usize(closure_table + 8) != Some(16)
        || s.read_usize(closure_table + 16) != Some(8)
    {
        return Err(fail("conversion closure ownership table changed"));
    }
    let wrapper = s
        .read_usize(closure_table + 24)
        .ok_or_else(|| fail("closure FnOnce absent"))?;
    let closure = s
        .read_usize(closure_table + 32)
        .ok_or_else(|| fail("closure FnMut absent"))?;
    let wrapped = body(s, wrapper, 0x80)?;
    let wrap = sequence(
        &wrapped,
        &[
            "movups xmm0,[rcx]",
            "movaps [rsp+20h],xmm0",
            "lea rcx,[rsp+20h]",
            "@call",
        ],
        "closure capture move changed",
    )?;
    if wrapped[wrap + 3].target != Some(closure) {
        return Err(fail("closure FnOnce/FnMut disagree"));
    }
    let closure_code = body(s, closure, 0x400)?;
    let clear = sequence(
        &closure_code,
        &[
            "mov rdx,[rcx+8]",
            "mov rax,[rdx]",
            "mov qword ptr [rdx],0",
            "cmp rax,1",
            "@jne",
            "mov rsi,rcx",
            "add rdx,8",
            "lea rcx,[rbp+0B0h]",
            "mov r8d,88h",
            "@call",
        ],
        "conversion must clear the original Some tag before moving its complete Div",
    )?;
    let move_again = sequence(
        &closure_code,
        &[
            "lea rcx,[rbp+28h]",
            "lea rdx,[rbp+0B0h]",
            "mov r8d,88h",
            "@call",
            "mov byte ptr [rbx],0",
            "mov [rbp+138h],rbx",
            "lea rcx,[rbx+1]",
            "lea rdx,[rbp-5Fh]",
            "mov r8d,10Fh",
            "@call",
        ],
        "complete Div placement inside owning Drawable changed",
    )?;
    if closure_code[clear + 9].target != code[input + 2].target
        || closure_code[move_again + 3].target != code[input + 2].target
        || closure_code[move_again + 9].target != code[input + 2].target
    {
        return Err(fail("native whole-object move functions disagree"));
    }
    sequence(
        &closure_code,
        &["mov edx,8", "mov r8d,110h", "mov rcx,rdi", "@call"],
        "Drawable arena allocation layout changed",
    )?;
    let register = sequence(
        &closure_code,
        &[
            "@lea",
            "mov [rax+rcx],rdx",
            "mov r14,[rbp+138h]",
            "mov [rax+rcx+8],r14",
        ],
        "arena must retain this object's exact destructor and pointer",
    )?;
    if !closure_code[register].text.starts_with("lea rdx,[") {
        return Err(fail("Drawable destructor registration changed"));
    }
    let drawable_drop = closure_code[register].target.unwrap();
    let table = sequence(
        &code,
        &["@lea", "mov [rsi+10h],rax", "mov qword ptr [rsi+18h],0"],
        "returned erased Drawable table changed",
    )?;
    if !code[table].text.starts_with("lea rax,[") {
        return Err(fail("returned Drawable table register changed"));
    }
    let drawable_table = code[table].target.unwrap();
    if s.read_usize(drawable_table) != Some(drawable_drop)
        || s.read_usize(drawable_table + 8) != Some(0x110)
        || s.read_usize(drawable_table + 16) != Some(8)
    {
        return Err(fail("Drawable registration/vtable ownership join changed"));
    }
    let drawable_code = body(s, drawable_drop, 0x100)?;
    let nested = sequence(
        &drawable_code,
        &[
            "mov [rbp-10h],rcx",
            "add rcx,88h",
            "@call",
            "nop",
            "mov rcx,[rbp-10h]",
        ],
        "Drawable complete Div offset/disposal changed",
    )?;
    if drawable_code[nested + 2].target != Some(div_drop) {
        return Err(fail("Drawable and leftover Div destructors disagree"));
    }
    let drop_code = body(s, div_drop, 0x400)?;
    // The constructor and the nonpooled destructor must agree on the boxed allocation.
    let interactivity_extent = format!("mov edx,{:X}h", div.interactivity_size);
    sequence(
        &drop_code,
        &[
            "mov rcx,[rcx+8]",
            "mov [rbp-8],rcx",
            "@call",
            "nop",
            &interactivity_extent,
            "mov r8d,8",
            "mov rcx,[rbp-8]",
            "@call",
        ],
        "complete Div nonpooled Interactivity cleanup changed",
    )?;
    sequence(
        &drop_code,
        &[
            "add rcx,40h",
            "@call",
            "nop",
            "mov rsi,[rbp-10h]",
            "mov rax,[rsi+10h]",
        ],
        "complete Div children/remaining trait owners changed",
    )?;
    if drop_code
        .iter()
        .filter(|line| line.text == "mov rdx,[rcx+80h]")
        .count()
        != 2
        || !drop_code
            .iter()
            .any(|line| line.text == "mov rax,[rsi+20h]")
        || !drop_code
            .iter()
            .any(|line| line.text == "mov rax,[rsi+30h]")
    {
        return Err(fail("complete Div SmallVec/optional owner fields changed"));
    }
    let (
        runtime_function,
        unwind_info,
        function_info,
        unwind_map,
        ip_map,
        cleanup,
        cleanup_guard,
        cleanup_drop,
    ) = eh_cleanup(
        s,
        converter,
        code[invoke + 2].addr,
        code[tagged + 9].addr,
        div_drop,
    )?;
    Ok(Metadata {
        constructor: gpui.div_new,
        conversion_entry: gpui.div_into_any,
        converter,
        div_size: div.size,
        div_drop,
        input_move: code[input + 1].addr,
        tagged_move: code[tagged + 2].addr,
        normal_drop: code[tagged + 9].addr,
        closure_table,
        closure,
        tag_clear: closure_code[clear + 2].addr,
        closure_move: closure_code[clear + 8].addr,
        drawable_table,
        drawable_drop,
        drawable_size: 0x110,
        drawable_alignment: 8,
        drawable_offset: drawable_code[nested + 1].addr,
        drawable_drop_call: drawable_code[nested + 2].addr,
        runtime_function,
        unwind_info,
        function_info,
        unwind_map,
        ip_map,
        cleanup,
        cleanup_guard,
        cleanup_drop,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::{Image, Segment};
    use std::borrow::Cow;

    fn changed<'a>(image: &'a Image<'_>, at: usize, replacement: &[u8]) -> Image<'a> {
        Image {
            path: image.path.clone(),
            build_id: None,
            eh_frame_hdr: image.eh_frame_hdr,
            arm_exidx: image.arm_exidx,
            pdata: image.pdata,
            pointer_width: image.pointer_width,
            segments: image
                .segments
                .iter()
                .map(|segment| Segment {
                    addr: segment.addr,
                    bytes: if segment.contains(at) {
                        let mut bytes = segment.bytes.to_vec();
                        let offset = at - segment.addr;
                        bytes[offset..offset + replacement.len()].copy_from_slice(replacement);
                        Cow::Owned(bytes)
                    } else {
                        Cow::Borrowed(segment.bytes.as_ref())
                    },
                    executable: segment.executable,
                    writable: segment.writable,
                })
                .collect(),
        }
    }

    fn function_info(s: &ReferenceScan<'_, '_>, function: usize) -> usize {
        let (base, pdata, bytes) = s.pdata.unwrap();
        let (mut lo, mut hi) = (0, bytes / 12);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if rva(s, base, pdata + mid * 12).unwrap() < function {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let runtime = pdata + lo * 12;
        assert_eq!(rva(s, base, runtime).unwrap(), function);
        let unwind = rva(s, base, runtime + 8).unwrap();
        let h = s.read(unwind, 4).unwrap();
        assert_eq!(h[0], 0x19);
        let handler = unwind + ((4 + 2 * usize::from(h[2]) + 3) & !3);
        let info = rva(s, base, handler + 4).unwrap();
        assert_eq!(u32_at(s, info).unwrap(), 0x19930522);
        info
    }

    #[test]
    #[ignore = "requires immutable current public PE; coordinate shared image memory"]
    fn current_accepted_gpui_div_owner_and_whole_backed_ownership_refusals() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("immutable current PE");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        // These are actual accepted source locators, not fabricated metadata or
        // callable native functions. No constructor/destructor is executed.
        let gpui = phoenix_sigs::desktop::gpui(image).unwrap();
        let layouts = phoenix_sigs::desktop::gpui_layouts(image, &gpui).unwrap();
        let scan = ReferenceScan::legacy(image);
        let metadata = locate_scanned(&scan, &gpui, &layouts.div).unwrap();
        assert_eq!(metadata.constructor, gpui.div_new);
        assert_eq!(metadata.div_size, layouts.div.size);
        assert_eq!(metadata.drawable_size, 0x110);
        assert_eq!(metadata.drawable_alignment, 8);
        let prepared =
            crate::native_div_owner::prepare_scanned(&scan, &gpui, &layouts.div).unwrap();
        assert_eq!(prepared.metadata().div_drop, metadata.div_drop);
        println!("actual accepted Gpui/DivLayout -> complete owner {metadata:#x?}");

        let other_extent = if layouts.div.interactivity_size == 0x4f0 {
            0x4f8u32
        } else {
            0x4f0u32
        };
        let mut wrong_layout = layouts.div;
        wrong_layout.interactivity_size = other_extent as usize;
        assert!(
            locate_scanned(&scan, &gpui, &wrong_layout)
                .unwrap_err()
                .contains("nonpooled Interactivity cleanup changed")
        );
        let drop_code = body(&scan, metadata.div_drop, 0x400).unwrap();
        let extent = format!("mov edx,{:X}h", layouts.div.interactivity_size);
        let release_extent =
            drop_code[sequence(&drop_code, &[&extent], "release extent").unwrap()].addr;

        let (base, _, _) = scan.pdata.unwrap();
        let foreign_info = function_info(&scan, metadata.div_drop);
        assert_ne!(foreign_info, metadata.function_info);
        let h = scan.read(metadata.unwind_info, 4).unwrap();
        let association = metadata.unwind_info + ((4 + 2 * usize::from(h[2]) + 3) & !3) + 4;
        assert_eq!(
            rva(&scan, base, association).unwrap(),
            metadata.function_info
        );
        let unrelated = gpui.div_new;
        assert!(scan.is_function(unrelated));
        let call_to = |at: usize| {
            i32::try_from(unrelated as i64 - (at + 5) as i64)
                .unwrap()
                .to_le_bytes()
                .to_vec()
        };
        let cases: Vec<(&str, usize, Vec<u8>)> = vec![
            ("whole Div move extent", metadata.input_move + 2, vec![0x80]),
            (
                "nonpooled Interactivity allocation extent",
                release_extent + 1,
                other_extent.to_le_bytes().to_vec(),
            ),
            (
                "normal whole-Div destructor",
                metadata.normal_drop + 1,
                call_to(metadata.normal_drop),
            ),
            ("Some ownership tag clear", metadata.tag_clear + 3, vec![1]),
            (
                "Drawable nested Div offset",
                metadata.drawable_offset + 3,
                vec![0x80],
            ),
            (
                "Drawable whole-Div destructor",
                metadata.drawable_drop_call + 1,
                call_to(metadata.drawable_drop_call),
            ),
            (
                "Drawable native size",
                metadata.drawable_table + 8,
                0x118usize.to_le_bytes().to_vec(),
            ),
            (
                "Drawable native alignment",
                metadata.drawable_table + 16,
                16usize.to_le_bytes().to_vec(),
            ),
            (
                "foreign valid FuncInfo association",
                association,
                u32::try_from(foreign_info - base)
                    .unwrap()
                    .to_le_bytes()
                    .to_vec(),
            ),
            (
                "conditional unwind ownership tag",
                metadata.cleanup_guard + 4,
                vec![1],
            ),
        ];
        for (label, at, replacement) in cases {
            assert_ne!(
                image.read(at, replacement.len()).unwrap(),
                replacement.as_slice(),
                "test mutation must change its witness"
            );
            let altered = changed(image, at, &replacement);
            let result = locate_scanned(&ReferenceScan::legacy(&altered), &gpui, &layouts.div);
            assert!(result.is_err(), "{label} mutation at{at:#x} accepted");
            println!("{label} mutation refused: {}", result.unwrap_err());
        }
    }
}

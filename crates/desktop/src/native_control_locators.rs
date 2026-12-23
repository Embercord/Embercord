//! Fail-closed discovery of Phoenix's own native select widget. No address fallback.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};
use std::collections::BTreeSet;

#[path = "native_control_locators/current_select.rs"]
mod current_select;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Select {
    /// Both official choice strings go through this exact owned constructor.
    pub choice_string: Option<usize>,
    pub new: usize,
    pub into_any: usize,
    pub options: usize,
    /// With this offset, options extends the widget's initialized Vec in place.
    pub options_offset: Option<usize>,
    pub value: usize,
    pub callback_offset: usize,
    pub string_drop: usize,
    pub size: usize,
}
pub(crate) fn lines(image: &Image<'_>, function: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(function)?;
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
pub(crate) fn calls(lines: &[Line]) -> Vec<usize> {
    lines
        .iter()
        .filter(|line| line.text.starts_with("call "))
        .filter_map(|line| line.target)
        .collect()
}
pub(crate) fn starts(code: &[Line], expected: &[&str]) -> bool {
    code.iter()
        .zip(expected)
        .all(|(line, text)| line.text == *text)
        && code.len() >= expected.len()
}
fn hex(value: &str) -> Option<usize> {
    if let Some(value) = value.strip_suffix('h') {
        usize::from_str_radix(value, 16).ok()
    } else {
        value.parse().ok()
    }
}
fn immediate(line: &str, prefix: &str) -> Option<usize> {
    hex(line.strip_prefix(prefix)?)
}
fn displacement(line: &str, prefix: &str) -> Option<usize> {
    hex(line.strip_prefix(prefix)?.strip_suffix(']')?)
}
pub(crate) fn one<T>(mut values: Vec<T>, label: &str) -> Result<T, String> {
    if values.len() == 1 {
        Ok(values.remove(0))
    } else {
        Err(format!("native {label}: {} candidates", values.len()))
    }
}

pub fn converter(image: &Image<'_>, name: &str) -> Result<(usize, usize), String> {
    let scan = ReferenceScan::new(image);
    converter_scanned(&scan, name)
}

pub fn converter_scanned(
    image: &ReferenceScan<'_, '_>,
    name: &str,
) -> Result<(usize, usize), String> {
    let mut functions = BTreeSet::new();
    for address in image.find_bytes(name.as_bytes()) {
        functions.extend(
            image
                .code_refs(address..address + name.len())
                .into_iter()
                .map(|r| r.function),
        );
    }
    let matches = functions
        .into_iter()
        .filter_map(|function| {
            let code = lines(image, function)?;
            if !starts(&code, &["push rsi"])
                || calls(&code).len() != 2
                || !code.iter().any(|line| line.text == "mov rsi,rcx")
                || !code.iter().any(|line| line.text == "mov rax,rsi")
            {
                return None;
            }
            let size = code
                .iter()
                .find_map(|line| immediate(&line.text, "mov r8d,"))?;
            if !(0x100..=0x800).contains(&size) || code.len() > 40 {
                return None;
            }
            Some((function, size))
        })
        .collect();
    one(matches, "element converter")
}
pub fn select(image: &Image<'_>) -> Result<Select, String> {
    let scan = ReferenceScan::new(image);
    select_scanned(&scan)
}

fn legacy_select_scanned(image: &ReferenceScan<'_, '_>) -> Result<Select, String> {
    if x86::Abi::of(image) != x86::Abi::Win64 {
        return Err("native select requires validated Win64 ABI".into());
    }
    let (into_any, size) = converter_scanned(image, "mana_html::hosted::select::Select")?;
    let mut hosts = BTreeSet::new();
    for address in image.find_bytes(b"playground-pseudo") {
        for reference in image.code_refs(address..address + 17) {
            if lines(image, reference.function).is_some_and(|code| calls(&code).contains(&into_any))
            {
                hosts.insert(reference.function);
            }
        }
    }
    let host = one(hosts.into_iter().collect(), "select reference host")?;
    let host_lines = lines(image, host).ok_or("select reference host unreadable")?;
    let mut targets = BTreeSet::new();
    for target in calls(&host_lines) {
        if target == into_any {
            break;
        }
        targets.insert(target);
    }
    let copies = |code: &[Line]| {
        code.iter()
            .any(|line| immediate(&line.text, "mov ecx,") == Some(size))
            && code.iter().any(|line| line.text == "rep movsb [rdi],[rsi]")
    };
    let mut constructors = Vec::new();
    let mut options = Vec::new();
    let mut values = Vec::new();
    let mut callbacks = Vec::new();
    for target in targets {
        let Some(code) = lines(image, target) else {
            continue;
        };
        if code.len() > 150 || !starts(&code, &["push rbp", "push rsi", "push rdi", "push rbx"]) {
            continue;
        }
        if calls(&code).len() == 2
            && code.iter().take(16).any(|line| line.text.ends_with(",18h"))
            && code
                .iter()
                .filter(|line| line.text.contains("[rbx+"))
                .count()
                > 25
            && code.iter().any(|line| line.text == "mov rbx,rcx")
        {
            constructors.push(target);
        }
        if !copies(&code) {
            continue;
        }
        let direct = calls(&code);
        if direct.len() == 1
            && code.iter().any(|line| line.text == "mov rdx,r8")
            && code.iter().any(|line| line.text == "mov r8,r9")
        {
            options.push((target, direct[0]));
        }
        if direct.len() == 2 && code.iter().any(|line| line.text == "test r8,r8") {
            values.push((target, direct[1]));
        }
        if direct.len() == 2 && code.iter().any(|line| line.text == "push 30h") {
            if let Some(offset) = code
                .iter()
                .find_map(|line| displacement(&line.text, "lea rcx,[rax+"))
            {
                if offset + 16 <= size
                    && code
                        .iter()
                        .any(|line| line.text == format!("mov [rsi+{offset:X}h],rax"))
                {
                    callbacks.push(offset);
                }
            }
        }
    }
    let new = one(constructors, "select constructor")?;
    let (options, extend) = one(options, "select options builder")?;
    let (value, string_drop) = one(values, "select value builder")?;
    let callback_offset = one(callbacks, "select callback field")?;
    // The generic options builder consumes a borrowed 40-byte source record and constructs owned
    // native choices. Validate its exact four borrowed-string arguments and iteration stride.
    let extend_lines = lines(image, extend).ok_or("select options extender unreadable")?;
    if !starts(&extend_lines, &["push rsi", "push rdi", "push rbx"])
        || !extend_lines.iter().any(|line| line.text == "mov ecx,28h")
    {
        return Err("select option source stride unresolved".into());
    }
    let extend_calls = calls(&extend_lines);
    let copy = extend_calls
        .last()
        .and_then(|address| lines(image, *address))
        .ok_or("select option copy unresolved")?;
    if !starts(
        &copy,
        &[
            "push rbp", "push r15", "push r14", "push r12", "push rsi", "push rdi", "push rbx",
        ],
    ) {
        return Err("select option copy prologue unresolved".into());
    }
    for expected in [
        "mov rdx,[rbx-18h]",
        "mov r8,[rbx-10h]",
        "mov r9,[rbx-8]",
        "mov rax,[rbx]",
        "mov [rsp+20h],rax",
        "add rbx,28h",
    ] {
        if !copy.iter().any(|line| line.text == expected) {
            return Err(format!("select choice ABI missing {expected}"));
        }
    }
    // Option<SharedString>::drop: None sentinel, otherwise tail-calls the native string destructor.
    let drop = x86::disasm(
        image
            .read(string_drop, 16)
            .ok_or("string destructor unreadable")?,
        string_drop,
        3,
    );
    if drop
        .first()
        .is_none_or(|line| line.text != "cmp byte ptr [rcx],0FFh")
        || drop
            .get(1)
            .is_none_or(|line| !line.text.starts_with("jne ") || line.target.is_none())
        || drop.get(2).is_none_or(|line| line.text != "ret")
    {
        return Err("select string ownership unresolved".into());
    }
    Ok(Select {
        choice_string: None,
        new,
        into_any,
        options,
        options_offset: None,
        value,
        callback_offset,
        string_drop,
        size,
    })
}

pub fn select_scanned(image: &ReferenceScan<'_, '_>) -> Result<Select, String> {
    if current_select::recognizes(image) {
        current_select::locate(image)
    } else if image
        .find_bytes(b"leyline::hosted::select::Select")
        .is_empty()
    {
        legacy_select_scanned(image)
    } else {
        // A recognized official family never falls back to a legacy or partially matching ABI.
        official_select_scanned(image)
    }
}
fn official_select_scanned(image: &ReferenceScan<'_, '_>) -> Result<Select, String> {
    if x86::Abi::of(image) != x86::Abi::Win64 {
        return Err("native select requires validated Win64 ABI".into());
    }
    let (into_any, size) = converter_scanned(image, "leyline::hosted::select::Select")?;
    let mut hosts = BTreeSet::new();
    for address in image.find_bytes(b"playground-pseudo") {
        for reference in image.code_refs(address..address + 17) {
            if lines(image, reference.function).is_some_and(|code| calls(&code).contains(&into_any))
            {
                hosts.insert(reference.function);
            }
        }
    }
    let host = one(hosts.into_iter().collect(), "select reference host")?;
    let host_lines = lines(image, host).ok_or("select reference host unreadable")?;
    let mut targets = BTreeSet::new();
    for target in calls(&host_lines) {
        if target == into_any {
            break;
        }
        targets.insert(target);
    }
    let copies = |code: &[Line]| {
        code.iter()
            .any(|line| immediate(&line.text, "mov ecx,") == Some(size))
            && code.iter().any(|line| line.text == "rep movsb [rdi],[rsi]")
    };
    let mut constructors = Vec::new();
    let mut options = Vec::new();
    let mut values = Vec::new();
    let mut callbacks = Vec::new();
    for target in targets {
        let Some(code) = lines(image, target) else {
            continue;
        };
        if code.len() > 150 || !starts(&code, &["push rbp", "push rsi", "push rdi", "push rbx"]) {
            continue;
        }
        if calls(&code).len() == 2
            && code.iter().take(16).any(|line| line.text.ends_with(",18h"))
            && code
                .iter()
                .filter(|line| line.text.contains("[rbx+"))
                .count()
                > 25
            && code.iter().any(|line| line.text == "mov rbx,rcx")
        {
            constructors.push(target);
        }
        if !copies(&code) {
            continue;
        }
        let direct = calls(&code);
        if direct.len() == 1
            && code.iter().any(|line| line.text == "mov rdx,r8")
            && code.iter().any(|line| line.text == "mov r8,r9")
        {
            options.push((target, direct[0]));
        }
        if direct.len() == 2 && code.iter().any(|line| line.text == "test r8,r8") {
            values.push((target, direct[1]));
        }
        if direct.len() == 2 && code.iter().any(|line| line.text == "push 30h") {
            if let Some(offset) = code
                .iter()
                .find_map(|line| displacement(&line.text, "lea rcx,[rax+"))
            {
                if offset + 16 <= size
                    && code
                        .iter()
                        .any(|line| line.text == format!("mov [rsi+{offset:X}h],rax"))
                {
                    callbacks.push((offset, target));
                }
            }
        }
    }
    let new = one(constructors, "select constructor")?;
    let (options, extend) = one(options, "select options builder")?;
    let (value, string_drop) = one(values, "select value builder")?;
    let (callback_offset, callback_builder) = one(callbacks, "select callback field")?;
    let choice_string = validate_official(
        image,
        new,
        into_any,
        options,
        value,
        extend,
        callback_builder,
        callback_offset,
        string_drop,
        size,
    )?;
    // Option<SharedString>::drop: None sentinel, otherwise tail-calls the native string destructor.
    let drop = x86::disasm(
        image
            .read(string_drop, 16)
            .ok_or("string destructor unreadable")?,
        string_drop,
        3,
    );
    if drop
        .first()
        .is_none_or(|line| line.text != "cmp byte ptr [rcx],0FFh")
        || drop
            .get(1)
            .is_none_or(|line| !line.text.starts_with("jne ") || line.target.is_none())
        || drop.get(2).is_none_or(|line| line.text != "ret")
    {
        return Err("select string ownership unresolved".into());
    }
    Ok(Select {
        choice_string: Some(choice_string),
        new,
        into_any,
        options,
        options_offset: None,
        value,
        callback_offset,
        string_drop,
        size,
    })
}

fn require(code: &[Line], expected: &[String], label: &str) -> Result<(), String> {
    for text in expected {
        if !code.iter().any(|line| line.text == *text) {
            return Err(format!("official select {label}: missing {text}"));
        }
    }
    Ok(())
}
fn proof(code: &[Line], expected: &[&str], label: &str) -> Result<(), String> {
    require(
        code,
        &expected.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        label,
    )
}
fn after(code: &[Line], text: &str) -> Result<usize, String> {
    one(
        code.windows(2)
            .filter_map(|pair| {
                (pair[0].text == text && pair[1].text.starts_with("call "))
                    .then_some(pair[1].target)
                    .flatten()
            })
            .collect(),
        "official field call",
    )
}
fn body(image: &Image<'_>, address: usize) -> Result<Vec<Line>, String> {
    lines(image, address).ok_or_else(|| "official select body unavailable".into())
}
fn source(image: &ReferenceScan<'_, '_>, code: &[Line]) -> bool {
    let path=b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/leyline/src\\hosted\\select.rs";
    code.iter().filter_map(|line| line.target).any(|record| {
        image.read_usize(record + 8) == Some(path.len())
            && image
                .read_usize(record)
                .is_some_and(|p| image.read(p, path.len()) == Some(path))
    })
}
#[allow(clippy::too_many_arguments)]
fn validate_official(
    image: &ReferenceScan<'_, '_>,
    new: usize,
    into: usize,
    options: usize,
    value: usize,
    extend: usize,
    callback: usize,
    offset: usize,
    string_drop: usize,
    size: usize,
) -> Result<usize, String> {
    let constructor = body(image, new)?;
    if !source(image, &constructor) {
        return Err("official select constructor source ownership unresolved".into());
    }
    require(
        &constructor,
        &[format!("and qword ptr [rbx+{offset:X}h],0")],
        "callback initialization",
    )?;
    proof(
        &constructor,
        &[
            "mov byte ptr [rbp+380h],18h",
            "mov [rbp+388h],rdx",
            "mov [rbp+390h],r8",
            "mov rbx,rcx",
            "mov rax,rbx",
        ],
        "borrowed static identifier",
    )?;
    let opts = body(image, options)?;
    let choices = one(
        opts.iter()
            .filter_map(|l| displacement(&l.text, "lea rcx,[rdx+"))
            .collect(),
        "official choices field",
    )?;
    require(
        &constructor,
        &[
            format!("and qword ptr [rbx+{choices:X}h],0"),
            format!("mov [rbx+{:X}h],rcx", choices + 8),
            format!("movups [rbx+{:X}h],xmm0", choices + 16),
        ],
        "empty choices",
    )?;
    require(
        &opts,
        &[
            "mov rdx,r8".into(),
            "mov r8,r9".into(),
            format!("mov ecx,{size:X}h"),
            "rep movsb [rdi],[rsi]".into(),
        ],
        "options move",
    )?;
    if calls(&opts) != [extend] {
        return Err("official options extender ambiguous".into());
    }
    let ext = body(image, extend)?;
    proof(
        &ext,
        &[
            "mov rsi,r8",
            "mov rbx,rdx",
            "mov rdi,rcx",
            "mov rax,r8",
            "sub rax,rdx",
            "push 28h",
            "pop rcx",
            "div rcx",
            "add rbx,18h",
            "mov rdx,[rbx-18h]",
            "mov r8,[rbx-10h]",
            "mov r9,[rbx-8]",
            "mov rax,[rbx]",
            "mov [rsp+20h],rax",
            "mov rcx,r12",
            "mov ecx,138h",
            "mov rdi,r15",
            "mov rsi,r12",
            "rep movsb [rdi],[rsi]",
            "add r15,138h",
            "add rbx,28h",
            "mov [rdi+10h],rax",
        ],
        "inline40-to312 choices",
    )?;
    let compact = ext
        .iter()
        .filter(|line| line.text != "nop")
        .collect::<Vec<_>>();
    let argument_block = [
        "mov rdx,[rbx-18h]",
        "mov r8,[rbx-10h]",
        "mov r9,[rbx-8]",
        "mov rax,[rbx]",
        "mov [rsp+20h],rax",
        "mov rcx,r12",
    ];
    if !compact.windows(argument_block.len() + 1).any(|window| {
        window[..argument_block.len()]
            .iter()
            .zip(argument_block)
            .all(|(line, text)| line.text == text)
            && window[argument_block.len()].text.starts_with("call ")
    }) {
        return Err("official choice borrowed argument dataflow unresolved".into());
    }
    let move_block = [
        "mov ecx,138h",
        "mov rdi,r15",
        "mov rsi,r12",
        "rep movsb [rdi],[rsi]",
    ];
    if !compact.windows(move_block.len()).any(|window| {
        window
            .iter()
            .zip(move_block)
            .all(|(line, text)| line.text == text)
    }) {
        return Err("official choice complete owned move unresolved".into());
    }
    let direct = calls(&ext);
    if direct.len() != 2 {
        return Err("official choice construction calls unresolved".into());
    }
    let choice = body(image, direct[1])?;
    let val = body(image, value)?;
    let val_calls = calls(&val);
    if val_calls.len() != 2
        || val_calls[1] != string_drop
        || calls(&choice) != [val_calls[0], val_calls[0]]
    {
        return Err("official choice/value SharedString builder differs".into());
    }
    let value_field = one(
        val.iter()
            .filter_map(|l| displacement(&l.text, "lea rcx,[rdx+"))
            .collect(),
        "official value field",
    )?;
    require(
        &constructor,
        &[format!("mov [rbx+{value_field:X}h],al")],
        "value None initialization",
    )?;
    proof(&constructor, &["mov al,0FFh"], "value sentinel")?;
    require(
        &val,
        &[
            "mov rdx,r8".into(),
            "mov r8,r9".into(),
            "test r8,r8".into(),
            format!("mov [rsi+{value_field:X}h],al"),
            format!("mov ecx,{size:X}h"),
            "rep movsb [rdi],[rsi]".into(),
        ],
        "owned value move",
    )?;
    proof(
        &choice,
        &[
            "mov rdi,r9",
            "mov rbx,[rbp+50h]",
            "mov rdx,rdi",
            "mov r8,rbx",
            "movups [rsi+28h],xmm0",
            "mov [rsi+38h],rax",
            "movups [rsi+40h],xmm0",
            "mov [rsi+50h],rax",
            "or word ptr [rsi+130h],0FFFFh",
            "or qword ptr [rsi],0FFFFFFFFFFFFFFFFh",
        ],
        "owned choice constructor",
    )?;
    let ss = body(image, val_calls[0])?;
    proof(
        &ss,
        &[
            "mov rdi,r8",
            "mov rbx,rdx",
            "mov rsi,rcx",
            "mov rdx,rbx",
            "mov r8,rdi",
            "lea rcx,[rax+10h]",
            "mov [rsi+8],r14",
            "mov [rsi+10h],r15",
            "mov byte ptr [rsi],19h",
        ],
        "owned SharedString",
    )?;
    let inline = body(
        image,
        *calls(&ss)
            .first()
            .ok_or("SharedString inline constructor absent")?,
    )?;
    proof(
        &inline,
        &[
            "cmp r8,18h",
            "mov [rsi],dil",
            "movups [rsi+1],xmm0",
            "mov byte ptr [rsi],18h",
            "mov byte ptr [rsi],0FFh",
        ],
        "SharedString inline/static niches",
    )?;
    let option = x86::disasm(
        image.read(string_drop, 16).ok_or("option drop")?,
        string_drop,
        3,
    );
    if !starts(&option, &["cmp byte ptr [rcx],0FFh"])
        || option.get(2).is_none_or(|l| l.text != "ret")
    {
        return Err("official option drop unresolved".into());
    }
    let shared_drop = option
        .get(1)
        .and_then(|l| l.target)
        .ok_or("SharedString destructor absent")?;
    let sd = x86::disasm(
        image.read(shared_drop, 32).ok_or("SharedString drop")?,
        shared_drop,
        8,
    );
    proof(
        &sd,
        &[
            "cmp byte ptr [rcx],19h",
            "mov rax,[rcx+8]",
            "lock dec qword ptr [rax]",
            "add rcx,8",
            "ret",
        ],
        "SharedString paired release",
    )?;
    let arc_slow = sd
        .iter()
        .find(|l| l.text.starts_with("jmp "))
        .and_then(|l| l.target)
        .ok_or("SharedString slow release absent")?;
    // The converter's actual AnyElement vtable leads to the precise native widget destructor.
    let converter = body(image, into)?;
    let wrapper = body(
        image,
        *calls(&converter)
            .get(1)
            .ok_or("official converter wrapper absent")?,
    )?;
    let table = one(
        wrapper
            .windows(2)
            .filter_map(|p| {
                (p[0].text.starts_with("lea rax,[") && p[1].text == "mov [rsi+10h],rax")
                    .then_some(p[0].target)
                    .flatten()
            })
            .collect(),
        "official element vtable",
    )?;
    let outer_drop = body(image, image.read_usize(table).ok_or("element drop")?)?;
    let frame_drop = body(image, *calls(&outer_drop).first().ok_or("frame drop")?)?;
    let widget_drop = body(image, after(&frame_drop, "lea rcx,[rax+10h]")?)?;
    require(
        &widget_drop,
        &[
            format!("lea rax,[rcx+{choices:X}h]"),
            format!("mov rsi,[rax+{:X}h]", choices + 8),
            "add rsi,138h".into(),
            "mov r8d,138h".into(),
            format!("movzx eax,byte ptr [rax+{value_field:X}h]"),
        ],
        "converter-owned widget lifetime",
    )?;
    let choice_drops = calls(&widget_drop)
        .into_iter()
        .filter(|target| {
            body(image, *target).is_ok_and(|c| {
                c.iter().any(|l| l.text == "cmp byte ptr [rcx+28h],19h")
                    && c.iter().any(|l| l.text == "cmp byte ptr [rax+40h],19h")
            })
        })
        .collect::<BTreeSet<_>>();
    let choice_drop = body(
        image,
        one(
            choice_drops.into_iter().collect(),
            "official choice destructor",
        )?,
    )?;
    if calls(&choice_drop)
        .iter()
        .filter(|target| **target == arc_slow)
        .count()
        < 2
    {
        return Err("official choice strings lack paired release".into());
    }
    // Native Rc<dyn Fn(SharedString,Window,App)>: header, field, owned argument and paired drop.
    let cb = body(image, callback)?;
    let cb_calls = calls(&cb);
    if cb_calls.len() != 2 {
        return Err("official callback builder calls unresolved".into());
    }
    proof(
        &cb,
        &[
            "push 1",
            "pop rax",
            "mov [rcx-10h],rax",
            "mov [rcx-8],rax",
            "push 8",
            "pop rcx",
            "push 30h",
            "pop rdx",
            "movups [rax],xmm0",
            "movups [rax+10h],xmm1",
            "movups [rax+20h],xmm2",
        ],
        "Rc callback header",
    )?;
    require(
        &cb,
        &[
            format!("lea rcx,[rax+{offset:X}h]"),
            format!("mov [rsi+{offset:X}h],rax"),
            format!("mov [rsi+{:X}h],rax", offset + 8),
            format!("mov ecx,{size:X}h"),
        ],
        "Rc callback field",
    )?;
    let cb_table = one(
        cb.windows(2)
            .filter_map(|p| {
                (p[0].text.starts_with("lea rax,[")
                    && p[1].text == format!("mov [rsi+{:X}h],rax", offset + 8))
                .then_some(p[0].target)
                .flatten()
            })
            .collect(),
        "official callback vtable",
    )?;
    if image.read_usize(cb_table + 8) != Some(32)
        || image.read_usize(cb_table + 16) != Some(8)
        || image.read_usize(cb_table + 32) != image.read_usize(cb_table + 40)
    {
        return Err("official callback payload/vtable ABI unresolved".into());
    }
    let cb_call = image.read_usize(cb_table + 40).ok_or("callback call")?;
    let call = body(image, cb_call)?;
    proof(
        &call,
        &["mov rsi,r9", "mov [rbp-18h],rdx", "mov rcx,[rbp-18h]"],
        "owned SharedString callback argument",
    )?;
    if !calls(&call).contains(&shared_drop) {
        return Err("official callback owned string lacks paired drop".into());
    }
    let once = body(
        image,
        image.read_usize(cb_table + 24).ok_or("callback once")?,
    )?;
    if calls(&once).first() != Some(&cb_call) {
        return Err("official callback once dispatch differs".into());
    }
    proof(
        &once,
        &[
            "mov r10,[rdx+10h]",
            "movups xmm0,[rdx]",
            "mov [rax+18h],r8",
            "mov [rax+20h],r9",
            "mov rdx,rax",
        ],
        "four-argument callback forwarding",
    )?;
    let rc_drop = x86::disasm(
        image.read(cb_calls[1], 32).ok_or("Rc drop")?,
        cb_calls[1],
        6,
    );
    proof(
        &rc_drop,
        &[
            "mov rax,[rcx]",
            "test rax,rax",
            "dec qword ptr [rax]",
            "ret",
        ],
        "Rc optional release",
    )?;
    let rc_slow = rc_drop
        .iter()
        .find(|l| l.text.starts_with("je ") && l.target.is_some_and(|t| image.is_function(t)))
        .and_then(|l| l.target)
        .ok_or("Rc slow drop")?;
    if after(&widget_drop, &format!("lea rcx,[rax+{offset:X}h]"))? != rc_slow {
        return Err("official widget callback release differs".into());
    }
    let slow = body(image, rc_slow)?;
    proof(
        &slow,
        &[
            "mov rax,[rcx]",
            "mov rcx,[rcx+8]",
            "mov rax,[rcx]",
            "mov rsi,[rcx+10h]",
            "test rax,rax",
            "add rcx,10h",
            "dec qword ptr [rcx+8]",
            "mov rax,[rax+8]",
        ],
        "callback destructor/weak lifetime",
    )?;
    Ok(val_calls[0])
}


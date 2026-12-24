//! Borrowed MESSAGE_CREATE dispatch and native parser call discovery.
use phoenix_hook::{
    image::Image,
    x86::{self, Line},
};

fn body(image: &Image<'_>, address: usize) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(address)?;
    Some(x86::disasm(
        image.read(start, end - start)?,
        start,
        usize::MAX,
    ))
}
fn has(lines: &[Line], text: &str) -> bool {
    lines.iter().any(|l| l.text == text)
}
fn hex(text: &str) -> Option<usize> {
    usize::from_str_radix(text.trim_end_matches('h'), 16).ok()
}
fn displacement(text: &str, prefix: &str) -> Option<usize> {
    hex(text.strip_prefix(prefix)?.strip_suffix(']')?)
}

/// This proves only a borrowed raw dispatch JSON source and opaque output-pointer forwarding.
/// It does not publish an event, decode a Message, attach a hook or supply Store/UI ownership.
#[derive(Debug)]
pub struct GatewayCreate {
    pub handler: usize,
    pub table_slots: Vec<usize>,
    pub parse_json: usize,
    pub name_pointer: usize,
    pub name_length: usize,
    pub json_pointer: usize,
    pub json_length: usize,
    /// Only this first initialized output word can be inspected after original forwarding.
    /// Success leaves the remainder inactive: never materialize an initialized [u64; 12].
    pub success_niche: u64,
    pub parser_fields: usize,
}

const MESSAGE_CREATE_FIELDS: &[u8] = b"mentionsresolvedmention_rolesmention_everyonecomponentspollcallmessage_snapshotsmention_gamesmedia_mention";

fn gateway_name(image: &Image<'_>, slot: usize, expected: &[u8]) -> bool {
    image.read_usize(slot + 8) == Some(expected.len())
        && image
            .read_usize(slot)
            .and_then(|pointer| image.read(pointer, expected.len()))
            == Some(expected)
}

pub(crate) fn gateway_messages(image: &Image<'_>) -> Result<([usize; 4], Vec<usize>), String> {
    let names: [&[u8]; 4] = [
        b"MESSAGE_CREATE",
        b"MESSAGE_DELETE",
        b"MESSAGE_DELETE_BULK",
        b"MESSAGE_UPDATE",
    ];
    let mut found = Vec::new();
    for slot in crate::string_records::records(image, names[0]) {
        if !names
            .iter()
            .enumerate()
            .all(|(index, expected)| gateway_name(image, slot + index * 24, expected))
        {
            continue;
        }
        let handlers = [0, 1, 2, 3].map(|index| image.read_usize(slot + index * 24 + 16));
        let [Some(create), Some(delete), Some(bulk), Some(update)] = handlers else {
            return Err("gateway message table is truncated".into());
        };
        let handlers = [create, delete, bulk, update];
        if !handlers.iter().all(|&handler| image.is_function(handler))
            || handlers[1] != handlers[2]
            || handlers[0] == handlers[1]
            || handlers[3] == handlers[1]
            || handlers[0] == handlers[3]
        {
            return Err("gateway message table handler identity changed".into());
        }
        found.push((slot, handlers));
    }
    found.sort_unstable();
    found.dedup();
    let Some(&(_, handlers)) = found.first() else {
        return Err("gateway message domain table missing".into());
    };
    if found.iter().any(|&(_, other)| other != handlers) {
        return Err("gateway message table copies disagree".into());
    }
    Ok((handlers, found.into_iter().map(|(slot, _)| slot).collect()))
}

#[cfg(all(feature = "native-development-hooks", windows, target_arch = "x86_64"))]
pub(crate) fn update_handler(image: &Image<'_>) -> Result<usize, String> {
    let ([_, _, _, update], _) = gateway_messages(image)?;
    Ok(update)
}

fn defines(line: &Line, register: &str) -> bool {
    line.text.split_once(' ').is_some_and(|(op, operands)| {
        let aliases: &[&str] = match register {
            "rcx" => &["rcx", "ecx", "cx", "cl", "ch"],
            "rdx" => &["rdx", "edx", "dx", "dl", "dh"],
            "rax" => &["rax", "eax", "ax", "al", "ah"],
            "r8" => &["r8", "r8d", "r8w", "r8b"],
            "r9" => &["r9", "r9d", "r9w", "r9b"],
            "r12" => &["r12", "r12d", "r12w", "r12b"],
            "r13" => &["r13", "r13d", "r13w", "r13b"],
            _ => &[register],
        };
        !matches!(op, "cmp" | "test" | "push")
            && operands
                .split(',')
                .next()
                .is_some_and(|destination| aliases.contains(&destination))
    })
}

/// Discover MESSAGE_CREATE from the target's actual domain records and native parser call.
///
/// The proved Win64 call has explicit out-pointer RCX, Store RDX, borrowed event R8, context R9,
/// returning the same out-pointer in RAX. A later adapter must forward those four arguments once
/// and preserve the original opaque output; no legacy aggregate return/type cast is justified.
/// JSON must be copied while the borrowed event is live. Current-user/channel/guild lookup,
/// optimistic classification and native notification delivery remain separate dependencies.
pub fn locate_gateway_create(image: &Image<'_>) -> Result<GatewayCreate, String> {
    if image.pointer_width != 8 || x86::Abi::of(image) != x86::Abi::Win64 {
        return Err("gateway MESSAGE_CREATE requires validated Win64 input flow".into());
    }
    let ([handler, _, _, _], table_slots) = gateway_messages(image)?;
    if let Some((build, lines)) = current_source(image, handler) {
        return locate_current_create(image, handler, table_slots, &lines, build);
    }
    let lines = body(image, handler).ok_or("gateway MESSAGE_CREATE body unavailable")?;
    let first_call = lines
        .iter()
        .position(|line| line.text.starts_with("call "))
        .ok_or("gateway MESSAGE_CREATE parser call missing")?;
    let saves = ["mov rdi,r9", "mov r12,r8", "mov rbx,rdx", "mov r13,rcx"];
    let Some(save_at) = first_call.checked_sub(8) else {
        return Err("gateway MESSAGE_CREATE four-pointer entry missing".into());
    };
    if !lines[save_at..save_at + 4]
        .iter()
        .zip(saves)
        .all(|(line, expected)| line.text == expected)
        || lines[..save_at].iter().any(|line| {
            ["rcx", "rdx", "r8", "r9"]
                .iter()
                .any(|register| defines(line, register))
        })
    {
        return Err("gateway MESSAGE_CREATE four-pointer entry changed".into());
    }
    let input = lines
        .get(first_call.saturating_sub(4)..=first_call)
        .filter(|window| window.len() == 5)
        .ok_or("gateway MESSAGE_CREATE JSON input flow missing")?;
    let json_pointer = displacement(&input[0].text, "mov rdx,[r8+")
        .ok_or("gateway MESSAGE_CREATE JSON pointer source changed")?;
    let json_length = displacement(&input[1].text, "mov r14,[r8+")
        .ok_or("gateway MESSAGE_CREATE JSON length source changed")?;
    if !input[2].text.starts_with("lea rcx,[rbp+")
        || input[3].text != "mov r8,r14"
        || json_pointer != 16
        || json_length != json_pointer + 8
    {
        return Err("gateway MESSAGE_CREATE borrowed JSON ABI changed".into());
    }
    let parse_json = lines[first_call]
        .target
        .filter(|&address| image.is_function(address))
        .ok_or("gateway MESSAGE_CREATE direct parser missing")?;
    let parsed = body(image, parse_json).ok_or("gateway MESSAGE_CREATE parser body missing")?;
    let parser_prefix = &parsed[..parsed.len().min(24)];
    let parser_call = parser_prefix
        .iter()
        .position(|line| line.text.starts_with("call "))
        .ok_or("gateway MESSAGE_CREATE parser deserializer missing")?;
    if !parser_prefix.windows(3).any(|window| {
        window[0].text == "mov rdi,r8"
            && window[1].text == "mov rbx,rdx"
            && window[2].text == "mov rsi,rcx"
    }) || parser_prefix[..parser_call]
        .iter()
        .any(|line| defines(line, "rdx") || defines(line, "r8"))
        || !parsed.windows(3).any(|window| {
            window[0].text == "mov rdx,rbx"
                && window[1].text == "mov r8,rdi"
                && window[2].text.starts_with("call ")
        })
    {
        return Err("gateway MESSAGE_CREATE parser byte-slice forwarding changed".into());
    }
    let fields = parser_prefix
        .windows(3)
        .filter(|window| {
            window[0].text.starts_with("lea r9,[")
                && window[1].text.starts_with("lea rcx,[rbp-")
                && window[2].text.starts_with("call ")
        })
        .filter_map(|window| window[0].target)
        .filter(|&address| {
            image.read(address, MESSAGE_CREATE_FIELDS.len()) == Some(MESSAGE_CREATE_FIELDS)
        })
        .collect::<Vec<_>>();
    let [parser_fields] = fields.as_slice() else {
        return Err("gateway MESSAGE_CREATE parser field metadata changed".into());
    };
    let error = &lines[first_call + 1..lines.len().min(first_call + 40)];
    if !error
        .windows(2)
        .any(|window| window[0].text == "mov rbx,[r12]" && window[1].text == "mov rdi,[r12+8]")
        || !has(error, "mov qword ptr [r13],0FFFFFFFFFFFFFFFFh")
        || !has(error, "mov [r13+28h],r14")
    {
        return Err("gateway MESSAGE_CREATE error name/sret flow changed".into());
    }
    let output_slot = lines[first_call + 1..lines.len().min(first_call + 50)]
        .iter()
        .find_map(|line| {
            line.text
                .strip_prefix("mov [rbp+")?
                .strip_suffix("],r13")
                .and_then(hex)
        })
        .ok_or("gateway MESSAGE_CREATE output-pointer retention missing")?;
    let output_reload = format!("mov r13,[rbp+0{output_slot:X}h]");
    let success = "mov qword ptr [r13],0FFFFFFFFFFFFFFFEh";
    let successes = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.text == success)
        .collect::<Vec<_>>();
    // Both observed normal completion blocks initialize the niche. Refuse a missing write in
    // either block rather than accepting the other remaining success branch as sufficient proof.
    if successes.len() != 2
        || successes.iter().any(|(index, _)| {
            lines[..*index]
                .iter()
                .rev()
                .find(|line| defines(line, "r13"))
                .is_none_or(|line| line.text != output_reload)
        })
        || !lines.windows(16).any(|window| {
            window[0].text == "mov rax,r13"
                && window.iter().any(|line| line.text == "ret")
                && !window[1..]
                    .iter()
                    .take_while(|line| line.text != "ret")
                    .any(|line| defines(line, "rax"))
        })
    {
        return Err("gateway MESSAGE_CREATE opaque success/sret flow changed".into());
    }
    Ok(GatewayCreate {
        handler,
        table_slots,
        parse_json,
        name_pointer: 0,
        name_length: 8,
        json_pointer,
        json_length,
        success_niche: u64::MAX - 1,
        parser_fields: *parser_fields,
    })
}

/// Phoenix 2.0.102170 keeps these bodies' lengths and instruction layout;
/// only embedded relocated addresses differ from 2.0.101989.
struct CurrentProfile {
    create: &'static str,
    probe: &'static str,
    parser: &'static str,
    error: &'static str,
}

const CURRENT: [CurrentProfile; 2] = [
    // 2.0.101989
    CurrentProfile {
        create: "0e71e9ec42bb956559e4d061cf0a2f3fcf53e8aed2a00b3587e4e4951ad2e727",
        probe: "24ba2f8e6f97e3f8dec9771f775f11294b7da43ba09efabbb1bd3c079ac25b6e",
        parser: "261e3c2cda652300734676815d8994aec7d34cb034ec55b5eadca9424874fb21",
        error: "7a49afcf472521f93d15b6a95252581e60fd673e8b8fca86cb2ef624cc7b198f",
    },
    // 2.0.102170
    CurrentProfile {
        create: "1d9065ecc1ed527b1466a8eecdadc49fa790cfe85f6820f997311c8e1f4f83a2",
        // The stack probe has no relocated operand and is unchanged.
        probe: "24ba2f8e6f97e3f8dec9771f775f11294b7da43ba09efabbb1bd3c079ac25b6e",
        parser: "036e8cb135d94497d1229ace1833cf9c296af82e37b2a5e5402ee177920123ef",
        error: "a7f3c4805727fa739dfe4f2a5a3a8d2dc183266d27e4cd923d277ad97cc93e31",
    },
];

/// Index into `CURRENT` of the build whose MESSAGE_CREATE handler matched.
/// Later current-build steps must use this same profile.
pub(crate) fn current_build(image: &Image<'_>, handler: usize) -> Option<usize> {
    current_source(image, handler).map(|(build, _)| build)
}

fn current_source(image: &Image<'_>, handler: usize) -> Option<(usize, Vec<Line>)> {
    CURRENT
        .iter()
        .enumerate()
        .find_map(|(build, profile)| {
            Some((build, current_body(image, handler, profile.create)?))
        })
}

fn current_body(image: &Image<'_>, entry: usize, digest: &str) -> Option<Vec<Line>> {
    let (start, end) = image.function_bounds(entry)?;
    if start != entry
        || end <= start
        || end - start > 0x6000
        || embercord_core::install::sha256(image.read(start, end - start)?) != digest
    {
        return None;
    }
    body(image, entry)
}

fn current_parser(
    image: &Image<'_>,
    source: &[Line],
    profile: &CurrentProfile,
) -> Result<(usize, usize), String> {
    let parsers = source
        .windows(4)
        .filter_map(|w| {
            (w[0].text == "mov rdx,[r8+10h]"
                && w[1].text == "mov r8,[r8+18h]"
                && w[2].text == "lea rcx,[rbp+0FE0h]"
                && w[3].text.starts_with("call "))
            .then_some(w[3].target)
            .flatten()
        })
        .collect::<Vec<_>>();
    let [parser] = parsers.as_slice() else {
        return Err("current typed MESSAGE_CREATE parser entry changed".into());
    };
    let code = current_body(image, *parser, profile.parser)
        .ok_or("current typed MESSAGE_CREATE parser changed")?;
    let schemas = code
        .iter()
        .filter(|l| l.text.starts_with("lea r9,["))
        .filter_map(|l| l.target)
        .filter(|&p| image.read(p, MESSAGE_CREATE_FIELDS.len()) == Some(MESSAGE_CREATE_FIELDS))
        .collect::<Vec<_>>();
    let [fields] = schemas.as_slice() else {
        return Err("current typed MESSAGE_CREATE parser schema changed".into());
    };
    Ok((*parser, *fields))
}

fn locate_current_create(
    image: &Image<'_>,
    handler: usize,
    table_slots: Vec<usize>,
    source: &[Line],
    build: usize,
) -> Result<GatewayCreate, String> {
    let profile = &CURRENT[build];
    // The pinned handler uses a Win64 stack probe before saving RCX/RDX/R8/R9 as
    // RDI/RBX/R15/R14. Verify that call preserves those incoming arguments.
    let probe = source
        .windows(3)
        .find_map(|w| {
            (w[0].text == "mov eax,1488h"
                && w[1].text.starts_with("call ")
                && w[2].text == "sub rsp,rax")
                .then_some(w[1].target)
                .flatten()
        })
        .ok_or("current gateway MESSAGE_CREATE stack probe missing")?;
    current_body(image, probe, profile.probe)
        .ok_or("current gateway MESSAGE_CREATE stack probe changed")?;

    let (parse_json, parser_fields) = current_parser(image, source, profile)?;
    // Parse failure still consumes only the initialized borrowed name pair for
    // the error name. Its helper also copies the borrowed JSON length as an
    // opaque diagnostic field and initializes the error niche separately.
    let error = source
        .windows(4)
        .find_map(|w| {
            (w[0].text == "mov r8,[rbp+0FE8h]"
                && w[1].text == "lea rcx,[rbp+9C0h]"
                && w[2].text == "mov rdx,r15"
                && w[3].text.starts_with("call "))
            .then_some(w[3].target)
            .flatten()
        })
        .ok_or("current gateway MESSAGE_CREATE borrowed error input missing")?;
    current_body(image, error, profile.error)
        .ok_or("current gateway MESSAGE_CREATE borrowed error input changed")?;

    // Both native success arms reload the same saved sret from +1338 and
    // initialize its first word before returning that original pointer.
    let success = "mov qword ptr [rdi],0FFFFFFFFFFFFFFFEh";
    if source.iter().filter(|l| l.text == success).count() != 2
        || source
            .windows(2)
            .filter(|w| w[0].text == "mov rdi,[rbp+1338h]" && w[1].text == success)
            .count()
            != 2
        || !source
            .windows(2)
            .any(|w| w[0].text == success && w[1].text == "mov rax,rdi")
    {
        return Err("current gateway MESSAGE_CREATE success or sret changed".into());
    }

    Ok(GatewayCreate {
        handler,
        table_slots,
        parse_json,
        name_pointer: 0,
        name_length: 8,
        json_pointer: 16,
        json_length: 24,
        success_niche: u64::MAX - 1,
        parser_fields,
    })
}

/// Locate the typed membership source from the domain table independently of
/// the borrowed observer's argument and completion checks.
pub(crate) fn locate_current_membership_source(image: &Image<'_>) -> Result<usize, String> {
    let ([handler, _, _, _], _) = gateway_messages(image)?;
    let (build, source) =
        current_source(image, handler).ok_or("current typed MESSAGE_CREATE source changed")?;
    current_parser(image, &source, &CURRENT[build])?;
    Ok(handler)
}

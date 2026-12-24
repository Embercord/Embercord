//! Phoenix 2.0.101989 retained the borrowed Help getter for queries, but moved
//! default selection into the binding parser. Trace both before enabling either.
//! Phoenix 2.0.102170 keeps the same functions, sizes, offsets and tables;
//! only the function bodies moved, so each profile pins its own digests.
use super::*;
use embercord_core::install::sha256;

const STRIDE: usize = 72;
const ROWS: usize = 83;
const EXTENT: usize = ROWS * STRIDE;
type Witness = (usize, &'static str);

fn pinned(s: &ReferenceScan<'_, '_>, f: usize, (len, hash): Witness) -> bool {
    s.is_code(f)
        && f.checked_add(len)
            .is_some_and(|end| s.function_bounds(f) == Some((f, end)))
        && s.read(f, len).is_some_and(|code| sha256(code) == hash)
}

fn owner(s: &ReferenceScan<'_, '_>, registry: usize, witness: Witness) -> Option<usize> {
    let mut matching = BTreeSet::new();
    for r in s.code_refs(registry..registry + 1) {
        if r.line.target == Some(registry) && pinned(s, r.function, witness) {
            matching.insert(r.function);
        }
    }
    one(matching.into_iter().collect(), "current registry owner").ok()
}

fn data(s: &ReferenceScan<'_, '_>, f: usize, offset: usize) -> Option<usize> {
    let at = f.checked_add(offset)?;
    let line = x86::disasm(s.read(at, 7)?, at, 1).pop()?;
    line.target
        .filter(|_| line.len == 7 && line.text.starts_with("lea "))
}

fn call(s: &ReferenceScan<'_, '_>, f: usize, offset: usize) -> Option<usize> {
    let at = f.checked_add(offset)?;
    let bytes = s.read(at, 5)?;
    let (len, t) = x86::call_target(s, bytes, at)?;
    (bytes[0] == 0xe8 && len == 5 && s.is_code(t)).then_some(t)
}

fn callee(s: &ReferenceScan<'_, '_>, f: usize, offset: usize, witness: Witness) -> Option<usize> {
    call(s, f, offset).filter(|&t| pinned(s, t, witness))
}

fn definitions(s: &ReferenceScan<'_, '_>, registry: usize) -> Option<[HelpDefinition; 3]> {
    // All three action registries put Help in slot 20. Require the exact
    // canonical constructor and shared type method alongside the label.
    let mut entries = Vec::new();
    for name in s.find_bytes(b"TOGGLE_HELP") {
        for descriptor in s.pointers_to(name) {
            if !string(s, descriptor, b"TOGGLE_HELP") {
                continue;
            }
            let Some(vtable) = leaf_action(s, s.read_usize(descriptor + 16)?) else {
                continue;
            };
            let primary = s.read_usize(descriptor + 24)?;
            if s.read_usize(descriptor + 32)? != 2
                || s.read_usize(descriptor + 48)? != 0
                || !string(s, primary, b"mod+shift+h")
                || !string(s, primary + 16, b"f1")
                || !string(s, descriptor + 56, b"Workspace")
            {
                return None;
            }
            entries.push(HelpDefinition {
                descriptor,
                primary,
                registry: descriptor.checked_sub(20 * STRIDE)?,
                registry_len: ROWS,
                descriptor_size: STRIDE,
                help_action_vtable: vtable,
            });
        }
    }
    let mut entries: [HelpDefinition; 3] = entries.try_into().ok()?;
    let first = entries.iter().position(|d| d.registry == registry)?;
    entries.swap(0, first);
    let canonical = s.read_usize(entries[0].help_action_vtable + 32)?;
    let action_type = s.read_usize(entries[0].help_action_vtable + 40)?;
    if !s.is_code(action_type) {
        return None;
    }
    if s.read_usize(entries[2].descriptor + 16)? == canonical {
        entries.swap(1, 2);
    }
    if s.read_usize(entries[1].descriptor + 16)? != canonical {
        return None;
    }
    for entry in &entries {
        if s.read_usize(entry.help_action_vtable + 32)? != canonical
            || s.read_usize(entry.help_action_vtable + 40)? != action_type
        {
            return None;
        }
        for index in 0..ROWS {
            let at = entry.registry + index * STRIDE;
            let name_len = s.read_usize(at + 8)?;
            if !(1..=64).contains(&name_len)
                || !s.is_code(s.read_usize(at + 16)?)
                || !string(
                    s,
                    registry + index * STRIDE,
                    s.read(s.read_usize(at)?, name_len)?,
                )
            {
                return None;
            }
        }
    }
    Some(entries)
}

pub(super) fn locate(
    s: &ReferenceScan<'_, '_>,
    getter: usize,
    consumers: &BTreeSet<usize>,
) -> Option<HelpDefaults> {
    PROFILES
        .iter()
        .find_map(|profile| locate_profile(s, profile, getter, consumers))
}

fn locate_profile(
    s: &ReferenceScan<'_, '_>,
    p: &Profile,
    getter: usize,
    consumers: &BTreeSet<usize>,
) -> Option<HelpDefaults> {
    let query = *consumers.iter().find(|&&f| pinned(s, f, p.query))?;
    let display = *consumers.iter().find(|&&f| pinned(s, f, p.display))?;
    let registry = data(s, query, 0x77)?;
    if call(s, query, 0x99)? != getter
        || call(s, display, 0xec)? != getter
        || data(s, display, 0x50)? != registry
        || data(s, display, 0x319)? != registry
    {
        return None;
    }
    let [first, second, preview] = definitions(s, registry)?;

    // The preview registry checks nonempty slices and copies only the
    // first pair. It never supplies the binding parser or needs a filter.
    let preview_owner = owner(s, preview.registry, p.first_only)?;
    let preview_next = callee(s, preview_owner, 0x144, p.first_only_next)?;
    if data(s, preview_owner, 0x41)? != preview.registry
        || data(s, preview_next, 0x29)? != preview.registry
    {
        return None;
    }

    // The central App owner binds the bulk iterator and then special actions.
    // Its last row is checked before advancing (1710h + 48h = 1758h).
    let registrar = owner(s, registry, p.registrar)?;
    let bind = callee(s, registrar, 0x8e, p.bind)?;
    let primary = callee(s, registrar, 0x83, p.primary)?;
    let predicate = callee(s, registrar, 0xcc, p.filter)?;
    let binding_parser = callee(s, registrar, 0xe3, p.parser)?;
    if call(s, registrar, 0x13b)? != bind
        || data(s, registrar, 0xb6)? != registry
        || data(s, primary, 0x67)? != registry
        || data(s, primary, 0x72)? != registry + EXTENT
        || call(s, predicate, 0xb)? != call(s, query, 0x85)?
        || call(s, binding_parser, 0x12b)? != call(s, display, 0x126)?
    {
        return None;
    }

    // All three bulk iterators keep RDI on the original 72-byte descriptor
    // while passing it to the same parser in RDX. Only the iterator retains
    // the action factory. The parser borrows the pair and returns a Vec.
    let secondary = owner(s, second.registry, p.secondary)?;
    let a = callee(s, primary, 0x97, p.bulk)?;
    let b = callee(s, secondary, 0xae, p.bulk2)?;
    let c = callee(s, secondary, 0x14d, p.bulk3)?;
    let first_next = callee(s, a, 0x36, p.first_next)?;
    let second_next = callee(s, b, 0x36, p.second_next)?;
    let third_next = callee(s, c, 0x36, p.third_next)?;
    if data(s, secondary, 0x7d)? != second.registry
        || data(s, secondary, 0x123)? != second.registry
        || data(s, secondary, 0x88)? != second.registry + EXTENT
        || call(s, first_next, 0x1ab)? != binding_parser
        || call(s, second_next, 0x19d)? != binding_parser
        || call(s, third_next, 0x169)? != binding_parser
        || callers(s, binding_parser)
            != BTreeSet::from([registrar, first_next, second_next, third_next])
    {
        return None;
    }

    // The 19 displaced bytes are exactly eight pushes and a fixed SUB.
    // No instruction after the continuation consumes an incoming R11.
    #[cfg(all(windows, target_arch = "x86_64"))]
    s.validate_entry_unwind_plan(binding_parser, PARSER_PROLOGUE, PARSER_PROLOGUE_BYTES)
        .ok()?;
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    return None;
    Some(HelpDefaults {
        getter,
        descriptor: first.descriptor,
        primary: first.primary,
        primary_field: 24,
        primary_len_field: 32,
        alternate_len_field: 48,
        registry,
        registry_len: ROWS,
        descriptor_size: STRIDE,
        help_action_vtable: first.help_action_vtable,
        binding_parser,
        registrar,
        inline_parser: true,
        secondary: Some(second),
    })
}

// Exact unwind-bounded bodies include the descriptor offsets, both loop
// bounds, caller argument setup, borrowed selection and keymap publication.
struct Profile {
    query: Witness,
    display: Witness,
    registrar: Witness,
    parser: Witness,
    bind: Witness,
    primary: Witness,
    bulk: Witness,
    first_next: Witness,
    secondary: Witness,
    bulk2: Witness,
    bulk3: Witness,
    second_next: Witness,
    third_next: Witness,
    first_only: Witness,
    first_only_next: Witness,
    filter: Witness,
}

const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        query: (
            0x1dc,
            "3e8ae2d6152382290b6e862c27516bdadda8639b8ab133835454364c4aa77991",
        ),
        display: (
            0x4ba,
            "a74c8768c60d6ae6b4dd4027915bb2203f373407c82eb7b034b9436112ed0244",
        ),
        registrar: (
            0x178,
            "9e44efa7010aba2c464b73a77b2d5a35ffa6edb0dd527e5097e9cdb2cafd4d8b",
        ),
        parser: (
            0x283,
            "62f8ad4ce10f29e80f44c324b7ad73f812af87789324c13fa6adb69218a394bf",
        ),
        bind: (
            0x98,
            "1fc2b1518acb5310e9e6c424bb8dcc934b494177f9eb03c87bda4635fc7d8212",
        ),
        primary: (
            0xbe,
            "61f51ccd7bba0eb971ad01ad6f975dabdeb852b11d83a41fd8e1f8bf88340c01",
        ),
        bulk: (
            0x18d,
            "902f664f0e912cc00871a9b6387217546a2cb79409d09586038d0b9480a27629",
        ),
        first_next: (
            0x29b,
            "cfd4a97356859b3231217efbb38601357ef0ae8bed84c6c00f68d38864401278",
        ),
        secondary: (
            0x1e5,
            "df83b85424e2c8b82dcdb45f26e8646de06d1497d73f36deb1b3f62390bcd608",
        ),
        bulk2: (
            0x18d,
            "ef12c8a8281ec3ab590dd9e0410d44a81701f08db9d3e86b2a9e79d2ce1978ea",
        ),
        bulk3: (
            0x18d,
            "13f0dc01b63035c08cd789df6ff0cbf9582fc596416e5f42dd3d9c734cd8ca80",
        ),
        second_next: (
            0x29f,
            "94e13e5d2822cb9077a60212005f409acb5175f2baf7fd609f8f764883e4f900",
        ),
        third_next: (
            0x275,
            "63f0f5ce041ffe53d9243afcd9e338b17fc2177f029eea295f2144fe62429b02",
        ),
        first_only: (
            0x16d,
            "25f21ace840e75c331cff42762e61c6e67aedbed869432eb85a5f466658802c1",
        ),
        first_only_next: (
            0xf6,
            "85c45a295426b3af482f4c982cc71d0d4f951cca040d0d4d9357e8d098368ae9",
        ),
        filter: (
            0x75,
            "c07501df6efc7e67ddd70c24d555ae9c0090d541740b5edda4075cbcf4c4050c",
        ),
    },
    // 2.0.102170
    Profile {
        query: (
            0x1dc,
            "420484b6068928a2e15c183daa60f0a8f46a43b6e7e0b02d6134f19c5d70ab06",
        ),
        display: (
            0x4ba,
            "14cd110d9cdccc91f095f5229415d127e0bf4bf738a191bfd41cc265001224dd",
        ),
        registrar: (
            0x178,
            "74a48bf7a29c4d9cac5b6dbde54422d1f7192c53a2b477588966322d874935e4",
        ),
        parser: (
            0x283,
            "83a526bc8f5e04076d33294ebf1c9a5fe91688e0e3201fcaf6047da7a9c3d62e",
        ),
        bind: (
            0x98,
            "9b9147ef1e64c346db817d8dcf4e474cbebafeb11ea99554b12776e4853dddcf",
        ),
        primary: (
            0xbe,
            "c0526380e7c0428936719127fb9bce2064a4b5233bdfebecfd2aa9af30457639",
        ),
        bulk: (
            0x18d,
            "76e105e54d635fa10d0f4c2b52582c23023984846390530c6416b9b73576faa8",
        ),
        first_next: (
            0x29b,
            "55df5e920c31f416103c39878646f844ae8d1a8815d4e9a5e73c98f1dbecf6b3",
        ),
        secondary: (
            0x1e5,
            "71d168d703812cd2ca61d4ab3c743eda85d83a83a4177cf9c2dea016e281b125",
        ),
        bulk2: (
            0x18d,
            "e3b22920ef6f1a0d15aa25cb834cff12782dd11c628f420c342a6a2119b62055",
        ),
        bulk3: (
            0x18d,
            "9c205475e9d2a94a6323b8faa9d0f532af305e1865462ed568b0584b895d8757",
        ),
        second_next: (
            0x29f,
            "a1954fd8e422d7591b7a1ea7036a04a995a455c1db93af33ffcf26c474fd99b5",
        ),
        third_next: (
            0x275,
            "aa37ed75ffab70f390c13bbc4f79f21074a3c08c7f20f9a2c08e36779f21b9a1",
        ),
        first_only: (
            0x16d,
            "eddbabdd0385f20685761ce147bd454495e5e6e5d1d8b9cb5761f35fcda181cf",
        ),
        first_only_next: (
            0xf6,
            "48f6b0f82c39ac414f605fa8fdd695eb5928fdb54a068044491296bb9307a193",
        ),
        filter: (
            0x75,
            "b035f72e088c5050ca4082c418e50bf62621d9fb4282f1954e2a0eabbbc6246e",
        ),
    },
];

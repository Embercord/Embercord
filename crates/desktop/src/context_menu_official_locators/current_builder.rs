//! The current menu passes one settings input in stack slot six and
//! moves items inline. The old two-flag ABI cannot be used for this profile.
use super::*;
use embercord_core::install::sha256;

fn pinned(s: &ReferenceScan<'_, '_>, f: usize, len: usize, digest: &str) -> bool {
    s.is_code(f)
        && f.checked_add(len)
            .is_some_and(|end| s.function_bounds(f) == Some((f, end)))
        && s.read(f, len).is_some_and(|b| sha256(b) == digest)
}

/// Exact function digests per signed build. 2.0.102170 keeps every size,
/// call offset and stack store of 2.0.101989; only relocated bodies differ.
/// The weak owner and both release functions are byte-identical in both.
struct Profile {
    build: &'static str,
    retaining_owner: &'static str,
    input_clone: &'static str,
    moving_owner: &'static str,
    flatten_groups: &'static str,
    grow: &'static str,
}

const PHOENIX_101989: Profile = Profile {
    build: "6b15e76feb5dbdaeb79206a8a2958f43ca8b6200ef67b44644dee11543ab1d79",
    retaining_owner: "43fd694dbb70f428ad7893277ccb4d68aa5860cac4c2a56aa54a66a3d8943d46",
    input_clone: "71292055f3876eee837f10a1971bceaa21370d9e8e4dcc987c16ff2f1da7139a",
    moving_owner: "db5d79181cdbd8d16fa91a07fe929c8e9a9a454a130ecf9cd3d6ed8d93cc5800",
    flatten_groups: "769bd1631177007c7aff4b52d72452e225392ca0f527bcef093c493b1551b109",
    grow: "d4f837287ed5e2ff92fd12ba05a55b0a28e0e8ddb997eeb32b2c61360ccabbd5",
};

const PHOENIX_102170: Profile = Profile {
    build: "1cbe0a620ba01458520eb2c2b7ded6cfce6379fe6cb8dabd0ec7e02c68c47985",
    retaining_owner: "cfba3b7a1ad1832391feeaa8fe2937d232b4964d6e2029d9f078fbaf11a1c6cd",
    input_clone: "f284f1fc14cb26a7bc532c5012621e88377384a6bfd8b4f196e9e6072d0437a2",
    moving_owner: "82cd0963e164e35546a0c33566fff3977ecd4bc2f9b96778df177c7d846dc989",
    flatten_groups: "2f99e5902f13867f8690cc9a2a8bc9bde0278bb2ed80b0fdc1668f5aec68d6be",
    grow: "24bf03a6738dd0bf859a0cdd271c0b84494944de3866a4f21cdaea855319f4d0",
};

pub(super) fn locate(
    s: &ReferenceScan<'_, '_>,
    build: usize,
    source_location: usize,
) -> Result<Metadata, String> {
    let Some(p) = [&PHOENIX_101989, &PHOENIX_102170]
        .into_iter()
        .find(|p| pinned(s, build, 0x3027, p.build))
    else {
        return Err(fail("current seven-argument menu source"));
    };
    let resolve = |caller: usize, offset: usize| -> Result<usize, String> {
        let at = caller
            .checked_add(offset)
            .ok_or_else(|| fail("menu offset"))?;
        let bytes = s.read(at, 5).ok_or_else(|| fail("menu call extent"))?;
        x86::call_target(s, bytes, at)
            .filter(|(n, f)| *n == 5 && s.is_code(*f) && bytes[0] == 0xe8)
            .map(|(_, f)| f)
            .ok_or_else(|| fail("menu call target"))
    };
    let mut sites = Vec::new();
    let mut halves = Vec::new();
    for r in s.code_refs(build..build + 1) {
        if r.line.target != Some(build) || !r.line.text.starts_with("call ") {
            continue;
        }
        let f = r.function;
        // First path owns the 0xd0 input via its retaining clone, second via
        // a move of exactly 0xd0 bytes. Both retain a pair of weak entities.
        let (offset, weak, scale, settings, app) = if pinned(s, f, 0x23b, p.retaining_owner) {
            if !pinned(s, resolve(f, 0xb7)?, 0x442, p.input_clone) {
                return Err(fail("menu input clone"));
            }
            (0x17a, 0x10d, 0x170, 0x16b, 0x166)
        } else if pinned(s, f, 0x4db, p.moving_owner) {
            if resolve(f, 0x1ce)? != resolve(build, 0xcc)? {
                return Err(fail("menu input move"));
            }
            (0x285, 0x219, 0x275, 0x270, 0x264)
        } else {
            return Err(fail("unexpected current menu owner"));
        };
        if r.line.addr != f + offset || resolve(f, offset)? != build {
            return Err(fail("menu call offset"));
        }
        halves.push(resolve(f, weak)?);
        sites.push(Caller {
            function: f,
            call: f + offset,
            float_stack_store: f + scale,
            controls: ControlStores::Settings(f + settings),
            app_stack_store: f + app,
        });
    }
    sites.sort_unstable_by_key(|r| r.call);
    let callers: [Caller; 2] = sites
        .try_into()
        .map_err(|_| fail("current menu requires two owners"))?;
    if callers[0].function == callers[1].function
        || halves[0] != halves[1]
        || !s.read(halves[0], 0x2f).is_some_and(|b| {
            sha256(b) == "36204808945167875816c14aadb57f737410203db0b4e986ef92693a801151b5"
        })
    {
        return Err(fail("menu context weak owner"));
    }
    let owned_input_drop = resolve(build, 0x2e6e)?;
    let owned_context_drop = resolve(build, 0x2e61)?;
    if !pinned(
        s,
        owned_input_drop,
        0xbf,
        "b010345534fd55422f04530ce35092fef8e675368493d519ceca8c6ff0beded8",
    ) || resolve(owned_input_drop, 0x1d)? != resolve(build, 0x2e54)?
        || !pinned(
            s,
            owned_context_drop,
            0x32,
            "15787d3e9649df97eef411de4487205541d482122e2eb5b4e3e18b68313db9e9",
        )
    {
        return Err(fail("current menu input and context release"));
    }
    // Both item producers grow the same Vec for one element (stride 0x220,
    // alignment 8), copy the whole item and publish the advanced length last.
    let flatten_groups = resolve(build, 0x2dfb)?;
    let grow = resolve(build, 0xf53)?;
    if !pinned(s, flatten_groups, 0x1a0, p.flatten_groups)
        || resolve(flatten_groups, 0xf4)? != grow
        || resolve(flatten_groups, 0x111)? != resolve(build, 0xf74)?
        || !pinned(s, grow, 0x36, p.grow)
    {
        return Err(fail("current native menu item storage"));
    }
    Ok(Metadata {
        build,
        source_location,
        callers,
        owned_input_drop,
        owned_context_drop,
        owned_context_clone: None,
        input_bytes: 0xd0,
        context_bytes: 0x40,
        insertion: Insertion::Grow(grow),
        item_bytes: 0x220,
        item_stride_witness: build + 0xf59,
        flatten_groups,
    })
}

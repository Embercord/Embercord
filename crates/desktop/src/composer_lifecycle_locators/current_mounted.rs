//! Current RichTextEditor Element construction and mounted rendering.
use super::*;

const RICH_TEXT: &[u8] = b"mana_gpui::components::rich_text::RichTextEditor";

fn reviewed(
    scan: &ReferenceScan<'_, '_>,
    build: current::Build,
    entry: usize,
    digest: current::Digest,
) -> Option<Vec<Line>> {
    let (a, b) = scan.function_bounds(entry)?;
    let len = b.checked_sub(a)?;
    if a != entry
        || len == 0
        || len > 0x6000
        || embercord_core::install::sha256(scan.read(a, len)?) != digest[build as usize]
    {
        return None;
    }
    body(scan, entry, 0x6000)
}

// Instruction offsets are relative to already identified, wholly checked bodies.
fn target(code: &[Line], offset: usize, mnemonic: &str) -> Option<usize> {
    let at = code.first()?.addr.checked_add(offset)?;
    code.iter()
        .find(|line| line.addr == at && line.text.starts_with(mnemonic))?
        .target
}

fn closure(scan: &ReferenceScan<'_, '_>, table: usize, bytes: usize) -> Option<usize> {
    let invoke = scan.read_usize(table + 32)?;
    (scan.read_usize(table) == Some(0)
        && scan.read_usize(table + 8) == Some(bytes)
        && scan.read_usize(table + 16) == Some(8)
        && scan.read_usize(table + 24) == Some(invoke)
        && scan.is_function(invoke))
    .then_some(invoke)
}

pub(super) fn locate(scan: &ReferenceScan<'_, '_>, model_type: [u64; 2]) -> Option<MountedRender> {
    if x86::Abi::of(scan) != x86::Abi::Win64 || scan.pointer_width != 8 {
        return None;
    }
    // Each signed build is proved on its own; one result never mixes their digests.
    current::Build::ALL
        .into_iter()
        .find_map(|build| locate_build(scan, build, model_type))
}

fn locate_build(
    scan: &ReferenceScan<'_, '_>,
    build: current::Build,
    model_type: [u64; 2],
) -> Option<MountedRender> {
    let anchors: BTreeSet<_> = scan
        .find_bytes(RICH_TEXT)
        .into_iter()
        .flat_map(|text| scan.code_refs(text..text + 1))
        .map(|r| r.function)
        .collect();
    let outer = one(
        anchors
            .iter()
            .copied()
            .filter(|&f| {
                reviewed(
                    scan,
                    build,
                    f,
                    [
                        "ceea28ffdec81b19ed1638318ff86a8d8c6e65f90e96653d040ef80723adeddc",
                        "44b5d28dbc7b08d9c0636cad321ad5c8484e9f9e9083638a55c5caca8d375f76",
                    ],
                )
                .is_some()
            })
            .collect(),
        "current RichText RenderOnce",
    )
    .ok()?;
    let outer_code = body(scan, outer, 512)?;

    // RenderOnce takes six arguments. Its id/no-id carriers each put the same
    // entry Window and App into R8/R9 for their respective owned-props closures.
    let id_carrier = target(&outer_code, 0xde, "call ")?;
    let no_id_carrier = target(&outer_code, 0x117, "call ")?;
    reviewed(
        scan,
        build,
        id_carrier,
        [
            "f51748d1020ca37aedc2a3cbc149eb2aafcbb918db15611ad637a00e0f13add1",
            "9e7663ddb51ec1ab3cde517ae65ffbae48b5f77b6928c01ac6ae8ce76b662fe2",
        ],
    )?;
    reviewed(
        scan,
        build,
        no_id_carrier,
        [
            "e25dd0242085059311ae1cfe73b00e51fe0a959aa595c453269a9fa358bf2c0d",
            "78cc02ed459ec340648f66d9b6c76d518fc90b964a6eb756e45fd305f91a6238",
        ],
    )?;
    let id_table = target(&outer_code, 0xa7, "lea rax,[")?;
    let id = reviewed(
        scan,
        build,
        closure(scan, id_table, 8)?,
        [
            "883b80088b22c8a3269309bd186ba4bfa1ca30520f3c31db6383df54ee0e53b1",
            "a2bd8ae72f24d170ebc55a12afe04189c3e88bdf83505bd96394cf94c5a6f559",
        ],
    )?;
    let no_id = reviewed(
        scan,
        build,
        closure(scan, target(&outer_code, 0xed, "lea rax,[")?, 8)?,
        [
            "2af1cb2761f3a0da73c09bc4f4afd0c5b844a4660d7bfac651f1765394cff85e",
            "4ecd692cad828d000fbe23414acfaed685f299faa0ff0e2e41e9eaf9e7fec098",
        ],
    )?;
    // The alternate id arm defers via a three-pointer capture, then rejoins
    // the same id carrier and table. Validate both dispatches in the forwarder.
    let deferred = reviewed(
        scan,
        build,
        target(&outer_code, 0x14c, "call ")?,
        [
            "b8eef24481763d140e96f0b52840323cac880156e0852a14b1150b470fd23987",
            "7771e8915544583021c661adad226644285d8c0de3789a22b1588ac623c4c1a6",
        ],
    )?;
    reviewed(
        scan,
        build,
        target(&deferred, 0xad, "lea rax,[")?,
        [
            "efa04c415084da1b1438280de4949358cf72e9874aa4953228dce1ed0e0ce184",
            "890b954e4178a6f1af5ee2537cea2ef3738667fa16c7b6ef450b7e297dc7b8c9",
        ],
    )?;
    reviewed(
        scan,
        build,
        target(&deferred, 0xc9, "call ")?,
        [
            "96c1a7ad000e0914a7ac361da1936e8773eb3431e1c0f6f53583ec3433319af6",
            "c0fa56a05206d10c663154a694e84551fa7498a53b1e9a1f6cbbe72a5387e413",
        ],
    )?;
    let bridge = reviewed(
        scan,
        build,
        closure(scan, target(&outer_code, 0x125, "lea rax,[")?, 0x18)?,
        [
            "ec5b6a3b7decf4c1b6b485c0fa6c93eb1ab8ec9b2c9d52d1fa43f284b465e1ff",
            "437932d25fe610b3600810c22e5852aedd8b916c1f629fe3a5f29cc957b3806f",
        ],
    )?;
    if target(&bridge, 0x21, "lea rcx,[") != Some(id_table)
        || target(&bridge, 0x4c, "call ") != Some(id_carrier)
    {
        return None;
    }

    // Both closures clear the original owned-props tag, copy the remaining
    // 0x258 bytes, and pass their owned 0x260-byte local to the same renderer.
    let render = target(&id, 0x54, "call ")?;
    if target(&no_id, 0x54, "call ") != Some(render) {
        return None;
    }
    let code = reviewed(
        scan,
        build,
        render,
        [
            "f2cdc9e6ca63a6bfbe0897ceb55ad6e41179c45f1ffb73b9d39aa734ad303a66",
            "d7e259d9f5378b329beee904bf49ea407737353c552e1e55d8d0100001b3e96b",
        ],
    )?;
    let head = scan.read(render, 17)?;
    if Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 B8 ?? ?? ?? ??")
        .find_in(head)
        .first()
        != Some(&0)
        || !x86::relocatable(head, render)
    {
        return None;
    }
    // The reviewed render has no incoming stack arguments, and borrows the
    // same entity at the beginning of both typed lookup and action capture.
    reviewed(
        scan,
        build,
        target(&code, 0x11, "call ")?,
        [
            "24ba2f8e6f97e3f8dec9771f775f11294b7da43ba09efabbb1bd3c079ac25b6e",
            "24ba2f8e6f97e3f8dec9771f775f11294b7da43ba09efabbb1bd3c079ac25b6e",
        ],
    )?;
    let model_offset = code
        .iter()
        .take(50)
        .find_map(|line| frame_field(&line.text, "lea rcx,[rdx+", "]"))?;
    let compare = target(&code, 0x152, "pcmpeqb xmm0,[")?;
    if model_offset.checked_add(32)? > 0x260
        || scan.read_usize(compare) != Some(model_type[0] as usize)
        || scan.read_usize(compare + 8) != Some(model_type[1] as usize)
    {
        return None;
    }

    let request_layout = one(
        scan.code_refs(outer..outer + 1)
            .into_iter()
            .filter(|r| {
                r.line.text.starts_with("call ")
                    && reviewed(
                        scan,
                        build,
                        r.function,
                        [
                            "bcf9f66bb7a68c078ea0d235574459cad47e911fe776e0a7fcbfcc036700a036",
                            "d33a3f0755d62ea247f62fe59920c90e98f02e1d680256f996715306c342d95a",
                        ],
                    )
                    .is_some()
            })
            .map(|r| r.function)
            .collect(),
        "current RichText request_layout",
    )
    .ok()?;
    let constructor = one(
        anchors
            .into_iter()
            .filter(|&f| {
                reviewed(
                    scan,
                    build,
                    f,
                    [
                        "0c83a690dd99736db46f13d410570da4c0bed3052235e31e27c3e515f6e1365a",
                        "70ae582bfc3ec16aea752ec5e503b1ca92cbde8efc9052b9b5678653f091be0e",
                    ],
                )
                .is_some()
            })
            .collect(),
        "current RichText Element constructor",
    )
    .ok()?;
    let ctor = body(scan, constructor, 256)?;
    let factory = reviewed(
        scan,
        build,
        target(&ctor, 0x7d, "call ")?,
        [
            "4dd97f61fb1372c7d04c6f093910e77ce8432eaf8511e9afe62412cf620da9ef",
            "db4505170272afcb1c55778ca617c47fbf128b228027cfac6e6bc5c90432c4af",
        ],
    )?;
    let erased = target(&factory, 0x112, "lea rax,[")?;
    let thunk = scan.read_usize(erased + 32)?;
    let entry = x86::disasm(scan.read(thunk, 5)?, thunk, 1);
    // The registered Drawable owns 0x5c0 bytes of props followed by its state.
    // The request-layout slot enters the exact function that installs tag 1.
    if scan.read_usize(erased + 8) != Some(0x638)
        || scan.read_usize(erased + 16) != Some(8)
        || !scan.is_code(thunk)
        || entry.first().is_none_or(|line| {
            line.len != 5 || !line.text.starts_with("jmp ") || line.target != Some(request_layout)
        })
    {
        return None;
    }
    Some(MountedRender {
        render,
        request_layout,
        model_offset,
        model_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn current_mounted_element_owns_the_render_and_typed_model() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable fixture");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let scan = ReferenceScan::new(image);
        let model = [0x3506f3ce1040e63f, 0x960ca65a8c998c7a];
        let found = locate(&scan, model).unwrap();
        assert_eq!(found.model_offset, 0x1a0);
        assert!(locate(&scan, [model[0] ^ 1, model[1]]).is_none());
        let renderer = body(image, found.render, 0x6000).unwrap();
        let type_data = target(&renderer, 0x152, "pcmpeqb xmm0,[").unwrap();
        println!("actual mounted RichText Element {found:#x?}");
        drop(scan);

        for (at, label) in [
            (found.render, "actual renderer ABI"),
            (found.request_layout, "erased request_layout owner"),
            (type_data, "exact model type"),
        ] {
            let modified = Image {
                path: image.path.clone(),
                build_id: None,
                pdata: image.pdata,
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pointer_width: image.pointer_width,
                segments: image
                    .segments
                    .iter()
                    .map(|segment| Segment {
                        addr: segment.addr,
                        executable: segment.executable,
                        writable: segment.writable,
                        bytes: if segment.contains(at) {
                            let mut bytes = segment.bytes.to_vec();
                            bytes[at - segment.addr] ^= 1;
                            Cow::Owned(bytes)
                        } else {
                            Cow::Borrowed(segment.bytes.as_ref())
                        },
                    })
                    .collect(),
            };
            assert!(
                locate(&ReferenceScan::new(&modified), model).is_none(),
                "{label}"
            );
        }
    }
}

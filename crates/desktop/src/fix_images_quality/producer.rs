//! Source selection precedes the tile, its image cache and any decoded pixels.
//! Verify the ordinary chat producer directly, independently of message menus.
//! No application function is called while resolving this contract.
use serde::{Deserialize, Serialize};
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86;

const PREPARE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat-model/src\\prepare.rs";

struct Profile {
    line: u32,
    // Length, source location instruction and ordinary preparation call.
    callers: &'static [(usize, usize, usize)],
    prepare: (usize, &'static str),
    media: (usize, usize, &'static str),
    choose: (usize, &'static str),
    format: (usize, &'static str),
    format_calls: [usize; 9],
    record: ([usize; 2], &'static str),
    attachment: &'static str,
    // Formatter references to the dimension template and animation key.
    query: [usize; 2],
    // Shared URL parser behind both constructors, when they are supported.
    parse: Option<&'static str>,
}

const PROFILES: &[Profile] = &[
    Profile {
        line: 814,
        callers: &[
            (0xb14, 0x152, 0x2fd),
            (0xb50, 0x19c, 0x343),
            (0xb50, 0x19c, 0x343),
        ],
        prepare: (
            0x3100,
            "54a87e42f784766dd39a385aebbfb586b3eb169a698cf8f8b49bde21fa28e535",
        ),
        media: (
            0xfb2,
            0x2771,
            "97d1b9feb731a95fb10a3cbaaf3c8259a086f227d3925c2361552c7fd52c26d4",
        ),
        choose: (
            0x5fe,
            "bebdb41bf715546ce5c414462c2446d0f33993faff0d61bf77d35073d9f3acb1",
        ),
        format: (
            0xb03,
            "0da78e7fba65b7176a8a507273ffcd7a8dcb3b2a9b77a41116dce1c613324ff3",
        ),
        format_calls: [
            0x98f, 0xa96, 0xd6d, 0xe1c, 0xf5d, 0x1009, 0x1118, 0x1201, 0x12a0,
        ],
        record: (
            [0x1029, 0x12b6],
            "f3d5147416e0365fe1338e59eeffe2fcc0507002a4fc619d2db4dec815c5fb5a",
        ),
        attachment: "dc8fb823f04dd435cc414b12027cccc44d21118985283801c6529476b6727fb6",
        query: [0x419, 0x648],
        parse: None,
    },
    Profile {
        line: 864,
        callers: &[(0xcd6, 0x135, 0x3fb), (0xd2a, 0x18c, 0x464)],
        prepare: (
            0x3026,
            "5c923c65e12695fc3faf1c904c84c724b4cbe56bb730ded65b70da39b276a6d8",
        ),
        media: (
            0x8ce,
            0x299d,
            "a8a5669796489c389cbe2ae2403f4695d28056c268ad225989ee403d051fa9ea",
        ),
        choose: (
            0x5f7,
            "3af27a2262ebc9f3c1932c45b1fce3619eb3d8ed5da5d5ce9110c8b7a26af152",
        ),
        format: (
            0x99e,
            "7bbcb4de7f3f1f9881290027410f3b1d89de3fd7d5a24d8c6c176a05d96f57d4",
        ),
        format_calls: [
            0x92b, 0xbe7, 0xe07, 0xf2f, 0xfff, 0x1185, 0x1255, 0x1368, 0x142d,
        ],
        record: (
            [0xe27, 0x1443],
            "ad6b66de91c8451d7062df2ec5110982520b86e658d1eab356769fd8a4530fb8",
        ),
        attachment: "d0a5659a5adc9850762a1d2218d20b49aa155bdcdc17d1aad27224dea2b131a8",
        query: [0x428, 0x58d],
        parse: Some("fd765385d4e416cd83851761efaea65833e53681f85fe246ff403a116a52cacc"),
    },
    // Phoenix 2.0.102170 moved this code without changing any length, call
    // offset or source location. Only bodies with relocated references differ.
    Profile {
        line: 864,
        callers: &[(0xcd6, 0x135, 0x3fb), (0xd2a, 0x18c, 0x464)],
        prepare: (
            0x3026,
            "4802543855a569027068a2c47e7671f633803c01f68aeb58d024214ab9cb1e1b",
        ),
        media: (
            0x8ce,
            0x299d,
            "b5951fd2898be25333075d35f1d29846a21cd2fa33ba188ad51253143397a6fa",
        ),
        choose: (
            0x5f7,
            "5f1d969bb4700a655204da0652f1ee62caeb828befe2446bc35bf9bd43404660",
        ),
        format: (
            0x99e,
            "cdb7417b6bd37f51c98650d464157ebe1749154d937b5f21cdd4883c3257417c",
        ),
        format_calls: [
            0x92b, 0xbe7, 0xe07, 0xf2f, 0xfff, 0x1185, 0x1255, 0x1368, 0x142d,
        ],
        record: (
            [0xe27, 0x1443],
            "ad6b66de91c8451d7062df2ec5110982520b86e658d1eab356769fd8a4530fb8",
        ),
        attachment: "60ccd892fab733e6f3c2e98515483985fa5ecbcf628597b05ba4b2dd34948beb",
        query: [0x428, 0x58d],
        parse: Some("866bd0aba28296f666edbfb4b00e4e15f908452d7d26fde8be41fbf173550cbb"),
    },
];

/// Evidence for the chat model only. The tile can still select a different
/// variant. Do not equate any particular formatter call with a display mode.
pub(super) struct ChatSource {
    profile: &'static Profile,
    pub(super) variants: super::variants::Variants,
    pub(super) choose_site: usize,
    pub(super) choose: usize,
    #[cfg(test)]
    pub(super) format_sites: [usize; 9],
    #[cfg(test)]
    pub(super) formatter: usize,
    #[cfg(test)]
    pub(super) records: [usize; 2],
}

fn literal(s: &ReferenceScan<'_, '_>, start: usize, offset: usize, expected: &[u8]) -> Option<()> {
    let site = start.checked_add(offset)?;
    let target = x86::disasm(s.read(site, 7)?, site, 1).first()?.target?;
    (s.read(target, expected.len())? == expected).then_some(())
}

fn attachment(s: &ReferenceScan<'_, '_>, hash: &str) -> Option<()> {
    // Match the native Attachment formatter as an independent witness for
    // id +1f0, url +1e0, proxy_url +218, MIME +88, width +1b0, height +1b8.
    let mut found = s
        .find_bytes_iter(b"\x48\x8b\x3f\x4c\x8d\x8f\xf0\x01\x00\x00")
        .filter_map(|hit| {
            let start = hit.checked_sub(0x26)?;
            pinned(s, start, 0x407, hash)?;
            for (off, label) in [
                (0xc, b"Attachment".as_slice()),
                (0x3c, b"id"),
                (0x64, b"flags"),
                (0x116, b"filename"),
                (0x169, b"url"),
                (0x19b, b"proxy_url"),
                (0x1c8, b"content_type"),
                (0x1f0, b"width"),
                (0x211, b"height"),
                (0x27b, b"ephemeral"),
            ] {
                literal(s, start, off, label)?;
            }
            Some(start)
        });
    found.next()?;
    found.next().is_none().then_some(())
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>) -> Option<ChatSource> {
    if s.pointer_width != 8 {
        return None;
    }
    // Builds can share a source line, so a profile matches only together with
    // its pinned preparation body. Every later step uses that same profile.
    let mut matches = PROFILES.iter().filter_map(|profile| {
        let mut refs = s.source_code_refs(PREPARE, profile.line, 28);
        refs.sort_unstable_by_key(|r| r.function);
        let first = refs.first()?.function;
        let &(_, _, site) = profile.callers.first()?;
        pinned(s, call(s, first, site)?, profile.prepare.0, profile.prepare.1)?;
        Some((profile, refs))
    });
    let (p, refs) = matches.next()?;
    if matches.next().is_some() || refs.len() != p.callers.len() {
        return None;
    }
    let prepare = call(s, refs[0].function, p.callers[0].2)?;
    for (r, &(len, location, site)) in refs.iter().zip(p.callers) {
        let start = r.function;
        if s.function_bounds(start) != Some((start, start.checked_add(len)?))
            || r.line.addr != start.checked_add(location)?
            || call(s, start, site)? != prepare
        {
            return None;
        }
    }
    pinned(s, prepare, p.prepare.0, p.prepare.1)?;
    let media = pinned_call(s, prepare, p.media.0, p.media.1, p.media.2)?;
    // The native helper copies a nonempty proxy span, falling back to
    // the original. It returns an owned String, not the Arc input span.
    let choose = pinned_call(s, media, p.choose.0, 0x9c, p.choose.1)?;
    let formatter = pinned_call(s, media, p.format_calls[0], p.format.0, p.format.1)?;
    for offset in p.format_calls {
        if call(s, media, offset)? != formatter {
            return None;
        }
    }
    literal(s, formatter, p.query[0], b"\x06width=\xc0\x08&height=\xc0")?;
    literal(s, formatter, p.query[1], b"animated")?;
    let record = pinned_call(s, media, p.record.0[0], 0xdc, p.record.1)?;
    if call(s, media, p.record.0[1])? != record {
        return None;
    }
    attachment(s, p.attachment)?;
    Some(ChatSource {
        profile: p,
        variants: super::variants::locate(s, media)?,
        choose_site: media + p.choose.0,
        choose,
        #[cfg(test)]
        format_sites: p.format_calls.map(|offset| media + offset),
        #[cfg(test)]
        formatter,
        #[cfg(test)]
        records: p.record.0.map(|offset| media + offset),
    })
}

/// Normal chat constructors consume one or two owned strings. They parse
/// each URL into its cache metadata before moving it into the tile record.
/// Support only the profile with a proved, live Attachment iterator here.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Constructors {
    pub(super) pair: (usize, usize),
    pub(super) single: (usize, usize),
    pub(super) copy: usize,
    pub(super) release: usize,
}

pub(super) fn constructors(s: &ReferenceScan<'_, '_>, source: &ChatSource) -> Option<Constructors> {
    let new = source.profile;
    let parse_digest = new.parse?;
    let media = source.choose_site.checked_sub(new.choose.0)?;
    pinned(s, media, new.media.1, new.media.2)?;
    source.variants.single_call?;
    let pair = pinned_call(
        s,
        media,
        0x1275,
        0x9c,
        "05c7867de90727cb9f39a9b329f1c6f8cfb75d060ba340ab03fbe70159135144",
    )?;
    let single = pinned_call(s, media, 0x1443, 0xdc, new.record.1)?;
    let parse = pinned_call(
        s,
        single,
        0x2d,
        0x358,
        parse_digest,
    )?;
    if call(s, pair, 0x2d)? != parse || call(s, pair, 0x43)? != parse {
        return None;
    }

    // Pair and single input storage have the same owning String layout as
    // the chooser result. Its normal cleanup and the formatter cleanup must
    // agree on drop, including byte alignment and the capacity-based release.
    pinned_call(
        s,
        source.choose,
        0x4c,
        0xa3,
        "d255f56d678c23ced531e1118e28f14d04d534f33abad758d7622bf0775b2340",
    )?;
    let release = pinned_call(
        s,
        media,
        0x1c07,
        0x2a,
        "2b5f0f8f2e059718fdf0d0865ea5a34a4ac5f66ceb37be76464eb9e76856c0e9",
    )?;
    if call(s, media, 0x1c35)? != release || s.read(call(s, release, 0x16)?, 1)? != [0xc3] {
        return None;
    }
    let tail = |site: usize| {
        let bytes = s.read(site, 5)?;
        if bytes[0] != 0xe9 {
            return None;
        }
        x86::disasm(bytes, site, 1)
            .first()?
            .target
            .filter(|&t| s.is_code(t))
    };
    let bytes = tail(release.checked_add(0x25)?)?;
    if s.read(bytes, 11)? != b"\xba\x01\x00\x00\x00\x41\xb8\x01\x00\x00\x00" {
        return None;
    }
    pinned(
        s,
        tail(bytes.checked_add(11)?)?,
        0x4e,
        "cc0a0fd85f8257ecd062548b129268864a1387b3f79154413d468009568b43a7",
    )?;
    Some(Constructors {
        pair: (media + 0x1275, pair),
        single: (media + 0x1443, single),
        copy: source.choose,
        release,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the explicit official file"]
    fn signed_chat_source_before_image_construction() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let source =
            locate(&scan).expect("chat source selection, dimensions or query writer changed");
        super::super::chat::tests::exercise(&source.variants);
        assert_eq!(
            constructors(&scan, &source).is_some(),
            source.variants.single_call.is_some()
        );
        assert_eq!(call(&scan, source.choose_site, 0), Some(source.choose));
        assert_ne!(source.choose, source.formatter);
        assert!(source.format_sites.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(
            source
                .format_sites
                .iter()
                .all(|site| *site > source.choose_site
                    && call(&scan, *site, 0) == Some(source.formatter))
        );
        assert_eq!(
            call(&scan, source.records[0], 0),
            call(&scan, source.records[1], 0)
        );
        assert_ne!(call(&scan, source.records[0], 0), Some(source.formatter));
        // Do not mix the same-sized Attachment formatter from the other build.
        let digest = embercord_core::install::sha256(scan.read(source.choose, 0x9c).unwrap());
        for profile in PROFILES {
            assert_eq!(
                attachment(&scan, profile.attachment).is_some(),
                profile.choose.1 == digest
            );
        }
    }
}

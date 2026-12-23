//! Offline stream-volume witnesses for signed Phoenix 2.0.101989.
//!
//! The stream slider and media-engine preview use different units. The pending
//! command carries the converted f32 in its own closure. Its account sync
//! behavior still needs a separate witness.

use embercord_core::install::sha256;
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};
use phoenix_hook::image::Image;
use phoenix_sigs::file::BinaryFile;

const STOCK_MAX: usize = 0x1412cb78;
const TO_RAW: usize = 0x0a2d9315;
const TO_DISPLAY: usize = 0x0a2d92a4;
const SET_STREAM: usize = 0x04add0cb;
const DISPATCH: usize = 0x04add40e;
const BUILD_FUTURE: usize = 0x049171b3;
const BOX_FUTURE: usize = 0x04baa2ee;
const FUTURE_TABLE: usize = 0x14752320;
const SEND_PENDING: usize = 0x04a3d8b0;
const APPLY_VOLUME: usize = 0x0c5f6080;
const APPLY_VOLUME_ALTERNATE: usize = 0x0c5f7ac0;

#[rustfmt::skip]
const BODIES: &[(usize, usize, &str)] = &[
    (0x04add7fa, 0x15a7, "29240ab0c6eeff22a1ba11fe8ade542242d7deef9a7c45a3fa2b3a312dd9bfb4"),
    (0x04add678,  0x12b, "655f4bd57b2987333d82bcc4c3392f058fac16e9942f4ac6e4727fbec10c1a08"),
    (0x04ae07fa,  0x1be, "74a327f6073924635bbf9058a1229c63b533b052b55acba842effa453e7bcfd1"),
    (SET_STREAM,  0x18a, "4e10bb7d18962f07a9989b72986ef93b1445082d64d8b32f3775bf4476cc3b7e"),
    (DISPATCH,    0x15f, "73cb32731fcd1bd62391840714081b5fb5f8d9f7fadfcc681e560db59127cb8b"),
    (BUILD_FUTURE,0x152, "2108873157a27cbdbc7e21cc84787276481625bc99f284c5999e6406c3a1bfa3"),
    (BOX_FUTURE,   0x92, "6097b3edc123f1b82da1b8db80ced52c6881660b07e0058463b1cb2cb9d9e6b9"),
    (SEND_PENDING,0x100, "ea668acfe5d117b6fbefd84144eda919adae2bb0b78d7350c90562b7b0d84a90"),
    (APPLY_VOLUME,0x7c1, "2499e01b3acbbcc13a2ba9f59b58d739ca9a07239335e52900c899a61387128e"),
    (APPLY_VOLUME_ALTERNATE,0x7c1, "9ace7f1538ef0e988703c53ea6d542072f531479ee40ca11d2b444ff62daac91"),
    (TO_RAW,       0x71, "efbd0b0b2712a773f80e24f00edcf46d306ac47730c8956667b141842d4b1879"),
    (TO_DISPLAY,   0x71, "1b8164151c3dfdc419ea9b833f8d9317c2f0e078a51455352bacd62bf5350f86"),
];

const FUTURE_NAME: &[u8] =
    b"discord_desktop_voice::voice::stream_volume::send_pending::{{closure}}";

fn instruction(image: &Image<'_>, at: usize) -> Option<Instruction> {
    let code = image.read(at, 15)?;
    Some(Decoder::with_ip(64, code, at as u64, DecoderOptions::NONE).decode())
}

fn verify(image: &Image<'_>) -> Option<()> {
    let (base, _, _) = image.pdata?;
    base.checked_add(0x174f_0000)?;
    for &(rva, size, digest) in BODIES {
        let start = base + rva;
        if !image.is_code(start)
            || image.function_bounds(start) != Some((start, start + size))
            || sha256(image.read(start, size)?) != digest
        {
            return None;
        }
    }

    for (site, mnemonic, target) in [
        (0x04add74c, Mnemonic::Call, TO_RAW),
        (0x04add772, Mnemonic::Call, SET_STREAM),
        (0x04ae092a, Mnemonic::Call, TO_DISPLAY),
        (0x04ae096d, Mnemonic::Call, TO_RAW),
        (0x04ae0993, Mnemonic::Call, SET_STREAM),
        (0x04add238, Mnemonic::Jmp, DISPATCH),
        (0x04add520, Mnemonic::Call, BUILD_FUTURE),
        (0x04917238, Mnemonic::Call, BOX_FUTURE),
        (0x04a3d95a, Mnemonic::Call, APPLY_VOLUME_ALTERNATE),
        (0x04a3d965, Mnemonic::Call, APPLY_VOLUME),
    ] {
        let op = instruction(image, base + site)?;
        if op.mnemonic() != mnemonic || op.near_branch_target() != (base + target) as u64 {
            return None;
        }
    }

    for (site, mnemonic, target) in [
        (0x04add9fb, Mnemonic::Divss, STOCK_MAX),
        (0x04add741, Mnemonic::Mulss, STOCK_MAX),
        (0x04ae0940, Mnemonic::Minss, STOCK_MAX),
        (0x04baa341, Mnemonic::Lea, FUTURE_TABLE),
        (0x04baa350, Mnemonic::Lea, 0x14725c44),
        (0x0c5f61da, Mnemonic::Movss, STOCK_MAX),
        (0x0c5f7c1a, Mnemonic::Movss, STOCK_MAX),
        (0x0a2d9304, Mnemonic::Minsd, 0x141ef7c0),
    ] {
        let op = instruction(image, base + site)?;
        if op.mnemonic() != mnemonic
            || !op.is_ip_rel_memory_operand()
            || op.ip_rel_memory_address() != (base + target) as u64
        {
            return None;
        }
    }

    let table = base + FUTURE_TABLE;
    if image.is_code(table)
        || image.read_usize(table + 8)? != 0x18
        || image.read_usize(table + 16)? != 8
        || image.read_usize(table + 24)? != base + SEND_PENDING
        || image.read(base + 0x14725c44, FUTURE_NAME.len())? != FUTURE_NAME
        || image.read(base + STOCK_MAX, 4)? != 200.0_f32.to_le_bytes()
    {
        return None;
    }

    // Display 200 converts to 100 * 10^(6 / 20) raw, or about 199.52623.
    // The preview's separate 200 ceiling consumes the raw, already converted value.
    for (rva, operand) in [
        (0x142750e0, 100.0_f64),
        (0x1410d670, 1.0_f64),
        (0x174a5fd8, 2.8_f64),
        (0x141ef7d0, -1.0_f64),
        (0x174a5fd0, 6.0_f64),
        (0x144491c0, 20.0_f64),
        (0x1410d620, 10.0_f64),
        (0x141ef7c0, 200.0_f64),
    ] {
        if image.read(base + rva, 8)? != operand.to_le_bytes() {
            return None;
        }
    }
    Some(())
}

#[test]
#[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
fn signed_stream_volume_reaches_both_local_preview_clamps() {
    let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        sha256(&bytes),
        "12419bc30b7ed74ed5d02dbbf6da0a9ae6df7266c8d2153a9c93f461b2737085"
    );
    let binary = BinaryFile::parse(&path, &bytes).unwrap();
    assert_eq!(verify(binary.image()), Some(()));
    drop(binary);

    // Flip a bit in the in-memory stock operand, at .rdata's file offset.
    bytes[STOCK_MAX - 0x1400] ^= 1;
    let binary = BinaryFile::parse(&path, &bytes).unwrap();
    assert_eq!(verify(binary.image()), None);
}

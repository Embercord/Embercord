//! Offline compatibility witness for the signed Phoenix 2.0.101989 stream slider.

use crate::native_layout_read::checked_body;
use phoenix_hook::{image::Image, x86};

#[derive(Debug, PartialEq)]
pub(crate) struct StreamSliderFacts {
    pub max_percent: f32,
}

pub(crate) fn check_stream_slider(image: &Image<'_>) -> Option<StreamSliderFacts> {
    let (base, _, _) = image.pdata?;
    base.checked_add(0x1754_3000)?;
    if image.pointer_width != 8 {
        return None;
    }
    let at = |rva: usize| base + rva;

    // The voice menu adds this callback only when its context enables the stream row.
    // The callback extracts the captured target and supplies the stream discriminator.
    let owner = checked_body(
        image,
        at(0x4772f16),
        0x1293,
        "bca948c740f6fdf65bfdc603a303c65b7493dee5910ede9df7c5de2c33082c0d",
    )?;
    let entry = checked_body(
        image,
        at(0x4609470),
        0x30,
        "58cd4eaa3f34d865d0f32d9d5391cebb759a7bc82e6c2e58f9ace32971b9a522",
    )?;
    let menu = checked_body(
        image,
        at(0x477b060),
        0x437,
        "fe3b251da31b3da2e79c5c782bf88bac07f004bfbe62b55df8967b75303907a9",
    )?;
    let init = checked_body(
        image,
        at(0x456fef7),
        0x1f0,
        "f3f34ad709ce94033261435c5bfe5b6fe0ca5dfa8e3d8cbc652736aa7890ad00",
    )?;
    let range = checked_body(
        image,
        at(0xaa0c520),
        0xb0,
        "1451747a126280f1c5324be4454c4cb6e9a2455bd42959749bf6a30ad63bca6b",
    )?;

    // The independently rendered voice surface reads the same stock level, obtains mute
    // through a separate getter for the same target, and suppresses fill while muted.
    let popout = checked_body(
        image,
        at(0x4add7fa),
        0x15a7,
        "29240ab0c6eeff22a1ba11fe8ade542242d7deef9a7c45a3fa2b3a312dd9bfb4",
    )?;
    checked_body(
        image,
        at(0xc5f4fe0),
        0x164,
        "4aceca656f7e8d6373e3c5c939133d0c53c70d40c8094d987a204cae4a240c64",
    )?;
    checked_body(
        image,
        at(0xc5f4a30),
        0x160,
        "a546360a7f919c692082a4b75026976326266dba505498ecba20d599607eaa6e",
    )?;

    let maximum = operand(&init, 0xc8)?;
    let callback = operand(&owner, 0xb91)?;
    if image.read_usize(callback.checked_add(0x18)?) != Some(at(0x4609470))
        || operand(&entry, 0x22)? != at(0x477b060)
        || operand(&menu, 0xed)? != at(0xc5f4fe0)
        || operand(&menu, 0x121)? != at(0x456fef7)
        || operand(&init, 0xd3)? != range.first()?.addr
        || image.read(operand(&menu, 0x23b)?, 26) != Some(b"STREAM_VOLUMEstream-volume")
        || image.read(operand(&popout, 0x319)?, 20) != Some(b"stream-volume-slider")
        || image.read(operand(&popout, 0x577)?, 19) != Some(b"stream-volume-track")
        || image.read(operand(&popout, 0x11ab)?, 18) != Some(b"stream-volume-mute")
        || operand(&popout, 0xe8)? != at(0xc5f4fe0)
        || operand(&popout, 0xfb)? != at(0xc5f4a30)
        || operand(&popout, 0x201)? != maximum
        || image.is_code(maximum)
    {
        return None;
    }
    let max_percent = f32::from_le_bytes(image.read(maximum, 4)?.try_into().ok()?);
    (max_percent == 200.0).then_some(StreamSliderFacts { max_percent })
}

fn operand(body: &[x86::Line], offset: usize) -> Option<usize> {
    let address = body.first()?.addr.checked_add(offset)?;
    body.iter().find(|line| line.addr == address)?.target
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::Segment;
    use std::borrow::Cow;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn official_stream_slider_range() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official file");
        let bytes = std::fs::read(&path).expect("read signed Phoenix executable");
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).expect("parse PE");
        let image = binary.image();
        assert_eq!(
            check_stream_slider(image),
            Some(StreamSliderFacts { max_percent: 200.0 })
        );

        let (base, _, _) = image.pdata.unwrap();
        let mut user_selector = image.read(base + 0x4609470, 0x30).unwrap().to_vec();
        user_selector[0x1e] = 0;
        for (rva, bytes, executable) in [
            (0x1412cb78, 201.0_f32.to_le_bytes().to_vec(), false),
            (0x4609470, user_selector, true),
        ] {
            let mut segments = vec![Segment {
                addr: base + rva,
                bytes: Cow::Owned(bytes),
                executable,
                writable: false,
            }];
            segments.extend(image.segments.iter().map(|section| Segment {
                addr: section.addr,
                bytes: Cow::Borrowed(section.bytes.as_ref()),
                executable: section.executable,
                writable: section.writable,
            }));
            let changed = Image {
                path: image.path.clone(),
                build_id: image.build_id,
                segments,
                eh_frame_hdr: image.eh_frame_hdr,
                arm_exidx: image.arm_exidx,
                pdata: image.pdata,
                pointer_width: image.pointer_width,
            };
            assert_eq!(check_stream_slider(&changed), None);
        }
    }
}

use crate::string_records::{Cache, records};
use phoenix_hook::image::Image;
use phoenix_hook::image::Segment;
use std::borrow::Cow;

fn segment(addr: usize, bytes: Vec<u8>) -> Segment<'static> {
    Segment {
        addr,
        bytes: Cow::Owned(bytes),
        executable: false,
        writable: false,
    }
}

#[test]
fn bulk_lookup_matches_nested_search_including_order_and_boundaries() {
    let text = b"example_string";
    let record = |key: usize| [key.to_le_bytes(), text.len().to_le_bytes()].concat();
    for start in [0x10000usize, 0x10007, 0x10031] {
        for pad in 0..16 {
            let b = start + text.len();
            let mut tail = vec![0x45; pad];
            tail.extend(record(b));
            tail.extend(record(start));
            tail.extend(0xCCCCusize.to_le_bytes());
            tail.extend(record(b));
            tail.extend(start.to_le_bytes());
            let end = 0x80000 + tail.len();
            let image = Image {
                path: String::new(),
                build_id: None,
                eh_frame_hdr: None,
                arm_exidx: None,
                pdata: None,
                pointer_width: 8,
                segments: vec![
                    segment(0x80000, tail),
                    segment(start, text.repeat(2)),
                    segment(end, text.len().to_le_bytes().to_vec()),
                    segment(0x60000, record(start)),
                ],
            };
            let expected: Vec<_> = image
                .find_bytes(text)
                .into_iter()
                .flat_map(|key| image.find_bytes(&key.to_le_bytes()))
                .filter(|at| image.read_usize(at + 8) == Some(text.len()))
                .collect();
            assert_eq!(records(&image, text), expected);
            let mut cache = Cache::default();
            assert_eq!(cache.get(&image, text), expected);
            assert_eq!(cache.get(&image, text), expected);
            for n in 0..130u32 {
                let key = n.to_le_bytes();
                assert_eq!(cache.get(&image, &key), records(&image, &key));
            }
            assert_eq!(cache.get(&image, b"example"), Vec::<usize>::new());
            assert_eq!(cache.get(&image, text), expected);
            assert_eq!(expected.len(), 5);
            assert!(records(&image, b"absent").is_empty());
        }
    }
}

#[test]
fn fallback_preserves_single_missing_duplicate_and_self_overlapping_keys() {
    for text in [b"tag".as_slice(), b"ababa", &[b'x'; 256]] {
        let addr = 0x10000usize;
        let record = [addr.to_le_bytes(), text.len().to_le_bytes()].concat();
        let gap = [0x5C; 7];
        let duplicate = [text, &gap, text].concat();
        for segments in [
            vec![segment(addr, text.to_vec()), segment(8, record.clone())],
            vec![segment(addr, duplicate.clone()), segment(8, record.clone())],
            vec![
                segment(addr, duplicate.clone()),
                segment(addr, duplicate.clone()),
                segment(8, record.clone()),
            ],
        ] {
            let image = Image {
                path: String::new(),
                build_id: None,
                eh_frame_hdr: None,
                arm_exidx: None,
                pdata: None,
                pointer_width: 8,
                segments,
            };
            let expected: Vec<_> = image
                .find_bytes(text)
                .into_iter()
                .flat_map(|key| image.find_bytes(&key.to_le_bytes()))
                .filter(|at| image.read_usize(at + 8) == Some(text.len()))
                .collect();
            assert_eq!(records(&image, text), expected);
        }
    }
}

#[test]
fn indexed_matches_include_duplicate_labels_in_original_segment_order() {
    let repeated = b"abcabcabcabcabcabcabcabc";
    let tail = [b'X'; 24];
    let input = [
        &[0xff; 11][..],
        repeated,
        repeated,
        &[0; 1600],
        repeated,
        &tail,
    ]
    .concat();
    let image = Image {
        path: String::new(),
        build_id: None,
        eh_frame_hdr: None,
        arm_exidx: None,
        pdata: None,
        pointer_width: 8,
        segments: vec![
            segment(9100, input.clone()),
            segment(7, vec![]),
            segment(100, input),
        ],
    };
    let scan = crate::reference_scan::ReferenceScan::new(&image);
    for text in [
        repeated.as_slice(),
        &tail,
        b"abc",
        &[0; 26],
        b"missing_long_tag_or_label_1",
    ] {
        assert_eq!(scan.find_bytes(text), image.find_bytes(text));
        assert_eq!(scan.string_records(text), records(&image, text));
    }
}

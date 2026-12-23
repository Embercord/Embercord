use super::*;

#[test]
fn quote_name_requires_the_canonical_base_id() {
    assert_eq!(parse_name(b"reply-preview-7"), NonZeroU64::new(7));
    assert_eq!(parse_name(b"reply-preview-07"), None);
    assert_eq!(parse_name(b"reply-preview-7-extra"), None);
    assert_eq!(parse_name(b"message-reply-context-7"), NonZeroU64::new(7));
    assert_eq!(
        parse_name(b"message-reply-context-18446744073709551615"),
        NonZeroU64::new(u64::MAX),
    );
    for rejected in [
        &b"message-row-7"[..],
        b"message-reply-context-",
        b"message-reply-context-0",
        b"message-reply-context-07",
        b"message-reply-context-7-extra",
        b"message-reply-context-+7",
        b"message-reply-context-18446744073709551616",
    ] {
        assert_eq!(parse_name(rejected), None);
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn interactivity_context_lends_only_its_active_name() {
    let adapter = QuoteContext {
        site: 0,
        target: 0,
        plain_site: 0,
        plain_target: 0,
        setter: 0,
    };
    let mut interactivity = [0u8; CONTEXT_OFFSET + 24];
    let name = &mut interactivity[CONTEXT_OFFSET..];
    let bytes = b"message-reply-context-111222333444555666";
    name[0] = 0x18;
    name[8..16].copy_from_slice(&(bytes.as_ptr() as usize).to_le_bytes());
    name[16..24].copy_from_slice(&bytes.len().to_le_bytes());
    assert_eq!(
        unsafe { adapter.base(interactivity.as_ptr()) },
        NonZeroU64::new(111_222_333_444_555_666),
    );
    assert_eq!(
        unsafe { adapter.private_base(interactivity.as_ptr()) },
        None
    );
    let id = NonZeroU64::new(175).unwrap();
    interactivity[CONTEXT_OFFSET] = 23;
    interactivity[CONTEXT_OFFSET + 1..].copy_from_slice(&passive_tag(id));
    assert_eq!(
        unsafe { adapter.private_base(interactivity.as_ptr()) },
        Some(id)
    );
    interactivity[CONTEXT_OFFSET] = 0xff;
    assert_eq!(unsafe { adapter.base(interactivity.as_ptr()) }, None);
    assert_eq!(unsafe { adapter.base(std::ptr::null()) }, None);
}

#[test]
#[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
fn signed_quote_context_requires_production_name_and_div_materializer() {
    let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable image");
    let bytes = std::fs::read(&path).unwrap();
    let mut file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let phoenix_sigs::file::BinaryFile::Pe(pe) = &mut file else {
        panic!("expected a PE image");
    };
    let name = {
        let scan = ReferenceScan::new(&pe.image);
        let context = prepare_scanned(&scan).expect("stock quote context");
        let base = scan.pdata.unwrap().0;
        assert_eq!(context.site() - base, 0x0adbddf2);
        assert_eq!(context.target() - base, 0x0b1e3240);
        assert_eq!(context.plain_site - base, 0x7dc9027);
        assert_eq!(context.plain_target - base, 0x7e72d31);
        assert_eq!(context.setter - base, 0x993bd3);
        literal(&scan, QUOTE_FORMAT).unwrap()
    };
    let segment = pe
        .image
        .segments
        .iter_mut()
        .find(|s| s.contains(name))
        .unwrap();
    segment.bytes.to_mut()[name - segment.addr] ^= 1;
    assert!(prepare_scanned(&ReferenceScan::legacy(&pe.image)).is_err());
}

#[test]
fn shared_conversion_copies_only_the_exact_reply_id_before_the_builder_moves() {
    let quote = QuoteContext {
        site: 0,
        target: 0,
        plain_site: 0,
        plain_target: 0,
        setter: 0,
    };
    let mut args = [0usize; 15];
    let mut payload = [0usize; 15];
    let mut interaction = [0u8; 0x168 + 24];
    let name = b"message-reply-context-246";
    let resolve = |args: &[usize; 15]| unsafe {
        super::super::native::pending_name(&quote, args.as_ptr().cast())
    };
    assert!(resolve(&args).is_none());
    args[14] = payload.as_ptr() as usize;
    assert!(resolve(&args).is_none());
    payload[14] = interaction.as_ptr() as usize;
    interaction[0x168] = 0xff;
    assert!(resolve(&args).is_none());
    interaction[0x168] = 0x18;
    interaction[0x170..0x178].copy_from_slice(&(name.as_ptr() as usize).to_le_bytes());
    interaction[0x178..].copy_from_slice(&name.len().to_le_bytes());
    assert_eq!(resolve(&args), NonZeroU64::new(246));
    interaction[0x168] = 0xff;
    assert!(resolve(&args).is_none());
}

#[test]
fn passive_quotes_lend_only_the_tagged_variant_and_exact_canonical_key() {
    for number in [1, 200_123_456_789, u64::MAX] {
        let mut bundle = [0usize; 6];
        assert_eq!(unsafe { passive_id(bundle.as_ptr().cast()) }, None);
        bundle[5] = &number as *const u64 as usize;
        assert!(unsafe { passive_id(bundle.as_ptr().cast()) }.is_none());
        bundle[0] = 1;
        bundle[1] = 23;
        let preview = unsafe { passive_id(bundle.as_ptr().cast()) }.unwrap();
        let key = preview.base;
        assert_eq!(preview.target.get(), 23);
        assert_eq!(key.get(), number);
        let tag = passive_tag(key);
        assert_eq!(parse_name(&tag), Some(key));
        bundle[1] = 0;
        assert_eq!(unsafe { passive_id(bundle.as_ptr().cast()) }, None);
    }
    for bad in [
        b"ec-vrq-0000000000000000",
        b"ec-vrq-000000000000000F",
        b"ec-vrq-+000000000000001",
    ] {
        assert_eq!(parse_name(bad), None);
    }
}

#[test]
fn preview_requires_both_message_ids_and_same_channel() {
    use super::super::{Reference, render::Key};
    let n = |id| NonZeroU64::new(id).unwrap();
    let reference = |id, c| Reference {
        channel: n(c),
        message: n(id),
    };
    let key = Key {
        base: reference(13, 10),
        reference: reference(11, 10),
    };
    let base = 13u64;
    let mut bundle = [1usize, 11, 0, 0, 0, &base as *const u64 as usize];
    let read = |b: &[usize; 6]| unsafe { passive_id(b.as_ptr().cast()) };
    let selected = read(&bundle).unwrap();
    assert!(selected.matches(key));
    assert!(!selected.matches(Key {
        base: reference(14, 10),
        ..key
    }));
    assert!(!selected.matches(Key {
        reference: reference(11, 9),
        ..key
    }));
    bundle[1] = 12;
    assert!(!read(&bundle).unwrap().matches(key));
    bundle[1] = 13;
    assert!(read(&bundle).is_none());
    bundle[0] = 2;
    assert!(read(&bundle).is_none());
}

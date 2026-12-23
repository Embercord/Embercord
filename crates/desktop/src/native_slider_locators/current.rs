//! Hosted Slider in Phoenix 2.0.101989. The larger frame carries an extra
//! eight bytes before the ID, Entity and four callbacks. The property prefix,
//! owned markers, value state and observer retain their original ABI.
use super::*;
use embercord_core::install::sha256;

const STATE: &[u8] = b"leyline::slider::value::SliderState";

fn pinned(s: &ReferenceScan<'_, '_>, f: usize, len: usize, digest: &str) -> bool {
    s.is_code(f)
        && f.checked_add(len)
            .is_some_and(|end| s.function_bounds(f) == Some((f, end)))
        && s.read(f, len).is_some_and(|bytes| sha256(bytes) == digest)
}

fn operand(
    s: &ReferenceScan<'_, '_>,
    f: usize,
    offset: usize,
    len: usize,
    kind: &str,
) -> Option<usize> {
    let at = f.checked_add(offset)?;
    let line = x86::disasm(s.read(at, len)?, at, 1).pop()?;
    line.target
        .filter(|_| line.len == len && line.text.starts_with(kind))
}

fn call(s: &ReferenceScan<'_, '_>, f: usize, offset: usize) -> Option<usize> {
    operand(s, f, offset, 5, "call ").filter(|&t| s.is_code(t))
}

fn callee(
    s: &ReferenceScan<'_, '_>,
    f: usize,
    offset: usize,
    len: usize,
    digest: &str,
) -> Option<usize> {
    call(s, f, offset).filter(|&t| pinned(s, t, len, digest))
}

fn unique(
    owners: &BTreeSet<usize>,
    s: &ReferenceScan<'_, '_>,
    len: usize,
    digest: &str,
) -> Option<usize> {
    let mut matched = owners
        .iter()
        .copied()
        .filter(|&f| pinned(s, f, len, digest));
    let first = matched.next()?;
    matched.next().is_none().then_some(first)
}

pub(super) fn locate(
    s: &ReferenceScan<'_, '_>,
    into_any: usize,
    size: usize,
) -> Result<Official, String> {
    if s.pointer_width != 8
        || size != 0x398
        || !pinned(
            s,
            into_any,
            0x8e,
            "6d21bbfe381ee0060a0e651591993b262e02c1483dbcc3cfaa8759e80f8a00a7",
        )
    {
        return Err("official Slider current conversion extent changed".into());
    }
    let hosts = source_functions(
        s,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/mana-stories/src\\live\\slider.rs",
    );
    let hosted = source_functions(
        s,
        "external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/leyline/src\\hosted\\slider.rs",
    );
    let host = unique(
        &hosts,
        s,
        0xd84,
        "984803ef651bf29d628213a0f85d11d93680608aaf701ac02c1ef6a9274c91bf",
    )
    .ok_or("official Slider story changed")?;
    let render = unique(
        &hosted,
        s,
        0x189e,
        "71dc686d0808d4013acc057289c3f8541612eeeb4d7daeee747e69a938c8d8ee",
    )
    .ok_or("official Slider renderer changed")?;
    // RCX is the result. RDX/R8 become the static ID at +308, R9 is cloned
    // into the 32-byte entity at +330. Each Box starts with a null data word.
    let new = callee(
        s,
        host,
        0xa37,
        0x110,
        "33ff4c80578a4b3f0625566bbbe6b064f6d8bfa75f22286d636717f77893a47e",
    )
    .ok_or("official Slider constructor changed")?;
    let (widget_drop, props_drop) = ownership(s, into_any, render)
        .ok_or("official Slider frame, formatter or marker ownership changed")?;

    let mut typed = BTreeSet::new();
    for at in s.find_bytes(STATE) {
        typed.extend(s.code_refs(at..at + 1).into_iter().map(|r| r.function));
    }
    let core = unique(
        &typed,
        s,
        0x633,
        "c40e4d2da8f67ccb9fb4683b138c3b50e9299fc46ca304c2c57a2d3b5291c878",
    )
    .ok_or("official Slider interaction changed")?;
    let other = unique(
        &typed,
        s,
        0xa4b,
        "424b6df3aac4a1135e09fddbd16e76c319e1a929dbb54c0233f31f7437ff6a45",
    )
    .ok_or("official Slider alternate interaction changed")?;
    let entity_map_get = call(s, render, 0x1d6).ok_or("official Slider EntityMap getter")?;
    let update_entity_dyn = call(s, core, 0x470).ok_or("official Slider value publication")?;
    let (new_entity_value, state_new, state_insert, state_type_vtable) =
        state_owner(s, &typed, new, render, update_entity_dyn)
            .ok_or("official Slider value state ownership changed")?;
    let core_code = official_body(s, core)?;
    let (update_vtable, update_mut, update_once) =
        official_update(s, &core_code, render, state_type_vtable)?;
    if !pinned(
        s,
        update_mut,
        0x126,
        "9fa6e1192653f349e4b9d39444d100669bae7b7e782f0466141784b0372c0136",
    ) || operand(s, core, 0x448, 7, "lea rax,") != Some(update_vtable)
        || operand(s, other, 0x807, 7, "lea rax,") != Some(update_vtable)
        || call(s, other, 0x82f) != Some(update_entity_dyn)
        || call(s, core, 0x211) != Some(entity_map_get)
    {
        return Err("official Slider typed value publishers diverged".into());
    }
    keyboard(s, render, core, other, update_entity_dyn, &core_code)
        .ok_or("official Slider current keyboard dispatch changed")?;
    let fields = phoenix_sigs::desktop::text_fields(s)?;
    if fields.entity_map_get != entity_map_get
        || fields.update_entity_dyn != update_entity_dyn
        || fields.layout.app_entities != 0x28
    {
        return Err("official Slider shared EntityMap/App update service mismatch".into());
    }
    Ok(Official {
        new,
        into_any,
        size,
        entity_map_get,
        update_entity_dyn,
        app_entities: 0x28,
        new_entity_value,
        state_new,
        state_insert,
        state_type_vtable,
        state_size: 24,
        update_mut,
        update_once,
        update_vtable,
        widget_drop,
        props_drop,
        markers_offset: 0x20,
        marker_size: 32,
        marker_value: 24,
        formatter_offset: 0x370,
        snap_offset: 0xf1,
        step_offset: 0xe8,
        menu: menu_ownership(s, new, render, core, other, widget_drop),
    })
}

fn menu_ownership(
    s: &ReferenceScan<'_, '_>,
    new: usize,
    render: usize,
    core: usize,
    other: usize,
    widget_drop: usize,
) -> Option<MenuSliderSlots> {
    // The pinned renderer consumes the optional value formatter at +350.
    // It moves the Box at +380 into a native Rc closure's capture at +178.
    callee(
        s,
        render,
        0x138e,
        0x523,
        "92ce2c70386f84f5ce6991caff937ab08df228c399416d329ad71274836008bb",
    )?;
    let table = operand(s, render, 0x136e, 7, "lea rax,")?;
    let drop = s.read_usize(table)?;
    let once = s.read_usize(table + 0x18)?;
    let call_ref = s.read_usize(table + 0x28)?;
    let free = callee(
        s,
        widget_drop,
        0x182,
        0x34,
        "620bb6c8f541832442eb3cdc954c26efb43b20a0354aec38797d3a1fbd2d1f7e",
    )?;
    callee(
        s,
        render,
        0x1309,
        0x5d,
        "96dcfd2f9a7206b705eecc507e169138cfdb1451911bed497a27e775ab352fe2",
    )?;
    if s.read_usize(table + 8)? != 0x188
        || s.read_usize(table + 0x10)? != 8
        || s.read_usize(table + 0x20)? != call_ref
        || !pinned(
            s,
            drop,
            0x10c,
            "0bfebb524eba8b6e1a72637aa4c18fa8c60cc0f3add28e58edb8db306353a3e8",
        )
        || !pinned(
            s,
            once,
            0x3c,
            "0409f734e4ecfbf29fc5e3f768da577a78813a6630fcd20e8e7a6f9d478d37d5",
        )
        || operand(s, drop, 0x101, 5, "jmp ")? != free
        || call(s, once, 0x28)? != core
        || operand(s, once, 0x37, 5, "jmp ")? != drop
        || s.read(call_ref, 0x12)?
            != b"\x48\x89\xd0\x49\x89\xca\x4c\x89\xc1\x4c\x89\xca\x4d\x89\xd0\x49\x89\xc1"
        || operand(s, call_ref, 0x12, 5, "jmp ")? != core
        || s.read(new + 0xe6, 7)? != b"\x48\x89\x86\x80\x03\x00\x00"
        // Both independently pinned interactions pass the phase in EDX,
        // the normalized value in XMM2, Window in R9 and App on the stack.
        || s.read(core + 0x4cc, 4)? != b"\x48\x8b\x40\x28"
        || s.read(other + 0x88a, 4)? != b"\x48\x8b\x40\x28"
    {
        return None;
    }
    Some(MenuSliderSlots {
        value_label: 0x350,
        change: 0x380,
    })
}

fn ownership(s: &ReferenceScan<'_, '_>, into_any: usize, render: usize) -> Option<(usize, usize)> {
    // The converter moves all 398h bytes at frame+10. The next owner starts at
    // +3A8, and the 770h AnyElement drops the frame before the tail at +6F8.
    let wrapper = callee(
        s,
        into_any,
        0x7d,
        0x1d2,
        "fa3d5ceb038e5155d81181ed01ee7a20e427a96d6888bb62cb00b90911281531",
    )?;
    let frame = callee(
        s,
        wrapper,
        0xce,
        0x8e,
        "2355dfc8f4b966b53ac3908fa98d6a6ea307ebd47d603b36aaf03d6f9f665f0b",
    )?;
    let vtable = operand(s, wrapper, 0x112, 7, "lea rax,")?;
    let outer = s.read_usize(vtable)?;
    if s.read_usize(vtable + 8) != Some(0x770)
        || s.read_usize(vtable + 16) != Some(8)
        || !pinned(
            s,
            outer,
            0x31,
            "958b1cca071effc492cb8ca3f01c2233b9d4f0492900e796a56c947c56aca0af",
        )
        || call(s, outer, 0x16)? != frame
    {
        return None;
    }
    let widget = callee(
        s,
        frame,
        0x24,
        0x1e5,
        "52e9979865f6832ca1a9d3b657325eaf5933e93a08100373bdee3a6a88672229",
    )?;
    let props = callee(
        s,
        widget,
        0x4d,
        0x1c8,
        "4d112b9b639552676df8cbb61a065976c1496883fe1cd05fffd45ce8748b0be5",
    )?;
    // Renderer invokes the formatter with XMM2 = marker+18 and a 24-byte
    // output, taking the Box out of the widget. Both release paths test the
    // destructor and allocation size separately. Empty label tag FF is inert.
    let release = callee(
        s,
        props,
        0x1a4,
        0x25,
        "66045217a6966e1a9cfb55e526828970c052b07eee7242dcf053cafd21cde3ef",
    )?;
    if call(s, render, 0x3d8)? != release
        || call(s, render, 0x422)? != call(s, widget, 0x136)?
        || [0x3b, 0x70, 0xa5, 0xda]
            .into_iter()
            .any(|at| call(s, props, at) != Some(release))
    {
        return None;
    }
    Some((widget, props))
}

fn state_owner(
    s: &ReferenceScan<'_, '_>,
    typed: &BTreeSet<usize>,
    new: usize,
    render: usize,
    update: usize,
) -> Option<(usize, usize, usize, usize)> {
    // Two independently emitted typed hosts pass the address of a single f32
    // in R8 and use the same App updater for an already initialized Entity.
    let first = unique(
        typed,
        s,
        0x1a9,
        "3f353f4bdf608665629fd8aa3541f4f08ca1fdcb88919f159864b4b60d7cde96",
    )?;
    let second = unique(
        typed,
        s,
        0x1a9,
        "28ab47da7cb881af093466cd8fbbc543c4752b00f9af755a8b36c32a55021943",
    )?;
    let entity = callee(
        s,
        first,
        0xf6,
        0x1f0,
        "0c4d2959f3f3ee3ad6dc091fad2848e13bcfa0f57d4410c1c5052da1fc19e58f",
    )?;
    let clone = callee(
        s,
        new,
        0x2d,
        0x21f,
        "9f5a57f68c083c0f5980d9483a97ce4b656b4e094df853940aa2fa3eaae41879",
    )?;
    if call(s, entity, 0x51)? != clone
        || [first, second].into_iter().any(|f| {
            call(s, f, 0x4e) != Some(clone)
                || call(s, f, 0xc8) != Some(update)
                || call(s, f, 0xf6) != Some(entity)
        })
    {
        return None;
    }
    // This value-only path acquires App+28, initializes 0..1 with step zero
    // and returns a full Entity32. The caller resets it on a typed lease.
    let lease = callee(
        s,
        entity,
        0x87,
        0x7e,
        "b94db2ba7cb6a3507e33f5567f63e91337fd55e9a8e1c29254b8e02e07289ba4",
    )?;
    let state_new = callee(
        s,
        entity,
        0xd3,
        0xb0,
        "1451747a126280f1c5324be4454c4cb6e9a2455bd42959749bf6a30ad63bca6b",
    )?;
    let insert = callee(
        s,
        entity,
        0x1a2,
        0x107,
        "7f60e0b8e178d49f6dd46897a0531eeb5da0a3d85265bd2c1fa91ffd2428f819",
    )?;
    let max = operand(s, entity, 0xc8, 8, "movss xmm2,")?;
    let name = operand(s, lease, 0x27, 7, "lea rdx,")?;
    let ty = operand(s, lease, 0x18, 7, "movups xmm0,")?;
    let checked = operand(s, render, 0x22f, 8, "pcmpeqb xmm0,")?;
    let vtable = operand(s, insert, 0x9e, 7, "lea rcx,")?;
    let getter = s.read_usize(vtable + 24)?;
    if s.read(max, 4)? != 1f32.to_le_bytes()
        || s.read(name, STATE.len())? != STATE
        || s.read(ty, 16)? != s.read(checked, 16)?
        || s.read_usize(vtable)? != 0
        || s.read_usize(vtable + 8)? != 24
        || s.read_usize(vtable + 16)? != 4
        || !s.is_code(getter)
        || operand(s, getter, 3, 7, "movups xmm0,")? != ty
    {
        return None;
    }
    Some((entity, state_new, insert, vtable))
}

fn keyboard(
    s: &ReferenceScan<'_, '_>,
    render: usize,
    core: usize,
    other: usize,
    update: usize,
    core_code: &[x86::Line],
) -> Option<()> {
    // Both key lists produce an owned SliderMsg with two Rc counts,
    // tag 2 at +10 and the action byte at +11.
    let view = callee(
        s,
        render,
        0xe01,
        0x253b,
        "610c3976e5b2166466bc832d54adbc4d4afccf0f68ba4cd3f5041e98b20edea0",
    )?;
    let alternate = operand(s, view, 0x166, 7, "lea rax,")?;
    let full = operand(s, view, 0x16d, 7, "lea r15,")?;
    keyboard_tables(s, full, alternate).ok()?;
    let message = operand(s, view, 0x1926, 7, "lea rdi,")?;
    let ty = keyboard_type(s, message, core_code).ok()?;
    callee(
        s,
        view,
        0x19a6,
        0xf2,
        "5b475bafff79296b7e4b31398a64e1251cf6b4f00b226c5424419ccfce7e7fdd",
    )?;
    // The interaction's direct and scoped paths both hand off the same
    // phase/value pair and use one typed update after filtering phase 2.
    let bridge = operand(s, core, 0x7a, 5, "jmp ")?;
    if !pinned(
        s,
        bridge,
        0xf6,
        "819803403edfce0c72e215805dfb049febc84183432d4be235b34baae8ff57a2",
    ) || call(s, bridge, 0xbe)? != other
        || s.read(operand(s, other, 0xaa, 8, "pcmpeqb xmm0,")?, 16)? != s.read(ty, 16)?
        || call(s, core, 0x332)? != update
        || call(s, other, 0x6dc)? != update
    {
        return None;
    }
    let callback = |owner, offset, digest| {
        let vtable = operand(s, owner, offset, 7, "lea rax,")?;
        let once = s.read_usize(vtable + 24)?;
        let callback = s.read_usize(vtable + 32)?;
        (s.read_usize(vtable)? == 0
            && s.read_usize(vtable + 8)? == 24
            && s.read_usize(vtable + 16)? == 8
            && s.is_code(once)
            && operand(s, once, 0, 5, "jmp ")? == callback
            && pinned(s, callback, 0x220, digest))
        .then_some(callback)
    };
    let direct = callback(
        core,
        0x30a,
        "9521241cb38da746bdd63f0d103fc751b568ddf589e2aac0738dae24b642eaab",
    )?;
    let scoped = callback(
        other,
        0x6b0,
        "4445d1fce4409f7ecaf20f17cea27a41c92c11803010b6002d3b7b8631425cdd",
    )?;
    let router = callee(
        s,
        direct,
        0x111,
        0x33b,
        "1c83e190c56f8558b8bdc7c532f570b8ac77656082ba4bddd8a59b8cf4f3a5a2",
    )?;
    // Nonzero tags take the extra forwarding call. The disabled gate and
    // keyboard dispatch remain inside the reducer reached from that call.
    let reducer = callee(
        s,
        router,
        0x11b,
        0x4f1,
        "3f1a0b62dc356705819e2231bcc1b5b2100bdf16cc766ab56bd162cee0d92273",
    )?;
    let normalize = callee(
        s,
        core,
        0x29e,
        0x380,
        "869313ae4868fea3e34399d011560acf1c7ddc37c027af46e24c391235fbcd8f",
    )?;
    let properties = callee(
        s,
        router,
        0x16d,
        0x413,
        "6b3b55221e9ca61c0c98b1018183c2cb6456d803bfe7285d13820c4da3e6c1b6",
    )?;
    if properties != official_properties(s).ok()?
        || call(s, scoped, 0x111)? != router
        || call(s, reducer, 0x3bc)? != normalize
        || call(s, other, 0x641)? != normalize
        || call(s, render, 0x314)? != normalize
    {
        return None;
    }
    // Jump tables are outside the pinned function. Bind every message tag,
    // and all six actions for continuous, snapped and paged adjustments.
    let targets = |offset, expected: &[usize]| {
        let table = operand(s, reducer, offset, 7, "lea ")?;
        for (i, &relative) in expected.iter().enumerate() {
            let disp = i32::from_le_bytes(s.read(table + i * 4, 4)?.try_into().ok()?);
            if table.checked_add_signed(disp as isize)? != reducer + relative {
                return None;
            }
        }
        Some(())
    };
    targets(0x3c, &[0x4d, 0x78, 0x66, 0x5d, 0x6f])?;
    targets(0x18f, &[0x19f, 0x3a4, 0x355, 0x361, 0x34f, 0x3ae])?;
    targets(0x2bf, &[0x2cf, 0x2d6, 0x367, 0x36e, 0x3cc, 0x4c5])?;
    for offset in [0x27b, 0x45e] {
        targets(offset, &[0x46f, 0x480, 0x48f, 0x47b, 0x49d, 0x49a])?;
    }
    Some(())
}

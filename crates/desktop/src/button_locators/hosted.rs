//! Current hosted button layout. Validate native constructors, both Close
//! wrappers and renderer as a group before allowing any field writes.
use super::*;
use crate::command_runtime::official_locators::{Build, Digest};
use embercord_core::install::sha256;

fn pinned(image: &Image<'_>, at: usize, len: usize, digest: &str) -> bool {
    image.is_code(at) && image.read(at, len).is_some_and(|b| sha256(b) == digest)
}

// Signed builds with the same hosted Button. Lengths, offsets, fields and
// call joins are shared; only relocated addresses change the fingerprints.
const RENDERER: Digest = [
    "6f22882be6bcc07bae9fa9b245b9a58dae643a56ba2930a1b1af569aceee34e4",
    "fb34a9e3020c0d460e6297e99a153e87567c8b32081ab97f836212d0f164d75b",
];
const CLOSE_WRAPPERS: [(usize, Digest); 2] = [
    (
        0xa72399,
        [
            "f8ad346fe82d0117a1a144c605bafbd82c037c89382180b0d03538b692a0a47c",
            "a1efdf2c6cf662350e43451c2e275c0954cda1b0b143182d2b97073408d82cb9",
        ],
    ),
    (
        0x4211480,
        [
            "1db094de2d8070edce61fd89b201760e7c457a713c2b1674ef97dd3b2d87394b",
            "ec859bee8cff0da64d3a390fe114b7e1b0114a8618c8a78b725a93afa4929d2f",
        ],
    ),
];
const ICON_GETTER: Digest = [
    "89fa4dfd3798162d8d95355f22dd9f81f6c5ad2ff0f5d18f5d27c35e51d03716",
    "f8c4f56a9b0a0384116b61f9e73caff6d92e9d249a8f5e81afd6a720559c1166",
];
const ICON_PARSER: Digest = [
    "4f06cb40d3db265f0ddffe0f099bd03854542dbd7e9b4d17c3e4f9d2428b1e02",
    "dd520487b795f63ee2a5cd33915185103fb8f280a9f90b708cd654ba106f093d",
];
// The constructor embeds no relocated address and is byte-identical in both.
const CONSTRUCTOR: Digest = [
    "06f6609bb6c3e8c3e2335b821cf076dba6a8d4524bef3879e8fe408d8a816eb7",
    "06f6609bb6c3e8c3e2335b821cf076dba6a8d4524bef3879e8fe408d8a816eb7",
];

/// The complete renderer body selects the signed build used by every later check.
pub(super) fn renderer(image: &Image<'_>, f: usize) -> Option<Build> {
    if image.function_bounds(f) != Some((f, f + 27811)) {
        return None;
    }
    Build::ALL
        .into_iter()
        .find(|&build| pinned(image, f, 27811, RENDERER[build as usize]))
}

pub(super) fn validate(
    image: &Image<'_>,
    build: Build,
    gpui: &Gpui,
    layout: &ButtonLayout,
    body: &[x86::Line],
) -> Result<(), String> {
    // Geometry does not depend on the optional glyph initialization. The
    // full constructor is checked separately before activating glyphs.
    let ctor = x86::disasm(
        image
            .read(gpui.button_new, 0x189)
            .ok_or("hosted Button constructor")?,
        gpui.button_new,
        usize::MAX,
    );
    let zero = ctor
        .iter()
        .position(|l| l.text == "xor r8d,r8d")
        .ok_or("hosted Button zero initialization")?;
    let stores = &ctor[zero + 1..];
    if (layout.size, layout.scale, layout.variant) != (0x360, 0x350, 0x357)
        || ctor.first().is_none_or(|l| l.text != "mov rax,rcx")
        || ctor.last().is_none_or(|l| l.text != "ret")
        || ![
            "mov [rax+28h],r8d",
            "mov [rax+78h],r8d",
            "mov [rax+33Dh],r8",
        ]
        .iter()
        .all(|text| stores.iter().any(|l| l.text == *text))
        || stores.iter().any(|l| {
            l.text.starts_with("call ")
                || l.text.starts_with("mov r8")
                || l.text.starts_with("mov rax,")
        })
    {
        return Err("hosted Button initialization changed".into());
    }
    // Both float discriminants are zero on construction. The height overrides
    // the native 24/32/40 table. The minimum overrides 60/60/100 after scale.
    let has = |text: &str| body.iter().any(|l| l.text == text);
    if ![
        "cmp dword ptr [rdx+78h],1",
        "movss xmm13,[rdx+7Ch]",
        "movss xmm13,[rdx+rax*4]",
        "mov ebx,[rax+28h]",
        "movss xmm7,[rax+2Ch]",
        "mulss xmm8,xmm0",
        "movaps xmm7,xmm8",
        "test byte ptr [rdx+33Dh],1",
        "movzx r15d,byte ptr [r8+33Dh]",
    ]
    .into_iter()
    .all(has)
        || !body.windows(2).any(|w| {
            w[0].target
                .is_some_and(|at| floats(image, at, &[60., 60., 100.]))
                && w[1].text == "movss xmm8,[rax+rcx]"
        })
    {
        return Err("hosted Button optional fields changed".into());
    }
    // Two independent stock Close wrappers set XLarge, icon mode, variant
    // and scale, then move exactly one complete Button to the result slot.
    let base = image.pdata.ok_or("hosted Button PE layout")?.0;
    for (rva, digest) in CLOSE_WRAPPERS {
        let start = base.checked_add(rva).ok_or("Close wrapper address")?;
        if !pinned(image, start, 1362, digest[build as usize]) {
            return Err("hosted Button Close wrapper changed".into());
        }
        let code = lines(image, start).ok_or("Close wrapper unavailable")?;
        if !code
            .iter()
            .any(|l| l.target == Some(gpui.button_new) && l.text.starts_with("call "))
            || !code
                .iter()
                .any(|l| l.target.is_some_and(|p| image.read(p, 5) == Some(b"CLOSE")))
            || !code.windows(2).any(|w| {
                w[0].text == "mov word ptr [rbx+33Ah],2C0h"
                    && w[1].text == "mov byte ptr [rbx+33Ch],1"
            })
            || !code.windows(3).any(|w| {
                w[0].text == "mov byte ptr [rdx+357h],8"
                    && w[1].text == "mov byte ptr [rdx+350h],2"
                    && w[2].text == "mov r8d,360h"
            })
        {
            return Err("hosted Button Close properties changed".into());
        }
    }
    Ok(())
}

// The parser and accessor now compute 80 * i as (i + 4*i) << 4. Check
// both native table references, the parser's bound and its u16 result.
// The parent validates every name, discriminant and selected SVG path.
pub(super) fn icon_table(image: &Image<'_>) -> Option<(usize, usize, usize)> {
    icon_table_build(image).map(|(_, table)| table)
}

/// The leaf accessor and its following parser select their own build. The
/// 2.0.101989 pair keeps its fixed address; later builds re-find the pair from
/// the accessor's exact opening and require exactly one fingerprinted match.
fn icon_table_build(image: &Image<'_>) -> Option<(Build, (usize, usize, usize))> {
    let base = image.pdata?.0;
    let pair = |build: Build, getter: usize| {
        let parser = getter.checked_add(0x1f)?;
        (pinned(image, getter, 0x1f, ICON_GETTER[build as usize])
            && pinned(image, parser, 260, ICON_PARSER[build as usize]))
        .then_some((build, getter, parser))
    };
    let found = match pair(Build::V101989, base.checked_add(0xd3af9db)?) {
        Some(found) => found,
        None => {
            // movzx eax,cx; lea rax,[rax+rax*4]; shl eax,4; lea rcx,[rip+...]
            let opening = [0x0f, 0xb7, 0xc1, 0x48, 0x8d, 0x04, 0x80, 0xc1, 0xe0, 0x04, 0x48, 0x8d, 0x0d];
            let mut matches = image
                .find_bytes(&opening)
                .into_iter()
                .filter(|&getter| {
                    let parser = getter + 0x1f;
                    image.function_bounds(parser) == Some((parser, parser + 260))
                        && pair(Build::V102170, getter).is_some()
                })
                .collect::<Vec<_>>();
            matches.sort_unstable();
            matches.dedup();
            let [getter] = matches.as_slice() else {
                return None;
            };
            pair(Build::V102170, *getter)?
        }
    };
    let (build, getter, parser) = found;
    let table = x86::disasm(image.read(getter, 0x1f)?, getter, 8)
        .get(3)?
        .target?;
    let code = lines(image, parser)?;
    if !code
        .iter()
        .any(|l| l.target == Some(table) && l.text.starts_with("lea r14,["))
        || !code.iter().any(|l| l.text == "mov r15d,2C9h")
        || !code.iter().any(|l| l.text == "cmp r14,2C9h")
    {
        return None;
    }
    let values = code
        .windows(2)
        .find(|w| w[1].text == "movzx eax,word ptr [rax+r14*2]")?[0]
        .target?;
    Some((build, (table, 0x2c9, values)))
}

pub(super) fn glyphs(
    image: &Image<'_>,
    build: Build,
    gpui: &Gpui,
    body: &[x86::Line],
) -> Result<ButtonGlyphs, String> {
    if !pinned(image, gpui.button_new, 0x189, CONSTRUCTOR[build as usize]) {
        return Err("hosted Button glyph initialization changed".into());
    }
    // The icon map used below must come from the same signed build.
    if icon_table_build(image).map(|(icon, _)| icon as usize) != Some(build as usize) {
        return Err("hosted Button icon map build differs from its renderer".into());
    }
    let ([settings, info, close], document, chevron_right, mut chat) = current_icon_names(image)?;
    if close != 0x2c0
        || !body.windows(2).any(|w| {
            w[0].target
                .is_some_and(|at| image.read(at, 3) == Some(&[0, 1, 5]))
                && w[1].text == "movzx edi,byte ptr [rax+rcx]"
        })
    {
        return Err("hosted Button icon presets changed".into());
    }
    // Both IconArt placements use the same override and payload. The
    // native Medium symbol preset is the third entry in the checked map.
    if !body.windows(4).any(|w| {
        w[0].text == "mov eax,[rdx+190h]"
            && w[1].text == "cmp eax,0FFFFFFFFh"
            && w[2].text == "movss xmm12,[rdx+194h]"
            && w[3].text == "cmovne edi,eax"
    }) || !body.iter().any(|l| l.text == "mov [rbp+379Ch],edi")
        || body
            .windows(3)
            .filter(|w| {
                w[0].text == "mov eax,[rbp+379Ch]"
                    && w[1].text.ends_with("],eax")
                    && w[2].text.ends_with("],xmm12")
            })
            .count()
            != 2
    {
        return Err("hosted Button symbol size override changed".into());
    }
    chat.medium = Some((0x190, 5));
    Ok(ButtonGlyphs {
        icon_field: 0x33a,
        mode_field: 0x33c,
        icon_mode: 1,
        settings,
        info,
        document,
        chevron_right,
        chat,
    })
}

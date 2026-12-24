//! Locate the hosted Modal's explicit width option from its width/ModalSize branch.
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};
#[allow(
    dead_code,
    reason = "Original scanner entry retained for offline locator checks"
)]
pub fn width(image: &Image<'_>, new: usize, scale: usize, size: usize) -> Result<usize, String> {
    width_scanned(&ReferenceScan::legacy(image), new, scale, size)
}
pub fn width_scanned(
    image: &ReferenceScan<'_, '_>,
    new: usize,
    scale: usize,
    size: usize,
) -> Result<usize, String> {
    let mut choices = Vec::new();
    for literal in image.find_bytes(b"mana-modal") {
        let refs = image.code_refs(literal..literal + 1);
        let constructor_has_class = refs.iter().any(|r| r.function == new)
            || (image.function_bounds(new).is_none()
                && crate::register_flow::bounded_leaf(image, new, 0x800, 256).is_some_and(
                    |body| {
                        body.iter().any(|line| {
                            line.target == Some(literal) && line.text.starts_with("lea ")
                        })
                    },
                ));
        if !constructor_has_class {
            continue;
        }
        for reference in refs {
            let Some((a, b)) = image.function_bounds(reference.function) else {
                continue;
            };
            if b - a < 0x4000 {
                continue;
            }
            let Some(code) = image.read(a, b - a) else {
                continue;
            };
            if let Some(width) = hosted_width(image, new, code, scale, size) {
                choices.push(width);
                continue;
            }
            let lines = x86::disasm(code, a, usize::MAX);
            if !lines
                .iter()
                .any(|l| l.text == format!("movzx eax,byte ptr [rdx+{scale:X}h]"))
            {
                continue;
            }
            for (i, line) in lines.iter().enumerate() {
                let Some(field) = line
                    .text
                    .strip_prefix("cmp dword ptr [rdi+")
                    .and_then(|s| s.strip_suffix("h],1"))
                    .and_then(|s| usize::from_str_radix(s, 16).ok())
                else {
                    continue;
                };
                if field + 8 > size {
                    continue;
                }
                let Some(branch) = lines
                    .get(i + 1)
                    .filter(|l| l.text.starts_with("jne "))
                    .and_then(|l| l.target)
                else {
                    continue;
                };
                let Some(target) = lines.iter().position(|l| l.addr == branch) else {
                    continue;
                };
                if lines
                    .get(i + 2)
                    .is_none_or(|l| l.text != format!("movss xmm9,[rdi+{:X}h]", field + 4))
                {
                    continue;
                }
                let switch = &lines[target..lines.len().min(target + 6)];
                if switch
                    .first()
                    .is_some_and(|l| l.text.starts_with("movzx eax,byte ptr [rbp"))
                    && switch.iter().any(|l| l.text == "movsxd rax,[rcx+rax*4]")
                    && switch.iter().any(|l| l.text == "jmp rax")
                {
                    choices.push(field);
                }
            }
        }
    }
    choices.sort_unstable();
    choices.dedup();
    match choices.as_slice() {
        [width] => Ok(*width),
        _ => Err(format!(
            "native Modal explicit width: {} candidates",
            choices.len()
        )),
    }
}

/// Exact (constructor, renderer) bodies of the hosted Modal per Phoenix build.
/// 2.0.102170 keeps 101989's sizes, Modal layout and width branch at 0x4be;
/// only relocated call and data displacements differ.
const HOSTED: [(&str, &str); 2] = [
    (
        "f63803f3835ebec8de82e5a4cda188c3341d295fdf7787812ff26dadf14d4929",
        "5531509d648d857d64d3e325caec7e23519d0e8ff0fed21959a318367a94aab3",
    ),
    (
        "d9eefd6d1ea1b4dbc6396fa7c5308f3e7a0935192e4debb74d99b209d91cda11",
        "a1507f7d3f0f9e9ef45fa45c067233cdecd921dfe92610d35cf3b74dc1bfc5ef",
    ),
];

/// The hosted renderer on 101989 and 102170 saves the Modal in a local before
/// resolving its optional width. Both the explicit width and the default
/// widths use the same conversion and clamp. The adjacent option at 0x58
/// instead takes the content-sizing branch. Verify the whole renderer and
/// constructor, including the class reference discovered by the caller.
fn hosted_width(
    image: &Image<'_>,
    new: usize,
    renderer: &[u8],
    scale: usize,
    size: usize,
) -> Option<usize> {
    use embercord_core::install::sha256;
    if size != 0x3f0
        || scale != 0x3e5
        || renderer.len() != 0xa898
        || image.function_bounds(new).is_some()
    {
        return None;
    }
    let constructor = sha256(image.read(new, 0x223)?);
    let body = sha256(renderer);
    if !HOSTED.iter().any(|&(c, r)| constructor == c && body == r) {
        return None;
    }
    // cmp dword ptr [r8+field],1; jne default; movss xmm8,[r8+field+4].
    // The alternate arm reads the saved Modal::size and chooses its preset.
    let bytes = renderer.get(0x4be..0x4cb)?;
    let field = usize::from(bytes[3]);
    (bytes[..3] == [0x41, 0x83, 0x78]
        && bytes[4..12] == [1, 0x75, 0x5a, 0xf3, 0x45, 0x0f, 0x10, 0x40]
        && usize::from(bytes[12]) == field + 4
        && field + 8 <= size)
        .then_some(field)
}

# Installer dependency notice audit (bounded)

**Status:** Locked source and pinned supplemental notice retention is implemented. Package-specific
notice review, license compatibility and final release corresponding-source acceptance remain open.

## Scope and evidence

The reviewed dependency declaration is the Windows-target `eframe = { version = "=0.38.0", default-features = false, features = ["glow", "accesskit", "default_fonts", "clipboard"] }` in `crates/setup/Cargo.toml`. The lockfile resolves eframe 0.38.0 and lists its egui framework dependencies. The cached crates.io package manifests for eframe 0.38.0 report `MIT OR Apache-2.0`; its normalized manifest identifies the upstream shared `LICENSE-MIT` and `LICENSE-APACHE` files. The unpacked registry copy did not contain those files at its package root, so the two retained notice files were taken from the project's public primary source at the matching 0.38.0 tag:

- [egui 0.38.0 LICENSE-MIT](https://raw.githubusercontent.com/emilk/egui/0.38.0/LICENSE-MIT)
- [egui 0.38.0 LICENSE-APACHE](https://raw.githubusercontent.com/emilk/egui/0.38.0/LICENSE-APACHE)
- [eframe crate manifest at 0.38.0](https://github.com/emilk/egui/blob/0.38.0/crates/eframe/Cargo.toml)

The retained copies are `docs/third-party/eframe-0.38.0-LICENSE-MIT.txt` and `docs/third-party/eframe-0.38.0-LICENSE-APACHE.txt`. The MIT file contains the upstream Emil Ernerfeldt copyright notice. `THIRD_PARTY_NOTICES.md` now records the direct eframe dependency and links this bounded audit.

## Locked source delivery

`scripts/package-source.ps1` now includes dependency sources by default. It embeds
`dependencies/Embercord-dependency-source.zip` inside `Embercord-source.zip`; the sibling
`Embercord-source-dependencies.zip` is a review copy of those same bytes. The outer
`SOURCE_MANIFEST.json` binds the nested entry's size and SHA-256. Verification reads the embedded
archive directly and does not require the sibling. Opting out of dependencies is reserved for
bounded own-source fixtures and does not establish a release source bundle.

The current `x86_64-pc-windows-msvc` metadata census contains **192 registry packages and 9 local
packages**. It conservatively includes workspace check, development and build dependencies, with
resolved features recorded; it is not a per-binary linked dependency inventory. The nested
`DEPENDENCY_MANIFEST.json` records versions, declared licenses, features and hashes. Original
`sources/NAME-VERSION.crate` bytes must match Cargo.lock checksums. Local packages refer to their
repository-relative manifests and implementation in the enclosing own-source ZIP. Its build
recipes and lockfile are retained; this is not a cargo-vendor layout or a self-contained toolchain.

Package-contained files named LICENSE/LICENCE, COPYING, COPYRIGHT, NOTICE or AUTHORS (including
suffixes and nested paths) are retained byte-for-byte under `notices/`. Reviewed supplemental
mapping in `tools/dependency-notices.json` adds 16 immutable upstream documents and five exact
package-contained font texts. It binds the original crate checksum, declared repository and packaged
`.cargo_vcs_info.json` commit/path to the upstream repository/commit/path, raw URL and text hash.
These records ship as `SUPPLEMENTAL_NOTICES.json`; pinned texts are under `supplemental/pinned/`
and the five font texts under `notices/epaint_default_fonts-0.38.0/fonts/`. All inputs are retained
locally, so routine packaging remains offline. Original archives preserve other bundled
source/assets; this mapping does not determine all required attributions or select license options.

The build embeds this combined source ZIP into Setup. The authenticated release contract requires
`Embercord-source.zip` as its `corresponding_source` member, with its size/hash covered by the signed
manifest. Local package hashes establish consistency only; production trust/feed remain unconfigured
and no published authenticated release is claimed.

## Notice and compatibility gaps

Seventeen original archives lacked filename-selected standalone texts:

- accesskit 0.25.2, accesskit_consumer 0.39.3, accesskit_windows 0.35.3, accesskit_winit 0.34.3;
- clipboard-win 5.5.0;
- ecolor, eframe, egui, egui-winit, egui_glow, emath, epaint and epaint_default_fonts, all 0.38.0;
- gl_generator 0.14.0, iced-x86 1.22.0, khronos_api 3.1.0 and profiling 1.0.18.

Pinned supplemental texts now cover this standalone-text retention gap for all 17; the current
`packages_without_selected_notice_texts` field is empty. The manifest separately preserves the
original omission list as `packages_without_package_filename_notices`. This is text-retention
evidence, not a conclusion that package-specific obligations are complete.

For all eight egui-family packages, the original archives pin upstream commit
`21a8dcf42b84f2e8cbdcfd8b2b414488535d0d67` and explicitly include the shared root MIT/Apache texts.
Those immutable texts match the earlier eframe copies. The font mapping additionally retains
Hack-Regular.txt, OFL.txt, UFL.txt, egui-icons.txt and emoji-icon-font-mit-license.txt byte-for-byte
from the locked epaint_default_fonts archive. This includes the Hack/Bitstream Vera attribution and
the emoji-icon subset's license relationship; it does not infer a final linked-font inventory.
For `khronos_api` 3.1.0, the Windows installer source graph selects WGL 1.0 through
`glutin_wgl_sys` 0.6.1 and EGL 1.5 through `glutin_egl_sys` 0.7.1. `gl_generator` 0.14.0 reads those
registry members and discards their comment metadata. Their complete copyright/license comments
are now separately readable, byte-preserved under
`notices/khronos_api-3.1.0/registry-headers/WGL-LICENSE.txt` and `EGL-LICENSE.txt`. The mapping binds
each full locked XML member, excerpt range/hash and independently verified immutable submodule
provenance. WGL retains the Khronos 2013–2018 Apache notice alongside the full Apache text; EGL
retains its complete Khronos 2013–2017 permission/disclaimer. This does not infer coverage for other
bundled ANGLE, WebGL or registry-extension inputs. `NOTICE_REVIEW.md` retains those broader review
limits and the final per-binary attribution gate.

`flub` and `flub-derive` 0.1.0 both declare **EUPL-1.2**. Their original `.crate` archives and complete
13,792-byte LICENSE texts are retained at `notices/flub-0.1.0/LICENSE` and
`notices/flub-derive-0.1.0/LICENSE`. Retaining these texts does not decide combined-work compatibility,
license choices or source obligations. This dependency graph must not be described as MIT-only.

## Release gates still open

- Map the retained workspace superset to each shipped binary's exact features, build inputs and
  redistributed native/system components.
- Review every package's embedded attributions, exceptions, license choices and compatibility,
  including bundled XML/font inputs and flub/flub-derive's EUPL-1.2 terms.
- Verify complete corresponding source, applicable notices and build instructions against the final
  binary/source release. Source retention and signed hashes alone do not close these obligations.

Do not describe the installer or release as legally cleared or source-complete until these gates
are satisfied.

## Verification record

- Read `crates/setup/Cargo.toml`, `Cargo.lock`, and the existing `THIRD_PARTY_NOTICES.md`.
- Compared eframe's locked version and cached package manifest metadata with the upstream egui 0.38.0 source tag and verified both license texts at those primary-source URLs.
- `cargo metadata --offline --locked --format-version 1 --filter-platform x86_64-pc-windows-msvc` was not run: `cargo` was unavailable on this shell's PATH. No build or test was run for this documentation-only audit.
- Parent follow-up used the absolute installed Cargo path for that exact locked Windows metadata
  command and saved its output under ignored `target/research/official-phoenix-2026-12-11/`.
  The coherent installer package also built successfully. This confirms graph/build availability;
  it does not close the license or corresponding-source gates above.
- Current file-only review inspected the generated manifest: 192 checksum-verified registry archives,
  9 paired local packages and no remaining standalone-text retention gaps after pinned mapping.
  The nested fixture was independently checked for outer/nested entry hashes and Cargo.lock archive
  identities. The egui mapping/font texts were independently compared with archive provenance and
  immutable upstream bytes. This is packaging evidence, not a clean-toolchain rebuild or legal review.

# Third-party code

Embercord's runtime and plugin framework are a new Rust implementation. They do not run Sunbird
scripts or Vencord's JavaScript runtime.

Low-level image scanning, hook utilities, binary locators, and portions of the native GPUI widget
bindings are derived from the Sunbird project, https://github.com/sunbird-tools/sunbird,
commit 8559cbeeea56a430605217b065a7f020ff72fe4b, including the build-2208 locator corrections
from PR #72. Sunbird's Cargo workspace declares these components MIT licensed.
Copyright the Sunbird contributors. See SUNBIRD-LICENSE.txt beside the binaries, or
vendor/SUNBIRD-LICENSE.txt in the corresponding source. This credit must be preserved.

The Vencord plugin names, descriptions, settings schemas and behavior references come from the
user's local Vencord source (version 1.15.16), https://github.com/Vendicated/Vencord, and five
local user plugins. Vencord is GPL-3.0-or-later. Embercord uses that same license. Original authors'
notices remain in any copied implementation. The plugin catalog is an inventory, not a claim that
those plugins have been ported or that their authors endorse Embercord.

Discord and Phoenix are third-party products. No Discord executable, credential or private profile
belongs in an Embercord release.

## Locked dependency sources and retained notices

The source packager embeds `dependencies/Embercord-dependency-source.zip` inside
`Embercord-source.zip`. Its `DEPENDENCY_MANIFEST.json` records the current locked Windows workspace
superset: 192 checksum-verified original crates.io archives, plus 9 local package references whose
implementation is in the enclosing source ZIP. It includes check/development/build dependencies;
it is not a per-binary attribution inventory. Package license/notice files are retained under
`notices/`. `SUPPLEMENTAL_NOTICES.json` records exact crate/VCS provenance and hashes for 16 pinned
upstream documents under `supplemental/pinned/` and five package-contained font attribution texts
under `notices/epaint_default_fonts-0.38.0/fonts/`.

The outer source manifest binds the nested archive. The authenticated release contract requires
the whole `Embercord-source.zip` as the signed manifest's `corresponding_source` member. Publisher builds use the Experimental public key and release feed.
Local archive hashes verify package consistency. Publication and license review are separate steps.

Seventeen original archives lacked filename-selected standalone notice texts; exact upstream
supplements now close that text-retention gap. The original omission list remains recorded.
`NOTICE_REVIEW.md` keeps package-specific attribution, embedded assets (including bundled registry
XML/fonts), license options/exceptions, native redistribution and final binary/source review open.
See `docs/INSTALLER_DEPENDENCY_NOTICES.md` for the exact scope and retained provenance.

The selected Windows WGL/EGL registry inputs in `khronos_api` 3.1.0 additionally have byte-preserved,
complete copyright/license comments at
`notices/khronos_api-3.1.0/registry-headers/WGL-LICENSE.txt` and `EGL-LICENSE.txt` in the nested
archive. WGL retains the Khronos 2013–2018 Apache notice; EGL retains its Khronos 2013–2017
permission/disclaimer. The full Apache text is also retained. These exact source excerpts do not
establish attribution coverage for other bundled ANGLE/WebGL/extension data or final binaries.

### flub and flub-derive 0.1.0

Both packages declare **EUPL-1.2**. Their original sources are retained as
`sources/flub-0.1.0.crate` and `sources/flub-derive-0.1.0.crate` in the nested dependency archive.
The complete package license texts are retained at `notices/flub-0.1.0/LICENSE` and
`notices/flub-derive-0.1.0/LICENSE`. This retention does not resolve combined-work license
compatibility or corresponding-source obligations; the dependency graph is not MIT-only.


## Dalek release-signature dependencies

The offline release-manifest verifier uses ed25519-dalek 2.2.0 and curve25519-dalek 4.1.3.
Their BSD-3-Clause license texts, including the retained Go-derived notice, follow.

### ed25519-dalek 2.2.0

Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE. 


### curve25519-dalek 4.1.3

Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.
Copyright (c) 2016-2021 Henry de Valence. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE. 

========================================================================

Portions of curve25519-dalek were originally derived from Adam Langley's
Go ed25519 implementation, found at <https://github.com/agl/ed25519/>,
under the following licence:

========================================================================

Copyright (c) 2012 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER
OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.


## object 0.41.0

The read-only launcher PE verifier uses object under its MIT license option.

Copyright (c) 2015 The Gimli Developers

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.

## Installer GUI direct dependency

The Windows installer directly uses `eframe` 0.38.0 with the `glow`, `accesskit`,
`default_fonts`, and `clipboard` features (`default-features = false`). The package is
licensed `MIT OR Apache-2.0`. The upstream egui 0.38.0 source tag provides the shared
license texts; copies are included as `docs/third-party/eframe-0.38.0-LICENSE-MIT.txt`
and `docs/third-party/eframe-0.38.0-LICENSE-APACHE.txt`. The MIT text retains Emil
Ernerfeldt's copyright notice. This direct-framework audit supplements the locked dependency
archive described above; it does not resolve all transitive package or embedded-asset notices.
See `docs/INSTALLER_DEPENDENCY_NOTICES.md` for the audit scope and remaining release gates.

## Installer website typography and artwork

The installer embeds static weight 400 and 800 instances of the approved website's Nunito Sans
Latin font. Copyright 2016 The Nunito Sans Project Authors
(https://github.com/Fonthausen/NunitoSans). It is distributed under the SIL Open Font License 1.1.
The complete text is included in `crates/setup/assets/NunitoSans-OFL.txt`. Format/weight conversion
and exact asset hashes are documented in `docs/INSTALLER_WEBSITE_DESIGN.md`.
The Embercord avatar is the approved artwork copied unchanged from Embercord's website assets.

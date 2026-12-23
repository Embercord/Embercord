"""Offline source/notice retention for the locked Windows workspace superset.

No package code is executed and no tar is extracted. Only locked package archives
and reviewed repository notice inputs are exported. Python 3.11+ standard library
only. Run through the PowerShell wrapper.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import tempfile
import tomllib
import zipfile


TARGET = "x86_64-pc-windows-msvc"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
NOTICE_NAME = re.compile(r"^(licen[cs]e|copying|copyright|notice|authors)(?:[._-].*)?$", re.I)
README = """# Embercord locked dependency source and retained notices

This bundle contains original crates.io package archives whose SHA-256 values
match Cargo.lock, plus exact copies of package-contained license/notice files.
DEPENDENCY_MANIFEST.json records the declared licenses and retained text hashes.
SUPPLEMENTAL_NOTICES.json records reviewed immutable upstream notice URLs,
commits, hashes and exact package font/registry comment members. The helper validates each mapped
package's Cargo.lock archive hash, repository and .cargo_vcs_info before use.
All retained upstream bytes are vendored; routine packaging remains offline.

Scope: the offline Cargo metadata Windows workspace superset, with workspace
default features and the recorded optional native-development feature. This
conservatively includes check/test/build packages, not just linked runtime code.
This is not a per-binary attribution census. Local workspace/path packages are
listed by repository-relative manifest path; obtain their implementation and
Cargo.lock from the paired Embercord own-source ZIP. This bundle alone is not
complete corresponding source for Embercord. Registry archives are unmodified;
no local Cargo configuration, credentials, raw metadata, user profiles, or local
diagnostics are added. Upstream package archives may contain their own public
Cargo configuration. No package scripts are run and this helper performs no
network access.

To inspect an upstream package, unpack its sources/NAME-VERSION.crate with a
standard tar/gzip reader. The original source includes its build scripts and
bundled files. Pair this archive with the own-source ZIP and its build recipe;
ordinary Cargo builds still require the appropriate compiler, Windows SDK and
registry configuration/cache. This is not a cargo-vendor/offline build layout.

The project's flub and flub-derive 0.1.0 entries declare EUPL-1.2. When present
in the selected graph, their original source and complete package LICENSE files
are retained. This retention does not decide how EUPL
obligations or compatibility apply to the combined release. Declared SPDX
expressions are not independent legal conclusions or selected license options.

Open release gates: review package-specific/bundled attribution beyond filenames,
license choices/exceptions and compatibility, native/system redistribution,
any missing upstream texts, and the exact binary/feature source relationship.
Do not treat this automated source retention as complete legal clearance.
"""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def plain_path(path):
    for candidate in (path, *path.parents):
        try:
            attributes = getattr(candidate.lstat(), "st_file_attributes", 0)
        except FileNotFoundError:
            attributes = 0
        if candidate.is_symlink() or attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            raise ValueError("Reparse/symlink inputs or outputs are not allowed")


def archive_members(data, package_root):
    """Read only regular files under the expected package root; never extract."""
    found = {}
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive:
            name = member.name
            path = PurePosixPath(name)
            if (path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name
                    or not path.parts or path.parts[0] != package_root):
                raise ValueError("Unsafe registry archive member")
            if member.isdir():
                continue
            if not member.isfile() or name in seen:
                raise ValueError("Non-regular or duplicated registry archive member")
            seen.add(name)
            # Only materialize notice texts, but validate every member name/type.
            if NOTICE_NAME.match(path.name):
                with archive.extractfile(member) as stream:
                    found[name] = stream.read()
    return found


def load_supplemental(repo):
    mapping_path = repo / "tools/dependency-notices.json"
    plain_path(mapping_path)
    mapping_bytes = mapping_path.read_bytes()
    mapping = json.loads(mapping_bytes)
    if mapping["schema_version"] != 1:
        raise ValueError("Unsupported supplemental notice mapping")
    documents, packages, entries = {}, {}, {"SUPPLEMENTAL_NOTICES.json": mapping_bytes}
    for document in mapping["documents"]:
        identifier = document["id"]
        if not re.fullmatch(r"[A-Za-z0-9._-]+", identifier) or identifier in documents:
            raise ValueError("Invalid or duplicated supplemental document identity")
        repository, commit, path = (document[k] for k in ("upstream_repository", "upstream_commit", "upstream_path"))
        if (not re.fullmatch(r"https://github.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
                or not re.fullmatch(r"[a-f0-9]{40}", commit)
                or PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts
                or "\\" in path or ":" in path):
            raise ValueError("Supplemental notice lacks immutable primary provenance")
        expected_url = repository.replace("https://github.com/", "https://raw.githubusercontent.com/") + "/" + commit + "/" + path
        if document["upstream_url"] != expected_url:
            raise ValueError("Supplemental URL does not match pinned repository/commit/path")
        source_file = document["source_file"]
        if not re.fullmatch(r"(?:tools/dependency-notices|docs/third-party)/[A-Za-z0-9._-]+\.txt", source_file):
            raise ValueError("Supplemental local text is outside its reviewed notice directory")
        local = repo / source_file
        plain_path(local)
        text = local.read_bytes()
        if len(text) != document["bytes"] or sha256(text) != document["sha256"]:
            raise ValueError("Retained supplemental notice bytes changed: " + identifier)
        entry = "supplemental/pinned/" + identifier + ".txt"
        entries[entry] = text
        documents[identifier] = {"path": entry, "bytes": len(text), "sha256": sha256(text),
                                 "provenance": document}
    for package in mapping["packages"]:
        key = (package["name"], package["version"])
        if key in packages:
            raise ValueError("Duplicated supplemental package mapping")
        packages[key] = package
    return documents, packages, entries


def mapped_notices(data, identity, package, mapping, documents):
    repository_root = "/".join(package["repository"].rstrip("/").split("/")[:5])
    if (sha256(data) != mapping["archive_sha256"] or package["repository"] != mapping["declared_repository"]
            or repository_root != mapping["repository"]):
        raise ValueError("Supplemental mapping no longer matches exact package source")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        vcs = json.load(archive.extractfile(identity + "/.cargo_vcs_info.json"))
        if (vcs["git"]["sha1"] != mapping["vcs_commit"] or vcs["git"].get("dirty", False)
                or vcs.get("path_in_vcs") != mapping["path_in_vcs"]):
            raise ValueError("Supplemental mapping disagrees with package VCS provenance")
        notices, entries = [], {}
        for identifier in mapping["documents"]:
            document = documents[identifier]
            provenance = document["provenance"]
            if (provenance["upstream_commit"] != mapping["vcs_commit"]
                    or provenance["upstream_repository"] != mapping["repository"]):
                raise ValueError("Supplemental document belongs to another repository/commit")
            notices.append(document)
        for selected in mapping["package_notices"]:
            path = PurePosixPath(selected["path"])
            if path.is_absolute() or ".." in path.parts or "\\" in str(path) or ":" in str(path):
                raise ValueError("Unsafe explicit package notice path")
            source = identity + "/" + str(path)
            upstream_path = mapping["package_path"].strip("/") + "/" + str(path)
            upstream_url = mapping["repository"].replace("https://github.com/", "https://raw.githubusercontent.com/") + "/" + mapping["vcs_commit"] + "/" + upstream_path
            if (selected["upstream_commit"] != mapping["vcs_commit"] or selected["upstream_path"] != upstream_path
                    or selected["upstream_url"] != upstream_url):
                raise ValueError("Explicit package notice lacks matching immutable source provenance")
            text = archive.extractfile(source).read()
            if len(text) != selected["bytes"] or sha256(text) != selected["sha256"]:
                raise ValueError("Explicit package notice bytes differ from reviewed mapping")
            entry = "notices/" + source
            entries[entry] = text
            notices.append({"path": entry, "bytes": len(text), "sha256": sha256(text),
                            "retention_basis": "explicit reviewed member of checksum-verified package archive",
                            "provenance": selected})
        for selected in mapping.get("package_excerpts", []):
            path = PurePosixPath(selected["source_member"])
            if path.is_absolute() or ".." in path.parts or "\\" in str(path) or ":" in str(path):
                raise ValueError("Unsafe package excerpt source member")
            if not re.fullmatch(r"registry-headers/[A-Za-z0-9._-]+\.txt", selected["notice_path"]):
                raise ValueError("Unsafe package excerpt notice path")
            gitlink = selected["gitlink"]
            upstream_repository, upstream_commit, upstream_path = (selected[k] for k in
                                                                    ("upstream_repository", "upstream_commit", "upstream_path"))
            if (not re.fullmatch(r"https://github.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", upstream_repository)
                    or not re.fullmatch(r"[a-f0-9]{40}", upstream_commit)
                    or PurePosixPath(upstream_path).is_absolute() or ".." in PurePosixPath(upstream_path).parts
                    or "\\" in upstream_path or ":" in upstream_path):
                raise ValueError("Package excerpt lacks immutable upstream provenance")
            upstream_url = upstream_repository.replace("https://github.com/", "https://raw.githubusercontent.com/") + "/" + upstream_commit + "/" + upstream_path
            if (selected["upstream_url"] != upstream_url or gitlink["root_repository"] != mapping["repository"]
                    or gitlink["root_commit"] != mapping["vcs_commit"] or gitlink["commit"] != upstream_commit
                    or gitlink["path"] + "/" + upstream_path != mapping["package_path"] + "/" + str(path)):
                raise ValueError("Package excerpt provenance disagrees with reviewed gitlink path")
            source = archive.extractfile(identity + "/" + str(path)).read()
            if len(source) != selected["source_member_bytes"] or sha256(source) != selected["source_member_sha256"]:
                raise ValueError("Package excerpt source member differs from reviewed bytes")
            offset, length = selected["offset"], selected["length"]
            if (type(offset) is not int or type(length) is not int or offset < 0 or length <= 0
                    or offset + length > len(source) or length != selected["bytes"]):
                raise ValueError("Invalid package excerpt byte range")
            text = source[offset:offset + length]
            if sha256(text) != selected["sha256"]:
                raise ValueError("Package excerpt bytes differ from reviewed notice")
            entry = "notices/" + identity + "/" + selected["notice_path"]
            if entry in entries:
                raise ValueError("Duplicated explicit package notice destination")
            entries[entry] = text
            notices.append({"path": entry, "bytes": len(text), "sha256": sha256(text),
                            "retention_basis": "complete reviewed copyright/license comment, byte-preserved from locked source",
                            "source_archive_sha256": mapping["archive_sha256"], "provenance": selected})
    return notices, entries


def build_entries(repo, cargo, native):
    lock_bytes = (repo / "Cargo.lock").read_bytes()
    lock = tomllib.loads(lock_bytes.decode("utf-8"))
    locked = {(p["name"], p["version"], p.get("source")): p for p in lock["package"]}
    command = [cargo, "metadata", "--offline", "--locked", "--format-version", "1",
               "--filter-platform", TARGET]
    if native:
        command += ["--features", "embercord-desktop/native-development-hooks"]
    result = subprocess.run(command, cwd=repo, capture_output=True, check=True)
    metadata = json.loads(result.stdout)
    resolved = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    if (repo / "Cargo.lock").read_bytes() != lock_bytes:
        raise ValueError("Cargo.lock changed during the dependency census")
    entries = {"README.md": README.encode("utf-8"), "Cargo.lock": lock_bytes}
    supplemental_documents, supplemental_packages, supplemental_entries = load_supplemental(repo)
    entries.update(supplemental_entries)
    mapped_packages = set()
    for name in ("INSTALLER_DEPENDENCY_NOTICES.md", "third-party/eframe-0.38.0-LICENSE-MIT.txt",
                 "third-party/eframe-0.38.0-LICENSE-APACHE.txt"):
        path = repo / "docs" / name
        plain_path(path)
        entries["supplemental/" + name] = path.read_bytes()
    records = []
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        name, version, source = package["name"], package["version"], package["source"]
        identity = f"{name}-{version}"
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+", identity):
            raise ValueError("Unsupported package identity")
        record = {"name": name, "version": version, "declared_license": package["license"],
                  "source": source,
                  "resolved_features": sorted(resolved[package["id"]]["features"])}
        package_dir = Path(package["manifest_path"]).parent
        if source is None:
            plain_path(package_dir)
            record["manifest"] = (package_dir / "Cargo.toml").relative_to(repo).as_posix()
            record["source_bundle"] = "paired Embercord own-source ZIP"
        else:
            if source != REGISTRY:
                raise ValueError("Only the locked crates.io registry is supported")
            locked_package = locked.get((name, version, source))
            if not locked_package or not re.fullmatch(r"[a-f0-9]{64}", locked_package.get("checksum", "")):
                raise ValueError("Package lacks an exact Cargo.lock checksum")
            # metadata gives registry/src/INDEX/NAME-VERSION/Cargo.toml. Never
            # copy unpacked cache content: only the verified original archive.
            cache_path = package_dir.parents[2] / "cache" / package_dir.parent.name / (identity + ".crate")
            plain_path(cache_path)
            data = cache_path.read_bytes()  # Missing inputs fail closed.
            digest = sha256(data)
            if digest != locked_package["checksum"]:
                raise ValueError("Registry archive checksum disagrees with Cargo.lock: " + identity)
            source_entry = "sources/" + identity + ".crate"
            entries[source_entry] = data
            record.update({"archive": source_entry, "sha256": digest, "bytes": len(data)})
            notices = []
            for path, text in sorted(archive_members(data, identity).items()):
                notice_entry = "notices/" + path
                entries[notice_entry] = text
                notices.append({"path": notice_entry, "bytes": len(text), "sha256": sha256(text)})
            record["retained_notices"] = notices
            record["original_filename_notice_count"] = len(notices)
            supplemental = supplemental_packages.get((name, version))
            if supplemental:
                added_notices, added_entries = mapped_notices(data, identity, package, supplemental, supplemental_documents)
                entries.update(added_entries)
                notices.extend(added_notices)
                record["supplemental_notice_scope"] = supplemental["scope_notes"]
                mapped_packages.add((name, version))
            record["notice_review"] = "filename-selected package texts; attribution review remains open"
            if supplemental:
                record["notice_review"] = "exact pinned upstream/package texts retained; complete attribution review remains open"
            if not notices:
                record["notice_review"] = "no matching package text; upstream notice review required"
        records.append(record)
    if mapped_packages != set(supplemental_packages):
        raise ValueError("Supplemental notice mapping contains packages outside the selected locked graph")
    missing_texts = [f"{p['name']} {p['version']} ({p['declared_license']})" for p in records
                     if p.get("retained_notices") == []]
    original_missing = [f"{p['name']} {p['version']}" for p in records
                        if p.get("original_filename_notice_count") == 0]
    explicit_member_count = sum(len(p["package_notices"]) + len(p.get("package_excerpts", []))
                                for p in supplemental_packages.values())
    bundled_xml_review = (" Selected Windows WGL/EGL complete copyright/license comment excerpts "
                          "are retained for khronos_api. This does not infer coverage for other bundled "
                          "registry/extension inputs; final per-binary attribution review remains open."
                          if any(p["name"] == "khronos_api" for p in records) else "")
    eupl_review = (" EUPL-1.2 package source and text retention does not determine combined-work "
                   "compatibility or corresponding-source obligations."
                   if any(p["declared_license"] == "EUPL-1.2" for p in records) else "")
    review = ("# Package notice review still required\n\n"
              "Packages with no retained standalone text after exact supplemental mapping:\n\n" +
              ("\n".join("- " + p for p in missing_texts) if missing_texts else "None in the current selected graph.") +
              f"\n\n{len(original_missing)} original package archives lacked filename-selected texts. "
              f"Reviewed immutable upstream mapping supplements {len(mapped_packages)} exact packages; "
              f"{explicit_member_count} explicitly selected package notice members are also retained. "
              "This describes text retention, not complete package attribution obligations." + bundled_xml_review + "\n" +
              "\n\nAll packages still require review for notices embedded in other source/assets, "
              "license choices and exceptions, and the final binary's redistribution obligations." + eupl_review + "\n")
    entries["NOTICE_REVIEW.md"] = review.encode("utf-8")
    manifest = {"schema_version": 1, "product": "Embercord", "target": TARGET,
                "scope": "locked Windows workspace metadata superset; includes development/build tooling",
                "native_development_hooks": native, "cargo_lock_sha256": sha256(lock_bytes),
                "registry_packages": sum(p["source"] is not None for p in records),
                "local_packages": sum(p["source"] is None for p in records), "packages": records,
                "packages_without_selected_notice_texts": missing_texts,
                "packages_without_package_filename_notices": original_missing,
                "files": [{"path": n, "bytes": len(b), "sha256": sha256(b)}
                          for n, b in sorted(entries.items())]}
    entries["DEPENDENCY_MANIFEST.json"] = json_bytes(manifest)
    return entries, manifest


def verify_zip(output, entries):
    with zipfile.ZipFile(output, "r") as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or sorted(names) != sorted(entries):
            raise ValueError("Dependency archive entry list changed or contains duplicates")
        for name, data in entries.items():
            if archive.read(name) != data:
                raise ValueError("Dependency archive content disagrees with locked inputs: " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cargo", required=True)
    parser.add_argument("--native-development", action="store_true")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--container", type=Path, help="Verify the embedded dependency ZIP in an own-source ZIP")
    args = parser.parse_args()
    # Normalize lexical '..' before applying containment, without resolving away
    # a symlink/junction that plain_path must still reject.
    repo, output = Path(os.path.abspath(args.repo)), Path(os.path.abspath(args.output))
    plain_path(repo)
    plain_path(output)
    if not output.is_relative_to(repo / "target") or output.suffix.lower() != ".zip":
        raise ValueError("Output must be a ZIP under repository target")
    entries, manifest = build_entries(repo, args.cargo, args.native_development)
    if args.verify:
        if args.container:
            container = Path(os.path.abspath(args.container))
            plain_path(container)
            if not container.is_relative_to(repo / "target") or container.suffix.lower() != ".zip":
                raise ValueError("Source container must be a ZIP under repository target")
            with zipfile.ZipFile(container) as archive:
                name = "dependencies/Embercord-dependency-source.zip"
                if archive.namelist().count(name) != 1:
                    raise ValueError("Embedded dependency archive absent or duplicated")
                verify_zip(io.BytesIO(archive.read(name)), entries)
        else:
            verify_zip(output, entries)
    else:
        if args.container:
            raise ValueError("Container verification requires --verify")
        output.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix="dependency-source-", suffix=".zip", dir=output.parent)
        os.close(descriptor)
        try:
            with zipfile.ZipFile(temporary, "w") as archive:
                for name, data in sorted(entries.items()):
                    info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                    info.compress_type = zipfile.ZIP_STORED if name.endswith(".crate") else zipfile.ZIP_DEFLATED
                    info.external_attr = 0o100644 << 16
                    archive.writestr(info, data, compresslevel=9)
            verify_zip(temporary, entries)
            os.replace(temporary, output)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    verb = "Verified" if args.verify else "Packaged"
    print(f"{verb} dependency source: {manifest['registry_packages']} checksum-verified registry packages, "
          f"{manifest['local_packages']} local package references; {len(entries)} entries.")
    print("Package-specific attribution/compatibility and final release source review remain open.")


if __name__ == "__main__":
    main()

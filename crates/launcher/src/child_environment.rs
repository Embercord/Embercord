//! Explicit child-only launcher metadata. Preserve unrelated native environment entries verbatim,
//! including hidden drive-directory entries and non-Unicode UTF-16 values; never mutate this process.

use embercord_core::{
    bootstrap_handoff, launch_commit, launch_health, runtime_selection::BootstrapSupport,
};
use std::{cmp::Ordering, io};
use windows_sys::Win32::{
    Globalization::{CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN, CompareStringOrdinal},
    System::Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW},
};

const MAX_ENVIRONMENT_UNITS: usize = 1024 * 1024;
const GATE_KEY: &str = "SUNBIRD_GATE_ONLY";

struct Environment(*mut u16);
impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: this pointer is returned by GetEnvironmentStringsW and freed exactly once.
        unsafe { FreeEnvironmentStringsW(self.0) };
    }
}

fn snapshot() -> io::Result<Vec<Vec<u16>>> {
    // SAFETY: Win32 returns a process-owned, double-NUL-terminated immutable snapshot.
    let pointer = unsafe { GetEnvironmentStringsW() };
    if pointer.is_null() {
        return Err(io::Error::last_os_error());
    }
    let snapshot = Environment(pointer);
    let mut entries = Vec::new();
    let mut entry = Vec::new();
    for offset in 0..MAX_ENVIRONMENT_UNITS {
        // SAFETY: Win32 guarantees the snapshot remains valid through its final empty entry;
        // this loop exits there, and the extra limit bounds processing an unusually large block.
        let unit = unsafe { *snapshot.0.add(offset) };
        if unit == 0 {
            if entry.is_empty() {
                return Ok(entries);
            }
            entries.push(std::mem::take(&mut entry));
        } else {
            entry.push(unit);
        }
    }
    Err(io::Error::other(
        "the inherited environment exceeds the size limit",
    ))
}

fn name(entry: &[u16]) -> &[u16] {
    // Hidden Windows drive entries have a leading '='; their actual separator is the second '='.
    let separator = entry
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, &unit)| (unit == b'=' as u16).then_some(i));
    &entry[..separator.unwrap_or(entry.len())]
}

fn compare(left: &[u16], right: &[u16]) -> io::Result<Ordering> {
    let left_len =
        i32::try_from(left.len()).map_err(|_| io::Error::other("environment name too long"))?;
    let right_len =
        i32::try_from(right.len()).map_err(|_| io::Error::other("environment name too long"))?;
    // SAFETY: slices remain valid throughout the bounded, synchronous ordinal comparison.
    match unsafe { CompareStringOrdinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) } {
        CSTR_LESS_THAN => Ok(Ordering::Less),
        CSTR_EQUAL => Ok(Ordering::Equal),
        CSTR_GREATER_THAN => Ok(Ordering::Greater),
        _ => Err(io::Error::last_os_error()),
    }
}

fn build(
    inherited: Vec<Vec<u16>>,
    encoded: &str,
    temporary_gate: bool,
    health: Option<&str>,
    commit: Option<&str>,
    launcher: Option<&str>,
    untested: Option<&str>,
) -> io::Result<Vec<u16>> {
    let untested_key: Vec<u16> = embercord_core::untested_host::ENV_KEY
        .encode_utf16()
        .collect();
    let owned: Vec<u16> = bootstrap_handoff::ENV_KEY.encode_utf16().collect();
    let health_key: Vec<u16> = launch_health::ENV_KEY.encode_utf16().collect();
    let commit_key: Vec<u16> = launch_commit::ENV_KEY.encode_utf16().collect();
    let gate: Vec<u16> = GATE_KEY.encode_utf16().collect();
    let restart: Vec<u16> = embercord_core::restart::LAUNCHER.encode_utf16().collect();
    // A shell's Sentry project must never become the launched client's fallback
    // crash-report destination. Explicit client configuration remains independent.
    let sentry_dsn: Vec<u16> = "SENTRY_DSN".encode_utf16().collect();
    // The game-overlay crash-dump uploader reads its own override, never a shell's.
    let hook_sentry_dsn: Vec<u16> = "HOOK_SENTRY_DSN".encode_utf16().collect();
    let mut entries = Vec::with_capacity(inherited.len() + 2);
    for entry in inherited {
        if compare(name(&entry), &owned)? == Ordering::Equal
            || compare(name(&entry), &health_key)? == Ordering::Equal
            || compare(name(&entry), &commit_key)? == Ordering::Equal
            || compare(name(&entry), &restart)? == Ordering::Equal
            || compare(name(&entry), &sentry_dsn)? == Ordering::Equal
            || compare(name(&entry), &hook_sentry_dsn)? == Ordering::Equal
            // Only this launcher decides whether the host is untested; never inherit it.
            || compare(name(&entry), &untested_key)? == Ordering::Equal
            || (temporary_gate && compare(name(&entry), &gate)? == Ordering::Equal)
        {
            continue;
        }
        entries.push(entry);
    }
    entries.push(
        format!("{}={encoded}", bootstrap_handoff::ENV_KEY)
            .encode_utf16()
            .collect(),
    );
    if temporary_gate {
        entries.push(format!("{GATE_KEY}=1").encode_utf16().collect());
    }
    if let Some(key) = untested {
        entries.push(
            format!("{}={key}", embercord_core::untested_host::ENV_KEY)
                .encode_utf16()
                .collect(),
        );
    }
    if let Some(hash) = launcher {
        entries.push(
            format!("{}={hash}", embercord_core::restart::LAUNCHER)
                .encode_utf16()
                .collect(),
        );
    }
    if let Some(health) = health {
        entries.push(
            format!("{}={health}", launch_health::ENV_KEY)
                .encode_utf16()
                .collect(),
        );
    }
    if let Some(commit) = commit {
        entries.push(
            format!("{}={commit}", launch_commit::ENV_KEY)
                .encode_utf16()
                .collect(),
        );
    }
    let mut comparison_error = None;
    entries.sort_by(|left, right| match compare(name(left), name(right)) {
        Ok(order) => order,
        Err(error) => {
            comparison_error = Some(error);
            Ordering::Equal
        }
    });
    if let Some(error) = comparison_error {
        return Err(error);
    }
    let length = entries.iter().try_fold(1usize, |length, entry| {
        length
            .checked_add(entry.len() + 1)
            .filter(|length| *length <= MAX_ENVIRONMENT_UNITS)
            .ok_or_else(|| io::Error::other("the child environment exceeds the size limit"))
    })?;
    let mut block = Vec::with_capacity(length);
    for entry in entries {
        block.extend(entry);
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

pub fn for_child(
    support: &BootstrapSupport,
    temporary_gate: bool,
    health_handle: Option<usize>,
    commit: Option<&str>,
    untested: Option<&str>,
) -> io::Result<Vec<u16>> {
    let encoded = bootstrap_handoff::encode(support)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let health = health_handle
        .map(launch_health::encode)
        .transpose()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    // Older launchers do not understand restart requests. On failure, omit just
    // the local continuity hint and leave updates available for the next launch.
    let launcher = std::env::current_exe()
        .and_then(std::fs::File::open)
        .and_then(|file| embercord_core::restart::digest(&file))
        .ok();
    build(
        snapshot()?,
        &encoded,
        temporary_gate,
        health.as_deref(),
        commit,
        launcher.as_deref(),
        untested,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_core::release_manifest::{Channel, Version};

    #[test]
    fn untested_marker_is_set_only_by_this_launcher() {
        let wide = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        let key = embercord_core::untested_host::ENV_KEY;
        let inherited = || {
            vec![
                wide(&format!("{key}=1")),
                wide(&format!("{}=1", key.to_lowercase())),
            ]
        };
        let entries = |block: Vec<u16>| {
            block
                .split(|&unit| unit == 0)
                .filter(|entry| !entry.is_empty())
                .map(<[u16]>::to_vec)
                .collect::<Vec<_>>()
        };
        let tested = entries(build(inherited(), "fixture", false, None, None, None, None).unwrap());
        assert_eq!(tested.len(), 1);
        let untested =
            entries(build(inherited(), "fixture", false, None, None, None, Some("r:p")).unwrap());
        assert_eq!(untested.len(), 2);
        assert!(untested.contains(&wide(&format!("{key}=r:p"))));
    }

    #[test]
    fn child_does_not_inherit_a_sentry_destination() {
        let wide = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        let unrelated = wide("OTHER_SENTRY_DSN=fixture");
        let inherited = vec![
            wide("SENTRY_DSN=fixture"),
            wide("sentry_Dsn=another=fixture"),
            wide("sentry_dsn="),
            wide("HOOK_SENTRY_DSN=fixture"),
            wide("hook_sentry_dsn=fixture"),
            unrelated.clone(),
        ];
        let block = build(inherited, "fixture", false, None, None, None, None).unwrap();
        let entries = block
            .split(|&unit| unit == 0)
            .filter(|entry| !entry.is_empty())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 2);
        assert!(entries.contains(&unrelated.as_slice()));
        assert!(
            entries.contains(&wide(&format!("{}=fixture", bootstrap_handoff::ENV_KEY)).as_slice())
        );
    }

    #[test]
    fn strict_support_codec_and_child_environment_preserve_unrelated_inherited_entries() {
        let support = BootstrapSupport {
            version: Version {
                major: 0,
                minor: 1,
                patch: 0,
            },
            protocol: 1,
            channel: Channel::Stable,
            runtime_abi: 1,
            package_abi: 1,
            catalog_schema: 1,
            settings_schema: 1,
        };
        let encoded = bootstrap_handoff::encode(&support).unwrap();
        let decoded = bootstrap_handoff::decode(&encoded).unwrap();
        assert_eq!(decoded.version, support.version);
        assert_eq!(decoded.channel, support.channel);
        assert_eq!(
            (
                decoded.protocol,
                decoded.runtime_abi,
                decoded.package_abi,
                decoded.catalog_schema,
                decoded.settings_schema
            ),
            (1, 1, 1, 1, 1)
        );
        for invalid in [
            encoded.replace("\"schema\":1", "\"schema\":2"),
            encoded.replace("\"protocol\":1", "\"protocol\":0"),
            encoded.replacen('{', "{\"schema\":1,", 1),
            encoded.replacen('{', "{\"feed\":\"untrusted\",", 1),
            "x".repeat(bootstrap_handoff::MAX_BYTES + 1),
        ] {
            assert!(bootstrap_handoff::decode(&invalid).is_err());
        }
        let wide = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        let drive = wide("=C:=C:\\fixture");
        let unicode = wide("FIXTURE=Grüße");
        let non_unicode = vec![b'R' as u16, b'A' as u16, b'W' as u16, b'=' as u16, 0xd800];
        let block = build(
            vec![
                drive.clone(),
                unicode.clone(),
                non_unicode.clone(),
                wide("embercord_bootstrap_support=stale"),
                wide("EMBERCORD_BOOTSTRAP_SUPPORT=also-stale"),
                wide("sunbird_gate_only=stale"),
                wide("embercord_launch_health=stale"),
                wide("EMBERCORD_LAUNCH_HEALTH=also-stale"),
                wide("embercord_launch_commit=stale"),
                wide("EMBERCORD_LAUNCH_COMMIT=also-stale"),
                wide("embercord_restart_launcher_sha256=stale"),
            ],
            &encoded,
            true,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(block.ends_with(&[0, 0]));
        let entries = block
            .split(|&unit| unit == 0)
            .filter(|entry| !entry.is_empty())
            .collect::<Vec<_>>();
        assert!(entries.contains(&drive.as_slice()));
        assert!(entries.contains(&unicode.as_slice()));
        assert!(entries.contains(&non_unicode.as_slice()));
        assert_eq!(entries.len(), 5);
        assert!(
            entries
                .contains(&wide(&format!("{}={encoded}", bootstrap_handoff::ENV_KEY)).as_slice())
        );
        assert!(entries.contains(&wide("SUNBIRD_GATE_ONLY=1").as_slice()));
        for pair in entries.windows(2) {
            assert_ne!(
                compare(name(pair[0]), name(pair[1])).unwrap(),
                Ordering::Greater
            );
        }
        let health = launch_health::encode(64).unwrap();
        assert_eq!(launch_health::decode(&health).unwrap().event_handle(), 64);
        for invalid in [
            health.replace("\"schema\":1", "\"schema\":2"),
            health.replace("64", "0"),
            health.replace("64", "-1"),
            health.replace("64", "18446744073709551615"),
            health.replacen('{', "{\"event_handle\":64,", 1),
            health.replacen('{', "{\"url\":\"untrusted\",", 1),
            "x".repeat(launch_health::MAX_BYTES + 1),
        ] {
            assert!(launch_health::decode(&invalid).is_err());
        }
        let commit =
            launch_commit::encode(&"a1".repeat(32), &"b2".repeat(32), 1, &"c3".repeat(32)).unwrap();
        let block = build(
            vec![
                wide("EMBERCORD_LAUNCH_HEALTH=stale"),
                wide("embercord_launch_commit=stale"),
            ],
            &encoded,
            false,
            Some(&health),
            Some(&commit),
            Some(&"f".repeat(64)),
            None,
        )
        .unwrap();
        let entries = block
            .split(|&unit| unit == 0)
            .filter(|entry| !entry.is_empty())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 4);
        assert!(
            entries.contains(
                &wide(&format!(
                    "{}={}",
                    embercord_core::restart::LAUNCHER,
                    "f".repeat(64)
                ))
                .as_slice()
            )
        );
        assert!(
            entries.contains(&wide(&format!("{}={health}", launch_health::ENV_KEY)).as_slice())
        );
        assert!(
            entries.contains(&wide(&format!("{}={commit}", launch_commit::ENV_KEY)).as_slice())
        );
    }
}

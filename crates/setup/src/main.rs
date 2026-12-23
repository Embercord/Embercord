#![cfg_attr(windows, windows_subsystem = "windows")]

use embercord_core::{install, packages};
use std::{fs, path::PathBuf};

#[cfg(windows)]
mod bootstrap_upgrade_action;
#[cfg(windows)]
mod installer_ui;
mod online;
#[cfg(windows)]
mod online_ui;
#[cfg(windows)]
mod setup_task;

const LAUNCHER: &[u8] = include_bytes!(concat!(env!("EMBERCORD_PAYLOAD_DIR"), "/Embercord.exe"));
const RUNTIME: &[u8] = include_bytes!(concat!(env!("EMBERCORD_PAYLOAD_DIR"), "/embercord.dll"));
const LICENSE: &[u8] = include_bytes!("../../../LICENSE");
const NOTICES: &[u8] = include_bytes!("../../../THIRD_PARTY_NOTICES.md");
const CATALOG: &[u8] = include_bytes!("../../../catalog/experimental/plugins.json");
const SUNBIRD_LICENSE: &[u8] = include_bytes!("../../../vendor/SUNBIRD-LICENSE.txt");
const SOURCE: &[u8] = include_bytes!(env!("EMBERCORD_SOURCE_ARCHIVE"));

#[cfg(windows)]
mod registration;
#[cfg(windows)]
mod shortcuts;

#[cfg(windows)]
fn resolve_phoenix_target(
    requested: Option<PathBuf>,
) -> Result<embercord_core::phoenix_installation::Installation, String> {
    use embercord_core::phoenix_installation;
    let installation = match requested {
        Some(path) => {
            let path = if path.is_absolute() {
                path
            } else {
                std::env::current_dir()
                    .map_err(|error| error.to_string())?
                    .join(path)
            };
            phoenix_installation::resolve_explicit(&path)
        }
        None => phoenix_installation::resolve_default(),
    }
    .map_err(|error| format!("Could not resolve the selected Phoenix installation: {error}"))?;
    installation
        .verify_unchanged()
        .map_err(|error| error.to_string())?;
    Ok(installation)
}

fn main() {
    let quiet_requested = std::env::args().skip(1).any(|arg| arg == "--quiet");
    let headless_requested = matches!(
        std::env::args().nth(1).as_deref(),
        Some("--upgrade-bootstrap" | "--apply-bootstrap")
    );
    match run() {
        Ok(RunOutcome::Complete) => {}
        #[cfg(windows)]
        Ok(RunOutcome::FailedInWindow) => std::process::exit(1),
        Err(error) => {
            #[cfg(windows)]
            {
                if quiet_requested || headless_requested {
                    eprintln!("{error}");
                } else {
                    ui::message("Embercord Setup", &error, true);
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (quiet_requested, headless_requested);
                eprintln!("{error}");
            }
            std::process::exit(1);
        }
    }
}

#[derive(Debug)]
enum RunOutcome {
    Complete,
    #[cfg(windows)]
    FailedInWindow,
}

#[derive(Debug, PartialEq, Eq)]
struct Options {
    action: Option<String>,
    quiet: bool,
    wait_parent: Option<u32>,
    folder: Option<PathBuf>,
    phoenix: Option<PathBuf>,
    bootstrap_upgrade: Option<BootstrapUpgradePaths>,
}

#[derive(Debug, PartialEq, Eq)]
struct BootstrapUpgradePaths {
    root: PathBuf,
    predecessor: PathBuf,
    candidate: PathBuf,
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let Some(action) = args.first() else {
        return Ok(Options {
            action: None,
            quiet: false,
            wait_parent: None,
            folder: None,
            phoenix: None,
            bootstrap_upgrade: None,
        });
    };
    if action == "--cancel" {
        return if args.len() == 1 {
            Ok(Options {
                action: Some(action.clone()),
                quiet: false,
                wait_parent: None,
                folder: None,
                phoenix: None,
                bootstrap_upgrade: None,
            })
        } else {
            Err("--cancel does not accept options.".into())
        };
    }
    if !matches!(
        action.as_str(),
        "--install"
            | "--install-online"
            | "--repair-runtime"
            | "--recover-bootstrap"
            | "--upgrade-bootstrap"
            | "--repair"
            | "--uninstall"
            | "--import-plugin"
            | "--check"
    ) {
        return Err(
            "Options: --install, --install-online [--phoenix <Discord.exe>], --recover-bootstrap [--phoenix <Discord.exe>], --repair-runtime [--phoenix <Discord.exe>], --upgrade-bootstrap --root <Embercord> --predecessor <signed-bundle-directory> --candidate <signed-bundle-directory>, --repair, --uninstall, --import-plugin <folder>, --check".into(),
        );
    }

    let mut quiet = false;
    let mut wait_parent = None;
    let mut folder = None;
    let mut phoenix = None;
    let mut upgrade_root = None;
    let mut predecessor = None;
    let mut candidate = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--quiet" => {
                if quiet {
                    return Err("--quiet may be specified only once.".into());
                }
                quiet = true;
                index += 1;
            }
            "--wait-parent" => {
                if wait_parent.is_some() {
                    return Err("--wait-parent may be specified only once.".into());
                }
                let pid = args
                    .get(index + 1)
                    .ok_or_else(|| "--wait-parent requires a process ID.".to_string())?
                    .parse::<u32>()
                    .map_err(|_| "--wait-parent requires a valid process ID.".to_string())?;
                wait_parent = Some(pid);
                index += 2;
            }
            "--phoenix" => {
                if !matches!(
                    action.as_str(),
                    "--install-online" | "--recover-bootstrap" | "--repair-runtime"
                ) || phoenix.is_some()
                {
                    return Err("--phoenix is supported once, only with --install-online, --recover-bootstrap or --repair-runtime.".into());
                }
                let path = args
                    .get(index + 1)
                    .filter(|value| !value.starts_with('-'))
                    .ok_or("--phoenix requires the Phoenix Discord.exe path.")?;
                phoenix = Some(PathBuf::from(path));
                index += 2;
            }
            flag @ ("--root" | "--predecessor" | "--candidate") => {
                if action != "--upgrade-bootstrap" {
                    return Err(format!(
                        "{flag} is supported only with --upgrade-bootstrap."
                    ));
                }
                let slot = match flag {
                    "--root" => &mut upgrade_root,
                    "--predecessor" => &mut predecessor,
                    _ => &mut candidate,
                };
                if slot.is_some() {
                    return Err(format!("{flag} may be specified only once."));
                }
                let value = args
                    .get(index + 1)
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or_else(|| format!("{flag} requires an explicit path."))?;
                *slot = Some(PathBuf::from(value));
                index += 2;
            }
            value if value.starts_with('-') => {
                if action == "--upgrade-bootstrap" {
                    return Err("Unknown bootstrap upgrade option.".into());
                }
                return Err(format!("Unknown setup option: {value}"));
            }
            value if action == "--import-plugin" && folder.is_none() => {
                folder = Some(PathBuf::from(value));
                index += 1;
            }
            _ if action == "--upgrade-bootstrap" => {
                return Err(
                    "Bootstrap upgrade paths must use --root, --predecessor and --candidate."
                        .into(),
                );
            }
            _ => return Err(format!("Unexpected argument: {}", args[index])),
        }
    }

    if quiet
        && !matches!(
            action.as_str(),
            "--install" | "--repair" | "--upgrade-bootstrap"
        )
    {
        return Err(
            "--quiet is supported only with --install, --repair or --upgrade-bootstrap.".into(),
        );
    }
    if wait_parent.is_some()
        && !matches!(
            action.as_str(),
            "--install"
                | "--install-online"
                | "--recover-bootstrap"
                | "--repair-runtime"
                | "--upgrade-bootstrap"
                | "--repair"
                | "--uninstall"
        )
    {
        return Err(
            "--wait-parent is supported only with install, online install, bootstrap recovery, bootstrap upgrade, runtime repair, repair, or uninstall."
                .into(),
        );
    }
    Ok(Options {
        action: Some(action.clone()),
        quiet,
        wait_parent,
        folder,
        phoenix,
        bootstrap_upgrade: if action == "--upgrade-bootstrap" {
            Some(BootstrapUpgradePaths {
                root: upgrade_root.ok_or("--upgrade-bootstrap requires --root <Embercord>. No default installation is selected.")?,
                predecessor: predecessor.ok_or("--upgrade-bootstrap requires --predecessor <signed-bundle-directory>.")?,
                candidate: candidate.ok_or("--upgrade-bootstrap requires --candidate <signed-bundle-directory>.")?,
            })
        } else {
            None
        },
    })
}

/// Rebuild every accepted action argument; the new parent wait replaces the completed old wait.
fn relaunch_args(action: &str, options: &Options, parent: u32) -> Vec<std::ffi::OsString> {
    let mut args = vec![action.into()];
    if options.quiet {
        args.push("--quiet".into());
    }
    if let Some(folder) = &options.folder {
        args.push(folder.as_os_str().to_owned());
    }
    if let Some(phoenix) = &options.phoenix {
        args.push("--phoenix".into());
        args.push(phoenix.as_os_str().to_owned());
    }
    if let Some(paths) = &options.bootstrap_upgrade {
        for (flag, path) in [
            ("--root", &paths.root),
            ("--predecessor", &paths.predecessor),
            ("--candidate", &paths.candidate),
        ] {
            args.push(flag.into());
            args.push(path.as_os_str().to_owned());
        }
    }
    args.push("--wait-parent".into());
    args.push(parent.to_string().into());
    args
}

fn configured_online_source() -> Result<online::Source<'static>, String> {
    online::production_availability().map_err(str::to_owned)
}

fn configured_recovery_keys() -> Result<embercord_core::release_auth::Keyring, String> {
    let keys = embercord_core::release_auth::Keyring::production();
    if !keys.is_configured() {
        return Err("Bootstrap recovery is unavailable: this Setup has no configured production signing trust. Obtain a publisher-configured release installer. No files were changed.".into());
    }
    if env!("CARGO_PKG_VERSION").ends_with("-dev") {
        return Err("Bootstrap recovery is unavailable in this pinned development build. Obtain a publisher-configured release installer. No files were changed.".into());
    }
    Ok(keys)
}

fn configured_runtime_repair_keys() -> Result<embercord_core::release_auth::Keyring, String> {
    let keys = embercord_core::release_auth::Keyring::production();
    if !keys.is_configured() {
        return Err("Client file repair is unavailable: this Setup has no configured production signing trust. Obtain a publisher-configured release installer. No files were changed.".into());
    }
    if env!("CARGO_PKG_VERSION").ends_with("-dev") {
        return Err("Client file repair is unavailable in this pinned development build. Obtain a publisher-configured release installer. No files were changed.".into());
    }
    Ok(keys)
}

#[cfg(windows)]
fn repair_runtime(
    root: &std::path::Path,
    phoenix: Option<PathBuf>,
    interaction: &mut dyn setup_task::Interaction,
) -> Result<(), String> {
    let keys = configured_runtime_repair_keys()?;
    let installation = resolve_phoenix_target(phoenix)?;
    let phoenix = installation.runtime_path().to_owned();
    let root = root.to_owned();
    let outcome = interaction.prepare(
        online_ui::TaskKind::RuntimeRepair,
        Box::new(move |cancelled| {
            installation
                .verify_unchanged()
                .map_err(|error| error.to_string())?;
            embercord_core::release_store::repair_current_release(
            &root, &phoenix, &keys,
            &embercord_core::release_store::RepairOptions {
                max_total_bytes: 1024 * 1024 * 1024,
                total_timeout: std::time::Duration::from_secs(300),
                cancelled: &cancelled,
            },
        ).map(online_ui::TaskOutcome::RuntimeRepair)
         .map_err(|error| format!("Client file repair did not complete: {error}. Close Phoenix and retry this repair to finish any interrupted client file restoration. Pending updates need their matching recovery action. If signed release metadata is missing or damaged, use a release installer with its exact authenticated metadata."))
        }),
    )?;
    let online_ui::TaskOutcome::RuntimeRepair(repaired) = outcome else {
        return Err("Client file verification did not return a repair result.".into());
    };
    let version = repaired.release.metadata.version;
    let completion = if repaired.resumed {
        "The previous client file repair completed."
    } else {
        "Client files were restored and verified."
    };
    interaction.message(
        "Client files repaired",
        &format!(
            "{completion} The files match the signed release for version {}.{}.{}. Your current version is unchanged. Start Phoenix normally when ready.",
            version.major, version.minor, version.patch,
        ),
        false,
    );
    Ok(())
}

#[cfg(windows)]
fn recover_bootstrap(
    root: &std::path::Path,
    phoenix: Option<PathBuf>,
    interaction: &mut dyn setup_task::Interaction,
) -> Result<(), String> {
    let keys = configured_recovery_keys()?;
    let installation = resolve_phoenix_target(phoenix)?;
    let phoenix = installation.runtime_path().to_owned();
    let setup = fs::read(std::env::current_exe().map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    interaction.check_cancelled()?;
    embercord_core::bootstrap_install::recover_pending_bootstrap(
        root, &phoenix, &keys, &bootstrap_payload(&setup),
    ).map_err(|error| format!("Bootstrap-only recovery refused or incomplete: {error}. Runtime pending state was preserved. This action requires an authenticated manual release pending its first launch, no bootstrap receipt, and only absent or byte-identical bootstrap files. Existing receipt-owned files require matching Repair; differing unowned files are retained."))?;
    interaction.phase("Reconciling managed shortcuts and Windows Apps registration.");
    interaction.check_cancelled().map_err(|error| format!(
        "Bootstrap files were recovered and verified; the runtime remains pending its launch health check. {error} Windows shortcut and Apps registration were not started. Use matching Repair to finish registration; do not stage the pending release again."
    ))?;
    let shortcuts = ui::register_install(root).map_err(|error| format!(
        "Bootstrap files were recovered and verified; the runtime is still pending its launch health check. Windows registration needs attention: {error}. Do not stage the pending release again."
    ))?;
    interaction.message(
        "Launcher and Setup recovered",
        &format!(
            "Only the six embedded bootstrap files were recovered and verified using this installer's compatible compiled support. The runtime release remains pending its first normal launch and health check. No release was downloaded, staged again, launched or acknowledged healthy.\n\n{shortcuts}"
        ),
        false,
    );
    Ok(())
}

#[cfg(windows)]
fn bootstrap_payload(setup: &[u8]) -> embercord_core::bootstrap_install::BootstrapPayload<'_> {
    embercord_core::bootstrap_install::BootstrapPayload {
        launcher: LAUNCHER,
        setup,
        license: LICENSE,
        notices: NOTICES,
        gate_license: SUNBIRD_LICENSE,
        corresponding_source: SOURCE,
    }
}

#[cfg(windows)]
fn runtime_preparation_text(
    runtime: &embercord_core::release_transaction::StageOutcome,
) -> &'static str {
    match runtime {
        embercord_core::release_transaction::StageOutcome::PendingNextLaunch { .. } => {
            "An authenticated runtime release is staged for the next normal launch and is pending its launch health check."
        }
        embercord_core::release_transaction::StageOutcome::AlreadyCurrent => {
            "The authenticated runtime release is already current. This Setup did not launch it or check its health."
        }
    }
}

#[cfg(windows)]
fn install_online(
    root: &std::path::Path,
    phoenix: Option<PathBuf>,
    interaction: &mut dyn setup_task::Interaction,
) -> Result<(), String> {
    let source = configured_online_source()?;
    // Keep this build identity gate before even resolving/reading the target executable.
    if env!("CARGO_PKG_VERSION").ends_with("-dev") {
        return Err("Online installation is unavailable in this pinned development build. Obtain a publisher-configured release installer; no release was fetched or staged.".into());
    }
    let installation = resolve_phoenix_target(phoenix)?;
    let phoenix = installation.runtime_path().to_owned();
    let setup = std::sync::Arc::new(
        fs::read(std::env::current_exe().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?,
    );
    let worker_setup = setup.clone();
    let worker_root = root.to_owned();
    let outcome = interaction.prepare(
        online_ui::TaskKind::OnlineInstall,
        Box::new(move |cancelled| {
            installation
                .verify_unchanged()
                .map_err(|error| error.to_string())?;
            online::prepare_for_phoenix(
            &worker_root,
            &phoenix,
            Some(source),
            &online::Budget {
                max_total_bytes: 1024 * 1024 * 1024,
                total_timeout: std::time::Duration::from_secs(300),
                cancelled: &cancelled,
            },
            &bootstrap_payload(&worker_setup),
        ).map(online_ui::TaskOutcome::OnlineInstall).map_err(|error| format!("Online installation did not complete: {error}. No embedded installation was substituted. If a previous release is pending, preserve it and use its matching installer's recovery path."))
        }),
    )?;
    let online_ui::TaskOutcome::OnlineInstall(outcome) = outcome else {
        return Err("Online installation did not return a preparation result.".into());
    };
    let runtime = complete_online_bootstrap(outcome, interaction, || {
        let support = embercord_core::bootstrap_support::compiled();
        let version = format!(
            "{}.{}.{}",
            support.version.major, support.version.minor, support.version.patch
        );
        online::repair_bootstrap(root, &bootstrap_payload(&setup), &version)
    })?;
    // Both paths here prove bootstrap verification. A partial result cannot register shortcuts.
    interaction.phase("Reconciling managed shortcuts and Windows Apps registration.");
    interaction.check_cancelled().map_err(|error| format!(
        "{} Launcher and Setup files were verified. {error} Windows shortcut and Apps registration were not started. Use matching Repair to finish registration; do not stage the release again.",
        runtime_preparation_text(&runtime),
    ))?;
    let shortcut_summary = ui::register_install(root)?;
    if let embercord_core::release_transaction::StageOutcome::PendingNextLaunch {
        release,
        generation,
    } = &runtime
    {
        interaction.staged_release(release.clone(), *generation);
    }
    // The window reports the actual restart result next to this message.
    let (title, text) = match &runtime {
        embercord_core::release_transaction::StageOutcome::PendingNextLaunch { .. } => (
            "Embercord installed",
            "If Discord is open, Setup restarts it with Embercord now. Otherwise Embercord starts the next time you open Discord.",
        ),
        embercord_core::release_transaction::StageOutcome::AlreadyCurrent => (
            "Embercord is up to date",
            "This release was already installed.",
        ),
    };
    interaction.message(title, &format!("{text}\n\n{shortcut_summary}"), false);
    Ok(())
}

/// A partial authenticated outcome permits one explicit file retry, never another stage.
#[cfg(windows)]
fn complete_online_bootstrap(
    outcome: online::InstallOutcome,
    interaction: &mut dyn setup_task::Interaction,
    retry: impl FnOnce() -> Result<(), online::BootstrapError>,
) -> Result<embercord_core::release_transaction::StageOutcome, String> {
    match outcome {
        online::InstallOutcome::Unconfigured => {
            return Err(configured_online_source().err().unwrap_or_else(|| {
                "Online installation is unavailable; no embedded installation was substituted."
                    .into()
            }));
        }
        online::InstallOutcome::BootstrapVerified { runtime } => Ok(runtime),
        online::InstallOutcome::BootstrapRepairRequired { runtime, error } => {
            // The authenticated result is authority for exactly one explicit bootstrap-only retry
            // in this process. Never refetch or stage again to repair these six files.
            let summary = runtime_preparation_text(&runtime);
            if !interaction.retry_bootstrap(&format!(
                "{summary}\n\nLauncher/Setup installation needs repair: {error}. The runtime state is preserved.\n\nRetry restores and verifies only this installer's six bootstrap files, without downloading, staging again, launching Phoenix, or changing preferences. Cancel leaves that runtime state intact."
            )) {
                return Err(format!(
                    "{summary} Launcher/Setup repair remains incomplete; runtime state was preserved. Bootstrap-only retry was cancelled. Do not rerun online installation to retry this file transaction. Ordinary Repair is available only when a matching bootstrap ownership receipt exists; otherwise use --recover-bootstrap with a publisher-configured compatible release installer. That action requires an authenticated manual pending release with no launch attempt, no bootstrap receipt, and only absent or byte-identical bootstrap files."
                ));
            }
            interaction.phase("Restoring and verifying only this installer's six bootstrap files.");
            interaction.check_cancelled().map_err(|error| format!(
                "{summary} {error} Bootstrap-only retry was not started; runtime state was preserved and no shortcuts were registered. Use matching receipt-owned Repair or the compatible installer's --recover-bootstrap recovery action; do not rerun online installation."
            ))?;
            retry()
                .map_err(|error| format!("{summary} Bootstrap-only retry failed: {error}. Runtime state was preserved; no shortcuts were registered. Keep the runtime state and use --recover-bootstrap with a publisher-configured compatible release installer only for an authenticated manual pending release with no launch attempt or bootstrap receipt and absent or byte-identical bootstrap files; otherwise use matching receipt-owned Repair. Do not rerun online installation."))?;
            Ok(runtime)
        }
    }
}

#[cfg(test)]
mod argument_tests {
    use super::parse_args;

    #[cfg(windows)]
    #[test]
    fn replacement_review_distinguishes_same_label_code_and_manifest_changes() {
        let installed = super::packages::Manifest {
            id: "local-example".into(),
            name: "untrusted name".into(),
            version: "1.0".into(),
            api_version: 1,
            architecture: "windows-x86_64".into(),
            sha256: "a".repeat(64),
            license: "MIT".into(),
            description: "untrusted instructions".into(),
            options: vec![],
            defaults: Default::default(),
        };
        let mut candidate = installed.clone();
        candidate.sha256 = "b".repeat(64);
        let text = super::replacement_review(&installed, &candidate);
        assert!(text.contains("local-example") && text.matches("1.0").count() == 2);
        assert!(text.contains("native code changed"));
        assert!(!text.contains("untrusted"));
        candidate.version = "2\nInjected line\0".into();
        candidate.sha256 = "A".repeat(64);
        let text = super::replacement_review(&installed, &candidate);
        assert!(!text.contains('\0') && !text.contains("\nInjected line"));
        assert!(text.contains("manifest changed") && text.contains("starts disabled"));
        let rollback = super::rollback_review(&installed, &candidate);
        assert!(!rollback.contains('\0') && !rollback.contains("\nInjected line"));
        assert!(rollback.contains("archived copy") && rollback.contains("starts disabled"));
        assert!(rollback.contains("plugin-recovery") && !rollback.contains("untrusted"));
        let recovery = super::missing_package_review(&candidate);
        assert!(recovery.contains("No copy is installed") && recovery.contains("starts disabled"));
        assert!(recovery.contains("local-example") && recovery.contains("plugin-recovery"));
        assert!(!recovery.contains("untrusted") && !recovery.contains("Installed version"));
        assert!(!recovery.contains('\0') && !recovery.contains("\nInjected line"));
    }

    #[cfg(windows)]
    #[test]
    fn bootstrap_retry_preserves_the_exact_partial_result_and_never_restages() {
        use embercord_core::{
            release_manifest::{Channel, ReleaseMetadata, Version},
            release_store::ReleaseRef,
            release_transaction::StageOutcome,
        };
        struct Decision {
            retry: bool,
            cancelled: bool,
            prompts: usize,
        }
        impl super::setup_task::Interaction for Decision {
            fn prepare(
                &mut self,
                _: super::online_ui::TaskKind,
                _: super::online_ui::Work,
            ) -> super::online_ui::ResultType {
                panic!("a bootstrap-only retry must not prepare another runtime release");
            }
            fn retry_bootstrap(&mut self, text: &str) -> bool {
                assert!(text.contains("runtime state is preserved"));
                self.prompts += 1;
                self.retry
            }
            fn check_cancelled(&mut self) -> Result<(), String> {
                if self.cancelled {
                    Err("fixture cancellation after the retry decision".into())
                } else {
                    Ok(())
                }
            }
            fn message(&mut self, _: &str, _: &str, _: bool) {
                panic!("no success may be reported before bootstrap verification");
            }
        }
        let runtime = StageOutcome::PendingNextLaunch {
            release: ReleaseRef {
                metadata: ReleaseMetadata {
                    release_id: "no-io-partial-fixture".into(),
                    channel: Channel::Stable,
                    sequence: 7,
                    version: Version {
                        major: 1,
                        minor: 2,
                        patch: 3,
                    },
                    settings_read_min: 1,
                    settings_read_max: 1,
                    settings_write: 1,
                },
                manifest_sha256: "a".repeat(64),
            },
            generation: 19,
        };
        for runtime in [runtime, StageOutcome::AlreadyCurrent] {
            for (retry, cancelled) in [(false, false), (true, false), (true, true)] {
                let mut decision = Decision {
                    retry,
                    cancelled,
                    prompts: 0,
                };
                let mut retries = 0;
                let result = super::complete_online_bootstrap(
                    super::online::InstallOutcome::BootstrapRepairRequired {
                        runtime: runtime.clone(),
                        error: super::online::BootstrapError::Cancelled,
                    },
                    &mut decision,
                    || {
                        retries += 1;
                        Ok(())
                    },
                );
                assert_eq!(decision.prompts, 1);
                assert_eq!(retries, usize::from(retry && !cancelled));
                if retry && !cancelled {
                    assert_eq!(result.unwrap(), runtime);
                } else {
                    assert!(result.unwrap_err().contains("runtime state was preserved"));
                }
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn cancelled_action_stops_before_program_file_operations() {
        struct Cancelled;
        impl super::setup_task::Interaction for Cancelled {
            fn check_cancelled(&mut self) -> Result<(), String> {
                Err("no-I/O action cancelled".into())
            }
            fn prepare(
                &mut self,
                _: super::online_ui::TaskKind,
                _: super::online_ui::Work,
            ) -> super::online_ui::ResultType {
                panic!("a cancelled action must not prepare work");
            }
            fn retry_bootstrap(&mut self, _: &str) -> bool {
                panic!("a cancelled action must not ask for recovery");
            }
            fn message(&mut self, _: &str, _: &str, _: bool) {
                panic!("a cancelled action must not report success");
            }
        }
        for action in ["--install", "--repair", "--uninstall", "--import-plugin"] {
            let options = super::Options {
                action: Some(action.into()),
                quiet: false,
                wait_parent: None,
                folder: None,
                phoenix: None,
                bootstrap_upgrade: None,
            };
            assert_eq!(
                super::execute_action(
                    std::path::Path::new("no-io-cancelled-action-fixture"),
                    options,
                    &mut Cancelled,
                )
                .unwrap_err(),
                "no-I/O action cancelled",
            );
        }
    }

    fn parse(values: &[&str]) -> Result<super::Options, String> {
        parse_args(
            &values
                .iter()
                .map(|value| (*value).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn apply_bootstrap_requires_exactly_one_root_and_envelope() {
        let args = |values: &[&str]| values.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        let parsed = super::parse_apply_bootstrap(&args(&[
            "--apply-bootstrap",
            "--envelope",
            "C:\\t\\e.json",
            "--root",
            "C:\\u\\Embercord",
        ]))
        .unwrap();
        assert_eq!(parsed.root, std::path::PathBuf::from("C:\\u\\Embercord"));
        assert_eq!(parsed.envelope, std::path::PathBuf::from("C:\\t\\e.json"));
        for bad in [
            vec!["--apply-bootstrap"],
            vec!["--apply-bootstrap", "--root", "C:\\u\\Embercord"],
            vec!["--apply-bootstrap", "--envelope", "C:\\t\\e.json"],
            vec!["--apply-bootstrap", "--root", "a", "--root", "b"],
            vec!["--apply-bootstrap", "--root", "a", "--quiet"],
            vec!["--apply-bootstrap", "--root", "--envelope", "e"],
            vec!["--apply-bootstrap", "--envelope", "e", "extra"],
        ] {
            assert!(super::parse_apply_bootstrap(&args(&bad)).is_err());
        }
        // Not an action of the ordinary parser, so no UI/default-root path can reach it.
        assert!(parse(&["--apply-bootstrap"]).is_err());
        // Refusals precede any file or installation access in every build of this test.
        let refused = super::run_apply_bootstrap_cli(&super::ApplyBootstrapPaths {
            root: "relative\\Embercord".into(),
            envelope: "C:\\missing\\e.json".into(),
        });
        assert!(refused.is_err());
    }

    #[test]
    fn quiet_is_limited_to_explicit_install_and_repair() {
        for action in ["--install", "--repair"] {
            let parsed = parse(&[action, "--quiet"]).unwrap();
            assert!(parsed.quiet);
            assert_eq!(parsed.action.as_deref(), Some(action));
        }
        assert!(parse(&["--quiet"]).is_err());
        assert!(parse(&["--uninstall", "--quiet"]).is_err());
        assert!(parse(&["--import-plugin", "plugins/example", "--quiet"]).is_err());
    }

    #[test]
    fn parses_and_validates_supported_arguments() {
        let parsed = parse(&["--repair", "--quiet", "--wait-parent", "42"]).unwrap();
        assert_eq!(parsed.wait_parent, Some(42));
        assert!(parse(&["--install", "--mystery"]).is_err());
        assert!(parse(&["--install", "unexpected"]).is_err());
        assert!(parse(&["--install", "--wait-parent", "not-a-pid"]).is_err());
        assert!(parse(&["--check", "extra"]).is_err());
    }

    #[test]
    fn bootstrap_upgrade_requires_explicit_paths_and_preserves_parent_handoff() {
        let parsed = parse(&[
            "--upgrade-bootstrap",
            "--root",
            "C:\\Program Space\\Embercord",
            "--predecessor",
            "C:\\Public Bundles\\previous π",
            "--candidate",
            "C:\\Public Bundles\\next β",
            "--quiet",
            "--wait-parent",
            "7",
        ])
        .unwrap();
        let relaunched = super::relaunch_args("--upgrade-bootstrap", &parsed, 42);
        let relaunched = relaunched
            .iter()
            .map(|arg| arg.to_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let again = super::parse_args(&relaunched).unwrap();
        assert_eq!(again.bootstrap_upgrade, parsed.bootstrap_upgrade);
        assert_eq!(again.wait_parent, Some(42));
        assert!(again.quiet);
        assert!(again.phoenix.is_none() && again.folder.is_none());
        for values in [
            vec!["--upgrade-bootstrap"],
            vec![
                "--upgrade-bootstrap",
                "--root",
                "root",
                "--candidate",
                "candidate",
            ],
            vec![
                "--upgrade-bootstrap",
                "--root",
                "root",
                "--predecessor",
                "old",
            ],
            vec!["--upgrade-bootstrap", "--root", "root", "--root", "again"],
            vec!["--upgrade-bootstrap", "--candidate", ""],
            vec!["--install", "--root", "root"],
            vec!["--repair", "--predecessor", "old"],
            vec!["--upgrade-bootstrap", "--phoenix", "Discord.exe"],
        ] {
            assert!(parse(&values).is_err(), "{values:?}");
        }
        assert!(
            parse(&["--upgrade-bootstrap", "a-private-path"])
                .unwrap_err()
                .contains("must use")
        );
        assert!(
            !parse(&["--upgrade-bootstrap", "a-private-path"])
                .unwrap_err()
                .contains("a-private-path")
        );
        assert!(parse(&["--cancel"]).unwrap().bootstrap_upgrade.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn bootstrap_upgrade_availability_refuses_before_paths_or_parent_handoff() {
        let args = [
            "--upgrade-bootstrap",
            "--root",
            "invalid\0root",
            "--predecessor",
            "invalid\0old",
            "--candidate",
            "invalid\0new",
            "--wait-parent",
            "4294967295",
        ]
        .map(str::to_owned);
        if embercord_core::release_auth::Keyring::production().is_configured() {
            assert!(super::bootstrap_upgrade_action::production_availability().is_ok());
            assert!(!super::parse_args(&args).unwrap().quiet);
            return;
        }
        let expected = super::bootstrap_upgrade_action::production_availability()
            .unwrap_err()
            .to_string();
        assert!(expected.contains("signing trust"));
        assert_eq!(super::run_with_args(&args).unwrap_err(), expected);
        assert!(!super::parse_args(&args).unwrap().quiet); // Headless does not depend on --quiet.
    }

    #[test]
    fn online_action_is_explicit_gated_and_preserved_on_relaunch() {
        let parsed = parse(&[
            "--install-online",
            "--phoenix",
            "C:\\Phoenix Space\\Discord.exe",
            "--wait-parent",
            "7",
        ])
        .unwrap();
        assert_eq!(parsed.action.as_deref(), Some("--install-online"));
        let args = super::relaunch_args("--install-online", &parsed, 42);
        let args = args
            .iter()
            .map(|arg| arg.to_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let relaunched = super::parse_args(&args).unwrap();
        assert_eq!(relaunched.phoenix, parsed.phoenix);
        assert_eq!(relaunched.wait_parent, Some(42));
        assert!(parse(&["--install", "--phoenix", "Discord.exe"]).is_err());
        assert!(parse(&["--install-online", "--phoenix"]).is_err());
        assert!(parse(&["--install-online", "--quiet"]).is_err());
        let recovery = parse(&[
            "--recover-bootstrap",
            "--phoenix",
            "C:\\Phoenix Space\\Discord.exe",
        ])
        .unwrap();
        let recovery_args = super::relaunch_args("--recover-bootstrap", &recovery, 42);
        let recovery_args = recovery_args
            .iter()
            .map(|arg| arg.to_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(
            super::parse_args(&recovery_args).unwrap().phoenix,
            recovery.phoenix
        );
        let configured = embercord_core::release_auth::Keyring::production().is_configured();
        if !configured {
            assert!(
                super::run_with_args(&recovery_args)
                    .unwrap_err()
                    .contains("signing trust")
            );
        }

        let runtime = parse(&[
            "--repair-runtime",
            "--phoenix",
            "C:\\Phoenix Space\\Discord.exe",
        ])
        .unwrap();
        let runtime_args = super::relaunch_args("--repair-runtime", &runtime, 42);
        let runtime_args = runtime_args
            .iter()
            .map(|arg| arg.to_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        let parsed_runtime = super::parse_args(&runtime_args).unwrap();
        assert_eq!(parsed_runtime.phoenix, runtime.phoenix);
        assert_eq!(parsed_runtime.wait_parent, Some(42));
        assert!(parse(&["--repair-runtime", "--quiet"]).is_err());
        if configured {
            assert!(super::configured_online_source().is_ok());
            assert!(super::configured_runtime_repair_keys().is_ok());
            return;
        }
        assert!(
            super::run_with_args(&runtime_args)
                .unwrap_err()
                .contains("signing trust")
        );
        let error = super::configured_online_source()
            .err()
            .expect("production remains unconfigured");
        assert!(error.contains("publisher-configured"));
        assert_eq!(super::run_with_args(&args).unwrap_err(), error);
    }

    #[test]
    fn versioned_uninstall_never_falls_back_without_matching_trust() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let parent = std::env::temp_dir().join(format!(
            "embercord-setup-removal-{}-{nonce}",
            std::process::id()
        ));
        let root = parent.join("Embercord");
        std::fs::create_dir_all(&root).unwrap();
        let sentinels = [
            ("active-release.json", "partial versioned state"),
            ("install.json", "mixed legacy state"),
            ("embercord.dll", "program sentinel"),
        ];
        for (name, bytes) in sentinels {
            std::fs::write(root.join(name), bytes).unwrap();
        }
        let error = match super::uninstall_program_files(
            &root,
            &embercord_core::release_auth::Keyring::unconfigured(),
        ) {
            Err(error) => error,
            Ok(_) => panic!("unconfigured trust must refuse versioned removal"),
        };
        assert!(error.contains("matching installer"));
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), sentinels.len());
        for (name, bytes) in sentinels {
            assert_eq!(std::fs::read(root.join(name)).unwrap(), bytes.as_bytes());
            std::fs::remove_file(root.join(name)).unwrap();
        }
        std::fs::remove_dir(root).unwrap();
        std::fs::remove_dir(parent).unwrap();
    }

    #[test]
    fn versioned_repair_routes_only_strict_bootstrap_ownership() {
        use embercord_core::bootstrap_install::{self, BootstrapPayload};
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let parent = std::env::temp_dir().join(format!(
            "embercord-setup-repair-{}-{nonce}",
            std::process::id()
        ));
        let partial = parent.join("partial").join("Embercord");
        std::fs::create_dir_all(&partial).unwrap();
        let payload = BootstrapPayload {
            launcher: b"launcher",
            setup: b"setup",
            license: b"license",
            notices: b"notices",
            gate_license: b"gate license",
            corresponding_source: b"source",
        };
        let sentinels = [
            ("active-release.json", b"partial state".as_slice()),
            ("install.json", b"mixed legacy state".as_slice()),
            ("embercord.dll", b"adjacent runtime sentinel".as_slice()),
        ];
        for (name, bytes) in sentinels {
            std::fs::write(partial.join(name), bytes).unwrap();
        }
        assert!(super::install_program_files(&partial, false, &payload).is_err());
        assert!(super::install_program_files(&partial, true, &payload).is_err());
        assert!(super::check_program_files(&partial).is_err());
        assert_eq!(
            std::fs::read_dir(&partial).unwrap().count(),
            sentinels.len()
        );
        for (name, bytes) in sentinels {
            assert_eq!(std::fs::read(partial.join(name)).unwrap(), bytes);
        }
        // Missing ownership alone still refuses repair without creating the writer scaffold.
        std::fs::remove_file(partial.join("install.json")).unwrap();
        assert!(super::install_program_files(&partial, true, &payload).is_err());
        assert!(!partial.join(".release-writer.lock").exists());
        assert!(!partial.join("bootstrap-install.json").exists());

        let owned = parent.join("different-version").join("Embercord");
        bootstrap_install::install_bootstrap(&owned, &payload, "fixture").unwrap();
        let retained = [
            ("active-release.json", b"retained runtime state".as_slice()),
            ("update-journal.json", b"retained pending state".as_slice()),
            ("embercord.dll", b"unowned adjacent runtime".as_slice()),
            ("catalog.json", b"unowned adjacent catalog".as_slice()),
            ("private-fixture.json", b"private fixture".as_slice()),
        ];
        for (name, bytes) in retained {
            std::fs::write(owned.join(name), bytes).unwrap();
        }
        std::fs::write(owned.join("Embercord.exe"), b"damaged").unwrap();
        // An opaque/different receipt version cannot be replaced by this Setup, even when its
        // writer scaffold is absent. Refusal preserves the receipt and all existing file bytes.
        std::fs::remove_file(owned.join(".release-writer.lock")).unwrap();
        std::fs::remove_dir(owned.join("releases")).unwrap();
        let receipt = std::fs::read(owned.join("bootstrap-install.json")).unwrap();
        assert!(super::install_program_files(&owned, true, &payload).is_err());
        assert_eq!(
            std::fs::read(owned.join("bootstrap-install.json")).unwrap(),
            receipt
        );
        assert_eq!(
            std::fs::read(owned.join("Embercord.exe")).unwrap(),
            b"damaged"
        );
        assert!(!owned.join(".release-writer.lock").exists());
        assert!(!owned.join("releases").exists());
        for (name, bytes) in retained {
            assert_eq!(std::fs::read(owned.join(name)).unwrap(), bytes);
        }
        let support = embercord_core::bootstrap_support::VERSION;
        let version = format!("{}.{}.{}", support.major, support.minor, support.patch);
        assert!(bootstrap_install::install_bootstrap(&owned, &payload, &version).is_err());
        assert_eq!(
            std::fs::read(owned.join("bootstrap-install.json")).unwrap(),
            receipt
        );
        assert!(!owned.join(".release-writer.lock").exists());
        // A matching-version repair has its own receipt. Do not upgrade the mismatched
        // fixture just to reach the success branch: neither Setup nor the core permits it.
        let owned = parent.join("matching-version").join("Embercord");
        bootstrap_install::install_bootstrap(&owned, &payload, &version).unwrap();
        for (name, bytes) in retained {
            std::fs::write(owned.join(name), bytes).unwrap();
        }
        std::fs::write(owned.join("Embercord.exe"), b"damaged").unwrap();
        assert_eq!(
            super::install_program_files(&owned, true, &payload).unwrap(),
            super::InstalledFiles::Bootstrap
        );
        assert!(
            bootstrap_install::verify_bootstrap(&owned)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            std::fs::read(owned.join("Embercord.exe")).unwrap(),
            payload.launcher
        );
        for (name, bytes) in retained {
            assert_eq!(std::fs::read(owned.join(name)).unwrap(), bytes);
        }
        assert!(!owned.join("install.json").exists());
        // Removal owns this layout even when its marker is malformed; repair cannot bypass it.
        std::fs::write(
            owned.join(".versioned-uninstall.json"),
            b"interrupted removal",
        )
        .unwrap();
        std::fs::write(owned.join("Embercord.exe"), b"later edit").unwrap();
        assert!(super::install_program_files(&owned, true, &payload).is_err());
        assert!(super::install_program_files(&owned, false, &payload).is_err());
        let error = super::check_program_files(&owned).unwrap_err();
        assert_eq!(
            error.contains("release trust is not configured"),
            !embercord_core::release_auth::Keyring::production().is_configured()
        );
        assert_eq!(
            std::fs::read(owned.join("Embercord.exe")).unwrap(),
            b"later edit"
        );
        assert_eq!(
            std::fs::read(owned.join(".versioned-uninstall.json")).unwrap(),
            b"interrupted removal"
        );
        let cleanup_target = std::fs::canonicalize(&parent).unwrap();
        let cleanup_temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        assert_eq!(cleanup_target.parent(), Some(cleanup_temp.as_path()));
        assert_eq!(cleanup_target.file_name(), parent.file_name());
        std::fs::remove_dir_all(cleanup_target).unwrap();
    }
}

#[cfg(windows)]
fn installer_target(
    installation: &embercord_core::phoenix_installation::Installation,
) -> installer_ui::Target {
    use embercord_core::phoenix_installation::Distribution;
    let version = installation.version().unwrap_or("legacy").to_owned();
    installer_ui::Target {
        name: match installation.distribution() {
            Distribution::OfficialPhoenix => "Discord Phoenix".into(),
            Distribution::LegacyPhoenix => "Legacy Phoenix test installation".into(),
        },
        version,
        executable: installation.runtime_path().to_owned(),
        // Discovery proves selection, not native layout/ABI compatibility. No official build
        // is accepted yet; never enable a destructive action from a directory or DLL presence.
        compatibility: installer_ui::Compatibility::Unverified(
            "This Phoenix build needs a verified Embercord runtime before installation.".into(),
        ),
        embercord_state: "Runtime compatibility pending".into(),
    }
}

#[cfg(windows)]
fn installer_targets() -> Result<Vec<installer_ui::Target>, String> {
    let installation = embercord_core::phoenix_installation::resolve_default()
        .map_err(|error| error.to_string())?;
    let target = installer_target(&installation);
    // Drop discovery's read guards before the interactive window opens; Discord's updater
    // must not be blocked while a user considers their selection. Re-resolve on execution.
    Ok(vec![target])
}

#[cfg(windows)]
fn installer_state(root: &std::path::Path) -> Result<installer_ui::InstallState, String> {
    let versioned = install::has_versioned_layout(root).map_err(|error| error.to_string())?;
    let installed = versioned || root.join("install.json").is_file();
    Ok(installer_ui::InstallState {
        installed,
        versioned,
        installation_status: if installed {
            "Embercord files found; Phoenix compatibility pending."
        } else {
            "Embercord is not installed."
        }
        .into(),
    })
}

#[cfg(windows)]
fn installer_input(root: &std::path::Path) -> Result<installer_ui::Input, String> {
    let state = installer_state(root)?;
    let (targets, installation_status) = match installer_targets() {
        Ok(targets) => (targets, state.installation_status),
        Err(error) => (
            Vec::new(),
            format!("Phoenix discovery needs attention: {error}"),
        ),
    };
    let online = configured_online_source();
    let reload_root = root.to_owned();
    Ok(installer_ui::Input {
        experimental: experimental_build(),
        #[cfg(test)]
        preview: false,
        targets,
        installation_status,
        installed: state.installed,
        versioned: state.versioned,
        runtime_repair_readiness: configured_runtime_repair_keys().map(|_| ()),
        online_available: online.is_ok(),
        online_unavailable_reason: online.err().unwrap_or_default(),
        refresh: Some(Box::new(installer_targets)),
        resolve_manual: Some(Box::new(|path| {
            let installation = embercord_core::phoenix_installation::resolve_explicit(path)
                .map_err(|error| error.to_string())?;
            Ok(installer_target(&installation))
        })),
        reload: Some(Box::new(move || installer_state(&reload_root))),
    })
}

fn run() -> Result<RunOutcome, String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    run_with_args(&args)
}

fn run_with_args(args: &[String]) -> Result<RunOutcome, String> {
    if args.first().map(String::as_str) == Some("--apply-bootstrap") {
        // Headless in-app launcher update: explicit root, no discovery, UI or parent handoff.
        return run_apply_bootstrap_cli(&parse_apply_bootstrap(args)?);
    }
    let options = parse_args(args)?;
    if options.action.as_deref() == Some("--upgrade-bootstrap") {
        // This headless action has an explicit root and never enters default discovery or UI.
        return run_bootstrap_upgrade_cli(&options);
    }
    // An explicit unconfigured online request fails before resolving the root or host, reading
    // payloads, copying Setup, or creating any worker. It cannot reach embedded legacy install.
    if options.action.as_deref() == Some("--install-online") {
        configured_online_source()?;
    }
    if options.action.as_deref() == Some("--recover-bootstrap") {
        configured_recovery_keys()?;
    }
    if options.action.as_deref() == Some("--repair-runtime") {
        configured_runtime_repair_keys()?;
    }
    let root = install::default_root().map_err(|e| e.to_string())?;
    let action = if let Some(action) = options.action.as_deref() {
        action.to_owned()
    } else {
        #[cfg(windows)]
        {
            return run_interactive(root);
        }
        #[cfg(not(windows))]
        {
            return Err("Embercord Setup currently targets Windows x64.".into());
        }
    };
    if action == "--cancel" {
        return Ok(RunOutcome::Complete);
    }
    if action == "--install-online" {
        configured_online_source()?;
    }
    if action == "--repair-runtime" {
        configured_runtime_repair_keys()?;
    }
    #[cfg(windows)]
    {
        if let Some(pid) = options.wait_parent {
            ui::wait_for_parent(pid)?;
        }
        if matches!(
            action.as_str(),
            "--install"
                | "--install-online"
                | "--recover-bootstrap"
                | "--repair-runtime"
                | "--repair"
                | "--uninstall"
        ) && std::env::current_exe().map_err(|e| e.to_string())?
            == root.join("EmbercordSetup.exe")
        {
            let copy =
                std::env::temp_dir().join(format!("EmbercordSetup-{}.exe", std::process::id()));
            fs::copy(std::env::current_exe().map_err(|e| e.to_string())?, &copy)
                .map_err(|e| e.to_string())?;
            let mut child = std::process::Command::new(copy);
            child.args(relaunch_args(&action, &options, std::process::id()));
            child.spawn().map_err(|e| e.to_string())?;
            return Ok(RunOutcome::Complete);
        }
    }
    execute_action(
        &root,
        options,
        #[cfg(windows)]
        &mut setup_task::Native,
    )?;
    Ok(RunOutcome::Complete)
}

/// Explicit headless bootstrap-only route. The compiled authority gate must remain before path
/// normalization, parent waiting, current-executable inspection, relocation or bundle reading.
fn run_bootstrap_upgrade_cli(options: &Options) -> Result<RunOutcome, String> {
    #[cfg(windows)]
    {
        use std::{io::Write, sync::atomic::AtomicBool};
        bootstrap_upgrade_action::production_availability().map_err(|error| error.to_string())?;
        let paths = options
            .bootstrap_upgrade
            .as_ref()
            .ok_or("Bootstrap upgrade requires three explicit paths.")?;
        let absolute = |path: &std::path::Path| -> Result<PathBuf, String> {
            if path.is_absolute() {
                Ok(path.to_owned())
            } else {
                std::env::current_dir()
                    .map(|directory| directory.join(path))
                    .map_err(|_| {
                        "Could not resolve the explicit bootstrap upgrade paths.".to_owned()
                    })
            }
        };
        let root = absolute(&paths.root)?;
        let predecessor = absolute(&paths.predecessor)?;
        let candidate = absolute(&paths.candidate)?;
        // Reject UNC/device paths and unresolved parent components before any canonicalization
        // can inspect a supplied location. Core repeats its ownership/reparse checks on the root.
        for path in [&root, &predecessor, &candidate] {
            if !matches!(path.components().next(), Some(std::path::Component::Prefix(prefix))
                if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
                || path.components().any(|component| {
                    matches!(
                        component,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
            {
                return Err("Bootstrap upgrade requires normalized local drive paths.".into());
            }
        }
        if root.file_name().is_none_or(|name| name != "Embercord") {
            return Err(
                "Bootstrap upgrade requires an explicit Embercord installation directory.".into(),
            );
        }
        if let Some(pid) = options.wait_parent {
            ui::wait_for_parent(pid)?;
        }
        let current = std::env::current_exe()
            .map_err(|_| "Could not locate the running Setup image.".to_owned())?;
        let installed = root.join("EmbercordSetup.exe");
        // Canonical paths are used only for identity comparison. Keep the original root for the
        // core's path/reparse/ownership checks; never turn a supplied junction into an adopted root.
        let is_installed = current == installed
            || matches!((current.canonicalize(), installed.canonicalize()),
            (Ok(current),Ok(installed)) if current==installed);
        if is_installed {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "Setup relocation clock is unavailable.".to_owned())?
                .as_nanos();
            let directory = std::env::temp_dir().join(format!(
                "EmbercordSetupUpgrade-{}-{nonce}",
                std::process::id()
            ));
            // Exclusive directory/file creation never overwrites an earlier temporary executable.
            fs::create_dir(&directory)
                .map_err(|_| "Could not reserve a fresh temporary Setup directory.".to_owned())?;
            let copy = directory.join("EmbercordSetup.exe");
            let relocated = (|| {
                let mut source = fs::File::open(&current)?;
                let mut destination = fs::File::options()
                    .write(true)
                    .create_new(true)
                    .open(&copy)?;
                std::io::copy(&mut source, &mut destination)?;
                destination.flush()?;
                destination.sync_all()?;
                drop(destination);
                let mut child = std::process::Command::new(&copy);
                child.args(relaunch_args(
                    "--upgrade-bootstrap",
                    options,
                    std::process::id(),
                ));
                // This child repeats the headless command and waits for this installed image to
                // exit; it never opens the installer or starts Phoenix.
                use std::os::windows::process::CommandExt;
                child.creation_flags(0x08000000); // CREATE_NO_WINDOW
                child.spawn()?;
                Ok::<(), std::io::Error>(())
            })();
            if relocated.is_err() {
                // Remove only an empty directory reserved by this call. Never unlink a path
                // that could have been occupied by an unowned arrival after create_new refused.
                let _ = fs::remove_dir(&directory);
                return Err("Could not relocate Setup for the explicit bootstrap upgrade.".into());
            }
            return Ok(RunOutcome::Complete);
        }
        // CLI cancellation/exit never starts another operation. The durable core transaction
        // owns recovery if the process is interrupted once replacement has begun.
        let cancelled = AtomicBool::new(false);
        let outcome = bootstrap_upgrade_action::upgrade_from_directories(
            &root,
            &predecessor,
            &candidate,
            &bootstrap_upgrade_action::Options {
                max_payload_bytes: 1024 * 1024 * 1024,
                cancelled: &cancelled,
            },
        )
        .map_err(|error| error.to_string())?;
        if !options.quiet {
            println!(
                "{}",
                if outcome.resumed {
                    "The interrupted bootstrap upgrade completed."
                } else {
                    "Bootstrap program files upgraded."
                }
            );
        }
        Ok(RunOutcome::Complete)
    }
    #[cfg(not(windows))]
    {
        let _ = options;
        Err("Embercord bootstrap upgrade currently targets Windows x64.".into())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ApplyBootstrapPaths {
    root: PathBuf,
    envelope: PathBuf,
}

/// `--apply-bootstrap --root <Embercord> --envelope <file>`, each exactly once, nothing else.
fn parse_apply_bootstrap(args: &[String]) -> Result<ApplyBootstrapPaths, String> {
    let (mut root, mut envelope) = (None, None);
    let mut index = 1;
    while index < args.len() {
        let slot = match args[index].as_str() {
            "--root" => &mut root,
            "--envelope" => &mut envelope,
            _ => return Err("Options: --apply-bootstrap --root <Embercord> --envelope <bootstrap-bundle-envelope.json>".into()),
        };
        let value = args
            .get(index + 1)
            .filter(|value| !value.is_empty() && !value.starts_with('-'))
            .ok_or("--apply-bootstrap paths must be explicit.")?;
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err("--apply-bootstrap paths may be specified only once.".into());
        }
        index += 2;
    }
    Ok(ApplyBootstrapPaths {
        root: root.ok_or("--apply-bootstrap requires --root <Embercord>.")?,
        envelope: envelope.ok_or("--apply-bootstrap requires --envelope <file>.")?,
    })
}

/// Replace the receipt-owned launcher/Setup files with the members embedded in this Setup, as
/// authorized by the publisher's signed bootstrap envelope for the active release. Started by
/// the installed runtime from a verified temporary copy of the signed Setup. Exit code 0 means
/// applied or already current; any refusal leaves the installed files unchanged.
fn run_apply_bootstrap_cli(paths: &ApplyBootstrapPaths) -> Result<RunOutcome, String> {
    #[cfg(windows)]
    {
        use std::io::Read;
        // Compiled authority gates precede any path, file or installation inspection.
        let keys = embercord_core::release_auth::Keyring::production();
        if !keys.is_configured() {
            return Err("Launcher update is unavailable: this Setup has no configured production signing trust. No files were changed.".into());
        }
        if env!("CARGO_PKG_VERSION").ends_with("-dev") {
            return Err("Launcher update is unavailable in this pinned development build. No files were changed.".into());
        }
        for path in [&paths.root, &paths.envelope] {
            if !matches!(path.components().next(), Some(std::path::Component::Prefix(prefix))
                if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
                || path.components().any(|component| {
                    matches!(
                        component,
                        std::path::Component::ParentDir | std::path::Component::CurDir
                    )
                })
            {
                return Err(
                    "Launcher update requires normalized absolute local drive paths.".into(),
                );
            }
        }
        if paths
            .root
            .file_name()
            .is_none_or(|name| name != "Embercord")
        {
            return Err(
                "Launcher update requires an explicit Embercord installation directory.".into(),
            );
        }
        let current = std::env::current_exe()
            .map_err(|_| "Could not locate the running Setup image.".to_owned())?;
        let installed = paths.root.join("EmbercordSetup.exe");
        if current == installed
            || matches!((current.canonicalize(), installed.canonicalize()),
            (Ok(current), Ok(installed)) if current == installed)
            || current.parent().is_some_and(|parent| {
                parent == paths.root
                    || matches!((parent.canonicalize(), paths.root.canonicalize()),
                    (Ok(parent), Ok(root)) if parent == root)
            })
        {
            return Err("Launcher update must run from a temporary copy of the signed Setup. No files were changed.".into());
        }
        let limit = embercord_core::bootstrap_auth::MAX_ENVELOPE_BYTES as u64;
        let mut envelope = Vec::new();
        fs::File::open(&paths.envelope)
            .and_then(|file| file.take(limit + 1).read_to_end(&mut envelope))
            .map_err(|_| "Could not read the signed bootstrap envelope.".to_owned())?;
        if envelope.len() as u64 > limit {
            return Err("The signed bootstrap envelope is too large.".into());
        }
        // The running image is the Setup member; Windows keeps a mapped image from being written.
        let setup =
            fs::read(&current).map_err(|_| "Could not read the running Setup image.".to_owned())?;
        let outcome = embercord_core::bootstrap_install::apply_signed_bootstrap(
            &paths.root,
            &keys,
            &envelope,
            &bootstrap_payload(&setup),
            &embercord_core::bootstrap_support::compiled(),
        )
        .map_err(|error| format!("Launcher update refused or incomplete: {error}. The previous launcher files were kept."))?;
        println!(
            "{}",
            match outcome {
                embercord_core::bootstrap_install::SignedBootstrapOutcome::Applied =>
                    "Launcher and Setup updated.",
                embercord_core::bootstrap_install::SignedBootstrapOutcome::AlreadyCurrent =>
                    "Launcher and Setup are already current.",
            }
        );
        Ok(RunOutcome::Complete)
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        Err("Embercord launcher update currently targets Windows x64.".into())
    }
}

#[cfg(windows)]
fn run_interactive(root: PathBuf) -> Result<RunOutcome, String> {
    // The installed Setup image must be released before any reviewed action can repair/remove
    // it. Relocate before creating the first window, rather than replacing that window later.
    // This handoff is scoped to the child process; it changes no public CLI argument contract.
    const PARENT: &str = "EMBERCORD_SETUP_INTERACTIVE_PARENT";
    if let Some(parent) = std::env::var_os(PARENT) {
        let parent = parent
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
            .ok_or("The previous interactive Setup process ID is invalid.")?;
        ui::wait_for_parent(parent)?;
    }
    let current = std::env::current_exe().map_err(|error| error.to_string())?;
    if current == root.join("EmbercordSetup.exe") {
        let copy = std::env::temp_dir().join(format!("EmbercordSetup-{}.exe", std::process::id()));
        fs::copy(current, &copy).map_err(|error| error.to_string())?;
        std::process::Command::new(copy)
            .env(PARENT, std::process::id().to_string())
            .spawn()
            .map_err(|error| error.to_string())?;
        return Ok(RunOutcome::Complete);
    }
    let input = installer_input(&root)?;
    let outcome = installer_ui::run(
        input,
        Box::new(move |selection, interaction| {
            let options = Options {
                action: Some(selection.action.flag().into()),
                quiet: false,
                wait_parent: None,
                folder: selection.folder,
                phoenix: if matches!(
                    selection.action,
                    installer_ui::Action::InstallOnline | installer_ui::Action::RepairRuntime
                ) {
                    selection.phoenix
                } else {
                    None
                },
                bootstrap_upgrade: None,
            };
            execute_action(&root, options, interaction)
        }),
    )?;
    Ok(match outcome {
        installer_ui::Outcome::Failed => RunOutcome::FailedInWindow,
        installer_ui::Outcome::Closed | installer_ui::Outcome::Completed => RunOutcome::Complete,
    })
}

#[cfg(windows)]
fn replacement_review(installed: &packages::Manifest, candidate: &packages::Manifest) -> String {
    format!(
        "{}\n\nSetup will keep the previous package and its saved settings in plugin-recovery. \
         Compatible values carry over. Incompatible values reset to the new defaults. \
         The replacement starts disabled.\n\nReplace this plugin?",
        reviewed_versions(installed, candidate)
    )
}

#[cfg(windows)]
fn rollback_review(installed: &packages::Manifest, candidate: &packages::Manifest) -> String {
    format!(
        "{}\n\nReplace the installed plugin with this archived copy? \
         Keep compatible current settings or use the settings saved with this copy. \
         Incompatible values reset to defaults.\n\nSetup will save the installed package and \
         its current settings in plugin-recovery. The selected plugin starts disabled.",
        reviewed_versions(installed, candidate)
    )
}

#[cfg(windows)]
fn missing_package_review(candidate: &packages::Manifest) -> String {
    format!(
        "Plugin ID  {}\nArchived version  {}\n\nNo copy is installed. Restore this native plugin only if you trust its source. \
         Keep compatible current settings or use the settings saved with this copy. Incompatible values reset to defaults.\n\n\
         Setup keeps a copy of any current settings in plugin-recovery. The restored plugin starts disabled.",
        candidate.id,
        candidate.version.escape_default()
    )
}

#[cfg(windows)]
fn reviewed_versions(installed: &packages::Manifest, candidate: &packages::Manifest) -> String {
    // Only the validated, restricted ID is a trusted label. Keep arbitrary
    // version text on its own line, including in the NUL-terminated native dialog.
    let change = if installed.sha256.eq_ignore_ascii_case(&candidate.sha256) {
        "The manifest changed. The native code is identical."
    } else {
        "The native code changed. Only continue if you trust its source."
    };
    format!(
        "Plugin ID  {}\nInstalled version  {}\nSelected version  {}\n\n{change}",
        candidate.id,
        installed.version.escape_default(),
        candidate.version.escape_default()
    )
}

fn experimental_build() -> bool {
    embercord_core::bootstrap_support::compiled().channel
        == embercord_core::release_manifest::Channel::Experimental
}

/// GUI and CLI share action order, ownership routes and recovery authority.
fn execute_action(
    root: &std::path::Path,
    options: Options,
    #[cfg(windows)] interaction: &mut dyn setup_task::Interaction,
) -> Result<(), String> {
    let action = options
        .action
        .as_deref()
        .ok_or("No Setup action was selected.")?;
    #[cfg(windows)]
    interaction.phase("Checking the selected action and installation ownership.");
    #[cfg(windows)]
    interaction.check_cancelled()?;
    if experimental_build() {
        match action {
            "--install" => {
                return Err(
                    "Use Install Experimental or --install-online to verify the signed release."
                        .into(),
                );
            }
            "--repair" if !install::has_versioned_layout(root).map_err(|e| e.to_string())? => {
                return Err(
                    "Use the matching installer to repair a development installation.".into(),
                );
            }
            "--import-plugin" => {
                return Err("Custom plugins are unavailable on the Experimental channel.".into());
            }
            _ => {}
        }
    }
    match action {
        "--repair-runtime" => {
            #[cfg(windows)]
            repair_runtime(root, options.phoenix, interaction)?;
            #[cfg(not(windows))]
            return Err("Embercord client file repair currently targets Windows x64.".into());
        }
        "--recover-bootstrap" => {
            #[cfg(windows)]
            recover_bootstrap(root, options.phoenix, interaction)?;
            #[cfg(not(windows))]
            return Err("Embercord bootstrap recovery currently targets Windows x64.".into());
        }
        "--install-online" => {
            #[cfg(windows)]
            install_online(root, options.phoenix, interaction)?;
            #[cfg(not(windows))]
            return Err("Embercord online Setup currently targets Windows x64.".into());
        }
        "--install" | "--repair" => {
            let this = fs::read(std::env::current_exe().map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            let payload = embercord_core::bootstrap_install::BootstrapPayload {
                launcher: LAUNCHER,
                setup: &this,
                license: LICENSE,
                notices: NOTICES,
                gate_license: SUNBIRD_LICENSE,
                corresponding_source: SOURCE,
            };
            #[cfg(windows)]
            interaction.phase("Restoring and verifying Embercord program files. Waiting for file transactions to finish safely.");
            #[cfg(windows)]
            interaction.check_cancelled()?;
            let scope = install_program_files(root, action == "--repair", &payload)?;
            #[cfg(windows)]
            interaction.phase("Reconciling managed shortcuts and Windows Apps registration.");
            #[cfg(windows)]
            interaction.check_cancelled().map_err(|error| format!(
                "The program-file transaction completed. {error} Windows shortcut and Apps registration were not started. Use the matching installer's Repair action to finish registration."
            ))?;
            #[cfg(windows)]
            let shortcut_summary = ui::register_install(&root)?;
            if scope == InstalledFiles::Legacy
                && !install::verify(&root)
                    .map_err(|e| e.to_string())?
                    .is_empty()
            {
                return Err("Installation verification failed.".into());
            }
            #[cfg(windows)]
            if !options.quiet {
                let (title, summary) = match scope {
                    InstalledFiles::Legacy => (
                        "Embercord installed",
                        "Embercord is installed for your Windows account. This is a development build; plugin migration is in progress.",
                    ),
                    InstalledFiles::Bootstrap => (
                        "Launcher and Setup repaired",
                        "Embercord launcher, Setup and their bundled license/source files were repaired and verified. Runtime files still need a separate integrity check and were not repaired. Existing pending updates were preserved.",
                    ),
                };
                interaction.message(
                    title,
                    &format!(
                        "{summary} Shortcut reconciliation completed; original backups are private. Skipped locations and retained edits are summarized below.\n\n{shortcut_summary}"
                    ),
                    false,
                );
            }
        }
        "--uninstall" => {
            #[cfg(windows)]
            interaction.phase(
                "Removing owned program files. Waiting for file transactions to finish safely.",
            );
            #[cfg(windows)]
            interaction.check_cancelled()?;
            // Once removal starts, shortcut restoration and completion-ticket finalization
            // are its cleanup. Finish them even if cancellation arrives during removal.
            let removal = uninstall_program_files(
                &root,
                &embercord_core::release_auth::Keyring::production(),
            )?;
            #[cfg(windows)]
            interaction
                .phase("Restoring managed shortcuts and removing owned Windows Apps registration.");
            #[cfg(windows)]
            let shortcut_summary = ui::unregister(&root)?;
            if let Some(ticket) = removal.completion {
                embercord_core::release_store::finalize_settled_versioned_uninstall(ticket)
                    .map_err(|e| format!("Could not finish Embercord removal: {e}. Retry uninstall with the same installer."))?;
            }
            #[cfg(windows)]
            {
                let removal_summary = removal.summary;
                interaction.message(
                    "Embercord removed",
                    &format!(
                        "{removal_summary} Unchanged managed shortcuts were restored or removed; later edits are retained. Your settings and custom plugins are retained in the Embercord application data folder.\n\n{shortcut_summary}"
                    ),
                    false,
                );
            }
        }
        "--import-plugin" => {
            let folder = if let Some(folder) = options.folder {
                folder
            } else {
                #[cfg(windows)]
                {
                    let Some(path) = interaction.pick_plugin()? else {
                        return Ok(());
                    };
                    path
                }
                #[cfg(not(windows))]
                {
                    return Err("Provide the native plugin package folder.".into());
                }
            };
            let folder = if folder.is_absolute() {
                folder
            } else {
                std::env::current_dir()
                    .map_err(|e| e.to_string())?
                    .join(folder)
            };
            #[cfg(windows)]
            interaction.phase("Validating and importing the selected native plugin package.");
            #[cfg(windows)]
            interaction.check_cancelled()?;
            let data = embercord_core::data_directory().map_err(|e| e.to_string())?;
            let plan = packages::prepare_import(&folder, &data).map_err(|e| e.to_string())?;
            let recovery = plan.missing_package_recovery();
            #[cfg(not(windows))]
            if recovery.is_some() || plan.replacement().is_some() {
                return Err("Review package replacements in Embercord Setup on Windows.".into());
            }
            #[cfg(windows)]
            let restoring_missing = recovery.is_some();
            #[cfg(windows)]
            let use_saved = {
                use setup_task::PluginRollback;
                let choice = if let Some(candidate) = recovery {
                    interaction.confirm_plugin_rollback(&missing_package_review(candidate))
                } else if let Some((installed, candidate)) = plan.replacement() {
                    if plan.has_saved_settings() {
                        interaction.confirm_plugin_rollback(&rollback_review(installed, candidate))
                    } else if interaction
                        .confirm_plugin_replacement(&replacement_review(installed, candidate))
                    {
                        PluginRollback::KeepCurrent
                    } else {
                        PluginRollback::Cancel
                    }
                } else {
                    PluginRollback::KeepCurrent
                };
                if choice == PluginRollback::Cancel {
                    interaction.message(
                        "Import cancelled",
                        "Your plugins and settings were left unchanged.",
                        false,
                    );
                    return Ok(());
                }
                choice == PluginRollback::UseArchived
            };
            #[cfg(windows)]
            interaction.check_cancelled()?;
            #[cfg(windows)]
            let plan = if use_saved {
                plan.use_saved_settings().map_err(|e| e.to_string())?
            } else {
                plan
            };
            plan.commit().map_err(|e| e.to_string())?;
            #[cfg(windows)]
            interaction.message(
                "Native plugin imported",
                if restoring_missing && use_saved {
                    "Setup restored the archived plugin and its saved settings. The plugin is disabled. Your archive is unchanged."
                } else if use_saved {
                    "Setup restored this plugin and its saved settings. The plugin is disabled. Your previous package and settings are in plugin-recovery."
                } else {
                    "The native package was validated and imported. It is disabled until enabled in Embercord."
                },
                false,
            );
        }
        "--check" => {
            check_program_files(&root)?;
        }
        _ => {
            return Err(
                "Options: --install [--quiet], --install-online [--phoenix <Discord.exe>], --recover-bootstrap [--phoenix <Discord.exe>], --repair-runtime [--phoenix <Discord.exe>], --repair [--quiet], --uninstall, --import-plugin <folder>, --check"
                    .into(),
            );
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum InstalledFiles {
    Legacy,
    Bootstrap,
}

/// One format route for both GUI and CLI. Bootstrap repair never installs the embedded runtime.
fn install_program_files(
    root: &std::path::Path,
    repair: bool,
    payload: &embercord_core::bootstrap_install::BootstrapPayload<'_>,
) -> Result<InstalledFiles, String> {
    if install::has_versioned_layout(root)
        .map_err(|e| format!("Could not inspect the Embercord installation: {e}."))?
    {
        if !repair {
            return Err("A versioned Embercord layout already exists. Choose Repair to restore only its launcher and Setup files. This installer cannot reinstall or repair its versioned runtime.".into());
        }
        let support = embercord_core::bootstrap_support::compiled();
        let version = format!(
            "{}.{}.{}",
            support.version.major, support.version.minor, support.version.patch
        );
        online::repair_existing_bootstrap(root, payload, &version).map_err(|e| format!(
            "Could not repair the launcher and Setup files: {e}. Existing bootstrap ownership and its exact version must match this installer. Use its matching installer; a different bootstrap version requires an explicit upgrade, and an interrupted uninstall must be resumed through Uninstall. The versioned runtime was not repaired."
        ))?;
        return Ok(InstalledFiles::Bootstrap);
    }
    let legacy = [
        ("Embercord.exe", payload.launcher),
        ("embercord.dll", RUNTIME),
        ("EmbercordSetup.exe", payload.setup),
        ("LICENSE", payload.license),
        ("THIRD_PARTY_NOTICES.md", payload.notices),
        ("catalog.json", CATALOG),
        ("SUNBIRD-LICENSE.txt", payload.gate_license),
        ("Embercord-source.zip", payload.corresponding_source),
    ];
    install::install(root, &legacy, env!("CARGO_PKG_VERSION")).map_err(|e| {
        format!(
            "Could not install Embercord: {e}. Close Phoenix before repairing an active runtime."
        )
    })?;
    Ok(InstalledFiles::Legacy)
}

fn check_program_files(root: &std::path::Path) -> Result<(), String> {
    if install::has_versioned_layout(root)
        .map_err(|e| format!("Could not inspect the Embercord installation: {e}."))?
    {
        let keys = embercord_core::release_auth::Keyring::production();
        if !keys.is_configured() {
            return Err("This installer cannot verify the versioned installation because release trust is not configured. Use its matching installer. No verification writes were attempted.".into());
        }
        let installation = resolve_phoenix_target(None)?;
        let phoenix = installation.runtime_path();
        let _verified = embercord_core::runtime_selection::verify_installed(
            root,
            &phoenix,
            &keys,
            &embercord_core::bootstrap_support::compiled(),
        ).map_err(|error| format!("Could not verify Embercord: {error}. No files were changed; use Repair or the matching installer for recovery."))?;
        return Ok(());
    }
    let damaged = install::verify(root).map_err(|e| e.to_string())?;
    if damaged.is_empty() {
        Ok(())
    } else {
        Err(format!("Files need repair: {}", damaged.join(", ")))
    }
}

/// Both GUI and CLI use the same format route. A newer-store error never permits legacy fallback.
struct RemovedFiles {
    summary: String,
    completion: Option<embercord_core::release_store::SettledUninstallCompletion>,
}
fn uninstall_program_files(
    root: &std::path::Path,
    keys: &embercord_core::release_auth::Keyring,
) -> Result<RemovedFiles, String> {
    if !install::has_versioned_layout(root)
        .map_err(|e| format!("Could not inspect the Embercord installation: {e}."))?
    {
        install::uninstall(root).map_err(|e| format!(
            "Could not uninstall Embercord: {e}. Close Phoenix before removing its active runtime."
        ))?;
        return Ok(RemovedFiles {
            summary: "Removed Embercord program files.".into(),
            completion: None,
        });
    }
    if !keys.is_configured() {
        return Err("This installer cannot verify the versioned installation. Use its matching installer. No removal was attempted.".into());
    }
    use embercord_core::release_store::{self, Error, SettledUninstallLimits};
    let mut report = release_store::uninstall_settled_versioned(root, keys, &SettledUninstallLimits {
        max_entries: 128,
        max_verified_bytes: 1024 * 1024 * 1024,
    }).map_err(|e| match e {
        Error::RecoveryRequired => "The installation needs update recovery before removal. Repair or finish the pending update, then retry uninstall.".into(),
        other => format!("Could not finish removing Embercord: {other}. Close Phoenix and retry with the same installer to resume removal."),
    })?;
    let retained =
        report.retained_entries + report.retained_releases.len() + report.retained_bootstrap.len();
    let completion = report.take_completion().ok_or_else(|| {
        "Embercord removal was not finalized. Retry uninstall with the same installer.".to_owned()
    })?;
    let summary = if retained == 0 {
        "Removed verified Embercord program files.".into()
    } else {
        format!(
            "Removed verified Embercord program files. Kept {retained} changed or unrecognized items in the program folder."
        )
    };
    Ok(RemovedFiles {
        summary,
        completion: Some(completion),
    })
}

#[cfg(windows)]
mod ui {
    use std::{
        mem::size_of,
        path::{Path, PathBuf},
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::{
            Registry::{
                HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
                RegCreateKeyExW, RegSetValueExW,
            },
            Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
        },
        UI::{
            Controls::Dialogs::{
                GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
            },
            WindowsAndMessaging::{MB_ICONERROR, MB_ICONINFORMATION, MessageBoxW},
        },
    };
    fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.as_ref().encode_wide().chain(Some(0)).collect()
    }
    pub fn message(title: &str, text: &str, error: bool) {
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                wide(text).as_ptr(),
                wide(title).as_ptr(),
                if error {
                    MB_ICONERROR
                } else {
                    MB_ICONINFORMATION
                },
            );
        }
    }

    pub fn confirm_plugin_replacement(text: &str) -> bool {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO,
        };
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                wide(text).as_ptr(),
                wide("Replace a native plugin?").as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
            ) == IDYES
        }
    }

    pub fn confirm_plugin_rollback(text: &str) -> crate::setup_task::PluginRollback {
        use crate::setup_task::PluginRollback;
        use windows_sys::Win32::UI::{
            Controls::{
                TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0, TD_WARNING_ICON,
                TDCBF_CANCEL_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION, TDF_USE_COMMAND_LINKS,
                TaskDialogIndirect,
            },
            WindowsAndMessaging::IDCANCEL,
        };
        const KEEP: i32 = 101;
        const RESTORE: i32 = 102;
        let title = wide("Embercord Setup");
        let heading = wide("Restore an archived plugin");
        let body = wide(text);
        let keep = wide("Keep current settings");
        let restore = wide("Use saved settings");
        let buttons = [
            TASKDIALOG_BUTTON {
                nButtonID: KEEP,
                pszButtonText: keep.as_ptr(),
            },
            TASKDIALOG_BUTTON {
                nButtonID: RESTORE,
                pszButtonText: restore.as_ptr(),
            },
        ];
        let config = TASKDIALOGCONFIG {
            cbSize: std::mem::size_of::<TASKDIALOGCONFIG>() as u32,
            dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_USE_COMMAND_LINKS,
            dwCommonButtons: TDCBF_CANCEL_BUTTON,
            pszWindowTitle: title.as_ptr(),
            Anonymous1: TASKDIALOGCONFIG_0 {
                pszMainIcon: TD_WARNING_ICON,
            },
            pszMainInstruction: heading.as_ptr(),
            pszContent: body.as_ptr(),
            cButtons: buttons.len() as u32,
            pButtons: buttons.as_ptr(),
            nDefaultButton: IDCANCEL,
            ..Default::default()
        };
        let mut choice = IDCANCEL;
        // All strings and button records live until the modal dialog returns.
        // A close, Escape, unknown answer or dialog failure cancels.
        let result =
            unsafe { TaskDialogIndirect(&config, &mut choice, ptr::null_mut(), ptr::null_mut()) };
        match (result, choice) {
            (0, RESTORE) => PluginRollback::UseArchived,
            (0, KEEP) => PluginRollback::KeepCurrent,
            _ => PluginRollback::Cancel,
        }
    }

    pub fn wait_for_parent(pid: u32) -> Result<(), String> {
        unsafe {
            let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
            if process.is_null() {
                return Ok(());
            }
            let result = WaitForSingleObject(process, 30000);
            CloseHandle(process);
            if result == WAIT_OBJECT_0 {
                Ok(())
            } else {
                Err("The previous setup process did not finish.".into())
            }
        }
    }

    pub fn register_install(root: &Path) -> Result<String, String> {
        let shortcut_summary = super::shortcuts::reconcile(root, super::LAUNCHER)?.text();
        unsafe {
            let mut key = ptr::null_mut();
            let result = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide(super::registration::PATH).as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                ptr::null(),
                &raw mut key,
                ptr::null_mut(),
            );
            if result != 0 {
                return Err(format!(
                    "Could not register Embercord in Windows Apps ({result})."
                ));
            }
            for (name, value) in super::registration::values(root, env!("CARGO_PKG_VERSION")) {
                let data = wide(value);
                let result = RegSetValueExW(
                    key,
                    wide(name).as_ptr(),
                    0,
                    REG_SZ,
                    data.as_ptr().cast(),
                    (data.len() * 2) as u32,
                );
                if result != 0 {
                    RegCloseKey(key);
                    return Err(format!(
                        "Could not write the Embercord app registration ({result})."
                    ));
                }
            }
            RegCloseKey(key);
        }
        Ok(shortcut_summary)
    }

    pub fn unregister(root: &Path) -> Result<String, String> {
        let mut summary = super::shortcuts::restore(root)?.text();
        if super::registration::remove_owned(root, env!("CARGO_PKG_VERSION"))?
            == super::registration::Removal::Retained
        {
            summary.push_str("\nRetained the Windows Apps registration because it was edited or contains unrecognized data.");
        }
        Ok(summary)
    }

    pub fn pick_plugin() -> Result<Option<PathBuf>, String> {
        let mut filename = vec![0u16; 32768];
        let filter = wide("Embercord plugin manifest\0plugin.json\0\0");
        let dialog = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            lpstrFilter: filter.as_ptr(),
            lpstrFile: filename.as_mut_ptr(),
            nMaxFile: filename.len() as u32,
            Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST,
            ..Default::default()
        };
        let mut dialog = dialog;
        if unsafe { GetOpenFileNameW(&raw mut dialog) } == 0 {
            return Ok(None);
        }
        use std::os::windows::ffi::OsStringExt;
        let end = filename
            .iter()
            .position(|c| *c == 0)
            .unwrap_or(filename.len());
        let path = PathBuf::from(std::ffi::OsString::from_wide(&filename[..end]));
        Ok(path.parent().map(Path::to_path_buf))
    }
}

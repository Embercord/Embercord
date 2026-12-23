//! Standalone Setup window. All writes use the shared action/transaction boundary.
//!
//! Discovery and compatibility are supplied by the shared resolver. Execution requires explicit
//! review. In particular, selecting a path is not a compatibility assertion.
use crate::setup_task::{
    self, DecisionAnswer, DecisionKind, DecisionPrompt, Event, Interaction, PluginRollback,
};
use eframe::egui::{self, Color32, RichText, Stroke, Vec2};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex},
};

#[path = "restart_discord.rs"]
mod restart_discord;
#[cfg(test)]
pub(crate) use restart_discord::check_signed_test_offer;
use restart_discord::{close_for_action, start_after_action};

const EMBER: Color32 = Color32::from_rgb(230, 154, 104);
const ON_ACCENT: Color32 = Color32::from_rgb(51, 33, 22);
// Leave room for window chrome and the taskbar on a 1280 × 720 display at 200%.
const MIN_WINDOW_SIZE: Vec2 = Vec2::new(600.0, 300.0);
const BRAND_IMAGE: &[u8] = include_bytes!("../assets/embercord-avatar.png");

/// Exact website tokens, kept in one place for both native themes.
#[derive(Clone, Copy)]
struct Palette {
    background: Color32,
    sidebar: Color32,
    card: Color32,
    hover: Color32,
    text: Color32,
    muted: Color32,
    accent_ink: Color32,
    soft: Color32,
    line: Color32,
}

impl Palette {
    fn new(dark: bool) -> Self {
        let rgb =
            |value: u32| Color32::from_rgb((value >> 16) as u8, (value >> 8) as u8, value as u8);
        let values = if dark {
            [
                0x282525, 0x211f20, 0x39312d, 0x41362f, 0xf0e5d7, 0xc6b4a3, 0xf2b58e, 0x4d3529,
                0x504238,
            ]
        } else {
            [
                0xfcf8f3, 0xf2ebe2, 0xefe4d7, 0xeadcca, 0x44352c, 0x79675a, 0xa64e1e, 0xf9dbc2,
                0xdfd0c1,
            ]
        };
        let [
            background,
            sidebar,
            card,
            hover,
            text,
            muted,
            accent_ink,
            soft,
            line,
        ] = values.map(rgb);
        Self {
            background,
            sidebar,
            card,
            hover,
            text,
            muted,
            accent_ink,
            soft,
            line,
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Page {
    Installation,
    Plugins,
    Diagnostics,
}

fn bold(text: impl Into<String>) -> RichText {
    RichText::new(text).family(egui::FontFamily::Name("Nunito Sans ExtraBold".into()))
}

fn review_content(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    id: &'static str,
    content: impl FnOnce(&mut egui::Ui),
) {
    // Scroll only the text. Leave space for the modal frame and the fixed
    // action row even when a long path or a recovery message wraps.
    let available = ctx.content_rect().size();
    ui.set_width((available.x - 64.0).clamp(1.0, 490.0));
    egui::ScrollArea::vertical()
        .id_salt(id)
        .max_height((available.y - 96.0).max(1.0))
        .auto_shrink([false, true])
        .show(ui, content);
}

fn configure_design(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "Nunito Sans Regular".into(),
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
            "../assets/NunitoSans-Latin-400.ttf"
        ))),
    );
    fonts.font_data.insert(
        "Nunito Sans ExtraBold".into(),
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
            "../assets/NunitoSans-Latin-800.ttf"
        ))),
    );
    let fallback = fonts
        .families
        .entry(egui::FontFamily::Proportional)
        .or_default();
    fallback.insert(0, "Nunito Sans Regular".into());
    let mut heading = vec!["Nunito Sans ExtraBold".into()];
    heading.extend(fallback.iter().cloned());
    fonts.families.insert(
        egui::FontFamily::Name("Nunito Sans ExtraBold".into()),
        heading,
    );
    ctx.set_fonts(fonts);
    for theme in [egui::Theme::Light, egui::Theme::Dark] {
        let p = Palette::new(theme == egui::Theme::Dark);
        ctx.style_mut_of(theme, |style| {
            style.spacing.item_spacing = Vec2::new(12.0, 10.0);
            style.spacing.button_padding = Vec2::new(16.0, 11.0);
            style.spacing.interact_size.y = 36.0;
            style
                .text_styles
                .insert(egui::TextStyle::Body, egui::FontId::proportional(16.0));
            style.text_styles.insert(
                egui::TextStyle::Button,
                egui::FontId::new(15.0, egui::FontFamily::Name("Nunito Sans ExtraBold".into())),
            );
            style
                .text_styles
                .insert(egui::TextStyle::Small, egui::FontId::proportional(13.0));
            let v = &mut style.visuals;
            v.override_text_color = Some(p.text);
            v.weak_text_color = Some(p.muted);
            v.panel_fill = p.background;
            v.window_fill = p.background;
            v.window_stroke = Stroke::new(1.0, p.line);
            v.window_corner_radius = 16.into();
            v.faint_bg_color = p.card;
            v.extreme_bg_color = p.sidebar;
            v.text_edit_bg_color = Some(p.sidebar);
            v.hyperlink_color = p.accent_ink;
            v.selection.bg_fill = p.soft;
            v.selection.stroke = Stroke::new(1.5, p.accent_ink);
            for widget in [
                &mut v.widgets.noninteractive,
                &mut v.widgets.inactive,
                &mut v.widgets.hovered,
                &mut v.widgets.active,
                &mut v.widgets.open,
            ] {
                widget.bg_fill = p.card;
                widget.weak_bg_fill = p.card;
                widget.bg_stroke = Stroke::new(1.0, p.line);
                widget.fg_stroke = Stroke::new(1.0, p.text);
                widget.corner_radius = 10.into();
            }
            v.widgets.noninteractive.bg_fill = p.background;
            v.widgets.noninteractive.weak_bg_fill = p.background;
            v.widgets.hovered.bg_fill = p.hover;
            v.widgets.hovered.weak_bg_fill = p.hover;
            v.widgets.hovered.bg_stroke = Stroke::new(1.5, EMBER);
            v.widgets.active.bg_fill = p.soft;
            v.widgets.active.weak_bg_fill = p.soft;
            v.widgets.active.bg_stroke = Stroke::new(2.0, EMBER);
            v.widgets.open.bg_fill = p.soft;
            v.widgets.open.weak_bg_fill = p.soft;
        });
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Compatibility {
    Supported,
    Unverified(String),
    Incompatible(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub version: String,
    pub executable: PathBuf,
    pub compatibility: Compatibility,
    /// State reported by ownership/integrity inspection, never inferred from DLL presence.
    pub embercord_state: String,
}

pub type Refresh = Box<dyn Fn() -> Result<Vec<Target>, String>>;
pub type ResolveManual = Box<dyn Fn(&Path) -> Result<Target, String>>;
/// Re-reads what is installed after an action, so the main screen matches the files on disk.
pub type Reload = Box<dyn Fn() -> Result<InstallState, String>>;

/// The installation facts the main screen derives its actions from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallState {
    pub installed: bool,
    pub versioned: bool,
    pub installation_status: String,
}

pub struct Input {
    #[cfg(test)]
    pub preview: bool,
    /// Public Experimental Setup only installs and repairs versioned releases.
    pub experimental: bool,
    pub targets: Vec<Target>,
    pub installation_status: String,
    pub installed: bool,
    pub versioned: bool,
    /// Build and signing-trust readiness. The repair worker still verifies the selected release.
    pub runtime_repair_readiness: Result<(), String>,
    /// Trusted source/signing trust and stable Setup identity, supplied by production_availability.
    /// Candidate compatibility is checked by the backend, independently of the bundled runtime.
    pub online_available: bool,
    pub online_unavailable_reason: String,
    pub refresh: Option<Refresh>,
    pub resolve_manual: Option<ResolveManual>,
    pub reload: Option<Reload>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Install,
    Repair,
    RepairRuntime,
    /// One Repair button: launcher and Setup first, then client files when possible.
    RepairAll,
    Uninstall,
    ImportPlugin,
    InstallOnline,
}

/// What Setup starts after an action that closed a running Discord.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relaunch {
    Embercord,
    Discord,
}

impl Action {
    pub fn flag(self) -> &'static str {
        match self {
            Self::Install => "--install",
            // The first of its steps; see Action::steps.
            Self::Repair | Self::RepairAll => "--repair",
            Self::RepairRuntime => "--repair-runtime",
            Self::Uninstall => "--uninstall",
            Self::ImportPlugin => "--import-plugin",
            Self::InstallOnline => "--install-online",
        }
    }

    /// Backend steps in order. `client_files` adds the client file repair to RepairAll.
    pub fn steps(self, client_files: bool) -> Vec<Action> {
        match self {
            Self::RepairAll if client_files => vec![Self::Repair, Self::RepairRuntime],
            Self::RepairAll => vec![Self::Repair],
            action => vec![action],
        }
    }

    /// Actions that replace or remove files Discord uses close it first and start it again
    /// afterwards. Online install stages while Discord runs and restarts it after the stage.
    pub fn relaunch(self) -> Option<Relaunch> {
        match self {
            Self::Install | Self::Repair | Self::RepairRuntime | Self::RepairAll => {
                Some(Relaunch::Embercord)
            }
            Self::Uninstall => Some(Relaunch::Discord),
            Self::ImportPlugin | Self::InstallOnline => None,
        }
    }

    fn repair_button_label(versioned: bool) -> &'static str {
        if versioned {
            "Repair launcher/Setup"
        } else {
            "Repair / Reinstall"
        }
    }

    fn title(self, versioned: bool) -> &'static str {
        match self {
            Self::Install => "Install Embercord",
            Self::Repair if versioned => "Repair launcher and Setup",
            Self::Repair => "Repair / reinstall Embercord",
            Self::RepairRuntime => "Repair client files",
            Self::RepairAll => "Repair Embercord",
            Self::Uninstall => "Uninstall Embercord",
            Self::ImportPlugin => "Import a custom plugin",
            Self::InstallOnline => "Install the current release",
        }
    }

    fn description(self, versioned: bool) -> &'static str {
        match self {
            Self::Install => {
                "Install this installer's bundled Embercord files for your Windows account. Your Phoenix selection must pass compatibility checks before installation can proceed."
            }
            Self::Repair if versioned => {
                "Restore the launcher, Setup and supported Discord shortcuts. Choose Repair client files for the installed runtime. Your settings stay intact."
            }
            Self::Repair => {
                "Restore Embercord program files from this installer. Keep your settings and custom plugins."
            }
            Self::RepairRuntime => {
                "Verify and restore the installed release's client files for the selected Phoenix executable. Close Phoenix before continuing. Keep settings and custom plugins."
            }
            Self::RepairAll => {
                "Restore the launcher, Setup and client files. Your settings stay intact."
            }
            Self::Uninstall => {
                "Remove owned Embercord program files and restore managed launch routes where ownership is intact. Keep your settings, custom plugins and later shortcut edits."
            }
            Self::ImportPlugin => {
                "Choose an Embercord native plugin package in the next step. Setup validates the package before importing it. TypeScript plugins require a Rust port."
            }
            Self::InstallOnline => {
                "Prepare a signed release for your Discord version. Setup updates supported Discord shortcuts and adds Embercord to Start. You choose when to restart Discord."
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Selection {
    pub action: Action,
    pub phoenix: Option<PathBuf>,
    pub folder: Option<PathBuf>,
}

/// Runs one backend step. RepairAll calls it once per step, in order.
pub type Execute = Box<dyn Fn(Selection, &mut dyn Interaction) -> Result<(), String> + Send>;
/// The window keeps its executor between actions: each worker borrows it for one task.
type SharedExecute = Arc<Mutex<Execute>>;

fn shared(execute: Execute) -> Option<SharedExecute> {
    Some(Arc::new(Mutex::new(execute)))
}

#[derive(Clone, Copy, Default)]
pub enum Outcome {
    #[default]
    Closed,
    Completed,
    Failed,
}

#[derive(Default)]
struct Report {
    outcome: Outcome,
    failure: Option<String>,
}

/// One window owns review, execution, cancellation, recovery decisions and the final result.
pub fn run(input: Input, execute: Execute) -> Result<Outcome, String> {
    let result = Rc::new(RefCell::new(Report::default()));
    let output = Rc::clone(&result);
    let size = if input.experimental {
        [940.0, 700.0]
    } else {
        [1040.0, 800.0]
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Embercord Installer")
            .with_inner_size(size)
            .with_min_inner_size(MIN_WINDOW_SIZE)
            .with_icon(
                eframe::icon_data::from_png_bytes(BRAND_IMAGE)
                    .map_err(|error| format!("Could not decode the Embercord artwork: {error}"))?,
            ),
        renderer: eframe::Renderer::Glow,
        centered: true,
        persist_window: false,
        run_and_return: true,
        ..Default::default()
    };
    #[cfg(test)]
    let options = {
        let mut options = options;
        if input.preview || std::env::var_os("EMBERCORD_SETUP_SNAPSHOT").is_some() {
            // libtest runs this explicit ignored fixture on its test thread. Production Setup
            // still creates its event loop on the process main thread with normal defaults.
            options.event_loop_builder = Some(Box::new(|builder| {
                use winit::platform::windows::EventLoopBuilderExtWindows;
                builder.with_any_thread(true);
            }));
        }
        options
    };
    let window = eframe::run_native(
        "Embercord Installer",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_theme(egui::ThemePreference::System);
            configure_design(&cc.egui_ctx);
            let artwork = eframe::icon_data::from_png_bytes(BRAND_IMAGE)?;
            let artwork = cc.egui_ctx.load_texture(
                "embercord-website-artwork",
                egui::ColorImage::from_rgba_unmultiplied(
                    [artwork.width as usize, artwork.height as usize],
                    &artwork.rgba,
                ),
                egui::TextureOptions::LINEAR,
            );
            let notice = if input.experimental {
                String::new()
            } else {
                "Ready. Select an installation and review an action to continue.".into()
            };
            // Test-only: the main screen as it looks right after a finished online install.
            #[cfg(test)]
            let execution = (std::env::var("EMBERCORD_SETUP_SNAPSHOT_STATE").as_deref()
                == Ok("after-install"))
            .then(|| Execution {
                action: Action::InstallOnline,
                owner: None,
                phase: String::new(),
                cancelling: false,
                decision: None,
                decision_focus: false,
                messages: vec![setup_task::Message {
                    title: "Embercord installed".into(),
                    text: "If Discord is open, Setup restarts it with Embercord now. Otherwise Embercord starts the next time you open Discord.\n\nStart menu and Discord shortcuts now open Embercord.".into(),
                    error: false,
                }],
                result: Some(Ok(())),
            });
            #[cfg(not(test))]
            let execution = None;
            #[cfg(test)]
            let restart = if execution.is_some() {
                Restart::Done(Ok(()))
            } else {
                Restart::Idle
            };
            #[cfg(not(test))]
            let restart = Restart::Idle;
            Ok(Box::new(Installer {
                selected: (!input.targets.is_empty()).then_some(0),
                input,
                output,
                execute: shared(execute),
                execution,
                restart,
                restart_target: None,
                close_after_restart: false,
                pending: None,
                error: None,
                manual: String::new(),
                manual_visible: false,
                theme: egui::ThemePreference::System,
                initial_focus: true,
                review_focus: false,
                notice,
                page: Page::Installation,
                artwork,
            }))
        }),
    );
    let report = result.borrow();
    if let Err(error) = window {
        // Installer::drop cancels and joins even when the window/backend fails unexpectedly.
        let detail = report.failure.as_deref().unwrap_or(
            "The operation may have completed. Keep the installation state and check with its matching installer.",
        );
        return Err(format!(
            "Could not keep the Embercord installer open: {error}. Any started task was cancelled and joined. {detail}"
        ));
    }
    Ok(report.outcome)
}

struct Execution {
    action: Action,
    owner: Option<setup_task::Owner>,
    phase: String,
    cancelling: bool,
    decision: Option<DecisionPrompt>,
    decision_focus: bool,
    messages: Vec<setup_task::Message>,
    result: Option<Result<(), String>>,
}

enum Restart {
    Idle,
    Staged(restart_discord::Staged),
    Checking(restart_discord::Job<Option<restart_discord::Offer>>),
    Offered(restart_discord::Offer),
    Restarting(restart_discord::Job<()>),
    Done(Result<(), String>),
}

struct Review {
    action: Action,
    target: Option<Target>,
}

struct Installer {
    input: Input,
    selected: Option<usize>,
    output: Rc<RefCell<Report>>,
    execute: Option<SharedExecute>,
    execution: Option<Execution>,
    restart: Restart,
    restart_target: Option<PathBuf>,
    /// The title-bar X was used while Discord restarts: close once the restart has resolved.
    close_after_restart: bool,
    pending: Option<Review>,
    error: Option<String>,
    manual: String,
    manual_visible: bool,
    theme: egui::ThemePreference,
    initial_focus: bool,
    review_focus: bool,
    notice: String,
    page: Page,
    artwork: egui::TextureHandle,
}

impl Installer {
    fn no_io_preview(&self) -> bool {
        #[cfg(test)]
        {
            self.input.preview
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    fn action_title(&self, action: Action) -> &'static str {
        if self.no_io_preview() {
            "No-I/O progress preview"
        } else if self.input.experimental && action == Action::InstallOnline {
            if self.input.versioned {
                "Check for an Experimental update"
            } else {
                "Install Embercord Experimental"
            }
        } else {
            action.title(self.input.versioned)
        }
    }

    fn running(&self) -> bool {
        self.execution
            .as_ref()
            .and_then(|execution| execution.owner.as_ref())
            .is_some_and(setup_task::Owner::is_running)
    }

    /// A task is in progress: its card replaces the main screen until the result arrives.
    /// A finished task's result stays visible above the main screen instead.
    fn busy(&self) -> bool {
        self.execution
            .as_ref()
            .is_some_and(|execution| execution.result.is_none())
    }

    /// The automatic Discord restart after a task has not resolved yet.
    fn restart_active(&self) -> bool {
        matches!(
            self.restart,
            Restart::Staged(_) | Restart::Checking(_) | Restart::Offered(_) | Restart::Restarting(_)
        )
    }

    /// After a task finishes, read the installation again so Install becomes Update and
    /// Repair / Uninstall match what is on disk now.
    fn reload_after_task(&mut self) {
        let mut problems = Vec::new();
        if let Some(reload) = &self.input.reload {
            match reload() {
                Ok(state) => {
                    self.input.installed = state.installed;
                    self.input.versioned = state.versioned;
                    self.input.installation_status = state.installation_status;
                }
                Err(error) => problems.push(error),
            }
        }
        let previous = self.target().map(|target| target.executable.clone());
        if let Some(refresh) = &self.input.refresh {
            match refresh() {
                Ok(targets) => {
                    self.selected = previous.as_ref().and_then(|path| {
                        targets.iter().position(|target| &target.executable == path)
                    });
                    self.input.targets = targets;
                }
                Err(error) => {
                    self.selected = None;
                    problems.push(error);
                }
            }
        }
        self.error = (!problems.is_empty()).then(|| problems.join(" "));
    }

    fn start(&mut self, action: Action, ctx: &egui::Context) {
        if !self.review_current(action) {
            self.pending = None;
            self.error = Some("The reviewed installation is no longer available for this action. Select and inspect the target again before continuing.".into());
            return;
        }
        // Selection is UI work, before the one action worker is created. The GUI adapter will
        // refuse a missing import path rather than opening a dialog from that worker.
        let folder = if action == Action::ImportPlugin {
            match crate::ui::pick_plugin() {
                Ok(Some(folder)) => Some(folder),
                Ok(None) => {
                    self.pending = None;
                    self.notice = "Plugin selection cancelled. No package was imported.".into();
                    return;
                }
                Err(error) => {
                    self.pending = None;
                    self.error = Some(error);
                    return;
                }
            }
        } else {
            None
        };
        let Some(execute) = self.execute.clone() else {
            return;
        };
        let selection = Selection {
            action,
            phoenix: self
                .pending
                .take()
                .and_then(|review| review.target)
                .map(|target| target.executable),
            folder,
        };
        if self.input.experimental && self.input.online_available && action == Action::InstallOnline
        {
            self.restart_target = selection.phoenix.clone();
        }
        // Tests and the no-I/O preview never look for, close or start a real Discord.
        let discord = (!cfg!(test) && !self.no_io_preview())
            .then(|| action.relaunch())
            .flatten()
            .map(|relaunch| {
                (
                    relaunch,
                    self.target().map(|target| target.executable.clone()),
                )
            });
        let repaint = ctx.clone();
        let owner = setup_task::Owner::start(
            Box::new(move |interaction| {
                // Only one task runs at a time; a poisoned lock still holds a usable executor.
                let execute = execute.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                run_steps(selection, discord, &execute, interaction)
            }),
            move || repaint.request_repaint(),
        );
        let (owner, result) = match owner {
            Ok(owner) => (Some(owner), None),
            Err(error) => {
                let mut report = self.output.borrow_mut();
                report.outcome = Outcome::Failed;
                report.failure = Some(error.clone());
                (None, Some(Err(error)))
            }
        };
        self.execution = Some(Execution {
            action,
            owner,
            phase: "Starting the reviewed action.".into(),
            cancelling: false,
            decision: None,
            decision_focus: false,
            messages: Vec::new(),
            result,
        });
        self.pending = None;
        self.error = None;
    }

    fn task_events(&mut self, events: Vec<Event>) {
        let Some(execution) = &mut self.execution else {
            return;
        };
        for event in events {
            match event {
                Event::Phase(phase) => execution.phase = phase,
                Event::Decision(prompt) if !execution.cancelling => {
                    execution.decision = Some(prompt);
                    execution.decision_focus = true;
                }
                Event::Decision(_) => {}
                Event::Message(message) => execution.messages.push(message),
                Event::StagedRelease(release, generation) => {
                    if let Some(phoenix) = self.restart_target.take() {
                        self.restart = Restart::Staged(restart_discord::Staged {
                            phoenix,
                            release,
                            generation,
                            #[cfg(test)]
                            fixture: None,
                        });
                    }
                }
                Event::Finished(result) => {
                    execution.decision = None;
                    let mut report = self.output.borrow_mut();
                    report.outcome = if result.is_err() {
                        Outcome::Failed
                    } else {
                        Outcome::Completed
                    };
                    report.failure = result.as_ref().err().cloned();
                    execution.result = Some(result);
                }
            }
        }
    }

    fn poll_task(&mut self) {
        let was_busy = self.busy();
        let events = self
            .execution
            .as_mut()
            .and_then(|execution| execution.owner.as_mut())
            .map(setup_task::Owner::drain)
            .unwrap_or_default();
        self.task_events(events);
        if was_busy && !self.busy() {
            if !self.no_io_preview() {
                self.reload_after_task();
            }
            if !self.input.experimental {
                self.notice = "Ready. Review the result above, or choose another action.".into();
            }
        }
    }

    fn restart_eligible(&self) -> bool {
        self.input.experimental
            && self.input.online_available
            && self.execution.as_ref().is_some_and(|execution| {
                execution.action == Action::InstallOnline
                    && !execution.cancelling
                    && matches!(execution.result, Some(Ok(())))
            })
    }

    fn poll_restart(&mut self, ctx: &egui::Context) {
        match &self.restart {
            // A staged release from a task that then failed or was cancelled is never restarted.
            Restart::Staged(_) if !self.busy() && !self.restart_eligible() => {
                self.restart = Restart::Idle;
            }
            Restart::Staged(_) if self.restart_eligible() => {
                if let Restart::Staged(staged) = std::mem::replace(&mut self.restart, Restart::Idle)
                {
                    self.restart = match restart_discord::Job::spawn(ctx, move || staged.check()) {
                        Ok(job) => Restart::Checking(job),
                        Err(error) => Restart::Done(Err(error)),
                    };
                }
            }
            Restart::Checking(job) => {
                if let Some(result) = job.poll() {
                    self.restart = match result {
                        Ok(Some(offer)) => Restart::Offered(offer),
                        Ok(None) => Restart::Idle,
                        Err(error) => Restart::Done(Err(error)),
                    };
                }
            }
            Restart::Offered(_) | Restart::Restarting(_) => {
                Self::advance_restart(&mut self.restart, ctx);
            }
            _ => {}
        }
    }

    /// Discord was open during the install: restart it right away, no extra click.
    fn advance_restart(restart: &mut Restart, ctx: &egui::Context) {
        match restart {
            Restart::Offered(_) => {
                if let Restart::Offered(offer) = std::mem::replace(restart, Restart::Idle) {
                    *restart = match restart_discord::Job::spawn(ctx, move || offer.restart()) {
                        Ok(job) => Restart::Restarting(job),
                        Err(error) => Restart::Done(Err(error)),
                    };
                }
            }
            Restart::Restarting(job) => {
                if let Some(result) = job.poll() {
                    *restart = Restart::Done(result);
                }
            }
            _ => {}
        }
    }

    fn restart_status(restart: &Restart, ui: &mut egui::Ui) {
        match restart {
            Restart::Offered(_) | Restart::Restarting(_) => {
                ui.label("Restarting Discord…");
            }
            Restart::Done(Ok(())) => {
                ui.colored_label(success(ui), "Discord restarted with Embercord.");
            }
            Restart::Done(Err(error)) => {
                ui.colored_label(warning(ui), error);
                ui.label(restart_discord::MANUAL);
            }
            _ => {}
        }
    }

    fn cancel_task(&mut self) {
        if let Some(execution) = &mut self.execution {
            if let Some(owner) = &execution.owner {
                owner.cancel();
            }
            execution.cancelling = true;
            execution.decision = None;
        }
    }

    fn close(&mut self, ctx: &egui::Context) {
        if matches!(self.restart, Restart::Offered(_) | Restart::Restarting(_)) {
            self.close_after_restart = true;
        } else if self.running() {
            self.cancel_task();
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn task(&mut self, ui: &mut egui::Ui) {
        if self.close_after_restart {
            ui.label(muted(ui, "Setup closes once Discord has restarted."));
        }
        let finished = !self.busy() && !self.restart_active();
        let Some(execution) = &self.execution else {
            Self::restart_status(&self.restart, ui);
            return;
        };
        let mut dismiss = false;
        card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            // A finished result is described by its callouts. The action title follows the
            // re-read installation (Install becomes Update), so it would misname what just ran.
            if execution.result.is_none() {
                ui.label(bold(self.action_title(execution.action)).size(24.0));
                ui.add_space(10.0);
            }
            match &execution.result {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(bold(if execution.cancelling {
                            "Cancelling safely"
                        } else {
                            match execution.decision.as_ref().map(|prompt| prompt.kind) {
                                Some(DecisionKind::BootstrapRetry) => "A recovery decision is needed",
                                Some(DecisionKind::PluginReplacement) => "A plugin replacement decision is needed",
                                Some(DecisionKind::PluginRollback) => "A plugin rollback decision is needed",
                                None => "Working",
                            }
                        }));
                    });
                    ui.add_space(8.0);
                    ui.label(&execution.phase);
                    if execution.cancelling {
                        ui.add_space(8.0);
                        ui.label("Waiting for the current operation to finish safely. Keep this window open; the final result will show any remaining recovery steps.");
                    } else {
                        ui.label(RichText::new("Closing this window cancels safely.").small().color(ui.visuals().weak_text_color()));
                    }
                }
                Some(Ok(())) => {
                    if execution.messages.is_empty() {
                        callout(ui, success(ui), "Done", "Setup finished.");
                    }
                }
                Some(Err(error)) => {
                    callout(ui, danger(ui), "Action did not complete", error);
                    ui.add_space(8.0);
                    ui.add(egui::Label::new("See the details below. You can try again from the main screen.").wrap());
                }
            }
            for message in &execution.messages {
                ui.add_space(8.0);
                callout(ui, if message.error { danger(ui) } else { success(ui) }, &message.title, &message.text);
            }
            if !matches!(self.restart, Restart::Idle | Restart::Staged(_)) {
                ui.add_space(8.0);
                Self::restart_status(&self.restart, ui);
            }
            if finished {
                ui.add_space(8.0);
                dismiss = ui.button("Dismiss").clicked();
            }
        });
        if dismiss {
            self.execution = None;
            self.restart = Restart::Idle;
        }
    }

    fn task_review(&mut self, ctx: &egui::Context) {
        let Some(execution) = &mut self.execution else {
            return;
        };
        let Some(prompt) = &execution.decision else {
            return;
        };
        let (title, decline) = match prompt.kind {
            DecisionKind::BootstrapRetry => (
                "Repair launcher and Setup only",
                DecisionAnswer::BootstrapRetry(false),
            ),
            DecisionKind::PluginReplacement => (
                "Replace installed plugin",
                DecisionAnswer::PluginReplacement(false),
            ),
            DecisionKind::PluginRollback => (
                "Roll back custom plugin",
                DecisionAnswer::PluginRollback(PluginRollback::Cancel),
            ),
        };
        let initial_enter = prompt.kind == DecisionKind::PluginRollback
            && execution.decision_focus
            && ctx.input(|input| input.key_pressed(egui::Key::Enter));
        let modal_id = egui::Id::unique(("setup-task-review", prompt.kind, prompt.id));
        let area = egui::Modal::default_area(modal_id).accessible_name(title);
        let mut decision = None;
        let modal = egui::Modal::new(modal_id).area(area).show(ctx, |ui| {
            review_content(ui, ctx, "task-review-content", |ui| {
                ui.label(bold(title).size(23.0));
                ui.add_space(8.0);
                ui.label(&prompt.text);
            });
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                let cancel = ui.button("Cancel");
                if execution.decision_focus && ui.is_visible() {
                    cancel.request_focus();
                    execution.decision_focus = false;
                }
                let approval = match prompt.kind {
                    DecisionKind::BootstrapRetry => ui
                        .button("Retry bootstrap files")
                        .clicked()
                        .then_some(DecisionAnswer::BootstrapRetry(true)),
                    DecisionKind::PluginReplacement => ui
                        .button("Replace plugin")
                        .clicked()
                        .then_some(DecisionAnswer::PluginReplacement(true)),
                    DecisionKind::PluginRollback => {
                        let keep = ui.button("Keep current settings").clicked();
                        let saved = ui.button("Use saved settings").clicked();
                        match (keep, saved) {
                            (true, false) => {
                                Some(DecisionAnswer::PluginRollback(PluginRollback::KeepCurrent))
                            }
                            (false, true) => {
                                Some(DecisionAnswer::PluginRollback(PluginRollback::UseArchived))
                            }
                            _ => None,
                        }
                    }
                };
                decision = if cancel.clicked() {
                    Some(decline)
                } else {
                    approval
                };
            });
        });
        if modal.should_close() || initial_enter {
            decision = Some(decline);
        }
        if let Some(answer) = decision {
            if let Some(owner) = &execution.owner {
                owner.answer(prompt.id, answer);
            }
            execution.phase = match answer {
                DecisionAnswer::BootstrapRetry(true) => "Restoring and verifying bootstrap files.",
                DecisionAnswer::BootstrapRetry(false) => {
                    "Preserving the prepared release and finishing the recovery result."
                }
                DecisionAnswer::PluginReplacement(true) => "Checking the reviewed replacement.",
                DecisionAnswer::PluginReplacement(false) => "Keeping the installed plugin.",
                DecisionAnswer::PluginRollback(PluginRollback::Cancel) => {
                    "Keeping the installed plugin and current settings."
                }
                DecisionAnswer::PluginRollback(
                    PluginRollback::KeepCurrent | PluginRollback::UseArchived,
                ) => "Checking the reviewed plugin rollback.",
            }
            .into();
            execution.decision = None;
        }
    }

    fn target(&self) -> Option<&Target> {
        self.selected
            .and_then(|index| self.input.targets.get(index))
    }

    fn compatible(&self) -> bool {
        self.target()
            .is_some_and(|target| target.compatibility == Compatibility::Supported)
    }

    fn online_discovery_available(&self) -> bool {
        // Bootstrap preflight refuses legacy installations before consulting the release source.
        // On eligible roots, the backend re-inspects this exact path and verifies the candidate.
        self.input.online_available
            && (!self.input.installed || self.input.versioned)
            && self.target().is_some()
    }

    fn action_allowed(&self, action: Action) -> bool {
        // One task at a time, and never while Setup is closing or reopening Discord.
        if self.busy() || self.restart_active() {
            return false;
        }
        if self.no_io_preview() {
            return action == Action::Repair;
        }
        let installed = self.input.installed || self.input.versioned;
        match action {
            Action::Install => !self.input.experimental && !installed && self.compatible(),
            Action::Repair => {
                self.input.versioned || (!self.input.experimental && installed && self.compatible())
            }
            Action::RepairRuntime => {
                self.input.versioned
                    && self.input.runtime_repair_readiness.is_ok()
                    && if self.input.experimental {
                        // The installed release's signed metadata, checked by repair_current_release,
                        // is authoritative for the reviewed Phoenix executable.
                        self.target().is_some()
                    } else {
                        self.compatible()
                    }
            }
            Action::RepairAll => self.input.versioned,
            Action::Uninstall => installed,
            Action::ImportPlugin => !self.input.experimental,
            Action::InstallOnline => self.online_discovery_available(),
        }
    }

    fn review_target(&self, action: Action) -> Option<&Target> {
        match action {
            Action::Install | Action::RepairRuntime | Action::InstallOnline => self.target(),
            Action::Repair if !self.input.versioned && !self.no_io_preview() => self.target(),
            // The selected Discord is passed on only when client files can be repaired too.
            Action::RepairAll if self.action_allowed(Action::RepairRuntime) => self.target(),
            _ => None,
        }
    }

    fn review_current(&self, action: Action) -> bool {
        self.action_allowed(action)
            && self.pending.as_ref().is_some_and(|review| {
                review.action == action && review.target.as_ref() == self.review_target(action)
            })
    }

    fn request(&mut self, action: Action) {
        if !self.action_allowed(action) {
            return;
        }
        self.pending = Some(Review {
            action,
            target: self.review_target(action).cloned(),
        });
        self.review_focus = true;
        self.error = None;
    }

    fn refresh(&mut self) {
        let previous = self.target().map(|target| target.executable.clone());
        if let Some(refresh) = &self.input.refresh {
            match refresh() {
                Ok(targets) => {
                    self.selected = previous.as_ref().and_then(|path| {
                        targets.iter().position(|target| &target.executable == path)
                    });
                    self.input.targets = targets;
                    self.error = None;
                    self.notice = if self.input.experimental {
                        String::new()
                    } else if self.selected.is_some() {
                        "Installation list refreshed. No files were changed.".into()
                    } else {
                        "Installation list refreshed. Select an installation before continuing. No files were changed."
                            .into()
                    };
                }
                Err(error) => {
                    self.selected = None;
                    self.error = Some(error);
                }
            }
        }
    }

    fn resolve_manual(&mut self) {
        let Some(resolve) = &self.input.resolve_manual else {
            return;
        };
        // A failed inspection must not leave the previous executable actionable beneath a
        // different path. The user can explicitly reselect that installation if desired.
        self.selected = None;
        match resolve(Path::new(self.manual.trim())) {
            Ok(target) => {
                if let Some(index) = self
                    .input
                    .targets
                    .iter()
                    .position(|existing| existing.executable == target.executable)
                {
                    self.input.targets[index] = target;
                    self.selected = Some(index);
                } else {
                    self.input.targets.push(target);
                    self.selected = Some(self.input.targets.len() - 1);
                }
                self.error = None;
                self.notice = if self.input.experimental {
                    String::new()
                } else {
                    "Custom installation inspected. Review its compatibility before continuing."
                        .into()
                };
            }
            Err(error) => self.error = Some(error),
        }
    }

    fn brand(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add(
                egui::Image::new((self.artwork.id(), Vec2::splat(32.0)))
                    .corner_radius(9)
                    .alt_text("Embercord logo"),
            );
            ui.label(bold("embercord").size(21.0));
        });
    }

    fn navigation(&mut self, ui: &mut egui::Ui, compact: bool) {
        let p = Palette::new(ui.visuals().dark_mode);
        // Experimental Setup is a permanent download. It carries no plugin page because any
        // plugin list or count would go stale with the next signed release; plugins are
        // managed in Discord Settings from the installed release itself.
        let experimental = self.input.experimental;
        let mut items = |ui: &mut egui::Ui| {
            for (page, label) in [
                (Page::Installation, "Installation"),
                (Page::Plugins, "Custom plugins"),
                (Page::Diagnostics, "Diagnostics"),
            ] {
                if experimental && page == Page::Plugins {
                    continue;
                }
                let selected = self.page == page;
                let button = egui::Button::new(bold(label).size(14.0).color(if selected {
                    p.accent_ink
                } else {
                    p.text
                }))
                .fill(if selected {
                    p.soft
                } else {
                    Color32::TRANSPARENT
                })
                .stroke(Stroke::NONE)
                .corner_radius(9)
                .min_size(Vec2::new(if compact { 0.0 } else { 154.0 }, 42.0));
                if ui
                    .add_enabled(!self.busy() && !self.no_io_preview(), button)
                    .clicked()
                    && self.page != page
                {
                    self.page = page;
                    if self.input.experimental {
                        self.notice.clear();
                        self.error = None;
                    }
                }
            }
        };
        if compact {
            ui.horizontal_wrapped(&mut items);
        } else {
            ui.vertical(&mut items);
        }
    }

    fn appearance(&mut self, ui: &mut egui::Ui) {
        ui.label(
            RichText::new("Appearance")
                .small()
                .color(ui.visuals().weak_text_color()),
        );
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.spacing_mut().button_padding = Vec2::new(4.0, 7.0);
            let width = (ui.available_width().min(240.0) - 8.0) / 3.0;
            for (label, value) in [
                ("System", egui::ThemePreference::System),
                ("Dark", egui::ThemePreference::Dark),
                ("Light", egui::ThemePreference::Light),
            ] {
                if ui
                    .add_sized(
                        [width, 34.0],
                        egui::Button::new(RichText::new(label).size(13.0))
                            .selected(self.theme == value),
                    )
                    .clicked()
                {
                    self.theme = value;
                    ui.ctx().set_theme(self.theme);
                }
            }
        });
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        let width = ui.available_width();
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(
                Vec2::new((width - 130.0).max(280.0), 122.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    let mut wordmark = egui::text::LayoutJob::default();
                    let font_id = egui::FontId::new(
                        if width > 650.0 { 48.0 } else { 42.0 },
                        egui::FontFamily::Name("Nunito Sans ExtraBold".into()),
                    );
                    wordmark.append(
                        "Ember",
                        0.0,
                        egui::TextFormat {
                            font_id: font_id.clone(),
                            color: EMBER,
                            ..Default::default()
                        },
                    );
                    wordmark.append(
                        "cord",
                        0.0,
                        egui::TextFormat {
                            font_id,
                            color: ui.visuals().text_color(),
                            ..Default::default()
                        },
                    );
                    ui.label(wordmark);
                    ui.label(
                        RichText::new("A native mod for Discord Phoenix.")
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.label(bold("Installer · Windows x64").size(13.0).color(accent(ui)));
                },
            );
            if width >= 480.0 {
                ui.add(
                    egui::Image::new((self.artwork.id(), Vec2::splat(104.0)))
                        .corner_radius(26)
                        .alt_text("Embercord flame artwork"),
                );
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Setup {}", env!("CARGO_PKG_VERSION")))
                    .small()
                    .color(ui.visuals().weak_text_color()),
            );
            ui.label(RichText::new("·").color(ui.visuals().weak_text_color()));
            ui.label(RichText::new(&self.input.installation_status).small());
        });
    }

    fn plugin_page(&mut self, ui: &mut egui::Ui) {
        if self.input.experimental {
            // Unreachable from navigation. Never render baked-in plugin data here.
            release_heading(ui, "Plugins");
            ui.label(muted(ui, "Open Discord Settings, then choose Plugins under Embercord to turn plugins on or change their settings."));
            return;
        }
        card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(bold("Custom plugins").size(24.0));
            ui.label("Import an Embercord native plugin package. Your existing settings and custom plugins remain in your personal application data.");
            ui.label(muted(ui, "Import native packages from sources you trust. Existing Vencord TypeScript plugins require a Rust port."));
            ui.add_space(8.0);
            if ui.button("Import custom plugin…").clicked() { self.request(Action::ImportPlugin); }
        });
    }

    fn diagnostics(&self, ui: &mut egui::Ui) {
        if self.input.experimental {
            release_heading(ui, "Diagnostics");
            card(ui).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(bold("Release information").size(21.0));
                ui.label(format!("Setup {}", env!("CARGO_PKG_VERSION")));
                ui.label(self.release_installation_status());
                ui.label(if self.input.online_available {
                    "The publisher’s Experimental release source is configured."
                } else {
                    "The Experimental release source is unavailable in this copy of Setup."
                });
            });
            ui.add_space(8.0);
            card(ui).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(bold("Selected Phoenix executable").size(21.0));
                if let Some(target) = self.target() {
                    ui.label(format!("{} {}", target.name, target.version));
                    ui.add(egui::Label::new(target.executable.display().to_string()).wrap());
                    ui.label(muted(ui, "Setup checks this executable against the signed release during installation or client file repair."));
                } else {
                    ui.label(&self.input.installation_status);
                }
            });
            return;
        }
        card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(bold("Diagnostics & release information").size(22.0));
            ui.label("Compatibility must match the selected executable and the runtime being installed. Existing plugin evidence from older builds does not verify this Phoenix build.");
            if let Some(target) = self.target() {
                ui.add_space(8.0);
                ui.label(bold(format!("{} {}", target.name, target.version)));
                ui.add(egui::Label::new(target.executable.display().to_string()).wrap());
                ui.label(&target.embercord_state);
                match &target.compatibility {
                    Compatibility::Supported => { ui.label("Compatibility verified for this installer payload."); },
                    Compatibility::Unverified(reason) | Compatibility::Incompatible(reason) => { ui.label(reason); },
                }
            }
            if !self.input.online_available { ui.label(&self.input.online_unavailable_reason); }
            ui.label("This screen makes no installation changes. Continue hands the reviewed action to Setup's existing transaction and recovery flow.");
        });
    }

    fn installations(&mut self, ui: &mut egui::Ui) {
        card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            self.target_heading(ui, "Select a Phoenix installation");
            ui.separator();
            if self.input.targets.is_empty() {
                ui.label("No Phoenix installation has been resolved.");
                ui.label(
                    RichText::new("Refresh the list or choose the native Discord.exe below.")
                        .color(ui.visuals().weak_text_color()),
                );
            }
            self.target_choices(ui);
            ui.add_space(4.0);
            self.alternate_location(ui);
        });
    }

    fn target_heading(&mut self, ui: &mut egui::Ui, title: &str) {
        ui.horizontal(|ui| {
            ui.label(bold(title).size(if self.input.experimental { 19.0 } else { 22.0 }));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().button_padding = Vec2::new(12.0, 7.0);
                let refresh =
                    ui.add_enabled(self.input.refresh.is_some(), egui::Button::new("Refresh"));
                if self.initial_focus {
                    refresh.request_focus();
                    self.initial_focus = false;
                }
                if refresh.clicked() {
                    self.refresh();
                }
            });
        });
    }

    fn target_choices(&mut self, ui: &mut egui::Ui) {
        if self.input.targets.is_empty() {
            return;
        }
        let experimental = self.input.experimental;
        egui::ScrollArea::vertical()
                .id_salt("installations")
                .max_height(if experimental { 90.0 } else { 190.0 })
                .show(ui, |ui| {
                    for (index, target) in self.input.targets.iter().enumerate() {
                        ui.push_id(index, |ui| {
                            let selected = self.selected == Some(index);
                            let fill = if selected {
                                Palette::new(ui.visuals().dark_mode).soft
                            } else {
                                Color32::TRANSPARENT
                            };
                            egui::Frame::NONE
                                .fill(fill)
                                .corner_radius(10)
                                .inner_margin(if experimental {
                                    egui::Margin::symmetric(10, 0)
                                } else {
                                    egui::Margin::same(12)
                                })
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    if ui
                                        .radio(
                                            selected,
                                            RichText::new(format!(
                                                "{}  {}",
                                                target.name, target.version
                                            ))
                                            .strong(),
                                        )
                                        .clicked()
                                    {
                                        self.selected = Some(index);
                                        self.error = None;
                                        self.notice = if experimental {
                                            String::new()
                                        } else {
                                            "Installation selected. Review its compatibility before continuing.".into()
                                        };
                                    }
                                    if experimental {
                                        return;
                                    }
                                    ui.indent("metadata", |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            let (label, color) = match &target.compatibility {
                                                Compatibility::Supported => {
                                                    ("Compatible", success(ui))
                                                }
                                                Compatibility::Unverified(_) => {
                                                    ("Compatibility unverified", warning(ui))
                                                }
                                                Compatibility::Incompatible(_) => {
                                                    ("Not compatible", danger(ui))
                                                }
                                            };
                                            ui.label(RichText::new(label).small().color(color));
                                            ui.label(
                                                RichText::new(&target.embercord_state).small(),
                                            );
                                        });
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(
                                                    target.executable.display().to_string(),
                                                )
                                                .small()
                                                .color(ui.visuals().weak_text_color()),
                                            )
                                            .wrap(),
                                        );
                                    });
                                });
                        });
                    }
                });
    }

    fn alternate_location(&mut self, ui: &mut egui::Ui) {
        let missing_target = self.input.experimental && self.input.targets.is_empty();
        if !missing_target {
            ui.checkbox(
                &mut self.manual_visible,
                "Use a different installation location",
            );
        }
        if self.manual_visible || missing_target {
            let label = ui.label("Phoenix executable path");
            let path = ui
                .add(
                    egui::TextEdit::singleline(&mut self.manual)
                        .hint_text("Full path to Phoenix Discord.exe")
                        .desired_width(f32::INFINITY),
                )
                .labelled_by(label.id);
            if path.changed() {
                self.selected = None;
                self.error = None;
                self.notice =
                    "Inspect the entered location or select an installation before continuing."
                        .into();
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.input.resolve_manual.is_some(),
                        egui::Button::new("Browse…"),
                    )
                    .clicked()
                {
                    match pick_executable() {
                        Ok(Some(path)) => {
                            self.manual = path.display().to_string();
                            self.resolve_manual();
                        }
                        Ok(None) => {}
                        Err(error) => self.error = Some(error),
                    }
                }
                if ui
                    .add_enabled(
                        self.input.resolve_manual.is_some() && !self.manual.trim().is_empty(),
                        egui::Button::new("Inspect location"),
                    )
                    .clicked()
                {
                    self.resolve_manual();
                }
            });
        }
    }

    fn release_installation_status(&self) -> &'static str {
        if self.input.versioned {
            "Versioned Embercord installation found"
        } else if self.input.installed {
            "Development installation found"
        } else {
            "No Embercord installation found"
        }
    }

    /// Why the main Install button is unavailable, if it is.
    fn install_reason(&self) -> Option<&'static str> {
        if self.input.installed && !self.input.versioned {
            Some("Uninstall the development build first.")
        } else if !self.input.online_available {
            Some("This copy of Setup can’t reach the signed release.")
        } else if self.target().is_none() {
            Some("Select Discord above.")
        } else {
            None
        }
    }

    /// Why Repair is unavailable, if it is.
    fn repair_reason(&self) -> Option<&'static str> {
        if !(self.input.installed || self.input.versioned) {
            Some("Embercord isn’t installed yet.")
        } else if !self.input.versioned {
            Some("Use the installer that matches this development build.")
        } else {
            None
        }
    }

    /// Short hint under an available action.
    fn action_hint(&self, action: Action) -> &'static str {
        match action {
            Action::RepairAll if !self.action_allowed(Action::RepairRuntime) => {
                if self.input.runtime_repair_readiness.is_err() {
                    "Repairs the launcher and Setup."
                } else {
                    "Select Discord to also repair client files."
                }
            }
            Action::InstallOnline | Action::RepairAll => "Restarts Discord if it’s open.",
            _ => "Keeps your settings.",
        }
    }

    fn browse(&mut self) {
        match pick_executable() {
            Ok(Some(path)) => {
                self.manual = path.display().to_string();
                self.resolve_manual();
            }
            Ok(None) => {}
            Err(error) => self.error = Some(error),
        }
    }

    /// Vencord-style picker: every detected Discord, Browse… for another one, and one status
    /// line for the selection. Validation stays in refresh / resolve_manual.
    fn discord_picker(&mut self, ui: &mut egui::Ui) {
        card(ui).inner_margin(14).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.horizontal(|ui| {
                ui.label(bold("Discord").size(19.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().button_padding = Vec2::new(12.0, 7.0);
                    if ui
                        .add_enabled(self.input.resolve_manual.is_some(), egui::Button::new("Browse…"))
                        .on_hover_text("Choose Discord.exe")
                        .clicked()
                    {
                        self.browse();
                    }
                    let refresh =
                        ui.add_enabled(self.input.refresh.is_some(), egui::Button::new("Refresh"));
                    if self.initial_focus {
                        refresh.request_focus();
                        self.initial_focus = false;
                    }
                    if refresh.clicked() {
                        self.refresh();
                    }
                });
            });
            if self.input.targets.is_empty() {
                ui.label(muted(ui, "Setup couldn’t find Discord. Use Browse… to choose Discord.exe."));
            }
            let mut chosen = None;
            for (index, target) in self.input.targets.iter().enumerate() {
                ui.push_id(index, |ui| {
                    let selected = self.selected == Some(index);
                    egui::Frame::NONE
                        .fill(if selected {
                            Palette::new(ui.visuals().dark_mode).soft
                        } else {
                            Color32::TRANSPARENT
                        })
                        .corner_radius(10)
                        .inner_margin(egui::Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            if ui
                                .radio(
                                    selected,
                                    RichText::new(format!("{}  {}", target.name, target.version))
                                        .strong(),
                                )
                                .clicked()
                            {
                                chosen = Some(index);
                            }
                            ui.add(
                                egui::Label::new(muted(ui, target.executable.display().to_string()))
                                    .wrap(),
                            );
                        });
                });
            }
            if let Some(index) = chosen {
                self.selected = Some(index);
                self.error = None;
            }
            if let Some(target) = self.target() {
                // Untested Discord builds are allowed: a warning, never a block.
                match &target.compatibility {
                    Compatibility::Supported => {
                        ui.colored_label(success(ui), "Tested with this release");
                    }
                    // The online installer has no release to compare with until it downloads one,
                    // so "not checked yet" must not read as "not tested".
                    Compatibility::Unverified(_) => {
                        ui.label("Checked against the latest release when you install.");
                    }
                    Compatibility::Incompatible(_) => {
                        ui.colored_label(
                            warning(ui),
                            "Not tested with this Discord version — some features may be off.",
                        );
                    }
                }
            }
        });
    }

    fn release_installation(&mut self, ui: &mut egui::Ui) {
        let installed = self.input.installed || self.input.versioned;
        ui.label(bold(if installed { "Manage Embercord" } else { "Install Embercord" }).size(
            if ui.available_width() <= 620.0 { 30.0 } else { 36.0 },
        ));
        ui.add_space(6.0);
        self.discord_picker(ui);
        ui.add_space(10.0);
        let actions = [
            (
                if self.input.versioned { "Update" } else { "Install" },
                Action::InstallOnline,
                self.install_reason(),
            ),
            ("Repair", Action::RepairAll, self.repair_reason()),
            (
                "Uninstall",
                Action::Uninstall,
                (!installed).then_some("Embercord isn’t installed yet."),
            ),
        ];
        let actions = actions.map(|(label, action, reason)| {
            let allowed = reason.is_none() && self.action_allowed(action);
            (label, action, allowed, reason.unwrap_or(self.action_hint(action)))
        });
        let mut clicked = None;
        ui.columns(3, |columns| {
            for (ui, (label, action, allowed, note)) in columns.iter_mut().zip(actions) {
                let text = match action {
                    Action::InstallOnline => bold(label).color(ON_ACCENT),
                    Action::Uninstall => bold(label).color(danger(ui)),
                    _ => bold(label),
                };
                let mut button = egui::Button::new(text)
                    .corner_radius(10)
                    .min_size(Vec2::new(ui.available_width(), 44.0));
                if action == Action::InstallOnline {
                    button = button.fill(EMBER).stroke(Stroke::NONE);
                }
                if ui.add_enabled(allowed, button).clicked() {
                    clicked = Some(action);
                }
                ui.add(egui::Label::new(muted(ui, note)).wrap());
            }
        });
        if !self.input.online_available {
            ui.hyperlink_to(
                "Get Setup from embercord.dev",
                "https://embercord.dev/download/",
            );
        }
        if let Some(error) = &self.error {
            ui.colored_label(danger(ui), error);
        } else if !self.notice.is_empty() {
            ui.label(muted(ui, &self.notice));
        }
        ui.add_space(10.0);
        ui.label(muted(ui, "Setup isn’t code-signed, so Windows may show an unknown publisher. Releases it downloads are signed and verified."));
        if let Some(action) = clicked {
            self.run_now(action, ui.ctx());
        }
    }

    /// Main-screen actions start right away, like Vencord's installer. The same checks run as
    /// before: action_allowed, the selected target, and the backend's signed-release checks.
    fn run_now(&mut self, action: Action, ctx: &egui::Context) {
        self.request(action);
        if self.pending.is_some() {
            self.start(action, ctx);
        }
    }

    fn actions(&mut self, ui: &mut egui::Ui) {
        #[cfg(test)]
        if self.input.preview {
            ui.label("Test harness only. This preview uses a bounded fake executor and never calls the installation or network backend.");
            if ui.button("Preview progress (no files changed)…").clicked() {
                self.request(Action::Repair);
            }
            return;
        }
        if let Some(target) = self.target() {
            match &target.compatibility {
                Compatibility::Supported => {}
                Compatibility::Unverified(reason) | Compatibility::Incompatible(reason) => {
                    callout(
                        ui,
                        warning(ui),
                        "Bundled runtime unavailable for this build",
                        reason,
                    );
                    ui.add_space(6.0);
                }
            }
        }
        ui.horizontal_wrapped(|ui| {
            let install = ui.add_enabled(
                self.action_allowed(Action::Install),
                egui::Button::new(bold("Install").color(ON_ACCENT))
                    .fill(EMBER)
                    .stroke(Stroke::NONE)
                    .corner_radius(10)
                    .min_size(Vec2::new(156.0, 46.0)),
            );
            if install.clicked() {
                self.request(Action::Install);
            }
            install.on_disabled_hover_text(if self.input.installed || self.input.versioned {
                "Embercord files already exist. Review the repair options for this installation."
            } else {
                "Select an installation verified as compatible with this bundled runtime."
            });
            let repair_label = RichText::new(Action::repair_button_label(self.input.versioned));
            let repair_label = if self.input.versioned {
                repair_label.size(14.0)
            } else {
                repair_label
            };
            if ui
                .add_enabled(
                    self.action_allowed(Action::Repair),
                    egui::Button::new(repair_label).min_size(Vec2::new(184.0, 44.0)),
                )
                .clicked()
            {
                self.request(Action::Repair);
            }
            if ui
                .add_enabled(
                    self.action_allowed(Action::Uninstall),
                    egui::Button::new(RichText::new("Uninstall").color(danger(ui)))
                        .min_size(Vec2::new(156.0, 44.0)),
                )
                .clicked()
            {
                self.request(Action::Uninstall);
            }
        });
        if self.input.versioned {
            if ui
                .add_enabled(
                    self.action_allowed(Action::RepairRuntime),
                    egui::Button::new("Repair client files…"),
                )
                .clicked()
            {
                self.request(Action::RepairRuntime);
            }
            if let Err(reason) = &self.input.runtime_repair_readiness {
                ui.colored_label(warning(ui), reason);
            }
        }
        ui.add_space(8.0);
        card(ui).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(bold("More options"));
            ui.horizontal_wrapped(|ui| {
                if ui.button("Import custom plugin…").clicked() {
                    self.request(Action::ImportPlugin);
                }
                let online = ui.add_enabled(
                    self.action_allowed(Action::InstallOnline),
                    egui::Button::new("Install current release online…"),
                );
                if online.clicked() {
                    self.request(Action::InstallOnline);
                }
                if self.input.installed && !self.input.versioned {
                    online.on_disabled_hover_text("This legacy installation uses the offline Repair / Reinstall and Uninstall actions.");
                }
            });
            if !self.input.online_available {
                ui.label(
                    RichText::new("Online releases are unavailable in this installer.")
                        .small()
                        .color(ui.visuals().weak_text_color()),
                );
            }
        });
    }

    fn review(&mut self, ctx: &egui::Context) {
        let Some(action) = self.pending.as_ref().map(|review| review.action) else {
            return;
        };
        let can_continue = self.review_current(action);
        let response = egui::Modal::new(egui::Id::unique("review-action")).show(ctx, |ui| {
            review_content(ui, ctx, "action-review-content", |ui| {
                ui.label(bold(self.action_title(action)).size(24.0));
                ui.add_space(6.0);
                ui.label(if self.no_io_preview() {
                    concat!(
                        "Run a local preview. Cancel stops the preview and shows its result. ",
                        "No files, settings, shortcuts, plugins or registry entries change. ",
                        "Setup stays offline."
                    )
                } else if self.input.experimental && action == Action::InstallOnline {
                    "Setup will verify and stage a signed Experimental release for the selected Discord executable. Discord restarts automatically when it's done."
                } else {
                    action.description(self.input.versioned)
                });
                if let Some(target) = self
                    .pending
                    .as_ref()
                    .and_then(|review| review.target.as_ref())
                {
                    ui.add_space(8.0);
                    ui.label(RichText::new(format!("{} {}", target.name, target.version)).strong());
                    ui.add(egui::Label::new(target.executable.display().to_string()).wrap());
                }
                if !can_continue {
                    ui.colored_label(
                        warning(ui),
                        "This selection changed. Go back and review the current installation.",
                    );
                }
            });
            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                let back = ui.button("Back");
                if self.review_focus {
                    back.request_focus();
                    self.review_focus = false;
                }
                if back.clicked() {
                    self.pending = None;
                }
                if ui
                    .add_enabled(
                        can_continue,
                        egui::Button::new(bold(if self.input.experimental && action == Action::InstallOnline {
                            "Check signed release"
                        } else {
                            "Continue"
                        }).color(ON_ACCENT))
                            .fill(EMBER)
                            .stroke(Stroke::NONE),
                    )
                    .clicked()
                {
                    self.start(action, ctx);
                }
            });
        });
        if response.should_close() {
            self.pending = None;
        }
    }
}

impl eframe::App for Installer {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let was_running = self.running();
        self.poll_task();
        self.poll_restart(ctx);
        let restarting = matches!(self.restart, Restart::Offered(_) | Restart::Restarting(_));
        if ctx.input(|input| input.viewport().close_requested())
            && (was_running || self.running() || restarting)
        {
            // A running task is cancelled safely and shows its result. A Discord restart is
            // bounded: Setup closes on its own as soon as it resolves.
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if self.running() {
                self.cancel_task();
            } else if restarting {
                self.close_after_restart = true;
            }
        }
        if self.close_after_restart && !restarting && !self.running() {
            self.close_after_restart = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let p = Palette::new(ui.visuals().dark_mode);
        let experimental = self.input.experimental;
        let compact = ui.available_width() <= if experimental { 760.0 } else { 860.0 };
        if compact {
            egui::Panel::top("brand-navigation")
                .resizable(false)
                .frame(
                    egui::Frame::NONE
                        .fill(p.sidebar)
                        .inner_margin(egui::Margin::symmetric(
                            if experimental { 16 } else { 22 },
                            if experimental { 8 } else { 14 },
                        )),
                )
                .show(ui, |ui| {
                    if experimental {
                        ui.horizontal_wrapped(|ui| {
                            self.brand(ui);
                            ui.add_space(4.0);
                            self.navigation(ui, true);
                        });
                    } else {
                        self.brand(ui);
                        self.navigation(ui, true);
                    }
                });
        } else {
            egui::Panel::left("brand-sidebar")
                .resizable(false)
                .exact_size(190.0)
                .frame(
                    egui::Frame::NONE
                        .fill(p.sidebar)
                        .inner_margin(egui::Margin::symmetric(17, 26)),
                )
                .show(ui, |ui| {
                    self.brand(ui);
                    ui.add_space(6.0);
                    ui.label(RichText::new("Installer").small().color(p.muted));
                    ui.add_space(26.0);
                    self.navigation(ui, false);
                    ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                        let footer_height = ui.text_style_height(&egui::TextStyle::Small) * 2.0
                            + 34.0
                            + ui.spacing().item_spacing.y * 3.0
                            + 12.0;
                        ui.allocate_ui_with_layout(
                            Vec2::new(ui.available_width(), footer_height),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                self.appearance(ui);
                                ui.add_space(12.0);
                                ui.label(RichText::new("embercord.dev").small().color(p.muted));
                            },
                        );
                    });
                });
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(p.background).inner_margin(
                match (experimental, compact) {
                    (true, true) => 16,
                    (_, true) => 22,
                    (_, false) => 32,
                },
            ))
            .show(ui, |ui| {
                let scroll_id = if experimental {
                    egui::IdSalt::new(("installer-body", self.page, self.busy()))
                } else {
                    egui::IdSalt::new("installer-body")
                };
                egui::ScrollArea::vertical()
                    .id_salt(scroll_id)
                    .show(ui, |ui| {
                        if !experimental {
                            self.header(ui);
                            ui.add_space(20.0);
                        }
                        if self.busy() {
                            self.task(ui);
                        } else {
                            // A finished task's result stays inline above the main screen.
                            if self.page == Page::Installation
                                && (self.execution.is_some() || !matches!(self.restart, Restart::Idle))
                            {
                                self.task(ui);
                                ui.add_space(16.0);
                            }
                            match self.page {
                                Page::Installation if experimental => self.release_installation(ui),
                                Page::Installation => {
                                    self.installations(ui);
                                    ui.add_space(16.0);
                                    self.actions(ui);
                                }
                                Page::Plugins => self.plugin_page(ui),
                                Page::Diagnostics => self.diagnostics(ui),
                            }
                            if !experimental || self.page != Page::Installation {
                                if let Some(error) = &self.error {
                                    ui.add_space(8.0);
                                    callout(ui, danger(ui), "Setup needs attention", error);
                                } else if !experimental {
                                    ui.add_space(18.0);
                                    callout(ui, accent(ui), "Setup status", &self.notice);
                                } else if self.page == Page::Plugins && !self.notice.is_empty() {
                                    ui.label(muted(ui, &self.notice));
                                }
                            }
                        }
                        // The window's own title-bar X closes Setup, or cancels a running task.
                        ui.add_space(16.0);
                        ui.separator();
                        if compact {
                            self.appearance(ui);
                        }
                        ui.label(
                            RichText::new("Not affiliated with Discord Inc.")
                                .small()
                                .color(p.muted),
                        );
                    });
            });
        #[cfg(test)]
        if let Ok(path) = std::env::var("EMBERCORD_SETUP_SNAPSHOT") {
            // Test-only: save one rendered frame as a binary PPM, then close the window.
            if ctx.cumulative_frame_nr() == 6 {
                let close = ctx.clone();
                ctx.request_screenshot(move |image| {
                    let mut bytes = format!("P6\n{} {}\n255\n", image.width(), image.height())
                        .into_bytes();
                    for pixel in image.pixels() {
                        bytes.extend_from_slice(&[pixel.r(), pixel.g(), pixel.b()]);
                    }
                    std::fs::write(&path, bytes).unwrap();
                    close.send_viewport_cmd(egui::ViewportCommand::Close);
                    close.request_repaint();
                });
            }
            ctx.request_repaint();
        }
        self.review(&ctx);
        self.task_review(&ctx);
        if self.pending.is_none()
            && ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.close(&ctx);
        }
    }
}

/// Run the production restart for one verified signed fixture offer. It starts on its own;
/// the test driver or operator closes the window afterwards.
#[cfg(test)]
pub(crate) fn run_signed_test_restart(
    root: &Path,
    previous: &Path,
    phoenix: &Path,
    release: &embercord_core::release_store::ReleaseRef,
    generation: u64,
    previous_pid: u32,
) -> Result<u32, String> {
    use winit::platform::windows::EventLoopBuilderExtWindows;

    struct RestartWindow {
        state: Restart,
        result: Rc<RefCell<Option<Result<(), String>>>>,
    }

    impl eframe::App for RestartWindow {
        fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
            Installer::advance_restart(&mut self.state, ctx);
            if matches!(self.state, Restart::Restarting(_))
                && ctx.input(|input| input.viewport().close_requested())
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
            if let Restart::Done(result) = &self.state {
                *self.result.borrow_mut() = Some(result.clone());
            }
        }

        fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.heading("Signed Setup restart test");
                ui.label("The signed upgrade is staged in the retained test installation.");
                Installer::restart_status(&self.state, ui);
            });
        }
    }

    impl Drop for RestartWindow {
        fn drop(&mut self) {
            if let Restart::Restarting(job) = std::mem::replace(&mut self.state, Restart::Idle) {
                job.join();
            }
        }
    }

    let fixture = restart_discord::Fixture::new(root, previous, phoenix, previous_pid)?;
    let offer = restart_discord::Staged {
        phoenix: phoenix.to_owned(),
        release: release.clone(),
        generation,
        fixture: Some(fixture.clone()),
    }
    .check()?
    .ok_or("Interactive restart requires the visible predecessor Discord window.")?;
    let result = Rc::new(RefCell::new(None));
    let output = Rc::clone(&result);
    eframe::run_native(
        "Embercord Installer · Signed restart test",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default().with_inner_size([570.0, 220.0]),
            renderer: eframe::Renderer::Glow,
            centered: true,
            persist_window: false,
            run_and_return: true,
            event_loop_builder: Some(Box::new(|builder| {
                builder.with_any_thread(true);
            })),
            ..Default::default()
        },
        Box::new(move |cc| {
            cc.egui_ctx.set_theme(egui::ThemePreference::System);
            configure_design(&cc.egui_ctx);
            Ok(Box::new(RestartWindow { state: Restart::Offered(offer), result: output }))
        }),
    )
    .map_err(|error| error.to_string())?;
    result
        .borrow_mut()
        .take()
        .ok_or("The signed restart did not finish.")??;
    fixture.verify_relaunch(phoenix, release)
}

impl Drop for Installer {
    fn drop(&mut self) {
        if let Restart::Restarting(job) = std::mem::replace(&mut self.restart, Restart::Idle) {
            job.join();
        }
        // A window/backend failure must not detach a writer or leave a decision
        // waiting forever. Preserve its actual recovery result for the outer error path.
        let events = self
            .execution
            .as_mut()
            .and_then(|execution| execution.owner.as_mut())
            .map(setup_task::Owner::shutdown)
            .unwrap_or_default();
        self.task_events(events);
    }
}

/// Close a running Discord when the action needs it, run each backend step, then start Discord
/// again only if it was open before. A failed step leaves Discord closed and reports the error.
fn run_steps(
    selection: Selection,
    discord: Option<(Relaunch, Option<PathBuf>)>,
    execute: &Execute,
    interaction: &mut dyn Interaction,
) -> Result<(), String> {
    let mut reopen = None;
    if let Some((relaunch, phoenix)) = discord {
        let phoenix = phoenix.or_else(|| {
            embercord_core::phoenix_installation::resolve_default()
                .ok()
                .map(|installation| installation.runtime_path().to_owned())
        });
        if let Some(phoenix) = phoenix {
            interaction.phase("Closing Discord…");
            if close_for_action(&phoenix)? {
                reopen = Some(match relaunch {
                    Relaunch::Embercord => embercord_core::install::default_root()
                        .map_err(|error| error.to_string())?
                        .join("Embercord.exe"),
                    Relaunch::Discord => phoenix,
                });
            }
        }
    }
    for step in selection.action.steps(selection.phoenix.is_some()) {
        execute(
            Selection {
                action: step,
                phoenix: selection.phoenix.clone(),
                folder: selection.folder.clone(),
            },
            interaction,
        )?;
    }
    if let Some(program) = reopen {
        interaction.phase("Restarting Discord…");
        start_after_action(&program)?;
    }
    Ok(())
}

fn accent(ui: &egui::Ui) -> Color32 {
    Palette::new(ui.visuals().dark_mode).accent_ink
}
fn muted(ui: &egui::Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).color(ui.visuals().weak_text_color())
}
fn release_heading(ui: &mut egui::Ui, title: &str) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.label(
            bold("Experimental · Windows x64")
                .size(14.0)
                .color(accent(ui)),
        );
        ui.label(bold(title).size(if ui.available_width() <= 620.0 {
            30.0
        } else {
            36.0
        }));
    });
    ui.add_space(6.0);
}
fn danger(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(247, 139, 151)
    } else {
        Color32::from_rgb(167, 35, 54)
    }
}
fn warning(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(238, 195, 115)
    } else {
        Color32::from_rgb(133, 87, 12)
    }
}
fn success(ui: &egui::Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(138, 205, 159)
    } else {
        Color32::from_rgb(35, 113, 56)
    }
}
fn card(ui: &egui::Ui) -> egui::Frame {
    let p = Palette::new(ui.visuals().dark_mode);
    egui::Frame::NONE
        .fill(p.card)
        .corner_radius(16)
        .inner_margin(20)
}
fn callout(ui: &mut egui::Ui, color: Color32, title: &str, body: &str) {
    egui::Frame::NONE
        .fill(Palette::new(ui.visuals().dark_mode).soft)
        .stroke(Stroke::new(1.0, Palette::new(ui.visuals().dark_mode).line))
        .corner_radius(16)
        .inner_margin(16)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(bold(title).color(color));
            ui.add(egui::Label::new(body).wrap());
        });
}

fn pick_executable() -> Result<Option<PathBuf>, String> {
    use std::{mem::size_of, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::UI::Controls::Dialogs::{
        CommDlgExtendedError, GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
        OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    let title: Vec<u16> = "Select Phoenix Discord.exe\0".encode_utf16().collect();
    let filter: Vec<u16> = "Discord executable (Discord.exe)\0Discord.exe\0\0"
        .encode_utf16()
        .collect();
    let mut path = vec![0_u16; 32768];
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        lpstrTitle: title.as_ptr(),
        lpstrFilter: filter.as_ptr(),
        lpstrFile: path.as_mut_ptr(),
        nMaxFile: path.len() as u32,
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        ..Default::default()
    };
    if unsafe { GetOpenFileNameW(&raw mut dialog) } == 0 {
        let error = unsafe { CommDlgExtendedError() };
        return if error == 0 {
            Ok(None)
        } else {
            Err(format!(
                "Windows could not open the file picker ({error:#x}). Enter the executable path manually."
            ))
        };
    }
    let end = path
        .iter()
        .position(|value| *value == 0)
        .unwrap_or(path.len());
    Ok(Some(std::ffi::OsString::from_wide(&path[..end]).into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(path: &str) -> Target {
        Target {
            name: "Fixture Phoenix".into(),
            version: "fixture".into(),
            executable: path.into(),
            compatibility: Compatibility::Supported,
            embercord_state: "Not installed".into(),
        }
    }

    /// State-only fixture: creates no native window, worker, dialog or installation I/O.
    fn installer(targets: Vec<Target>) -> Installer {
        installer_with_context(&egui::Context::default(), targets)
    }

    fn installer_with_context(ctx: &egui::Context, targets: Vec<Target>) -> Installer {
        Installer {
            selected: (!targets.is_empty()).then_some(0),
            input: Input {
                preview: false,
                experimental: false,
                targets,
                installation_status: "Fixture".into(),
                installed: false,
                versioned: false,
                runtime_repair_readiness: Ok(()),
                online_available: false,
                online_unavailable_reason: String::new(),
                refresh: None,
                resolve_manual: None,
                reload: None,
            },
            output: Rc::new(RefCell::new(Report::default())),
            execute: None,
            execution: None,
            restart: Restart::Idle,
            restart_target: None,
            close_after_restart: false,
            pending: None,
            error: None,
            manual: String::new(),
            manual_visible: false,
            theme: egui::ThemePreference::System,
            initial_focus: true,
            review_focus: false,
            notice: String::new(),
            page: Page::Installation,
            artwork: ctx.load_texture(
                "state-fixture",
                egui::ColorImage::from_rgba_unmultiplied([1, 1], &[0, 0, 0, 0]),
                egui::TextureOptions::default(),
            ),
        }
    }

    #[test]
    fn plugin_replacement_review_cancels_on_default_enter_escape_and_close() {
        use std::{sync::mpsc, time::Duration};

        const TEXT: &str = "fixture.plugin 1.0.0 → 1.1.0\nReplace its package files. The plugin stays disabled and settings are retained.";
        for key in [Some(egui::Key::Enter), Some(egui::Key::Escape), None] {
            let (wake_tx, wake_rx) = mpsc::channel();
            let owner = setup_task::Owner::start(
                Box::new(|interaction| {
                    assert!(!interaction.confirm_plugin_replacement(TEXT));
                    interaction.message(
                        "Import cancelled",
                        "The installed package was kept.",
                        false,
                    );
                    Ok(())
                }),
                move || {
                    let _ = wake_tx.send(());
                },
            )
            .unwrap();
            wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();

            let ctx = egui::Context::default();
            configure_design(&ctx);
            ctx.enable_accesskit();
            let mut frame = eframe::Frame::_new_kittest();
            let mut installer = installer_with_context(&ctx, vec![]);
            installer.execution = Some(Execution {
                action: Action::ImportPlugin,
                owner: Some(owner),
                phase: "Inspecting the selected package.".into(),
                cancelling: false,
                decision: None,
                decision_focus: false,
                messages: Vec::new(),
                result: None,
            });
            let mut draw = |installer: &mut Installer, input| {
                ctx.run_ui(input, |ui| {
                    eframe::App::logic(installer, &ctx, &mut frame);
                    eframe::App::ui(installer, ui, &mut frame);
                })
            };

            let _ = draw(&mut installer, egui::RawInput::default());
            let output = draw(&mut installer, egui::RawInput::default());
            let tree = output.platform_output.accesskit_update.unwrap();
            assert!(tree.nodes.iter().any(|(id, node)| {
                *id == tree.focus && node.label() == Some("Cancel") && !node.is_disabled()
            }));
            assert!(tree.nodes.iter().any(|(_, node)| {
                node.label() == Some("Replace plugin") && !node.is_disabled()
            }));
            assert!(
                tree.nodes
                    .iter()
                    .any(|(_, node)| { node.label() == Some("Replace installed plugin") })
            );
            assert!(
                tree.nodes
                    .iter()
                    .any(|(_, node)| node.value() == Some(TEXT))
            );

            let mut input = egui::RawInput::default();
            if let Some(key) = key {
                input.events.push(egui::Event::Key {
                    key,
                    physical_key: Some(key),
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                });
            } else {
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .events
                    .push(egui::ViewportEvent::Close);
            }
            let _ = draw(&mut installer, input);
            for _ in 0..2 {
                wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            installer.poll_task();
            let execution = installer.execution.as_ref().unwrap();
            assert!(execution.decision.is_none());
            assert_eq!(execution.cancelling, key.is_none());
            assert!(matches!(&execution.result, Some(Ok(()))));
            assert!(!installer.running());
            let output = draw(&mut installer, egui::RawInput::default());
            let nodes = output.platform_output.accesskit_update.unwrap().nodes;
            assert!(
                nodes
                    .iter()
                    .any(|(_, node)| node.value() == Some("Import cancelled"))
            );
            assert!(
                !nodes
                    .iter()
                    .any(|(_, node)| node.value() == Some("Setup completed"))
            );
        }
    }

    #[test]
    fn plugin_rollback_review_exposes_three_choices_and_defaults_to_cancel() {
        check_rollback_review(
            "fixture.plugin 2.0.0 → 1.0.0\nReplace the installed package and disable the plugin. Setup preserves the newer package and current settings.",
        );
    }

    #[test]
    fn missing_package_review_keeps_recovery_choices_reachable() {
        let candidate = embercord_core::packages::Manifest {
            id: "example-native".into(),
            name: "Example".into(),
            version: "1.0".into(),
            api_version: 1,
            architecture: "windows-x86_64".into(),
            sha256: "a".repeat(64),
            license: "MIT".into(),
            description: String::new(),
            options: Vec::new(),
            defaults: Default::default(),
        };
        check_rollback_review(&crate::missing_package_review(&candidate));
    }

    fn check_rollback_review(text: &str) {
        use std::{sync::mpsc, time::Duration};

        const TITLE: &str = "Roll back custom plugin";
        enum Input {
            OpenWithEnter,
            Key(egui::Key),
            Close,
            Button(&'static str),
        }
        let client = egui::Rect::from_min_size(egui::Pos2::ZERO, MIN_WINDOW_SIZE);
        let key = |key| egui::RawInput {
            events: vec![egui::Event::Key {
                key,
                physical_key: Some(key),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };

        for (input, expected) in [
            (
                Input::Button("Keep current settings"),
                PluginRollback::KeepCurrent,
            ),
            (
                Input::Button("Use saved settings"),
                PluginRollback::UseArchived,
            ),
            (Input::Button("Cancel"), PluginRollback::Cancel),
            (Input::OpenWithEnter, PluginRollback::Cancel),
            (Input::Key(egui::Key::Enter), PluginRollback::Cancel),
            (Input::Key(egui::Key::Escape), PluginRollback::Cancel),
            (Input::Close, PluginRollback::Cancel),
        ] {
            let (wake_tx, wake_rx) = mpsc::channel();
            let prompt = text.to_owned();
            let owner = setup_task::Owner::start(
                Box::new(move |interaction| {
                    assert_eq!(interaction.confirm_plugin_rollback(&prompt), expected);
                    Ok(())
                }),
                move || {
                    let _ = wake_tx.send(());
                },
            )
            .unwrap();
            wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();

            let ctx = egui::Context::default();
            configure_design(&ctx);
            ctx.enable_accesskit();
            let mut frame = eframe::Frame::_new_kittest();
            let mut installer = installer_with_context(&ctx, vec![]);
            installer.execution = Some(Execution {
                action: Action::ImportPlugin,
                owner: Some(owner),
                phase: "Inspecting the selected package.".into(),
                cancelling: false,
                decision: None,
                decision_focus: false,
                messages: Vec::new(),
                result: None,
            });
            let mut draw = |mut raw: egui::RawInput| {
                raw.screen_rect = Some(client);
                ctx.run_ui(raw, |ui| {
                    eframe::App::logic(&mut installer, &ctx, &mut frame);
                    eframe::App::ui(&mut installer, ui, &mut frame);
                })
            };

            if matches!(input, Input::OpenWithEnter) {
                let _ = draw(key(egui::Key::Enter));
            } else {
                let _ = draw(egui::RawInput::default());
                let output = draw(egui::RawInput::default());
                let tree = output.platform_output.accesskit_update.unwrap();
                assert!(
                    tree.nodes
                        .iter()
                        .any(|(_, node)| node.label() == Some(TITLE))
                );
                assert!(
                    tree.nodes
                        .iter()
                        .any(|(_, node)| node.value() == Some(text))
                );
                let button = |label| {
                    let (id, node) = tree
                        .nodes
                        .iter()
                        .find(|(id, node)| {
                            node.role() == egui::accesskit::Role::Button
                                && node.label() == Some(label)
                                && (label != "Cancel" || *id == tree.focus)
                        })
                        .unwrap_or_else(|| panic!("missing button {label}"));
                    assert!(!node.is_disabled());
                    let bounds = node.bounds().unwrap();
                    let rect = egui::Rect::from_min_max(
                        egui::pos2(bounds.x0 as f32, bounds.y0 as f32),
                        egui::pos2(bounds.x1 as f32, bounds.y1 as f32),
                    );
                    assert!(
                        client.contains_rect(rect),
                        "{label} is outside the viewport"
                    );
                    (*id, rect.center())
                };
                assert_eq!(button("Cancel").0, tree.focus);
                button("Keep current settings");
                button("Use saved settings");

                match input {
                    Input::Key(pressed) => {
                        let _ = draw(key(pressed));
                    }
                    Input::Close => {
                        let mut raw = egui::RawInput::default();
                        raw.viewports
                            .get_mut(&egui::ViewportId::ROOT)
                            .unwrap()
                            .events
                            .push(egui::ViewportEvent::Close);
                        let _ = draw(raw);
                    }
                    Input::Button(label) => {
                        let (_, pos) = button(label);
                        for pressed in [true, false] {
                            let _ = draw(egui::RawInput {
                                events: vec![
                                    egui::Event::PointerMoved(pos),
                                    egui::Event::PointerButton {
                                        pos,
                                        button: egui::PointerButton::Primary,
                                        pressed,
                                        modifiers: egui::Modifiers::NONE,
                                    },
                                ],
                                ..Default::default()
                            });
                        }
                    }
                    Input::OpenWithEnter => unreachable!(),
                }
            }

            wake_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            installer.poll_task();
            let execution = installer.execution.as_ref().unwrap();
            assert!(execution.decision.is_none());
            assert_eq!(execution.cancelling, matches!(input, Input::Close));
            assert!(matches!(execution.result, Some(Ok(()))));
            assert!(!installer.running());
        }
    }

    #[test]
    fn setup_controls_fit_and_are_reachable_at_200_percent_scale() {
        // A 1200 × 600 physical client leaves space on a 1280 × 720 desktop.
        let client_size = Vec2::new(600.0, 300.0);
        let pixels_per_point = 2.0;
        assert!(MIN_WINDOW_SIZE.x <= client_size.x && MIN_WINDOW_SIZE.y <= client_size.y);
        let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, client_size);
        let ctx = egui::Context::default();
        configure_design(&ctx);
        ctx.enable_accesskit();
        let mut frame = eframe::Frame::_new_kittest();
        let long_path = format!("C:/fixture/{}Discord.exe", "long-folder/".repeat(12));
        let mut installer = installer_with_context(&ctx, vec![target(&long_path)]);
        installer.input.installed = true;
        installer.input.versioned = true;
        installer.input.online_available = true;

        let mut draw = |installer: &mut Installer, events| {
            let mut input = egui::RawInput {
                screen_rect: Some(viewport),
                events,
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(pixels_per_point);
            ctx.run_ui(input, |ui| eframe::App::ui(installer, ui, &mut frame))
        };
        let button = |output: &egui::FullOutput, label: &str| {
            let (id, node) = output
                .platform_output
                .accesskit_update
                .as_ref()
                .unwrap()
                .nodes
                .iter()
                .find(|(_, node)| {
                    node.role() == egui::accesskit::Role::Button && node.label() == Some(label)
                })
                .unwrap_or_else(|| panic!("missing button {label}"));
            let bounds = node.bounds().unwrap();
            let rect = egui::Rect::from_min_max(
                egui::pos2(bounds.x0 as f32, bounds.y0 as f32),
                egui::pos2(bounds.x1 as f32, bounds.y1 as f32),
            );
            assert!(!node.is_disabled(), "{label} is disabled");
            assert!(
                rect.min.x >= viewport.min.x && rect.max.x <= viewport.max.x,
                "{label} extends beyond the client width: {rect:?}"
            );
            (*id, rect)
        };
        let pointer = |pos, pressed| {
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]
        };

        let _ = draw(&mut installer, vec![]);
        let mut output = draw(&mut installer, vec![]);
        assert_eq!(output.pixels_per_point, pixels_per_point);
        let (_, installation) = button(&output, "Installation");
        assert!(viewport.contains_rect(installation));
        for label in ["Custom plugins", "Diagnostics"] {
            let (_, rect) = button(&output, label);
            assert!(viewport.contains_rect(rect));
            assert_eq!(rect.center().y, installation.center().y);
        }

        for (label, page) in [
            ("Custom plugins", Page::Plugins),
            ("Installation", Page::Installation),
        ] {
            let (_, rect) = button(&output, label);
            let _ = draw(&mut installer, pointer(rect.center(), true));
            output = draw(&mut installer, pointer(rect.center(), false));
            assert!(installer.page == page, "could not open {label}");
        }
        for label in [
            "Repair launcher/Setup",
            "Uninstall",
            "Import custom plugin…",
            "Install current release online…",
        ] {
            button(&output, label);
        }

        let (repair_id, repair) = button(&output, "Repair client files…");
        assert!(repair.max.y > viewport.max.y);
        // Use the ordinary accessibility event to bring the action into the body viewport.
        let _ = draw(
            &mut installer,
            vec![egui::Event::AccessKitActionRequest(
                egui::accesskit::ActionRequest {
                    action: egui::accesskit::Action::ScrollIntoView,
                    target_tree: egui::accesskit::TreeId::ROOT,
                    target_node: repair_id,
                    data: None,
                },
            )],
        );
        let _ = draw(&mut installer, vec![]);
        output = draw(&mut installer, vec![]);
        let (_, repair) = button(&output, "Repair client files…");
        assert!(viewport.contains_rect(repair));

        let _ = draw(&mut installer, pointer(repair.center(), true));
        let _ = draw(&mut installer, pointer(repair.center(), false));
        assert!(installer.review_current(Action::RepairRuntime));
        output = draw(&mut installer, vec![]);
        let (_, back) = button(&output, "Back");
        let (_, confirm) = button(&output, "Continue");
        assert!(
            viewport.contains_rect(back),
            "Back is outside the viewport at {back:?}"
        );
        assert!(
            viewport.contains_rect(confirm),
            "Continue is outside the viewport at {confirm:?}"
        );
        let _ = draw(&mut installer, pointer(back.center(), true));
        let _ = draw(&mut installer, pointer(back.center(), false));
        assert!(installer.pending.is_none());
        assert!(installer.execution.is_none());

        installer.execution = Some(Execution {
            action: Action::Repair,
            owner: None,
            phase: "Local layout test".into(),
            cancelling: false,
            decision: Some(DecisionPrompt {
                id: 1,
                kind: DecisionKind::BootstrapRetry,
                text: "A very long recovery explanation. ".repeat(80),
            }),
            decision_focus: true,
            messages: Vec::new(),
            result: None,
        });
        let _ = draw(&mut installer, vec![]);
        output = draw(&mut installer, vec![]);
        let (_, cancel) = button(&output, "Cancel");
        let (_, retry) = button(&output, "Retry bootstrap files");
        assert!(viewport.contains_rect(cancel) && viewport.contains_rect(retry));
        let _ = draw(&mut installer, pointer(cancel.center(), true));
        let _ = draw(&mut installer, pointer(cancel.center(), false));
        let execution = installer.execution.as_ref().unwrap();
        assert!(execution.decision.is_none() && execution.owner.is_none());
    }

    #[test]
    fn setup_action_policy_distinguishes_existing_files_from_the_selected_target() {
        use Action::{ImportPlugin, Install, InstallOnline, Repair, RepairRuntime, Uninstall};

        let actions = [
            Install,
            Repair,
            RepairRuntime,
            Uninstall,
            ImportPlugin,
            InstallOnline,
        ];
        for (installed, versioned, compatible, incompatible, unselected) in [
            (
                false,
                false,
                &[Install, ImportPlugin, InstallOnline][..],
                &[ImportPlugin, InstallOnline][..],
                &[ImportPlugin][..],
            ),
            (
                true,
                false,
                &[Repair, Uninstall, ImportPlugin][..],
                &[Uninstall, ImportPlugin][..],
                &[Uninstall, ImportPlugin][..],
            ),
            (
                true,
                true,
                &[
                    Repair,
                    RepairRuntime,
                    Uninstall,
                    ImportPlugin,
                    InstallOnline,
                ][..],
                &[Repair, Uninstall, ImportPlugin, InstallOnline][..],
                &[Repair, Uninstall, ImportPlugin][..],
            ),
        ] {
            let mut installer = installer(vec![target("selected.exe")]);
            installer.input.installed = installed;
            installer.input.versioned = versioned;
            installer.input.online_available = true;
            let allowed = |installer: &Installer| {
                actions
                    .into_iter()
                    .filter(|action| installer.action_allowed(*action))
                    .collect::<Vec<_>>()
            };
            assert_eq!(allowed(&installer).as_slice(), compatible);
            installer.input.targets[0].compatibility =
                Compatibility::Incompatible("Fixture".into());
            assert_eq!(allowed(&installer).as_slice(), incompatible);
            installer.selected = None;
            assert_eq!(allowed(&installer).as_slice(), unselected);
        }
    }

    #[test]
    fn setup_action_policy_explains_unavailable_client_repair_without_hover() {
        let ctx = egui::Context::default();
        configure_design(&ctx);
        ctx.enable_accesskit();
        let mut installer = installer_with_context(&ctx, vec![target("supported.exe")]);
        installer.input.installed = true;
        installer.input.versioned = true;
        let reason = "Client file repair is unavailable: this Setup has no configured production signing trust.";
        installer.input.runtime_repair_readiness = Err(reason.into());

        assert!(installer.compatible());
        assert!(!installer.action_allowed(Action::RepairRuntime));
        installer.request(Action::RepairRuntime);
        assert!(installer.pending.is_none());
        assert!(installer.action_allowed(Action::Repair));
        assert!(installer.action_allowed(Action::Uninstall));

        let output = ctx.run_ui(egui::RawInput::default(), |ui| installer.actions(ui));
        let nodes = output.platform_output.accesskit_update.unwrap().nodes;
        assert!(nodes.iter().any(|(_, node)| {
            node.label() == Some("Repair client files…") && node.is_disabled()
        }));
        assert!(nodes.iter().any(|(_, node)| {
            node.role() == egui::accesskit::Role::Label && node.value() == Some(reason)
        }));
    }

    #[test]
    fn setup_action_policy_honors_the_compiled_development_repair_gate() {
        if env!("CARGO_PKG_VERSION").ends_with("-dev") {
            let mut installer = installer(vec![target("supported.exe")]);
            installer.input.versioned = true;
            installer.input.runtime_repair_readiness =
                crate::configured_runtime_repair_keys().map(|_| ());
            assert!(installer.input.runtime_repair_readiness.is_err());
            assert!(!installer.action_allowed(Action::RepairRuntime));
            assert!(installer.action_allowed(Action::Repair));
            assert!(installer.action_allowed(Action::Uninstall));
        }
    }

    #[test]
    fn setup_action_policy_rechecks_client_repair_after_target_refresh() {
        let ctx = egui::Context::default();
        for refreshed in [
            vec![],
            vec![Target {
                compatibility: Compatibility::Unverified("Verification expired".into()),
                ..target("selected.exe")
            }],
        ] {
            let mut installer = installer(vec![target("selected.exe")]);
            installer.input.installed = true;
            installer.input.versioned = true;
            installer.request(Action::RepairRuntime);
            assert!(installer.review_current(Action::RepairRuntime));

            installer.input.refresh = Some(Box::new(move || Ok(refreshed.clone())));
            installer.refresh();
            assert!(!installer.action_allowed(Action::RepairRuntime));
            installer.start(Action::RepairRuntime, &ctx);
            assert!(installer.pending.is_none());
            assert!(installer.execution.is_none());
            assert!(
                installer
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("no longer available"))
            );
            assert!(installer.action_allowed(Action::Repair));
            assert!(installer.action_allowed(Action::Uninstall));
        }
    }

    #[test]
    fn setup_action_policy_is_bound_to_the_reviewed_target_and_action() {
        use Action::*;
        let ctx = egui::Context::default();
        for action in [Install, Repair, RepairRuntime, InstallOnline] {
            let mut installer = installer(vec![target("first.exe"), target("other.exe")]);
            installer.input.installed = matches!(action, Repair | RepairRuntime);
            installer.input.versioned = action == RepairRuntime;
            installer.input.online_available = true;
            installer.execute = shared(Box::new(|_, _| panic!("unreviewed choice started")));
            installer.request(action);
            assert!(installer.review_current(action));
            assert!(!installer.review_current(ImportPlugin));
            installer.selected = Some(1);
            assert!(installer.action_allowed(action));
            assert!(!installer.review_current(action));
            installer.start(action, &ctx);
            assert!(installer.pending.is_none());
            assert!(installer.execution.is_none());
            assert!(installer.execute.is_some());
            installer.request(action);
            assert!(installer.review_current(action));
            installer.input.targets[1].version = "replacement".into();
            assert!(!installer.review_current(action));
        }
        let mut installer = installer(vec![target("first.exe")]);
        installer.input.versioned = true;
        installer.request(Repair);
        installer.selected = None;
        assert!(installer.review_current(Repair));
    }

    #[test]
    fn repair_copy_distinguishes_versioned_bootstrap_from_bundled_files() {
        assert_eq!(Action::Repair.flag(), "--repair");
        assert_eq!(Action::repair_button_label(true), "Repair launcher/Setup");
        assert_eq!(Action::Repair.title(true), "Repair launcher and Setup");
        assert!(
            Action::Repair
                .description(true)
                .contains("Choose Repair client files")
        );
        assert_eq!(Action::RepairRuntime.title(true), "Repair client files");

        assert_eq!(Action::repair_button_label(false), "Repair / Reinstall");
        assert_eq!(Action::Repair.title(false), "Repair / reinstall Embercord");
        assert!(
            Action::Repair
                .description(false)
                .contains("program files from this installer")
        );
    }

    #[test]
    fn refresh_preserves_exact_target_without_selecting_a_replacement() {
        let mut installer = installer(vec![target("selected.exe"), target("other.exe")]);
        installer.input.refresh = Some(Box::new(|| {
            Ok(vec![target("other.exe"), target("selected.exe")])
        }));
        installer.refresh();
        assert_eq!(installer.selected, Some(1));
        assert!(installer.compatible());

        installer.input.refresh = Some(Box::new(|| Ok(vec![target("other.exe")])));
        installer.refresh();
        assert_eq!(installer.selected, None);
        assert!(!installer.compatible());
        assert!(installer.notice.contains("Select an installation"));
        installer.refresh();
        assert_eq!(installer.selected, None);
    }

    #[test]
    fn failed_refresh_and_manual_inspection_invalidate_the_old_selection() {
        let mut installer = installer(vec![target("previous.exe")]);
        installer.input.refresh = Some(Box::new(|| Err("Discovery failed".into())));
        installer.refresh();
        assert!(!installer.compatible());
        assert_eq!(installer.error.as_deref(), Some("Discovery failed"));

        installer.selected = Some(0);
        installer.manual = "invalid.exe".into();
        installer.input.resolve_manual = Some(Box::new(|_| Err("Not a Phoenix executable".into())));
        installer.resolve_manual();
        assert!(!installer.compatible());
        assert_eq!(installer.selected, None);
        assert_eq!(
            installer.input.targets[0].executable,
            Path::new("previous.exe")
        );
        assert_eq!(installer.error.as_deref(), Some("Not a Phoenix executable"));

        installer.input.resolve_manual = Some(Box::new(|path| Ok(target(path.to_str().unwrap()))));
        installer.manual = "inspected.exe".into();
        installer.resolve_manual();
        assert!(installer.compatible());
        assert_eq!(
            installer.target().unwrap().executable,
            Path::new("inspected.exe")
        );
        assert!(installer.error.is_none());
    }

    #[test]
    fn online_review_reaches_candidate_check_without_bundled_compatibility() {
        let mut installer = installer(vec![target("selected-phoenix.exe")]);
        installer.input.targets[0].compatibility =
            Compatibility::Unverified("Bundled runtime has no support proof".into());
        // Simulates caller-owned stable source readiness, not production trust provisioning.
        installer.input.online_available = true;
        assert!(!installer.compatible());
        assert!(!installer.action_allowed(Action::Install));
        assert!(installer.action_allowed(Action::InstallOnline));
        installer.execute = shared(Box::new(|selection, _| {
            assert_eq!(selection.action, Action::InstallOnline);
            assert_eq!(
                selection.phoenix.as_deref(),
                Some(Path::new("selected-phoenix.exe"))
            );
            // This controller fixture stops at the authenticated backend boundary. It neither
            // supplies fake production trust nor treats the target as an accepted candidate.
            Err("signed candidate check boundary reached".into())
        }));
        installer.request(Action::InstallOnline);
        installer.start(Action::InstallOnline, &egui::Context::default());
        let events = installer
            .execution
            .as_mut()
            .unwrap()
            .owner
            .as_mut()
            .unwrap()
            .shutdown();
        installer.task_events(events);
        assert!(matches!(
            installer.execution.as_ref().unwrap().result.as_ref(),
            Some(Err(error)) if error == "signed candidate check boundary reached"
        ));
    }

    #[test]
    fn online_review_requires_source_readiness_and_preserved_selection() {
        let mut installer = installer(vec![target("selected-phoenix.exe")]);
        installer.execute = shared(Box::new(|_, _| panic!("unavailable online action started")));
        assert!(!installer.online_discovery_available());
        installer.start(Action::InstallOnline, &egui::Context::default());
        assert!(installer.execution.is_none());
        assert!(installer.execute.is_some());

        installer.input.online_available = true;
        installer.selected = None;
        assert!(!installer.online_discovery_available());
        installer.start(Action::InstallOnline, &egui::Context::default());
        assert!(installer.execution.is_none());
        assert!(installer.execute.is_some());
    }

    #[test]
    fn experimental_setup_exposes_only_signed_install_and_repair_routes() {
        let mut installer = installer(vec![target("phoenix.exe")]);
        installer.input.experimental = true;
        assert!(!installer.action_allowed(Action::ImportPlugin));
        assert!(installer.compatible());
        assert!(!installer.action_allowed(Action::Install));
        assert!(!installer.action_allowed(Action::InstallOnline));

        installer.input.online_available = true;
        assert!(installer.action_allowed(Action::InstallOnline));

        installer.input.installed = true;
        assert!(!installer.action_allowed(Action::Install));
        assert!(!installer.action_allowed(Action::Repair));
        assert!(!installer.action_allowed(Action::InstallOnline));
        assert!(installer.action_allowed(Action::Uninstall));

        installer.input.versioned = true;
        installer.input.targets[0].compatibility =
            Compatibility::Unverified("Bundled compatibility was never checked".into());
        assert!(installer.action_allowed(Action::InstallOnline));
        assert!(installer.action_allowed(Action::Repair));
        assert!(installer.action_allowed(Action::RepairRuntime));
        installer.request(Action::RepairRuntime);
        assert!(installer.review_current(Action::RepairRuntime));
        installer.selected = None;
        assert!(!installer.review_current(Action::RepairRuntime));
        assert!(installer.action_allowed(Action::Uninstall));
    }

    #[test]
    fn restart_requires_successful_configured_online_install_and_staged_event() {
        let ctx = egui::Context::default();
        let mut installer = installer(vec![target("phoenix.exe")]);
        assert!(!installer.restart_eligible());
        installer.input.experimental = true;
        installer.input.online_available = true;
        installer.execution = Some(Execution {
            action: Action::InstallOnline,
            owner: None,
            phase: String::new(),
            cancelling: false,
            decision: None,
            decision_focus: false,
            messages: Vec::new(),
            result: None,
        });
        assert!(!installer.restart_eligible());
        installer.task_events(vec![Event::Finished(Ok(()))]);
        assert!(installer.restart_eligible());
        installer.poll_restart(&ctx);
        assert!(matches!(installer.restart, Restart::Idle));

        installer.execution.as_mut().unwrap().cancelling = true;
        assert!(!installer.restart_eligible());
        installer.execution.as_mut().unwrap().cancelling = false;
        installer.task_events(vec![Event::Finished(Err("Setup failed".into()))]);
        assert!(!installer.restart_eligible());

        installer.execution.as_mut().unwrap().action = Action::RepairRuntime;
        installer.task_events(vec![Event::Finished(Ok(()))]);
        assert!(!installer.restart_eligible());
    }

    #[test]
    fn repair_runs_launcher_then_client_files_and_restarts_the_right_discord() {
        use Action::*;
        assert_eq!(RepairAll.steps(true), vec![Repair, RepairRuntime]);
        assert_eq!(RepairAll.steps(false), vec![Repair]);
        assert_eq!(Uninstall.steps(true), vec![Uninstall]);
        assert_eq!(InstallOnline.steps(true), vec![InstallOnline]);
        assert_eq!(RepairAll.relaunch(), Some(Relaunch::Embercord));
        assert_eq!(RepairRuntime.relaunch(), Some(Relaunch::Embercord));
        assert_eq!(Uninstall.relaunch(), Some(Relaunch::Discord));
        // Online install keeps Discord open and restarts it after the verified stage.
        assert_eq!(InstallOnline.relaunch(), None);
        assert_eq!(ImportPlugin.relaunch(), None);
    }

    #[test]
    fn main_screen_actions_run_without_a_review_step() {
        use std::sync::{Arc, Mutex};
        let mut installer = installer(vec![target("phoenix.exe")]);
        installer.input.experimental = true;
        installer.input.online_available = true;
        installer.input.versioned = true;
        installer.input.installed = true;
        assert_eq!(installer.install_reason(), None);
        assert_eq!(installer.repair_reason(), None);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        installer.execute = shared(Box::new(move |selection, _| {
            record.lock().unwrap().push((selection.action, selection.phoenix));
            Ok(())
        }));
        installer.run_now(Action::RepairAll, &egui::Context::default());
        assert!(installer.pending.is_none());
        let events = installer.execution.as_mut().unwrap().owner.as_mut().unwrap().shutdown();
        installer.task_events(events);
        assert!(matches!(installer.execution.as_ref().unwrap().result, Some(Ok(()))));
        let phoenix = Some(PathBuf::from("phoenix.exe"));
        assert_eq!(
            *seen.lock().unwrap(),
            vec![(Action::Repair, phoenix.clone()), (Action::RepairRuntime, phoenix)]
        );

        let mut fresh = installer_with_context(&egui::Context::default(), vec![target("phoenix.exe")]);
        fresh.input.experimental = true;
        fresh.input.online_available = true;
        assert_eq!(fresh.repair_reason(), Some("Embercord isn’t installed yet."));
        assert!(!fresh.action_allowed(Action::RepairAll));
        assert!(!fresh.action_allowed(Action::Uninstall));
        fresh.selected = None;
        assert_eq!(fresh.install_reason(), Some("Select Discord above."));
    }

    /// Build 25 regression: after Install finished, the result card replaced the whole window,
    /// navigation stayed disabled and the executor was consumed, so nothing could be clicked.
    #[test]
    fn finished_install_returns_to_an_interactive_main_screen() {
        use std::{
            sync::atomic::{AtomicBool, AtomicUsize, Ordering},
            time::{Duration, Instant},
        };
        let ctx = egui::Context::default();
        configure_design(&ctx);
        ctx.enable_accesskit();
        let mut frame = eframe::Frame::_new_kittest();
        let mut installer = installer_with_context(&ctx, vec![target("phoenix.exe")]);
        installer.input.experimental = true;
        installer.input.online_available = true;
        let installed = Arc::new(AtomicBool::new(false));
        let runs = Arc::new(AtomicUsize::new(0));
        let (done, seen) = (Arc::clone(&installed), Arc::clone(&installed));
        let counter = Arc::clone(&runs);
        installer.input.reload = Some(Box::new(move || {
            let installed = seen.load(Ordering::SeqCst);
            Ok(InstallState {
                installed,
                versioned: installed,
                installation_status: String::new(),
            })
        }));
        installer.execute = shared(Box::new(move |_, interaction| {
            counter.fetch_add(1, Ordering::SeqCst);
            done.store(true, Ordering::SeqCst);
            interaction.message("Embercord installed", "Discord restarts with Embercord.", false);
            Ok(())
        }));
        let client = egui::Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(940.0, 700.0));
        let mut draw = |installer: &mut Installer| {
            let raw = egui::RawInput {
                screen_rect: Some(client),
                ..Default::default()
            };
            ctx.run_ui(raw, |ui| {
                eframe::App::logic(installer, &ctx, &mut frame);
                eframe::App::ui(installer, ui, &mut frame);
            })
        };
        let mut settle = |installer: &mut Installer| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while installer.busy() {
                assert!(Instant::now() < deadline, "the task never finished");
                let _ = draw(installer);
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = draw(installer);
            draw(installer).platform_output.accesskit_update.unwrap()
        };

        installer.run_now(Action::InstallOnline, &ctx);
        assert!(installer.busy());
        let tree = settle(&mut installer);
        assert!(!installer.running() && !installer.restart_active());
        assert!(installer.input.versioned, "the main screen did not re-read the installation");
        assert!(installer.error.is_none());
        let enabled = |label: &str| {
            tree.nodes
                .iter()
                .find(|(_, node)| {
                    node.role() == egui::accesskit::Role::Button && node.label() == Some(label)
                })
                .map(|(_, node)| !node.is_disabled())
        };
        // Install became Update; Repair, Uninstall, navigation and Dismiss all respond.
        for label in ["Update", "Repair", "Uninstall", "Diagnostics", "Dismiss"] {
            assert_eq!(enabled(label), Some(true), "{label} is missing or disabled");
        }
        assert_eq!(enabled("Install"), None);
        assert!(tree.nodes.iter().any(|(_, node)| {
            node.label() == Some("Embercord installed") || node.value() == Some("Embercord installed")
        }));

        // The same window runs a second action.
        installer.run_now(Action::RepairAll, &ctx);
        assert!(installer.busy());
        let _ = settle(&mut installer);
        // Repair runs the launcher step and the client-files step.
        assert_eq!(runs.load(Ordering::SeqCst), 3);
        assert!(installer.action_allowed(Action::Uninstall));
    }

    /// Renders the main screen to a PPM. Run one state at a time with
    /// EMBERCORD_SETUP_SNAPSHOT=<file.ppm> and EMBERCORD_SETUP_SNAPSHOT_STATE=fresh|installed|untested|after-install.
    #[test]
    #[ignore = "opt-in snapshot of the main screen; opens a window, no installation I/O"]
    fn main_screen_snapshot() {
        let state = std::env::var("EMBERCORD_SETUP_SNAPSHOT_STATE").unwrap();
        assert!(std::env::var_os("EMBERCORD_SETUP_SNAPSHOT").is_some());
        let tested = Target {
            name: "Discord Phoenix".into(),
            version: "2.0".into(),
            executable: r"C:\Users\you\AppData\Local\DiscordPhoenix\Discord.exe".into(),
            compatibility: Compatibility::Supported,
            embercord_state: String::new(),
        };
        let untested = Target {
            name: "Discord Phoenix".into(),
            version: "2.1".into(),
            executable: r"D:\Apps\DiscordPhoenix\Discord.exe".into(),
            compatibility: Compatibility::Unverified("untested".into()),
            embercord_state: String::new(),
        };
        let installed = state == "installed" || state == "after-install";
        let targets = if state == "untested" { vec![untested, tested] } else { vec![tested, untested] };
        run(
            Input {
                preview: false,
                experimental: true,
                targets,
                installation_status: String::new(),
                installed,
                versioned: installed,
                runtime_repair_readiness: Ok(()),
                online_available: true,
                online_unavailable_reason: String::new(),
                refresh: Some(Box::new(|| Err("snapshot".into()))),
                resolve_manual: Some(Box::new(|_| Err("snapshot".into()))),
                reload: None,
            },
            Box::new(|_, _| panic!("the snapshot never starts an action")),
        )
        .unwrap();
    }

    #[test]
    #[ignore = "opt-in manual no-I/O preview of the persistent Setup window"]
    fn persistent_window_no_io_preview() {
        use crate::online_ui::{TaskKind, TaskOutcome};
        use std::{
            sync::atomic::Ordering,
            time::{Duration, Instant},
        };
        assert_eq!(
            std::env::var("EMBERCORD_SETUP_GUI_FIXTURE").as_deref(),
            Ok("preview"),
            "Set EMBERCORD_SETUP_GUI_FIXTURE=preview for this manual no-I/O fixture."
        );
        let outcome = run(
            Input {
                preview: true,
                experimental: false,
                targets: Vec::new(),
                installation_status: "No-I/O test fixture — no real installation is inspected or changed.".into(),
                installed: false,
                versioned: false,
                runtime_repair_readiness: Err("No installation backend exists in this fixture.".into()),
                online_available: false,
                online_unavailable_reason: "No network or installation backend exists in this fixture.".into(),
                refresh: None,
                resolve_manual: None,
                reload: None,
            },
            Box::new(|_, interaction| {
                interaction.prepare(
                    TaskKind::NoIoPreview,
                    Box::new(|cancelled| {
                        let deadline = Instant::now() + Duration::from_secs(30);
                        while Instant::now() < deadline {
                            if cancelled.load(Ordering::Relaxed) {
                                // Keep the cancelling state visible for the manual observation.
                                std::thread::park_timeout(Duration::from_secs(2));
                                return Err("No-I/O preview cancelled safely. No installation, settings, shortcuts, registry, plugin or network operations were performed.".into());
                            }
                            std::thread::park_timeout(Duration::from_millis(50));
                        }
                        Ok(TaskOutcome::OnlineInstall(crate::online::InstallOutcome::BootstrapVerified {
                            runtime: embercord_core::release_transaction::StageOutcome::AlreadyCurrent,
                        }))
                    }),
                )?;
                interaction.message(
                    "No-I/O preview completed",
                    "The bounded fake worker finished in this window. No installation, settings, shortcuts, registry, plugin or network operations were performed.",
                    false,
                );
                Ok(())
            }),
        ).unwrap();
        assert!(
            !matches!(outcome, Outcome::Closed),
            "Start the preview before closing its window."
        );
    }
}

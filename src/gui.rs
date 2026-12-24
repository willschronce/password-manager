// Release builds on Windows hide the console window; debug builds keep it so
// errors are visible.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::mpsc::{self, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui;
use include_dir::{Dir, include_dir};
use zeroize::Zeroizing;

use password_manager::{
    DEFAULT_IDLE_TIMEOUT, Entry, HARDWARE_KEY_SUPPORTED, HardwareKey, HardwareMethod, KdfParams,
    PasswordOptions, Session, Vault, VaultError, backup, browser, clipboard, connect_hardware_key,
    default_hardware_method, generate_password_with, health, location,
};

const MIN_MASTER_LENGTH: usize = 12;

const HIDDEN: &str = "••••••••••••";

const VALUE_WIDTH: f32 = 240.0;

static EXTENSION_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/extension");

#[derive(Clone, Copy)]
enum ExtensionFlavor {
    Chromium,
    Firefox,
}

impl ExtensionFlavor {
    fn folder(self) -> &'static str {
        match self {
            ExtensionFlavor::Chromium => "pm-extension-chrome",
            ExtensionFlavor::Firefox => "pm-extension-firefox",
        }
    }
}

fn save_extension(parent: &std::path::Path, flavor: ExtensionFlavor) -> std::io::Result<PathBuf> {
    let dest = parent.join(flavor.folder());
    if dest.exists() {
        std::fs::remove_dir_all(&dest)?;
    }
    std::fs::create_dir_all(&dest)?;
    for file in embedded_files(&EXTENSION_FILES) {
        let rel = file.path();
        let out_rel: &std::path::Path = match rel.to_string_lossy().as_ref() {
            "README.md" => continue,
            "manifest.firefox.json" => match flavor {
                ExtensionFlavor::Firefox => std::path::Path::new("manifest.json"),
                ExtensionFlavor::Chromium => continue,
            },
            "manifest.json" => match flavor {
                ExtensionFlavor::Firefox => continue,
                ExtensionFlavor::Chromium => rel,
            },
            _ => rel,
        };
        let out = dest.join(out_rel);
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out, file.contents())?;
    }
    Ok(dest)
}

fn embedded_files<'a>(dir: &'a Dir<'a>) -> Vec<&'a include_dir::File<'a>> {
    let mut files: Vec<&include_dir::File> = dir.files().collect();
    for sub in dir.dirs() {
        files.extend(embedded_files(sub));
    }
    files
}

fn extension_save_parent() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf))
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

// The Windows system tray.
//
// On Windows the app lives in the tray (the little icons next to the clock)
// instead of sitting in the taskbar all the time. The window starts hidden;
// a left-click on the tray icon opens it, closing the window hides it back to
// the tray (and locks the vault), and a right-click menu has Show and Quit.
//
// All of this is Windows-only. On macOS and Linux the app is an ordinary
// window: nothing in this module is compiled there, so those builds need no
// extra system libraries.
#[cfg(windows)]
mod tray {
    use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    pub enum Action {
        None,
        Show,
        Quit,
    }

    pub struct Tray {
        _icon: TrayIcon,
        show_id: MenuId,
        quit_id: MenuId,
    }

    impl Tray {
        pub fn new() -> Option<Tray> {
            let show = MenuItem::new("Show Password Manager", true, None);
            let quit = MenuItem::new("Quit", true, None);
            let show_id = show.id().clone();
            let quit_id = quit.id().clone();

            let menu = Menu::new();
            menu.append(&show).ok()?;
            menu.append(&PredefinedMenuItem::separator()).ok()?;
            menu.append(&quit).ok()?;

            let icon = TrayIconBuilder::new()
                .with_tooltip("Password Manager")
                .with_icon(logo_icon())
                .with_menu(Box::new(menu))
                // Left-click opens the window; the menu is for right-click only.
                .with_menu_on_left_click(false)
                .build()
                .ok()?;

            Some(Tray { _icon: icon, show_id, quit_id })
        }

        pub fn poll(&self) -> Action {
            // Menu choices first (Show / Quit).
            while let Ok(event) = MenuEvent::receiver().try_recv() {
                if event.id == self.quit_id {
                    return Action::Quit;
                }
                if event.id == self.show_id {
                    return Action::Show;
                }
            }
            // A left-click (on the icon itself) opens the window.
            while let Ok(event) = TrayIconEvent::receiver().try_recv() {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    return Action::Show;
                }
            }
            Action::None
        }
    }

    fn logo_icon() -> Icon {
        const SIZE: u32 = 32;
        // from_rgba only fails if the pixel count doesn't match the size,
        // which it always does here.
        Icon::from_rgba(password_manager::logo::rgba(SIZE), SIZE, SIZE).expect("32x32 icon")
    }
}

fn main() -> eframe::Result {
    // An optional file name after the program name picks the vault file.
    let startup = location::startup(std::env::args_os().nth(1).map(PathBuf::from));
    let vault_path = startup.vault.display().to_string();

    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Password Manager")
        .with_inner_size([860.0, 560.0])
        .with_min_inner_size([600.0, 420.0])
        .with_icon(egui::IconData {
            rgba: password_manager::logo::rgba(256),
            width: 256,
            height: 256,
        });

    // On Windows the app starts hidden in the system tray; the tray icon
    // opens the window. Everywhere else it opens as a normal window.
    #[cfg(windows)]
    {
        viewport = viewport.with_visible(false);
    }

    let options = eframe::NativeOptions { viewport, ..Default::default() };

    eframe::run_native(
        "Password Manager",
        options,
        Box::new(move |_creation_context| {
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut app = App::new(vault_path);
            app.moved_notice = startup.message;
            // The tray icon has to be made on the window's own thread.
            #[cfg(windows)]
            {
                app.tray = tray::Tray::new();
            }
            Ok(Box::new(app))
        }),
    )
}

// The app's state: everything the window needs to remember between redraws.

struct App {
    vault_path: String,
    backup_dir: PathBuf,
    moved_notice: Option<String>,
    start_new: bool,
    show_restore: bool,
    session: Option<Session>,
    lock_screen: LockScreen,
    main_screen: MainScreen,
    working: Option<Working>,
    copied: Option<Copied>,
    connector: Option<browser::ConnectorServer>,
    #[cfg(windows)]
    tray: Option<tray::Tray>,
    #[cfg(windows)]
    visible: bool,
    #[cfg(windows)]
    quitting: bool,
    #[cfg(windows)]
    compact: bool,
}

#[derive(Default)]
struct LockScreen {
    master: Zeroizing<String>,
    confirm: Zeroizing<String>,
    use_hardware_key: bool,
    error: Option<String>,
    notice: Option<String>,
    focus_password: bool,
}

#[derive(Default)]
struct MainScreen {
    search: String,
    selected: Option<String>,
    show_password: bool,
    editor: Option<Editor>,
    confirm_delete: Option<String>,
    message: Option<(String, bool)>,
    unsaved: bool,
    health: Option<HealthView>,
    connector_panel: bool,
    restore_panel: bool,
    sync_panel: bool,
    sync: SyncView,
    /// `Some` while the import pop-up is open.
    import: Option<ImportView>,
}

/// The import pop-up: the question before importing, then a reminder after.
enum ImportView {
    Preview { file: String, plan: password_manager::import::ImportPlan },
    Done { file: String, added: usize },
}

#[derive(Default)]
struct SyncView {
    server: String,
    status: SyncStatus,
}

#[derive(Default)]
enum SyncStatus {
    #[default]
    Idle,
    Running(mpsc::Receiver<SyncReply>),
    Done(String),
    Conflict,
    Failed(String),
}

enum SyncReply {
    Done { line: String, relock: bool },
    Conflict,
    Failed(String),
}

#[derive(Default)]
struct HealthView {
    report: Vec<health::EntryHealth>,
    breach: BreachStatus,
}

#[derive(Default)]
enum BreachStatus {
    #[default]
    Idle,
    Running(mpsc::Receiver<Result<Vec<(String, u64)>, String>>),
    Done {
        checked: usize,
        breached: usize,
        unchecked: usize,
    },
    Failed(String),
}

struct Editor {
    original_name: Option<String>,
    entry: Entry,
    show_password: bool,
    generate_length: usize,
    gen_digits: bool,
    gen_symbols: bool,
    error: Option<String>,
    focus_name: bool,
}

struct Working {
    result: mpsc::Receiver<Result<Vault, String>>,
    message: &'static str,
}

struct Copied {
    clipboard: arboard::Clipboard,
    secret: Zeroizing<String>,
    clear_at: Instant,
}

impl Drop for Copied {
    fn drop(&mut self) {
        clipboard::clear_if_still(&mut self.clipboard, &self.secret);
    }
}

enum Action {
    Lock,
    Select(String),
    NewLogin,
    Edit(String),
    AskDelete(String),
    Delete(String),
    CopyPassword(String),
    CopyUsername(String),
    CopyTotp(String),
    SaveEditor,
    CancelEditor,
    SaveAgain,
    ShowRestorePanel,
    HideRestorePanel,
    Restore(PathBuf),
    ShowHealth,
    HideHealth,
    CheckBreaches,
    ShowConnectorPanel,
    HideConnectorPanel,
    StartConnector,
    StopConnector,
    CopyConnectorToken,
    SaveExtensionChrome,
    SaveExtensionFirefox,
    Import,
    ConfirmImport,
    CloseImport,
    ShowSyncPanel,
    HideSyncPanel,
    SyncNow,
    SyncKeepMine,
    SyncKeepServer,
}

#[cfg(windows)]
const FLYOUT_SIZE: [f32; 2] = [360.0, 470.0];
#[cfg(windows)]
const FULL_SIZE: [f32; 2] = [860.0, 560.0];

#[cfg(windows)]
fn flyout_position(monitor: egui::Vec2, window: egui::Vec2) -> egui::Pos2 {
    const EDGE: f32 = 12.0; // gap from the screen edge
    const TASKBAR: f32 = 48.0; // room for a typical Windows taskbar
    let x = (monitor.x - window.x - EDGE).max(EDGE);
    let y = (monitor.y - window.y - TASKBAR - EDGE).max(EDGE);
    egui::pos2(x, y)
}

impl App {
    fn new(vault_path: String) -> App {
        App {
            vault_path,
            backup_dir: backup::default_dir(),
            moved_notice: None,
            start_new: false,
            show_restore: false,
            session: None,
            lock_screen: LockScreen { focus_password: true, ..LockScreen::default() },
            main_screen: MainScreen::default(),
            working: None,
            copied: None,
            connector: None,
            #[cfg(windows)]
            tray: None,
            #[cfg(windows)]
            visible: false,
            #[cfg(windows)]
            quitting: false,
            #[cfg(windows)]
            compact: true,
        }
    }

    fn restore(&mut self, chosen: &std::path::Path) {
        let path = self.path();
        let when = backup::list(&path, &self.backup_dir)
            .iter()
            .find(|b| b.path == chosen)
            .map(|b| backup::label(b.made))
            .unwrap_or_default();
        match backup::restore(&path, &self.backup_dir, chosen) {
            Ok(()) => {
                self.lock_screen.error = None;
                self.lock(Some(format!(
                    "Restored the backup from {when}. Unlock it with the master password you \
                     had then."
                )));
            }
            Err(e) => {
                let message = format!("Couldn't restore that backup: {}", sentence(&e.to_string()));
                if self.session.is_some() {
                    self.main_screen.restore_panel = false;
                    self.main_screen.message = Some((message, true));
                } else {
                    self.lock_screen.error = Some(message);
                }
            }
        }
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(self.vault_path.trim())
    }

    fn lock(&mut self, notice: Option<String>) {
        if let Some(mut session) = self.session.take() {
            session.lock();
        }
        self.main_screen = MainScreen::default();
        self.show_restore = false;
        self.start_new = false;
        self.copied = None;
        // Dropping the connector stops its thread and wipes the login snapshot,
        // so nothing is served once the vault is locked.
        self.connector = None;
        self.lock_screen.notice = notice;
        self.lock_screen.focus_password = true;
    }

    // The system tray (Windows only)

    #[cfg(windows)]
    fn handle_tray(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;

        // No tray icon means there's nowhere to hide to, so show the window.
        if self.tray.is_none() && !self.visible {
            self.show_window(ctx);
        }

        // A tray click or menu choice. Poll into a value first so we're not
        // still borrowing `self.tray` when we call `self` methods below.
        if let Some(action) = self.tray.as_ref().map(tray::Tray::poll) {
            match action {
                tray::Action::Show => self.show_window(ctx),
                tray::Action::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                tray::Action::None => {}
            }
        }

        // The window's X button hides back to the tray instead of quitting,
        // unless the user chose Quit from the menu.
        if self.tray.is_some() && !self.quitting && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.hide_window(ctx);
        }

        // Keep getting woken while hidden so a tray click opens the window
        // without a noticeable delay.
        ctx.request_repaint_after(Duration::from_millis(200));
    }

    #[cfg(windows)]
    fn show_window(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
        self.visible = true;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        self.enter_compact(ctx);
    }

    #[cfg(windows)]
    fn enter_compact(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
        self.compact = true;
        let size = egui::Vec2::from(FLYOUT_SIZE);
        // The startup minimum is for the full app; the flyout is smaller, so
        // lower it first or the resize below is clamped.
        ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(egui::vec2(300.0, 340.0)));
        ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
        ctx.send_viewport_cmd(ViewportCommand::WindowLevel(
            egui::viewport::WindowLevel::AlwaysOnTop,
        ));
        if let Some(monitor) = ctx.input(|i| i.viewport().monitor_size) {
            ctx.send_viewport_cmd(ViewportCommand::OuterPosition(flyout_position(monitor, size)));
        }
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    #[cfg(windows)]
    fn enter_full(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
        self.compact = false;
        let size = egui::Vec2::from(FULL_SIZE);
        ctx.send_viewport_cmd(ViewportCommand::WindowLevel(egui::viewport::WindowLevel::Normal));
        ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(egui::vec2(600.0, 420.0)));
        ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
        if let Some(monitor) = ctx.input(|i| i.viewport().monitor_size) {
            let x = ((monitor.x - size.x) / 2.0).max(0.0);
            let y = ((monitor.y - size.y) / 2.0).max(0.0);
            ctx.send_viewport_cmd(ViewportCommand::OuterPosition(egui::pos2(x, y)));
        }
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    #[cfg(windows)]
    fn hide_window(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
        self.visible = false;
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        self.lock(None);
    }

    // Unlocking and creating

    fn start_unlock(&mut self, ctx: &egui::Context) {
        let path = self.path();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.lock_screen.error = Some(format!("Couldn't read {}: {e}", path.display()));
                return;
            }
        };
        let method: Option<HardwareMethod> = match Vault::hardware_method(&bytes) {
            Ok(method) => method,
            Err(e) => {
                self.lock_screen.error = Some(sentence(&e.to_string()));
                return;
            }
        };

        // Take the password out of the text box (this also empties the box).
        let master = std::mem::take(&mut self.lock_screen.master);
        let message = if method.is_some() {
            "Unlocking. If your security key is blinking, touch it."
        } else {
            "Unlocking..."
        };
        self.run_in_background(ctx, message, move || {
            let key: Option<Box<dyn HardwareKey>> = match method {
                Some(method) => Some(connect_hardware_key(method)?),
                None => None,
            };
            Vault::unlock_with_key(&bytes, &master, key.as_deref())
        });
    }

    fn start_create(&mut self, ctx: &egui::Context) {
        let path = self.path();
        let screen = &mut self.lock_screen;
        if screen.master.chars().count() < MIN_MASTER_LENGTH {
            screen.error = Some(format!(
                "Please use at least {MIN_MASTER_LENGTH} characters. A few random words work well."
            ));
            return;
        }
        if screen.master.as_str() != screen.confirm.as_str() {
            screen.error = Some("The two passwords don't match.".to_string());
            return;
        }

        let master = std::mem::take(&mut screen.master);
        screen.confirm = Zeroizing::default();
        let use_key = screen.use_hardware_key;
        let message = if use_key {
            "Setting up your password file. If your security key is blinking, touch it."
        } else {
            "Setting up your password file..."
        };
        self.run_in_background(ctx, message, move || {
            let key: Option<Box<dyn HardwareKey>> =
                if use_key { Some(connect_hardware_key(default_hardware_method())?) } else { None };
            let vault = Vault::create_with_key(&master, KdfParams::recommended(), key.as_deref())?;
            // Check again right before saving, so we never replace a vault
            // that appeared in the meantime.
            if path.exists() {
                return Err(VaultError::Internal("a file with that name already exists"));
            }
            vault.save_to_file(&path)?;
            Ok(vault)
        });
    }

    fn run_in_background(
        &mut self,
        ctx: &egui::Context,
        message: &'static str,
        work: impl FnOnce() -> Result<Vault, VaultError> + Send + 'static,
    ) {
        self.lock_screen.error = None;
        self.lock_screen.notice = None;
        let (sender, receiver) = mpsc::channel();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let result = work().map_err(|e| sentence(&e.to_string()));
            let _ = sender.send(result);
            ctx.request_repaint(); // wake the window up to show the result
        });
        self.working = Some(Working { result: receiver, message });
    }

    fn check_background_work(&mut self) {
        let Some(working) = &self.working else { return };
        let result = match working.result.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return, // still busy
            Err(TryRecvError::Disconnected) => {
                Err("Something went wrong. Please try again.".into())
            }
        };
        self.working = None;
        match result {
            Ok(vault) => {
                self.session = Some(Session::new(vault, DEFAULT_IDLE_TIMEOUT));
                self.main_screen = MainScreen::default();
            }
            Err(error) => {
                self.lock_screen.error = Some(error);
                self.lock_screen.focus_password = true;
            }
        }
    }

    fn check_breach_work(&mut self) {
        let Some(hv) = self.main_screen.health.as_mut() else {
            return;
        };
        let BreachStatus::Running(receiver) = &hv.breach else {
            return;
        };
        match receiver.try_recv() {
            Ok(Ok(results)) => {
                let total = hv.report.len();
                let counts: std::collections::HashMap<String, u64> = results.into_iter().collect();
                let mut answered = 0;
                for row in hv.report.iter_mut() {
                    if let Some(&count) = counts.get(&row.name) {
                        row.breached = Some(count);
                        answered += 1;
                    }
                }
                let breached =
                    hv.report.iter().filter(|r| r.breached.is_some_and(|c| c > 0)).count();
                hv.breach =
                    BreachStatus::Done { checked: answered, breached, unchecked: total - answered };
            }
            Ok(Err(message)) => hv.breach = BreachStatus::Failed(message),
            Err(TryRecvError::Empty) => {} // still working
            Err(TryRecvError::Disconnected) => {
                hv.breach = BreachStatus::Failed("The breach check stopped unexpectedly.".into());
            }
        }
    }

    fn check_sync_work(&mut self) {
        let reply = match &self.main_screen.sync.status {
            SyncStatus::Running(receiver) => match receiver.try_recv() {
                Ok(reply) => reply,
                Err(TryRecvError::Empty) => return, // still working
                Err(TryRecvError::Disconnected) => {
                    SyncReply::Failed("The sync stopped unexpectedly.".into())
                }
            },
            _ => return,
        };
        match reply {
            SyncReply::Done { line, relock: false } => {
                self.main_screen.sync.status = SyncStatus::Done(line);
            }
            SyncReply::Done { line, relock: true } => {
                self.lock(Some(format!("{line} Unlock again to see the latest.")));
            }
            SyncReply::Conflict => self.main_screen.sync.status = SyncStatus::Conflict,
            SyncReply::Failed(err) => self.main_screen.sync.status = SyncStatus::Failed(err),
        }
    }

    // The lock screen

    fn lock_screen_ui(&mut self, ui: &mut egui::Ui) {
        let busy = self.working.is_some();
        let exists = self.path().is_file();
        let backups = backup::list(&self.path(), &self.backup_dir);
        let mut restore_clicked = None;
        let mut unlock_clicked = false;
        let mut create_clicked = false;

        ui.add_space(48.0);
        ui.vertical_centered(|ui| {
            ui.heading(egui::RichText::new("Password Manager").size(28.0).strong());
            ui.label("Your passwords, in one encrypted file on your own computer.");
        });
        ui.add_space(28.0);

        // A fixed-width column in the middle of the window.
        let width = 340.0_f32.min(ui.available_width());
        ui.horizontal(|ui| {
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            ui.vertical(|ui| {
                ui.set_width(width);
                let screen = &mut self.lock_screen;

                ui.label("Password file");
                let path_box = ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut self.vault_path).desired_width(width),
                );
                if path_box.changed() {
                    self.start_new = false;
                    self.show_restore = false;
                }
                if let Some(moved) = &self.moved_notice {
                    ui.label(moved);
                }
                ui.add_space(10.0);

                if exists {
                    ui.label("Master password");
                    let response = ui.add_enabled(
                        !busy,
                        egui::TextEdit::singleline(&mut *screen.master)
                            .password(true)
                            .desired_width(width),
                    );
                    if !busy && screen.focus_password {
                        response.request_focus();
                        screen.focus_password = false;
                    }
                    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        unlock_clicked = true;
                    }
                    ui.add_space(10.0);
                    unlock_clicked |= big_button(ui, !busy, "Unlock");
                    if !backups.is_empty() {
                        ui.add_space(6.0);
                        ui.toggle_value(&mut self.show_restore, "Restore from backup");
                        if self.show_restore {
                            restore_clicked = backup_list(ui, &backups, None, !busy);
                        }
                    }
                } else if !backups.is_empty() && !self.start_new {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        "Your password file is missing from this location, but there are backups \
                         of it. Restore one instead of starting over.",
                    );
                    ui.add_space(8.0);
                    restore_clicked = backup_list(ui, &backups, None, !busy);
                    ui.add_space(12.0);
                    if ui.button("Start a new, empty password file instead").clicked() {
                        self.start_new = true;
                    }
                } else {
                    ui.label("There's no password file here yet, so you'll set up a new one.");
                    ui.add_space(6.0);
                    ui.label("Choose a master password");
                    let response = ui.add_enabled(
                        !busy,
                        egui::TextEdit::singleline(&mut *screen.master)
                            .password(true)
                            .desired_width(width),
                    );
                    if !busy && screen.focus_password {
                        response.request_focus();
                        screen.focus_password = false;
                    }
                    ui.label("Type it again");
                    let response = ui.add_enabled(
                        !busy,
                        egui::TextEdit::singleline(&mut *screen.confirm)
                            .password(true)
                            .desired_width(width),
                    );
                    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        create_clicked = true;
                    }
                    ui.weak(format!(
                        "At least {MIN_MASTER_LENGTH} characters. A few random words work well. \
                         There's no way to recover it if you forget it."
                    ));
                    if HARDWARE_KEY_SUPPORTED {
                        ui.add_enabled(
                            !busy,
                            egui::Checkbox::new(
                                &mut screen.use_hardware_key,
                                "Also require my security key (experimental)",
                            ),
                        );
                    } else {
                        // This build has no security-key support, so don't offer
                        // a box that can't work. Say how to get a build that does.
                        screen.use_hardware_key = false;
                        ui.weak(
                            "Security-key support isn't in this build. To add it, rebuild with \
                             cargo build --release --features fido2.",
                        );
                    }
                    ui.add_space(10.0);
                    create_clicked |= big_button(ui, !busy, "Set up my passwords");
                }

                ui.add_space(12.0);
                if let Some(working) = &self.working {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(working.message);
                    });
                }
                if let Some(error) = &screen.error {
                    ui.colored_label(ui.visuals().error_fg_color, error);
                }
                if let Some(notice) = &screen.notice {
                    ui.label(notice);
                }
            });
        });

        if !busy && unlock_clicked {
            self.start_unlock(ui.ctx());
        }
        if !busy && create_clicked {
            self.start_create(ui.ctx());
        }
        if let Some(chosen) = restore_clicked {
            self.restore(&chosen);
        }
    }

    // The compact flyout (Windows only)

    #[cfg(windows)]
    fn compact_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut actions: Vec<Action> = Vec::new();
        let mut open_full = false;
        let mut unlock = false;

        egui::CentralPanel::default_margins().show(ui, |ui| {
            let busy = self.working.is_some();
            let App {
                session,
                main_screen: screen,
                lock_screen,
                copied,
                vault_path,
                backup_dir,
                moved_notice,
                ..
            } = self;

            // Header: the name, with Lock and Open full app on the right.
            ui.horizontal(|ui| {
                ui.heading("pm");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Open full app").clicked() {
                        open_full = true;
                    }
                    if session.is_some() && ui.small_button("Lock").clicked() {
                        actions.push(Action::Lock);
                    }
                });
            });
            ui.separator();
            ui.add_space(4.0);

            if let Some(session) = session.as_mut() {
                // Unlocked: search and a list of logins with copy buttons.
                let Some(vault) = session.peek() else { return };

                ui.add(
                    egui::TextEdit::singleline(&mut screen.search)
                        .hint_text("Search")
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(6.0);

                let mut logins: Vec<&Entry> =
                    vault.entries().iter().filter(|e| matches_search(e, &screen.search)).collect();
                logins.sort_by_key(|e| e.name.to_lowercase());

                if logins.is_empty() {
                    ui.weak("No matching logins.");
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for entry in logins {
                            ui.label(egui::RichText::new(&entry.name).strong());
                            ui.horizontal(|ui| {
                                if ui.small_button("Username").clicked() {
                                    actions.push(Action::CopyUsername(entry.name.clone()));
                                }
                                if ui.small_button("Password").clicked() {
                                    actions.push(Action::CopyPassword(entry.name.clone()));
                                }
                                if !entry.totp_secret.is_empty()
                                    && ui.small_button("2FA code").clicked()
                                {
                                    actions.push(Action::CopyTotp(entry.name.clone()));
                                }
                            });
                            ui.add_space(2.0);
                            ui.separator();
                        }
                    });
                }

                // A short line so a copy is never silent.
                if let Some(copied) = copied.as_ref() {
                    let left = copied.clear_at.saturating_duration_since(Instant::now());
                    ui.add_space(4.0);
                    ui.weak(format!("Copied. Clipboard clears in {} s.", left.as_secs() + 1));
                } else if let Some((message, _)) = &screen.message {
                    ui.add_space(4.0);
                    ui.weak(message.as_str());
                }
            } else {
                if let Some(moved) = moved_notice {
                    ui.weak(moved.as_str());
                    ui.add_space(6.0);
                }
                // Locked: a quick unlock if a file is already here, otherwise a
                // pointer to the full app to set one up.
                let exists = std::path::Path::new(vault_path.trim()).is_file();
                if exists {
                    ui.label("Master password");
                    let response = ui.add_enabled(
                        !busy,
                        egui::TextEdit::singleline(&mut *lock_screen.master)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if !busy && lock_screen.focus_password {
                        response.request_focus();
                        lock_screen.focus_password = false;
                    }
                    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        unlock = true;
                    }
                    ui.add_space(8.0);
                    unlock |= big_button(ui, !busy, "Unlock");
                    if busy {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Unlocking...");
                        });
                    }
                    if let Some(error) = &lock_screen.error {
                        ui.add_space(4.0);
                        ui.colored_label(ui.visuals().error_fg_color, error);
                    }
                    if let Some(notice) = &lock_screen.notice {
                        ui.add_space(4.0);
                        ui.weak(notice.as_str());
                    }
                } else if !backup::list(std::path::Path::new(vault_path.trim()), backup_dir)
                    .is_empty()
                {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        "Your password file is missing, but there are backups of it.",
                    );
                    ui.weak("Open the full app to restore one.");
                } else {
                    ui.label("No password file here yet.");
                    ui.weak("Open the full app to set one up.");
                }
            }
        });

        for action in actions {
            self.apply(action);
        }
        if unlock {
            self.start_unlock(&ctx);
        }
        if open_full {
            self.enter_full(&ctx);
        }
    }

    // The main screen (unlocked)

    fn main_screen_ui(&mut self, ui: &mut egui::Ui) {
        let mut actions = Vec::new();

        // Split `self` into its parts, so we can use the vault and the screen
        // state at the same time.
        let App { session, main_screen: screen, copied, connector, vault_path, backup_dir, .. } =
            self;
        let Some(session) = session.as_mut() else {
            return;
        };
        let time_left = session.idle_time_left();
        let Some(vault) = session.peek() else { return };

        // Top bar: title, search box and buttons.
        egui::Panel::top("top_bar").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading("Password Manager");
                ui.add_space(16.0);
                ui.add(
                    egui::TextEdit::singleline(&mut screen.search)
                        .hint_text("Search")
                        .desired_width(220.0),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Lock").clicked() {
                        actions.push(Action::Lock);
                    }
                    if ui.button("+ New login").clicked() {
                        actions.push(Action::NewLogin);
                    }
                    // Toggle the health dashboard on and off.
                    let in_health = screen.health.is_some();
                    if ui.selectable_label(in_health, "Health check").clicked() {
                        actions.push(if in_health {
                            Action::HideHealth
                        } else {
                            Action::ShowHealth
                        });
                    }
                    let connector_on = connector.is_some();
                    if ui
                        .selectable_label(connector_on, "Browser extension")
                        .on_hover_text("Let the browser extension fill your logins")
                        .clicked()
                    {
                        actions.push(Action::ShowConnectorPanel);
                    }
                    if ui
                        .button("Sync")
                        .on_hover_text("Sync your vault with a server you run")
                        .clicked()
                    {
                        actions.push(Action::ShowSyncPanel);
                    }
                    if ui
                        .button("Import")
                        .on_hover_text(
                            "Bring in logins from a Chrome, Edge, Firefox or Bitwarden CSV",
                        )
                        .clicked()
                    {
                        actions.push(Action::Import);
                    }
                });
            });
            ui.add_space(6.0);
        });

        // Bottom bar: idle timer, clipboard timer and messages.
        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(format!("Locks after {} idle", clock(time_left)));
                if let Some(copied) = copied.as_ref() {
                    let left = copied.clear_at.saturating_duration_since(Instant::now());
                    ui.separator();
                    ui.label(format!("Clipboard clears in {} s", left.as_secs() + 1));
                }
                if let Some((message, is_error)) = &screen.message {
                    ui.separator();
                    if *is_error {
                        ui.colored_label(ui.visuals().error_fg_color, message);
                    } else {
                        ui.label(message);
                    }
                }
                if screen.unsaved && ui.button("Save again").clicked() {
                    actions.push(Action::SaveAgain);
                }
            });
        });

        // Left: the list of logins, filtered by the search box.
        egui::Panel::left("login_list").resizable(true).default_size(240.0).show(ui, |ui| {
            ui.add_space(6.0);
            if ui.button("Restore from backup").clicked() {
                actions.push(Action::ShowRestorePanel);
            }
            ui.add_space(6.0);
            let mut logins: Vec<&Entry> =
                vault.entries().iter().filter(|e| matches_search(e, &screen.search)).collect();
            logins.sort_by_key(|e| e.name.to_lowercase());

            if vault.entries().is_empty() {
                ui.label("No logins yet. Click \"+ New login\" to add your first one.");
            } else if logins.is_empty() {
                ui.label("Nothing matches your search.");
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                for entry in logins {
                    let selected = screen
                        .selected
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(&entry.name));
                    let text = if entry.username.is_empty() {
                        egui::RichText::new(&entry.name)
                    } else {
                        egui::RichText::new(format!("{}\n{}", entry.name, entry.username))
                    };
                    let row = egui::Button::selectable(selected, text)
                        .min_size(egui::vec2(ui.available_width(), 0.0));
                    if ui.add(row).clicked() {
                        actions.push(Action::Select(entry.name.clone()));
                    }
                }
            });
        });

        // Right: the health dashboard, the editor, the selected login, or a hint.
        egui::CentralPanel::default_margins().show(ui, |ui| {
            if let Some(hv) = screen.health.as_ref() {
                health_ui(ui, hv, &mut actions);
            } else if let Some(editor) = screen.editor.as_mut() {
                editor_ui(ui, editor, &mut actions);
            } else if let Some(entry) = screen.selected.as_deref().and_then(|name| vault.find(name))
            {
                details_ui(ui, entry, &mut screen.show_password, &mut actions);
            } else {
                ui.add_space(40.0);
                ui.vertical_centered(|ui| match vault.entries().len() {
                    0 => ui.label("No passwords saved yet."),
                    1 => ui.label("1 login saved. Pick it on the left to see it."),
                    n => ui.label(format!("{n} logins saved. Pick one on the left to see it.")),
                });
            }
        });

        // "Delete this login?" pop-up.
        if let Some(name) = screen.confirm_delete.clone() {
            let modal = egui::Modal::new(egui::Id::unique("confirm_delete")).show(ui.ctx(), |ui| {
                ui.set_width(300.0);
                ui.heading("Delete this login?");
                ui.label(format!("\"{name}\" will be removed from your passwords for good."));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Delete").clicked() {
                        actions.push(Action::Delete(name.clone()));
                    }
                    if ui.button("Cancel").clicked() {
                        screen.confirm_delete = None;
                    }
                });
            });
            if modal.should_close() {
                screen.confirm_delete = None;
            }
        }

        // The import pop-up.
        if let Some(view) = &screen.import {
            let modal = egui::Modal::new(egui::Id::unique("import")).show(ui.ctx(), |ui| {
                ui.set_width(380.0);
                ui.heading("Import logins");
                ui.add_space(6.0);
                match view {
                    ImportView::Preview { file, plan } => {
                        ui.label(format!("{file}: a {} export.", plan.format.label()));
                        ui.add_space(6.0);
                        ui.strong(plan.question());
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Import").clicked() {
                                actions.push(Action::ConfirmImport);
                            }
                            if ui.button("Cancel").clicked() {
                                actions.push(Action::CloseImport);
                            }
                        });
                    }
                    ImportView::Done { file, added } => {
                        ui.label(format!(
                            "Imported {added} login{}.",
                            if *added == 1 { "" } else { "s" }
                        ));
                        ui.add_space(6.0);
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            format!(
                                "Delete {file} now. It holds your passwords unencrypted, and \
                                 anyone who finds it can read them."
                            ),
                        );
                        ui.add_space(10.0);
                        if ui.button("Close").clicked() {
                            actions.push(Action::CloseImport);
                        }
                    }
                }
            });
            if modal.should_close() {
                actions.push(Action::CloseImport);
            }
        }

        // The browser-extension pop-up.
        if screen.connector_panel {
            let modal =
                egui::Modal::new(egui::Id::unique("connector_panel")).show(ui.ctx(), |ui| {
                    ui.set_width(420.0);
                    ui.heading("Browser extension");
                    ui.add_space(4.0);
                    ui.label(
                        "Let the extension fill your saved logins. Your vault stays on this \
                         computer and fills only on a click.",
                    );
                    ui.add_space(12.0);

                    // Step 1: write the extension files out (they're baked into
                    // the app, so there's nothing extra to download).
                    ui.strong("1. Save the extension files, then load the folder in your browser.");
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save for Chrome or Edge").clicked() {
                            actions.push(Action::SaveExtensionChrome);
                        }
                        if ui.button("Save for Firefox").clicked() {
                            actions.push(Action::SaveExtensionFirefox);
                        }
                    });
                    ui.add_space(12.0);

                    // Step 2: run the connector and hand over the token.
                    ui.strong(
                        "2. Turn the connector on and paste the token into the extension's \
                         settings.",
                    );
                    ui.add_space(4.0);
                    match connector.as_ref() {
                        None => {
                            if ui.button("Turn on").clicked() {
                                actions.push(Action::StartConnector);
                            }
                        }
                        Some(server) => {
                            ui.label("On.");
                            ui.add_space(4.0);
                            let mut token = server.token().to_string();
                            ui.add(
                                egui::TextEdit::singleline(&mut token)
                                    .desired_width(320.0)
                                    .font(egui::TextStyle::Monospace),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui.button("Copy token").clicked() {
                                    actions.push(Action::CopyConnectorToken);
                                }
                                if ui.button("Turn off").clicked() {
                                    actions.push(Action::StopConnector);
                                }
                            });
                        }
                    }
                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(
                            "The files save next to pm.exe. Loading the folder in your \
                             browser is a one-time step you do yourself; the README on the \
                             project page has the exact steps for each browser.",
                        )
                        .weak(),
                    );
                    ui.add_space(10.0);
                    if ui.button("Close").clicked() {
                        actions.push(Action::HideConnectorPanel);
                    }
                });
            if modal.should_close() {
                screen.connector_panel = false;
            }
        }

        // The restore pop-up.
        if screen.restore_panel {
            let backups =
                backup::list(std::path::Path::new(vault_path.trim()), backup_dir.as_path());
            let syncing = matches!(screen.sync.status, SyncStatus::Running(_));
            let modal = egui::Modal::new(egui::Id::unique("restore_panel")).show(ui.ctx(), |ui| {
                ui.set_width(360.0);
                ui.heading("Restore from backup");
                ui.add_space(4.0);
                ui.label(
                    "A copy is saved before every change. Your current password file is backed \
                     up before a restore, and the app locks afterwards.",
                );
                if screen.unsaved {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        "Your latest changes aren't saved. Restoring discards them.",
                    );
                }
                ui.add_space(8.0);
                if backups.is_empty() {
                    ui.label("No backups yet.");
                } else if let Some(chosen) = backup_list(ui, &backups, Some(&*vault), !syncing) {
                    actions.push(Action::Restore(chosen));
                }
                if syncing {
                    ui.weak("Wait for the sync to finish.");
                }
                ui.add_space(10.0);
                if ui.button("Close").clicked() {
                    actions.push(Action::HideRestorePanel);
                }
            });
            if modal.should_close() {
                screen.restore_panel = false;
            }
        }

        // The sync pop-up.
        if screen.sync_panel {
            let modal = egui::Modal::new(egui::Id::unique("sync_panel")).show(ui.ctx(), |ui| {
                ui.set_width(420.0);
                ui.heading("Sync");
                ui.add_space(4.0);
                ui.label(
                    "Sync your vault with a server you run yourself (pm-server). The file stays \
                     encrypted, and this never needs your master password.",
                );
                ui.add_space(12.0);

                ui.strong("Server address");
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut screen.sync.server)
                        .hint_text("http://127.0.0.1:8080")
                        .desired_width(320.0),
                );
                ui.add_space(10.0);

                let running = matches!(screen.sync.status, SyncStatus::Running(_));
                match &screen.sync.status {
                    SyncStatus::Idle => {}
                    SyncStatus::Running(_) => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Syncing...");
                        });
                    }
                    SyncStatus::Done(line) => {
                        ui.label(line);
                    }
                    SyncStatus::Failed(err) => {
                        ui.colored_label(ui.visuals().error_fg_color, err);
                    }
                    SyncStatus::Conflict => {
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            "Both your copy and the server's changed since the last sync. \
                             Nothing was moved, so nothing is lost. Pick which copy to keep.",
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Keep mine").clicked() {
                                actions.push(Action::SyncKeepMine);
                            }
                            if ui.button("Keep the server's").clicked() {
                                actions.push(Action::SyncKeepServer);
                            }
                        });
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new("The copy you don't keep is backed up first.")
                                .weak(),
                        );
                    }
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add_enabled(!running, egui::Button::new("Sync now")).clicked() {
                        actions.push(Action::SyncNow);
                    }
                    if ui.button("Close").clicked() {
                        actions.push(Action::HideSyncPanel);
                    }
                });
            });
            if modal.should_close() {
                screen.sync_panel = false;
            }
        }

        for action in actions {
            self.apply(action);
        }
    }

    fn connector_records(vault: &Vault) -> Vec<browser::LoginRecord> {
        vault
            .entries()
            .iter()
            .map(|e| browser::LoginRecord {
                name: e.name.clone(),
                url: e.url.clone(),
                username: e.username.clone(),
                password: e.password.clone(),
            })
            .collect()
    }

    fn apply(&mut self, action: Action) {
        if let Action::Lock = action {
            self.lock(None);
            return;
        }
        if let Action::Restore(chosen) = &action {
            self.restore(chosen);
            return;
        }
        let Some(vault) = self.session.as_mut().and_then(|s| s.peek()) else {
            return;
        };
        let screen = &mut self.main_screen;
        let path = PathBuf::from(self.vault_path.trim());

        match action {
            Action::Lock | Action::Restore(_) => {}
            Action::ShowRestorePanel => screen.restore_panel = true,
            Action::HideRestorePanel => screen.restore_panel = false,
            Action::Select(name) => {
                screen.selected = Some(name);
                screen.show_password = false;
                screen.editor = None;
                screen.health = None;
            }
            Action::NewLogin => {
                screen.editor = Some(Editor::new(None, Entry::new("", "", "")));
                screen.health = None;
            }
            Action::Edit(name) => {
                if let Some(entry) = vault.find(&name) {
                    screen.editor = Some(Editor::new(Some(name), entry.clone()));
                    screen.health = None;
                }
            }
            Action::AskDelete(name) => screen.confirm_delete = Some(name),
            Action::Delete(name) => {
                screen.confirm_delete = None;
                if vault.remove_entry(&name) {
                    screen.selected = None;
                    save(vault, &path, screen, &format!("Deleted {name}."));
                    if let Some(server) = self.connector.as_ref() {
                        server.update_logins(Self::connector_records(vault));
                    }
                }
            }
            Action::CopyPassword(name) | Action::CopyUsername(name)
                if vault.find(&name).is_none() => {}
            Action::CopyPassword(name) => {
                let entry = vault.find(&name).expect("checked just above");
                let secret = Zeroizing::new(entry.password.clone());
                // Replacing an older copy clears that one first (see `Drop`).
                self.copied = None;
                match clipboard::copy_secret(&secret) {
                    Ok(clipboard) => {
                        self.copied = Some(Copied {
                            clipboard,
                            secret,
                            clear_at: Instant::now() + clipboard::CLIPBOARD_CLEAR_AFTER,
                        });
                        screen.message = Some((format!("Copied the password for {name}."), false));
                    }
                    Err(e) => screen.message = Some((format!("Couldn't copy: {e}"), true)),
                }
            }
            Action::CopyUsername(name) => {
                let username = vault.find(&name).expect("checked just above").username.clone();
                match arboard::Clipboard::new().and_then(|mut c| c.set_text(username)) {
                    Ok(()) => screen.message = Some(("Copied the username.".into(), false)),
                    Err(e) => screen.message = Some((format!("Couldn't copy: {e}"), true)),
                }
            }
            Action::CopyTotp(name) => {
                let Some(entry) = vault.find(&name) else {
                    return;
                };
                match password_manager::totp::decode_secret(&entry.totp_secret) {
                    Ok(secret) => {
                        let (code, _) = password_manager::totp::current_code(&secret);
                        match arboard::Clipboard::new().and_then(|mut c| c.set_text(code)) {
                            Ok(()) => screen.message = Some(("Copied the 2FA code.".into(), false)),
                            Err(e) => screen.message = Some((format!("Couldn't copy: {e}"), true)),
                        }
                    }
                    Err(e) => {
                        screen.message = Some((format!("Two-factor secret problem: {e}"), true))
                    }
                }
            }
            Action::SaveEditor => {
                let Some(editor) = screen.editor.as_mut() else {
                    return;
                };
                let name = editor.entry.name.trim().to_string();
                if name.is_empty() {
                    editor.error = Some("Please give this login a name.".into());
                    return;
                }
                // Names are unique (ignoring upper/lower case). Adding a login
                // with a name that's taken would silently replace the other one.
                let renamed_or_new = editor
                    .original_name
                    .as_deref()
                    .is_none_or(|old| !old.eq_ignore_ascii_case(&name));
                if renamed_or_new && vault.find(&name).is_some() {
                    editor.error = Some(format!("There's already a login named \"{name}\"."));
                    return;
                }
                if let Some(old) = &editor.original_name {
                    vault.remove_entry(old);
                }
                let mut entry = editor.entry.clone();
                entry.name = name.clone();
                entry.totp_secret = entry.totp_secret.trim().to_string();
                vault.add_entry(entry);
                screen.editor = None;
                screen.selected = Some(name.clone());
                screen.show_password = false;
                save(vault, &path, screen, &format!("Saved {name}."));
                if let Some(server) = self.connector.as_ref() {
                    server.update_logins(Self::connector_records(vault));
                }
            }
            Action::CancelEditor => screen.editor = None,
            Action::SaveAgain => save(vault, &path, screen, "Saved."),
            Action::ShowHealth => {
                // Build the report from the current logins. The weak/reused/old
                // checks are instant and happen right here; breaches are a
                // separate, opt-in step inside the dashboard.
                let report = health::analyze(vault.entries());
                screen.editor = None;
                screen.health = Some(HealthView { report, breach: BreachStatus::Idle });
            }
            Action::HideHealth => screen.health = None,
            Action::ShowConnectorPanel => screen.connector_panel = true,
            Action::HideConnectorPanel => screen.connector_panel = false,
            Action::StartConnector => match browser::BrowserConfig::load_or_create(&path) {
                Ok(cfg) => {
                    let records = Self::connector_records(vault);
                    match browser::ConnectorServer::start(browser::DEFAULT_ADDR, cfg.token, records)
                    {
                        Ok(server) => {
                            self.connector = Some(server);
                            screen.message = Some(("Browser extension is on.".into(), false));
                        }
                        Err(e) => {
                            screen.message = Some((
                                format!(
                                    "Couldn't turn on the browser extension: {e}. It may already be running."
                                ),
                                true,
                            ))
                        }
                    }
                }
                Err(e) => {
                    screen.message = Some((format!("Couldn't read the connector token: {e}"), true))
                }
            },
            Action::StopConnector => {
                self.connector = None;
                screen.message = Some(("Browser extension is off.".into(), false));
            }
            Action::CopyConnectorToken => {
                // Prefer the running server's token; fall back to the stored one.
                let token = match self.connector.as_ref() {
                    Some(server) => Ok(server.token().to_string()),
                    None => browser::BrowserConfig::load_or_create(&path).map(|c| c.token),
                };
                match token {
                    Ok(token) => {
                        match arboard::Clipboard::new().and_then(|mut c| c.set_text(token)) {
                            Ok(()) => {
                                screen.message = Some((
                                    "Token copied. Paste it into the extension's settings.".into(),
                                    false,
                                ))
                            }
                            Err(e) => {
                                screen.message =
                                    Some((format!("Couldn't copy the token: {e}"), true))
                            }
                        }
                    }
                    Err(e) => {
                        screen.message =
                            Some((format!("Couldn't read the connector token: {e}"), true))
                    }
                }
            }
            Action::SaveExtensionChrome => {
                match save_extension(&extension_save_parent(), ExtensionFlavor::Chromium) {
                    Ok(dest) => {
                        screen.message = Some((
                            format!(
                                "Saved the Chrome and Edge files to {}. In Chrome or Edge, open the extensions page, turn on Developer mode, and use Load unpacked to pick that folder.",
                                dest.display()
                            ),
                            false,
                        ))
                    }
                    Err(e) => {
                        screen.message = Some((format!("Couldn't save the files: {e}"), true))
                    }
                }
            }
            Action::SaveExtensionFirefox => {
                match save_extension(&extension_save_parent(), ExtensionFlavor::Firefox) {
                    Ok(dest) => {
                        screen.message = Some((
                            format!(
                                "Saved the Firefox files to {}. In Firefox, open about:debugging, choose This Firefox, Load Temporary Add-on, and pick manifest.json in that folder.",
                                dest.display()
                            ),
                            false,
                        ))
                    }
                    Err(e) => {
                        screen.message = Some((format!("Couldn't save the files: {e}"), true))
                    }
                }
            }
            Action::Import => {
                let Some(picked) = rfd::FileDialog::new()
                    .set_title("Choose a password export")
                    .add_filter("CSV", &["csv"])
                    .pick_file()
                else {
                    return;
                };
                let file =
                    picked.file_name().map_or_else(String::new, |n| n.to_string_lossy().into());
                match password_manager::import::parse_file(&picked) {
                    Err(e) => screen.message = Some((format!("Couldn't import: {e}."), true)),
                    Ok(parsed) => {
                        let plan = password_manager::import::plan(vault, parsed);
                        if plan.new_logins() == 0 {
                            screen.message = Some((
                                format!(
                                    "Nothing new to import ({} duplicates, {} unusable rows).",
                                    plan.duplicates, plan.unusable
                                ),
                                false,
                            ));
                        } else {
                            screen.import = Some(ImportView::Preview { file, plan });
                        }
                    }
                }
            }
            Action::ConfirmImport => {
                if let Some(ImportView::Preview { file, plan }) = screen.import.take() {
                    let added = plan.apply(vault);
                    screen.selected = None;
                    save(vault, &path, screen, &format!("Imported {added} logins."));
                    if let Some(server) = self.connector.as_ref() {
                        server.update_logins(Self::connector_records(vault));
                    }
                    screen.import = Some(ImportView::Done { file, added });
                }
            }
            Action::CloseImport => screen.import = None,
            Action::ShowSyncPanel => {
                // Prefill the address from what we last synced with, unless the
                // user has already typed one.
                if screen.sync.server.trim().is_empty()
                    && let Ok(Some(state)) = password_manager::sync::SyncState::load(&path)
                {
                    screen.sync.server = state.url;
                }
                // Clear a stale result from a previous visit, but never a sync
                // that's still running.
                if !matches!(screen.sync.status, SyncStatus::Running(_)) {
                    screen.sync.status = SyncStatus::Idle;
                }
                screen.sync_panel = true;
            }
            Action::HideSyncPanel => screen.sync_panel = false,
            Action::SyncNow => {
                start_sync_worker(screen, &path, password_manager::sync::Force::Auto)
            }
            Action::SyncKeepMine => {
                start_sync_worker(screen, &path, password_manager::sync::Force::Push)
            }
            Action::SyncKeepServer => {
                start_sync_worker(screen, &path, password_manager::sync::Force::Pull)
            }
            Action::CheckBreaches => {
                // Gather the passwords to check, then hand them to a helper
                // thread so the network call doesn't freeze the window. The
                // passwords stay in this process; only a short hash prefix of
                // each leaves the machine (see health::PwnedChecker).
                let Some(hv) = screen.health.as_mut() else {
                    return;
                };
                let items: Vec<(String, Zeroizing<String>)> = vault
                    .entries()
                    .iter()
                    .map(|e| (e.name.clone(), Zeroizing::new(e.password.clone())))
                    .collect();
                let (sender, receiver) = mpsc::channel();
                thread::spawn(move || {
                    use password_manager::health::BreachChecker;
                    let checker = health::PwnedChecker;
                    let mut cache: std::collections::HashMap<String, u64> =
                        std::collections::HashMap::new();
                    let mut results: Vec<(String, u64)> = Vec::new();
                    let mut any_ok = false;
                    for (name, password) in &items {
                        if let Some(&count) = cache.get(password.as_str()) {
                            results.push((name.clone(), count));
                            continue;
                        }
                        if let Ok(count) = checker.times_seen(password) {
                            any_ok = true;
                            cache.insert(password.to_string(), count);
                            results.push((name.clone(), count));
                        }
                    }
                    let message = if any_ok || items.is_empty() {
                        Ok(results)
                    } else {
                        Err("Couldn't reach the breach-check service. Check your \
                             internet connection and try again."
                            .to_string())
                    };
                    let _ = sender.send(message);
                });
                hv.breach = BreachStatus::Running(receiver);
            }
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        #[cfg(windows)]
        self.handle_tray(ctx);

        self.check_background_work();
        self.check_breach_work();
        self.check_sync_work();

        // Clear the clipboard once its 20 seconds are up.
        if self.copied.as_ref().is_some_and(|c| Instant::now() >= c.clear_at) {
            self.copied = None; // dropping it clears the clipboard
        }

        // Auto-lock once the idle time is up.
        if let Some(session) = self.session.as_mut()
            && session.check_idle()
        {
            let minutes = DEFAULT_IDLE_TIMEOUT.as_secs() / 60;
            self.lock(Some(format!("Locked after {minutes} minutes idle.")));
        }

        // Come back in a second to update the timers, even if nothing happens.
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Any mouse or keyboard activity in the window counts as "using" the
        // vault and restarts the idle timer. Just redrawing doesn't count.
        if let Some(session) = self.session.as_mut()
            && ui.input(|i| i.events.iter().any(is_activity))
        {
            session.touch();
        }

        #[cfg(windows)]
        if self.compact {
            self.compact_ui(ui);
            return;
        }

        if self.session.is_some() {
            self.main_screen_ui(ui);
        } else {
            egui::CentralPanel::default_margins().show(ui, |ui| self.lock_screen_ui(ui));
        }
    }
}

// Pieces of the main screen

impl Editor {
    fn new(original_name: Option<String>, entry: Entry) -> Editor {
        Editor {
            original_name,
            entry,
            show_password: false,
            generate_length: 20,
            gen_digits: true,
            gen_symbols: true,
            error: None,
            focus_name: true,
        }
    }
}

fn editor_ui(ui: &mut egui::Ui, editor: &mut Editor, actions: &mut Vec<Action>) {
    ui.heading(if editor.original_name.is_some() { "Edit login" } else { "New login" });
    ui.add_space(8.0);

    let width = (ui.available_width() - 110.0).clamp(160.0, 420.0);
    egui::Grid::new("editor").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
        ui.label("Name");
        let name_box = ui.add(
            egui::TextEdit::singleline(&mut editor.entry.name)
                .hint_text("e.g. Email")
                .desired_width(width),
        );
        if editor.focus_name {
            name_box.request_focus();
            editor.focus_name = false;
        }
        ui.end_row();

        ui.label("Username");
        ui.add(egui::TextEdit::singleline(&mut editor.entry.username).desired_width(width));
        ui.end_row();

        ui.label("Password");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut editor.entry.password)
                    .password(!editor.show_password)
                    .desired_width(width - 70.0),
            );
            ui.toggle_value(&mut editor.show_password, "Show");
        });
        ui.end_row();

        ui.label("");
        ui.horizontal(|ui| {
            if ui.button("Generate").clicked() {
                let opts =
                    PasswordOptions { digits: editor.gen_digits, symbols: editor.gen_symbols };
                let new_password = generate_password_with(editor.generate_length, opts);
                editor.entry.password.clear();
                editor.entry.password.push_str(&new_password);
            }
            ui.add(egui::Slider::new(&mut editor.generate_length, 8..=64).text("characters"));
        });
        ui.end_row();

        ui.label("");
        ui.horizontal(|ui| {
            ui.checkbox(&mut editor.gen_digits, "digits");
            ui.checkbox(&mut editor.gen_symbols, "symbols");
            // Show how strong the current password looks, so the effect of the
            // options (and of typing their own) is visible straight away.
            if !editor.entry.password.is_empty() {
                let strength = health::password_strength(&editor.entry.password);
                ui.separator();
                ui.colored_label(strength_color(ui, strength), strength.label());
            }
        });
        ui.end_row();

        ui.label("Website");
        ui.add(
            egui::TextEdit::singleline(&mut editor.entry.url)
                .hint_text("optional")
                .desired_width(width),
        );
        ui.end_row();

        ui.label("Notes");
        ui.add(
            egui::TextEdit::multiline(&mut editor.entry.notes)
                .hint_text("optional")
                .desired_rows(3)
                .desired_width(width),
        );
        ui.end_row();

        ui.label("2FA secret");
        ui.add(
            egui::TextEdit::singleline(&mut editor.entry.totp_secret)
                .hint_text("optional - paste the key or otpauth:// link")
                .desired_width(width),
        );
        ui.end_row();
    });

    // If they typed a 2FA secret, check it reads as valid and say so, so a bad
    // paste is caught here rather than when they later ask for a code.
    let totp = editor.entry.totp_secret.trim();
    if !totp.is_empty() {
        match password_manager::totp::decode_secret(totp) {
            Ok(_) => {
                ui.colored_label(ui.visuals().weak_text_color(), "2FA secret looks valid.");
            }
            Err(e) => {
                ui.colored_label(ui.visuals().error_fg_color, format!("2FA secret: {e}"));
            }
        }
    }

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        let save = egui::Button::new(egui::RichText::new("Save").strong())
            .fill(ui.visuals().selection.bg_fill);
        if ui.add(save).clicked() {
            actions.push(Action::SaveEditor);
        }
        if ui.button("Cancel").clicked() {
            actions.push(Action::CancelEditor);
        }
    });
    if let Some(error) = &editor.error {
        ui.colored_label(ui.visuals().error_fg_color, error);
    }
}

fn details_ui(
    ui: &mut egui::Ui,
    entry: &Entry,
    show_password: &mut bool,
    actions: &mut Vec<Action>,
) {
    let showing = *show_password;
    ui.heading(&entry.name);
    ui.add_space(8.0);

    egui::Grid::new("details").num_columns(3).spacing([12.0, 10.0]).show(ui, |ui| {
        // A fixed minimum width for the values keeps the buttons from jumping
        // sideways when you press Show.
        ui.label("Username");
        ui.horizontal(|ui| {
            ui.set_min_width(VALUE_WIDTH);
            ui.label(if entry.username.is_empty() { "-" } else { &entry.username });
        });
        if !entry.username.is_empty() && ui.button("Copy").clicked() {
            actions.push(Action::CopyUsername(entry.name.clone()));
        }
        ui.end_row();

        ui.label("Password");
        ui.horizontal(|ui| {
            ui.set_min_width(VALUE_WIDTH);
            ui.monospace(if showing { entry.password.as_str() } else { HIDDEN });
        });
        ui.horizontal(|ui| {
            if ui.button("Copy").clicked() {
                actions.push(Action::CopyPassword(entry.name.clone()));
            }
            ui.toggle_value(show_password, if showing { "Hide" } else { "Show" });
        });
        ui.end_row();

        if !entry.url.is_empty() {
            ui.label("Website");
            ui.label(&entry.url);
            ui.end_row();
        }
        if !entry.notes.is_empty() {
            ui.label("Notes");
            ui.label(&entry.notes);
            ui.end_row();
        }
        if !entry.totp_secret.is_empty() {
            ui.label("2FA code");
            match password_manager::totp::decode_secret(&entry.totp_secret) {
                Ok(secret) => {
                    let (code, seconds) = password_manager::totp::current_code(&secret);
                    ui.horizontal(|ui| {
                        ui.set_min_width(VALUE_WIDTH);
                        // A space in the middle (123 456) makes it easier to read.
                        let spaced = format!("{} {}", &code[..3], &code[3..]);
                        ui.monospace(egui::RichText::new(spaced).size(18.0));
                        ui.label(format!("({seconds}s)"));
                    });
                    if ui.button("Copy").clicked() {
                        actions.push(Action::CopyTotp(entry.name.clone()));
                    }
                }
                Err(_) => {
                    ui.colored_label(ui.visuals().error_fg_color, "secret unreadable");
                    ui.label("");
                }
            }
            ui.end_row();
        }

        if let Some(age) = human_age(entry.updated_at) {
            ui.label("Updated");
            ui.label(age);
            ui.end_row();
        }
    });

    ui.add_space(14.0);
    ui.horizontal(|ui| {
        if ui.button("Edit").clicked() {
            actions.push(Action::Edit(entry.name.clone()));
        }
        if ui.button("Delete").clicked() {
            actions.push(Action::AskDelete(entry.name.clone()));
        }
    });
}

// Small helpers

fn big_button(ui: &mut egui::Ui, enabled: bool, text: &str) -> bool {
    let fill = ui.visuals().selection.bg_fill;
    let button = egui::Button::new(egui::RichText::new(text).strong().size(15.0))
        .fill(fill)
        .min_size(egui::vec2(0.0, 34.0));
    // "Justified" stretches the button across the column, text in the middle.
    ui.vertical_centered_justified(|ui| ui.add_enabled(enabled, button).clicked()).inner
}

fn backup_list(
    ui: &mut egui::Ui,
    backups: &[backup::Backup],
    open_vault: Option<&Vault>,
    enabled: bool,
) -> Option<PathBuf> {
    let mut chosen = None;
    let labels = backup::labels(backups, open_vault);
    if backups.iter().any(|b| b.vault_id != backups[0].vault_id) {
        ui.weak("More than one password file has lived here. Each backup shows which one it is.");
    }
    egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
        for (b, label) in backups.iter().zip(&labels) {
            ui.horizontal(|ui| {
                ui.monospace(label);
                if ui.add_enabled(enabled, egui::Button::new("Restore")).clicked() {
                    chosen = Some(b.path.clone());
                }
            });
        }
    });
    chosen
}

fn save(vault: &Vault, path: &std::path::Path, screen: &mut MainScreen, done: &str) {
    // Any change makes an open health dashboard out of date, so close it; the
    // user can re-scan to see fresh results.
    screen.health = None;
    match vault.save_to_file(path) {
        Ok(()) => {
            screen.unsaved = false;
            screen.message = Some((done.to_string(), false));
        }
        Err(e) => {
            screen.unsaved = true;
            screen.message = Some((format!("Couldn't save to disk: {e}"), true));
        }
    }
}

fn start_sync_worker(
    screen: &mut MainScreen,
    path: &std::path::Path,
    force: password_manager::sync::Force,
) {
    let path = path.to_path_buf();
    let url = screen.sync.server.clone();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(run_sync_once(&path, &url, force));
    });
    screen.sync.status = SyncStatus::Running(receiver);
}

fn run_sync_once(
    path: &std::path::Path,
    url: &str,
    force: password_manager::sync::Force,
) -> SyncReply {
    use password_manager::sync::{self, HttpStore, SyncState};

    let mut state = match SyncState::load(path) {
        Ok(state) => state.unwrap_or_default(),
        Err(e) => return SyncReply::Failed(friendly_sync_error(&e)),
    };
    let url = url.trim().trim_end_matches('/');
    if !url.is_empty() {
        state.url = url.to_string();
    }
    if state.url.is_empty() {
        return SyncReply::Failed(
            "Enter your server's address first, for example http://127.0.0.1:8080.".into(),
        );
    }

    let token = std::env::var("PM_SYNC_TOKEN").ok().filter(|t| !t.is_empty());
    let store = HttpStore::new(&state.url, token);

    let outcome = match sync::sync(&store, path, &mut state, force) {
        Ok(outcome) => outcome,
        Err(sync::SyncError::Conflict { .. }) => return SyncReply::Conflict,
        Err(e) => return SyncReply::Failed(friendly_sync_error(&e)),
    };
    if let Err(e) = state.save(path) {
        return SyncReply::Failed(friendly_sync_error(&e));
    }

    sync_reply_for(outcome)
}

fn sync_reply_for(outcome: password_manager::sync::SyncOutcome) -> SyncReply {
    use password_manager::sync::SyncOutcome;
    match outcome {
        SyncOutcome::UpToDate => SyncReply::Done { line: "Already in sync.".into(), relock: false },
        SyncOutcome::Pushed { .. } => {
            SyncReply::Done { line: "Uploaded your vault to the server.".into(), relock: false }
        }
        SyncOutcome::Pulled { backed_up, .. } => {
            let mut line = "Downloaded the server's vault.".to_string();
            if backed_up.is_some() {
                line.push_str(" Your previous copy was backed up first.");
            }
            SyncReply::Done { line, relock: true }
        }
        SyncOutcome::Conflict { .. } => SyncReply::Conflict,
    }
}

fn friendly_sync_error(error: &password_manager::sync::SyncError) -> String {
    use password_manager::sync::SyncError;
    match error {
        SyncError::Network(_) => {
            "Couldn't reach the sync server. Make sure it's running and the address is right."
                .into()
        }
        SyncError::Server(m) => format!("The sync server returned an error: {m}"),
        SyncError::Protocol(_) => {
            "The server's answer wasn't what the app expected. Check that the address points to \
             a pm-server."
                .into()
        }
        SyncError::Io(m) => format!("Couldn't read or write a local file: {m}"),
        // Conflicts are handled before this and shown as a choice, not an error.
        SyncError::Conflict { .. } => {
            "Both your copy and the server's changed since the last sync.".into()
        }
    }
}

fn strength_color(ui: &egui::Ui, strength: health::Strength) -> egui::Color32 {
    use health::Strength::*;
    match strength {
        VeryWeak | Weak => ui.visuals().error_fg_color,
        Fair => ui.visuals().warn_fg_color,
        Strong | VeryStrong => egui::Color32::from_rgb(40, 160, 70),
    }
}

fn human_age(updated_at: u64) -> Option<String> {
    if updated_at == 0 {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let secs = now.saturating_sub(updated_at);
    let days = secs / (24 * 60 * 60);
    Some(match days {
        0 => "today".to_string(),
        1 => "yesterday".to_string(),
        2..=30 => format!("{days} days ago"),
        31..=364 => {
            let months = days / 30;
            if months == 1 {
                "about a month ago".to_string()
            } else {
                format!("{months} months ago")
            }
        }
        _ => {
            let years = days / 365;
            if years == 1 { "about a year ago".to_string() } else { format!("{years} years ago") }
        }
    })
}

fn breach_result_line(checked: usize, breached: usize) -> String {
    if breached > 0 {
        format!("{breached} of your passwords appear in known breaches. See the list below.")
    } else {
        format!("No breached passwords found (checked {checked}).")
    }
}

fn health_ui(ui: &mut egui::Ui, hv: &HealthView, actions: &mut Vec<Action>) {
    ui.heading("Password health");
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui.button("Re-scan").clicked() {
            actions.push(Action::ShowHealth);
        }
        if ui.button("Back").clicked() {
            actions.push(Action::HideHealth);
        }
    });
    ui.add_space(10.0);

    let summary = health::summarize(&hv.report);
    if hv.report.is_empty() {
        ui.label("No logins saved yet, so there's nothing to check.");
        return;
    }

    // Headline counts.
    ui.label(format!("{} login(s) checked.", summary.total));
    let mut parts = Vec::new();
    if summary.weak > 0 {
        parts.push(format!("{} weak", summary.weak));
    }
    if summary.reused > 0 {
        parts.push(format!("{} reused", summary.reused));
    }
    if summary.old > 0 {
        parts.push(format!("{} over a year old", summary.old));
    }
    if summary.breached > 0 {
        parts.push(format!("{} found in breaches", summary.breached));
    }
    if parts.is_empty() {
        ui.colored_label(egui::Color32::from_rgb(40, 160, 70), "Everything looks good.");
    } else {
        ui.label(parts.join(", "));
    }

    ui.add_space(12.0);

    // The opt-in breach check.
    ui.group(|ui| {
        ui.label(egui::RichText::new("Data-breach check").strong());
        ui.label(
            "Looks each password up in the Have I Been Pwned database. Only the \
             first 5 characters of a one-way hash are sent, never the password.",
        );
        ui.add_space(4.0);
        match &hv.breach {
            BreachStatus::Idle => {
                if ui.button("Check against known breaches").clicked() {
                    actions.push(Action::CheckBreaches);
                }
            }
            BreachStatus::Running(_) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking...");
                });
            }
            BreachStatus::Done { checked, breached, unchecked } => {
                let line = breach_result_line(*checked, *breached);
                if *breached > 0 {
                    ui.colored_label(ui.visuals().error_fg_color, line);
                } else {
                    ui.colored_label(egui::Color32::from_rgb(40, 160, 70), line);
                }
                if *unchecked > 0 {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        format!("{unchecked} couldn't be checked, so try again in a moment."),
                    );
                }
                if ui.button("Check again").clicked() {
                    actions.push(Action::CheckBreaches);
                }
            }
            BreachStatus::Failed(message) => {
                ui.colored_label(ui.visuals().error_fg_color, message);
                if ui.button("Try again").clicked() {
                    actions.push(Action::CheckBreaches);
                }
            }
        }
    });

    ui.add_space(12.0);

    // The logins that need attention, worst-looking first (breached, then
    // weak, then the rest), each with a plain explanation.
    let mut flagged: Vec<&health::EntryHealth> =
        hv.report.iter().filter(|r| r.has_issue()).collect();
    flagged.sort_by_key(|r| r.name.to_lowercase());

    if flagged.is_empty() {
        ui.label("Nothing needs your attention right now.");
        return;
    }

    ui.label(egui::RichText::new("Needs attention").strong());
    ui.add_space(4.0);
    egui::ScrollArea::vertical().show(ui, |ui| {
        for row in flagged {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(&row.name).strong());
                if row.strength.is_weak() {
                    ui.colored_label(strength_color(ui, row.strength), row.strength.label());
                }
                if row.reused {
                    ui.colored_label(ui.visuals().warn_fg_color, "reused");
                }
                if row.old {
                    ui.colored_label(ui.visuals().warn_fg_color, "over a year old");
                }
                if let Some(count) = row.breached
                    && count > 0
                {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        format!("in breaches ({count}x)"),
                    );
                }
            });
        }
    });
}

fn matches_search(entry: &Entry, search: &str) -> bool {
    let search = search.trim().to_lowercase();
    search.is_empty()
        || [&entry.name, &entry.username, &entry.url]
            .iter()
            .any(|field| field.to_lowercase().contains(&search))
}

fn is_activity(event: &egui::Event) -> bool {
    matches!(
        event,
        egui::Event::Key { .. }
            | egui::Event::Text(_)
            | egui::Event::Paste(_)
            | egui::Event::PointerMoved(_)
            | egui::Event::PointerButton { .. }
            | egui::Event::MouseWheel { .. }
            | egui::Event::Touch { .. }
    )
}

fn clock(d: Duration) -> String {
    let s = d.as_secs();
    format!("{}:{:02}", s / 60, s % 60)
}

fn sentence(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => {
            let mut s: String = first.to_uppercase().chain(chars).collect();
            if !s.ends_with('.') {
                s.push('.');
            }
            s
        }
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::breach_result_line;

    #[test]
    fn clean_result_says_clean_with_count() {
        let line = breach_result_line(7, 0);
        assert!(line.contains("No breached passwords found"), "got: {line}");
        assert!(line.contains('7'), "should name how many were checked: {line}");
    }

    #[test]
    fn breached_result_states_the_count() {
        let line = breach_result_line(7, 3);
        assert!(line.contains('3'), "should name how many were breached: {line}");
        assert!(line.to_lowercase().contains("breach"), "got: {line}");
    }

    #[test]
    fn a_single_clean_login_still_reports() {
        // The point of the fix: even a clean, one-login check says something.
        let line = breach_result_line(1, 0);
        assert!(!line.is_empty());
        assert!(line.contains("checked 1"), "got: {line}");
    }

    #[test]
    fn up_to_date_reports_in_sync_without_relocking() {
        use super::{SyncReply, sync_reply_for};
        use password_manager::sync::SyncOutcome;
        match sync_reply_for(SyncOutcome::UpToDate) {
            SyncReply::Done { line, relock } => {
                assert!(line.to_lowercase().contains("in sync"), "got: {line}");
                assert!(!relock, "nothing changed, so no relock");
            }
            _ => panic!("up to date should be a plain done line"),
        }
    }

    #[test]
    fn a_push_does_not_relock() {
        use super::{SyncReply, sync_reply_for};
        use password_manager::sync::SyncOutcome;
        match sync_reply_for(SyncOutcome::Pushed { version: 4 }) {
            SyncReply::Done { line, relock } => {
                assert!(line.to_lowercase().contains("uploaded"), "got: {line}");
                assert!(!relock, "a push leaves the local file as it was");
            }
            _ => panic!("a push should be a plain done line"),
        }
    }

    #[test]
    fn a_pull_asks_to_unlock_again() {
        use super::{SyncReply, sync_reply_for};
        use password_manager::sync::SyncOutcome;
        // A pull replaces the local file, so the open session is stale.
        match sync_reply_for(SyncOutcome::Pulled { version: 4, backed_up: None }) {
            SyncReply::Done { line, relock } => {
                assert!(line.to_lowercase().contains("downloaded"), "got: {line}");
                assert!(relock, "a pull replaces the local file, so relock");
            }
            _ => panic!("a pull should be a plain done line"),
        }
    }

    #[test]
    fn a_pull_mentions_the_backup_when_there_is_one() {
        use super::{SyncReply, sync_reply_for};
        use password_manager::sync::SyncOutcome;
        let backed_up = Some(std::path::PathBuf::from("my-passwords.pmv.backup"));
        match sync_reply_for(SyncOutcome::Pulled { version: 9, backed_up }) {
            SyncReply::Done { line, .. } => {
                assert!(line.to_lowercase().contains("backed up"), "got: {line}");
            }
            _ => panic!("a pull should be a plain done line"),
        }
    }

    #[test]
    fn a_conflict_becomes_a_choice() {
        use super::{SyncReply, sync_reply_for};
        use password_manager::sync::SyncOutcome;
        assert!(
            matches!(
                sync_reply_for(SyncOutcome::Conflict { server_version: 2 }),
                SyncReply::Conflict
            ),
            "a conflict should offer a choice, not a plain line"
        );
    }

    #[test]
    fn an_unreachable_server_reads_plainly() {
        use super::friendly_sync_error;
        use password_manager::sync::SyncError;
        let line = friendly_sync_error(&SyncError::Network("connection refused".into()));
        assert!(line.to_lowercase().contains("reach"), "got: {line}");
        // The pop-up should not point at the command-line tool.
        assert!(!line.contains("pm-cli"), "no command-line hint in the app: {line}");
    }

    #[test]
    fn a_missing_address_is_reported_without_touching_the_network() {
        use super::{SyncReply, run_sync_once};
        use password_manager::sync::Force;
        // A path with no saved sync state, and no address typed: it should ask
        // for the address and never try to connect.
        let path = std::env::temp_dir().join(format!("pm-sync-test-{}.pmv", std::process::id()));
        match run_sync_once(&path, "", Force::Auto) {
            SyncReply::Failed(line) => {
                assert!(line.to_lowercase().contains("address"), "got: {line}");
            }
            _ => panic!("with no address, syncing should ask for one"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn flyout_sits_in_the_bottom_right() {
        use super::{egui, flyout_position};
        let monitor = egui::vec2(1920.0, 1080.0);
        let window = egui::vec2(360.0, 470.0);
        let pos = flyout_position(monitor, window);
        // Anchored toward the bottom-right, inside the screen, clear of the edge.
        assert!(pos.x > monitor.x / 2.0, "should hug the right: {pos:?}");
        assert!(pos.y > monitor.y / 2.0, "should hug the bottom: {pos:?}");
        assert!(pos.x + window.x <= monitor.x, "should stay on screen: {pos:?}");
        assert!(pos.y + window.y <= monitor.y, "should stay on screen: {pos:?}");
    }

    #[cfg(windows)]
    #[test]
    fn flyout_stays_on_a_tiny_screen() {
        use super::{egui, flyout_position};
        // On a screen smaller than the window, it clamps to the margin, never
        // off into negative coordinates.
        let pos = flyout_position(egui::vec2(200.0, 200.0), egui::vec2(360.0, 470.0));
        assert!(pos.x >= 0.0 && pos.y >= 0.0, "never off-screen: {pos:?}");
    }

    fn temp_app(name: &str) -> super::App {
        let root = std::env::temp_dir().join(format!("pm-gui-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut app = super::App::new(root.join("v.pmv").display().to_string());
        app.backup_dir = root.join("backups");
        app
    }

    fn vault() -> password_manager::Vault {
        use password_manager::{KdfParams, Vault};
        Vault::create("my test master password", KdfParams::fast_for_tests()).unwrap()
    }

    fn lose_a_backed_up_vault(app: &super::App) -> Vec<u8> {
        let bytes = vault().to_bytes().unwrap();
        std::fs::write(app.path(), &bytes).unwrap();
        password_manager::backup::back_up(
            &app.path(),
            &app.backup_dir,
            std::time::SystemTime::now(),
        )
        .unwrap();
        std::fs::remove_file(app.path()).unwrap();
        bytes
    }

    fn screen_text(app: &mut super::App) -> String {
        use super::egui;

        fn collect(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(text) => {
                    out.push_str(text.galley.text());
                    out.push('\n');
                }
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, out)),
                _ => {}
            }
        }

        let ctx = egui::Context::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                super::egui::vec2(860.0, 560.0),
            )),
            ..Default::default()
        };
        let mut text = String::new();
        for _ in 0..3 {
            let output = ctx.run_ui(input.clone(), |ui| {
                if app.session.is_some() {
                    app.main_screen_ui(ui);
                } else {
                    egui::CentralPanel::default_margins().show(ui, |ui| app.lock_screen_ui(ui));
                }
            });
            text.clear();
            output.shapes.iter().for_each(|s| collect(&s.shape, &mut text));
            let mut textures = output.textures_delta;
            textures.clear();
        }
        text
    }

    #[test]
    fn a_missing_vault_with_backups_warns_instead_of_offering_setup() {
        let mut app = temp_app("warn");
        lose_a_backed_up_vault(&app);

        let text = screen_text(&mut app);
        assert!(text.contains("is missing"), "got: {text}");
        assert!(text.contains("Restore"), "got: {text}");
        assert!(!text.contains("Set up my passwords"), "got: {text}");

        app.start_new = true;
        assert!(screen_text(&mut app).contains("Set up my passwords"));
    }

    #[test]
    fn a_first_run_without_backups_offers_setup() {
        let mut app = temp_app("first");
        let text = screen_text(&mut app);
        assert!(text.contains("Set up my passwords"), "got: {text}");
        assert!(!text.contains("Restore"), "got: {text}");
    }

    #[test]
    fn restoring_from_the_app_brings_the_vault_back_and_stays_locked() {
        let mut app = temp_app("restore");
        let bytes = lose_a_backed_up_vault(&app);
        let chosen = password_manager::backup::list(&app.path(), &app.backup_dir)[0].path.clone();

        app.restore(&chosen);

        assert_eq!(std::fs::read(app.path()).unwrap(), bytes);
        assert!(app.session.is_none());
        let text = screen_text(&mut app);
        assert!(text.contains("Restored the backup"), "got: {text}");
        assert!(text.contains("Unlock"), "got: {text}");
    }

    #[test]
    fn the_unlocked_app_lists_backups_by_date() {
        use password_manager::{DEFAULT_IDLE_TIMEOUT, Session, backup};
        let mut app = temp_app("panel");
        lose_a_backed_up_vault(&app);
        let made = backup::list(&app.path(), &app.backup_dir)[0].made;
        app.session = Some(Session::new(vault(), DEFAULT_IDLE_TIMEOUT));
        assert!(screen_text(&mut app).contains("Restore from backup"));

        app.main_screen.restore_panel = true;
        let text = screen_text(&mut app);
        assert!(text.contains(&backup::label(made)), "got: {text}");
    }

    #[test]
    fn the_unlocked_app_shows_how_many_logins_a_backup_holds() {
        use password_manager::{DEFAULT_IDLE_TIMEOUT, Entry, Session, backup};
        let mut app = temp_app("counts");
        let mut open = vault();
        open.add_entry(Entry::new("Email", "me", "pw"));
        open.add_entry(Entry::new("Bank", "me", "pw"));
        std::fs::write(app.path(), open.to_bytes().unwrap()).unwrap();
        backup::back_up(&app.path(), &app.backup_dir, std::time::SystemTime::now()).unwrap();
        app.session = Some(Session::new(open, DEFAULT_IDLE_TIMEOUT));
        app.main_screen.restore_panel = true;

        let text = screen_text(&mut app);
        assert!(text.contains("2 logins"), "got: {text}");
    }

    #[test]
    fn the_app_says_where_the_vault_was_moved() {
        let mut app = temp_app("moved");
        app.moved_notice = Some("Your password file was moved to X".into());
        assert!(screen_text(&mut app).contains("moved to X"));
    }
}

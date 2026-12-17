//! `pm`: the desktop app. It shares the library in `lib.rs` with the command
//! line, so encryption, the vault file and auto-lock are identical; this file
//! only draws the window and handles input. The UI is built with egui in
//! immediate mode: the `ui` method re-describes the whole window each frame and
//! reports clicks inline.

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
    PasswordOptions, Session, Vault, VaultError, browser, clipboard, connect_hardware_key,
    default_hardware_method, generate_password_with, health,
};

/// The shortest master password we accept (same rule as the command line).
const MIN_MASTER_LENGTH: usize = 12;

/// What a hidden password looks like on screen.
const HIDDEN: &str = "••••••••••••";

/// How wide the username and password values are on the details page.
const VALUE_WIDTH: f32 = 240.0;

/// The browser extension, embedded at build time so the app ships as a single
/// exe. The "Browser extension" pop-up writes these files back out as a
/// ready-to-load folder.
static EXTENSION_FILES: Dir = include_dir!("$CARGO_MANIFEST_DIR/extension");

/// Which browser a saved extension folder is for.
#[derive(Clone, Copy)]
enum ExtensionFlavor {
    /// Chrome, Edge and other Chromium browsers.
    Chromium,
    /// Firefox.
    Firefox,
}

impl ExtensionFlavor {
    /// The folder name written to disk.
    fn folder(self) -> &'static str {
        match self {
            ExtensionFlavor::Chromium => "pm-extension-chrome",
            ExtensionFlavor::Firefox => "pm-extension-firefox",
        }
    }
}

/// Write the embedded extension into `<parent>/<folder>` as a fresh,
/// ready-to-load folder, and return its full path. For Firefox the Firefox
/// manifest is written as `manifest.json`; for Chromium the Firefox manifest is
/// left out. The source README is skipped, so the loaded folder stays clean.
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

/// Every embedded file, walking subfolders (like `icons/`).
fn embedded_files<'a>(dir: &'a Dir<'a>) -> Vec<&'a include_dir::File<'a>> {
    let mut files: Vec<&include_dir::File> = dir.files().collect();
    for sub in dir.dirs() {
        files.extend(embedded_files(sub));
    }
    files
}

/// Where to write the extension: next to pm.exe, falling back to the
/// current folder.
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

    /// What the tray is telling us to do this frame.
    pub enum Action {
        /// Nothing happened.
        None,
        /// Open the window (tray icon clicked, or "Show" in the menu).
        Show,
        /// Quit the whole app ("Quit" in the menu).
        Quit,
    }

    /// Holds the live tray icon and the ids of its two menu entries, so we can
    /// tell which one was clicked. Dropping this removes the icon from the tray.
    pub struct Tray {
        _icon: TrayIcon,
        show_id: MenuId,
        quit_id: MenuId,
    }

    impl Tray {
        /// Create the tray icon and its menu. Returns `None` if the system
        /// won't give us a tray icon, in which case the app just shows its
        /// window normally.
        ///
        /// Must be called on the thread that runs the window's event loop
        /// (which is where eframe calls us from), because Windows delivers
        /// tray messages to that thread.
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

        /// Check for a tray click or menu choice since last frame.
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

    /// The tray icon: the app's logo (a green circle with a white "pm"),
    /// drawn in code so the app stays a single .exe with no image file.
    fn logo_icon() -> Icon {
        const SIZE: u32 = 32;
        // from_rgba only fails if the pixel count doesn't match the size,
        // which it always does here.
        Icon::from_rgba(password_manager::logo::rgba(SIZE), SIZE, SIZE).expect("32x32 icon")
    }
}

fn main() -> eframe::Result {
    // An optional file name after the program name picks the vault file.
    let vault_path = std::env::args().nth(1).unwrap_or_else(|| "my-passwords.pmv".to_string());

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
        Box::new(move |_creation_context| Ok(Box::new(App::new(vault_path)))),
    )
}

// The app's state: everything the window needs to remember between redraws.

struct App {
    /// The vault file's path, as typed in the box on the lock screen.
    vault_path: String,
    /// `Some` while unlocked. The session locks itself after 5 idle minutes.
    session: Option<Session>,
    /// What the lock screen remembers (the password boxes and any error).
    lock_screen: LockScreen,
    /// What the main screen remembers (search box, selection, editor...).
    main_screen: MainScreen,
    /// Unlocking takes about half a second on purpose (that's Argon2 making
    /// guesses expensive). It runs on a helper thread so the window doesn't
    /// freeze, and the result comes back through this.
    working: Option<Working>,
    /// A password we copied, waiting to be cleared off the clipboard.
    copied: Option<Copied>,
    /// The browser-extension connector, while it's running. It serves the
    /// current logins to the local extension over `127.0.0.1` and is wiped and
    /// stopped the moment the vault locks or the app closes.
    connector: Option<browser::ConnectorServer>,
    /// The system-tray icon (Windows only). `None` if the tray wasn't
    /// available, in which case we just show the window.
    #[cfg(windows)]
    tray: Option<tray::Tray>,
    /// Whether the window is currently shown (Windows only). It starts hidden
    /// in the tray.
    #[cfg(windows)]
    visible: bool,
    /// Set when the user chose Quit, so the next close actually exits instead
    /// of hiding back to the tray (Windows only).
    #[cfg(windows)]
    quitting: bool,
    /// `true` while the window is the compact flyout above the tray rather than
    /// the full app (Windows only).
    #[cfg(windows)]
    compact: bool,
}

#[derive(Default)]
struct LockScreen {
    /// `Zeroizing` wipes these from memory when they're replaced or dropped.
    master: Zeroizing<String>,
    confirm: Zeroizing<String>,
    use_hardware_key: bool,
    error: Option<String>,
    /// A calm note such as "Locked after 5 minutes idle."
    notice: Option<String>,
    /// Put the typing cursor in the password box on the next redraw (when
    /// the screen first shows, and after a wrong password).
    focus_password: bool,
}

#[derive(Default)]
struct MainScreen {
    search: String,
    /// The name of the login shown on the right.
    selected: Option<String>,
    show_password: bool,
    /// `Some` while adding or editing a login.
    editor: Option<Editor>,
    /// `Some(name)` while asking "Delete this login?".
    confirm_delete: Option<String>,
    /// A one-line message at the bottom, like "Saved." `true` = it's an error.
    message: Option<(String, bool)>,
    /// The last save failed, so the file on disk is behind what you see.
    unsaved: bool,
    /// `Some` while the password health dashboard is showing.
    health: Option<HealthView>,
    /// `true` while the browser-extension pop-up is open.
    connector_panel: bool,
    /// `true` while the sync pop-up is open.
    sync_panel: bool,
    /// The sync pop-up's state (server address and where the last sync stands).
    sync: SyncView,
    /// `Some` while the import pop-up is open.
    import: Option<ImportView>,
}

/// The import pop-up: the question before importing, then a reminder after.
enum ImportView {
    Preview { file: String, plan: password_manager::import::ImportPlan },
    Done { file: String, added: usize },
}

/// The sync pop-up's state: the server address being edited, and how the last
/// sync went.
#[derive(Default)]
struct SyncView {
    /// The server address, prefilled from what we last synced with.
    server: String,
    /// Where the sync stands.
    status: SyncStatus,
}

/// How a sync is going. Syncing talks to the network, so it runs on a helper
/// thread and the result comes back through the channel.
#[derive(Default)]
enum SyncStatus {
    /// Nothing happening.
    #[default]
    Idle,
    /// Running on a helper thread; the result arrives through here.
    Running(mpsc::Receiver<SyncReply>),
    /// Finished with a plain one-line result to show.
    Done(String),
    /// Both sides changed since the last sync, so the user must pick which to
    /// keep. Nothing was moved.
    Conflict,
    /// The sync failed; here's why, in plain words.
    Failed(String),
}

/// What a background sync came back with.
enum SyncReply {
    /// A success line to show. `relock` is true when the local vault was
    /// replaced by the server's copy, so the open session is now stale.
    Done { line: String, relock: bool },
    /// Both sides changed; the user must choose which copy to keep.
    Conflict,
    /// Something went wrong, described plainly.
    Failed(String),
}

/// The password health dashboard's state: the checked results, and how the
/// optional breach check is going.
#[derive(Default)]
struct HealthView {
    /// One row per login, with its strength and whether it's reused or old.
    report: Vec<health::EntryHealth>,
    /// Where the (optional) breach check stands.
    breach: BreachStatus,
}

/// How the breach check is going. It's off until the user asks, and runs on a
/// helper thread so the window doesn't freeze while it talks to the network.
#[derive(Default)]
enum BreachStatus {
    /// Not started.
    #[default]
    Idle,
    /// Running on a helper thread; the result comes back through here as a list
    /// of (login name, times seen in breaches).
    Running(mpsc::Receiver<Result<Vec<(String, u64)>, String>>),
    /// Finished. `checked` is how many logins got an answer, `breached` how many
    /// of those turned up in a breach, and `unchecked` how many couldn't be
    /// reached.
    Done { checked: usize, breached: usize, unchecked: usize },
    /// The whole check failed (offline, service down); here's why.
    Failed(String),
}

/// The add/edit form.
struct Editor {
    /// `None` when adding a new login, `Some(old name)` when editing one.
    original_name: Option<String>,
    /// The fields being typed. `Entry` wipes itself from memory when dropped.
    entry: Entry,
    show_password: bool,
    generate_length: usize,
    /// Generator options: whether to include digits and symbols.
    gen_digits: bool,
    gen_symbols: bool,
    error: Option<String>,
    /// Put the typing cursor in the Name box when the form first opens.
    focus_name: bool,
}

/// Unlocking or creating, running on a helper thread.
struct Working {
    result: mpsc::Receiver<Result<Vault, String>>,
    message: &'static str,
}

/// A password on the clipboard, and when to clear it.
struct Copied {
    clipboard: arboard::Clipboard,
    secret: Zeroizing<String>,
    clear_at: Instant,
}

/// Whenever a `Copied` is thrown away (time's up, you locked the vault, or
/// you closed the app), clear the clipboard if it still holds our password.
impl Drop for Copied {
    fn drop(&mut self) {
        clipboard::clear_if_still(&mut self.clipboard, &self.secret);
    }
}

/// Things you can do on the main screen. The drawing code only records what
/// was clicked; the changes happen afterwards, in `apply`. That keeps the
/// drawing code simple and avoids changing the list while we're drawing it.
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
    /// Open (or rebuild) the password health dashboard.
    ShowHealth,
    /// Close the dashboard and go back to the normal view.
    HideHealth,
    /// Start the opt-in breach check on the dashboard.
    CheckBreaches,
    /// Open the browser-extension pop-up.
    ShowConnectorPanel,
    /// Close the browser-extension pop-up.
    HideConnectorPanel,
    /// Start the local connector so the extension can fill logins.
    StartConnector,
    /// Stop the local connector.
    StopConnector,
    /// Copy the browser-extension token.
    CopyConnectorToken,
    /// Write the extension files out for Chrome or Edge.
    SaveExtensionChrome,
    /// Write the extension files out for Firefox.
    SaveExtensionFirefox,
    /// Pick a CSV export and show what importing it would do.
    Import,
    /// Add the previewed logins to the vault.
    ConfirmImport,
    /// Close the import pop-up.
    CloseImport,
    /// Open the sync pop-up.
    ShowSyncPanel,
    /// Close the sync pop-up.
    HideSyncPanel,
    /// Sync now, deciding automatically and stopping on a conflict.
    SyncNow,
    /// Resolve a conflict by keeping the local copy (upload it).
    SyncKeepMine,
    /// Resolve a conflict by keeping the server's copy (download it).
    SyncKeepServer,
}

/// The flyout's size, and the full app's size (both in points).
#[cfg(windows)]
const FLYOUT_SIZE: [f32; 2] = [360.0, 470.0];
#[cfg(windows)]
const FULL_SIZE: [f32; 2] = [860.0, 560.0];

/// Where the flyout sits: bottom-right of the monitor, clear of the taskbar,
/// with a small margin. Pure, so it can be tested without a window.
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
            session: None,
            lock_screen: LockScreen { focus_password: true, ..LockScreen::default() },
            main_screen: MainScreen::default(),
            working: None,
            copied: None,
            connector: None,
            #[cfg(windows)]
            tray: tray::Tray::new(),
            #[cfg(windows)]
            visible: false,
            #[cfg(windows)]
            quitting: false,
            #[cfg(windows)]
            compact: true,
        }
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(self.vault_path.trim())
    }

    /// Lock now: wipe the vault from memory, close the editor (which wipes
    /// what was typed in it) and clear the clipboard.
    fn lock(&mut self, notice: Option<String>) {
        if let Some(mut session) = self.session.take() {
            session.lock();
        }
        self.main_screen = MainScreen::default();
        self.copied = None;
        // Dropping the connector stops its thread and wipes the login snapshot,
        // so nothing is served once the vault is locked.
        self.connector = None;
        self.lock_screen.notice = notice;
        self.lock_screen.focus_password = true;
    }

    // The system tray (Windows only)

    /// Act on tray clicks and the window's close button once per frame.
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

    /// Show the window. A tray click opens the compact flyout above the tray;
    /// the full app is one click away from there.
    #[cfg(windows)]
    fn show_window(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
        self.visible = true;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        self.enter_compact(ctx);
    }

    /// Shrink to the compact flyout: a small window anchored above the tray,
    /// kept on top, where you can unlock and copy without the full app.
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

    /// Grow to the full app window: normal size, centered, no longer on top.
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

    /// Hide the window back to the tray and lock the vault, so opening it
    /// again asks for the master password.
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

    /// Run slow work on a helper thread and collect the result later.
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

    /// Has the helper thread finished?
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

    /// Has the breach-check helper thread finished? If so, fold its results
    /// into the dashboard.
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

    /// Has the sync helper thread finished? If so, show the result. A pull
    /// replaced the local file, so the open session is stale: lock it and tell
    /// the user to unlock again.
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
                ui.add_enabled(
                    !busy,
                    egui::TextEdit::singleline(&mut self.vault_path).desired_width(width),
                );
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
    }

    // The compact flyout (Windows only)

    /// The small window that pops up above the tray: a quick unlock, then search
    /// and copy, without opening the full app.
    #[cfg(windows)]
    fn compact_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut actions: Vec<Action> = Vec::new();
        let mut open_full = false;
        let mut unlock = false;

        egui::CentralPanel::default_margins().show(ui, |ui| {
            let busy = self.working.is_some();
            let App { session, main_screen: screen, lock_screen, copied, vault_path, .. } = self;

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
        let App { session, main_screen: screen, copied, connector, .. } = self;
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

    /// The current logins, as the connector serves them. Called whenever the
    /// vault changes so the running extension sees an up-to-date list.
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

    /// Carry out a click from the main screen.
    fn apply(&mut self, action: Action) {
        if let Action::Lock = action {
            self.lock(None);
            return;
        }
        let Some(vault) = self.session.as_mut().and_then(|s| s.peek()) else {
            return;
        };
        let screen = &mut self.main_screen;
        let path = PathBuf::from(self.vault_path.trim());

        match action {
            Action::Lock => {}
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
    /// Runs before every redraw, and also every so often while the window is
    /// minimised. This is where the timers live.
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

/// The add/edit form.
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

/// One login's details, with copy buttons.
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

/// A wide, highlighted button for the lock screen. Returns `true` if clicked.
fn big_button(ui: &mut egui::Ui, enabled: bool, text: &str) -> bool {
    let fill = ui.visuals().selection.bg_fill;
    let button = egui::Button::new(egui::RichText::new(text).strong().size(15.0))
        .fill(fill)
        .min_size(egui::vec2(0.0, 34.0));
    // "Justified" stretches the button across the column, text in the middle.
    ui.vertical_centered_justified(|ui| ui.add_enabled(enabled, button).clicked()).inner
}

/// Write the vault to disk and say how it went at the bottom of the window.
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

/// Start a sync on a helper thread so the window doesn't freeze while it talks
/// to the network. The result is picked up later in `check_sync_work`.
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

/// Run one sync against the server and turn the outcome into something the
/// pop-up can show. Reads and writes only the encrypted file, so it never
/// needs the master password. A token, if the server wants one, is read from
/// the `PM_SYNC_TOKEN` variable, the same as the command-line tool, so it's
/// never written to disk.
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

/// Turn a sync outcome into the pop-up's reply. Pure, so the wording and the
/// "relock after a pull" rule can be tested without a server.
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

/// Turn a sync error into a short, plain line for the pop-up, without the
/// command-line hints the error carries by default.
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

/// A colour for a strength label: red for weak, amber for fair, green for
/// strong. Uses the theme's own warning/error colours so it reads in light and
/// dark mode alike.
fn strength_color(ui: &egui::Ui, strength: health::Strength) -> egui::Color32 {
    use health::Strength::*;
    match strength {
        VeryWeak | Weak => ui.visuals().error_fg_color,
        Fair => ui.visuals().warn_fg_color,
        Strong | VeryStrong => egui::Color32::from_rgb(40, 160, 70),
    }
}

/// Turn a "seconds since 1970" stamp into a friendly age like "3 days ago".
/// Returns `None` for logins saved before we started recording this (stamp 0).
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

/// The password health dashboard.
/// The one-line result shown after a breach check finishes: a plain "clean"
/// message with the count, or how many passwords turned up in a breach.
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

/// Does this login match what's typed in the search box? Looks at the name,
/// the username and the website, ignoring upper and lower case.
fn matches_search(entry: &Entry, search: &str) -> bool {
    let search = search.trim().to_lowercase();
    search.is_empty()
        || [&entry.name, &entry.username, &entry.url]
            .iter()
            .any(|field| field.to_lowercase().contains(&search))
}

/// Mouse movement, clicks, scrolling and typing count as activity.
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

/// "4:05" for 4 minutes 5 seconds.
fn clock(d: Duration) -> String {
    let s = d.as_secs();
    format!("{}:{:02}", s / 60, s % 60)
}

/// Library messages are written like "wrong password or damaged file". On
/// screen we want a sentence: "Wrong password or damaged file."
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
}

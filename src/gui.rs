// Release builds on Windows hide the console window; debug builds keep it so
// errors are visible.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::rc::Rc;
#[cfg(any(windows, target_os = "macos"))]
use std::sync::Arc;
use std::sync::mpsc::{self, TryRecvError};
#[cfg(any(windows, target_os = "macos"))]
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui;
use include_dir::{Dir, include_dir};
use zeroize::{Zeroize, Zeroizing};

use password_manager::backup::{Backup, Listing};
use password_manager::clipboard::{Clearing, CopiedSecret};
use password_manager::import::{self, ImportError, ImportPlan, Outcome, ParsedCsv};
use password_manager::printable::printable;
use password_manager::settings::{self, Kind, Settings};
use password_manager::sync::{self, Force, HttpStore, SyncError, SyncOutcome, SyncState};
use password_manager::{
    DEFAULT_IDLE_TIMEOUT, Entry, HARDWARE_KEY_SUPPORTED, HardwareKey, HardwareMethod, KdfParams,
    MAX_WORDS, MIN_WORDS, PassphraseOptions, Separator, Session, Updated, Vault, VaultError,
    backup, browser, clipboard, connect_hardware_key, default_hardware_method, generate_passphrase,
    generate_password_with, health, location, totp,
};

mod theme;

use theme::Icon;

const MIN_MASTER_LENGTH: usize = 12;

const HIDDEN: &str = "••••••••••••";

// The top bar and the browser extension pop-up just fit in this.
const FULL_MIN_SIZE: [f32; 2] = points(settings::SMALLEST_WINDOW);

const LAST_TRY: Duration = Duration::from_secs(3);

// On Linux a file picker needs a desktop toolkit chosen at build time.
const HAS_FILE_PICKER: bool = cfg!(any(windows, target_os = "macos"));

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

    fn how_to_load(self) -> &'static str {
        match self {
            ExtensionFlavor::Chromium => {
                "In Chrome or Edge, open the extensions page, turn on Developer mode, and use Load \
                 unpacked to pick that folder."
            }
            ExtensionFlavor::Firefox => {
                "In Firefox, open about:debugging, choose This Firefox, then Load Temporary \
                 Add-on, and pick manifest.json in that folder."
            }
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

// The Windows system tray.
//
// On Windows the app lives in the tray (the little icons next to the clock)
// instead of sitting in the taskbar all the time. A left-click on the tray icon
// opens the window, closing it hides it back to the tray (and locks the vault),
// and a right-click menu has Show and Quit.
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
    location::load_dlls_from_system32_only();

    // An optional file name after the program name picks the vault file.
    let startup = location::startup(std::env::args_os().nth(1).map(PathBuf::from));
    let vault_path = startup.vault.display().to_string();
    let settings = Settings::load(&location::data_dir());

    let viewport = egui::ViewportBuilder::default()
        .with_title("Password Manager")
        .with_inner_size(points(settings.window))
        .with_min_inner_size(FULL_MIN_SIZE)
        .with_icon(egui::IconData {
            rgba: password_manager::logo::rgba(256),
            width: 256,
            height: 256,
        });

    // It opens as the tray window, so it starts in that place and size. Windows
    // gives points here, because the window library turns scaling on later.
    #[cfg(windows)]
    let viewport = {
        let viewport = viewport.with_inner_size(FLYOUT_SIZE).with_min_inner_size(FLYOUT_MIN_SIZE);
        match work_area() {
            Some(work) => {
                let window = egui::Vec2::from(FLYOUT_SIZE) + egui::Vec2::from(USUAL_FRAME);
                viewport.with_position(flyout_position(work, window))
            }
            None => viewport,
        }
    };

    let options = eframe::NativeOptions { viewport, ..Default::default() };

    eframe::run_native(
        "Password Manager",
        options,
        Box::new(move |creation| {
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut app = App::new(creation.egui_ctx.clone(), vault_path);
            app.moved_notice = startup.message;
            app.others = startup.others;
            app.use_settings(settings);
            // The tray icon has to be made on the window's own thread.
            #[cfg(windows)]
            {
                app.tray = tray::Tray::new();
            }
            Ok(Box::new(app))
        }),
    )
}

const fn points(size: [u32; 2]) -> [f32; 2] {
    [size[0] as f32, size[1] as f32]
}

// The app's state: everything the window needs to remember between redraws.

struct App {
    ctx: egui::Context,
    vault_path: String,
    backup_dir: PathBuf,
    data_dir: PathBuf,
    settings: Settings,
    // What the settings file holds, or would if it could be written.
    saved_settings: Settings,
    // Choices that may still be changing, such as while a slider is dragged.
    unsaved_settings: Option<(Settings, Instant)>,
    settings_error: Option<String>,
    size_watch: SizeWatch,
    #[cfg(windows)]
    title_bar_set: Option<Instant>,
    // Why the last save has no backup. Stays until a save has one.
    backup_warning: Option<String>,
    moved_notice: Option<String>,
    // Password files in places older versions used.
    others: Vec<PathBuf>,
    start_new: bool,
    show_restore: bool,
    locked_backups: Option<LockedBackups>,
    session: Option<Session>,
    lock_screen: LockScreen,
    main_screen: MainScreen,
    working: Option<Working>,
    copied: Option<CopiedSecret>,
    last_copy: Option<LastCopy>,
    clearing: Option<Clearing>,
    // Never written to disk. It outlives a lock, because a sync that downloads
    // the vault locks it.
    sync_token: Zeroizing<String>,
    connector: Option<browser::ConnectorServer>,
    #[cfg(windows)]
    tray: Option<tray::Tray>,
    #[cfg(windows)]
    started: bool,
    #[cfg(windows)]
    quitting: bool,
    #[cfg(windows)]
    compact: bool,
}

// What a button copied. Only which button it was, never the text.
#[derive(Clone, PartialEq, Debug)]
enum Copied {
    Username(String),
    Password(String),
    Code(String),
    Token,
}

struct LastCopy {
    what: Copied,
    at: Instant,
}

// The button that says Copied now, and when the clipboard clears. A username stays
// on the clipboard, so its button has no seconds.
struct Feedback {
    what: Copied,
    seconds: Option<u64>,
}

const COPIED_SHOWN: Duration = Duration::from_secs(2);

// `left` is what the clipboard timer has left. For a secret nothing else decides how
// long its button says Copied.
fn feedback(last: Option<&LastCopy>, left: Option<Duration>, now: Instant) -> Option<Feedback> {
    let last = last?;
    let seconds = left.map(whole_seconds);
    let shown = match last.what {
        Copied::Username(_) => now.saturating_duration_since(last.at) < COPIED_SHOWN,
        _ => seconds.is_some(),
    };
    shown.then(|| Feedback { what: last.what.clone(), seconds })
}

// Counts down to 1, not to 0.
fn whole_seconds(left: Duration) -> u64 {
    left.as_nanos().div_ceil(1_000_000_000) as u64
}

// Kept as long as the lock screen is about the same file.
struct LockedBackups {
    path: String,
    exists: bool,
    listing: Rc<Listing>,
}

#[derive(Default)]
struct LockScreen {
    master: Zeroizing<String>,
    confirm: Zeroizing<String>,
    // The options of a suggested passphrase, while it is what the first box holds.
    suggested: Option<PassphraseOptions>,
    use_hardware_key: bool,
    error: Option<String>,
    notice: Option<String>,
    focus_password: bool,
}

#[derive(Default)]
struct MainScreen {
    search: String,
    finder: Option<Finder>,
    selected: Option<String>,
    show_password: bool,
    editor: Option<Editor>,
    confirm_delete: Option<String>,
    message: Option<(String, bool)>,
    replaced: Option<Replaced>,
    change_master: Option<ChangeMaster>,
    health: Option<HealthView>,
    connector_panel: bool,
    settings_panel: bool,
    extension_saved: Option<(ExtensionFlavor, PathBuf)>,
    // Counting the logins decrypts every backup, so this is made once, when the
    // pop-up opens.
    restore_panel: Option<Listing>,
    sync_panel: bool,
    sync: SyncView,
    import: Option<ImportView>,
    // Which row of the tray window the arrow keys are on.
    #[cfg(any(windows, test))]
    highlight: Option<usize>,
    // Scroll the list to the selected login, after the arrows moved it.
    reveal: bool,
}

// The quick finder that Ctrl+K opens.
#[derive(Default)]
struct Finder {
    search: String,
    picked: usize,
}

// The password file is gone, or is one this window's key can't open. Nothing can
// be saved to it, and this window may hold the only good copy.
#[derive(Default)]
struct Replaced {
    result: Option<(String, bool)>,
}

#[derive(Default)]
struct ChangeMaster {
    current: Zeroizing<String>,
    new: Zeroizing<String>,
    confirm: Zeroizing<String>,
    suggested: Option<PassphraseOptions>,
    has_focus: bool,
    error: Option<String>,
    step: ChangeStep,
}

#[derive(Default)]
enum ChangeStep {
    #[default]
    Asking,
    Running(Working),
    Changed(OldCopies),
}

// What the old master password still opens after a change.
#[derive(Default)]
struct OldCopies {
    backups: Vec<Backup>,
    // Backups of this location that neither password opens.
    neither: Vec<Backup>,
    elsewhere: usize,
    // Whether the saved file opened again.
    checked: bool,
    synced: bool,
    connected: bool,
    result: Option<(String, bool)>,
}

enum ImportView {
    Picking(mpsc::Receiver<Option<PickedCsv>>),
    // `details` is one line for each thing left out or already known.
    Preview { file: String, plan: ImportPlan, details: String, error: Option<String> },
    Nothing { text: String, details: String },
    Done { file: String, outcome: Outcome },
}

struct PickedCsv {
    file: String,
    parsed: Result<ParsedCsv, ImportError>,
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
    Question {
        text: String,
        keep_server: Option<Force>,
    },
    Failed(String),
}

#[derive(Debug)]
enum SyncReply {
    Done { line: String, relock: bool },
    Question { text: String, keep_server: Option<Force> },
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
    Running(health::BreachCheck),
    Done {
        checked: usize,
        breached: usize,
        unchecked: usize,
    },
    Failed(String),
}

struct Editor {
    // The login as it was when it was opened here. None for a new one.
    original: Option<Entry>,
    entry: Entry,
    show_password: bool,
    show_totp: bool,
    error: Option<String>,
    // What a save that failed tried to write. It gets one more try before the
    // idle lock.
    failed: Option<Entry>,
    focus_name: bool,
}

struct Working {
    result: mpsc::Receiver<Result<Vault, String>>,
    message: &'static str,
}

impl Working {
    fn start(
        ctx: &egui::Context,
        message: &'static str,
        work: impl FnOnce() -> Result<Vault, VaultError> + Send + 'static,
    ) -> Working {
        let (sender, result) = mpsc::channel();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let result = work().map_err(|e| sentence(&e.to_string()));
            let _ = sender.send(result);
            ctx.request_repaint(); // wake the window up to show the result
        });
        Working { result, message }
    }

    // None while it is still busy.
    fn finished(&self) -> Option<Result<Vault, String>> {
        match self.result.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err("Something went wrong. Please try again.".into()))
            }
        }
    }
}

enum Action {
    Lock,
    ShowFinder,
    HideFinder,
    Select(String),
    NewLogin,
    Edit(String),
    AskDelete(String),
    Delete(String),
    CopyPassword(String),
    CopyUsername(String),
    CopyTotp(String),
    CopyTyped(Zeroizing<String>),
    SaveEditor,
    CancelEditor,
    SaveSeparately,
    GoBack,
    ShowChangeMaster,
    HideChangeMaster,
    ChangeMaster,
    DeleteOldBackups,
    DeleteOtherBackups,
    ShowRestorePanel,
    HideRestorePanel,
    Restore(PathBuf),
    ShowHealth,
    HideHealth,
    CheckBreaches,
    ShowSettings,
    HideSettings,
    ShowConnectorPanel,
    HideConnectorPanel,
    StartConnector,
    StopConnector,
    CopyConnectorToken,
    ResetConnectorToken,
    SaveExtension(ExtensionFlavor),
    CopyExtensionPath,
    Import,
    ConfirmImport,
    CloseImport,
    ShowSyncPanel,
    HideSyncPanel,
    SyncNow,
    SyncKeepMine,
    SyncKeepServer(Force),
}

#[cfg(any(windows, test))]
const FLYOUT_SIZE: [f32; 2] = [360.0, 470.0];
#[cfg(windows)]
const FLYOUT_MIN_SIZE: [f32; 2] = [300.0, 340.0];

// What the title bar and the edges add on Windows 11, until it can be measured.
#[cfg(windows)]
const USUAL_FRAME: [f32; 2] = [16.0, 39.0];

// The part of the main screen that the taskbar leaves free, in pixels once there
// is a window.
#[cfg(windows)]
fn work_area() -> Option<egui::Rect> {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SystemParametersInfoW(action: u32, param: u32, value: *mut i32, flags: u32) -> i32;
    }
    const SPI_GETWORKAREA: u32 = 0x30;
    let mut sides = [0; 4];
    let answered = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, sides.as_mut_ptr(), 0) };
    let [left, top, right, bottom] = sides.map(|side| side as f32);
    (answered != 0)
        .then(|| egui::Rect::from_min_max(egui::pos2(left, top), egui::pos2(right, bottom)))
}

#[cfg(windows)]
fn title_bar_is_dark(frame: &eframe::Frame) -> Option<bool> {
    use eframe::wgpu::rwh::{HasWindowHandle, RawWindowHandle};
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmGetWindowAttribute(window: isize, attribute: u32, value: *mut i32, size: u32) -> i32;
    }
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    let RawWindowHandle::Win32(window) = frame.window_handle().ok()?.as_raw() else {
        return None;
    };
    let (window, mut dark) = (window.hwnd.get(), 0);
    let answer =
        unsafe { DwmGetWindowAttribute(window, DWMWA_USE_IMMERSIVE_DARK_MODE, &mut dark, 4) };
    (answer == 0).then_some(dark != 0)
}

// Where the tray window goes: beside the clock, above the taskbar. `window`
// includes the title bar and the edges Windows adds.
#[cfg(any(windows, test))]
fn flyout_position(work: egui::Rect, window: egui::Vec2) -> egui::Pos2 {
    // Those edges are invisible and about 7 wide, so this looks like 12.
    const EDGE: f32 = 5.0;
    (work.max - window - egui::Vec2::splat(EDGE)).max(work.min)
}

// The size and the place of the full app: in the middle, and shorter if the
// screen has no room for all of it. `frame` is the title bar and the edges.
#[cfg(any(windows, test))]
fn full_placement(
    work: egui::Rect,
    frame: egui::Vec2,
    wanted: egui::Vec2,
) -> (egui::Vec2, egui::Pos2) {
    let room = (work.size() - frame).max(FULL_MIN_SIZE.into());
    let size = wanted.min(room);
    (size, (work.center() - (size + frame) / 2.0).max(work.min))
}

impl App {
    fn new(ctx: egui::Context, vault_path: String) -> App {
        theme::install(&ctx);
        App {
            ctx,
            vault_path,
            backup_dir: backup::default_dir(),
            data_dir: location::data_dir(),
            settings: Settings::default(),
            saved_settings: Settings::default(),
            unsaved_settings: None,
            settings_error: None,
            size_watch: SizeWatch::default(),
            #[cfg(windows)]
            title_bar_set: None,
            backup_warning: None,
            moved_notice: None,
            others: Vec::new(),
            start_new: false,
            show_restore: false,
            locked_backups: None,
            session: None,
            lock_screen: LockScreen { focus_password: true, ..LockScreen::default() },
            main_screen: MainScreen::default(),
            working: None,
            copied: None,
            last_copy: None,
            clearing: None,
            sync_token: Zeroizing::new(std::env::var("PM_SYNC_TOKEN").unwrap_or_default()),
            connector: None,
            #[cfg(windows)]
            tray: None,
            #[cfg(windows)]
            started: false,
            #[cfg(windows)]
            quitting: false,
            #[cfg(windows)]
            compact: true,
        }
    }

    fn use_settings(&mut self, settings: Settings) {
        self.settings = settings;
        self.saved_settings = settings;
        set_theme(&self.ctx, settings.theme);
    }

    // Saves a changed choice once it has settled. A file that can't be written is
    // tried again at the next change, and until then the choice holds for this run.
    fn keep_settings(&mut self, now: Instant, closing: bool) {
        const SETTLED: Duration = Duration::from_millis(500);
        if self.settings == self.saved_settings {
            self.unsaved_settings = None;
            return;
        }
        let since = match self.unsaved_settings {
            Some((settings, since)) if settings == self.settings => since,
            _ => now,
        };
        self.unsaved_settings = Some((self.settings, since));
        if !closing && now.saturating_duration_since(since) < SETTLED {
            return;
        }
        self.unsaved_settings = None;
        self.saved_settings = self.settings;
        self.settings_error = self.settings.save(&self.data_dir).err().map(|e| e.to_string());
    }

    fn locked_backups(&mut self) -> Rc<Listing> {
        let path = self.path();
        let exists = path.is_file();
        let current = self
            .locked_backups
            .as_ref()
            .filter(|known| known.path == self.vault_path && known.exists == exists);
        if let Some(known) = current {
            return known.listing.clone();
        }
        let listing = Rc::new(backup::listing(&path, &self.backup_dir, None));
        self.locked_backups =
            Some(LockedBackups { path: self.vault_path.clone(), exists, listing: listing.clone() });
        listing
    }

    fn restore(&mut self, chosen: &std::path::Path) {
        let path = self.path();
        let when = backup::list(&path, &self.backup_dir)
            .iter()
            .find(|b| b.path == chosen)
            .map(|b| backup::label(b.made))
            .unwrap_or_default();
        self.locked_backups = None;
        // The id changes with the master password.
        let id = |file: &std::path::Path| {
            std::fs::read(file).ok().and_then(|bytes| Vault::id_of(&bytes).ok())
        };
        let other_password = id(&path).is_some_and(|now| Some(now) != id(chosen));
        match backup::restore(&path, &self.backup_dir, chosen) {
            Ok(()) => {
                let mut notice = format!(
                    "Restored the backup from {when}. Unlock it with the master password you \
                     had then."
                );
                if other_password {
                    notice.push_str(
                        " If you changed that one because someone may know it, change it again now.",
                    );
                }
                self.lock(Some(notice));
            }
            Err(e) => {
                let message = format!("Couldn't restore that backup: {}", sentence(&e.to_string()));
                if self.session.is_some() {
                    self.main_screen.restore_panel = None;
                    self.main_screen.message = Some((message, true));
                } else {
                    self.lock_screen.error = Some(message);
                }
            }
        }
    }

    fn use_other_file(&mut self, other: PathBuf) {
        let current = self.path();
        self.others.retain(|path| *path != other);
        if current.is_file() {
            self.others.push(current);
        }
        self.vault_path = other.display().to_string();
        // It names the file that was in use until now.
        self.moved_notice = None;
        self.lock(None);
    }

    fn path(&self) -> PathBuf {
        PathBuf::from(self.vault_path.trim())
    }

    fn lock(&mut self, notice: Option<String>) {
        if let Some(mut session) = self.session.take() {
            session.lock();
        }
        // Anyone can read the lock screen, so it doesn't say which login.
        let typing = self.main_screen.editor.as_ref().is_some_and(Editor::has_changes);
        let lost = typing.then(|| "What you typed in the open login wasn't saved.".to_string());
        let notice = [notice, lost].into_iter().flatten().collect::<Vec<_>>().join(" ");
        let notice = Some(notice).filter(|text| !text.is_empty());
        // An unlock that is still running would open the vault again.
        self.working = None;
        self.main_screen = MainScreen::default();
        self.show_restore = false;
        self.locked_backups = None;
        self.start_new = false;
        self.clear_clipboard();
        // Dropping the connector stops its thread and wipes the login snapshot,
        // so nothing is served once the vault is locked.
        self.connector = None;
        self.lock_screen = LockScreen { notice, focus_password: true, ..LockScreen::default() };
        self.forget_typed_text();
    }

    // What egui remembers about text boxes includes their earlier texts, for
    // undo. That has notes in it, and boxes in the next editor share it.
    fn forget_typed_text(&self) {
        self.ctx.data_mut(|data| {
            data.remove_by_type::<egui::text_edit::TextEditState>();
        });
    }

    // Closing the window locks or quits, and what was typed would be gone. True
    // the first time, so that closing it again does discard it.
    fn typing_stops_a_close(&mut self) -> bool {
        const WARNING: &str = "This login isn't saved yet. Save it, or close the window again to \
                               discard what you typed.";
        let editor = self.main_screen.editor.as_mut().filter(|editor| editor.has_changes());
        let Some(editor) = editor.filter(|e| e.error.as_deref() != Some(WARNING)) else {
            return false;
        };
        editor.error = Some(WARNING.into());
        true
    }

    // The system tray (Windows only)

    #[cfg(windows)]
    fn handle_tray(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;

        // eframe shows the window once it is drawn, even one that asks to start
        // hidden, so it starts as the flyout.
        if !self.started {
            self.started = true;
            self.show_window(ctx);
        }

        // A tray click or menu choice. Poll into a value first so we're not
        // still borrowing `self.tray` when we call `self` methods below.
        if let Some(action) = self.tray.as_ref().map(tray::Tray::poll) {
            match action {
                tray::Action::Show => self.show_window(ctx),
                tray::Action::Quit if self.typing_stops_a_close() => self.enter_full(ctx),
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
            if !self.typing_stops_a_close() {
                self.hide_window(ctx);
            } else if self.compact {
                self.enter_full(ctx);
            }
        }

        // Keep getting woken while hidden so a tray click opens the window
        // without a noticeable delay.
        ctx.request_repaint_after(Duration::from_millis(200));
    }

    // The window library gives the title bar the theme of Windows again after any
    // change in the Windows settings, also when another one was picked here.
    #[cfg(windows)]
    fn keep_title_bar(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        let (theme, dark) = match self.settings.theme {
            settings::Theme::System => return,
            settings::Theme::Light => (egui::SystemTheme::Light, false),
            settings::Theme::Dark => (egui::SystemTheme::Dark, true),
        };
        // Not more often, in case Windows doesn't do it.
        let lately = self.title_bar_set.is_some_and(|at| at.elapsed() < Duration::from_secs(1));
        if !lately && title_bar_is_dark(frame).is_some_and(|is_dark| is_dark != dark) {
            self.title_bar_set = Some(Instant::now());
            ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(theme));
        }
    }

    #[cfg(windows)]
    fn show_window(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        self.enter_compact(ctx);
    }

    #[cfg(windows)]
    fn enter_compact(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
        self.compact = true;
        // The box in the full app may have had the keyboard, and this is another one.
        self.lock_screen.focus_password = true;
        let size = egui::Vec2::from(FLYOUT_SIZE);
        // First, because Windows brings back the old size after a maximized one.
        ctx.send_viewport_cmd(ViewportCommand::Maximized(false));
        // The startup minimum is for the full app; the flyout is smaller, so
        // lower it first or the resize below is clamped.
        ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(FLYOUT_MIN_SIZE.into()));
        ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
        ctx.send_viewport_cmd(ViewportCommand::WindowLevel(
            egui::viewport::WindowLevel::AlwaysOnTop,
        ));
        if let Some((work, frame)) = Self::room_on_screen(ctx) {
            let position = flyout_position(work, size + frame);
            ctx.send_viewport_cmd(ViewportCommand::OuterPosition(position));
        }
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    // The free part of the screen, and what the window's own frame adds to it.
    #[cfg(windows)]
    fn room_on_screen(ctx: &egui::Context) -> Option<(egui::Rect, egui::Vec2)> {
        let work = work_area()? / ctx.pixels_per_point();
        let rects = ctx.input(|i| i.viewport().outer_rect.zip(i.viewport().inner_rect));
        let frame = rects.map_or(USUAL_FRAME.into(), |(outer, inner)| outer.size() - inner.size());
        Some((work, frame))
    }

    #[cfg(windows)]
    fn enter_full(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
        self.compact = false;
        self.lock_screen.focus_password = true;
        let wanted = egui::Vec2::from(points(self.settings.window));
        let placement =
            Self::room_on_screen(ctx).map(|(work, frame)| full_placement(work, frame, wanted));
        let size = placement.map_or(wanted, |(size, _)| size);
        self.size_watch.shrunk = (size != wanted).then(|| rounded(size));
        ctx.send_viewport_cmd(ViewportCommand::Maximized(false));
        ctx.send_viewport_cmd(ViewportCommand::WindowLevel(egui::viewport::WindowLevel::Normal));
        ctx.send_viewport_cmd(ViewportCommand::MinInnerSize(FULL_MIN_SIZE.into()));
        ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
        if let Some((_, position)) = placement {
            ctx.send_viewport_cmd(ViewportCommand::OuterPosition(position));
        }
        ctx.send_viewport_cmd(ViewportCommand::Focus);
    }

    #[cfg(windows)]
    fn hide_window(&mut self, ctx: &egui::Context) {
        use egui::ViewportCommand;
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
        let backups = self.backup_dir.clone();
        let screen = &mut self.lock_screen;
        if let Some(problem) = new_master_problem(&screen.master, &screen.confirm) {
            screen.error = Some(problem);
            return;
        }

        let master = std::mem::take(&mut screen.master);
        screen.confirm = Zeroizing::default();
        screen.suggested = None;
        let use_key = screen.use_hardware_key;
        let message = if use_key {
            "Setting up your password file. If your security key is blinking, touch it."
        } else {
            "Setting up your password file..."
        };
        self.run_in_background(ctx, message, move || {
            let key: Option<Box<dyn HardwareKey>> =
                if use_key { Some(connect_hardware_key(default_hardware_method())?) } else { None };
            let mut vault =
                Vault::create_with_key(&master, KdfParams::recommended(), key.as_deref())?;
            // Fails if a password file appeared here in the meantime.
            vault.save_in(&path, &backups).map_err(|e| match e {
                VaultError::ChangedOnDisk => VaultError::Refused(
                    "a password file appeared there in the meantime, so nothing was saved".into(),
                ),
                e => e,
            })?;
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
        self.working = Some(Working::start(ctx, message, work));
    }

    fn check_background_work(&mut self) {
        let Some(result) = self.working.as_ref().and_then(Working::finished) else {
            return;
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
        let BreachStatus::Running(check) = &hv.breach else {
            return;
        };
        match check.try_recv() {
            Ok(Ok(answers)) => {
                health::apply_breach_answers(&mut hv.report, &answers);
                let summary = health::summarize(&hv.report);
                hv.breach = BreachStatus::Done {
                    checked: answers.len(),
                    breached: summary.breached,
                    unchecked: summary.unchecked,
                };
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
                self.show_sync_result(SyncStatus::Done(line));
            }
            SyncReply::Done { line, relock: true } => {
                let typing = self.main_screen.editor.as_ref().is_some_and(Editor::has_changes);
                if typing || self.main_screen.change_master.is_some() {
                    self.load_download(line);
                } else {
                    self.lock(Some(format!("{line} Unlock again to see the latest.")));
                }
            }
            SyncReply::Question { text, keep_server } => {
                self.show_sync_result(SyncStatus::Question { text, keep_server });
            }
            SyncReply::Failed(err) => self.show_sync_result(SyncStatus::Failed(err)),
        }
    }

    // The pop-up starts afresh when it opens, so with it closed this would never
    // be seen.
    fn show_sync_result(&mut self, status: SyncStatus) {
        let screen = &mut self.main_screen;
        if !screen.sync_panel {
            screen.message = match &status {
                SyncStatus::Done(line) => Some((line.clone(), false)),
                SyncStatus::Failed(why) => Some((why.clone(), true)),
                SyncStatus::Question { .. } => {
                    Some(("Not synced yet. Open Sync and press Sync now.".into(), true))
                }
                SyncStatus::Idle | SyncStatus::Running(_) => None,
            };
        }
        screen.sync.status = status;
    }

    // Shows what a sync downloaded without a lock, which would throw away what
    // was typed since the sync started.
    fn load_download(&mut self, line: String) {
        let path = self.path();
        let Some(vault) = self.session.as_mut().and_then(|s| s.peek()) else {
            return;
        };
        let screen = &mut self.main_screen;
        if let Err(VaultError::ChangedOnDisk) = vault.reload_if_changed(&path) {
            screen.replaced = Some(Replaced::default());
        }
        if let Some(server) = self.connector.as_ref() {
            server.update_logins(Self::connector_records(vault));
        }
        self.show_sync_result(SyncStatus::Done(line));
    }

    fn check_import_work(&mut self) {
        let Some(ImportView::Picking(receiver)) = &self.main_screen.import else {
            return;
        };
        let picked = match receiver.try_recv() {
            Ok(picked) => picked,
            Err(TryRecvError::Empty) => return, // still choosing
            Err(TryRecvError::Disconnected) => None,
        };
        let vault = self.session.as_mut().and_then(|s| s.peek());
        self.main_screen.import = match (picked, vault) {
            (Some(picked), Some(vault)) => Some(import_view(vault, picked)),
            _ => None,
        };
    }

    // The lock screen

    fn lock_screen_ui(&mut self, ui: &mut egui::Ui) {
        let busy = self.working.is_some();
        let exists = self.path().is_file();
        let backups = self.locked_backups();
        let mut restore_clicked = None;
        let mut unlock_clicked = false;
        let mut create_clicked = false;
        let mut open_other = None;

        ui.add_space(((ui.available_height() - 500.0) / 3.0).clamp(theme::L, 72.0));
        ui.vertical_centered(|ui| {
            theme::logo(ui, 56.0);
            ui.add_space(theme::XS);
            ui.label(theme::title("Password Manager"));
            let line = "Your passwords, in one encrypted file on your own computer.";
            ui.label(theme::small(ui, line));
        });
        ui.add_space(theme::XL);

        // A fixed-width column in the middle of the window.
        let width = 340.0_f32.min(ui.available_width());
        ui.horizontal(|ui| {
            ui.add_space(((ui.available_width() - width) / 2.0).max(0.0));
            ui.vertical(|ui| {
                ui.set_width(width);
                let screen = &mut self.lock_screen;

                // At the top, so it is seen before a password is typed.
                if let Some(moved) = &self.moved_notice {
                    theme::banner(ui, theme::Tone::Info, moved.as_str());
                }
                for other in &self.others {
                    // With just one, the notice above has its path.
                    if self.moved_notice.is_none() || self.others.len() > 1 {
                        theme::hint(ui, format!("Also on this computer: {}", other.display()));
                    }
                    if ui.add_enabled(!busy, theme::pill("Open this one")).clicked() {
                        open_other = Some(other.clone());
                    }
                }
                if self.moved_notice.is_some() || !self.others.is_empty() {
                    ui.add_space(theme::S);
                }

                if exists {
                    ui.label(theme::strong("Master password"));
                    let response = secret_box(ui, !busy, &mut screen.master, true, width, "");
                    if !busy && screen.focus_password {
                        response.request_focus();
                        screen.focus_password = false;
                    }
                    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        unlock_clicked = true;
                    }
                    ui.add_space(theme::XS);
                    unlock_clicked |= theme::primary_wide(ui, !busy, "Unlock").clicked();
                } else if !backups.backups.is_empty() && !self.start_new {
                    theme::banner(
                        ui,
                        theme::Tone::Warn,
                        "Your password file is missing from this location, but there are backups \
                         of it. Restore one instead of starting over.",
                    );
                    ui.add_space(theme::S);
                    restore_clicked = backup_list(ui, &backups, !busy);
                    ui.add_space(theme::M);
                    if theme::button(ui, "Start a new, empty password file instead").clicked() {
                        self.start_new = true;
                    }
                } else {
                    ui.label(theme::section("Set up a new password file"));
                    ui.label(theme::strong("Choose a master password"));
                    let response = secret_box(ui, !busy, &mut screen.master, true, width, "");
                    if !busy && screen.focus_password {
                        response.request_focus();
                        screen.focus_password = false;
                    }
                    let LockScreen { master, confirm, suggested, .. } = screen;
                    if response.changed() {
                        *suggested = None;
                    }
                    let options = self.settings.generator.passphrase();
                    suggest_ui(ui, !busy, options, suggested, master, confirm);
                    ui.label(theme::strong("Type it again"));
                    let response = secret_box(ui, !busy, &mut screen.confirm, true, width, "");
                    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        create_clicked = true;
                    }
                    if screen.suggested.is_none() {
                        theme::hint(
                            ui,
                            format!(
                                "At least {MIN_MASTER_LENGTH} characters. A few random words work \
                                 well. There's no way to recover it if you forget it."
                            ),
                        );
                    }
                    if HARDWARE_KEY_SUPPORTED {
                        ui.add_enabled(
                            !busy,
                            egui::Checkbox::new(
                                &mut screen.use_hardware_key,
                                "Also require my security key (experimental)",
                            ),
                        );
                    } else {
                        screen.use_hardware_key = false;
                        theme::hint(
                            ui,
                            "This build can't use a security key. The README says how to build \
                             one that can.",
                        );
                    }
                    ui.add_space(theme::XS);
                    create_clicked |=
                        theme::primary_wide(ui, !busy, "Set up my passwords").clicked();
                }

                if let Some(working) = &self.working {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.add(egui::Label::new(working.message).wrap());
                    });
                }
                if let Some(error) = &screen.error {
                    theme::banner(ui, theme::Tone::Error, error);
                }
                if let Some(notice) = &screen.notice {
                    theme::banner(ui, theme::Tone::Info, notice);
                }
                if exists && !backups.backups.is_empty() {
                    ui.vertical_centered(|ui| {
                        let open = self.show_restore;
                        let button = theme::pill("Restore from backup").bare().selected(open);
                        if ui.add(button).clicked() {
                            self.show_restore = !open;
                        }
                    });
                    if self.show_restore {
                        restore_clicked = backup_list(ui, &backups, !busy);
                    }
                }

                // Under the rest, because most people never change it.
                ui.add_space(theme::M);
                theme::divider(ui);
                ui.add_space(theme::XS);
                ui.label(theme::small(ui, "Password file"));
                let path_box = ui.add_enabled(
                    !busy,
                    theme::input(egui::TextEdit::singleline(&mut self.vault_path))
                        .font(egui::FontId::proportional(theme::SMALL))
                        .desired_width(width),
                );
                theme::outline(ui, &path_box);
                if path_box.changed() {
                    self.start_new = false;
                    self.show_restore = false;
                }
            });
        });

        if !busy && unlock_clicked {
            self.start_unlock(ui.ctx());
        }
        if !busy && create_clicked {
            self.start_create(ui.ctx());
        }
        if let Some(other) = open_other {
            self.use_other_file(other);
        }
        if let Some(chosen) = restore_clicked {
            self.restore(&chosen);
        }
    }

    // The compact flyout (Windows only)

    #[cfg(any(windows, test))]
    fn compact_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut actions: Vec<Action> = Vec::new();
        let mut open_full = false;
        let mut unlock = false;
        let feedback = self.feedback();
        let has_backups = self.session.is_none() && !self.locked_backups().backups.is_empty();

        egui::CentralPanel::default_margins().show(ui, |ui| {
            let working = self.working.as_ref().map(|working| working.message);
            let busy = working.is_some();
            let App {
                session,
                main_screen: screen,
                lock_screen,
                copied,
                vault_path,
                moved_notice,
                others,
                ..
            } = self;

            // Header: the name, with Lock and Open full app on the right.
            ui.horizontal(|ui| {
                theme::logo(ui, 22.0);
                ui.label(theme::section("pm"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(theme::pill("Open full app").bare().small()).clicked() {
                        open_full = true;
                    }
                    let lock = theme::pill("Lock").bare().small().icon(Icon::Lock);
                    if session.is_some() && ui.add(lock).clicked() {
                        actions.push(Action::Lock);
                    }
                });
            });
            theme::divider(ui);
            ui.add_space(theme::XS);

            if let Some(session) = session.as_mut() {
                // Unlocked: search and a list of logins with copy buttons.
                let Some(vault) = session.peek() else { return };

                // Before the list, which takes all the room that is left.
                let left = copied.as_ref().map(|copied| whole_seconds(copied.time_left()));
                let line = flyout_line(left, &screen.message);
                if let Some((message, is_error)) = line {
                    egui::Panel::bottom("flyout_status").show(ui, |ui| {
                        show_message(ui, &message, is_error);
                    });
                }

                // Up and Down pick a login while the search box has the keyboard.
                let search_id = egui::Id::unique("flyout_search");
                let typing = ui.memory(|m| m.has_focus(search_id));
                let step = if typing { arrow_step(ui) } else { None };
                let copy_keys = CopyKeys::take(ui);
                let find = fresh_shortcut(ui, FIND_KEY);

                let search = ui.add(
                    theme::search_input(egui::TextEdit::singleline(&mut screen.search))
                        .id(search_id)
                        .hint_text("Search")
                        .desired_width(f32::INFINITY),
                );
                theme::outline(ui, &search);
                theme::search_icon(ui, &search);
                if search.changed() {
                    screen.highlight = None;
                }
                if find {
                    search.request_focus();
                }
                ui.add_space(theme::XS);

                let logins = sorted_matches(vault, &screen.search);
                // Nothing is picked until something is typed or an arrow is
                // pressed, so a stray Enter copies nothing.
                let last = logins.len().saturating_sub(1);
                let mut highlight = screen
                    .highlight
                    .or((!screen.search.is_empty()).then_some(0))
                    .map(|at| at.min(last));
                if let Some(step) = step {
                    highlight = Some(moved(highlight, step, logins.len()));
                    screen.highlight = highlight;
                }
                if search.lost_focus()
                    && fresh_enter(ui)
                    && let Some(entry) = highlight.and_then(|at| logins.get(at))
                {
                    actions.push(Action::CopyPassword(entry.name.clone()));
                }
                if let Some(entry) = highlight.and_then(|at| logins.get(at)) {
                    copy_keys.copy(entry, &mut actions);
                }
                // After the check above, which needs to see the box let go.
                if ui.memory(|m| m.focused().is_none()) {
                    search.request_focus();
                }

                if logins.is_empty() {
                    let text = match vault.entries().is_empty() {
                        true => "No logins yet. Open the full app to add one.",
                        false => "No logins match your search.",
                    };
                    theme::hint(ui, text);
                } else {
                    egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        for (at, entry) in logins.into_iter().enumerate() {
                            let picked = highlight == Some(at);
                            let row =
                                flyout_row(ui, entry, picked, feedback.as_ref(), &mut actions);
                            if picked && step.is_some() {
                                row.scroll_to_me(None);
                            }
                        }
                    });
                }
            } else {
                if let Some(moved) = moved_notice {
                    theme::hint(ui, moved.as_str());
                    if !others.is_empty() {
                        theme::hint(ui, "Open the full app to use the other one.");
                    }
                    ui.add_space(theme::S);
                }
                // Locked: a quick unlock if a file is already here, otherwise a
                // pointer to the full app to set one up.
                let exists = std::path::Path::new(vault_path.trim()).is_file();
                if exists {
                    ui.add_space(theme::XL);
                    ui.label(theme::strong("Master password"));
                    let response =
                        secret_box(ui, !busy, &mut lock_screen.master, true, f32::INFINITY, "");
                    if !busy && lock_screen.focus_password {
                        response.request_focus();
                        lock_screen.focus_password = false;
                    }
                    if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        unlock = true;
                    }
                    ui.add_space(theme::XS);
                    unlock |= theme::primary_wide(ui, !busy, "Unlock").clicked();
                    if let Some(message) = working {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.add(egui::Label::new(message).wrap());
                        });
                    }
                    if let Some(error) = &lock_screen.error {
                        theme::banner(ui, theme::Tone::Error, error);
                    }
                    if let Some(notice) = &lock_screen.notice {
                        theme::banner(ui, theme::Tone::Info, notice);
                    }
                } else if has_backups {
                    theme::banner(
                        ui,
                        theme::Tone::Warn,
                        "Your password file is missing, but there are backups of it.",
                    );
                    theme::hint(ui, "Open the full app to restore one.");
                } else {
                    ui.label(theme::section("No password file here yet"));
                    theme::hint(ui, "Open the full app to set one up.");
                }
            }
        });

        for action in actions {
            self.apply(action);
        }
        if unlock {
            self.start_unlock(&ctx);
        }
        #[cfg(windows)]
        if open_full {
            self.enter_full(&ctx);
        }
        #[cfg(not(windows))]
        let _ = open_full;
    }

    // The main screen (unlocked)

    fn main_screen_ui(&mut self, ui: &mut egui::Ui) {
        let mut actions = Vec::new();
        let feedback = self.feedback();

        // Split `self` into its parts, so we can use the vault and the screen
        // state at the same time.
        let App {
            session,
            main_screen: screen,
            copied,
            connector,
            backup_warning,
            sync_token,
            settings,
            settings_error,
            ..
        } = self;
        let Some(session) = session.as_mut() else {
            return;
        };
        let time_left = session.idle_time_left();
        let Some(vault) = session.peek() else { return };

        let p = theme::palette(ui);
        let bar = |fill| egui::Frame::new().fill(fill).inner_margin(egui::Margin::symmetric(12, 8));

        // Keyboard shortcuts, unless a pop-up is in front.
        let asking = screen.confirm_delete.is_some()
            || screen.import.is_some()
            || screen.connector_panel
            || screen.settings_panel
            || screen.change_master.is_some()
            || screen.replaced.is_some()
            || screen.restore_panel.is_some()
            || screen.sync_panel;
        // Saving or syncing can end in a question while the finder is open.
        if asking {
            screen.finder = None;
        }
        let popup = asking || screen.finder.is_some() || egui::Popup::is_any_open(ui.ctx());
        let pressed =
            |key| !popup && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, key));
        let find = pressed(egui::Key::F);
        if !popup && fresh_shortcut(ui, FIND_KEY) {
            actions.push(Action::ShowFinder);
        }
        if !popup
            && screen.editor.is_none()
            && screen.health.is_none()
            && let Some(entry) = screen.selected.as_deref().and_then(|name| vault.find(name))
        {
            CopyKeys::take(ui).copy(entry, &mut actions);
        }
        if pressed(egui::Key::N) {
            actions.push(Action::NewLogin);
        }
        if screen.editor.is_some() && pressed(egui::Key::S) {
            actions.push(Action::SaveEditor);
        }

        // Up and Down move through the list, but not while the keyboard is in
        // some other box.
        let search_id = egui::Id::unique("search");
        let focused = ui.memory(|m| m.focused());
        let on_row = vault.entries().iter().any(|e| focused == Some(row_id(e)));
        let listening = !popup
            && screen.editor.is_none()
            && screen.health.is_none()
            && (focused.is_none() || focused == Some(search_id) || on_row);
        if listening && let Some(step) = arrow_step(ui) {
            let logins = sorted_matches(vault, &screen.search);
            let at = logins.iter().position(|e| is_selected(screen.selected.as_deref(), e));
            if !logins.is_empty() {
                let entry = logins[moved(at, step, logins.len())];
                actions.push(Action::Select(entry.name.clone()));
                screen.reveal = true;
                if on_row {
                    ui.memory_mut(|m| m.request_focus(row_id(entry)));
                }
                ui.ctx().request_repaint();
            }
        }

        // Top bar: search and the things that concern the whole file.
        egui::Panel::top("top_bar").frame(bar(p.sidebar)).show(ui, |ui| {
            ui.horizontal(|ui| {
                theme::logo(ui, 24.0);
                ui.add_space(theme::XS);
                let room = ui.available_width() - 500.0; // without the buttons
                let search = ui
                    .add(
                        theme::search_input(egui::TextEdit::singleline(&mut screen.search))
                            .id(search_id)
                            .hint_text("Search")
                            .desired_width(room.clamp(80.0, 280.0)),
                    )
                    .on_hover_text("Ctrl+F");
                theme::outline(ui, &search);
                theme::search_icon(ui, &search);
                if find {
                    search.request_focus();
                }
                // Enter opens the first match, unless one of them is open already.
                if search.lost_focus() && fresh_enter(ui) {
                    let logins = sorted_matches(vault, &screen.search);
                    let open = logins.iter().any(|e| is_selected(screen.selected.as_deref(), e));
                    if let Some(entry) = logins.first().filter(|_| !open) {
                        actions.push(Action::Select(entry.name.clone()));
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(theme::pill("Lock").bare().icon(Icon::Lock)).clicked() {
                        actions.push(Action::Lock);
                    }
                    // Green only while the page below has no green button itself.
                    let quiet_page = !vault.entries().is_empty()
                        && screen.editor.is_none()
                        && screen.health.is_none();
                    let new_login = theme::pill("New login").icon(Icon::Add);
                    let new_login = if quiet_page { new_login.primary() } else { new_login };
                    if ui.add(new_login).on_hover_text("Ctrl+N").clicked() {
                        actions.push(Action::NewLogin);
                    }
                    ui.add_space(theme::S);
                    more_menu(ui, connector.is_some(), &mut actions);
                    if ui
                        .add(theme::pill("Sync").bare())
                        .on_hover_text("Sync your vault with a server you run")
                        .clicked()
                    {
                        actions.push(Action::ShowSyncPanel);
                    }
                    // Toggle the health dashboard on and off.
                    let in_health = screen.health.is_some();
                    let health = theme::pill("Health check").bare().selected(in_health);
                    if ui.add(health).clicked() {
                        actions.push(if in_health {
                            Action::HideHealth
                        } else {
                            Action::ShowHealth
                        });
                    }
                });
            });
        });

        // Bottom bar: messages on the left, timers on the right.
        egui::Panel::bottom("status_bar").frame(bar(p.sidebar)).show(ui, |ui| {
            ui.spacing_mut().interact_size.y = 18.0;
            if let Some(why) = backup_warning {
                ui.colored_label(p.warn, format!("Your last change was saved, but {why}"));
            }
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let idle = format!("Locks after {} idle", clock(time_left));
                    ui.label(theme::small(ui, idle));
                    if let Some(copied) = copied.as_ref() {
                        let left = whole_seconds(copied.time_left());
                        let line = format!("Clipboard clears in {left} s");
                        ui.add_space(theme::M);
                        ui.label(theme::small(ui, line));
                    }
                    if connector.is_some() {
                        ui.add_space(theme::M);
                        ui.label(theme::small(ui, "Browser extension on"));
                    }
                    let wrapped =
                        egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true);
                    ui.with_layout(wrapped, |ui| {
                        if let Some((message, is_error)) = &screen.message {
                            show_message(ui, message, *is_error);
                        }
                    });
                });
            });
        });

        // Left: the list of logins, filtered by the search box.
        egui::Panel::left("login_list")
            .resizable(true)
            .default_size(256.0)
            .frame(bar(p.sidebar))
            .show(ui, |ui| {
                let logins = sorted_matches(vault, &screen.search);

                if vault.entries().is_empty() {
                    theme::hint(ui, "Your logins will be listed here.");
                } else if logins.is_empty() {
                    theme::hint(ui, "No logins match your search.");
                    if theme::button(ui, "Clear search").clicked() {
                        screen.search.clear();
                    }
                }
                let reveal = std::mem::take(&mut screen.reveal);
                // Letter headings only help once the list is long.
                let grouped = logins.len() >= GROUP_FROM;
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let mut group = None;
                    for entry in logins {
                        let letter = initial(&entry.name);
                        if grouped && group != Some(letter) {
                            group = Some(letter);
                            group_heading(ui, letter);
                        }
                        let selected = is_selected(screen.selected.as_deref(), entry);
                        let row = login_row(ui, entry, selected);
                        if selected && reveal {
                            row.scroll_to_me(None);
                        }
                        if row.clicked() {
                            actions.push(Action::Select(entry.name.clone()));
                        }
                    }
                });
            });

        // Right: the health dashboard, the editor, the selected login, or a hint.
        let page = egui::Frame::new().fill(p.surface).inner_margin(egui::Margin::symmetric(24, 16));
        egui::CentralPanel::default_margins().frame(page).show(ui, |ui| {
            if let Some(hv) = screen.health.as_ref() {
                health_ui(ui, hv, &mut actions);
            } else if let Some(editor) = screen.editor.as_mut() {
                scrolled(ui, |ui| editor_ui(ui, editor, &mut settings.generator, &mut actions));
            } else if let Some(entry) = screen.selected.as_deref().and_then(|name| vault.find(name))
            {
                scrolled(ui, |ui| {
                    let show = &mut screen.show_password;
                    details_ui(ui, entry, show, feedback.as_ref(), &mut actions)
                });
            } else {
                empty_ui(ui, vault.entries().len(), &mut actions);
            }
        });

        if let Some(finder) = screen.finder.as_mut() {
            finder_ui(ui, finder, vault, feedback.as_ref(), &mut actions);
            // It may be further down the list than what is on screen.
            screen.reveal |= actions.iter().any(|action| matches!(action, Action::Select(_)));
        }

        // "Delete this login?" pop-up.
        if let Some(name) = screen.confirm_delete.clone() {
            let closed = dialog(ui.ctx(), "confirm_delete", 340.0, "Delete this login?", |ui| {
                ui.label(format!(
                    "\"{}\" will be removed from your passwords for good.",
                    printable(&name)
                ));
                ui.add_space(theme::S);
                ui.horizontal(|ui| {
                    if theme::destructive(ui, "Delete").clicked() {
                        actions.push(Action::Delete(name.clone()));
                    }
                    if theme::button(ui, "Cancel").clicked() {
                        screen.confirm_delete = None;
                    }
                });
            });
            if closed {
                screen.confirm_delete = None;
            }
        }

        // The import pop-up.
        if let Some(view) = &screen.import {
            let closed = dialog(ui.ctx(), "import", 440.0, "Import logins", |ui| {
                import_ui(ui, view, &mut actions);
            });
            if closed {
                actions.push(Action::CloseImport);
            }
        }

        // The browser-extension pop-up.
        if screen.connector_panel {
            let closed = dialog(ui.ctx(), "connector_panel", 580.0, "Browser extension", |ui| {
                ui.label(
                    "Let the extension fill your saved logins. Your vault stays on this computer \
                     and fills only on a click.",
                );
                ui.add_space(theme::S);

                // Step 1: write the extension files out (they're baked into
                // the app, so there's nothing extra to download).
                ui.label(theme::strong(
                    "1. Save the extension files, then load the folder in your browser.",
                ));
                ui.horizontal_wrapped(|ui| {
                    if theme::button(ui, "Save for Chrome or Edge").clicked() {
                        actions.push(Action::SaveExtension(ExtensionFlavor::Chromium));
                    }
                    if theme::button(ui, "Save for Firefox").clicked() {
                        actions.push(Action::SaveExtension(ExtensionFlavor::Firefox));
                    }
                    if screen.extension_saved.is_some()
                        && theme::button(ui, "Copy folder path").clicked()
                    {
                        actions.push(Action::CopyExtensionPath);
                    }
                });
                if let Some((flavor, folder)) = &screen.extension_saved {
                    theme::hint(ui, format!("Saved to {}", folder.display()));
                    theme::hint(ui, flavor.how_to_load());
                }

                // Step 2: run the connector and hand over the token.
                ui.label(theme::strong(
                    "2. Turn the connector on and paste the token into the extension's settings.",
                ));
                match connector.as_ref() {
                    None => {
                        if theme::primary(ui, true, "Turn on").clicked() {
                            actions.push(Action::StartConnector);
                        }
                    }
                    Some(server) => {
                        ui.colored_label(theme::palette(ui).success, "On.");
                        // Not selectable, so it is copied with the button,
                        // which clears the clipboard afterwards.
                        let token = egui::RichText::new(server.token())
                            .font(egui::FontId::monospace(theme::SMALL));
                        ui.add(egui::Label::new(token).selectable(false).wrap());
                        ui.horizontal(|ui| {
                            let copied = feedback.as_ref().filter(|f| f.what == Copied::Token);
                            let copy = copy_pill("Copy token", copied);
                            let copy = if copied.is_none() { copy.primary() } else { copy };
                            if ui.add(copy.min_width(TOKEN_WIDTH)).clicked() {
                                actions.push(Action::CopyConnectorToken);
                            }
                            if ui
                                .add(theme::pill("Reset token"))
                                .on_hover_text("Makes a new one. The old one stops working.")
                                .clicked()
                            {
                                actions.push(Action::ResetConnectorToken);
                            }
                            if theme::button(ui, "Turn off").clicked() {
                                actions.push(Action::StopConnector);
                            }
                        });
                    }
                }
                theme::divider(ui);
                theme::hint(
                    ui,
                    "After you update pm, save the files again, reload the extension in your \
                     browser and paste the token once more. If you loaded it from a folder next \
                     to pm.exe before, remove that one first. The README on the project page has \
                     every step.",
                );
                if theme::button(ui, "Close").clicked() {
                    actions.push(Action::HideConnectorPanel);
                }
            });
            if closed {
                screen.connector_panel = false;
            }
        }

        // The settings pop-up.
        if screen.settings_panel {
            let closed = dialog(ui.ctx(), "settings", 440.0, "Settings", |ui| {
                settings_ui(ui, settings, settings_error.as_deref(), &mut actions);
            });
            if closed {
                screen.settings_panel = false;
            }
        }

        // The master password pop-up.
        if let Some(change) = &mut screen.change_master {
            let title = "Change master password";
            let closed = dialog(ui.ctx(), "change_master", 400.0, title, |ui| {
                let options = settings.generator.passphrase();
                change_master_ui(ui, change, options, &mut actions);
            });
            if closed {
                actions.push(Action::HideChangeMaster);
            }
        }

        // The "can't save to this file" pop-up.
        if let Some(replaced) = &screen.replaced {
            let title = "The password file was replaced";
            let closed = dialog(ui.ctx(), "replaced", 420.0, title, |ui| {
                ui.label(
                    "It was removed, or replaced by another program, or its master password was \
                     changed. This window can't save to it, so nothing was saved.",
                );
                ui.label(
                    "Copy anything you need, or save your version as a separate file. It opens \
                     with the master password you last used in this window.",
                );
                if let Some((message, is_error)) = &replaced.result {
                    let tone = if *is_error { theme::Tone::Error } else { theme::Tone::Success };
                    theme::banner(ui, tone, printable(message));
                }
                ui.add_space(theme::S);
                ui.horizontal(|ui| {
                    let saved = matches!(replaced.result, Some((_, false)));
                    if !saved && theme::primary(ui, true, "Save as separate file").clicked() {
                        actions.push(Action::SaveSeparately);
                    }
                    if theme::button(ui, "Go back").clicked() {
                        actions.push(Action::GoBack);
                    }
                    if theme::button(ui, "Lock").clicked() {
                        actions.push(Action::Lock);
                    }
                });
            });
            if closed {
                screen.replaced = None;
            }
        }

        // The restore pop-up.
        if let Some(backups) = &screen.restore_panel {
            let syncing = matches!(screen.sync.status, SyncStatus::Running(_));
            let closed = dialog(ui.ctx(), "restore_panel", 440.0, "Restore from backup", |ui| {
                ui.label(
                    "A copy is saved before every change. Your current password file is backed up \
                     before a restore, and the app locks afterwards.",
                );
                if screen.editor.as_ref().is_some_and(Editor::has_changes) {
                    theme::banner(
                        ui,
                        theme::Tone::Error,
                        "What you typed in the open login isn't saved. Restoring discards it.",
                    );
                }
                ui.add_space(theme::XS);
                if backups.backups.is_empty() {
                    theme::hint(ui, "No backups yet. The first one is made at your next change.");
                } else if let Some(chosen) = backup_list(ui, backups, !syncing) {
                    actions.push(Action::Restore(chosen));
                }
                if syncing {
                    theme::hint(ui, "Wait for the sync to finish.");
                }
                ui.add_space(theme::S);
                if theme::button(ui, "Close").clicked() {
                    actions.push(Action::HideRestorePanel);
                }
            });
            if closed {
                screen.restore_panel = None;
            }
        }

        // The sync pop-up.
        if screen.sync_panel {
            let closed = dialog(ui.ctx(), "sync_panel", 440.0, "Sync", |ui| {
                // Once there is a question, that is what this window is about.
                let asking = matches!(screen.sync.status, SyncStatus::Question { .. });
                if !asking {
                    ui.label(
                        "Sync your vault with a server you run yourself (pm-server). The file \
                         stays encrypted, and this never needs your master password.",
                    );
                    ui.add_space(theme::S);
                }

                let width = ui.available_width();
                ui.label(theme::strong("Server address"));
                let address = ui.add(
                    theme::input(egui::TextEdit::singleline(&mut screen.sync.server))
                        .hint_text("http://127.0.0.1:8080")
                        .desired_width(width),
                );
                theme::outline(ui, &address);
                ui.label(theme::strong("Access token"));
                let hint = "Only if your server needs one";
                secret_box(ui, true, sync_token, true, width, hint);
                if !asking {
                    theme::hint(
                        ui,
                        "It isn't saved, so enter it again after you restart pm. If PM_SYNC_TOKEN \
                         is set on this computer, it's filled in from there.",
                    );
                }
                ui.add_space(theme::XS);

                let running = matches!(screen.sync.status, SyncStatus::Running(_));
                match &screen.sync.status {
                    SyncStatus::Idle => {}
                    SyncStatus::Running(_) => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Syncing...");
                        });
                    }
                    SyncStatus::Done(line) => theme::banner(ui, theme::Tone::Success, line),
                    SyncStatus::Failed(err) => theme::banner(ui, theme::Tone::Error, err),
                    SyncStatus::Question { text, keep_server } => {
                        theme::notice(ui, theme::Tone::Warn, text, |ui| {
                            ui.add_space(theme::XS);
                            if let Some(how) = keep_server {
                                ui.horizontal(|ui| {
                                    if theme::button(ui, "Keep mine").clicked() {
                                        actions.push(Action::SyncKeepMine);
                                    }
                                    if theme::button(ui, "Keep the server's").clicked() {
                                        actions.push(Action::SyncKeepServer(*how));
                                    }
                                });
                                theme::hint(ui, "The copy you don't keep is backed up first.");
                            } else if theme::button(ui, "Upload mine").clicked() {
                                actions.push(Action::SyncKeepMine);
                            }
                        });
                    }
                }
                ui.add_space(theme::S);
                // A download locks the vault, which closes the editor.
                let typing = screen.editor.as_ref().is_some_and(Editor::has_changes);
                if typing {
                    theme::hint(ui, "Save or cancel the open login first.");
                }
                ui.horizontal(|ui| {
                    let ready = !running && !typing;
                    // Neither answer above is the recommended one, so none is green.
                    let sync = match asking {
                        true => ui.add_enabled(ready, theme::pill("Sync now")),
                        false => theme::primary(ui, ready, "Sync now"),
                    };
                    if sync.clicked() {
                        actions.push(Action::SyncNow);
                    }
                    if theme::button(ui, "Close").clicked() {
                        actions.push(Action::HideSyncPanel);
                    }
                });
            });
            if closed {
                screen.sync_panel = false;
            }
        }

        for action in actions {
            self.apply(action);
        }
    }

    // Every change to the vault goes through here. `edit` may get a newer list of
    // logins than the one on screen, if another program saved in the meantime.
    fn change<T>(
        &mut self,
        edit: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
    ) -> Result<Updated<T>, VaultError> {
        let path = self.path();
        let Some(vault) = self.session.as_mut().and_then(|s| s.peek()) else {
            return Err(VaultError::Refused("the vault is locked".into()));
        };
        let result = vault.update_in(&path, &self.backup_dir, edit);
        match &result {
            Ok(updated) => {
                // An open health dashboard is out of date now.
                self.main_screen.health = None;
                self.main_screen.restore_panel = None;
                self.backup_warning = updated.backup_failed.clone();
            }
            Err(VaultError::ChangedOnDisk) => self.main_screen.replaced = Some(Replaced::default()),
            // The edit was stopped over what the file holds, so show that.
            Err(VaultError::Refused(_)) => {
                let _ = vault.reload_if_changed(&path);
            }
            Err(_) => {}
        }
        if let Some(server) = self.connector.as_ref() {
            server.update_logins(Self::connector_records(vault));
        }
        result
    }

    fn save_editor(&mut self) {
        let Some(editor) = self.main_screen.editor.as_mut() else {
            return;
        };
        editor.failed = None;
        let entry = match editor.finished() {
            Ok(entry) => entry,
            Err(why) => return editor.error = Some(why),
        };
        let original = editor.original.clone();
        let result = self.change(|vault| put_login(vault, original.as_ref(), entry.clone()));

        let screen = &mut self.main_screen;
        let error = match result {
            Ok(saved) => {
                screen.editor = None;
                screen.replaced = None;
                screen.selected = Some(entry.name.clone());
                screen.show_password = false;
                let line = with_reload(format!("Saved {}.", entry.name), saved.reloaded);
                screen.message = Some((line, false));
                return self.forget_typed_text();
            }
            Err(e) => e,
        };
        let Some(editor) = screen.editor.as_mut() else {
            return;
        };
        editor.error = Some(match &error {
            VaultError::Refused(why) => why.clone(),
            VaultError::ChangedOnDisk => "Not saved: the password file was replaced.".into(),
            e => format!("Not saved: {}", sentence(&e.to_string())),
        });
        match error {
            // The next Save is an answer to the version that is there now.
            VaultError::Refused(_) => {
                let vault = self.session.as_mut().and_then(|s| s.peek());
                editor.original = original.and_then(|old| vault?.find(&old.name).cloned());
            }
            VaultError::Io(_) => editor.failed = Some(editor.entry.clone()),
            _ => {}
        }
    }

    // A failed save is tried once more before the vault locks from being idle,
    // if nothing was typed since. More tries would each make a backup and push
    // the older ones out.
    fn retry_failed_save(&mut self) {
        let left = self.session.as_ref().map(Session::idle_time_left);
        let same = |editor: &Editor| editor.failed.as_ref() == Some(&editor.entry);
        // A save now would get in the way of a new master password.
        let changing = self.main_screen.change_master.is_some();
        if !changing
            && left.is_some_and(|left| left <= LAST_TRY)
            && self.main_screen.editor.as_ref().is_some_and(same)
        {
            self.save_editor();
            if let Some(editor) = self.main_screen.editor.as_mut() {
                editor.failed = None;
            }
        }
    }

    fn start_change_master(&mut self) {
        let path = self.path();
        let screen = &mut self.main_screen;
        let Some(form) = screen.change_master.as_mut() else {
            return;
        };
        form.error = if form.current.is_empty() {
            Some("Type your current master password first.".into())
        } else if form.new == form.current {
            Some("That's the master password you have now.".into())
        } else {
            new_master_problem(&form.new, &form.confirm)
        };
        let Some(vault) = self.session.as_mut().and_then(|s| s.peek()) else {
            return;
        };
        if form.error.is_some() {
            return;
        }
        // The new file has to have what other programs saved, too.
        if let Err(e) = vault.reload_if_changed(&path) {
            match e {
                VaultError::ChangedOnDisk => screen.replaced = Some(Replaced::default()),
                e => form.error = Some(sentence(&e.to_string())),
            }
            return;
        }
        if let Some(server) = self.connector.as_ref() {
            server.update_logins(Self::connector_records(vault));
        }

        let current = std::mem::take(&mut form.current);
        let new = std::mem::take(&mut form.new);
        form.confirm = Zeroizing::default();
        form.suggested = None;
        let method = vault.hardware_method_used();
        let message = match method {
            Some(_) => "Changing it. Touch your security key each time it blinks.",
            None => "Changing it...",
        };
        let old = vault.clone();
        form.step = ChangeStep::Running(Working::start(&self.ctx, message, move || {
            with_new_master(old, &current, &new, method)
        }));
    }

    fn check_change_work(&mut self) {
        let path = self.path();
        let Some(form) = self.main_screen.change_master.as_mut() else {
            return;
        };
        let ChangeStep::Running(working) = &form.step else {
            return;
        };
        let Some(result) = working.finished() else {
            return;
        };
        form.step = ChangeStep::Asking;
        form.has_focus = false;
        let Some(vault) = self.session.as_mut().and_then(|s| s.peek()) else {
            return;
        };
        // Saved before it takes the place of the open vault, so that a failed
        // save can't make a later one use the new password.
        let saved = result.and_then(|mut next| match next.save_in(&path, &self.backup_dir) {
            Ok(()) => Ok(next),
            Err(VaultError::ChangedOnDisk) => {
                Err("Another program changed the password file just now. Please try again.".into())
            }
            Err(e) => Err(sentence(&e.to_string())),
        });
        let next = match saved {
            Ok(next) => next,
            Err(why) => {
                form.error = Some(format!("Your master password wasn't changed. {why}"));
                return;
            }
        };
        let old = std::mem::replace(vault, next);
        let checked = std::fs::read(&path).is_ok_and(|file| vault.opens(&file));
        if let Some(server) = self.connector.as_mut()
            && let Ok(config) = browser::BrowserConfig::load_or_create(&path)
        {
            server.set_token(config.token(vault));
        }
        let found = match checked {
            true => backup::opened_by(&old, &path, &self.backup_dir),
            false => Vec::new(),
        };
        let (elsewhere, backups): (Vec<_>, Vec<_>) = found.into_iter().partition(|b| b.elsewhere);
        let neither = match checked {
            true => backup::opened_by_neither(&old, vault, &path, &self.backup_dir),
            false => Vec::new(),
        };
        form.step = ChangeStep::Changed(OldCopies {
            backups,
            neither,
            elsewhere: elsewhere.len(),
            checked,
            synced: SyncState::sidecar_path(&path).exists(),
            connected: browser::BrowserConfig::sidecar_path(&path).exists(),
            result: None,
        });
        self.backup_warning = None;
    }

    fn delete(&mut self, name: &str) {
        self.main_screen.confirm_delete = None;
        let vault = self.session.as_mut().and_then(|s| s.peek());
        let seen = vault.and_then(|v| v.find(name).cloned());
        let result = self.change(|vault| {
            if vault.find(name).is_some_and(|now| Some(now) != seen.as_ref()) {
                return Err(VaultError::Refused(
                    "another program changed it, so take another look first".into(),
                ));
            }
            vault.remove_entry(name);
            Ok(())
        });
        let screen = &mut self.main_screen;
        screen.message = Some(match result {
            Ok(saved) => {
                screen.selected = None;
                (with_reload(format!("Deleted {name}."), saved.reloaded), false)
            }
            Err(e) => (format!("Didn't delete {name}: {}", sentence(&e.to_string())), true),
        });
    }

    fn save_separately(&mut self) {
        let path = self.path();
        let Some(vault) = self.session.as_mut().and_then(|s| s.peek()) else {
            return;
        };
        let editor = self.main_screen.editor.as_ref();
        let typed = editor.filter(|e| e.has_changes()).map(|e| (e.original.clone(), e.finished()));
        let mut copy = vault.clone();
        let result = match typed {
            Some((original, Ok(entry))) => put_login(&mut copy, original.as_ref(), entry),
            Some((_, Err(why))) => Err(VaultError::Refused(why)),
            None => Ok(()),
        };
        let result = result
            .and_then(|()| copy.to_bytes())
            .map_err(|e| e.to_string())
            .and_then(|bytes| sync::backup_local(&path, &bytes).map_err(|e| e.to_string()));
        let result = match result {
            Ok(copy) => {
                // What was typed is in that file now.
                self.main_screen.editor = None;
                (format!("Saved as {}.", copy.display()), false)
            }
            Err(why) => (format!("Couldn't save it: {}", sentence(&why)), true),
        };
        self.main_screen.replaced = Some(Replaced { result: Some(result) });
    }

    fn copy(&mut self, secret: &str, clear_after: Duration, done: String, what: Option<Copied>) {
        self.main_screen.message = Some(match CopiedSecret::copy(secret, clear_after) {
            Ok(copied) => {
                self.forget_copied();
                self.copied = Some(copied);
                self.last_copy = what.map(|what| LastCopy { what, at: Instant::now() });
                (done, false)
            }
            Err(e) => {
                self.clear_clipboard();
                (format!("Couldn't copy: {e}"), true)
            }
        });
    }

    // Something else was just copied over it. Clearing it before that instead would
    // lose the new copy on Linux: X11 reports the clearing late, and arboard then
    // drops whatever it holds.
    fn forget_copied(&mut self) {
        self.last_copy = None;
        if let Some(copied) = self.copied.take() {
            copied.replaced();
        }
    }

    fn feedback(&self) -> Option<Feedback> {
        let left = self.copied.as_ref().map(CopiedSecret::time_left);
        feedback(self.last_copy.as_ref(), left, Instant::now())
    }

    fn clear_clipboard(&mut self) {
        self.last_copy = None;
        if let Some(copied) = self.copied.take() {
            self.clearing = Some(copied.clear_in_background());
        }
    }

    fn check_clipboard(&mut self) {
        if self.copied.as_ref().is_some_and(|copied| copied.time_left().is_zero()) {
            self.clear_clipboard();
        }
        let Some(result) = self.clearing.as_ref().and_then(Clearing::finished) else {
            return;
        };
        self.clearing = None;
        if let Err(e) = result {
            if self.session.is_some() {
                self.main_screen.message = Some((e.to_string(), true));
            } else {
                self.lock_screen.error = Some(e.to_string());
            }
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
        match &action {
            Action::Restore(chosen) => return self.restore(chosen),
            Action::Delete(name) => return self.delete(name),
            Action::SaveEditor => return self.save_editor(),
            Action::SaveSeparately => return self.save_separately(),
            Action::ChangeMaster => return self.start_change_master(),
            _ => {}
        }
        let leaves_editor = matches!(
            action,
            Action::NewLogin | Action::Edit(_) | Action::Select(_) | Action::ShowHealth
        );
        if leaves_editor
            && let Some(editor) = self.main_screen.editor.as_mut().filter(|e| e.has_changes())
        {
            editor.error = Some("Save or cancel this login first.".into());
            return;
        }
        if matches!(
            action,
            Action::NewLogin | Action::Edit(_) | Action::CancelEditor | Action::Select(_)
        ) {
            self.forget_typed_text();
        }
        // Whatever this changes is drawn right away, also after a key press.
        self.ctx.request_repaint();
        let Some(session) = self.session.as_mut() else {
            return;
        };
        let timer = session.idle_timer();
        let Some(vault) = session.peek() else {
            return;
        };
        let screen = &mut self.main_screen;
        let path = PathBuf::from(self.vault_path.trim());

        match action {
            Action::Lock
            | Action::Restore(_)
            | Action::Delete(_)
            | Action::SaveEditor
            | Action::SaveSeparately
            | Action::ChangeMaster => {}
            Action::ShowFinder => screen.finder = Some(Finder::default()),
            Action::HideFinder => screen.finder = None,
            Action::GoBack => screen.replaced = None,
            Action::ShowChangeMaster => screen.change_master = Some(ChangeMaster::default()),
            Action::HideChangeMaster => screen.change_master = None,
            Action::DeleteOldBackups | Action::DeleteOtherBackups => {
                if let Some(ChangeMaster { step: ChangeStep::Changed(old), .. }) =
                    &mut screen.change_master
                {
                    let chosen = match action {
                        Action::DeleteOldBackups => &mut old.backups,
                        _ => &mut old.neither,
                    };
                    let deleted = backup::delete(chosen);
                    old.result = Some(match deleted {
                        Ok(()) => {
                            let gone = std::mem::take(chosen);
                            (format!("Deleted {}.", count(gone.len(), "backup")), false)
                        }
                        Err(e) => (format!("Couldn't delete every backup: {e}"), true),
                    });
                }
            }
            Action::ShowRestorePanel => {
                let listing = backup::listing(&path, &self.backup_dir, Some(vault));
                screen.restore_panel = Some(listing);
            }
            Action::HideRestorePanel => screen.restore_panel = None,
            Action::Select(name) => {
                screen.selected = Some(name);
                screen.show_password = false;
                screen.editor = None;
                screen.health = None;
            }
            Action::NewLogin => {
                screen.editor = Some(Editor::new(None));
                screen.health = None;
            }
            Action::Edit(name) => {
                if let Some(entry) = vault.find(&name) {
                    screen.editor = Some(Editor::new(Some(entry.clone())));
                    screen.health = None;
                }
            }
            Action::AskDelete(name) => screen.confirm_delete = Some(name),
            Action::CopyPassword(name) => {
                if let Some(entry) = vault.find(&name) {
                    let password = Zeroizing::new(entry.password.clone());
                    let done = format!("Copied the password for {name}.");
                    let what = Some(Copied::Password(entry.name.clone()));
                    self.copy(&password, clipboard::CLIPBOARD_CLEAR_AFTER, done, what);
                }
            }
            Action::CopyTyped(secret) => {
                self.copy(&secret, clipboard::CLIPBOARD_CLEAR_AFTER, "Copied.".into(), None);
            }
            Action::CopyUsername(name) => {
                if let Some(entry) = vault.find(&name) {
                    let username = entry.username.clone();
                    let what = Copied::Username(entry.name.clone());
                    let copied = arboard::Clipboard::new().and_then(|mut c| c.set_text(username));
                    self.main_screen.message = Some(match copied {
                        Ok(()) => {
                            self.forget_copied();
                            self.last_copy = Some(LastCopy { what, at: Instant::now() });
                            ("Copied the username.".into(), false)
                        }
                        Err(e) => {
                            self.clear_clipboard();
                            (format!("Couldn't copy: {e}"), true)
                        }
                    });
                }
            }
            Action::CopyTotp(name) => {
                let Some(entry) = vault.find(&name) else {
                    return;
                };
                match totp::decode_secret(&entry.totp_secret) {
                    Ok(secret) => {
                        let code = Zeroizing::new(totp::current_code(&secret).0);
                        self.copy(
                            &code,
                            clipboard::CODE_CLEAR_AFTER,
                            "Copied the 2FA code.".into(),
                            Some(Copied::Code(name)),
                        );
                    }
                    Err(e) => {
                        screen.message = Some((format!("Two-factor secret problem: {e}"), true))
                    }
                }
            }
            Action::CancelEditor => screen.editor = None,
            Action::ShowHealth => {
                // Build the report from the current logins. The weak/reused/old
                // checks are instant and happen right here; breaches are a
                // separate, opt-in step inside the dashboard.
                let report = health::analyze(vault.entries());
                screen.editor = None;
                screen.health = Some(HealthView { report, breach: BreachStatus::Idle });
            }
            Action::HideHealth => screen.health = None,
            Action::ShowSettings => screen.settings_panel = true,
            Action::HideSettings => screen.settings_panel = false,
            Action::ShowConnectorPanel => screen.connector_panel = true,
            Action::HideConnectorPanel => screen.connector_panel = false,
            Action::StartConnector => match browser::BrowserConfig::load_or_create(&path) {
                Ok(cfg) => {
                    let records = Self::connector_records(vault);
                    match browser::ConnectorServer::start(
                        browser::DEFAULT_ADDR,
                        cfg.token(vault),
                        records,
                        timer,
                    ) {
                        Ok(server) => {
                            self.connector = Some(server);
                            // The bottom line says it's on for as long as it is.
                            screen.message = None;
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
                if let Some(server) = self.connector.as_ref() {
                    let token = Zeroizing::new(server.token().to_string());
                    let done = "Token copied. Paste it into the extension's settings.".into();
                    self.copy(&token, clipboard::TOKEN_CLEAR_AFTER, done, Some(Copied::Token));
                }
            }
            Action::ResetConnectorToken => {
                screen.message = Some(match browser::BrowserConfig::reset(&path) {
                    Ok(config) => {
                        if let Some(server) = self.connector.as_mut() {
                            server.set_token(config.token(vault));
                        }
                        (
                            "New token made. Copy it into the extension's settings; the old one \
                             no longer works."
                                .into(),
                            false,
                        )
                    }
                    Err(e) => (format!("Couldn't make a new token: {e}"), true),
                });
            }
            Action::SaveExtension(flavor) => match save_extension(&self.data_dir, flavor) {
                Ok(folder) => {
                    screen.message = Some(("Saved the extension files.".into(), false));
                    screen.extension_saved = Some((flavor, folder));
                }
                Err(e) => screen.message = Some((format!("Couldn't save the files: {e}"), true)),
            },
            Action::CopyExtensionPath => {
                if let Some((_, folder)) = &screen.extension_saved {
                    self.ctx.copy_text(folder.display().to_string());
                }
            }
            Action::Import => {
                screen.import = Some(if HAS_FILE_PICKER {
                    ImportView::Picking(start_picking(&self.ctx))
                } else {
                    let text = "This version of the app can't open a file picker. Import with the \
                                command line tool instead: pm-cli import FILE";
                    ImportView::Nothing { text: text.into(), details: String::new() }
                });
            }
            Action::ConfirmImport => {
                let Some(ImportView::Preview { file, plan, details, .. }) = screen.import.take()
                else {
                    return;
                };
                let result = self.change(|vault| Ok(plan.apply(vault)));
                let outcome = Outcome::from(result.map(|saved| saved.value));
                let screen = &mut self.main_screen;
                screen.import = Some(match outcome {
                    // The answer is kept, so that Try again needs no new file.
                    Outcome::NotSaved(_) => {
                        let error = Some(outcome.message(&file));
                        ImportView::Preview { file, plan, details, error }
                    }
                    Outcome::Saved(_) => {
                        screen.selected = None;
                        ImportView::Done { file, outcome }
                    }
                });
            }
            Action::CloseImport => {
                if let Some(ImportView::Preview { file, .. }) = screen.import.take() {
                    screen.message = Some((import::file_reminder(&file), false));
                }
            }
            Action::ShowSyncPanel => {
                // Prefill the address from what we last synced with, unless the
                // user has already typed one.
                if screen.sync.server.trim().is_empty()
                    && let Ok(Some(state)) = SyncState::load(&path)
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
                start_sync_worker(screen, &path, &self.sync_token, Force::Auto, vault)
            }
            Action::SyncKeepMine => {
                start_sync_worker(screen, &path, &self.sync_token, Force::Push, vault)
            }
            Action::SyncKeepServer(how) => {
                start_sync_worker(screen, &path, &self.sync_token, how, vault)
            }
            Action::CheckBreaches => {
                if let Some(hv) = screen.health.as_mut() {
                    let check = health::BreachCheck::start(vault.entries(), health::PwnedChecker);
                    hv.breach = BreachStatus::Running(check);
                }
            }
        }
    }
}

impl eframe::App for App {
    #[cfg_attr(not(windows), allow(unused_variables))]
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        #[cfg(windows)]
        self.handle_tray(ctx);
        #[cfg(windows)]
        self.keep_title_bar(ctx, frame);
        #[cfg(windows)]
        let closing_hides = self.tray.is_some();
        #[cfg(not(windows))]
        let closing_hides = false;
        if !closing_hides
            && ctx.input(|i| i.viewport().close_requested())
            && self.typing_stops_a_close()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }

        #[cfg(windows)]
        let full = !self.compact;
        #[cfg(not(windows))]
        let full = true;
        let (now, closing) = (Instant::now(), ctx.input(|i| i.viewport().close_requested()));
        let size = ctx.input(|i| size_to_keep(i.viewport())).filter(|_| full);
        if let Some(size) = self.size_watch.chosen(size, now, closing) {
            self.settings.window = size;
        }
        self.keep_settings(now, closing);

        self.check_background_work();
        self.check_change_work();
        self.check_breach_work();
        self.check_sync_work();
        self.check_import_work();

        self.check_clipboard();

        self.retry_failed_save();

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
            egui::CentralPanel::default_margins()
                .show(ui, |ui| scrolled(ui, |ui| self.lock_screen_ui(ui)));
        }
    }
}

// The window's size, unless it is maximized or not the full window at the moment.
fn size_to_keep(window: &egui::ViewportInfo) -> Option<[u32; 2]> {
    if [window.maximized, window.minimized, window.fullscreen].contains(&Some(true)) {
        return None;
    }
    let size = rounded(window.inner_rect?.size());
    let [width, height] = settings::SMALLEST_WINDOW;
    (size[0] >= width && size[1] >= height).then_some(size)
}

fn rounded(size: egui::Vec2) -> [u32; 2] {
    [size.x.round() as u32, size.y.round() as u32]
}

// Tells a size somebody gave the window from the others it has.
#[derive(Default)]
struct SizeWatch {
    // The size it opened with, if the remembered one didn't fit on this screen. The
    // remembered one is kept for a larger screen, until the window is resized.
    shrunk: Option<[u32; 2]>,
    seen: Option<([u32; 2], Instant)>,
}

impl SizeWatch {
    fn chosen(&mut self, size: Option<[u32; 2]>, now: Instant, closing: bool) -> Option<[u32; 2]> {
        // While a window is being maximized it can have the new size and not say yet
        // that it is maximized.
        const SETTLED: Duration = Duration::from_millis(300);
        // A pixel can be lost to rounding when Windows scales.
        let same = |a: [u32; 2], b: [u32; 2]| (0..2).all(|side| a[side].abs_diff(b[side]) <= 1);
        let size = size.filter(|size| !self.shrunk.is_some_and(|shrunk| same(shrunk, *size)));
        let since = match (size, self.seen) {
            (Some(size), Some((seen, since))) if seen == size => since,
            _ => now,
        };
        self.seen = size.map(|size| (size, since));
        let chosen = size.filter(|_| closing || now.saturating_duration_since(since) >= SETTLED);
        if chosen.is_some() {
            self.shrunk = None;
        }
        chosen
    }
}

fn set_theme(ctx: &egui::Context, theme: settings::Theme) {
    ctx.set_theme(match theme {
        settings::Theme::System => egui::ThemePreference::System,
        settings::Theme::Light => egui::ThemePreference::Light,
        settings::Theme::Dark => egui::ThemePreference::Dark,
    });
}

// Pieces of the main screen

// The things done once in a while. The arrow keys work in it, and Escape goes
// back to the button.
fn more_menu(ui: &mut egui::Ui, connector_on: bool, actions: &mut Vec<Action>) {
    let roomy = |style: &mut egui::Style| {
        egui::containers::menu::menu_style(style);
        style.spacing.button_padding = egui::vec2(theme::M, 5.0);
        style.spacing.item_spacing.y = 2.0;
    };
    let response = ui.add(theme::pill("More").bare().icon_after(Icon::More));
    let menu = egui::Popup::menu(&response).gap(theme::XS).style(roomy).show(|ui| {
        ui.set_width(210.0);
        if ui.add(theme::row_button("Find a login").shortcut_text("Ctrl+K")).clicked() {
            actions.push(Action::ShowFinder);
            ui.close();
        }
        theme::divider(ui);
        let mut item = |ui: &mut egui::Ui, label: &str, on: bool, action: Action| {
            if ui.add(theme::row_button(label).selected(on)).clicked() {
                actions.push(action);
                ui.close();
            }
        };
        item(ui, "Import logins", false, Action::Import);
        item(ui, "Browser extension", connector_on, Action::ShowConnectorPanel);
        theme::divider(ui);
        item(ui, "Restore from backup", false, Action::ShowRestorePanel);
        item(ui, "Change master password", false, Action::ShowChangeMaster);
        theme::divider(ui);
        item(ui, "Settings", false, Action::ShowSettings);
    });
    if menu.is_some() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        response.request_focus();
    }
}

impl Editor {
    fn new(original: Option<Entry>) -> Editor {
        Editor {
            entry: original.clone().unwrap_or_else(|| Entry::new("", "", "")),
            original,
            show_password: false,
            show_totp: false,
            error: None,
            failed: None,
            focus_name: true,
        }
    }

    fn has_changes(&self) -> bool {
        let empty = Entry::new("", "", "");
        self.entry != *self.original.as_ref().unwrap_or(&empty)
    }

    fn finished(&self) -> Result<Entry, String> {
        let mut entry = self.entry.clone();
        entry.name = entry.name.trim().to_string();
        entry.totp_secret = entry.totp_secret.trim().to_string();
        match entry.name.is_empty() {
            true => Err("Give this login a name.".into()),
            false => Ok(entry),
        }
    }
}

// The width of the labels beside the fields, and the widest a page gets.
const LABEL_WIDTH: f32 = 96.0;
const PAGE_WIDTH: f32 = 600.0;

// A heading with buttons at the far end of it.
fn page_header(
    ui: &mut egui::Ui,
    title: impl FnOnce(&mut egui::Ui),
    buttons: impl FnOnce(&mut egui::Ui),
) {
    let width = ui.available_width().min(PAGE_WIDTH);
    ui.allocate_ui_with_layout(
        egui::vec2(width, 36.0),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            buttons(ui);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), title);
        },
    );
    ui.add_space(theme::S);
}

fn row_label(ui: &mut egui::Ui, text: &str) {
    ui.allocate_ui_with_layout(
        egui::vec2(LABEL_WIDTH, ui.spacing().interact_size.y),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(LABEL_WIDTH);
            let muted = theme::palette(ui).muted;
            ui.label(egui::RichText::new(text).color(muted));
        },
    );
}

// Room for the longest countdown, so nothing moves when it starts.
const COPY_WIDTH: f32 = 126.0;
const TOKEN_WIDTH: f32 = 130.0;

// Says Copied and the seconds until the clipboard clears, once it was pressed.
fn copy_pill(label: &str, copied: Option<&Feedback>) -> theme::Pill {
    match copied {
        None => theme::pill(label).icon(Icon::Copy),
        Some(Feedback { seconds: None, .. }) => theme::pill("Copied").done(),
        Some(Feedback { seconds: Some(left), .. }) => {
            theme::pill(format!("Copied {left} s")).done()
        }
    }
}

// Level with the first line of a tall field, not the middle of it.
fn top_label(ui: &mut egui::Ui, text: &str) {
    ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| row_label(ui, text));
}

fn editor_ui(
    ui: &mut egui::Ui,
    editor: &mut Editor,
    generator: &mut settings::Generator,
    actions: &mut Vec<Action>,
) {
    let heading = if editor.original.is_some() { "Edit login" } else { "New login" };
    page_header(
        ui,
        |ui| {
            ui.label(theme::title(heading));
        },
        |ui| {
            if theme::button(ui, "Cancel").clicked() {
                actions.push(Action::CancelEditor);
            }
            if theme::primary(ui, true, "Save").on_hover_text("Ctrl+S").clicked() {
                actions.push(Action::SaveEditor);
            }
        },
    );
    if let Some(error) = &editor.error {
        ui.scope(|ui| {
            ui.set_max_width(PAGE_WIDTH);
            theme::banner(ui, theme::Tone::Error, error);
        });
    }

    let width = (ui.available_width().min(PAGE_WIDTH) - LABEL_WIDTH - theme::M).max(160.0);
    egui::Grid::new("editor").num_columns(2).spacing([theme::M, theme::S]).show(ui, |ui| {
        row_label(ui, "Name");
        let name_box = ui.add(
            theme::input(egui::TextEdit::singleline(&mut editor.entry.name))
                .hint_text("e.g. Email")
                .desired_width(width),
        );
        theme::outline(ui, &name_box);
        if editor.focus_name {
            name_box.request_focus();
            editor.focus_name = false;
        }
        ui.end_row();

        row_label(ui, "Username");
        let username = ui.add(
            theme::input(egui::TextEdit::singleline(&mut editor.entry.username))
                .desired_width(width),
        );
        theme::outline(ui, &username);
        ui.end_row();

        top_label(ui, "Password");
        // One cell, so that it stays together and apart from the next field.
        ui.vertical(|ui| {
            let Editor { entry, show_password, .. } = editor;
            secret_field(ui, &mut entry.password, show_password, width, "", "password", actions);
            // How strong it looks, and the generator under that, so the effect
            // of the options (and of typing their own) is visible.
            if !editor.entry.password.is_empty() {
                strength_meter(ui, health::password_strength(&editor.entry.password));
            }
            ui.horizontal(|ui| {
                if theme::button(ui, "Generate").clicked() {
                    let new = match generator.kind {
                        Kind::Password => {
                            generate_password_with(generator.length, generator.password())
                        }
                        Kind::Words => generate_passphrase(generator.passphrase()),
                    };
                    // Wiped first, because growing leaves the old one behind.
                    editor.entry.password.zeroize();
                    editor.entry.password.push_str(&new);
                }
                kind_choice(ui, generator, width);
            });
            generator_options(ui, generator, width);
            ui.add_space(theme::XS);
        });
        ui.end_row();

        row_label(ui, "Website");
        let url = ui.add(
            theme::input(egui::TextEdit::singleline(&mut editor.entry.url))
                .hint_text("Optional")
                .desired_width(width),
        );
        theme::outline(ui, &url);
        ui.end_row();

        top_label(ui, "Notes");
        let notes = ui.add(
            theme::input(egui::TextEdit::multiline(&mut editor.entry.notes))
                .hint_text("Optional")
                .desired_rows(2)
                .desired_width(width),
        );
        theme::outline(ui, &notes);
        ui.end_row();

        row_label(ui, "2FA secret");
        let hint = "Optional. Paste the key or otpauth:// link";
        let Editor { entry, show_totp, .. } = editor;
        secret_field(ui, &mut entry.totp_secret, show_totp, width, hint, "2FA secret", actions);
        ui.end_row();

        // If they typed a 2FA secret, check it reads as valid and say so, so a
        // bad paste is caught here rather than when they later ask for a code.
        let totp = editor.entry.totp_secret.trim();
        if !totp.is_empty() {
            ui.label("");
            let p = theme::palette(ui);
            let (text, color) = match totp::decode_secret(totp) {
                Ok(_) => ("2FA secret looks valid.".to_string(), p.success),
                Err(e) => (format!("2FA secret: {e}"), p.danger),
            };
            let text = egui::RichText::new(text).size(theme::SMALL).color(color);
            ui.scope(|ui| {
                ui.set_max_width(width);
                ui.add(egui::Label::new(text).wrap());
            });
            ui.end_row();
        }
    });
}

// Room for the generator's options on one line. A small window gets two, so nothing
// is pushed off the side.
const ONE_LINE: f32 = 430.0;

fn kind_choice(ui: &mut egui::Ui, generator: &mut settings::Generator, width: f32) {
    let kinds =
        [(Kind::Password, "Password", "Random characters"), (Kind::Words, "Words", "Random words")];
    theme::choice(ui, "kind", &mut generator.kind, &kinds);
    if width >= ONE_LINE {
        bits_label(ui, generator.bits());
    }
}

fn generator_options(ui: &mut egui::Ui, generator: &mut settings::Generator, width: f32) {
    let one_line = width >= ONE_LINE;
    let words = generator.kind == Kind::Words;
    let boxes = |ui: &mut egui::Ui, generator: &mut settings::Generator| {
        if words {
            ui.checkbox(&mut generator.capitals, "Capitals");
            ui.checkbox(&mut generator.number, "Number");
        } else {
            ui.checkbox(&mut generator.digits, "Digits");
            ui.checkbox(&mut generator.symbols, "Symbols");
        }
    };
    let row = |ui: &mut egui::Ui, content: &mut dyn FnMut(&mut egui::Ui)| {
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = 28.0;
            ui.horizontal(content);
        });
    };
    row(ui, &mut |ui| {
        if words {
            words_slider(ui, &mut generator.words);
        } else {
            let lengths = 8..=settings::LONGEST_PASSWORD;
            short_slider(ui, egui::Slider::new(&mut generator.length, lengths).text("chars"));
        }
        if one_line {
            ui.add_space(theme::XS);
            boxes(ui, generator);
        }
    });
    if !one_line {
        row(ui, &mut |ui| boxes(ui, generator));
    }
    if words {
        ui.horizontal(|ui| {
            let separators = [
                (Separator::Dash, "-", "Dash"),
                (Separator::Dot, ".", "Dot"),
                (Separator::Underscore, "_", "Underscore"),
                (Separator::Space, "space", "Space"),
            ];
            theme::choice(ui, "separator", &mut generator.separator, &separators);
            ui.label(theme::small(ui, "between words"));
        });
    }
    if !one_line {
        bits_label(ui, generator.bits());
    }
}

fn short_slider(ui: &mut egui::Ui, slider: egui::Slider<'_>) {
    ui.scope(|ui| {
        ui.spacing_mut().slider_width = 90.0;
        ui.spacing_mut().interact_size.y = 28.0;
        ui.add(slider);
    });
}

fn words_slider(ui: &mut egui::Ui, words: &mut usize) {
    short_slider(ui, egui::Slider::new(words, MIN_WORDS..=MAX_WORDS).text("words"));
}

// Rounded down, so that it never promises more than there is.
fn bits_label(ui: &mut egui::Ui, bits: f64) {
    ui.label(theme::small(ui, format!("About {} bits", bits.floor()))).on_hover_text(
        "How hard it is to guess what these options make, even for someone who knows the options. \
         Every bit doubles the number of guesses.",
    );
}

fn settings_ui(
    ui: &mut egui::Ui,
    settings: &mut Settings,
    error: Option<&str>,
    actions: &mut Vec<Action>,
) {
    ui.label(theme::strong("Theme"));
    let themes = [
        (settings::Theme::System, "System", "Same as the system"),
        (settings::Theme::Light, "Light", "Light"),
        (settings::Theme::Dark, "Dark", "Dark"),
    ];
    if theme::choice(ui, "theme", &mut settings.theme, &themes) {
        set_theme(ui.ctx(), settings.theme);
    }
    ui.add_space(theme::S);

    ui.label(theme::strong("Password generator"));
    let width = ui.available_width();
    ui.horizontal(|ui| kind_choice(ui, &mut settings.generator, width));
    generator_options(ui, &mut settings.generator, width);
    ui.add_space(theme::S);

    theme::divider(ui);
    theme::hint(
        ui,
        "pm also remembers the size of this window. These choices are in settings.json, apart \
         from your passwords, and nothing in it is secret.",
    );
    theme::hint(ui, "The word list is by EFF, used under CC BY 3.0.");
    if let Some(error) = error {
        let text = format!(
            "Couldn't save your choices, so they last until you quit pm: {}",
            sentence(error)
        );
        theme::banner(ui, theme::Tone::Warn, text);
    }
    ui.add_space(theme::XS);
    if theme::button(ui, "Close").clicked() {
        actions.push(Action::HideSettings);
    }
}

// Offers a passphrase for a new master password. It goes in the first box only: typing
// it again is what shows that it was written down right. The number of words is not
// saved, because the settings file shouldn't say anything about a master password.
fn suggest_ui(
    ui: &mut egui::Ui,
    enabled: bool,
    options: PassphraseOptions,
    suggested: &mut Option<PassphraseOptions>,
    master: &mut Zeroizing<String>,
    confirm: &mut Zeroizing<String>,
) {
    let mut again = false;
    if let Some(options) = suggested {
        let p = theme::palette(ui);
        egui::Frame::new()
            .fill(p.field)
            .stroke(egui::Stroke::new(1.0, p.border))
            .corner_radius(8)
            .inner_margin(egui::Margin::same(12))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                // Not selectable, because egui would leave a copy on the clipboard.
                let phrase = egui::RichText::new(master.as_str()).monospace().size(15.0);
                ui.add(egui::Label::new(phrase).selectable(false).wrap());
                strength_meter(ui, health::password_strength(master));
                bits_label(ui, options.bits());
                ui.add_enabled_ui(enabled, |ui| {
                    ui.horizontal(|ui| {
                        let before = options.words;
                        words_slider(ui, &mut options.words);
                        again = options.words != before;
                        again |= theme::button(ui, "Another").clicked();
                    });
                });
            });
        theme::banner(
            ui,
            theme::Tone::Warn,
            "Write it down and keep it somewhere safe. If you lose it, nobody can recover it or \
             your passwords.",
        );
    } else if ui.add_enabled(enabled, theme::pill("Suggest a passphrase")).clicked() {
        *suggested = Some(PassphraseOptions { words: options.words.max(6), ..options });
        again = true;
    }
    if again && let Some(options) = *suggested {
        *master = generate_passphrase(options);
        *confirm = Zeroizing::default();
    }
}

// Letters, digits and symbols each get a color, so a password that has to be
// typed somewhere by hand can be read off without mistaking one for another.
fn revealed(ui: &egui::Ui, password: &str) -> egui::text::LayoutJob {
    let p = theme::palette(ui);
    let mut job = egui::text::LayoutJob::default();
    job.wrap.break_anywhere = true;
    let font = egui::FontId::monospace(15.0);
    let mut buffer = [0; 4];
    for c in password.chars() {
        let color = match c {
            c if c.is_numeric() => p.digit,
            c if c.is_alphabetic() => p.text,
            _ => p.warn,
        };
        let format = egui::TextFormat::simple(font.clone(), color);
        job.append(c.encode_utf8(&mut buffer), 0.0, format);
    }
    job
}

fn details_ui(
    ui: &mut egui::Ui,
    entry: &Entry,
    show_password: &mut bool,
    feedback: Option<&Feedback>,
    actions: &mut Vec<Action>,
) {
    let showing = *show_password;
    page_header(
        ui,
        |ui| {
            let (tile, _) = ui.allocate_exact_size(egui::vec2(36.0, 36.0), egui::Sense::hover());
            theme::monogram(ui, tile, &printable(&entry.name), true);
            ui.add_space(theme::XS);
            ui.add(egui::Label::new(theme::title(printable(&entry.name))).truncate());
        },
        |ui| {
            if ui.add(theme::pill("Delete").bare().danger()).clicked() {
                actions.push(Action::AskDelete(entry.name.clone()));
            }
            if theme::button(ui, "Edit").clicked() {
                actions.push(Action::Edit(entry.name.clone()));
            }
        },
    );

    // The same width for every value, or a long one would push the buttons out
    // of the window, and Show would move them.
    let page = ui.available_width().min(PAGE_WIDTH);
    let rest = page - LABEL_WIDTH - theme::S;
    let width = (rest - SHOW_WIDTH - COPY_WIDTH - 2.0 * theme::S).max(120.0);
    let row = |ui: &mut egui::Ui,
               name: &str,
               width: f32,
               value: &mut dyn FnMut(&mut egui::Ui),
               buttons: &mut dyn FnMut(&mut egui::Ui)| {
        ui.scope(|ui| {
            ui.set_max_width(page);
            theme::divider(ui);
            ui.horizontal(|ui| {
                ui.set_min_height(32.0);
                row_label(ui, name);
                ui.horizontal(|ui| {
                    ui.set_width(width);
                    value(ui);
                });
                buttons(ui);
            });
        });
    };
    let copy = |ui: &mut egui::Ui, what: Copied, keys: &str| {
        let pill = copy_pill("Copy", feedback.filter(|f| f.what == what));
        ui.add(pill.min_width(COPY_WIDTH)).on_hover_text(keys).clicked()
    };
    // Every Copy sits at the right edge, so a row with no Show button is wider.
    let wide = width + SHOW_WIDTH + theme::S;

    let username = printable(&entry.username);
    row(
        ui,
        "Username",
        wide,
        &mut |ui| {
            if username.is_empty() {
                let muted = theme::palette(ui).muted;
                ui.label(egui::RichText::new("None").color(muted));
            } else {
                ui.add(egui::Label::new(username.as_str()).wrap());
            }
        },
        &mut |ui| {
            let what = Copied::Username(entry.name.clone());
            if !entry.username.is_empty() && copy(ui, what, "Ctrl+U") {
                actions.push(Action::CopyUsername(entry.name.clone()));
            }
        },
    );

    row(
        ui,
        "Password",
        width,
        &mut |ui| {
            // Selecting it and pressing Ctrl+C would leave it on the clipboard.
            let text: egui::WidgetText = if showing {
                revealed(ui, &entry.password).into()
            } else {
                egui::RichText::new(HIDDEN).monospace().into()
            };
            ui.add(egui::Label::new(text).wrap().selectable(false));
        },
        &mut |ui| {
            if ui.add(show_pill(showing)).clicked() {
                *show_password = !showing;
            }
            if copy(ui, Copied::Password(entry.name.clone()), "Ctrl+P") {
                actions.push(Action::CopyPassword(entry.name.clone()));
            }
        },
    );

    if !entry.totp_secret.is_empty() {
        match totp::decode_secret(&entry.totp_secret) {
            Ok(secret) => {
                let (code, seconds) = totp::current_code(&secret);
                row(
                    ui,
                    "2FA code",
                    wide,
                    &mut |ui| {
                        // A space in the middle (123 456) makes it easier to read.
                        let (first, last) = code.split_at(code.len() / 2);
                        let spaced = egui::RichText::new(format!("{first} {last}")).monospace();
                        ui.add(egui::Label::new(spaced.size(20.0)).selectable(false));
                        ui.add_space(theme::XS);
                        theme::countdown(ui, seconds, secret.period());
                    },
                    &mut |ui| {
                        if copy(ui, Copied::Code(entry.name.clone()), "Ctrl+T") {
                            actions.push(Action::CopyTotp(entry.name.clone()));
                        }
                    },
                );
            }
            Err(e) => {
                let why = sentence(&e.to_string());
                row(
                    ui,
                    "2FA code",
                    wide,
                    &mut |ui| {
                        let color = theme::palette(ui).danger;
                        let text = egui::RichText::new(&why).color(color);
                        ui.add(egui::Label::new(text).wrap());
                    },
                    &mut |_| {},
                );
            }
        }
    }

    if !entry.url.is_empty() {
        let url = printable(&entry.url);
        row(
            ui,
            "Website",
            rest,
            &mut |ui| {
                ui.add(egui::Label::new(url.as_str()).wrap());
            },
            &mut |_| {},
        );
    }
    if !entry.notes.is_empty() {
        let lines: Vec<String> = entry.notes.lines().map(printable).collect();
        let notes = lines.join("\n");
        row(
            ui,
            "Notes",
            rest,
            &mut |ui| {
                ui.add(egui::Label::new(notes.as_str()).wrap());
            },
            &mut |_| {},
        );
    }
    ui.scope(|ui| {
        ui.set_max_width(page);
        theme::divider(ui);
    });
    if let Some(age) = human_age(entry.updated_at) {
        // Not "changed", because an import only knows when it saved it.
        ui.label(theme::small(ui, format!("Password saved {age}")));
    }
}

// Small helpers

// Nothing picked, or nothing to pick.
fn empty_ui(ui: &mut egui::Ui, saved: usize, actions: &mut Vec<Action>) {
    ui.add_space((ui.available_height() / 4.0).max(theme::XL));
    ui.vertical_centered(|ui| {
        theme::logo(ui, 48.0);
        ui.add_space(theme::S);
        if saved == 0 {
            ui.label(theme::title("No logins yet"));
            ui.label("Add one yourself, or bring them over from a browser or another manager.");
            ui.add_space(theme::S);
            if theme::primary(ui, true, "Add your first login").clicked() {
                actions.push(Action::NewLogin);
            }
            if theme::button(ui, "Import from a file").clicked() {
                actions.push(Action::Import);
            }
        } else {
            ui.label(theme::section("Pick a login to see it"));
            let count = count(saved, "login");
            ui.label(theme::small(ui, format!("{count} saved. Ctrl+K finds one.")));
        }
    });
}

// How many logins it takes before the sidebar gets letter headings.
const GROUP_FROM: usize = 10;

// The letter a login is filed under. Names that start with no letter share '#'.
fn initial(name: &str) -> char {
    let first = printable(name).chars().find(|c| c.is_alphanumeric());
    match first {
        Some(c) if c.is_alphabetic() => c.to_uppercase().next().unwrap_or(c),
        _ => '#',
    }
}

fn sorted_matches<'a>(vault: &'a Vault, search: &str) -> Vec<&'a Entry> {
    let mut logins: Vec<&Entry> =
        vault.entries().iter().filter(|e| matches_search(e, search)).collect();
    logins.sort_by_cached_key(|e| (initial(&e.name), e.name.to_lowercase()));
    logins
}

// The same matches as the list, with the names that start with the search first.
fn found<'a>(vault: &'a Vault, search: &str) -> Vec<&'a Entry> {
    let typed = search.trim().to_lowercase();
    let mut logins = sorted_matches(vault, search);
    logins.sort_by_key(|entry| {
        let name = entry.name.to_lowercase();
        let word = name.split_whitespace().any(|word| word.starts_with(&typed));
        (!name.starts_with(&typed), !word)
    });
    logins
}

fn is_selected(selected: Option<&str>, entry: &Entry) -> bool {
    selected.is_some_and(|s| s.eq_ignore_ascii_case(&entry.name))
}

// -1 for Up, 1 for Down. The key is taken, so no box acts on it too.
fn arrow_step(ui: &egui::Ui) -> Option<isize> {
    ui.input_mut(|i| {
        if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown) {
            Some(1)
        } else if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp) {
            Some(-1)
        } else {
            None
        }
    })
}

// Where an arrow goes from here. It stops at both ends.
fn moved(at: Option<usize>, step: isize, len: usize) -> usize {
    let last = len.saturating_sub(1);
    match at {
        Some(at) => at.saturating_add_signed(step).min(last),
        None if step > 0 => 0,
        None => last,
    }
}

const FIND_KEY: egui::Key = egui::Key::K;

// Ctrl and a key, pressed now. The key is taken either way, so that no text box acts
// on it. AltGr counts as Ctrl and Alt, and types a letter on some keyboards.
fn fresh_shortcut(ui: &egui::Ui, wanted: egui::Key) -> bool {
    let mut fresh = false;
    ui.input_mut(|i| {
        i.events.retain(|event| match event {
            egui::Event::Key { key, pressed: true, repeat, modifiers, .. }
                if *key == wanted && modifiers.command && !modifiers.alt && !modifiers.shift =>
            {
                fresh |= !repeat;
                false
            }
            _ => true,
        });
    });
    fresh
}

// Ctrl+U, Ctrl+P and Ctrl+T. Taken before a search box is drawn, because Ctrl+U
// empties a text box, and used after it, when it is clear which login is meant.
struct CopyKeys {
    username: bool,
    password: bool,
    code: bool,
}

impl CopyKeys {
    fn take(ui: &egui::Ui) -> CopyKeys {
        CopyKeys {
            username: fresh_shortcut(ui, egui::Key::U),
            password: fresh_shortcut(ui, egui::Key::P),
            code: fresh_shortcut(ui, egui::Key::T),
        }
    }

    // The same as pressing the copy buttons of this login.
    fn copy(self, entry: &Entry, actions: &mut Vec<Action>) {
        let name = || entry.name.clone();
        if self.username && !entry.username.is_empty() {
            actions.push(Action::CopyUsername(name()));
        }
        if self.password {
            actions.push(Action::CopyPassword(name()));
        }
        if self.code && !entry.totp_secret.is_empty() {
            actions.push(Action::CopyTotp(name()));
        }
    }
}

// Enter pressed now, not one still being held from the box before.
fn fresh_enter(ui: &egui::Ui) -> bool {
    ui.input(|i| {
        i.events.iter().any(|e| {
            matches!(
                e,
                egui::Event::Key { key: egui::Key::Enter, pressed: true, repeat: false, .. }
            )
        })
    })
}

fn one_line(
    ui: &egui::Ui,
    text: String,
    size: f32,
    font: egui::FontFamily,
    color: egui::Color32,
    width: f32,
) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::single_section(
        text,
        egui::TextFormat::simple(egui::FontId::new(size, font), color),
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(width);
    ui.painter().layout_job(job)
}

// The tile, name and username of a login, inside `rect`. True when it all fits.
fn paint_login(ui: &egui::Ui, rect: egui::Rect, entry: &Entry, tile: f32, selected: bool) -> bool {
    let p = theme::palette(ui);
    let name = printable(&entry.name);
    let square = egui::Rect::from_center_size(
        egui::pos2(rect.left() + theme::S + tile / 2.0, rect.center().y),
        egui::vec2(tile, tile),
    );
    theme::monogram(ui, square, &name, selected);

    let left = square.right() + theme::S;
    let width = (rect.right() - left - theme::XS).max(10.0);
    let color = if selected { p.selected_text } else { p.text };
    let under = if selected { p.selected_text } else { p.muted };
    let title = one_line(ui, name, theme::BODY, theme::semibold(), color, width);
    let mut fits = !title.elided;
    if entry.username.is_empty() {
        let top = rect.center().y - title.size().y / 2.0;
        ui.painter().galley(egui::pos2(left, top), title, color);
    } else {
        let user = printable(&entry.username);
        let user = one_line(ui, user, theme::SMALL, egui::FontFamily::Proportional, under, width);
        fits &= !user.elided;
        let top = rect.center().y - (title.size().y + user.size().y) / 2.0;
        let second = top + title.size().y;
        ui.painter().galley(egui::pos2(left, top), title, color);
        ui.painter().galley(egui::pos2(left, second), user, under);
    }
    fits
}

// What was cut short in a row, in full.
fn full_name(entry: &Entry) -> String {
    let lines = [&entry.name, &entry.username].map(|text| printable(text));
    lines.join("\n").trim_end().to_string()
}

fn row_id(entry: &Entry) -> egui::Id {
    egui::Id::unique(("login_row", entry.name.as_str()))
}

fn group_heading(ui: &mut egui::Ui, letter: char) {
    let size = egui::vec2(ui.available_width(), 22.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter().text(
        egui::pos2(rect.left() + theme::S, rect.bottom() - 3.0),
        egui::Align2::LEFT_BOTTOM,
        letter,
        egui::FontId::new(theme::SMALL, theme::semibold()),
        theme::palette(ui).muted,
    );
}

// A login in the sidebar.
fn login_row(ui: &mut egui::Ui, entry: &Entry, selected: bool) -> egui::Response {
    let size = egui::vec2(ui.available_width(), 44.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let id = row_id(entry);
    let response = ui.interact(rect, id, egui::Sense::click());
    let name = printable(&entry.name);
    response.widget_info(|| {
        let kind = egui::Role::Button;
        egui::WidgetInfo::selected(kind, true, selected, &name)
    });
    if response.has_focus() {
        // The arrows move the selection, not egui's focus.
        let filter = egui::EventFilter { vertical_arrows: true, ..Default::default() };
        ui.memory_mut(|m| m.set_focus_lock_filter(id, filter));
    }
    if response.gained_focus() {
        response.scroll_to_me(None);
    }
    let p = theme::palette(ui);
    let fill = if selected { Some(p.selected) } else { response.hovered().then_some(p.control) };
    if let Some(fill) = fill {
        ui.painter().rect_filled(rect, 8.0, fill);
    }
    if response.has_focus() {
        let stroke = egui::Stroke::new(2.0, p.focus);
        ui.painter().rect_stroke(rect, 8.0, stroke, egui::StrokeKind::Inside);
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    match paint_login(ui, rect, entry, 28.0, selected) {
        true => response,
        false => response.on_hover_text(full_name(entry)),
    }
}

// The bottom line of the tray window. An error is newer than the copy that is still
// counting down, because a copy that works replaces it.
#[cfg(any(windows, test))]
fn flyout_line(left: Option<u64>, message: &Option<(String, bool)>) -> Option<(String, bool)> {
    match (left, message) {
        (_, Some((_, true))) => message.clone(),
        (Some(left), _) => Some((format!("Copied. Clipboard clears in {left} s."), false)),
        (None, _) => message.clone(),
    }
}

#[cfg(any(windows, test))]
const FLYOUT_BUTTON: f32 = 40.0;

// One login in the tray window: who it is, and its copy buttons on the same line.
#[cfg(any(windows, test))]
fn flyout_row(
    ui: &mut egui::Ui,
    entry: &Entry,
    picked: bool,
    feedback: Option<&Feedback>,
    actions: &mut Vec<Action>,
) -> egui::Response {
    let size = egui::vec2(ui.available_width(), 40.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    let p = theme::palette(ui);
    if picked {
        ui.painter().rect_filled(rect, 8.0, p.selected);
    } else if ui.rect_contains_pointer(rect) {
        ui.painter().rect_filled(rect, 8.0, p.control);
    }

    let buttons = egui::UiBuilder::new()
        .max_rect(rect.shrink2(egui::vec2(theme::XS, 0.0)))
        .layout(egui::Layout::right_to_left(egui::Align::Center));
    let mut row = ui.new_child(buttons);
    row.spacing_mut().item_spacing.x = theme::XS;
    let button = |ui: &mut egui::Ui, text: &str, hint: &str, what: Copied| {
        // Only a check and the seconds fit. The line at the bottom has the words.
        let pill = match feedback.filter(|shown| shown.what == what) {
            Some(shown) => {
                let left = shown.seconds.map(|s| s.to_string()).unwrap_or_default();
                theme::pill(left).done()
            }
            None => theme::pill(text),
        };
        let copied = feedback.is_some_and(|shown| shown.what == what);
        let button = ui.add(pill.small().min_width(FLYOUT_BUTTON)).on_hover_text(hint);
        if copied {
            // A screen reader would only get the number.
            let name = "Copied";
            button.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, name));
        }
        button.clicked()
    };
    // From the right edge inwards, with the one every login has at the edge. Only
    // a gap in the middle is kept open. One at the end goes to the name.
    let has_code = !entry.totp_secret.is_empty();
    let name = || entry.name.clone();
    if button(&mut row, "Pass", "Copy the password (Ctrl+P)", Copied::Password(name())) {
        actions.push(Action::CopyPassword(entry.name.clone()));
    }
    if entry.username.is_empty() {
        if has_code {
            row.add_space(FLYOUT_BUTTON + theme::XS);
        }
    } else if button(&mut row, "User", "Copy the username (Ctrl+U)", Copied::Username(name())) {
        actions.push(Action::CopyUsername(entry.name.clone()));
    }
    if has_code && button(&mut row, "2FA", "Copy the 2FA code (Ctrl+T)", Copied::Code(name())) {
        actions.push(Action::CopyTotp(entry.name.clone()));
    }

    let mut who = rect;
    who.max.x = row.min_rect().left();
    if !paint_login(ui, who, entry, 26.0, picked) {
        ui.interact(who, response.id.with("who"), egui::Sense::hover())
            .on_hover_text(full_name(entry));
    }
    response
}

const FINDER_WIDTH: f32 = 460.0;
const FINDER_ROW: f32 = 44.0;

// Type, then Enter to open the login or Ctrl and a letter to copy from it. It only
// asks for the same actions as the buttons do.
fn finder_ui(
    ui: &egui::Ui,
    finder: &mut Finder,
    vault: &Vault,
    feedback: Option<&Feedback>,
    actions: &mut Vec<Action>,
) {
    let area = egui::Modal::default_area(egui::Id::unique("finder"))
        .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 64.0));
    let frame = egui::Frame::popup(&ui.ctx().global_style()).inner_margin(theme::M);
    let modal = egui::Modal::new(egui::Id::unique("finder")).area(area).frame(frame);
    let shown = modal.show(ui.ctx(), |ui| {
        ui.set_width(FINDER_WIDTH);
        if fresh_shortcut(ui, FIND_KEY) {
            actions.push(Action::HideFinder);
        }
        let step = arrow_step(ui);
        let copy_keys = CopyKeys::take(ui);

        let search = ui.add(
            theme::search_input(egui::TextEdit::singleline(&mut finder.search))
                .id(egui::Id::unique("finder_search"))
                .hint_text("Find a login")
                .desired_width(f32::INFINITY),
        );
        theme::outline(ui, &search);
        theme::search_icon(ui, &search);
        if search.changed() {
            finder.picked = 0;
        }
        let logins = found(vault, &finder.search);
        if let Some(step) = step {
            finder.picked = moved(Some(finder.picked), step, logins.len());
        }
        finder.picked = finder.picked.min(logins.len().saturating_sub(1));
        let entry = logins.get(finder.picked).copied();
        if let Some(entry) = entry {
            copy_keys.copy(entry, actions);
        }
        if search.lost_focus()
            && fresh_enter(ui)
            && let Some(entry) = entry
        {
            actions.push(Action::HideFinder);
            actions.push(Action::Select(entry.name.clone()));
        }
        // After the check above, which needs to see the box let go.
        if ui.memory(|m| m.focused().is_none()) {
            search.request_focus();
        }

        let room = (ui.ctx().content_rect().height() - 260.0).clamp(FINDER_ROW, 6.0 * FINDER_ROW);
        if logins.is_empty() {
            theme::hint(ui, "No logins match your search.");
        }
        egui::ScrollArea::vertical().max_height(room).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            for (at, entry) in logins.iter().enumerate() {
                let row = finder_row(ui, entry, at == finder.picked);
                if at == finder.picked && step.is_some() {
                    row.scroll_to_me(None);
                }
                if row.clicked() {
                    actions.push(Action::HideFinder);
                    actions.push(Action::Select(entry.name.clone()));
                }
            }
        });

        let Some(entry) = entry else { return };
        theme::divider(ui);
        ui.horizontal(|ui| {
            let mut copy = |label: &str, keys: &str, there: bool, what: Copied, action: Action| {
                let pill = copy_pill(label, feedback.filter(|f| f.what == what));
                let pill = ui.add_enabled(there, pill.min_width(FINDER_PILL));
                if pill.on_hover_text(keys).clicked() {
                    actions.push(action);
                }
            };
            let name = || entry.name.clone();
            let user = !entry.username.is_empty();
            let code = !entry.totp_secret.is_empty();
            let what = Copied::Username(name());
            copy("Username", "Ctrl+U", user, what, Action::CopyUsername(name()));
            let what = Copied::Password(name());
            copy("Password", "Ctrl+P", true, what, Action::CopyPassword(name()));
            let what = Copied::Code(name());
            copy("2FA code", "Ctrl+T", code, what, Action::CopyTotp(name()));
        });
        ui.spacing_mut().interact_size.y = 16.0;
        ui.horizontal(|ui| {
            for keys in ["Ctrl+U", "Ctrl+P", "Ctrl+T"] {
                ui.allocate_ui(egui::vec2(FINDER_PILL, 16.0), |ui| {
                    ui.vertical_centered(|ui| ui.label(theme::small(ui, keys)));
                });
            }
        });
    });
    if shown.should_close() {
        actions.push(Action::HideFinder);
    }
}

// Three in a row, across the finder.
const FINDER_PILL: f32 = (FINDER_WIDTH - 2.0 * theme::S) / 3.0;

fn finder_row(ui: &mut egui::Ui, entry: &Entry, picked: bool) -> egui::Response {
    let size = egui::vec2(ui.available_width(), FINDER_ROW);
    // The keyboard stays in the search box, so Tab does not stop at every row.
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::CLICK);
    let name = printable(&entry.name);
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, true, picked, &name));
    let p = theme::palette(ui);
    let fill = if picked { Some(p.selected) } else { response.hovered().then_some(p.control) };
    if let Some(fill) = fill {
        ui.painter().rect_filled(rect, 8.0, fill);
    }
    paint_login(ui, rect, entry, 28.0, picked);
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

// A pop-up in front of the window. It scrolls if the window is too small for
// it. True when Escape or a click outside asks to close it.
fn dialog(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    title: &str,
    content: impl FnOnce(&mut egui::Ui),
) -> bool {
    let frame = egui::Frame::popup(&ctx.global_style()).inner_margin(egui::Margin::same(20));
    let height = (ctx.content_rect().height() - 90.0).max(200.0);
    let modal = egui::Modal::new(egui::Id::unique(id)).frame(frame).show(ctx, |ui| {
        ui.set_width(width);
        ui.label(theme::section(title).size(18.0));
        ui.add_space(theme::XS);
        egui::ScrollArea::vertical()
            .max_height(height)
            .min_scrolled_height(height)
            .show(ui, content);
    });
    modal.should_close()
}

fn scrolled(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui)) {
    egui::ScrollArea::vertical().auto_shrink(false).show(ui, content);
}

// A text box for a password or key. egui remembers what a box held before, so
// Ctrl+Z in the empty box would bring back a password that was used and taken
// out. These boxes forget their history as soon as they are drawn.
fn secret_box(
    ui: &mut egui::Ui,
    enabled: bool,
    text: &mut String,
    hidden: bool,
    width: f32,
    hint: &str,
) -> egui::Response {
    let output = ui
        .add_enabled_ui(enabled, |ui| {
            theme::input(egui::TextEdit::singleline(text))
                .password(hidden)
                .hint_text(hint)
                .desired_width(width)
                .show(ui)
        })
        .inner;
    let mut state = output.state;
    state.clear_undoer();
    theme::outline(ui, &output.response.response);
    output.response.response
}

// What a box that shows its secret asked to copy, from `before` on. egui would leave
// it on the clipboard for good, and in the clipboard history. On Linux it also puts
// selected text where a middle click pastes it, and nothing clears that.
fn take_copied(ui: &egui::Ui, before: usize, actions: &mut Vec<Action>) {
    let asked = ui.output_mut(|output| output.commands.split_off(before));
    let mut others = Vec::new();
    for command in asked {
        match command {
            egui::OutputCommand::CopyText(text) => {
                actions.push(Action::CopyTyped(Zeroizing::new(text)));
            }
            egui::OutputCommand::TextSelectionSettled(text) => drop(Zeroizing::new(text)),
            other => others.push(other),
        }
    }
    ui.output_mut(|output| output.commands.extend(others));
}

// As wide with either word, so nothing moves when it is pressed.
const SHOW_WIDTH: f32 = 86.0;

fn show_pill(showing: bool) -> theme::Pill {
    let (label, icon) = if showing { ("Hide", Icon::Hide) } else { ("Show", Icon::Show) };
    theme::pill(label).icon(icon).min_width(SHOW_WIDTH)
}

// A secret in the editor, hidden until its Show button is pressed.
fn secret_field(
    ui: &mut egui::Ui,
    text: &mut String,
    showing: &mut bool,
    width: f32,
    hint: &str,
    what: &str,
    actions: &mut Vec<Action>,
) {
    ui.horizontal(|ui| {
        let before = ui.output(|output| output.commands.len());
        secret_box(ui, true, text, !*showing, width - SHOW_WIDTH - theme::S, hint);
        take_copied(ui, before, actions);
        let label = if *showing { "Hide" } else { "Show" };
        let button = ui.add(show_pill(*showing));
        // There are two of these, so a screen reader says which one it is.
        let name = format!("{label} the {what}");
        button.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &name));
        if button.clicked() {
            *showing = !*showing;
        }
    });
}

fn backup_list(ui: &mut egui::Ui, list: &Listing, enabled: bool) -> Option<PathBuf> {
    let mut chosen = None;
    let backups = &list.backups;
    if backups.iter().any(|b| b.vault_id != backups[0].vault_id) {
        theme::hint(
            ui,
            "More than one password file has lived here. Each backup shows which one it is.",
        );
    }
    let rows = egui::ScrollArea::vertical().max_height(188.0).min_scrolled_height(188.0);
    rows.show(ui, |ui| {
        for (b, label) in backups.iter().zip(&list.labels) {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add_enabled(enabled, theme::pill("Restore")).clicked() {
                        chosen = Some(b.path.clone());
                    }
                    let left = egui::Layout::left_to_right(egui::Align::Center);
                    ui.with_layout(left, |ui| {
                        let text = egui::RichText::new(label).size(theme::SMALL);
                        ui.add(egui::Label::new(text).wrap());
                    });
                });
            });
            theme::divider(ui);
        }
    });
    chosen
}

// Picks and reads the file on another thread. The window's own thread has to
// keep going, or it could not lock or clear the clipboard in the meantime.
fn start_picking(ctx: &egui::Context) -> mpsc::Receiver<Option<PickedCsv>> {
    let (sender, receiver) = mpsc::channel();
    let ctx = ctx.clone();
    thread::spawn(move || {
        let picked = pick_csv().map(|path| PickedCsv {
            file: printable(&path.file_name().unwrap_or_default().to_string_lossy()),
            parsed: import::parse_file(&path),
        });
        let _ = sender.send(picked);
        ctx.request_repaint();
    });
    receiver
}

#[cfg(any(windows, target_os = "macos"))]
fn pick_csv() -> Option<PathBuf> {
    // The async one, because macOS shows the other kind from the main thread only.
    let mut picking = Box::pin(
        rfd::AsyncFileDialog::new()
            .set_title("Choose a password export")
            .add_filter("CSV", &["csv"])
            .pick_file(),
    );
    let waker = Waker::from(Arc::new(WakeThread(thread::current())));
    loop {
        match picking.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(file) => return file.map(|file| file.path().to_path_buf()),
            Poll::Pending => thread::park(),
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn pick_csv() -> Option<PathBuf> {
    None
}

#[cfg(any(windows, target_os = "macos"))]
struct WakeThread(thread::Thread);

#[cfg(any(windows, target_os = "macos"))]
impl Wake for WakeThread {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn import_view(vault: &Vault, picked: PickedCsv) -> ImportView {
    let PickedCsv { file, parsed } = picked;
    let plan = match parsed {
        Ok(parsed) => import::plan(vault, parsed),
        Err(e) => {
            let text = format!("Couldn't import {file}: {e}.");
            return ImportView::Nothing { text, details: String::new() };
        }
    };
    let details = plan.details().join("\n");
    if plan.has_changes() {
        return ImportView::Preview { file, plan, details, error: None };
    }
    let text = format!(
        "Nothing new to import ({}, {}). {}",
        count(plan.duplicates(), "duplicate"),
        count(plan.skipped.len(), "unusable row"),
        import::file_reminder(&file)
    );
    let left_out = !plan.skipped.is_empty() || !plan.lost_columns.is_empty();
    ImportView::Nothing { text, details: if left_out { details } else { String::new() } }
}

fn import_ui(ui: &mut egui::Ui, view: &ImportView, actions: &mut Vec<Action>) {
    match view {
        ImportView::Picking(_) => {
            ui.label("Choose the CSV file in the window that opened.");
        }
        ImportView::Preview { file, plan, details, error } => {
            ui.label(format!("{file}: a {} export.", plan.format.label()));
            import_details(ui, details);
            ui.add_space(theme::XS);
            ui.label(theme::strong(plan.question()));
            if let Some(error) = error {
                theme::banner(ui, theme::Tone::Error, error);
            }
            ui.add_space(theme::S);
            ui.horizontal(|ui| {
                let yes = if error.is_some() { "Try again" } else { "Import" };
                if theme::primary(ui, true, yes).clicked() {
                    actions.push(Action::ConfirmImport);
                }
                if theme::button(ui, "Cancel").clicked() {
                    actions.push(Action::CloseImport);
                }
            });
            return;
        }
        ImportView::Nothing { text, details } => {
            ui.label(text);
            import_details(ui, details);
        }
        ImportView::Done { file, outcome } => {
            let message = outcome.message(file);
            let (first, rest) = message.split_once('\n').unwrap_or((&message, ""));
            ui.label(first);
            ui.add_space(6.0);
            if outcome.may_delete_file() {
                ui.label(rest);
            } else {
                theme::banner(ui, theme::Tone::Warn, rest);
            }
        }
    }
    ui.add_space(10.0);
    let close = if matches!(view, ImportView::Picking(_)) { "Cancel" } else { "Close" };
    if theme::button(ui, close).clicked() {
        actions.push(Action::CloseImport);
    }
}

fn import_details(ui: &mut egui::Ui, details: &str) {
    if details.is_empty() {
        return;
    }
    ui.add_space(6.0);
    egui::ScrollArea::vertical().max_height(160.0).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(details);
    });
}

fn new_master_problem(new: &str, confirm: &str) -> Option<String> {
    if new.chars().count() < MIN_MASTER_LENGTH {
        return Some(format!(
            "Please use at least {MIN_MASTER_LENGTH} characters. A few random words work well."
        ));
    }
    (new != confirm).then(|| "The two passwords don't match.".to_string())
}

fn with_new_master(
    mut vault: Vault,
    current: &str,
    new: &str,
    method: Option<HardwareMethod>,
) -> Result<Vault, VaultError> {
    let key = method.map(connect_hardware_key).transpose()?;
    match Vault::unlock_with_key(&vault.to_bytes()?, current, key.as_deref()) {
        Err(VaultError::WrongPasswordOrDamaged) => {
            return Err(VaultError::Refused("that isn't your current master password".into()));
        }
        checked => drop(checked?),
    }
    vault.change_master_password(new, key.as_deref())?;
    // Better to find out now than at the next unlock. With a security key this
    // would take one more touch.
    if key.is_none() {
        Vault::unlock(&vault.to_bytes()?, new)?;
    }
    Ok(vault)
}

fn change_master_ui(
    ui: &mut egui::Ui,
    change: &mut ChangeMaster,
    options: PassphraseOptions,
    actions: &mut Vec<Action>,
) {
    if let ChangeStep::Changed(old) = &change.step {
        old_copies_ui(ui, old, actions);
        return;
    }
    let busy = matches!(change.step, ChangeStep::Running(_));
    let mut submit = false;
    let width = ui.available_width();
    ui.label(theme::strong("Current master password"));
    let first = secret_box(ui, !busy, &mut change.current, true, width, "");
    if !busy && !change.has_focus {
        first.request_focus();
        change.has_focus = true;
    }
    ui.add_space(theme::XS);
    ui.label(theme::strong("New master password"));
    if secret_box(ui, !busy, &mut change.new, true, width, "").changed() {
        change.suggested = None;
    }
    let ChangeMaster { new, confirm, suggested, .. } = change;
    suggest_ui(ui, !busy, options, suggested, new, confirm);
    ui.label(theme::strong("Type the new one again"));
    let last = secret_box(ui, !busy, &mut change.confirm, true, width, "");
    if last.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
        submit = true;
    }
    if change.suggested.is_none() {
        theme::hint(
            ui,
            format!(
                "At least {MIN_MASTER_LENGTH} characters. There's no way to recover it if you \
                 forget it."
            ),
        );
    }
    if let Some(error) = &change.error {
        theme::banner(ui, theme::Tone::Error, error);
    }
    if let ChangeStep::Running(working) = &change.step {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.add(egui::Label::new(working.message).wrap());
        });
    }
    ui.add_space(theme::S);
    ui.horizontal(|ui| {
        submit |= theme::primary(ui, !busy, "Change it").clicked();
        if theme::button(ui, "Cancel").clicked() {
            actions.push(Action::HideChangeMaster);
        }
    });
    if submit {
        actions.push(Action::ChangeMaster);
    }
}

fn old_copies_ui(ui: &mut egui::Ui, old: &OldCopies, actions: &mut Vec<Action>) {
    if old.checked {
        theme::banner(ui, theme::Tone::Success, "Your master password was changed.");
    } else {
        theme::notice(
            ui,
            theme::Tone::Warn,
            "Your master password was changed, but the file couldn't be read back to check it. \
             Keep your backups until you have unlocked it with the new one.",
            |_| {},
        );
    }
    // Up here, or it would read as being about the button above it.
    if let Some((message, is_error)) = &old.result {
        show_message(ui, message, *is_error);
    }
    if let (Some(newest), Some(oldest)) = (old.backups.first(), old.backups.last()) {
        ui.add_space(theme::S);
        let made = backup::made_between(oldest, newest);
        ui.label(format!(
            "The old one still opens {} of this file, made {made}. If someone may know the old \
             one, delete what it opens. Without that you can't go back to how the file was before \
             now.",
            count(old.backups.len(), "backup"),
        ));
        let label = format!("Delete {}", count(old.backups.len(), "backup"));
        if ui.add(theme::pill(&label).danger()).clicked() {
            actions.push(Action::DeleteOldBackups);
        }
    }
    if let (Some(newest), Some(oldest)) = (old.neither.first(), old.neither.last()) {
        ui.add_space(theme::S);
        let backups = count(old.neither.len(), "backup");
        ui.label(format!(
            "{backups} here, made {}, can't be opened with the old or the new one. They may be from \
             an earlier master password, or from another file that was here. If someone may know \
             that password, delete them. Keep them if you still need them.",
            backup::made_between(oldest, newest),
        ));
        // The same words as the button above would read as the same backups.
        let label = format!("Delete {backups} neither one opens");
        if ui.add(theme::pill(label).danger()).clicked() {
            actions.push(Action::DeleteOtherBackups);
        }
    }
    if old.elsewhere > 0 {
        ui.add_space(theme::S);
        ui.label(format!(
            "The old one also opens {} from another location. They may belong to a copy of this file that \
             you still use, so they are kept.",
            count(old.elsewhere, "backup"),
        ));
    }
    ui.add_space(theme::S);
    theme::hint(
        ui,
        "Any other copy of the file, such as a .conflict file, opens with the old one.",
    );
    if old.synced {
        theme::hint(ui, "So does the one on your sync server, until you sync.");
    }
    if old.connected {
        theme::hint(
            ui,
            "The browser extension needs a new token. Copy it under More, Browser extension.",
        );
    }
    ui.add_space(theme::S);
    if theme::button(ui, "Close").clicked() {
        actions.push(Action::HideChangeMaster);
    }
}

fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

// `original` is the login as it was when the editor opened, and the vault may
// have been loaded again since.
fn put_login(vault: &mut Vault, original: Option<&Entry>, entry: Entry) -> Result<(), VaultError> {
    if let Some(old) = original {
        let stop = match vault.find(&old.name) {
            Some(now) if now == old => None,
            Some(_) => Some(
                "This login was changed by another program. Save again to replace that version, \
                 or Cancel to keep it.",
            ),
            None => Some(
                "This login was deleted by another program. Save again to put it back, or Cancel \
                 to leave it deleted.",
            ),
        };
        if let Some(why) = stop {
            return Err(VaultError::Refused(why.into()));
        }
    }
    // Names are unique (ignoring upper/lower case). Saving a login with a name
    // that's taken would silently replace the other one.
    let same_name = original.is_some_and(|old| old.name.eq_ignore_ascii_case(&entry.name));
    if !same_name && vault.find(&entry.name).is_some() {
        let why = format!("There's already a login named \"{}\".", printable(&entry.name));
        return Err(VaultError::Refused(why));
    }
    match original {
        Some(old) => vault.replace_entry(&old.name, entry),
        None => vault.add_entry(entry),
    }
    Ok(())
}

fn with_reload(line: String, reloaded: bool) -> String {
    match reloaded {
        true => format!("{line} Also loaded changes made by another program."),
        false => line,
    }
}

fn show_message(ui: &mut egui::Ui, message: &str, is_error: bool) {
    // It may have the name of a login in it.
    let message = printable(message);
    if is_error {
        ui.colored_label(ui.visuals().error_fg_color, message);
    } else {
        ui.label(message);
    }
}

fn start_sync_worker(
    screen: &mut MainScreen,
    path: &std::path::Path,
    token: &Zeroizing<String>,
    force: Force,
    vault: &Vault,
) {
    let path = path.to_path_buf();
    let opens = vault.key_check();
    let url = screen.sync.server.clone();
    let token = token.clone();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(run_sync_once(&path, &url, &token, force, &opens));
    });
    screen.sync.status = SyncStatus::Running(receiver);
}

fn run_sync_once(
    path: &std::path::Path,
    url: &str,
    token: &str,
    force: Force,
    opens: &dyn Fn(&[u8]) -> bool,
) -> SyncReply {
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

    let store = HttpStore::new(&state.url, sync::client_token(token));

    let outcome = match sync::sync_checked(&store, path, &mut state, force, opens) {
        Ok(outcome) => outcome,
        // Another device uploaded at the same moment.
        Err(SyncError::Conflict { server_version }) => SyncOutcome::Conflict { server_version },
        Err(e) => return SyncReply::Failed(friendly_sync_error(&e)),
    };
    if let Err(e) = state.save(path) {
        return SyncReply::Failed(friendly_sync_error(&e));
    }

    sync_reply_for(outcome)
}

fn sync_reply_for(outcome: SyncOutcome) -> SyncReply {
    if let Some(text) = outcome.question() {
        return SyncReply::Question { text, keep_server: outcome.keep_server() };
    }
    let (line, relock, kept) = match outcome {
        SyncOutcome::Pushed { backed_up, .. } => {
            let kept = backed_up.map(|copy| {
                let name = copy.file_name().unwrap_or_default().to_string_lossy().into_owned();
                format!(" The server's previous copy was saved as {name}.")
            });
            ("Uploaded your vault to the server.", false, kept)
        }
        SyncOutcome::Pulled { backed_up, .. } => {
            let kept = backed_up.map(|_| " Your previous copy was backed up first.".to_string());
            ("Downloaded the server's vault.", true, kept)
        }
        _ => ("Already in sync.", false, None),
    };
    SyncReply::Done { line: format!("{line}{}", kept.unwrap_or_default()), relock }
}

fn friendly_sync_error(error: &SyncError) -> String {
    match error {
        SyncError::Network(_) => {
            "Couldn't reach the sync server. Make sure it's running and the address is right."
                .into()
        }
        SyncError::Server(m) => format!("The sync server returned an error: {m}."),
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

fn strength_tone(strength: health::Strength) -> theme::Tone {
    use health::Strength::*;
    match strength {
        VeryWeak | Weak => theme::Tone::Error,
        Fair => theme::Tone::Warn,
        Strong | VeryStrong => theme::Tone::Success,
    }
}

// Four bars and the word for them.
fn strength_meter(ui: &mut egui::Ui, strength: health::Strength) {
    use health::Strength::*;
    let p = theme::palette(ui);
    let (bars, color) = match strength {
        VeryWeak | Weak => (1, p.danger),
        Fair => (2, p.warn),
        Strong => (3, p.success),
        VeryStrong => (4, p.success),
    };
    let row = egui::vec2(ui.available_width(), 16.0);
    ui.allocate_ui_with_layout(row, egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.spacing_mut().interact_size.y = 16.0;
        ui.spacing_mut().item_spacing.x = theme::XS;
        for bar in 0..4 {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(40.0, 4.0), egui::Sense::hover());
            let fill = if bar < bars { color } else { p.border };
            ui.painter().rect_filled(rect, 2.0, fill);
        }
        ui.add_space(theme::XS);
        ui.label(egui::RichText::new(strength.label()).size(theme::SMALL).color(color));
    });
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
    match breached {
        0 => format!("No breached passwords found (checked {checked})."),
        1 => "1 of your passwords appears in known breaches. See the list below.".into(),
        n => format!("{n} of your passwords appear in known breaches. See the list below."),
    }
}

fn health_ui(ui: &mut egui::Ui, hv: &HealthView, actions: &mut Vec<Action>) {
    page_header(
        ui,
        |ui| {
            ui.label(theme::title("Password health"));
        },
        |ui| {
            if theme::button(ui, "Back").clicked() {
                actions.push(Action::HideHealth);
            }
            if theme::button(ui, "Rescan").clicked() {
                actions.push(Action::ShowHealth);
            }
        },
    );

    let summary = health::summarize(&hv.report);
    if hv.report.is_empty() {
        ui.label("No logins saved yet, so there's nothing to check.");
        return;
    }

    // Headline counts.
    ui.label(theme::section(format!("{} checked.", count(summary.total, "login"))));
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
    // A check that is still running, or that got no answer, says nothing about
    // these passwords.
    let all_clear = summary.all_clear(!matches!(hv.breach, BreachStatus::Idle));
    if !parts.is_empty() {
        ui.label(parts.join(", "));
    } else if all_clear {
        ui.colored_label(theme::palette(ui).success, "Everything looks good.");
    } else if !matches!(hv.breach, BreachStatus::Running(_)) {
        ui.label("No other problems found, but the breach check below isn't complete.");
    }

    ui.add_space(theme::S);

    // The opt-in breach check.
    let p = theme::palette(ui);
    egui::Frame::new()
        .fill(p.sidebar)
        .corner_radius(8.0)
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width().min(PAGE_WIDTH - 24.0));
            ui.label(theme::strong("Data breach check"));
            theme::hint(
                ui,
                "Looks each password up in the Have I Been Pwned database. Only the first 5 \
                 characters of a one-way hash are sent, never the password.",
            );
            match &hv.breach {
                BreachStatus::Idle => {
                    if theme::primary(ui, true, "Check for breaches").clicked() {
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
                        ui.colored_label(p.danger, line);
                    } else if *unchecked == 0 {
                        ui.colored_label(p.success, line);
                    } else if *checked > 0 {
                        ui.label(line);
                    }
                    if *unchecked > 0 {
                        ui.colored_label(
                            p.warn,
                            format!("{unchecked} couldn't be checked, so try again in a moment."),
                        );
                    }
                    if theme::button(ui, "Check again").clicked() {
                        actions.push(Action::CheckBreaches);
                    }
                }
                BreachStatus::Failed(message) => {
                    ui.colored_label(p.danger, message);
                    if theme::button(ui, "Try again").clicked() {
                        actions.push(Action::CheckBreaches);
                    }
                }
            }
        });

    ui.add_space(theme::M);

    // The logins that need attention, worst-looking first (breached, then
    // weak, then the rest), each with a plain explanation.
    let mut flagged: Vec<&health::EntryHealth> =
        hv.report.iter().filter(|r| r.has_issue()).collect();
    flagged.sort_by_key(|r| r.name.to_lowercase());

    if flagged.is_empty() {
        if all_clear {
            ui.label("Nothing needs your attention right now.");
        }
        return;
    }

    ui.label(theme::section("Needs attention"));
    egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        ui.set_max_width(ui.available_width().min(PAGE_WIDTH));
        for row in flagged {
            theme::divider(ui);
            // The tags go first, from the right, and the name gets what is left.
            let size = egui::vec2(ui.available_width(), ui.spacing().interact_size.y);
            let layout = egui::Layout::right_to_left(egui::Align::Center);
            ui.allocate_ui_with_layout(size, layout, |ui| {
                if let Some(count) = row.breached
                    && count > 0
                {
                    theme::tag(ui, theme::Tone::Error, format!("in breaches ({count}x)"));
                }
                if row.old {
                    theme::tag(ui, theme::Tone::Warn, "over a year old");
                }
                if row.reused {
                    theme::tag(ui, theme::Tone::Warn, "reused");
                }
                if row.strength.is_weak() {
                    theme::tag(ui, strength_tone(row.strength), row.strength.label());
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let name = theme::row_button(theme::strong(printable(&row.name))).truncate();
                    if ui.add(name).on_hover_text("Open this login").clicked() {
                        actions.push(Action::Select(row.name.clone()));
                    }
                });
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
    use std::time::{Duration, Instant};

    use password_manager::health::{BreachCheck, BreachChecker, BreachError, PasswordHash};
    use password_manager::{DEFAULT_IDLE_TIMEOUT, Entry, KdfParams, Session, Vault};

    use super::{
        Action, BreachStatus, ChangeStep, Copied, Feedback, Finder, Force, ImportView, Kind,
        LastCopy, Settings, SyncOutcome, SyncReply, SyncStatus, breach_result_line, browser, egui,
        run_sync_once, settings, sync, sync_reply_for,
    };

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
        match sync_reply_for(SyncOutcome::Pushed { version: 4, backed_up: None }) {
            SyncReply::Done { line, relock } => {
                assert!(line.to_lowercase().contains("uploaded"), "got: {line}");
                assert!(!relock, "a push leaves the local file as it was");
            }
            _ => panic!("a push should be a plain done line"),
        }
    }

    #[test]
    fn a_pull_asks_to_unlock_again() {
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
        let backed_up = Some(std::path::PathBuf::from("my-passwords.pmv.backup"));
        match sync_reply_for(SyncOutcome::Pulled { version: 9, backed_up }) {
            SyncReply::Done { line, .. } => {
                assert!(line.to_lowercase().contains("backed up"), "got: {line}");
            }
            _ => panic!("a pull should be a plain done line"),
        }
    }

    #[test]
    fn every_open_question_offers_only_the_choices_that_work() {
        let why = "not a vault file".to_string();
        for (outcome, both) in [
            (SyncOutcome::Conflict { server_version: 2 }, true),
            (SyncOutcome::ServerChanged { server_version: 2 }, true),
            (SyncOutcome::OlderCopy { server_version: 2 }, true),
            (SyncOutcome::UnopenedServerCopy { server_version: 2 }, true),
            (SyncOutcome::ServerEmpty, false),
            (SyncOutcome::UnusableServerCopy { server_version: 2, why }, false),
        ] {
            let SyncReply::Question { text, keep_server } = sync_reply_for(outcome) else {
                panic!("nothing was moved, so this is a question");
            };
            assert_eq!(keep_server.is_some(), both, "for: {text}");
            let mut app = open_app("question", &[]);
            app.main_screen.sync_panel = true;
            app.main_screen.sync.status = SyncStatus::Question { text: text.clone(), keep_server };
            let shown = screen_text(&mut app);
            assert_eq!(shown.contains("Keep the server's"), both, "got: {shown}");
            assert_eq!(shown.contains("Upload mine"), !both, "got: {shown}");
            assert!(shown.contains("Nothing was moved") || shown.contains("was left alone"));
        }
    }

    #[test]
    fn a_push_says_where_the_servers_copy_went() {
        let backed_up = Some(std::path::PathBuf::from("/home/me/v.pmv.conflict-17"));
        let SyncReply::Done { line, .. } =
            sync_reply_for(SyncOutcome::Pushed { version: 5, backed_up })
        else {
            panic!("a push is done");
        };
        assert!(line.contains("saved as v.pmv.conflict-17"), "got: {line}");
    }

    #[test]
    fn a_typed_token_reaches_the_server_and_outlives_a_lock() {
        let server = sync::listen("127.0.0.1:0", true, false).unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let mut app = open_app("token", &["Email"]);
        let storage = sync::ServerStorage::new(app.path().with_file_name("server"));
        std::thread::spawn(move || sync::serve(server, storage, Some("s3cret".into())));

        let refused = run_sync_once(&app.path(), &url, "", Force::Auto, &|_| true);
        assert!(
            matches!(&refused, SyncReply::Failed(why) if why.contains("access token")),
            "got: {refused:?}"
        );

        app.sync_token.push_str("s3cret");
        app.lock(None);
        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));
        app.main_screen.sync.server = url;
        app.apply(Action::SyncNow);
        for _ in 0..500 {
            app.check_sync_work();
            if !matches!(app.main_screen.sync.status, SyncStatus::Running(_)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            matches!(&app.main_screen.sync.status, SyncStatus::Done(line) if line.contains("Uploaded"))
        );

        app.main_screen.sync_panel = true;
        let folder = std::fs::read_dir(app.path().parent().unwrap()).unwrap();
        for file in folder.map(|f| f.unwrap().path()).filter(|p| p.is_file()) {
            let bytes = std::fs::read(&file).unwrap();
            assert!(!bytes.windows(6).any(|w| w == b"s3cret"), "{} has it", file.display());
        }
        assert!(!screen_text(&mut app).contains("s3cret"));
    }

    #[test]
    fn a_download_this_window_cannot_open_waits_for_an_answer() {
        fn synced(app: &mut super::App, action: Action) -> String {
            app.apply(action);
            for _ in 0..500 {
                app.check_sync_work();
                match &app.main_screen.sync.status {
                    SyncStatus::Running(_) => {}
                    SyncStatus::Question { text, .. } => return text.clone(),
                    SyncStatus::Done(line) | SyncStatus::Failed(line) => return line.clone(),
                    SyncStatus::Idle => return app.lock_screen.notice.clone().unwrap_or_default(),
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("the sync never finished");
        }
        let server = sync::listen("127.0.0.1:0", true, false).unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let mut app = open_app("sync-foreign", &["Email"]);
        let storage = sync::ServerStorage::new(app.path().with_file_name("server"));
        std::thread::spawn(move || sync::serve(server, storage, None));
        app.main_screen.sync.server = url.clone();
        assert!(synced(&mut app, Action::SyncNow).contains("Uploaded"));

        // Another device changes the master password, then something damages it.
        let ours = std::fs::read(app.path()).unwrap();
        let mut changed = on_disk(&app);
        changed.change_master_password(NEW_MASTER, None).unwrap();
        let theirs = changed.to_bytes().unwrap();
        let mut damaged = ours.clone();
        *damaged.last_mut().unwrap() ^= 1;
        let store = sync::HttpStore::new(&url, None);
        for (version, blob) in [(1, &damaged), (2, &theirs)] {
            sync::VaultStore::put(&store, version, blob).unwrap();
            let asked = synced(&mut app, Action::SyncNow);
            assert!(asked.contains("changed on another device"), "got: {asked}");
            assert!(asked.contains("damaged"), "got: {asked}");
            assert_eq!(std::fs::read(app.path()).unwrap(), ours);
        }

        let told = synced(&mut app, Action::SyncKeepServer(Force::PullUnopened));
        assert!(told.contains("Downloaded") && app.session.is_none(), "got: {told}");
        assert!(opens_with(&app, NEW_MASTER));

        // A change made with the key this window has comes in as before.
        app.session = Some(Session::new(
            Vault::open_file(&app.path(), NEW_MASTER).unwrap(),
            DEFAULT_IDLE_TIMEOUT,
        ));
        app.main_screen.sync.server = url.clone();
        changed.add_entry(Entry::new("Shop", "me", "pw"));
        let newer = changed.to_bytes().unwrap();
        sync::VaultStore::put(&store, 3, &newer).unwrap();
        assert!(synced(&mut app, Action::SyncNow).contains("Downloaded"));
        assert_eq!(std::fs::read(app.path()).unwrap(), newer);

        // A sync keeps its backups in the usual folder.
        let usual = password_manager::backup::default_dir();
        password_manager::backup::delete(&password_manager::backup::list(&app.path(), &usual))
            .unwrap();
    }

    #[test]
    fn an_unreachable_server_reads_plainly() {
        use super::{SyncError, friendly_sync_error};
        let line = friendly_sync_error(&SyncError::Network("connection refused".into()));
        assert!(line.to_lowercase().contains("reach"), "got: {line}");
        // The pop-up should not point at the command-line tool.
        assert!(!line.contains("pm-cli"), "no command-line hint in the app: {line}");
    }

    #[test]
    fn a_missing_address_is_reported_without_touching_the_network() {
        // A path with no saved sync state, and no address typed: it should ask
        // for the address and never try to connect.
        let path = std::env::temp_dir().join(format!("pm-sync-test-{}.pmv", std::process::id()));
        match run_sync_once(&path, "", "", Force::Auto, &|_| true) {
            SyncReply::Failed(line) => {
                assert!(line.to_lowercase().contains("address"), "got: {line}");
            }
            _ => panic!("with no address, syncing should ask for one"),
        }
    }

    fn work_area(width: f32, height: f32) -> super::egui::Rect {
        super::egui::Rect::from_min_size(super::egui::Pos2::ZERO, super::egui::vec2(width, height))
    }

    #[test]
    fn flyout_sits_in_the_bottom_right_above_the_taskbar() {
        use super::{egui, flyout_position};
        let work = work_area(1920.0, 1032.0);
        let window = egui::vec2(376.0, 509.0);
        let placed = egui::Rect::from_min_size(flyout_position(work, window), window);
        assert!(work.contains_rect(placed), "should not cover the taskbar: {placed:?}");
        assert!(work.max.x - placed.max.x < 12.0, "should hug the right: {placed:?}");
        assert!(work.max.y - placed.max.y < 12.0, "should hug the bottom: {placed:?}");
    }

    #[test]
    fn flyout_stays_on_a_tiny_screen() {
        use super::{egui, flyout_position};
        let pos = flyout_position(work_area(200.0, 200.0), egui::vec2(376.0, 509.0));
        assert_eq!(pos, egui::Pos2::ZERO);
    }

    #[test]
    fn the_full_app_is_never_behind_the_taskbar() {
        use super::{egui, full_placement};
        const FULL_SIZE: [f32; 2] = [900.0, 600.0];
        let frame = egui::vec2(16.0, 39.0);
        // A 1920x1080 screen at 100, 150 and 175 percent.
        for (width, height, fits) in
            [(1920.0, 1032.0, true), (1280.0, 672.0, true), (1097.0, 569.0, false)]
        {
            let work = work_area(width, height);
            let (size, position) = full_placement(work, frame, FULL_SIZE.into());
            let placed = egui::Rect::from_min_size(position, size + frame);
            assert!(work.contains_rect(placed), "{placed:?} in {work:?}");
            assert_eq!(size == egui::Vec2::from(FULL_SIZE), fits);
        }
    }

    fn temp_app(name: &str) -> super::App {
        let root = std::env::temp_dir().join(format!("pm-gui-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let mut app =
            super::App::new(egui::Context::default(), root.join("v.pmv").display().to_string());
        app.backup_dir = root.join("backups");
        app.data_dir = root.join("data");
        app
    }

    fn vault() -> Vault {
        Vault::create(MASTER, KdfParams::fast_for_tests()).unwrap()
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

    // One redraw, `secs` after the last one. Gives every text on screen and
    // where it is.
    fn frame(
        app: &mut super::App,
        secs: f64,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Rect)> {
        frame_and_copied(app, secs, events).0
    }

    // Also what egui itself put on the clipboard.
    fn frame_and_copied(
        app: &mut super::App,
        secs: f64,
        events: Vec<egui::Event>,
    ) -> (Vec<(String, egui::Rect)>, Vec<String>) {
        fn collect(shape: &egui::Shape, out: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(text) => {
                    out.push((text.galley.text().to_string(), text.visual_bounding_rect()));
                }
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, out)),
                _ => {}
            }
        }

        let ctx = app.ctx.clone();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(900.0, 600.0),
            )),
            time: Some(ctx.input(|i| i.time) + secs),
            events,
            ..Default::default()
        };
        let output = ctx.run_ui(input, |ui| {
            if app.session.is_some() {
                app.main_screen_ui(ui);
            } else {
                egui::CentralPanel::default_margins().show(ui, |ui| app.lock_screen_ui(ui));
            }
        });
        let mut texts = Vec::new();
        output.shapes.iter().for_each(|s| collect(&s.shape, &mut texts));
        let mut textures = output.textures_delta;
        textures.clear();
        let copied = output.platform_output.commands.into_iter().filter_map(|c| match c {
            egui::OutputCommand::CopyText(text) => Some(text),
            _ => None,
        });
        (texts, copied.collect())
    }

    fn screen_text(app: &mut super::App) -> String {
        frame(app, 0.0, vec![]);
        frame(app, 0.0, vec![]);
        let texts = frame(app, 0.0, vec![]);
        texts.iter().map(|(text, _)| format!("{text}\n")).collect()
    }

    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers }
    }

    fn click(at: egui::Pos2) -> [egui::Event; 3] {
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        [egui::Event::PointerMoved(at), button(true), button(false)]
    }

    fn session() -> Session {
        Session::new(vault(), DEFAULT_IDLE_TIMEOUT)
    }

    fn wait_for_unlock(app: &mut super::App) {
        for _ in 0..500 {
            app.check_background_work();
            if app.working.is_none() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the unlock never finished");
    }

    const MASTER: &str = "my test master password";

    #[test]
    fn undo_does_not_bring_the_master_password_back() {
        let mut app = temp_app("undo");
        std::fs::write(app.path(), vault().to_bytes().unwrap()).unwrap();
        frame(&mut app, 0.0, vec![]);
        frame(&mut app, 0.1, vec![egui::Event::Text(MASTER.into())]);
        // Undo points are made once the text has been still for a second.
        for _ in 0..6 {
            frame(&mut app, 0.5, vec![]);
        }
        assert_eq!(app.lock_screen.master.as_str(), MASTER, "the box has the focus");
        frame(&mut app, 0.1, vec![key(egui::Key::Enter, egui::Modifiers::NONE)]);
        wait_for_unlock(&mut app);
        assert!(app.session.is_some());
        frame(&mut app, 0.1, vec![]);

        app.lock(None);
        frame(&mut app, 1.0, vec![]);
        frame(&mut app, 0.1, vec![]);
        for undo in [egui::Key::Z, egui::Key::Z, egui::Key::Y] {
            frame(&mut app, 0.1, vec![key(undo, egui::Modifiers::COMMAND)]);
            assert_eq!(app.lock_screen.master.as_str(), "", "undo gave it back");
        }
    }

    #[test]
    fn a_shown_password_box_has_no_undo_either() {
        let mut app = temp_app("undo-editor");
        app.session = Some(session());
        let mut editor = super::Editor::new(Some(Entry::new("Bank", "", "hunter2")));
        editor.show_totp = true;
        app.main_screen.editor = Some(editor);
        let texts = frame(&mut app, 0.0, vec![]);
        // Click into the 2FA box and leave a key there.
        let hint = |t: &(String, _)| t.0.contains("otpauth://");
        let at = texts.iter().find(|t| hint(t)).expect("the 2FA box").1.center();
        for event in click(at) {
            frame(&mut app, 0.1, vec![event]);
        }
        frame(&mut app, 0.1, vec![egui::Event::Text("JBSWY3DP".into())]);
        for _ in 0..6 {
            frame(&mut app, 0.5, vec![]);
        }
        let entry = &mut app.main_screen.editor.as_mut().unwrap().entry;
        assert_eq!(entry.totp_secret, "JBSWY3DP");
        entry.totp_secret.clear();
        frame(&mut app, 0.1, vec![key(egui::Key::Z, egui::Modifiers::COMMAND)]);
        assert_eq!(app.main_screen.editor.as_ref().unwrap().entry.totp_secret, "");
    }

    #[test]
    fn locking_ends_an_unlock_that_is_still_running() {
        let mut app = temp_app("late-unlock");
        std::fs::write(app.path(), vault().to_bytes().unwrap()).unwrap();
        app.lock_screen.master.push_str(MASTER);
        app.start_unlock(&app.ctx.clone());
        assert!(app.working.is_some());

        app.lock(None);

        std::thread::sleep(std::time::Duration::from_millis(300));
        app.check_background_work();
        assert!(app.session.is_none(), "it must not open after the lock");
    }

    #[test]
    fn locking_empties_the_password_boxes() {
        let mut app = temp_app("typed");
        app.lock_screen.master.push_str(MASTER);
        app.lock_screen.confirm.push_str(MASTER);
        frame(&mut app, 0.0, vec![]);
        frame(&mut app, 0.0, vec![]);
        let remembered =
            |app: &super::App| app.ctx.data_mut(|d| d.count::<egui::text_edit::TextEditState>());
        assert!(remembered(&app) > 0);
        app.lock(None);
        assert_eq!(remembered(&app), 0);
        assert!(app.lock_screen.master.is_empty());
        assert!(app.lock_screen.confirm.is_empty());
    }

    #[test]
    fn undo_does_not_bring_back_what_another_editor_held() {
        let mut app = temp_app("undo-notes");
        app.session = Some(session());
        app.apply(Action::NewLogin);
        frame(&mut app, 0.0, vec![]);
        frame(&mut app, 0.1, vec![egui::Event::Text("a private name".into())]);
        for _ in 0..6 {
            frame(&mut app, 0.5, vec![]);
        }
        app.apply(Action::CancelEditor);
        app.apply(Action::NewLogin);
        frame(&mut app, 0.1, vec![]);
        frame(&mut app, 0.1, vec![]);
        frame(&mut app, 0.1, vec![key(egui::Key::Z, egui::Modifiers::COMMAND)]);
        assert_eq!(app.main_screen.editor.as_ref().unwrap().entry.name, "");
    }

    // Unlocked, with these logins saved on disk.
    fn open_app(name: &str, logins: &[&str]) -> super::App {
        let mut app = temp_app(name);
        let mut vault = vault();
        for login in logins {
            vault.add_entry(Entry::new(login, "me", "old password"));
        }
        vault.save_in(&app.path(), &app.backup_dir).unwrap();
        app.session = Some(Session::new(vault, DEFAULT_IDLE_TIMEOUT));
        app
    }

    fn on_disk(app: &super::App) -> Vault {
        Vault::open_file(&app.path(), MASTER).unwrap()
    }

    // What pm-cli does when it runs while the app is open.
    fn other_program(app: &super::App, edit: impl FnOnce(&mut Vault)) {
        let mut vault = on_disk(app);
        vault
            .update_in(&app.path(), &app.backup_dir, |v| {
                edit(v);
                Ok(())
            })
            .unwrap();
    }

    fn set_password(vault: &mut Vault, name: &str, password: &str) {
        let mut entry = vault.find(name).unwrap().clone();
        entry.password = password.into();
        vault.replace_entry(name, entry);
    }

    fn type_password(app: &mut super::App, name: &str, password: &str) {
        app.apply(Action::Edit(name.into()));
        app.main_screen.editor.as_mut().unwrap().entry.password = password.into();
    }

    fn password_in(vault: &Vault, name: &str) -> String {
        vault.find(name).map(|e| e.password.clone()).unwrap_or_default()
    }

    fn message(app: &super::App) -> String {
        app.main_screen.message.clone().map(|(text, _)| text).unwrap_or_default()
    }

    #[test]
    fn a_save_keeps_what_another_program_saved_meanwhile() {
        let mut app = open_app("both", &["Email", "Bank"]);
        type_password(&mut app, "Email", "new password");
        other_program(&app, |v| v.add_entry(Entry::new("Shop", "me", "pw")));

        app.apply(Action::SaveEditor);

        assert!(app.main_screen.editor.is_none());
        assert!(message(&app).contains("changes made by another program"), "{}", message(&app));
        assert_eq!(password_in(&on_disk(&app), "Email"), "new password");
        assert!(on_disk(&app).find("Shop").is_some());
        assert!(screen_text(&mut app).contains("Shop"), "the list shows it too");
    }

    #[test]
    fn a_login_changed_in_both_places_is_not_replaced_without_asking() {
        let mut app = open_app("clash", &["Email"]);
        type_password(&mut app, "Email", "mine");
        other_program(&app, |v| set_password(v, "Email", "theirs"));

        app.apply(Action::SaveEditor);
        assert_eq!(password_in(&on_disk(&app), "Email"), "theirs");
        let editor = app.main_screen.editor.as_ref().expect("the editor stays open");
        assert_eq!(editor.entry.password, "mine");
        assert!(editor.error.as_ref().unwrap().contains("Save again to replace"));

        // Cancel would leave theirs, on screen as well.
        assert_eq!(password_in(app.session.as_mut().unwrap().peek().unwrap(), "Email"), "theirs");
        app.apply(Action::SaveEditor);
        assert!(app.main_screen.editor.is_none());
        assert_eq!(password_in(&on_disk(&app), "Email"), "mine");
    }

    #[test]
    fn a_login_deleted_elsewhere_comes_back_only_after_a_second_save() {
        let mut app = open_app("gone", &["Email"]);
        type_password(&mut app, "Email", "mine");
        other_program(&app, |v| assert!(v.remove_entry("Email")));

        app.apply(Action::SaveEditor);
        assert!(on_disk(&app).find("Email").is_none());
        app.apply(Action::SaveEditor);
        assert_eq!(password_in(&on_disk(&app), "Email"), "mine");
    }

    #[test]
    fn a_login_changed_elsewhere_is_not_deleted_unseen() {
        let mut app = open_app("delete", &["Email"]);
        other_program(&app, |v| set_password(v, "Email", "theirs"));
        app.apply(Action::Delete("Email".into()));
        assert_eq!(password_in(&on_disk(&app), "Email"), "theirs");
        assert!(message(&app).contains("Didn't delete"), "{}", message(&app));
        app.apply(Action::Delete("Email".into()));
        assert!(on_disk(&app).find("Email").is_none());
    }

    #[test]
    fn a_new_login_does_not_replace_one_with_the_same_name() {
        let mut app = open_app("taken", &["Email"]);
        other_program(&app, |v| v.add_entry(Entry::new("Bank", "me", "theirs")));
        app.apply(Action::NewLogin);
        app.main_screen.editor.as_mut().unwrap().entry.name = "bank".into();
        app.apply(Action::SaveEditor);
        assert_eq!(password_in(&on_disk(&app), "Bank"), "theirs");
        assert!(app.main_screen.editor.is_some());
    }

    #[test]
    fn a_replaced_file_is_left_alone_and_the_typed_login_can_still_be_saved() {
        let mut app = open_app("replaced", &["Email"]);
        type_password(&mut app, "Email", "mine");
        let theirs = Vault::create("someone else", KdfParams::fast_for_tests()).unwrap();
        let theirs = theirs.to_bytes().unwrap();
        std::fs::write(app.path(), &theirs).unwrap();

        app.apply(Action::SaveEditor);
        assert!(app.main_screen.editor.is_some(), "the editor stays open");
        let text = screen_text(&mut app);
        assert!(text.contains("The password file was replaced"), "got: {text}");

        app.apply(Action::SaveSeparately);
        assert_eq!(std::fs::read(app.path()).unwrap(), theirs);
        let folder = std::fs::read_dir(app.path().parent().unwrap()).unwrap();
        let copy = folder
            .map(|file| file.unwrap().path())
            .find(|path| path.to_string_lossy().contains(".conflict-"))
            .expect("a separate file");
        assert_eq!(password_in(&Vault::open_file(&copy, MASTER).unwrap(), "Email"), "mine");
        let text = screen_text(&mut app);
        assert!(text.contains("Saved as") && !text.contains("Save as separate file"));
        app.lock(None);
        assert_eq!(app.lock_screen.notice, None, "nothing was lost");
    }

    // Stops writes to the vault by putting a folder where the temporary file goes.
    fn block_saves(app: &super::App) -> std::path::PathBuf {
        let folder = app.path().with_file_name("v.pmv.tmp");
        std::fs::create_dir(&folder).unwrap();
        folder
    }

    #[test]
    fn a_failed_save_keeps_the_editor_and_a_lock_says_what_was_lost() {
        let mut app = open_app("failed", &["Email"]);
        block_saves(&app);
        type_password(&mut app, "Email", "mine");
        app.apply(Action::SaveEditor);

        assert!(app.main_screen.editor.as_ref().unwrap().error.is_some());
        let open = app.session.as_mut().unwrap().peek().unwrap();
        assert_eq!(password_in(open, "Email"), "old password", "memory matches the disk");

        app.lock(None);
        let text = screen_text(&mut app);
        assert!(text.contains("What you typed in the open login wasn't saved."), "got: {text}");
    }

    #[test]
    fn a_failed_save_is_tried_again_just_before_the_idle_lock() {
        let mut app = open_app("retry", &["Email"]);
        let blocked = block_saves(&app);
        type_password(&mut app, "Email", "mine");
        app.apply(Action::SaveEditor);
        app.retry_failed_save();
        assert!(app.main_screen.editor.is_some(), "there is plenty of time left");

        std::fs::remove_dir(blocked).unwrap();
        app.session = Some(Session::new(on_disk(&app), std::time::Duration::from_secs(2)));
        app.main_screen.editor.as_mut().unwrap().entry.password.push_str(" and more");
        app.retry_failed_save();
        assert!(app.main_screen.editor.is_some(), "nobody pressed Save on this text");

        app.main_screen.editor.as_mut().unwrap().entry.password = "mine".into();
        app.retry_failed_save();
        assert!(app.main_screen.editor.is_none());
        assert_eq!(password_in(&on_disk(&app), "Email"), "mine");
    }

    #[test]
    fn a_lock_without_changes_says_nothing_about_them() {
        let mut app = open_app("quiet", &["Email"]);
        app.apply(Action::Edit("Email".into()));
        app.lock(None);
        assert_eq!(app.lock_screen.notice, None);
    }

    #[test]
    fn editing_the_notes_does_not_make_the_password_look_new() {
        let mut app = open_app("age", &["Email"]);
        let old = app.session.as_mut().unwrap().peek().unwrap().find("Email").unwrap().updated_at;
        assert!(old > 0);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        app.apply(Action::Edit("Email".into()));
        app.main_screen.editor.as_mut().unwrap().entry.notes = "a note".into();
        app.apply(Action::SaveEditor);
        assert_eq!(on_disk(&app).find("Email").unwrap().updated_at, old);
        assert!(screen_text(&mut app).contains("Password saved"));
    }

    #[test]
    fn a_missing_backup_is_shown_until_a_save_has_one() {
        let mut app = open_app("no-backup", &["Email"]);
        // The vault was new, so there is no backups folder yet.
        std::fs::write(&app.backup_dir, "not a folder").unwrap();
        type_password(&mut app, "Email", "mine");
        app.apply(Action::SaveEditor);
        assert_eq!(password_in(&on_disk(&app), "Email"), "mine");
        assert!(screen_text(&mut app).contains("couldn't keep a backup"));

        app.lock(None);
        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));
        assert!(screen_text(&mut app).contains("couldn't keep a backup"), "a lock keeps it");

        std::fs::remove_file(&app.backup_dir).unwrap();
        type_password(&mut app, "Email", "again");
        app.apply(Action::SaveEditor);
        assert!(!screen_text(&mut app).contains("couldn't keep a backup"));
    }

    fn connect(app: &mut super::App) {
        let path = app.path();
        let session = app.session.as_mut().unwrap();
        let timer = session.idle_timer();
        let vault = session.peek().unwrap();
        let token = browser::BrowserConfig::load_or_create(&path).unwrap().token(vault);
        let records = super::App::connector_records(vault);
        // Not the usual port, which the real app may be using.
        let server = browser::ConnectorServer::start("127.0.0.1:0", token, records, timer).unwrap();
        app.connector = Some(server);
    }

    fn token(app: &super::App) -> String {
        app.connector.as_ref().unwrap().token().to_string()
    }

    #[test]
    fn resetting_the_token_replaces_it_at_once_and_for_next_time() {
        let mut app = open_app("reset", &["Email"]);
        connect(&mut app);
        let old = token(&app);
        app.main_screen.connector_panel = true;
        assert!(screen_text(&mut app).contains(&old));

        app.apply(Action::ResetConnectorToken);

        let new = token(&app);
        assert_ne!(new, old);
        let text = screen_text(&mut app);
        assert!(text.contains(&new) && !text.contains(&old), "got: {text}");
        connect(&mut app);
        assert_eq!(token(&app), new, "it stays the same after turning it off and on");
        let sidecar = std::fs::read(browser::BrowserConfig::sidecar_path(&app.path())).unwrap();
        assert!(!String::from_utf8(sidecar).unwrap().contains(&new), "it isn't written down");
    }

    #[test]
    fn extension_files_go_to_the_apps_own_folder() {
        assert_eq!(
            super::App::new(egui::Context::default(), String::new()).data_dir,
            super::location::data_dir()
        );
        let mut app = open_app("extension", &[]);
        app.main_screen.connector_panel = true;
        for (flavor, folder) in [
            (super::ExtensionFlavor::Chromium, "pm-extension-chrome"),
            (super::ExtensionFlavor::Firefox, "pm-extension-firefox"),
        ] {
            app.apply(Action::SaveExtension(flavor));
            let folder = app.data_dir.join(folder);
            assert!(folder.join("manifest.json").is_file());
            assert!(folder.join("popup.js").is_file());
            let text = screen_text(&mut app).replace('\n', "");
            assert!(text.contains(&folder.display().to_string()), "got: {text}");
        }
    }

    #[test]
    fn a_shown_password_can_only_be_copied_with_the_button() {
        let mut app = open_app("select", &["Email"]);
        app.main_screen.selected = Some("Email".into());
        app.main_screen.show_password = true;
        let copy = |app: &mut super::App, text: &str| {
            frame(app, 1.0, vec![]);
            let texts = frame(app, 1.0, vec![]);
            let at = texts.iter().rfind(|(t, _)| t == text).expect(text).1.center();
            for event in [click(at), click(at)].concat() {
                frame(app, 0.02, vec![event]);
            }
            frame_and_copied(app, 0.02, vec![egui::Event::Copy]).1
        };
        assert_eq!(copy(&mut app, "me"), ["me"], "other text can be");
        assert!(copy(&mut app, "old password").is_empty());
    }

    #[test]
    fn long_codes_and_codes_pm_cannot_make_are_shown_as_what_they_are() {
        let mut app = open_app("codes", &["Email"]);
        let mut entry = Entry::new("Email", "me", "pw");
        entry.totp_secret = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8".into();
        other_program(&app, |v| v.replace_entry("Email", entry.clone()));
        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));
        app.main_screen.selected = Some("Email".into());
        let text = screen_text(&mut app);
        let halves = |line: &str| line.split(' ').map(str::len).collect::<Vec<_>>() == [4, 4];
        let digits = |line: &str| line.chars().all(|c| c == ' ' || c.is_ascii_digit());
        assert!(text.lines().any(|line| digits(line) && halves(line)), "got: {text}");

        entry.totp_secret = "steam://JBSWY3DPEHPK3PXP".into();
        other_program(&app, |v| v.replace_entry("Email", entry.clone()));
        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));
        assert!(screen_text(&mut app).contains("Steam codes have their own format"));
    }

    // Uses the real clipboard, so it is not part of a normal run:
    // cargo test --bin pm -- --ignored
    #[test]
    #[ignore = "uses the real clipboard"]
    fn every_copied_secret_gets_a_timer_and_is_gone_after_a_lock() {
        fn clipboard() -> String {
            arboard::Clipboard::new().and_then(|mut c| c.get_text()).unwrap_or_default()
        }
        // The window keeps the clipboard open for as long as it runs. Without this a
        // virtual display also restarts between two copies, when nobody is connected.
        let mut window = arboard::Clipboard::new().unwrap();
        let mut app = open_app("clipboard", &["Email"]);
        let mut entry = Entry::new("Email", "me", "hunter2");
        entry.totp_secret = "JBSWY3DPEHPK3PXP".into();
        other_program(&app, |v| v.replace_entry("Email", entry));
        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));
        connect(&mut app);

        for (action, about) in [
            (Action::CopyPassword("Email".into()), 20),
            (Action::CopyTotp("Email".into()), 30),
            (Action::CopyConnectorToken, 60),
        ] {
            app.apply(action);
            let left = app.copied.as_ref().expect("a timer").time_left().as_secs();
            assert!((about - 2..=about).contains(&left), "{left} s for {about}");
            let shown = app.feedback().expect("its button says so").seconds.unwrap();
            assert!((left..=left + 1).contains(&shown), "{shown} s for {left}");
            // Losing the clipboard is noticed a moment later, on another thread.
            std::thread::sleep(Duration::from_millis(50));
            match about {
                20 => assert_eq!(clipboard(), "hunter2"),
                30 => assert_eq!(clipboard().len(), 6, "the code"),
                _ => assert_eq!(clipboard(), token(&app)),
            }
        }

        app.apply(Action::CopyUsername("Email".into()));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(clipboard(), "me");
        assert!(app.copied.is_none(), "no countdown for a name");
        assert_eq!(app.feedback().unwrap().seconds, None);

        app.apply(Action::CopyPassword("Email".into()));
        assert_eq!(clipboard(), "hunter2");
        app.lock(None);
        assert!(app.feedback().is_none(), "no button remembers it");
        for _ in 0..600 {
            app.check_clipboard();
            if app.clearing.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(app.clearing.is_none());
        assert_eq!(app.lock_screen.error, None);
        assert_eq!(clipboard(), "");

        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));
        app.apply(Action::CopyPassword("Email".into()));
        window.set_text("a shopping list").unwrap();
        app.lock(None);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(clipboard(), "a shopping list", "only the secret is cleared");
        assert_eq!(app.lock_screen.error, None);
    }

    #[test]
    fn selecting_a_shown_password_does_not_copy_it() {
        let ctx = egui::Context::default();
        super::theme::install(&ctx);
        let mut editor = super::Editor::new(Some(Entry::new("Bank", "somebody", "hunter2")));
        editor.show_password = true;
        let mut settled = Vec::new();
        let all = || Some(key(egui::Key::A, egui::Modifiers::COMMAND));
        let tab = || Some(key(egui::Key::Tab, egui::Modifiers::NONE));
        for event in [None, tab(), all(), tab(), all(), None, tab(), None] {
            let input = egui::RawInput { events: Vec::from_iter(event), ..Default::default() };
            let mut output = ctx.run_ui(input, |ui| {
                super::editor_ui(ui, &mut editor, &mut Default::default(), &mut Vec::new());
            });
            output.textures_delta.clear();
            settled.extend(output.platform_output.commands.into_iter().filter_map(|c| match c {
                egui::OutputCommand::TextSelectionSettled(text) => Some(text),
                _ => None,
            }));
        }
        assert!(settled.contains(&"somebody".to_string()), "got: {settled:?}");
        assert!(!settled.contains(&"hunter2".to_string()), "a middle click would paste it");
    }

    #[test]
    fn copying_a_username_in_the_tray_window_keeps_the_search() {
        let mut app = open_app("flyout-ctrl-u", &["Bank", "Email"]);
        flyout_frame(&mut app, vec![]);
        flyout_frame(&mut app, vec![]);
        flyout_frame(&mut app, vec![egui::Event::Text("ema".into())]);
        assert_eq!(app.main_screen.search, "ema");
        // As Windows and Linux send it. A text box goes by the first of the two.
        let ctrl = egui::Modifiers { ctrl: true, command: true, ..Default::default() };
        flyout_frame(&mut app, vec![key(egui::Key::U, ctrl)]);
        assert_eq!(app.main_screen.search, "ema");
        // Without a display the copy fails, and the message says that.
        assert!(app.main_screen.message.is_some(), "a copy was asked for");
    }

    #[test]
    fn an_error_in_the_tray_window_is_not_hidden_by_the_countdown() {
        let error = Some(("Two-factor secret problem".to_string(), true));
        let (line, failed) = super::flyout_line(Some(12), &error).unwrap();
        assert!(failed && line.contains("problem"), "got: {line}");
        let copied = Some(("Copied the 2FA code.".to_string(), false));
        assert!(super::flyout_line(Some(12), &copied).unwrap().0.contains("12 s"));
        assert_eq!(super::flyout_line(None, &copied), copied);
    }

    #[test]
    fn copy_shortcuts_do_nothing_when_something_else_is_in_front() {
        type Open = fn(&mut super::App);
        let cases: [(&str, bool, Open); 10] = [
            ("the login itself", true, |_| {}),
            ("the editor", false, |app| app.apply(Action::Edit("Email".into()))),
            ("the health check", false, |app| app.apply(Action::ShowHealth)),
            ("the delete question", false, |app| app.apply(Action::AskDelete("Email".into()))),
            ("sync", false, |app| app.apply(Action::ShowSyncPanel)),
            ("backups", false, |app| app.apply(Action::ShowRestorePanel)),
            ("the master password", false, |app| app.apply(Action::ShowChangeMaster)),
            ("the extension", false, |app| app.apply(Action::ShowConnectorPanel)),
            ("no login", false, |app| app.main_screen.selected = None),
            ("the lock screen", false, |app| app.lock(None)),
        ];
        for (what, copies, open) in cases {
            let mut app = open_app("in-front", &["Email"]);
            app.apply(Action::Select("Email".into()));
            open(&mut app);
            for pressed in [egui::Key::U, egui::Key::P] {
                app.main_screen.message = None;
                frame(&mut app, 0.1, vec![key(pressed, egui::Modifiers::COMMAND)]);
                let mut release = key(pressed, egui::Modifiers::COMMAND);
                if let egui::Event::Key { pressed, .. } = &mut release {
                    *pressed = false;
                }
                assert_eq!(app.main_screen.message.is_some(), copies, "{what}");
                frame(&mut app, 0.1, vec![release]);
            }
        }
    }

    #[test]
    fn a_screen_reader_gets_no_hidden_secret() {
        let ctx = egui::Context::default();
        super::theme::install(&ctx);
        ctx.enable_accesskit();
        let mut vault = vault();
        let mut entry = Entry::new("Email", "somebody", "hunter2");
        entry.totp_secret = "JBSWY3DPEHPK3PXP".into();
        vault.add_entry(entry.clone());
        let mut editor = super::Editor::new(Some(entry.clone()));
        let mut finder = Finder::default();
        let mut told = String::new();
        for _ in 0..3 {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                super::details_ui(ui, &entry, &mut false, None, &mut Vec::new());
                super::editor_ui(ui, &mut editor, &mut Default::default(), &mut Vec::new());
                super::finder_ui(ui, &mut finder, &vault, None, &mut Vec::new());
            });
            output.textures_delta.clear();
            told += &format!("{:?}", output.platform_output.accesskit_update);
            told += &format!("{:?}", output.platform_output.events);
        }
        assert!(told.contains("somebody"), "it does read the screen");
        assert!(!told.contains("hunter2") && !told.contains("JBSWY3DP"));
    }

    #[test]
    fn a_pop_up_that_comes_later_closes_the_finder() {
        let mut app = open_app("finder-behind", &["Email"]);
        app.apply(Action::ShowFinder);
        frame(&mut app, 0.1, vec![]);
        app.main_screen.replaced = Some(super::Replaced::default());
        frame(&mut app, 0.1, vec![key(egui::Key::P, egui::Modifiers::COMMAND)]);
        assert!(app.main_screen.finder.is_none());
        assert!(app.main_screen.message.is_none() && app.copied.is_none(), "it copied");
    }

    // Answers one lookup with each of these, and takes its time.
    struct Answers(std::sync::Mutex<Vec<Option<u64>>>);

    impl BreachChecker for Answers {
        fn lookup(&self, _: &PasswordHash) -> Result<u64, BreachError> {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let answer = self.0.lock().unwrap().pop().flatten();
            answer.ok_or(BreachError::Network("offline".into()))
        }
    }

    // What the dashboard says during and after a check with these answers.
    fn breach_check(app: &mut super::App, answers: &[Option<u64>]) -> (String, String) {
        let entries: Vec<Entry> = (0..answers.len())
            .map(|i| Entry::new(&format!("Login {i}"), "me", &format!("Tr0ub4dour&3-xkcd-{i}")))
            .collect();
        let checker = Answers(std::sync::Mutex::new(answers.to_vec()));
        app.main_screen.health = Some(super::HealthView {
            report: super::health::analyze(&entries),
            breach: BreachStatus::Running(BreachCheck::start(&entries, checker)),
        });
        let during = screen_text(app);
        let running = |app: &super::App| {
            let health = app.main_screen.health.as_ref().unwrap();
            matches!(health.breach, BreachStatus::Running(_))
        };
        for _ in 0..500 {
            app.check_breach_work();
            if !running(app) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        (during, screen_text(app))
    }

    #[test]
    fn only_a_complete_breach_check_says_that_all_is_well() {
        let good = ["Everything looks good", "Nothing needs your attention"];
        let says_good = |text: &str| good.iter().any(|line| text.contains(line));
        let mut app = open_app("breaches", &["Email"]);

        let (during, after) = breach_check(&mut app, &[Some(0)]);
        assert!(during.contains("Checking..."), "got: {during}");
        assert!(!says_good(&during), "got: {during}");
        assert!(good.iter().all(|line| after.contains(line)), "got: {after}");

        let (_, after) = breach_check(&mut app, &[None]);
        assert!(after.contains("Couldn't get an answer"), "got: {after}");
        assert!(!says_good(&after), "got: {after}");

        let (_, after) = breach_check(&mut app, &[Some(0), None]);
        assert!(after.contains("checked 1") && after.contains("1 couldn't be checked"));
        assert!(!says_good(&after), "got: {after}");
    }

    // As if this file had just been chosen in the picker.
    fn choose_csv(app: &mut super::App, csv: &str) {
        let (sender, receiver) = std::sync::mpsc::channel();
        app.main_screen.import = Some(ImportView::Picking(receiver));
        assert!(screen_text(app).contains("Choose the CSV file"));
        app.check_import_work();
        assert!(matches!(app.main_screen.import, Some(ImportView::Picking(_))), "still choosing");
        let parsed = super::import::parse(csv.as_bytes());
        sender.send(Some(super::PickedCsv { file: "export.csv".into(), parsed })).ok().unwrap();
        app.check_import_work();
    }

    const CSV: &str = "name,url,username,password,note,pin\n\
                       Shop,https://shop.example,me,pw,,JBSWY3DP\n\
                       Email,https://mail.example,me,,,\n";

    #[test]
    fn an_import_names_what_is_left_out_before_it_asks() {
        let mut app = open_app("import", &["Bank"]);
        choose_csv(&mut app, CSV);
        let text = screen_text(&mut app);
        assert!(text.contains("Not imported: the column \"pin\""), "got: {text}");
        assert!(text.contains("line 3"), "got: {text}");
        assert!(text.contains("Import 1 login"), "got: {text}");

        app.apply(Action::ConfirmImport);
        assert!(on_disk(&app).find("Shop").is_some());
        let text = screen_text(&mut app);
        assert!(text.contains("Keep export.csv for now"), "got: {text}");
        assert!(!text.contains("Now delete"), "got: {text}");
    }

    #[test]
    fn a_failed_import_never_says_to_delete_the_file_and_can_be_tried_again() {
        let mut app = open_app("import-failed", &["Bank"]);
        choose_csv(&mut app, "name,url,username,password\nShop,https://shop.example,me,pw\n");
        let blocked = block_saves(&app);
        app.apply(Action::ConfirmImport);
        let text = screen_text(&mut app);
        assert!(text.contains("Nothing was imported") && text.contains("Keep export.csv"));
        assert!(!text.to_lowercase().contains("delete"), "got: {text}");
        assert!(app.session.as_mut().unwrap().peek().unwrap().find("Shop").is_none());

        assert!(text.contains("Try again"), "got: {text}");
        std::fs::remove_dir(blocked).unwrap();
        app.apply(Action::ConfirmImport);
        assert!(on_disk(&app).find("Shop").is_some());
        assert!(screen_text(&mut app).contains("Now delete export.csv"));
    }

    #[test]
    fn a_lock_drops_an_import_that_is_waiting_for_a_file() {
        let mut app = open_app("import-lock", &["Bank"]);
        let (sender, receiver) = std::sync::mpsc::channel();
        app.main_screen.import = Some(ImportView::Picking(receiver));
        app.lock(None);
        assert!(sender.send(None).is_err(), "nobody waits for the file any more");
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    #[test]
    fn without_a_file_picker_import_points_to_the_command_line() {
        let mut app = open_app("import-cli", &["Bank"]);
        app.apply(Action::Import);
        assert!(screen_text(&mut app).contains("pm-cli import FILE"));
    }

    #[test]
    fn backups_are_read_when_a_list_opens_and_not_for_every_frame() {
        let mut app = open_app("listing", &["Email"]);
        type_password(&mut app, "Email", "mine");
        app.apply(Action::SaveEditor);
        app.apply(Action::ShowRestorePanel);
        assert!(screen_text(&mut app).contains("1 login)"));
        let away = app.backup_dir.with_extension("away");
        std::fs::rename(&app.backup_dir, &away).unwrap();
        assert!(screen_text(&mut app).contains("1 login)"), "still the same list");

        app.lock(None);
        assert!(!screen_text(&mut app).contains("Restore from backup"), "a lock drops it");
        std::fs::rename(&away, &app.backup_dir).unwrap();
        app.vault_path.push(' ');
        assert!(screen_text(&mut app).contains("Restore from backup"), "so does another path");
        std::fs::rename(&app.backup_dir, &away).unwrap();
        assert!(screen_text(&mut app).contains("Restore from backup"));
    }

    #[test]
    fn names_that_reorder_text_or_fake_lines_are_shown_safely() {
        let mut app = open_app("names", &[]);
        // Shown raw, this reads like the name of another site.
        let name = "Bank\u{202e}elpmaxe\nEmail";
        let mut entry = Entry::new(name, "me\u{202e}", "weak");
        entry.url = "https://a\u{202e}b.example".into();
        entry.notes = "line one\nline\u{202e} two".into();
        other_program(&app, |v| v.add_entry(entry));
        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));

        let mut shown = Vec::new();
        app.apply(Action::Select(name.into()));
        shown.push(screen_text(&mut app));
        assert!(shown[0].contains("line one\nline\u{fffd} two"), "got: {}", shown[0]);
        app.apply(Action::AskDelete(name.into()));
        shown.push(screen_text(&mut app));
        app.main_screen.confirm_delete = None;
        app.apply(Action::ShowHealth);
        shown.push(screen_text(&mut app));
        app.apply(Action::Edit(name.into()));
        app.apply(Action::SaveEditor);
        shown.push(screen_text(&mut app));
        for text in shown {
            assert!(text.contains("Bank\u{fffd}elpmaxe\u{fffd}Email"), "got: {text}");
            assert!(!text.contains('\u{202e}'), "got: {text}");
        }
    }

    #[test]
    fn dlls_are_limited_to_system32_before_anything_else() {
        let source = include_str!("gui.rs");
        let body = source.split_once("fn main() -> eframe::Result {").unwrap().1;
        assert!(body.trim_start().starts_with("location::load_dlls_from_system32_only();"));
    }

    const NEW_MASTER: &str = "a new master password";

    fn ask_for_new_master(app: &mut super::App, current: &str, new: &str, confirm: &str) {
        app.apply(Action::ShowChangeMaster);
        let form = app.main_screen.change_master.as_mut().unwrap();
        form.current.push_str(current);
        form.new.push_str(new);
        form.confirm.push_str(confirm);
        app.apply(Action::ChangeMaster);
    }

    fn wait_for_change(app: &mut super::App) {
        for _ in 0..1000 {
            app.check_change_work();
            let form = app.main_screen.change_master.as_ref().unwrap();
            if !matches!(form.step, ChangeStep::Running(_)) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the change never finished");
    }

    fn opens_with(app: &super::App, master: &str) -> bool {
        Vault::open_file(&app.path(), master).is_ok()
    }

    #[test]
    fn a_new_master_password_replaces_the_old_one_and_its_backups() {
        let mut app = open_app("master", &["Email"]);
        connect(&mut app);
        let old_token = token(&app);
        type_password(&mut app, "Email", "mine");
        app.apply(Action::SaveEditor);
        // The backup of a copy that is somewhere else.
        let copy = app.path().with_file_name("copy.pmv");
        std::fs::copy(app.path(), &copy).unwrap();
        password_manager::backup::back_up(&copy, &app.backup_dir, std::time::SystemTime::now())
            .unwrap();

        ask_for_new_master(&mut app, MASTER, NEW_MASTER, NEW_MASTER);
        assert!(screen_text(&mut app).contains("Changing it"));
        wait_for_change(&mut app);

        assert!(opens_with(&app, NEW_MASTER) && !opens_with(&app, MASTER));
        assert_ne!(token(&app), old_token, "the extension's token goes with it");
        let text = screen_text(&mut app);
        assert!(text.contains("Your master password was changed."), "got: {text}");
        assert!(text.contains("The old one still opens 2 backups"), "got: {text}");
        assert!(text.contains("1 backup from another location"), "got: {text}");

        app.apply(Action::DeleteOldBackups);
        assert!(screen_text(&mut app).contains("Deleted 2 backups."));
        let old = Vault::open_file(&copy, MASTER).unwrap();
        let left = password_manager::backup::opened_by(&old, &app.path(), &app.backup_dir);
        assert!(left.len() == 1 && left[0].elsewhere, "only the copy's backup is left");

        app.apply(Action::HideChangeMaster);
        type_password(&mut app, "Email", "after");
        app.apply(Action::SaveEditor);
        let saved = Vault::open_file(&app.path(), NEW_MASTER).unwrap();
        assert_eq!(password_in(&saved, "Email"), "after");
    }

    #[test]
    fn a_new_master_password_offers_the_backups_that_neither_one_opens() {
        let mut app = open_app("master-twice", &["Email"]);
        ask_for_new_master(&mut app, MASTER, NEW_MASTER, NEW_MASTER);
        wait_for_change(&mut app);
        assert!(!screen_text(&mut app).contains("neither one opens"));
        app.apply(Action::HideChangeMaster);

        let third = "a third master password";
        ask_for_new_master(&mut app, NEW_MASTER, third, third);
        wait_for_change(&mut app);
        let text = screen_text(&mut app);
        assert!(text.contains("The old one still opens 1 backup of"), "got: {text}");
        assert!(text.contains("Delete 1 backup neither one opens"), "got: {text}");

        app.apply(Action::DeleteOtherBackups);
        let text = screen_text(&mut app);
        assert!(text.contains("Deleted 1 backup."), "got: {text}");
        assert!(!text.contains("neither one opens"), "got: {text}");
        let left = password_manager::backup::list(&app.path(), &app.backup_dir);
        assert_eq!(left.len(), 1, "the one from the old password is a separate choice");
    }

    #[test]
    fn a_new_master_password_needs_the_current_one_and_no_typing_mistake() {
        let mut app = open_app("master-typo", &["Email"]);
        let before = std::fs::read(app.path()).unwrap();
        for (current, new, confirm, why) in [
            (MASTER, "short", "short", "at least 12"),
            (MASTER, NEW_MASTER, "a new master passwrod", "don't match"),
            (MASTER, MASTER, MASTER, "you have now"),
            ("", NEW_MASTER, NEW_MASTER, "current master password first"),
        ] {
            ask_for_new_master(&mut app, current, new, confirm);
            let form = app.main_screen.change_master.as_ref().unwrap();
            assert!(matches!(form.step, ChangeStep::Asking));
            assert!(form.error.as_ref().unwrap().contains(why), "got: {:?}", form.error);
        }

        ask_for_new_master(&mut app, "not my password", NEW_MASTER, NEW_MASTER);
        wait_for_change(&mut app);
        let text = screen_text(&mut app);
        assert!(text.contains("isn't your current master password"), "got: {text}");
        assert_eq!(std::fs::read(app.path()).unwrap(), before);
    }

    #[test]
    fn a_new_master_password_that_was_not_saved_is_not_used_later() {
        let mut app = open_app("master-failed", &["Email"]);
        let blocked = block_saves(&app);
        ask_for_new_master(&mut app, MASTER, NEW_MASTER, NEW_MASTER);
        wait_for_change(&mut app);
        assert!(screen_text(&mut app).contains("Your master password wasn't changed."));

        std::fs::remove_dir(blocked).unwrap();
        type_password(&mut app, "Email", "mine");
        app.apply(Action::SaveEditor);
        assert_eq!(password_in(&on_disk(&app), "Email"), "mine");
    }

    #[test]
    fn a_new_master_password_keeps_what_another_program_saved() {
        let mut app = open_app("master-both", &["Email"]);
        other_program(&app, |v| v.add_entry(Entry::new("Shop", "me", "pw")));
        ask_for_new_master(&mut app, MASTER, NEW_MASTER, NEW_MASTER);
        wait_for_change(&mut app);
        assert!(Vault::open_file(&app.path(), NEW_MASTER).unwrap().find("Shop").is_some());
    }

    #[test]
    fn a_lock_stops_a_new_master_password_that_is_not_saved_yet() {
        let mut app = open_app("master-lock", &["Email"]);
        ask_for_new_master(&mut app, MASTER, NEW_MASTER, NEW_MASTER);
        app.lock(None);
        std::thread::sleep(std::time::Duration::from_millis(300));
        app.check_change_work();
        assert!(opens_with(&app, MASTER));
    }

    #[test]
    fn a_click_elsewhere_does_not_throw_away_a_typed_login() {
        let mut app = open_app("leave", &["Email", "Bank"]);
        type_password(&mut app, "Email", "mine");
        for action in [
            Action::Select("Bank".into()),
            Action::Edit("Bank".into()),
            Action::NewLogin,
            Action::ShowHealth,
        ] {
            app.apply(action);
            let editor = app.main_screen.editor.as_ref().expect("still open");
            assert_eq!(editor.entry.password, "mine");
        }
        assert!(screen_text(&mut app).contains("Save or cancel this login first."));
        app.apply(Action::CancelEditor);
        app.apply(Action::Select("Bank".into()));
        assert!(app.main_screen.editor.is_none());
    }

    #[test]
    fn a_download_keeps_what_was_typed_while_the_sync_ran() {
        let mut app = open_app("sync-typing", &["Email"]);
        let (sender, receiver) = std::sync::mpsc::channel();
        app.main_screen.sync.status = SyncStatus::Running(receiver);
        type_password(&mut app, "Email", "mine");
        other_program(&app, |v| v.add_entry(Entry::new("Shop", "me", "pw")));
        sender.send(SyncReply::Done { line: "Downloaded.".into(), relock: true }).unwrap();
        app.check_sync_work();

        assert_eq!(message(&app), "Downloaded.");
        assert!(screen_text(&mut app).contains("Shop"), "the download is shown");
        app.apply(Action::SaveEditor);
        assert_eq!(password_in(&on_disk(&app), "Email"), "mine");
        assert!(on_disk(&app).find("Shop").is_some());

        // One with another master password can't be shown, but nothing is lost.
        let (sender, receiver) = std::sync::mpsc::channel();
        app.main_screen.sync.status = SyncStatus::Running(receiver);
        type_password(&mut app, "Email", "mine too");
        let theirs = Vault::create("someone else", KdfParams::fast_for_tests()).unwrap();
        std::fs::write(app.path(), theirs.to_bytes().unwrap()).unwrap();
        sender.send(SyncReply::Done { line: "Downloaded.".into(), relock: true }).unwrap();
        app.check_sync_work();
        assert!(app.main_screen.editor.is_some());
        assert!(screen_text(&mut app).contains("Save as separate file"));
    }

    #[test]
    fn a_sync_that_ends_with_its_window_closed_still_says_how() {
        let mut app = open_app("sync-closed", &[]);
        let question =
            || SyncReply::Question { text: "Which one?".into(), keep_server: Some(Force::Pull) };
        for (reply, expected) in [
            (SyncReply::Failed("No answer.".into()), "No answer."),
            (question(), "Not synced yet. Open Sync and press Sync now."),
        ] {
            let (sender, receiver) = std::sync::mpsc::channel();
            app.main_screen.sync.status = SyncStatus::Running(receiver);
            sender.send(reply).unwrap();
            app.check_sync_work();
            assert_eq!(message(&app), expected);
        }
    }

    #[test]
    fn closing_the_window_asks_once_about_a_typed_login() {
        let mut app = open_app("close", &["Email"]);
        assert!(!app.typing_stops_a_close());
        app.apply(Action::Edit("Email".into()));
        assert!(!app.typing_stops_a_close(), "nothing was typed");
        type_password(&mut app, "Email", "mine");
        assert!(app.typing_stops_a_close());
        assert!(screen_text(&mut app).contains("This login isn't saved yet."));
        assert!(!app.typing_stops_a_close(), "the second time discards it");
    }

    #[test]
    fn a_2fa_secret_is_hidden_until_asked_for_and_copied_with_a_timer() {
        const SECRET: &str = "JBSWY3DPEHPK3PXP";
        let mut app = open_app("totp-hidden", &["Email"]);
        app.apply(Action::Edit("Email".into()));
        app.main_screen.editor.as_mut().unwrap().entry.totp_secret = SECRET.into();
        let text = screen_text(&mut app);
        assert!(text.contains("2FA secret looks valid.") && !text.contains(SECRET), "got: {text}");

        // The second Show is the one beside the secret.
        let texts = frame(&mut app, 0.1, vec![]);
        let at = texts.iter().rfind(|(text, _)| text == "Show").unwrap().1.center();
        for event in click(at) {
            frame(&mut app, 0.1, vec![event]);
        }
        let text = screen_text(&mut app);
        assert!(text.contains(SECRET) && !text.contains("old password"), "got: {text}");

        let texts = frame(&mut app, 0.1, vec![]);
        let at = texts.iter().find(|(text, _)| text == SECRET).unwrap().1.center();
        for event in click(at) {
            frame(&mut app, 0.1, vec![event]);
        }
        frame(&mut app, 0.1, vec![key(egui::Key::A, egui::Modifiers::COMMAND)]);
        let (_, copied) = frame_and_copied(&mut app, 0.1, vec![egui::Event::Copy]);
        assert!(copied.is_empty(), "egui would leave it on the clipboard");

        app.apply(Action::CancelEditor);
        app.apply(Action::Edit("Email".into()));
        assert!(!app.main_screen.editor.as_ref().unwrap().show_totp, "hidden again next time");
    }

    #[test]
    fn the_more_menu_works_from_the_keyboard() {
        let mut app = open_app("more", &["Bank", "Email"]);
        let press = |app: &mut super::App, pressed: egui::Key| {
            frame(app, 0.1, vec![key(pressed, egui::Modifiers::NONE)]);
            let mut release = key(pressed, egui::Modifiers::NONE);
            if let egui::Event::Key { pressed, .. } = &mut release {
                *pressed = false;
            }
            frame(app, 0.1, vec![release]);
        };
        assert!(!screen_text(&mut app).contains("Restore from backup"));
        // Search, Lock, New login and More, in the order they are drawn.
        for _ in 0..4 {
            press(&mut app, egui::Key::Tab);
        }
        press(&mut app, egui::Key::Enter);
        assert!(screen_text(&mut app).contains("Restore from backup"));

        press(&mut app, egui::Key::Escape);
        assert!(!screen_text(&mut app).contains("Restore from backup"));
        press(&mut app, egui::Key::Enter);
        assert!(screen_text(&mut app).contains("Restore from backup"), "the button kept the focus");

        let focused = |app: &super::App| app.ctx.memory(|m| m.focused());
        let first = focused(&app);
        press(&mut app, egui::Key::ArrowDown);
        assert_ne!(focused(&app), first);
        assert_eq!(app.main_screen.selected, None, "the list behind it stays put");
        for _ in 0..3 {
            press(&mut app, egui::Key::ArrowDown);
        }
        press(&mut app, egui::Key::Enter);
        let screen = &app.main_screen;
        assert!(screen.restore_panel.is_some() || screen.change_master.is_some());
        assert!(!screen_text(&mut app).contains("Browser extension"), "the menu is closed");
    }

    #[test]
    fn copying_from_a_shown_password_box_goes_through_the_timer() {
        let ctx = egui::Context::default();
        super::theme::install(&ctx);
        let mut editor = super::Editor::new(Some(Entry::new("Bank", "somebody", "hunter2")));
        editor.show_password = true;
        let mut actions = Vec::new();
        // Tab goes from the name to the username and then to the password.
        for (copied, taken) in [(vec!["somebody"], None), (vec![], Some("hunter2"))] {
            let select = key(egui::Key::A, egui::Modifiers::COMMAND);
            let tab = Some(key(egui::Key::Tab, egui::Modifiers::NONE));
            let mut seen = Vec::new();
            for event in [None, tab, Some(select), Some(egui::Event::Copy)] {
                let input = egui::RawInput { events: Vec::from_iter(event), ..Default::default() };
                let mut output = ctx.run_ui(input, |ui| {
                    super::editor_ui(ui, &mut editor, &mut Default::default(), &mut actions);
                });
                output.textures_delta.clear();
                seen.extend(output.platform_output.commands.into_iter().filter_map(|c| match c {
                    egui::OutputCommand::CopyText(text) => Some(text),
                    _ => None,
                }));
            }
            assert_eq!(seen, copied);
            let typed = actions.pop();
            assert_eq!(
                typed.map(|action| match action {
                    Action::CopyTyped(secret) => secret.to_string(),
                    _ => panic!("nothing else was pressed"),
                }),
                taken.map(str::to_string)
            );
        }
    }

    #[test]
    fn long_values_leave_every_button_inside_the_window() {
        let mut app = open_app("long", &[]);
        let mut entry = Entry::new("Shop", &"me".repeat(60), &"W".repeat(64));
        entry.url = format!("https://shop.example/{}", "path/".repeat(60));
        entry.notes = "a long note ".repeat(20);
        other_program(&app, |v| v.add_entry(entry));
        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));
        app.apply(Action::Select("Shop".into()));
        app.main_screen.show_password = true;
        frame(&mut app, 0.1, vec![]);
        frame(&mut app, 0.1, vec![]);
        let texts = frame(&mut app, 0.1, vec![]);
        for button in ["Copy", "Hide", "Edit"] {
            let at = texts.iter().find(|(text, _)| text == button).expect(button).1;
            assert!(at.right() < 860.0, "{button} is at {at:?}");
        }
    }

    #[test]
    fn the_flyout_shows_its_message_below_a_long_list() {
        let names: Vec<String> = (0..40).map(|i| format!("Login {i}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut app = open_app("flyout", &names);
        app.main_screen.message = Some(("Copied the username.".into(), false));
        let ctx = app.ctx.clone();
        let size = egui::Vec2::from(super::FLYOUT_SIZE);
        let mut at = egui::Rect::NOTHING;
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| app.compact_ui(ui));
            for shape in &output.shapes {
                if let egui::Shape::Text(text) = &shape.shape
                    && text.galley.text() == "Copied the username."
                {
                    at = text.visual_bounding_rect();
                }
            }
            output.textures_delta.clear();
        }
        assert!(at.is_positive() && at.bottom() < size.y, "it is at {at:?}");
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
    fn restoring_an_old_master_password_says_to_change_it_again() {
        let mut app = open_app("old-password", &["Email"]);
        let restore = |app: &mut super::App| {
            let backups = password_manager::backup::list(&app.path(), &app.backup_dir);
            app.restore(&backups[0].path);
            screen_text(app).contains("change it again now")
        };
        type_password(&mut app, "Email", "mine");
        app.apply(Action::SaveEditor);
        assert!(!restore(&mut app), "same password");

        let mut vault = on_disk(&app);
        vault.change_master_password("a new master password", None).unwrap();
        vault.save_in(&app.path(), &app.backup_dir).unwrap();
        assert!(restore(&mut app));
    }

    #[test]
    fn a_password_file_in_an_old_place_can_be_opened_and_left_again() {
        let mut app = open_app("others", &["Email"]);
        app.lock(None);
        let used = app.path();
        let old = used.with_file_name("old.pmv");
        std::fs::copy(&used, &old).unwrap();
        app.moved_notice = Some("Another password file was found".into());
        app.others = vec![old.clone()];

        for wanted in [&old, &used] {
            frame(&mut app, 0.1, vec![]);
            let texts = frame(&mut app, 0.1, vec![]);
            let at = texts.iter().find(|(text, _)| text == "Open this one").unwrap().1.center();
            for event in click(at) {
                frame(&mut app, 0.1, vec![event]);
            }
            assert_eq!(app.path(), *wanted);
            assert!(!screen_text(&mut app).contains("Another password file was found"));
        }
        assert_eq!(app.others, [old]);
    }

    #[test]
    fn the_unlocked_app_lists_backups_by_date() {
        use password_manager::backup;
        let mut app = temp_app("panel");
        lose_a_backed_up_vault(&app);
        let made = backup::list(&app.path(), &app.backup_dir)[0].made;
        app.session = Some(Session::new(vault(), DEFAULT_IDLE_TIMEOUT));
        app.apply(Action::ShowRestorePanel);
        let text = screen_text(&mut app);
        assert!(text.contains(&backup::label(made)), "got: {text}");
    }

    #[test]
    fn the_unlocked_app_shows_how_many_logins_a_backup_holds() {
        use password_manager::backup;
        let mut app = temp_app("counts");
        let mut open = vault();
        open.add_entry(Entry::new("Email", "me", "pw"));
        open.add_entry(Entry::new("Bank", "me", "pw"));
        std::fs::write(app.path(), open.to_bytes().unwrap()).unwrap();
        backup::back_up(&app.path(), &app.backup_dir, std::time::SystemTime::now()).unwrap();
        app.session = Some(Session::new(open, DEFAULT_IDLE_TIMEOUT));
        app.apply(Action::ShowRestorePanel);

        let text = screen_text(&mut app);
        assert!(text.contains("2 logins"), "got: {text}");
    }

    #[test]
    fn the_app_says_where_the_vault_was_moved() {
        let mut app = temp_app("moved");
        app.moved_notice = Some("Your password file was moved to X".into());
        assert!(screen_text(&mut app).contains("moved to X"));
    }

    fn arrow(app: &mut super::App, key_pressed: egui::Key) {
        frame(app, 0.1, vec![key(key_pressed, egui::Modifiers::NONE)]);
    }

    #[test]
    fn the_arrows_move_through_the_list_and_stop_at_its_ends() {
        let mut app = open_app("arrows", &["Bank", "Email", "Shop"]);
        let selected = |app: &super::App| app.main_screen.selected.clone().unwrap_or_default();
        frame(&mut app, 0.1, vec![]);

        for name in ["Bank", "Email", "Shop", "Shop"] {
            arrow(&mut app, egui::Key::ArrowDown);
            assert_eq!(selected(&app), name);
        }
        app.main_screen.show_password = true;
        arrow(&mut app, egui::Key::ArrowUp);
        assert_eq!(selected(&app), "Email");
        assert!(!app.main_screen.show_password, "the next password starts hidden");

        // In the editor the arrows belong to its boxes.
        app.apply(Action::Edit("Email".into()));
        frame(&mut app, 0.1, vec![]);
        arrow(&mut app, egui::Key::ArrowDown);
        assert_eq!(selected(&app), "Email");
        assert!(app.main_screen.editor.is_some());

        // And nothing moves behind a pop-up.
        app.apply(Action::CancelEditor);
        app.apply(Action::AskDelete("Email".into()));
        frame(&mut app, 0.1, vec![]);
        arrow(&mut app, egui::Key::ArrowDown);
        assert_eq!(selected(&app), "Email");
    }

    #[test]
    fn a_focused_row_takes_the_focus_along_with_the_arrows() {
        let mut app = open_app("row-focus", &["Bank", "Email", "Shop"]);
        frame(&mut app, 0.1, vec![]);
        arrow(&mut app, egui::Key::ArrowDown);
        let first = app.session.as_mut().unwrap().peek().unwrap().find("Bank").unwrap().clone();
        app.ctx.memory_mut(|m| m.request_focus(super::row_id(&first)));
        for _ in 0..2 {
            frame(&mut app, 0.1, vec![]);
        }
        for name in ["Email", "Shop"] {
            arrow(&mut app, egui::Key::ArrowDown);
            frame(&mut app, 0.1, vec![]);
            assert_eq!(app.main_screen.selected.as_deref(), Some(name));
            let entry = Entry::new(name, "", "");
            assert_eq!(app.ctx.memory(|m| m.focused()), Some(super::row_id(&entry)));
        }
    }

    #[test]
    fn a_long_list_is_grouped_by_letter() {
        let names: Vec<String> = (0..12).map(|i| format!("{} site", (b'a' + i) as char)).collect();
        let mut names: Vec<&str> = names.iter().map(String::as_str).collect();
        names.push("1Password");
        names.push("~box");
        let mut app = open_app("groups", &names);
        let text = screen_text(&mut app);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines.contains(&"A") && lines.contains(&"B") && lines.contains(&"#"), "{text}");
        assert_eq!(lines.iter().filter(|line| **line == "#").count(), 1, "{text}");
    }

    #[test]
    fn the_tray_buttons_line_up_at_the_right_edge() {
        let mut app = open_app("flyout-columns", &["Bank"]);
        other_program(&app, |v| {
            let mut entry = Entry::new("Email", "morgan.keller@example.com", "pw");
            entry.totp_secret = "JBSWY3DPEHPK3PXP".into();
            v.add_entry(entry);
            v.add_entry(Entry::new("Wi-Fi", "", "pw"));
        });
        app.session = Some(Session::new(on_disk(&app), DEFAULT_IDLE_TIMEOUT));
        let mut texts = Vec::new();
        for _ in 0..3 {
            texts = flyout_frame(&mut app, vec![]);
        }
        let columns = |label: &str| -> Vec<f32> {
            texts.iter().filter(|(text, _)| text == label).map(|(_, at)| at.center().x).collect()
        };
        let (pass, user, code) = (columns("Pass"), columns("User"), columns("2FA"));
        assert_eq!((pass.len(), user.len(), code.len()), (3, 2, 1));
        assert!(pass.iter().all(|x| (x - pass[0]).abs() < 0.5), "{pass:?}");
        assert!((user[0] - user[1]).abs() < 0.5, "{user:?}");
        assert!(code[0] < user[0] && user[0] < pass[0]);
        assert!(super::FLYOUT_SIZE[0] - pass[0] < 36.0, "{pass:?}");
        let name = texts.iter().find(|(text, _)| text == "morgan.keller@example.com").unwrap().1;
        assert!(name.right() < code[0] - super::FLYOUT_BUTTON / 2.0, "{name:?}");
    }

    fn flyout_frame(app: &mut super::App, events: Vec<egui::Event>) -> Vec<(String, egui::Rect)> {
        let ctx = app.ctx.clone();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::Vec2::from(super::FLYOUT_SIZE),
            )),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.compact_ui(ui));
        output.textures_delta.clear();
        let texts = output.shapes.iter().filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text) => {
                Some((text.galley.text().to_string(), text.visual_bounding_rect()))
            }
            _ => None,
        });
        texts.collect()
    }

    fn flyout_press(app: &mut super::App, pressed: egui::Key) {
        flyout_frame(app, vec![]);
        flyout_frame(app, vec![]);
        flyout_frame(app, vec![key(pressed, egui::Modifiers::NONE)]);
        // Without this egui counts the next press as the key still held.
        let mut release = key(pressed, egui::Modifiers::NONE);
        if let egui::Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        flyout_frame(app, vec![release]);
    }

    #[test]
    fn the_tray_window_picks_nothing_until_asked() {
        let mut app = open_app("flyout-keys", &["Bank", "Email"]);
        flyout_press(&mut app, egui::Key::Enter);
        assert!(app.main_screen.message.is_none() && app.copied.is_none());

        for at in [0, 1, 1] {
            flyout_press(&mut app, egui::Key::ArrowDown);
            assert_eq!(app.main_screen.highlight, Some(at));
        }
    }

    #[test]
    #[ignore = "uses the real clipboard"]
    fn enter_in_the_tray_window_copies_the_picked_password() {
        let mut app = open_app("flyout-enter", &["Bank", "Email"]);
        flyout_press(&mut app, egui::Key::ArrowDown);
        flyout_press(&mut app, egui::Key::ArrowDown);
        flyout_press(&mut app, egui::Key::Enter);
        let (message, failed) = app.main_screen.message.clone().expect("a copy was tried");
        assert!(!failed && message.contains("Email"), "got: {message}");
        app.clear_clipboard();
    }

    fn ago(what: Copied, secs: f32) -> LastCopy {
        LastCopy { what, at: Instant::now() - Duration::from_secs_f32(secs) }
    }

    #[test]
    fn a_copy_button_counts_down_with_the_clipboard_and_no_longer() {
        let password = ago(Copied::Password("Email".into()), 3.0);
        let seconds = |left: Option<f32>| {
            let left = left.map(Duration::from_secs_f32);
            super::feedback(Some(&password), left, Instant::now()).map(|shown| shown.seconds)
        };
        assert_eq!(seconds(Some(20.0)), Some(Some(20)));
        assert_eq!(seconds(Some(16.2)), Some(Some(17)));
        assert_eq!(seconds(Some(0.1)), Some(Some(1)));
        assert_eq!(seconds(None), None, "the clipboard is clear");

        let name = |secs| {
            super::feedback(
                Some(&ago(Copied::Username("Email".into()), secs)),
                None,
                Instant::now(),
            )
            .map(|shown| shown.seconds)
        };
        assert_eq!(name(0.5), Some(None), "a username is not cleared, so nothing counts down");
        assert_eq!(name(2.5), None);
    }

    // The texts of one redraw of `content`, and what it asks for.
    fn drawn(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        mut content: impl FnMut(&mut egui::Ui, &mut Vec<Action>),
    ) -> (Vec<(String, egui::Rect)>, Vec<Action>) {
        let mut actions = Vec::new();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(860.0, 560.0),
            )),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| content(ui, &mut actions));
        output.textures_delta.clear();
        let texts = output.shapes.iter().filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text) => {
                Some((text.galley.text().to_string(), text.visual_bounding_rect()))
            }
            _ => None,
        });
        (texts.collect(), actions)
    }

    #[test]
    fn only_the_button_that_copied_says_so_and_nothing_moves() {
        let ctx = egui::Context::default();
        super::theme::install(&ctx);
        let mut entry = Entry::new("Email", "me", "hunter2");
        entry.totp_secret = "JBSWY3DPEHPK3PXP".into();
        let details = |shown: Option<Feedback>| {
            let draw = |ui: &mut egui::Ui, actions: &mut Vec<Action>| {
                super::details_ui(ui, &entry, &mut false, shown.as_ref(), actions);
            };
            drawn(&ctx, vec![], draw);
            drawn(&ctx, vec![], draw).0
        };
        let count = |texts: &[(String, egui::Rect)], what: &str| {
            texts.iter().filter(|(text, _)| text == what).count()
        };
        let show = |texts: &[(String, egui::Rect)]| {
            texts.iter().find(|(text, _)| text == "Show").unwrap().1
        };
        let before = details(None);
        assert_eq!(count(&before, "Copy"), 3);

        let what = Copied::Password("Email".into());
        let after = details(Some(Feedback { what, seconds: Some(20) }));
        assert_eq!((count(&after, "Copy"), count(&after, "Copied 20 s")), (2, 1));
        assert_eq!(show(&before), show(&after));

        let what = Copied::Password("Bank".into());
        let other = details(Some(Feedback { what, seconds: Some(20) }));
        assert_eq!(count(&other, "Copy"), 3, "another login was copied");
    }

    #[test]
    fn the_finder_opens_what_was_typed() {
        let mut app = open_app("finder", &["Bank", "Email", "Shop by email"]);
        frame(&mut app, 0.1, vec![]);
        frame(&mut app, 0.1, vec![key(egui::Key::K, egui::Modifiers::COMMAND)]);
        assert!(app.main_screen.finder.is_some());
        frame(&mut app, 0.1, vec![]);
        frame(&mut app, 0.1, vec![]);
        frame(&mut app, 0.1, vec![egui::Event::Text("EMAIL".into())]);
        assert_eq!(app.main_screen.finder.as_ref().unwrap().search, "EMAIL");
        assert_eq!(app.main_screen.search, "", "the list behind it stays as it is");
        arrow(&mut app, egui::Key::ArrowDown);
        arrow(&mut app, egui::Key::ArrowUp);
        assert_eq!(app.main_screen.selected, None, "only the finder moves");
        arrow(&mut app, egui::Key::Enter);
        assert_eq!(app.main_screen.selected.as_deref(), Some("Email"));
        assert!(app.main_screen.finder.is_none());
        assert!(app.main_screen.reveal, "the list scrolls to it");

        // Not in front of another question.
        app.apply(Action::AskDelete("Email".into()));
        frame(&mut app, 0.1, vec![key(egui::Key::K, egui::Modifiers::COMMAND)]);
        assert!(app.main_screen.finder.is_none());
    }

    #[test]
    fn names_that_start_with_the_search_come_first() {
        let mut vault = vault();
        for name in ["A gem", "Big mail", "Email", "Mail"] {
            vault.add_entry(Entry::new(name, "me@mail.example", "pw"));
        }
        let names = |search: &str| -> Vec<String> {
            super::found(&vault, search).iter().map(|e| e.name.clone()).collect()
        };
        assert_eq!(names("mail"), ["Mail", "Big mail", "A gem", "Email"]);
        assert_eq!(names(""), ["A gem", "Big mail", "Email", "Mail"]);
    }

    #[test]
    fn the_finder_shortcuts_ask_for_the_same_copies_as_the_buttons() {
        let ctx = egui::Context::default();
        super::theme::install(&ctx);
        let mut vault = vault();
        let mut entry = Entry::new("Email", "me", "hunter2");
        entry.totp_secret = "JBSWY3DPEHPK3PXP".into();
        vault.add_entry(entry);
        vault.add_entry(Entry::new("Wi-Fi", "", "pw"));
        let mut finder = Finder::default();
        let mut press = |events: Vec<egui::Event>| -> String {
            let draw = |ui: &mut egui::Ui, actions: &mut Vec<Action>| {
                super::finder_ui(ui, &mut finder, &vault, None, actions);
            };
            let mut draw = draw;
            let asked = drawn(&ctx, events.clone(), &mut draw).1;
            // Let go of the key, or egui counts the next press as one still held.
            let released = events.into_iter().filter_map(|event| match event {
                egui::Event::Key { key, physical_key, modifiers, .. } => Some(egui::Event::Key {
                    key,
                    physical_key,
                    modifiers,
                    pressed: false,
                    repeat: false,
                }),
                _ => None,
            });
            drawn(&ctx, released.collect(), &mut draw);
            let names = asked.into_iter().map(|action| match action {
                Action::CopyUsername(name) => format!("username {name}"),
                Action::CopyPassword(name) => format!("password {name}"),
                Action::CopyTotp(name) => format!("code {name}"),
                Action::HideFinder => "close".into(),
                _ => "something else".into(),
            });
            names.collect::<Vec<_>>().join(", ")
        };
        let ctrl = |pressed| key(pressed, egui::Modifiers::COMMAND);
        press(vec![]);
        assert_eq!(press(vec![ctrl(egui::Key::U)]), "username Email");
        assert_eq!(press(vec![ctrl(egui::Key::P)]), "password Email");
        assert_eq!(press(vec![ctrl(egui::Key::T)]), "code Email");
        assert_eq!(press(vec![ctrl(egui::Key::K)]), "close");

        let held = vec![ctrl(egui::Key::P), ctrl(egui::Key::P)];
        assert_eq!(press(held), "password Email", "a held key copies once");
        let alt_gr = egui::Modifiers { alt: true, ..egui::Modifiers::COMMAND };
        assert_eq!(press(vec![key(egui::Key::P, alt_gr)]), "", "that types a letter");

        press(vec![key(egui::Key::ArrowDown, egui::Modifiers::NONE)]);
        assert_eq!(press(vec![ctrl(egui::Key::P)]), "password Wi-Fi");
        assert_eq!(press(vec![ctrl(egui::Key::U)]), "", "it has no username");
        assert_eq!(press(vec![ctrl(egui::Key::T)]), "", "and no code");
        let typed = egui::Event::Text("ema".into());
        assert_eq!(
            press(vec![typed, ctrl(egui::Key::P)]),
            "password Email",
            "what was typed counts, also in the same moment"
        );
        press(vec![egui::Event::Text("nothing like it".into())]);
        assert_eq!(press(vec![ctrl(egui::Key::P)]), "");
    }

    #[test]
    fn a_lock_closes_the_finder_and_its_copies() {
        let mut app = open_app("finder-lock", &["Email"]);
        app.apply(Action::ShowFinder);
        app.main_screen.finder.as_mut().unwrap().search = "Email".into();
        app.last_copy = Some(ago(Copied::Username("Email".into()), 0.0));
        app.lock(None);
        assert!(app.main_screen.finder.is_none() && app.feedback().is_none());
        app.apply(Action::ShowFinder);
        app.apply(Action::CopyPassword("Email".into()));
        assert!(app.main_screen.finder.is_none() && app.copied.is_none());

        // The idle time ran out while the finder was open.
        let mut app = open_app("finder-idle", &["Email"]);
        app.apply(Action::ShowFinder);
        app.session = Some(Session::new(on_disk(&app), Duration::ZERO));
        app.apply(Action::CopyPassword("Email".into()));
        assert!(app.copied.is_none() && app.main_screen.message.is_none());
    }

    #[test]
    fn a_button_moves_for_a_moment_and_then_costs_nothing() {
        let ctx = egui::Context::default();
        super::theme::install(&ctx);
        let mut at = egui::Pos2::ZERO;
        let mut wait = |time: f64, events: Vec<egui::Event>| {
            let input = egui::RawInput { time: Some(time), events, ..Default::default() };
            let mut output = ctx.run_ui(input, |ui| {
                at = super::theme::button(ui, "Copy").rect.center();
            });
            output.textures_delta.clear();
            (at, output.viewport_output[&egui::ViewportId::ROOT].repaint_delay)
        };
        for step in 0..5 {
            wait(f64::from(step) * 0.016, vec![]);
        }
        let (at, still) = wait(0.1, vec![]);
        assert_eq!(still, Duration::MAX);
        let moving = wait(0.116, vec![egui::Event::PointerMoved(at)]).1;
        assert_eq!(moving, Duration::ZERO);
        let mut last = moving;
        for step in 0..40 {
            last = wait(0.132 + f64::from(step) * 0.016, vec![]).1;
        }
        assert_eq!(last, Duration::MAX, "the mouse still rests on it");
    }

    #[test]
    fn the_last_five_seconds_of_a_code_look_different() {
        let ring = |seconds| super::theme::running_out(seconds);
        assert!(!ring(30) && !ring(6) && ring(5) && ring(1));
    }

    fn press_on(app: &mut super::App, label: &str) {
        screen_text(app);
        let texts = frame(app, 0.1, vec![]);
        let at = texts.iter().rfind(|(text, _)| text == label);
        let at = at.unwrap_or_else(|| panic!("no {label} in {texts:?}")).1.center();
        for event in click(at) {
            frame(app, 0.1, vec![event]);
        }
    }

    #[test]
    fn the_generator_makes_words_or_characters_and_shows_what_they_are_worth() {
        let mut app = open_app("words", &["Email"]);
        app.apply(Action::Edit("Email".into()));
        assert!(screen_text(&mut app).contains("About 123 bits"));
        press_on(&mut app, "Generate");
        let typed =
            |app: &super::App| app.main_screen.editor.as_ref().unwrap().entry.password.clone();
        assert_eq!(typed(&app).len(), 20);

        press_on(&mut app, "Words");
        assert_eq!(app.settings.generator.kind, Kind::Words);
        press_on(&mut app, "Generate");
        assert!(typed(&app).matches('-').count() >= 5, "{}", typed(&app));
        let text = screen_text(&mut app);
        assert!(text.contains("About 77 bits") && text.contains("very strong"), "got: {text}");
    }

    #[test]
    fn a_choice_is_saved_once_it_has_settled() {
        let mut app = open_app("settings-save", &[]);
        let file = app.data_dir.join(settings::FILE_NAME);
        app.apply(Action::ShowSettings);
        press_on(&mut app, "Light");
        assert_eq!(app.ctx.theme(), egui::Theme::Light);

        let now = Instant::now();
        app.keep_settings(now, false);
        app.settings.generator.length = 21;
        app.keep_settings(now + Duration::from_millis(400), false);
        app.keep_settings(now + Duration::from_millis(800), false);
        assert!(!file.exists(), "it was still changing");
        app.keep_settings(now + Duration::from_millis(900), false);
        assert_eq!(Settings::load(&app.data_dir), app.settings);

        app.settings.generator.length = 22;
        app.keep_settings(now, true);
        assert_eq!(Settings::load(&app.data_dir).generator.length, 22, "closing doesn't wait");
    }

    #[test]
    fn settings_that_cannot_be_saved_hold_until_the_app_ends() {
        let mut app = open_app("settings-stuck", &["Email"]);
        // A file where the folder should be.
        std::fs::write(&app.data_dir, "").unwrap();
        app.settings.window = [1000, 700];
        app.keep_settings(Instant::now(), true);
        assert_eq!(app.settings.window, [1000, 700]);
        assert_eq!(app.settings, app.saved_settings, "it doesn't keep trying");
        app.apply(Action::ShowSettings);
        assert!(screen_text(&mut app).contains("Couldn't save your choices"));
    }

    #[test]
    fn only_the_size_of_the_ordinary_full_window_is_kept() {
        let sized = |width, height| egui::ViewportInfo {
            inner_rect: Some(egui::Rect::from_min_size(
                egui::pos2(-20.0, 5.0),
                egui::vec2(width, height),
            )),
            ..Default::default()
        };
        assert_eq!(super::size_to_keep(&sized(1100.4, 699.6)), Some([1100, 700]));
        assert_eq!(super::size_to_keep(&sized(super::FLYOUT_SIZE[0], super::FLYOUT_SIZE[1])), None);
        assert_eq!(super::size_to_keep(&sized(0.0, 0.0)), None);
        assert_eq!(super::size_to_keep(&egui::ViewportInfo::default()), None);
        let maximized = egui::ViewportInfo { maximized: Some(true), ..sized(1920.0, 1000.0) };
        assert_eq!(super::size_to_keep(&maximized), None);
    }

    #[test]
    fn a_size_seen_while_the_window_is_being_maximized_is_not_kept() {
        let mut watch = super::SizeWatch::default();
        let now = Instant::now();
        let after = |millis| now + Duration::from_millis(millis);
        assert_eq!(watch.chosen(Some([1920, 1000]), now, false), None);
        assert_eq!(watch.chosen(None, after(200), false), None);
        assert_eq!(watch.chosen(None, after(900), true), None);

        assert_eq!(watch.chosen(Some([1000, 700]), after(1000), false), None);
        assert_eq!(watch.chosen(Some([1100, 700]), after(1200), false), None);
        assert_eq!(watch.chosen(Some([1100, 700]), after(1500), false), Some([1100, 700]));
        assert_eq!(watch.chosen(Some([1200, 700]), after(1600), true), Some([1200, 700]));
    }

    #[test]
    fn a_size_that_did_not_fit_is_kept_until_the_window_is_resized() {
        let mut watch = super::SizeWatch { shrunk: Some([1265, 633]), ..Default::default() };
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        assert_eq!(watch.chosen(Some([1264, 633]), now, false), None);
        assert_eq!(watch.chosen(Some([1264, 633]), later, true), None);
        assert_eq!(watch.chosen(Some([1000, 633]), later, true), Some([1000, 633]));
        assert_eq!(watch.chosen(Some([1265, 633]), later, true), Some([1265, 633]));
    }

    #[test]
    fn a_suggested_master_password_has_to_be_typed_again() {
        let mut app = temp_app("suggest");
        app.settings.generator.words = 4;
        press_on(&mut app, "Suggest a passphrase");
        let phrase = app.lock_screen.master.clone();
        assert!(phrase.matches('-').count() >= 5, "never under six words: {}", *phrase);
        assert!(app.lock_screen.confirm.is_empty());
        let text = screen_text(&mut app);
        assert!(text.contains(phrase.as_str()) && text.contains("nobody can recover it"));
        assert_eq!(app.settings.generator.words, 4, "not a word about it in the settings");

        app.start_create(&app.ctx.clone());
        let error = app.lock_screen.error.clone().unwrap();
        assert!(error.contains("don't match"), "got: {error}");

        press_on(&mut app, "Another");
        assert_ne!(*app.lock_screen.master, *phrase);
        // Typing something else in the first box is no suggestion any more.
        let boxes = frame(&mut app, 0.1, vec![]);
        let label = boxes.iter().find(|(text, _)| text == "Choose a master password").unwrap().1;
        for event in click(label.left_bottom() + egui::vec2(40.0, 25.0)) {
            frame(&mut app, 0.1, vec![event]);
        }
        frame(&mut app, 0.1, vec![egui::Event::Text("x".into())]);
        assert!(app.lock_screen.suggested.is_none());

        press_on(&mut app, "Suggest a passphrase");
        app.lock_screen.confirm = app.lock_screen.master.clone();
        app.start_create(&app.ctx.clone());
        assert!(app.lock_screen.master.is_empty() && app.lock_screen.suggested.is_none());
        app.lock(None);
    }

    #[test]
    fn a_new_master_password_can_be_a_suggested_one() {
        let mut app = open_app("suggest-change", &["Email"]);
        app.apply(Action::ShowChangeMaster);
        press_on(&mut app, "Suggest a passphrase");
        let form = app.main_screen.change_master.as_mut().unwrap();
        let phrase = form.new.clone();
        assert!(form.confirm.is_empty() && phrase.len() > 20);
        form.current.push_str(MASTER);
        form.confirm.push_str(&phrase);
        app.apply(Action::ChangeMaster);
        wait_for_change(&mut app);
        assert!(opens_with(&app, &phrase));
        assert!(!screen_text(&mut app).contains(phrase.as_str()));
    }
}

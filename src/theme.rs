// How the desktop app looks: colors, type, spacing and the kinds of button.
//
// The green is the one in the icon. Everything else is a plain neutral, so that
// green always means "the thing to do here" or "the thing you picked".

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontFamily, FontId, Margin, Stroke, TextStyle, Theme,
    vec2,
};

// Spacing steps. Use these rather than new numbers.
pub const XS: f32 = 4.0;
pub const S: f32 = 8.0;
pub const M: f32 = 12.0;
pub const L: f32 = 16.0;
pub const XL: f32 = 24.0;

pub const TITLE: f32 = 22.0;
pub const SECTION: f32 = 15.0;
pub const BODY: f32 = 14.0;
pub const SMALL: f32 = 12.5;

const RADIUS: u8 = 6;

pub struct Palette {
    pub surface: Color32,
    pub sidebar: Color32,
    pub field: Color32,
    pub border: Color32,
    pub field_border: Color32,
    pub control: Color32,
    pub control_hover: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub focus: Color32,
    pub selected: Color32,
    pub selected_text: Color32,
    pub success: Color32,
    pub warn: Color32,
    pub danger: Color32,
    pub danger_fill: Color32,
    pub digit: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

const LIGHT: Palette = Palette {
    surface: rgb(0xffffff),
    sidebar: rgb(0xf2f4f3),
    field: rgb(0xffffff),
    border: rgb(0xdde2e0),
    field_border: rgb(0x7f8a85),
    control: rgb(0xecefee),
    control_hover: rgb(0xe0e5e3),
    text: rgb(0x1a1f1d),
    muted: rgb(0x56605c),
    accent: rgb(0x15803d),
    accent_hover: rgb(0x116932),
    focus: rgb(0x15803d),
    selected: rgb(0xd9eee0),
    selected_text: rgb(0x0f4d25),
    success: rgb(0x15743a),
    warn: rgb(0x8a4b00),
    danger: rgb(0xb42318),
    danger_fill: rgb(0xb42318),
    digit: rgb(0x1d5fb8),
};

const DARK: Palette = Palette {
    surface: rgb(0x1f2122),
    sidebar: rgb(0x191a1b),
    field: rgb(0x161718),
    border: rgb(0x343839),
    field_border: rgb(0x6b7371),
    control: rgb(0x2c2f30),
    control_hover: rgb(0x373b3c),
    text: rgb(0xe6e9e8),
    muted: rgb(0xa1a9a6),
    accent: rgb(0x15803d),
    accent_hover: rgb(0x116932),
    focus: rgb(0x5fd08a),
    selected: rgb(0x22402e),
    selected_text: rgb(0xbdf0ce),
    success: rgb(0x5fd08a),
    warn: rgb(0xf0b35b),
    danger: rgb(0xff8f85),
    danger_fill: rgb(0xb42318),
    digit: rgb(0x8ab8ff),
};

pub fn palette(ui: &egui::Ui) -> &'static Palette {
    if ui.visuals().dark_mode { &DARK } else { &LIGHT }
}

pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub fn title(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).font(FontId::new(TITLE, semibold()))
}

pub fn section(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).font(FontId::new(SECTION, semibold()))
}

pub fn strong(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).font(FontId::new(BODY, semibold()))
}

pub fn small(ui: &egui::Ui, text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).size(SMALL).color(palette(ui).muted)
}

// A wrapped line of secondary text.
pub fn hint(ui: &mut egui::Ui, text: impl Into<String>) {
    let text = small(ui, text);
    ui.add(egui::Label::new(text).wrap());
}

pub fn install(ctx: &egui::Context) {
    install_fonts(ctx);
    for theme in [Theme::Light, Theme::Dark] {
        let mut style = (*ctx.style_of(theme)).clone();
        apply(&mut style, if theme == Theme::Dark { &DARK } else { &LIGHT });
        ctx.set_style_of(theme, style);
    }
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let bundled: [(&str, &[u8]); 3] = [
        ("plex", include_bytes!("../assets/fonts/IBMPlexSans-Regular.ttf")),
        ("plex-semibold", include_bytes!("../assets/fonts/IBMPlexSans-SemiBold.ttf")),
        ("jetbrains-mono", include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf")),
    ];
    for (name, bytes) in bundled {
        fonts.font_data.insert(name.into(), Arc::new(FontData::from_static(bytes)));
    }
    // egui's own fonts stay behind these, for the characters they don't have.
    let fallback = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "plex".into());
    fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "jetbrains-mono".into());
    let mut bold = vec!["plex-semibold".to_string()];
    bold.extend(fallback);
    fonts.families.insert(semibold(), bold);
    ctx.set_fonts(fonts);
}

fn apply(style: &mut egui::Style, p: &Palette) {
    let body = FontFamily::Proportional;
    style.text_styles = [
        (TextStyle::Small, FontId::new(SMALL, body.clone())),
        (TextStyle::Body, FontId::new(BODY, body.clone())),
        (TextStyle::Button, FontId::new(BODY, body)),
        (TextStyle::Heading, FontId::new(TITLE, semibold())),
        (TextStyle::Monospace, FontId::new(BODY, FontFamily::Monospace)),
    ]
    .into();

    let spacing = &mut style.spacing;
    spacing.item_spacing = vec2(S, S);
    spacing.button_padding = vec2(M, 5.0);
    spacing.interact_size = vec2(40.0, 30.0);
    spacing.window_margin = Margin::same(20);
    spacing.icon_width = 18.0;
    spacing.icon_width_inner = 10.0;
    spacing.slider_width = 160.0;

    let visuals = &mut style.visuals;
    visuals.panel_fill = p.surface;
    visuals.window_fill = p.surface;
    visuals.window_stroke = Stroke::new(1.0, p.border);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.extreme_bg_color = p.field;
    visuals.text_edit_bg_color = Some(p.field);
    visuals.faint_bg_color = p.sidebar;
    visuals.weak_text_color = Some(p.muted);
    visuals.error_fg_color = p.danger;
    visuals.warn_fg_color = p.warn;
    visuals.hyperlink_color = p.success;
    visuals.selection.bg_fill = p.selected;
    visuals.selection.stroke = Stroke::new(1.5, p.selected_text);
    visuals.slider_trailing_fill = true;

    let widgets = &mut visuals.widgets;
    for (state, fill, outline) in [
        (&mut widgets.noninteractive, p.surface, Stroke::new(1.0, p.border)),
        (&mut widgets.inactive, p.control, Stroke::NONE),
        (&mut widgets.hovered, p.control_hover, Stroke::new(1.0, p.field_border)),
        // Also what a widget with the keyboard focus looks like.
        (&mut widgets.active, p.control_hover, Stroke::new(2.0, p.focus)),
        (&mut widgets.open, p.control_hover, Stroke::new(1.0, p.field_border)),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.bg_stroke = outline;
        state.fg_stroke = Stroke::new(1.0, p.text);
        state.corner_radius = CornerRadius::same(RADIUS);
        state.expansion = 0.0;
    }
    // Check boxes and slider rails need an edge to be seen on a white window.
    widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
}

// A text box with room around the text and an edge that can be seen.
pub fn input<'a>(edit: egui::TextEdit<'a>) -> egui::TextEdit<'a> {
    edit.margin(Margin::symmetric(10, 6))
}

pub fn outline(ui: &egui::Ui, response: &egui::Response) {
    if !response.has_focus() {
        let stroke = Stroke::new(1.0, palette(ui).field_border);
        ui.painter().rect_stroke(
            response.rect,
            CornerRadius::same(RADIUS),
            stroke,
            egui::StrokeKind::Inside,
        );
    }
}

fn filled(
    ui: &mut egui::Ui,
    enabled: bool,
    label: &str,
    fill: Color32,
    hover: Color32,
    min_size: egui::Vec2,
) -> egui::Response {
    let before = ui.visuals().widgets.clone();
    let widgets = &mut ui.visuals_mut().widgets;
    for (state, color) in
        [(&mut widgets.inactive, fill), (&mut widgets.hovered, hover), (&mut widgets.active, hover)]
    {
        state.weak_bg_fill = color;
        state.bg_stroke = Stroke::NONE;
    }
    let text = strong(label).color(Color32::WHITE);
    let response = ui.add_enabled(enabled, egui::Button::new(text).min_size(min_size));
    ui.visuals_mut().widgets = before;
    // A green edge would not show on green, so the focus ring sits outside.
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.expand(2.0),
            CornerRadius::same(RADIUS + 2),
            Stroke::new(1.5, palette(ui).text),
            egui::StrokeKind::Outside,
        );
    }
    response
}

// The one thing this screen is for. No more than one at a time.
pub fn primary(ui: &mut egui::Ui, enabled: bool, label: &str) -> egui::Response {
    let p = palette(ui);
    filled(ui, enabled, label, p.accent, p.accent_hover, vec2(0.0, 30.0))
}

// The same, stretched across its column.
pub fn primary_wide(ui: &mut egui::Ui, enabled: bool, label: &str) -> egui::Response {
    let p = palette(ui);
    ui.vertical_centered_justified(|ui| {
        filled(ui, enabled, label, p.accent, p.accent_hover, vec2(0.0, 38.0))
    })
    .inner
}

// Confirms something that can't be taken back.
pub fn destructive(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let p = palette(ui);
    filled(ui, true, label, p.danger_fill, rgb(0x912018), vec2(0.0, 30.0))
}

// The same, where it is offered next to what the window is really about.
pub fn destructive_choice(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let text = strong(label).color(palette(ui).danger);
    ui.add(egui::Button::new(text))
}

// Opens the way to something that can't be taken back.
pub fn danger_button(ui: &egui::Ui, label: &str) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(label.to_string()).color(palette(ui).danger))
        .frame_when_inactive(false)
}

// A button that looks like text until it is pointed at or focused.
pub fn quiet<'a>(label: impl egui::IntoAtoms<'a>) -> egui::Button<'a> {
    egui::Button::new(label).frame_when_inactive(false)
}

#[derive(Clone, Copy)]
pub enum Tone {
    Info,
    Success,
    Warn,
    Error,
}

fn tone_color(p: &Palette, tone: Tone) -> Color32 {
    match tone {
        Tone::Info => p.muted,
        Tone::Success => p.success,
        Tone::Warn => p.warn,
        Tone::Error => p.danger,
    }
}

// A message that belongs to the form or window it is in.
pub fn banner(ui: &mut egui::Ui, tone: Tone, text: impl Into<String>) {
    let p = palette(ui);
    let color = tone_color(p, tone);
    egui::Frame::new()
        .fill(color.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let text_color = if matches!(tone, Tone::Info) { p.text } else { color };
            ui.add(egui::Label::new(egui::RichText::new(text).color(text_color)).wrap());
        });
}

// A longer message that ends in a choice. The first sentence says what happened
// and gets the color, so the rest reads as ordinary text.
pub fn notice(ui: &mut egui::Ui, tone: Tone, text: &str, choices: impl FnOnce(&mut egui::Ui)) {
    let p = palette(ui);
    let color = tone_color(p, tone);
    let (first, rest) = match text.split_once(". ") {
        Some((first, rest)) => (format!("{first}."), rest),
        None => (text.to_string(), ""),
    };
    egui::Frame::new()
        .fill(color.gamma_multiply(0.07))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(RADIUS))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add(egui::Label::new(strong(first).color(color)).wrap());
            if !rest.is_empty() {
                ui.add(egui::Label::new(rest).wrap());
            }
            choices(ui);
        });
}

// A short word about a login, such as "weak".
pub fn tag(ui: &mut egui::Ui, tone: Tone, text: impl Into<String>) {
    let color = tone_color(palette(ui), tone);
    egui::Frame::new()
        .fill(color.gamma_multiply(0.12))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(SMALL).color(color));
        });
}

pub fn divider(ui: &mut egui::Ui) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(vec2(width, 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, palette(ui).border);
}

// The first letter of a login's name, to find it by in a list.
pub fn monogram(ui: &egui::Ui, rect: egui::Rect, name: &str, picked: bool) {
    let p = palette(ui);
    let (fill, text) = match picked {
        true => (p.accent, Color32::WHITE),
        false => (p.control_hover, p.text),
    };
    ui.painter().rect_filled(rect, CornerRadius::same(RADIUS), fill);
    let letter: String = name
        .chars()
        .find(|c| c.is_alphanumeric())
        .into_iter()
        .flat_map(char::to_uppercase)
        .collect();
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        letter,
        FontId::new(rect.height() * 0.5, semibold()),
        text,
    );
}

// The app's icon, the same drawing as the one in the tray.
pub fn logo(ui: &mut egui::Ui, size: f32) {
    let pixels = (size * ui.ctx().pixels_per_point()).round().max(16.0) as u32;
    let id = egui::Id::unique(("logo", pixels));
    let known: Option<egui::TextureHandle> = ui.data(|data| data.get_temp(id));
    let texture = known.unwrap_or_else(|| {
        let image = egui::ColorImage::from_rgba_unmultiplied(
            [pixels as usize; 2],
            &password_manager::logo::rgba(pixels),
        );
        let texture = ui.ctx().load_texture("logo", image, egui::TextureOptions::LINEAR);
        ui.data_mut(|data| data.insert_temp(id, texture.clone()));
        texture
    });
    ui.add(egui::Image::new(&texture).fit_to_exact_size(vec2(size, size)));
}

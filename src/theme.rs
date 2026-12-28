// How the desktop app looks: colors, type, spacing and the kinds of button.
//
// The green is the one in the icon. Everything else is a plain neutral, so that
// green always means "the thing to do here" or "the thing you picked".

use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontFamily, FontId, Margin, Pos2, Stroke, TextStyle,
    Theme, vec2,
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

const RADIUS: u8 = 8;

// Every button is a pill. One height in the app, a smaller one inside the rows of
// the tray window.
pub const PILL: f32 = 36.0;
#[cfg(any(windows, test))]
pub const SMALL_PILL: f32 = 28.0;

// How long a button takes to answer the mouse. Pop-ups fade in as fast.
const MOTION: f32 = 0.12;
// The picked choice of a group slides a little longer, because it moves further.
const SLIDE: f32 = 0.18;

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
    let motion = motion_wanted();
    for theme in [Theme::Light, Theme::Dark] {
        let mut style = (*ctx.style_of(theme)).clone();
        apply(&mut style, if theme == Theme::Dark { &DARK } else { &LIGHT });
        style.animation_time = if motion { MOTION } else { 0.0 };
        if !motion {
            style.scroll_animation = egui::style::ScrollAnimation::none();
        }
        ctx.set_style_of(theme, style);
    }
}

// "Animation effects" in the Windows settings.
#[cfg(windows)]
fn motion_wanted() -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SystemParametersInfoW(action: u32, param: u32, value: *mut i32, flags: u32) -> i32;
    }
    const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
    let mut on = 1;
    let answered = unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &mut on, 0) };
    answered == 0 || on != 0
}

#[cfg(not(windows))]
fn motion_wanted() -> bool {
    true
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
    spacing.interact_size = vec2(40.0, PILL);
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
    visuals.handle_shape = egui::style::HandleShape::Circle;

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
    edit.margin(Margin::symmetric(12, 9))
}

// The same, with room for the magnifying glass that `search_icon` draws.
pub fn search_input<'a>(edit: egui::TextEdit<'a>) -> egui::TextEdit<'a> {
    edit.margin(Margin { left: 36, ..Margin::symmetric(12, 9) })
}

pub fn search_icon(ui: &egui::Ui, response: &egui::Response) {
    let at = egui::pos2(response.rect.left() + 20.0, response.rect.center().y);
    paint_icon(ui.painter(), Icon::Search, at, 16.0, palette(ui).muted);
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

// Line icons, drawn here so there is no icon font to ship.
#[derive(Clone, Copy, PartialEq)]
pub enum Icon {
    Search,
    Lock,
    Copy,
    Show,
    Hide,
    More,
    Add,
    Check,
}

fn paint_icon(painter: &egui::Painter, icon: Icon, center: Pos2, size: f32, color: Color32) {
    // Positions go from -1 to 1 across the icon.
    let half = size / 2.0;
    let at = |x: f32, y: f32| center + vec2(x, y) * half;
    let stroke = Stroke::new(size * 0.1, color);
    let line = |points: Vec<Pos2>| {
        painter.line(points, stroke);
    };
    let frame = |left_top: Pos2, right_bottom: Pos2| {
        let rect = egui::Rect::from_min_max(left_top, right_bottom);
        painter.rect_stroke(rect, size * 0.12, stroke, egui::StrokeKind::Middle);
    };
    match icon {
        Icon::Search => {
            painter.circle_stroke(at(-0.15, -0.15), half * 0.6, stroke);
            line(vec![at(0.3, 0.3), at(0.8, 0.8)]);
        }
        Icon::Lock => {
            frame(at(-0.65, -0.1), at(0.65, 0.8));
            let mut shackle = vec![at(-0.4, -0.1)];
            shackle.extend(arc(at(0.0, -0.4), half * 0.4, 0.75, 1.25));
            shackle.push(at(0.4, -0.1));
            line(shackle);
        }
        Icon::Copy => {
            frame(at(-0.3, -0.3), at(0.8, 0.8));
            line(vec![
                at(-0.55, 0.3),
                at(-0.75, 0.3),
                at(-0.75, -0.75),
                at(0.3, -0.75),
                at(0.3, -0.55),
            ]);
        }
        Icon::Show | Icon::Hide => {
            for side in [-1.0, 1.0] {
                let lid = (-8..=8).map(|step| {
                    let x = step as f32 / 8.0;
                    at(x * 0.9, side * 0.58 * (1.0 - x * x))
                });
                line(lid.collect());
            }
            painter.circle_stroke(center, half * 0.26, stroke);
            if icon == Icon::Hide {
                line(vec![at(-0.7, 0.75), at(0.7, -0.75)]);
            }
        }
        Icon::More => line(vec![at(-0.5, -0.25), at(0.0, 0.25), at(0.5, -0.25)]),
        Icon::Add => {
            line(vec![at(-0.7, 0.0), at(0.7, 0.0)]);
            line(vec![at(0.0, -0.7), at(0.0, 0.7)]);
        }
        Icon::Check => line(vec![at(-0.65, 0.05), at(-0.2, 0.5), at(0.7, -0.5)]),
    }
}

// Part of a circle, in turns from the top, clockwise.
fn arc(center: Pos2, radius: f32, from: f32, to: f32) -> Vec<Pos2> {
    let steps = ((to - from) * 48.0).ceil().max(1.0) as usize;
    let point = |step: usize| {
        let turn = from + (to - from) * step as f32 / steps as f32;
        let (sin, cos) = (turn * std::f32::consts::TAU).sin_cos();
        center + vec2(sin, -cos) * radius
    };
    (0..=steps).map(point).collect()
}

// The last seconds of a code, when it may be too late to type it.
pub fn running_out(seconds: u64) -> bool {
    seconds <= 5
}

// How much of its time a code has left: a ring that empties, and the seconds. It
// moves once a second along with the text, so it costs no frames of its own.
pub fn countdown(ui: &mut egui::Ui, seconds: u64, period: u64) {
    let p = palette(ui);
    let (color, text) = match running_out(seconds) {
        true => (p.warn, p.warn),
        false => (p.success, p.muted),
    };
    let (rect, _) = ui.allocate_exact_size(vec2(20.0, 20.0), egui::Sense::hover());
    let radius = 8.0;
    ui.painter().circle_stroke(rect.center(), radius, Stroke::new(2.5, p.border));
    let left = (seconds as f32 / period.max(1) as f32).clamp(0.0, 1.0);
    ui.painter().line(arc(rect.center(), radius, 1.0 - left, 1.0), Stroke::new(2.5, color));
    ui.label(egui::RichText::new(format!("{seconds} s left")).size(SMALL).color(text));
}

#[derive(Clone, Copy, PartialEq)]
enum Look {
    // Filled: the one thing this screen is for.
    Primary,
    // Filled: confirms something that can't be taken back.
    Destructive,
    Soft,
    // Looks like text until it is pointed at or focused.
    Bare,
    // Has just done its job, such as a copy.
    Done,
}

pub struct Pill {
    label: String,
    look: Look,
    danger: bool,
    selected: bool,
    before: Option<Icon>,
    after: Option<Icon>,
    height: f32,
    min_width: f32,
}

pub fn pill(label: impl Into<String>) -> Pill {
    Pill {
        label: label.into(),
        look: Look::Soft,
        danger: false,
        selected: false,
        before: None,
        after: None,
        height: PILL,
        min_width: 0.0,
    }
}

impl Pill {
    fn look(mut self, look: Look) -> Pill {
        self.look = look;
        self
    }

    pub fn primary(self) -> Pill {
        self.look(Look::Primary)
    }

    pub fn bare(self) -> Pill {
        self.look(Look::Bare)
    }

    pub fn done(self) -> Pill {
        self.look(Look::Done).icon(Icon::Check)
    }

    pub fn danger(mut self) -> Pill {
        self.danger = true;
        self
    }

    pub fn selected(mut self, selected: bool) -> Pill {
        self.selected = selected;
        self
    }

    pub fn icon(mut self, icon: Icon) -> Pill {
        self.before = Some(icon);
        self
    }

    pub fn icon_after(mut self, icon: Icon) -> Pill {
        self.after = Some(icon);
        self
    }

    #[cfg(any(windows, test))]
    pub fn small(mut self) -> Pill {
        self.height = SMALL_PILL;
        self
    }

    pub fn min_width(mut self, width: f32) -> Pill {
        self.min_width = width;
        self
    }

    // The fill at rest and under the mouse, the edge, and the text.
    fn colors(&self, p: &Palette) -> (Color32, Color32, Color32, Color32) {
        let none = Color32::TRANSPARENT;
        let text = if self.danger { p.danger } else { p.text };
        match self.look {
            Look::Primary => (p.accent, p.accent_hover, none, Color32::WHITE),
            Look::Destructive => (p.danger_fill, rgb(0x912018), none, Color32::WHITE),
            // The edge shows it on a picked row, which has the same fill.
            Look::Done => (p.selected, p.selected, p.success, p.selected_text),
            Look::Bare if self.selected => (p.selected, p.selected, none, p.selected_text),
            Look::Bare => (none, p.control, none, text),
            Look::Soft => (p.control, p.control_hover, p.border, text),
        }
    }
}

impl egui::Widget for Pill {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let p = palette(ui);
        let small = self.height < PILL;
        let filled = matches!(self.look, Look::Primary | Look::Destructive);
        let family = if filled { semibold() } else { FontFamily::Proportional };
        let font = FontId::new(if small { SMALL } else { BODY }, family);
        let (rest, hovered, edge, text) = self.colors(p);

        let galley = ui.painter().layout_no_wrap(self.label.clone(), font, text);
        let (icon, gap) = if small { (11.0, 3.0) } else { (15.0, 6.0) };
        let padding = if small { 6.0 } else { 14.0 };
        let icons = [self.before, self.after].into_iter().flatten().count() as f32;
        let gaps = if self.label.is_empty() { 0.0 } else { icons * gap };
        let content = galley.size().x + icons * icon + gaps;
        let size = vec2((content + 2.0 * padding).max(self.min_width), self.height);
        let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
        response.widget_info(|| {
            let (kind, on) = (egui::Role::Button, ui.is_enabled());
            match self.selected {
                true => egui::WidgetInfo::selected(kind, on, true, &self.label),
                false => egui::WidgetInfo::labeled(kind, on, &self.label),
            }
        });
        if !ui.is_rect_visible(rect) {
            return response;
        }

        // egui asks for another frame only until these arrive.
        let ctx = ui.ctx();
        let key = response.has_focus()
            && ui.input(|i| i.key_down(egui::Key::Space) || i.key_down(egui::Key::Enter));
        let down = response.is_pointer_button_down_on() || key;
        let hover = ctx.animate_bool_responsive(response.id.with("hover"), response.hovered());
        let press = ctx.animate_bool_responsive(response.id.with("press"), down);

        let shade = if filled { Color32::BLACK } else { p.text };
        let fill = rest.lerp_to_gamma(hovered, hover).lerp_to_gamma(shade, 0.08 * press);
        let shape = rect.shrink2(vec2(2.0, 1.0) * press);
        let round = CornerRadius::same((self.height / 2.0) as u8);
        let inside = egui::StrokeKind::Inside;
        ui.painter().rect(shape, round, fill, Stroke::new(1.0, edge), inside);
        if response.has_focus() {
            // Outside the pill, because a green edge would not show on green.
            let ring = Stroke::new(1.5, if filled { p.text } else { p.focus });
            let round = CornerRadius::same((self.height / 2.0) as u8 + 2);
            let outside = egui::StrokeKind::Outside;
            ui.painter().rect_stroke(rect.expand(1.5), round, ring, outside);
        }

        let mut left = rect.center().x - content / 2.0;
        let draw = |which: Icon, left: f32| {
            let at = egui::pos2(left + icon / 2.0, rect.center().y);
            paint_icon(ui.painter(), which, at, icon, text);
        };
        if let Some(before) = self.before {
            draw(before, left);
            left += icon + gap;
        }
        let after = left + galley.size().x + gap;
        if let Some(which) = self.after {
            draw(which, after);
        }
        let top = rect.center().y - galley.size().y / 2.0;
        ui.painter().galley(egui::pos2(left, top), galley, text);
        response
    }
}

// A few choices in one pill, with a smaller pill that slides to the picked one. Each
// has a value, what it says, and what a screen reader calls it. True when it changed.
pub fn choice<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    salt: &str,
    value: &mut T,
    options: &[(T, &str, &str)],
) -> bool {
    const EDGE: f32 = 3.0;
    let p = palette(ui);
    let id = ui.scope_id().with(salt);
    let widths: Vec<f32> = options
        .iter()
        .map(|(_, label, _)| {
            let font = FontId::new(BODY, FontFamily::Proportional);
            let text = ui.painter().layout_no_wrap(label.to_string(), font, p.text);
            (text.size().x + 28.0).max(PILL)
        })
        .collect();
    let size = vec2(widths.iter().sum::<f32>() + 2.0 * EDGE, PILL);
    let (track, _) = ui.allocate_exact_size(size, egui::Sense::hover());

    let mut changed = false;
    let mut parts = Vec::new();
    let mut left = track.left() + EDGE;
    for (at, ((option, label, name), width)) in options.iter().zip(&widths).enumerate() {
        let rect = egui::Rect::from_min_size(
            egui::pos2(left, track.top() + EDGE),
            vec2(*width, PILL - 2.0 * EDGE),
        );
        left += width;
        let response = ui.interact(rect, id.with(at), egui::Sense::click());
        if response.clicked() && *value != *option {
            *value = *option;
            changed = true;
        }
        parts.push((response, *option, *label, *name));
    }
    let on = ui.is_enabled();
    for (response, option, _, name) in &parts {
        let picked = *option == *value;
        response
            .widget_info(|| egui::WidgetInfo::selected(egui::Role::RadioButton, on, picked, *name));
    }
    if !ui.is_rect_visible(track) {
        return changed;
    }

    let round = |rect: egui::Rect| CornerRadius::same((rect.height() / 2.0) as u8);
    let inside = egui::StrokeKind::Inside;
    ui.painter().rect(track, round(track), p.control, Stroke::new(1.0, p.border), inside);
    if let Some((response, ..)) = parts.iter().find(|(_, option, ..)| *option == *value) {
        // Measured from the track, so that it doesn't slide when the page moves.
        let time = if ui.style().animation_time > 0.0 { SLIDE } else { 0.0 };
        let slide = |salt, to| ui.ctx().animate_value_with_time(id.with(salt), to, time);
        let left = slide("left", response.rect.left() - track.left());
        let width = slide("width", response.rect.width());
        let press = ui.ctx().animate_bool_responsive(
            id.with("press"),
            parts.iter().any(|(response, ..)| response.is_pointer_button_down_on()),
        );
        let thumb = egui::Rect::from_min_size(
            egui::pos2(track.left() + left, response.rect.top()),
            vec2(width, response.rect.height()),
        )
        .shrink2(vec2(2.0, 1.0) * press);
        ui.painter().rect(thumb, round(thumb), p.selected, Stroke::new(1.0, p.success), inside);
    }
    for (response, option, label, _) in &parts {
        let color = match (*option == *value, response.hovered()) {
            (true, _) => p.selected_text,
            (false, true) => p.text,
            (false, false) => p.muted,
        };
        let font = FontId::new(BODY, FontFamily::Proportional);
        let center = response.rect.center();
        ui.painter().text(center, egui::Align2::CENTER_CENTER, label, font, color);
        if response.has_focus() {
            let rect = response.rect.expand(1.5);
            let ring = Stroke::new(1.5, p.focus);
            ui.painter().rect_stroke(rect, round(rect), ring, egui::StrokeKind::Outside);
        }
    }
    changed
}

pub fn button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(pill(label))
}

// The one thing this screen is for. No more than one at a time.
pub fn primary(ui: &mut egui::Ui, enabled: bool, label: &str) -> egui::Response {
    ui.add_enabled(enabled, pill(label).primary())
}

// The same, stretched across its column.
pub fn primary_wide(ui: &mut egui::Ui, enabled: bool, label: &str) -> egui::Response {
    let width = ui.available_width();
    ui.add_enabled(enabled, pill(label).primary().min_width(width))
}

// Confirms something that can't be taken back.
pub fn destructive(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(pill(label).look(Look::Destructive))
}

// A row in a menu or a list, not a pill: it looks like text until it is pointed at
// or focused.
pub fn row_button<'a>(label: impl egui::IntoAtoms<'a>) -> egui::Button<'a> {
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
    let text: String = text.into();
    let galley = ui.painter().layout_no_wrap(text.clone(), FontId::proportional(SMALL), color);
    let size = galley.size() + vec2(16.0, 6.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &text));
    ui.painter().rect_filled(rect, CornerRadius::same(6), color.gamma_multiply(0.12));
    ui.painter().galley(rect.min + vec2(8.0, 3.0), galley, color);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copied_button_can_be_seen_on_a_picked_row() {
        for p in [&LIGHT, &DARK] {
            let (fill, _, edge, _) = pill("20").done().colors(p);
            assert!(fill != p.selected || (edge != p.selected && edge.a() > 0));
        }
    }
}

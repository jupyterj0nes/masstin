//! The window without a window, for the tests: a `Viewer` on an egui
//! context of its own, its frames run by hand with the keys and clicks a
//! test gives, on a picture of 1280 x 720. Nothing opens on the screen.
//!
//! With `MASSTIN_VIEW_TEST_SHOTS=<folder>` every `Rig::shot` writes the
//! frame as a PNG there, drawn by the CPU rasteriser the window itself
//! uses without a GPU: what the tests did, to look at.

use super::*;
use egui::{Event, Key, Modifiers, PointerButton};

/// The window's own settings go to a folder of the test run, never to the
/// user's.
fn own_settings() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let dir = std::env::temp_dir().join(format!("masstin-view-tests-{}", std::process::id())).join("config");
        let _ = std::fs::create_dir_all(&dir);
        std::env::set_var("XDG_CONFIG_HOME", &dir);
        std::env::set_var("APPDATA", &dir);
    });
}

/// A folder of this test alone under the system's temporary one.
pub(super) fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("masstin-view-tests-{}", std::process::id())).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A row of a timeline in the 19 columns: day and hour of January 2026,
/// origin, destination, account, kind of event, the detail, and the tail
/// (`hunt,hunt_score,hunt_why,verdict,notes`).
pub(super) fn row(day: u32, hour: u32, src: &str, dst: &str, user: &str, event: &str, detail: &str, tail: &str) -> String {
    format!("2026-01-{:02}T{:02}:00:00Z,{},{},4624,3,{},CORP,{},,,,0x{}{},{},Security.evtx,{}", day, hour, dst, event, user, src, day, hour, crate::csv_out::q(detail), tail)
}

/// The texts a shape draws, and those of the shapes in it.
fn texts_of(shape: &egui::Shape, out: &mut Vec<String>) {
    match shape {
        // (a text cut to its room, with its «…», is not drawn whole)
        egui::Shape::Text(t) if !t.galley.elided => out.push(t.galley.job.text.clone()),
        egui::Shape::Vec(v) => v.iter().for_each(|s| texts_of(s, out)),
        _ => {}
    }
}

pub(super) struct Rig {
    pub ctx: egui::Context,
    pub v: Viewer,
    pub csv: std::path::PathBuf,
    size: egui::Vec2,
    time: f64,
    pointer: egui::Pos2,
    held: Modifiers,
    /// where each widget of the window itself (not of a dialog over it)
    /// that takes clicks was drawn at the last frame
    pub widgets: Vec<egui::Rect>,
    /// every text the last frame drew whole (wrapped or not, but not cut)
    pub texts: Vec<String>,
    render: Option<(softwin::soft::EguiSoftwareRender, std::path::PathBuf)>,
    last: Option<Vec<egui::ClippedPrimitive>>,
    shots: usize,
    name: String,
}

impl Rig {
    /// The window on a timeline of these rows (the header is put first),
    /// written as `timeline.csv` in a folder of this test.
    pub fn open(name: &str, rows: &[String]) -> Rig {
        let dir = scratch(name);
        let csv = dir.join("timeline.csv");
        let mut text = String::from(crate::csv_out::HEADER);
        text.push('\n');
        for r in rows {
            text.push_str(r);
            text.push('\n');
        }
        std::fs::write(&csv, text).unwrap();
        Rig::open_file(name, &csv)
    }

    /// The window on a timeline that is already written.
    pub fn open_file(name: &str, csv: &std::path::Path) -> Rig {
        let files = vec![csv.to_string_lossy().to_string()];
        Rig::open_with(name, csv, crate::view::Options { files, alpha: 0.05, focus: None, rows: None, events: Vec::new(), start: None, end: None, renderer: None, case: None, filters: Vec::new(), select: None })
    }

    /// The window on a timeline, opened with these options of the command line.
    pub fn open_with(name: &str, csv: &std::path::Path, opts: crate::view::Options) -> Rig {
        own_settings();
        let store = Store::load(&opts.files, 0.05).unwrap();
        let ctx = egui::Context::default();
        let v = Viewer::create(&ctx, "headless".to_string(), store, opts);
        let render = std::env::var_os("MASSTIN_VIEW_TEST_SHOTS").map(|d| (softwin::soft::EguiSoftwareRender::new(softwin::soft::ColorFieldOrder::Rgba), std::path::PathBuf::from(d)));
        let mut rig = Rig { ctx, v, csv: csv.to_path_buf(), size: egui::vec2(1280.0, 720.0), time: 0.0, pointer: egui::pos2(-10.0, -10.0), held: Modifiers::NONE, widgets: Vec::new(), texts: Vec::new(), render, last: None, shots: 0, name: name.to_string() };
        // the first frames lay the panels out
        rig.frames(3);
        rig
    }

    /// One frame with these events and modifiers held, and the frames the
    /// window asks for at once after it (a panel that measures itself on
    /// its first frame and is drawn on the next), as the loop of a real
    /// window gives them: three at most.
    pub fn frame_with(&mut self, events: Vec<Event>, modifiers: Modifiers) {
        let mut again = self.one_frame(events, modifiers);
        for _ in 0..3 {
            if !again {
                break;
            }
            again = self.one_frame(Vec::new(), modifiers);
        }
    }

    /// One frame; says whether the window asked for another right away.
    fn one_frame(&mut self, events: Vec<Event>, modifiers: Modifiers) -> bool {
        self.time += 1.0 / 30.0;
        let mut raw = egui::RawInput::default();
        raw.screen_rect = Some(egui::Rect::from_min_size(egui::Pos2::ZERO, self.size));
        raw.time = Some(self.time);
        raw.focused = true;
        // the keys held are told when they change, as a window tells them
        let mut events = events;
        if modifiers != self.held {
            self.held = modifiers;
            events.insert(0, Event::ModifiersChanged(modifiers));
        }
        raw.events = events;
        let v = &mut self.v;
        let mut out = self.ctx.run_ui(raw, |ui| v.frame(ui));
        self.texts.clear();
        for s in &out.shapes {
            texts_of(&s.shape, &mut self.texts);
        }
        // where every widget that takes clicks was drawn
        self.widgets = self.ctx.viewport(|vp| vp.this_pass.widgets.get_layer(egui::LayerId::background()).filter(|w| w.sense.senses_click()).map(|w| w.rect).collect());
        let again = out.viewport_output.get(&egui::ViewportId::ROOT).is_some_and(|v| v.repaint_delay.is_zero());
        match self.render.as_mut() {
            Some((r, _)) => {
                let prims = self.ctx.tessellate(std::mem::take(&mut out.shapes), out.pixels_per_point);
                // the textures in their order, whether a picture is kept of this frame or not
                let (w, h) = (self.size.x as usize, self.size.y as usize);
                let mut px = vec![[0u8, 0, 0, 255]; w * h];
                let mut target = softwin::soft::BufferMutRef::new(&mut px, w, h);
                r.render(&mut target, &prims, &out.textures_delta, out.pixels_per_point);
                // handed to the rasteriser: epaint checks on drop that they were
                out.textures_delta.clear();
                self.last = Some(prims);
            }
            // the frame's textures are never uploaded here: say so, epaint checks it on drop
            None => out.textures_delta.clear(),
        }
        again
    }

    /// The window made this size.
    pub fn resize(&mut self, width: f32, height: f32) {
        self.size = egui::vec2(width, height);
    }

    pub fn frame(&mut self) {
        self.frame_with(Vec::new(), Modifiers::NONE);
    }

    pub fn frames(&mut self, n: usize) {
        for _ in 0..n {
            self.frame();
        }
    }

    /// A key pressed and released, with these modifiers held; then a frame
    /// for what it caused to be drawn.
    pub fn key_with(&mut self, key: Key, modifiers: Modifiers) {
        self.frame_with(vec![Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers }], modifiers);
        self.frame_with(vec![Event::Key { key, physical_key: None, pressed: false, repeat: false, modifiers }], modifiers);
        self.frame();
    }

    pub fn key(&mut self, key: Key) {
        self.key_with(key, Modifiers::NONE);
    }

    /// Text typed into whatever has the focus.
    pub fn type_text(&mut self, text: &str) {
        self.frame_with(vec![Event::Text(text.to_string())], Modifiers::NONE);
        self.frame();
    }

    /// The pointer taken somewhere, and left there.
    pub fn hover(&mut self, at: egui::Pos2) {
        self.pointer = at;
        self.frame_with(vec![Event::PointerMoved(at)], Modifiers::NONE);
        self.frame();
    }

    /// A click of a button at a point, with these modifiers held.
    pub fn click_with(&mut self, at: egui::Pos2, button: PointerButton, modifiers: Modifiers) {
        self.pointer = at;
        self.frame_with(vec![Event::PointerMoved(at)], modifiers);
        self.frame_with(vec![Event::PointerButton { pos: at, button, pressed: true, modifiers }], modifiers);
        self.frame_with(vec![Event::PointerButton { pos: at, button, pressed: false, modifiers }], modifiers);
        self.frame();
    }

    pub fn click(&mut self, at: egui::Pos2) {
        self.click_with(at, PointerButton::Primary, Modifiers::NONE);
    }

    /// Whether the last frame drew this text, whole, somewhere.
    pub fn sees(&self, text: &str) -> bool {
        self.texts.iter().any(|t| t.contains(text))
    }

    /// Where a widget of this name was drawn at the last frame.
    pub fn rect_of(&self, id: egui::Id) -> Option<egui::Rect> {
        self.ctx.read_response(id).map(|r| r.rect)
    }

    /// Where a row of the timeline was drawn at the last frame, if it was.
    pub fn row_rect(&self, row: (u16, u32)) -> Option<egui::Rect> {
        self.rect_of(table::row_id(row))
    }

    /// A click on a row of the timeline that is in sight.
    pub fn click_row(&mut self, line: u32) {
        let r = self.row_rect((0, line)).unwrap_or_else(|| panic!("row {} is not drawn", line));
        self.click(egui::pos2(r.left() + 120.0, r.center().y));
    }

    /// The last frame as a PNG, when `MASSTIN_VIEW_TEST_SHOTS` names a
    /// folder: `<test>-<n>-<what>.png`.
    pub fn shot(&mut self, what: &str) {
        self.shots += 1;
        let Some((_, dir)) = self.render.as_ref() else { return };
        let dir = dir.clone();
        // one more frame, drawn whole
        self.frame();
        let Some(prims) = self.last.take() else { return };
        let (w, h) = (self.size.x as usize, self.size.y as usize);
        let mut px = vec![[13u8, 17, 23, 255]; w * h];
        if let Some((r, _)) = self.render.as_mut() {
            let mut target = softwin::soft::BufferMutRef::new(&mut px, w, h);
            r.render(&mut target, &prims, &egui::TexturesDelta::default(), 1.0);
        }
        let bytes: Vec<u8> = px.into_iter().flat_map(|p| [p[0], p[1], p[2], 255]).collect();
        let _ = std::fs::create_dir_all(&dir);
        if let Some(img) = image::RgbaImage::from_raw(w as u32, h as u32, bytes) {
            let path = dir.join(format!("{}-{:02}-{}.png", self.name, self.shots, what));
            let _ = img.save(&path);
        }
    }
}

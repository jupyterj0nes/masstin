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
    /// whether the window is the one in front (it is, unless a test says not)
    pub focused: bool,
    /// when the last frame asked to be drawn again: None, never by itself
    pub repaint_after: Option<std::time::Duration>,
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
        Rig::open_with(name, csv, crate::view::Options { files, alpha: 0.05, focus: None, rows: None, events: Vec::new(), start: None, end: None, renderer: None, case: None, filters: Vec::new(), select: None, motion: false })
    }

    /// The window on a timeline, opened with these options of the command line.
    pub fn open_with(name: &str, csv: &std::path::Path, opts: crate::view::Options) -> Rig {
        Rig::open_drawn_by(name, csv, opts, "headless")
    }

    /// The same, saying what draws the window (`software · …` is the CPU).
    pub fn open_drawn_by(name: &str, csv: &std::path::Path, opts: crate::view::Options, renderer: &str) -> Rig {
        own_settings();
        let store = Store::load(&opts.files, 0.05).unwrap();
        let ctx = egui::Context::default();
        let v = Viewer::create(&ctx, renderer.to_string(), store, opts);
        let render = std::env::var_os("MASSTIN_VIEW_TEST_SHOTS").map(|d| (softwin::soft::EguiSoftwareRender::new(softwin::soft::ColorFieldOrder::Rgba), std::path::PathBuf::from(d)));
        let mut rig = Rig { ctx, v, csv: csv.to_path_buf(), size: egui::vec2(1280.0, 720.0), time: 0.0, pointer: egui::pos2(-10.0, -10.0), held: Modifiers::NONE, widgets: Vec::new(), texts: Vec::new(), render, last: None, shots: 0, name: name.to_string(), focused: true, repaint_after: None };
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
        raw.focused = self.focused;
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
        let delay = out.viewport_output.get(&egui::ViewportId::ROOT).map(|v| v.repaint_delay);
        self.repaint_after = delay.filter(|d| *d < std::time::Duration::from_secs(3600));
        let again = delay.is_some_and(|d| d.is_zero());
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

/// What every window of the family holds to: one file of what is kept, a
/// window that does not draw when nothing changes, a frame that costs the
/// rows in sight.
#[cfg(test)]
mod family_tests {
    use super::*;
    use crate::view::notes::NoteTarget;

    /// Eight rows: WS01 to SRV01..SRV08, alice and bob by turns.
    fn eight() -> Vec<String> {
        (0..8u32).map(|k| row(k + 1, 10, "WS01", &format!("SRV{:02}", k + 1), if k % 2 == 0 { "alice" } else { "bob" }, "SUCCESSFUL_LOGON", "", ",,,,")).collect()
    }

    fn write_csv(dir: &std::path::Path, name: &str, rows: &[String], eol: &str) -> std::path::PathBuf {
        let csv = dir.join(name);
        let mut text = String::from(crate::csv_out::HEADER);
        text.push_str(eol);
        for r in rows {
            text.push_str(r);
            text.push_str(eol);
        }
        std::fs::write(&csv, text).unwrap();
        csv
    }

    fn listed(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    /// Open, filter, mark a row, change nothing else, close.
    fn a_session(rig: &mut Rig) {
        rig.v.show_table = true;
        rig.frames(3);
        rig.v.add_table_filter(table::RowFilter::parse_strict("+alice").unwrap());
        rig.frames(2);
        rig.click_row(2);
        rig.v.row_panel.as_mut().expect("the row's panel").pending = Some(2);
        rig.v.write_row_mark();
        rig.frames(2);
        // what every change of style, of view, of story and of notes ends in
        rig.v.persist();
        rig.v.save_story();
        rig.v.save_notes().unwrap();
        written();
    }

    /// What the window handed to the thread that writes its file is in the
    /// file (the window itself does not wait for it; closing it does).
    fn written() {
        crate::timeline_file::flush();
    }

    #[test]
    fn a_session_leaves_the_timeline_and_at_most_one_file() {
        let dir = scratch("one-file-session");
        let csv = write_csv(&dir, "WS01.masstin.csv", &eight(), "\n");
        let mut rig = Rig::open_file("one-file-session", &csv);
        a_session(&mut rig);
        assert!(std::fs::read_to_string(&csv).unwrap().contains(",confirmed,"), "the mark is a cell of the CSV");
        assert_eq!(listed(&dir), ["WS01.masstin.csv"], "a filter and a mark are nothing to keep in a file: none was made");
        // something to keep: a note on the case, a saved view, a title for the story
        rig.v.notes.add(NoteTarget::Free, "start here");
        rig.v.save_notes().unwrap();
        written();
        assert_eq!(listed(&dir), ["WS01.masstin", "WS01.masstin.csv"], "one file, and not WS01.masstin.masstin");
        rig.v.saved.push(crate::view::views::SavedView { name: "mine".into(), filter: rig.v.draft.clone(), style: rig.v.style_to_save(), places: Vec::new() });
        rig.v.persist();
        rig.v.story.title = "the intrusion".into();
        rig.v.save_story();
        rig.frames(2);
        drop(rig);
        assert_eq!(listed(&dir).len(), 2, "{:?}", listed(&dir));
        // opened again: everything is there
        let rig = Rig::open_file("one-file-session", &csv);
        assert_eq!((rig.v.notes.notes.len(), rig.v.saved.len(), rig.v.story.title.as_str()), (1, 1, "the intrusion"));
        assert!(rig.v.status.is_empty() || !rig.v.status.contains("E-VIEW-STATE"), "{}", rig.v.status);
        drop(rig);
        assert_eq!(listed(&dir).len(), 2, "opening it again wrote nothing new: {:?}", listed(&dir));
    }

    /// A case of agentc00pr under the scratch folder, with the folder a tool
    /// writes the timelines of a host in.
    fn a_case(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let case = scratch(name);
        std::fs::write(case.join("case.json"), "{\"name\": \"one\"}").unwrap();
        let host = case.join("processed").join("WS01").join("masstin");
        std::fs::create_dir_all(&host).unwrap();
        (case, host)
    }

    #[test]
    fn inside_a_case_a_session_leaves_next_to_the_timeline_exactly_the_csv() {
        let (case, host) = a_case("one-file-in-case");
        let csv = write_csv(&host, "WS01.csv", &eight(), "\n");
        let file = case.join("case.agentc00pr");
        let slot = "processed/WS01/masstin/WS01.csv";
        // what agentc00pr and another tool keep in the file of the case
        std::fs::write(&file, r#"{"agentc00pr_file": 2, "rev": 3, "agentc00pr": {"opened": 1}, "timelines": {"processed/WS01/masstin/WS01.csv": {"caarea": {"views": 3}}, "processed/SRV01/caarea/SRV01.csv": {"caarea": {"k": 1}}}}"#).unwrap();
        let before = std::fs::read_to_string(&file).unwrap();
        let mut rig = Rig::open_file("one-file-in-case", &csv);
        assert_eq!((rig.v.case.clone(), rig.v.case_slot.as_deref()), (Some(file.clone()), Some(slot)));
        a_session(&mut rig);
        assert!(std::fs::read_to_string(&csv).unwrap().contains(",confirmed,"), "the mark is a cell of the CSV");
        assert_eq!(listed(&host), ["WS01.csv"]);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before, "nothing to keep yet: the file of the case is as it was, to the byte");
        // something to keep: a note, a saved view, a title for the story, a merged host
        rig.v.notes.add(NoteTarget::Host("SRV01".into()), "pivot box");
        rig.v.save_notes().unwrap();
        rig.v.saved.push(crate::view::views::SavedView { name: "mine".into(), filter: rig.v.draft.clone(), style: rig.v.style_to_save(), places: Vec::new() });
        rig.v.persist();
        rig.v.story.title = "the intrusion".into();
        rig.v.save_story();
        rig.frames(2);
        assert!(!rig.v.status.contains("E-VIEW-STATE"), "{}", rig.v.status);
        // films and recordings still go next to the timeline when asked for, not into the case folder
        assert_eq!(rig.v.out_dir().as_deref(), Some(host.as_path()));
        drop(rig);
        assert_eq!(listed(&host), ["WS01.csv"], "next to the timeline: the timeline, and nothing else");
        assert_eq!(listed(&case), ["case.agentc00pr", "case.json", "processed"], "one file for the case, no lock file, no temporary file");
        assert_eq!(std::fs::read_to_string(case.join("case.json")).unwrap(), "{\"name\": \"one\"}", "case.json is not masstin's to write");
        let whole: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(whole["agentc00pr"]["opened"], 1);
        assert_eq!(whole["timelines"][slot]["caarea"]["views"], 3);
        assert_eq!(whole["timelines"]["processed/SRV01/caarea/SRV01.csv"]["caarea"]["k"], 1);
        let mine = &whole["timelines"][slot]["masstin"];
        assert_eq!(mine["notes"][0]["text"], "pivot box");
        assert_eq!(mine["story"]["title"], "the intrusion");
        assert_eq!(mine["views"]["views"][0]["name"], "mine");
        assert_eq!(mine["timeline"], "WS01.csv");
        let writings = whole["rev"].as_u64().unwrap() - 3;
        assert!((1..=4).contains(&writings), "the changes of the session went in a few writings: {writings}");
        // opened again: everything is there, and opening writes nothing
        let rig = Rig::open_file("one-file-in-case", &csv);
        assert_eq!((rig.v.notes.notes.len(), rig.v.saved.len(), rig.v.story.title.as_str()), (1, 1, "the intrusion"));
        drop(rig);
        let again: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(again["rev"], whole["rev"], "opening and closing changed nothing, so nothing was written");
        assert_eq!(listed(&host), ["WS01.csv"]);
    }

    /// What a build of before kept next to a timeline: the three side files, a
    /// per-timeline file of agentc00pr's, the doubled name, each with something in it.
    fn files_of_before(dir: &std::path::Path) -> Vec<(std::path::PathBuf, String)> {
        let files = [
            ("WS01.views.json", r#"{"views": [], "subnets": [["10.0.0.0/24", "servers"]]}"#),
            ("WS01.story.json", r#"{"title": "old story"}"#),
            ("WS01.notes.json", r#"{"notes": [{"when": "2026-01-01 10:00:00", "target": "Free", "text": "from before"}]}"#),
            ("WS01.masstin.agentc00pr", r#"{"agentc00pr_file": 1, "masstin": {"masstin_case": 1, "story": {"title": "old story"}}}"#),
            ("WS01.masstin.masstin", r#"{"masstin_case": 1, "notes": [{"when": "2026-01-01 10:00:00", "target": "Free", "text": "from before"}]}"#),
        ];
        files
            .into_iter()
            .map(|(n, text)| {
                std::fs::write(dir.join(n), text).unwrap();
                (dir.join(n), text.to_string())
            })
            .collect()
    }

    /// A session on a timeline with the files of a build of before next to it: none of them
    /// is used, said, changed or removed, and what the session keeps goes to `kept`.
    fn a_session_next_to_files_of_before(name: &str, csv: &std::path::Path, others: &[(std::path::PathBuf, String)]) {
        let host = csv.parent().unwrap();
        let before = listed(host);
        let mut rig = Rig::open_file(name, csv);
        rig.frames(2);
        assert!(!rig.v.status.contains("E-VIEW-STATE") && !rig.v.status.contains(".json") && !rig.v.status.contains("agentc00pr") && !rig.v.status.contains("masstin.masstin"), "{}", rig.v.status);
        assert!(rig.v.notes.notes.is_empty() && rig.v.story.title.is_empty() && rig.v.subnet_defs.is_empty(), "nothing of theirs is in use");
        assert_eq!(listed(host), before, "opening made nothing and removed nothing");
        rig.v.notes.add(NoteTarget::Free, "made now");
        rig.v.save_notes().unwrap();
        rig.v.story.title = "made now".into();
        rig.v.save_story();
        rig.frames(2);
        assert!(!rig.v.status.contains("E-VIEW-STATE"), "{}", rig.v.status);
        drop(rig);
        for (p, text) in others {
            assert_eq!(&std::fs::read_to_string(p).unwrap(), text, "{} is as it was", p.display());
        }
    }

    #[test]
    fn inside_a_case_the_window_does_not_look_at_what_a_build_of_before_left_next_to_the_timeline() {
        let (case, host) = a_case("one-file-in-case-olds");
        let csv = write_csv(&host, "WS01.masstin.csv", &eight(), "\n");
        let mut others = files_of_before(&host);
        std::fs::write(host.join("WS01.masstin"), r#"{"masstin_case": 1, "timeline": "WS01.masstin.csv", "story": {"title": "old story"}}"#).unwrap();
        others.push((host.join("WS01.masstin"), std::fs::read_to_string(host.join("WS01.masstin")).unwrap()));
        let before = listed(&host);
        a_session_next_to_files_of_before("one-file-in-case-olds", &csv, &others);
        assert_eq!(listed(&host), before, "next to the timeline nothing made, nothing removed");
        let whole: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(case.join("case.agentc00pr")).unwrap()).unwrap();
        let mine = &whole["timelines"]["processed/WS01/masstin/WS01.masstin.csv"]["masstin"];
        assert_eq!((mine["story"]["title"].as_str(), mine["notes"].as_array().map(|a| a.len()), mine["notes"][0]["text"].as_str()), (Some("made now"), Some(1), Some("made now")));
    }

    #[test]
    fn the_window_does_not_look_at_what_a_build_of_before_left_next_to_the_timeline() {
        let dir = scratch("one-file-sides");
        let csv = write_csv(&dir, "WS01.masstin.csv", &eight(), "\n");
        let others = files_of_before(&dir);
        let before = listed(&dir);
        a_session_next_to_files_of_before("one-file-sides", &csv, &others);
        assert_eq!(listed(&dir).len(), before.len() + 1, "{:?}", listed(&dir));
        let mine: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("WS01.masstin")).unwrap()).unwrap();
        assert_eq!((mine["story"]["title"].as_str(), mine["notes"].as_array().map(|a| a.len()), mine["views"]["subnets"].as_array().map(|a| a.len())), (Some("made now"), Some(1), Some(0)));
    }

    #[test]
    fn a_file_that_does_not_read_is_said_and_never_written_over() {
        let dir = scratch("one-file-corrupt");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        let own = dir.join("WS01.masstin");
        std::fs::write(&own, "{\"notes\": [{\"text\": ").unwrap();
        let mut rig = Rig::open_file("one-file-corrupt", &csv);
        assert!(rig.v.status.starts_with("[E-VIEW-STATE-CORRUPT] "), "{}", rig.v.status);
        // the window works on, with what it keeps in memory
        rig.v.notes.add(NoteTarget::Free, "kept in memory");
        let e = rig.v.save_notes().unwrap_err().to_string();
        assert!(e.contains("E-VIEW-STATE-CORRUPT"), "{e}");
        rig.v.persist();
        rig.frames(2);
        assert!(rig.v.status.contains("E-VIEW-STATE-CORRUPT"), "{}", rig.v.status);
        assert_eq!(rig.v.notes.notes.len(), 1);
        assert_eq!(std::fs::read_to_string(&own).unwrap(), "{\"notes\": [{\"text\": ");
        assert_eq!(listed(&dir), ["WS01.csv", "WS01.masstin"], "no copy of it, no temp");
    }

    /// One value a later masstin wrote in each key: before, the window used none of the
    /// file and wrote nothing to it. Now it opens with the rest, says each part once, and
    /// what it writes has those parts as they were found.
    #[test]
    fn the_window_opens_on_a_file_with_parts_it_does_not_read_and_writes_them_back() {
        let dir = scratch("one-file-later");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        let own = dir.join("WS01.masstin");
        let style = serde_json::to_value(Style::default()).unwrap();
        let mut later_style = style.clone();
        later_style["color_by"] = serde_json::json!("Subnet");
        let found = serde_json::json!({
            "masstin_case": 1,
            "timeline": "WS01.csv",
            "views": {
                "views": [{"name": "kept view", "filter": {}, "style": style}, {"name": "view of later", "filter": {}, "style": later_style}],
                "subnets": [["10.0.0.0/24", "servers"], ["10.1.0.0/16", "clients", "vlan 12"]],
                "panels": {"of_a_later_masstin": true},
            },
            "story": {"title": "the intrusion", "timing": "Fast", "pace": 2},
            "notes": [{"when": "2026-01-01 10:00:00", "target": "Free", "text": "start here"}, {"when": "2026-01-01 10:05:00", "target": {"Subnet": "10.0.0.0/24"}, "text": "on a subnet"}],
            "hunt": {"masstin_hunt": 1, "alpha": 0.05},
        });
        std::fs::write(&own, found.to_string()).unwrap();
        let mut rig = Rig::open_file("one-file-later", &csv);
        // each part is said, with its code; nothing is frozen
        assert!(rig.v.case_frozen.is_none(), "{:?}", rig.v.case_frozen);
        for name in ["views.views[1]", "views.subnets[1]", "story.timing", "notes[1]"] {
            assert!(rig.v.status.contains(&format!("`{name}` holds a value this masstin does not read")), "{name}: {}", rig.v.status);
        }
        assert_eq!(rig.v.status.matches("[E-VIEW-STATE-UNREAD]").count(), 4, "{}", rig.v.status);
        // the rest is in use
        assert_eq!(rig.v.saved.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["kept view"]);
        assert_eq!(rig.v.subnet_defs, vec![("10.0.0.0/24".to_string(), "servers".to_string())]);
        assert_eq!((rig.v.story.title.as_str(), rig.v.story.timing, rig.v.notes.notes.len()), ("the intrusion", Story::default().timing, 1));
        assert_eq!(rig.v.notes.notes[0].text, "start here");
        rig.frames(3);
        rig.shot("opened-with-unread-parts");
        assert!(rig.v.store.edges.len() > 0, "the timeline is drawn");
        // the window works: a note, a title, the timing changed here
        rig.v.notes.add(NoteTarget::Free, "written here");
        rig.v.save_notes().unwrap();
        rig.v.story.title = "renamed".into();
        rig.v.story.timing = crate::view::present::Timing::Compressed;
        rig.v.save_story();
        rig.v.persist();
        written();
        rig.frames(2);
        assert!(!rig.v.status.contains("E-VIEW-STATE-CORRUPT") && !rig.v.status.contains("E-VIEW-STATE-WRITE"), "{}", rig.v.status);
        let disk: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&own).unwrap()).unwrap();
        assert_eq!(disk["views"]["views"][1], found["views"]["views"][1], "the view of later is as it was found");
        assert_eq!(disk["views"]["views"][0]["name"], "kept view");
        assert_eq!(disk["views"]["subnets"], found["views"]["subnets"]);
        assert_eq!(disk["views"]["panels"], found["views"]["panels"]);
        assert_eq!((disk["story"]["timing"].clone(), disk["story"]["pace"].clone(), disk["story"]["title"].clone()), (serde_json::json!("Fast"), serde_json::json!(2), serde_json::json!("renamed")));
        assert_eq!(disk["notes"][1], found["notes"][1], "the note on a target of later stays where it was");
        assert_eq!(disk["notes"].as_array().unwrap().len(), 3);
        assert_eq!(disk["notes"][2]["text"], "written here");
        assert_eq!(disk["hunt"], found["hunt"]);
        assert_eq!(listed(&dir), ["WS01.csv", "WS01.masstin"]);
        // closed and opened again: the same parts are said, the changes are there
        drop(rig);
        let rig = Rig::open_file("one-file-later", &csv);
        assert_eq!(rig.v.status.matches("[E-VIEW-STATE-UNREAD]").count(), 4, "{}", rig.v.status);
        assert_eq!((rig.v.story.title.as_str(), rig.v.notes.notes.len()), ("renamed", 2));
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_written_keeps_the_session_in_memory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("one-file-readonly");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        let mut rig = Rig::open_file("one-file-readonly", &csv);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        rig.v.notes.add(NoteTarget::Free, "kept in memory");
        // the window does not wait on the disk: the save is handed to the writer, and what
        // the writer could not do is said in the status line at the next frame
        rig.v.save_notes().unwrap();
        rig.v.persist();
        written();
        rig.frames(2);
        let after = listed(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // (a root user writes anywhere: nothing to check then)
        if after == ["WS01.csv"] {
            assert!(rig.v.status.starts_with("[E-VIEW-STATE-WRITE] "), "said once in the status line: {}", rig.v.status);
            assert_eq!(rig.v.notes.notes.len(), 1, "what is kept stays in memory");
            // the folder can be written again: what waited goes in when the window closes
            drop(rig);
            assert_eq!(listed(&dir), ["WS01.csv", "WS01.masstin"]);
            let own: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("WS01.masstin")).unwrap()).unwrap();
            assert_eq!(own["notes"][0]["text"], "kept in memory");
        }
    }

    #[test]
    fn a_case_saved_by_name_and_the_file_of_the_timeline_are_two_things() {
        let dir = scratch("one-file-named");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        let c = csv.to_string_lossy().to_string();
        // the hunt's record, in the timeline's own file
        crate::timeline_file::set(&c, "hunt", serde_json::json!({"masstin_hunt": 1, "alpha": 0.05})).unwrap();
        let mut rig = Rig::open_file("one-file-named", &csv);
        assert!(rig.v.named_case().is_none());
        // Save as a case…, somewhere else
        let named = dir.join("cases").join("incident.masstin");
        rig.v.notes.add(NoteTarget::Free, "in the case");
        rig.v.write_case(&named).unwrap();
        rig.v.case = Some(named.clone());
        rig.v.case_named = true;
        rig.v.mark_kept();
        rig.v.story.title = "only in the case".into();
        rig.v.save_story();
        written();
        assert_eq!(listed(&dir), ["WS01.csv", "WS01.masstin", "cases"]);
        let own: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("WS01.masstin")).unwrap()).unwrap();
        assert_eq!(own["hunt"]["alpha"].as_f64(), Some(0.05));
        assert!(own.get("story").is_none() && own.get("notes").is_none(), "while a named case is open nothing goes next to the timeline");
        let case = CaseFile::load(&named).unwrap();
        assert_eq!((case.story.title.as_str(), case.notes.len()), ("only in the case", 1));
    }

    #[test]
    fn an_idle_window_asks_for_no_frame() {
        let dir = scratch("idle");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        for table in [false, true] {
            let mut rig = Rig::open_file("idle", &csv);
            rig.v.show_table = table;
            // drawn by the CPU: the light mode
            rig.v.enter_light_mode("test");
            rig.frames(240);
            let two = std::time::Duration::from_secs(2);
            // in front and idle: nothing but the look at the files, every two seconds
            for _ in 0..5 {
                rig.frame();
                assert!(rig.repaint_after.map_or(true, |d| d >= two - std::time::Duration::from_millis(100)), "table {table}: asked for a frame in {:?}", rig.repaint_after);
            }
            // behind another window: nothing at all
            rig.focused = false;
            rig.frames(3);
            for _ in 0..5 {
                rig.frame();
                assert_eq!(rig.repaint_after, None, "table {table}: a window left behind asked for a frame");
            }
        }
    }

    #[test]
    fn motion_waits_while_another_window_is_in_use() {
        let dir = scratch("idle-motion");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        let mut rig = Rig::open_file("idle-motion", &csv);
        rig.v.style.motion = true;
        rig.v.light_checked = true;
        rig.frames(240);
        rig.frame();
        assert!(rig.repaint_after.is_some_and(|d| d <= std::time::Duration::from_millis(50)), "in front, the dust moves: {:?}", rig.repaint_after);
        rig.focused = false;
        rig.frames(3);
        rig.frame();
        assert_eq!(rig.repaint_after, None, "behind, it waits");
        rig.focused = true;
        rig.frames(2);
        assert!(rig.repaint_after.is_some(), "and goes on when the window is back");
    }

    #[test]
    fn drawn_by_the_cpu_nothing_moves_unless_asked() {
        let dir = scratch("light");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        let opts = |motion: bool| crate::view::Options { files: vec![csv.to_string_lossy().to_string()], alpha: 0.05, focus: None, rows: None, events: Vec::new(), start: None, end: None, renderer: None, case: None, filters: Vec::new(), select: None, motion };
        let cpu = "software · masstin's CPU rasteriser · NEON";
        let rig = Rig::open_drawn_by("light", &csv, opts(false), cpu);
        assert!(rig.v.light_mode && !rig.v.style.motion && !rig.v.style.edge_glow && !rig.v.style.grid && !rig.v.style.vignette);
        assert!(rig.v.status.contains("light mode: motion and effects off"), "said once: {}", rig.v.status);
        assert!(still(&rig.ctx), "the wizard's drawings are told");
        drop(rig);
        // --motion: the window is left as the analyst has it
        let rig = Rig::open_drawn_by("light", &csv, opts(true), cpu);
        assert!(!rig.v.light_mode && rig.v.style.motion, "motion stays on when asked for");
        assert!(!rig.v.status.contains("light mode"));
        assert_eq!(listed(&dir), ["WS01.csv"], "the light mode is not something to keep in a file");
    }

    #[test]
    fn slow_frames_turn_the_effects_off_once_and_say_it() {
        let dir = scratch("slow");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        let opts = |motion: bool| crate::view::Options { files: vec![csv.to_string_lossy().to_string()], alpha: 0.05, focus: None, rows: None, events: Vec::new(), start: None, end: None, renderer: None, case: None, filters: Vec::new(), select: None, motion };
        // frames of 30 ms: the window stays as it is, and stops timing
        let mut rig = Rig::open_drawn_by("slow", &csv, opts(false), "OpenGL · a GPU");
        assert!(rig.v.style.motion && !rig.v.light_mode);
        for _ in 0..200 {
            rig.v.watch_frame_cost(0.030);
        }
        assert!(!rig.v.light_mode && rig.v.light_checked);
        // frames of 120 ms for a while: effects off, said once
        let mut rig = Rig::open_drawn_by("slow", &csv, opts(false), "OpenGL · a GPU");
        let mut said = 0;
        for _ in 0..400 {
            let before = rig.v.light_mode;
            rig.v.watch_frame_cost(0.120);
            said += usize::from(rig.v.light_mode && !before);
        }
        assert_eq!(said, 1);
        assert!(!rig.v.style.motion && rig.v.status.starts_with("Slow drawing, 120 ms a frame"), "{}", rig.v.status);
        // a few slow frames are not "for a while"
        let mut rig = Rig::open_drawn_by("slow", &csv, opts(false), "OpenGL · a GPU");
        for _ in 0..60 {
            rig.v.watch_frame_cost(0.120);
        }
        assert!(!rig.v.light_mode);
        // --motion: never by itself
        let mut rig = Rig::open_drawn_by("slow", &csv, opts(true), "OpenGL · a GPU");
        for _ in 0..400 {
            rig.v.watch_frame_cost(0.120);
        }
        assert!(!rig.v.light_mode && rig.v.style.motion);
    }

    /// A frame of the Timeline costs the rows in sight: over 200 times the
    /// rows it draws the same things, reads the same number of rows from
    /// the file and takes about the same time.
    #[test]
    fn a_frame_over_a_large_table_costs_what_one_over_a_small_one_does() {
        let rows = |n: u32| -> Vec<String> { (0..n).map(|k| row(1 + (k / 24) % 28, k % 24, "WS01", &format!("SRV{:02}", k % 40), if k % 2 == 0 { "alice" } else { "bob" }, "SUCCESSFUL_LOGON", "", ",,,,")).collect() };
        let measure = |name: &str, n: u32| -> (usize, usize, f64) {
            let dir = scratch(name);
            let csv = write_csv(&dir, "WS01.csv", &rows(n), "\n");
            let mut rig = Rig::open_file(name, &csv);
            rig.v.show_table = true;
            rig.v.enter_light_mode("test");
            rig.frames(60);
            let mut times: Vec<f64> = (0..40)
                .map(|_| {
                    let t = std::time::Instant::now();
                    rig.frame();
                    t.elapsed().as_secs_f64() * 1000.0
                })
                .collect();
            times.sort_by(|a, b| a.partial_cmp(b).unwrap());
            (rig.texts.len(), rig.v.table_raw_cache.len(), times[times.len() / 2])
        };
        let small = measure("cost-small", 400);
        let large = measure("cost-large", 80_000);
        assert!(large.1 <= small.1 + 8, "rows read from the file for a frame: {} over 400 rows, {} over 80 000", small.1, large.1);
        assert!(large.0 <= small.0 + 12 && small.0 <= large.0 + 12, "texts drawn: {} over 400 rows, {} over 80 000", small.0, large.0);
        assert!(large.2 <= small.2 * 3.0 + 3.0, "a frame: {:.2} ms over 400 rows, {:.2} ms over 80 000", small.2, large.2);
    }

    #[test]
    fn what_is_typed_on_a_connection_is_kept_when_something_else_is_picked() {
        let dir = scratch("edge-draft");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        let mut rig = Rig::open_file("edge-draft", &csv);
        assert!(rig.v.graph.edges.len() >= 2, "{} connections", rig.v.graph.edges.len());
        rig.v.selected = Some(Sel::Edge(0));
        rig.v.load_rows(0);
        rig.v.notes_draft = "lateral movement, ask the owner".into();
        rig.v.pending_verdict = Some(1);
        // another connection is picked before writing
        rig.v.selected = Some(Sel::Edge(1));
        rig.v.load_rows(1);
        assert!(rig.v.status.contains("is not written yet: it is kept"), "{}", rig.v.status);
        assert_eq!((rig.v.notes_draft.as_str(), rig.v.pending_verdict), ("", None), "the other connection's box is its own");
        assert!(!std::fs::read_to_string(&csv).unwrap().contains("ask the owner"), "nothing was written by picking");
        // the view is drawn again (a filter), and the first one picked again: it is back
        rig.v.requery(false);
        rig.v.load_rows(0);
        assert_eq!((rig.v.notes_draft.as_str(), rig.v.pending_verdict), ("lateral movement, ask the owner", Some(1)));
        assert!(rig.v.mark_msg.contains("is back"), "{}", rig.v.mark_msg);
        // written: it is in the timeline, and no longer pending
        rig.v.save_mark(0);
        let text = std::fs::read_to_string(&csv).unwrap();
        assert_eq!(text.matches("suspicious,\"lateral movement, ask the owner\"").count(), 1, "{}", rig.v.mark_msg);
        rig.v.load_rows(1);
        assert!(rig.v.edge_drafts.is_empty());
        rig.v.load_rows(0);
        assert_eq!(rig.v.notes_draft, "lateral movement, ask the owner", "the note the rows hold now");
        assert!(!rig.v.mark_msg.contains("is back"));
    }

    #[test]
    fn a_mark_keeps_the_line_endings_of_the_timeline() {
        for (eol, name) in [("\r\n", "crlf"), ("\n", "lf")] {
            let dir = scratch(&format!("eol-{name}"));
            let csv = write_csv(&dir, "WS01.csv", &eight(), eol);
            let before = std::fs::read_to_string(&csv).unwrap();
            let mut rig = Rig::open_file(&format!("eol-{name}"), &csv);
            assert_eq!(rig.v.store.mark(&[(0, 2), (0, 5)], 2, "seen, with a comma").unwrap(), 2);
            let after = std::fs::read_to_string(&csv).unwrap();
            assert_eq!(after.matches("\r\n").count(), if eol == "\r\n" { 9 } else { 0 }, "{name}");
            assert_eq!(after.matches('\n').count(), 9, "{name}");
            // only the two rows changed, and only at their tail
            let (b, a): (Vec<&str>, Vec<&str>) = (before.split(eol).collect(), after.split(eol).collect());
            assert_eq!(b.len(), a.len());
            for k in 0..b.len() {
                if k == 3 || k == 6 {
                    assert!(a[k].ends_with(",confirmed,\"seen, with a comma\""), "{}", a[k]);
                } else {
                    assert_eq!(a[k], b[k], "{name} line {k}");
                }
            }
            // the rows are where the window thinks they are: a second mark lands on its row
            assert_eq!(rig.v.store.mark(&[(0, 7)], 3, "").unwrap(), 1);
            let after = std::fs::read_to_string(&csv).unwrap();
            assert!(after.split(eol).nth(8).unwrap().ends_with(",benign,"), "{name}: {:?}", after.split(eol).nth(8));
            assert_eq!(after.matches("\r\n").count(), if eol == "\r\n" { 9 } else { 0 });
            assert_eq!(rig.v.store.raw_row(0, 2).unwrap()[17], "confirmed", "read back from its place");
        }
        // a last line without an end gets the file's
        let dir = scratch("eol-none");
        let csv = dir.join("WS01.csv");
        std::fs::write(&csv, format!("{}\r\n{}\r\n{}", crate::csv_out::HEADER, eight()[0], eight()[1])).unwrap();
        let mut rig = Rig::open_file("eol-none", &csv);
        rig.v.store.mark(&[(0, 1)], 1, "").unwrap();
        let after = std::fs::read_to_string(&csv).unwrap();
        assert!(after.ends_with(",suspicious,\r\n"), "{:?}", &after[after.len() - 30..]);
        assert_eq!(after.matches("\r\n").count(), 3);
    }
    /// Past a number of rows the Timeline is narrowed by a thread: the
    /// frames go on meanwhile with the rows shown before, the bar says how
    /// far it is, and the rows it ends with are the ones the frame's own
    /// narrowing gives.
    #[test]
    fn a_large_table_is_filtered_away_from_the_window() {
        let rows: Vec<String> = (0..3000u32).map(|k| row(1 + (k / 24) % 28, k % 24, "WS01", &format!("SRV{:02}", k % 40), if k % 7 == 0 { "alice" } else { "bob" }, "SUCCESSFUL_LOGON", "", ",,,,")).collect();
        let dir = scratch("narrow");
        let csv = write_csv(&dir, "WS01.csv", &rows, "\n");
        // in the frame, as a small timeline does it
        let mut small = Rig::open_file("narrow", &csv);
        small.v.show_table = true;
        small.frames(2);
        small.v.add_table_filter(table::RowFilter::parse_strict("+alice").unwrap());
        small.frame();
        assert!(!small.v.table_filtering());
        let want = small.v.table_raw_rows();
        assert_eq!(want.len(), 429);
        // by a thread, as a timeline of millions does it
        let mut rig = Rig::open_file("narrow", &csv);
        rig.v.show_table = true;
        rig.v.table_sync_max = 0;
        rig.frames(2);
        assert_eq!(rig.v.table_raw_rows().len(), 3000, "every row: nothing to read for that");
        rig.v.add_table_filter(table::RowFilter::parse_strict("+alice").unwrap());
        rig.frame();
        let mut waited = 0;
        while rig.v.table_filtering() {
            assert!(rig.sees("Filtering 3,000 rows") || !rig.v.table_filtering(), "the bar says what is going on: {:?}", rig.texts.iter().filter(|t| t.contains("Filter")).collect::<Vec<_>>());
            assert!(rig.repaint_after.is_some(), "the window looks again by itself while the thread works");
            std::thread::sleep(std::time::Duration::from_millis(5));
            rig.frame();
            waited += 1;
            assert!(waited < 2000, "the filtering never ended");
        }
        assert_eq!(*rig.v.table_raw_rows(), *want, "the same rows as narrowed in the frame");
        assert!(!rig.sees("Filtering 3,000 rows"));
        // a scope (the rows of a connection) and a filter on it
        let scope: Vec<(u16, u32)> = (0..3000u32).filter(|k| k % 2 == 0).map(|k| (0u16, k)).collect();
        small.v.show_rows_in_timeline("half".into(), scope.clone());
        small.frame();
        rig.v.show_rows_in_timeline("half".into(), scope);
        rig.frame();
        while rig.v.table_filtering() {
            std::thread::sleep(std::time::Duration::from_millis(5));
            rig.frame();
        }
        assert_eq!(*rig.v.table_raw_rows(), *small.v.table_raw_rows());
        assert_eq!(rig.v.table_raw_rows().len(), 215);
    }

    #[test]
    fn a_filtering_under_way_can_be_cancelled() {
        let files = |dir: &std::path::Path| -> Vec<(u16, String, u64)> { vec![(0, dir.join("WS01.csv").to_string_lossy().to_string(), 0)] };
        let rows: Vec<String> = (0..20_000u32).map(|k| row(1 + (k / 24) % 28, k % 24, "WS01", "SRV01", if k % 2 == 0 { "alice" } else { "bob" }, "SUCCESSFUL_LOGON", "", ",,,,")).collect();
        let dir = scratch("narrow-cancel");
        let csv = write_csv(&dir, "WS01.csv", &rows, "\n");
        let (cancel, done) = (std::sync::atomic::AtomicBool::new(false), std::sync::atomic::AtomicU64::new(0));
        let filters = vec![table::RowFilter::parse_strict("+alice").unwrap()];
        // run to the end: the rows, and the bytes of the file counted
        let all = table::narrow_rows(&files(&dir), None, "", &filters, &cancel, &done).unwrap().unwrap();
        assert_eq!(all.len(), 10_000);
        let size = std::fs::metadata(&csv).unwrap().len();
        assert!(done.load(std::sync::atomic::Ordering::Relaxed) > size * 3 / 4, "the progress follows the file");
        // told to stop: it gives nothing
        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(table::narrow_rows(&files(&dir), None, "", &filters, &cancel, &done).unwrap().is_none());
        // a file that is gone is said, not taken for no rows
        cancel.store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(table::narrow_rows(&[(0, dir.join("gone.csv").to_string_lossy().to_string(), 0)], None, "", &filters, &cancel, &done).is_err());
        // Cancel on the bar: the filters go back to the ones of the rows shown
        let mut rig = Rig::open_file("narrow-cancel", &csv);
        rig.v.show_table = true;
        rig.v.table_sync_max = 0;
        rig.frames(2);
        rig.v.add_table_filter(table::RowFilter::parse_strict("+alice").unwrap());
        let _ = rig.v.table_raw_rows();
        if rig.v.table_filtering() {
            rig.v.cancel_narrowing();
            rig.frames(2);
            assert!(!rig.v.table_filtering());
            assert!(rig.v.table_filters.is_empty(), "the filter that was being applied is taken off");
            assert_eq!(rig.v.table_raw_rows().len(), 20_000, "the rows are the ones shown before");
            assert!(rig.v.status.contains("cancelled"), "{}", rig.v.status);
        }
    }

    #[test]
    fn a_timeline_that_does_not_fit_is_said_before_it_is_read() {
        use crate::view::store::{fits_in_memory, MEMORY_PER_BYTE};
        let (mb, gb) = (1u64 << 20, 1u64 << 30);
        assert_eq!(fits_in_memory(227 * mb, Some(8 * gb)), Ok(()));
        assert_eq!(fits_in_memory(4 * gb, Some(8 * gb)), Err((4.0 * MEMORY_PER_BYTE) as u64 * gb), "4 GB on disk take 16 of memory: more than the 8 free");
        assert_eq!(fits_in_memory(2 * gb, Some(8 * gb)), Ok(()), "exactly what is free still fits");
        assert_eq!(fits_in_memory(40 * mb, Some(mb)), Ok(()), "a small timeline is never refused");
        assert_eq!(fits_in_memory(400 * gb, None), Ok(()), "a system that does not say what is free is not second-guessed");
        // what the measurement gave, with room: 761 MB for 227 MB on disk
        assert!(MEMORY_PER_BYTE >= 761.0 / 227.0);
    }

    /// A lab to look at: forty hosts, two accounts that move, a hunt's
    /// findings, a few marks.
    fn lab() -> Vec<String> {
        let mut rows = Vec::new();
        for k in 0..640u32 {
            let (day, hour) = (1 + (k / 24) % 28, k % 24);
            let src = if k % 9 == 0 { format!("WS{:02}", k % 12 + 1) } else { format!("WS{:02}", k % 5 + 1) };
            let dst = if k % 13 == 0 { "DC01".to_string() } else if k % 7 == 0 { "FILESRV01".to_string() } else { format!("SRV{:02}", k % 22 + 1) };
            let user = match k % 11 {
                0 => "svc_backup",
                1 | 2 => "alice",
                3 => "administrator",
                _ => "bob",
            };
            let (event, detail) = if k % 17 == 0 { ("FAILED_LOGON", "bad password (0xC000006A)") } else if k % 23 == 0 { ("SUCCESSFUL_LOGON", "RemoteInteractive from 10.20.30.44, session 3, client build 19045, redirected drive C: and the clipboard") } else { ("SUCCESSFUL_LOGON", "") };
            let tail = match k % 61 {
                0 => "significant,91,new destination for the account; outside its hours; first admin logon on this host,confirmed,lateral movement: ticket 4521",
                7 => "significant,78,new origin for the destination,suspicious,ask the owner of WS03",
                19 => "candidate,52,rare pair of hosts,,",
                33 => "candidate,44,outside its hours,benign,backup window",
                _ => ",,,,",
            };
            rows.push(row(day, hour, &src, &dst, user, event, detail, tail));
        }
        rows
    }

    /// The dog cut out of the logo for the welcome and the menu bar carries
    /// nothing of what is around it in the picture: no top of the word under
    /// it, no end of the network above it, no black box behind it.
    #[test]
    fn the_dog_of_the_logo_is_cut_clean() {
        let rgba = image::load_from_memory(include_bytes!("../../../resources/masstin_logo.png")).unwrap().to_rgba8();
        assert_eq!((rgba.width(), rgba.height()), (1024, 870), "the cut is made in this picture's coordinates");
        let dog = super::super::dog_of_logo(&rgba);
        assert_eq!((dog.width(), dog.height()), (592, 370));
        if let Some(dir) = std::env::var_os("MASSTIN_VIEW_TEST_SHOTS") {
            // on the window's background, twice the size, to be looked at
            let mut on = image::RgbaImage::from_pixel(1184, 740, image::Rgba([11, 15, 22, 255]));
            let big = image::imageops::resize(&dog, 1184, 740, image::imageops::FilterType::Lanczos3);
            image::imageops::overlay(&mut on, &big, 0, 0);
            on.save(std::path::Path::new(&dir).join("logo-dog.png")).unwrap();
        }
        let seen = |x0: u32, y0: u32, x1: u32, y1: u32| (y0..y1).flat_map(|y| (x0..x1).map(move |x| (x, y))).filter(|&(x, y)| dog.get_pixel(x, y)[3] > 24).count();
        // under the dog, where the picture has the tops of the word's letters
        assert_eq!(seen(272, 330, 592, 370), 0, "the band of the word");
        // the two upper corners, where the picture has the network
        assert_eq!(seen(472, 0, 592, 70), 0, "the upper right corner");
        assert_eq!(seen(0, 0, 80, 50), 0, "the upper left corner");
        // the frame of the cut: nothing drawn runs into an edge, so nothing is seen cut off
        assert_eq!((seen(0, 0, 592, 2), seen(0, 368, 592, 370), seen(0, 0, 2, 370), seen(590, 0, 592, 370)), (0, 0, 0, 0), "the edges of the cut: top, bottom, left, right");
        // the black of the picture is not a box: most of the cut is transparent, the dog's lines are not
        let all = seen(0, 0, 592, 370);
        assert!(all > 8_000 && all < 70_000, "{all} pixels seen of {}", 592 * 370);
        // the dog is whole: its muzzle on the left, its ear in the middle, the fur on the right
        assert!(seen(0, 100, 140, 280) > 300 && seen(220, 20, 420, 220) > 600 && seen(420, 160, 580, 340) > 300);
    }

    /// Every view of the window, at three sizes, as PNGs in the folder
    /// `MASSTIN_VIEW_TEST_SHOTS` names:
    /// `MASSTIN_VIEW_TEST_SHOTS=/tmp/shots cargo test --lib -- --ignored pictures_of_every_view`.
    #[test]
    #[ignore]
    fn pictures_of_every_view() {
        if std::env::var_os("MASSTIN_VIEW_TEST_SHOTS").is_none() {
            return;
        }
        let only = std::env::var("MASSTIN_VIEW_TEST_SIZES").unwrap_or_default();
        for (w, h) in [(1280.0, 720.0), (1500.0, 940.0), (3840.0, 2160.0)] {
            let name = format!("look-{}x{}", w as u32, h as u32);
            if !only.is_empty() && !only.split(',').any(|s| name.ends_with(s.trim())) {
                continue;
            }
            let dir = scratch(&name);
            let csv = write_csv(&dir, "WS01.csv", &lab(), "\n");
            let mut rig = Rig::open_file(&name, &csv);
            rig.resize(w, h);
            rig.v.enter_light_mode("pictures");
            // (a frame of a debug build drawn in memory is slow: the safeguard is not what is looked at)
            rig.v.keep_as_asked = true;
            rig.v.status = "640 rows: 212 edges between 36 hosts, 4 accounts".into();
            rig.frames(180);
            rig.shot("graph");
            rig.v.selected = Some(Sel::Node(0));
            rig.frames(3);
            rig.shot("graph-host");
            rig.v.selected = Some(Sel::Edge(0));
            rig.v.load_rows(0);
            rig.frames(3);
            rig.shot("graph-connection");
            rig.v.selected = None;
            rig.v.show_table = true;
            rig.frames(4);
            rig.shot("timeline");
            rig.click_row(1);
            rig.frames(3);
            rig.shot("timeline-row");
            rig.v.add_table_filter(table::RowFilter::parse_strict("+alice").unwrap());
            rig.v.add_table_filter(table::RowFilter::parse_strict("-event_type:failed").unwrap());
            rig.frames(4);
            rig.shot("timeline-filters");
            rig.v.table_filters.clear();
            rig.v.table_scope_gen += 1;
            rig.v.row_panel = None;
            rig.v.table_sel = None;
            rig.v.show_table = false;
            for (what, on) in [("story", 0usize), ("hunt", 1), ("help", 2), ("about", 3), ("style", 4), ("paths", 5), ("questions", 6), ("ingest", 7)] {
                match on {
                    0 => rig.v.show_story = true,
                    1 => rig.v.show_hunt = true,
                    2 => rig.v.show_help = true,
                    3 => rig.v.show_about = true,
                    4 => rig.v.show_rules = true,
                    5 => rig.v.show_paths = true,
                    6 => rig.v.show_questions = true,
                    _ => rig.v.ingest.open = true,
                }
                rig.frames(4);
                rig.shot(what);
                rig.v.show_story = false;
                rig.v.show_hunt = false;
                rig.v.show_help = false;
                rig.v.show_about = false;
                rig.v.show_rules = false;
                rig.v.show_paths = false;
                rig.v.show_questions = false;
                rig.v.ingest.open = false;
                rig.frames(2);
            }
            // nothing open: the welcome
            let opts = crate::view::Options { files: Vec::new(), alpha: 0.05, focus: None, rows: None, events: Vec::new(), start: None, end: None, renderer: None, case: None, filters: Vec::new(), select: None, motion: false };
            let mut rig = Rig::open_with(&format!("{}-welcome", name), &csv, opts);
            rig.resize(w, h);
            rig.v.enter_light_mode("pictures");
            rig.v.status.clear();
            rig.frames(6);
            rig.shot("welcome");
        }
    }

    #[test]
    fn nothing_is_drawn_over_anything_on_the_welcome_and_a_connection_keeps_the_panel() {
        // the welcome on a low window, with a recent timeline: the line at
        // the foot is not drawn over the list
        let dir = scratch("look-welcome");
        let csv = write_csv(&dir, "WS01.csv", &eight(), "\n");
        drop(Rig::open_file("look-welcome", &csv));
        let opts = crate::view::Options { files: Vec::new(), alpha: 0.05, focus: None, rows: None, events: Vec::new(), start: None, end: None, renderer: None, case: None, filters: Vec::new(), select: None, motion: false };
        let mut rig = Rig::open_with("look-welcome", &csv, opts);
        rig.frames(4);
        assert!(rig.sees("no timeline open"), "the status line gives no figures of nothing");
        assert!(!rig.texts.iter().any(|t| t.contains("1970-01-01")), "{:?}", rig.texts.iter().filter(|t| t.contains("1970")).collect::<Vec<_>>());
        // picking a connection does not make the panel wider than picking a host
        let mut rig = Rig::open_file("look-panel", &write_csv(&scratch("look-panel"), "WS01.csv", &lab(), "\n"));
        rig.v.enter_light_mode("test");
        rig.frames(30);
        rig.v.selected = Some(Sel::Node(0));
        rig.frames(4);
        let with_host = rig.v.canvas_rect.width();
        rig.v.selected = Some(Sel::Edge(0));
        rig.v.load_rows(0);
        rig.frames(4);
        assert!((rig.v.canvas_rect.width() - with_host).abs() < 1.0, "the graph kept its room: {} with a host, {} with a connection", with_host, rig.v.canvas_rect.width());
    }

    /// The measurements of a large timeline, on demand: `MASSTIN_BENCH_CSV`
    /// names it. Run alone, in a release build:
    /// `cargo test --release --lib -- --ignored --nocapture measure_a_large_timeline`.
    /// Prints the time to read it, to the first picture, to the first
    /// picture of the Timeline, to filter it, and of a still frame.
    #[test]
    #[ignore]
    fn measure_a_large_timeline() {
        let Some(csv) = std::env::var_os("MASSTIN_BENCH_CSV").map(std::path::PathBuf::from) else { return };
        let ms = |t: std::time::Instant| t.elapsed().as_secs_f64() * 1000.0;
        let t = std::time::Instant::now();
        let files = vec![csv.to_string_lossy().to_string()];
        let store = Store::load(&files, 0.05).unwrap();
        let rows = store.rows_total;
        println!("BENCH rows {}", rows);
        println!("BENCH read_ms {:.0}", ms(t));
        own_settings();
        let ctx = egui::Context::default();
        let opts = crate::view::Options { files, alpha: 0.05, focus: None, rows: None, events: Vec::new(), start: None, end: None, renderer: None, case: None, filters: Vec::new(), select: None, motion: false };
        let v = Viewer::create(&ctx, "software · bench".to_string(), store, opts);
        let render = Some((softwin::soft::EguiSoftwareRender::new(softwin::soft::ColorFieldOrder::Rgba), std::env::temp_dir()));
        let mut rig = Rig { ctx, v, csv: csv.clone(), size: egui::vec2(1500.0, 940.0), time: 0.0, pointer: egui::pos2(-10.0, -10.0), held: Modifiers::NONE, widgets: Vec::new(), texts: Vec::new(), render, last: None, shots: 0, name: "bench".into(), focused: true, repaint_after: None };
        rig.frame();
        println!("BENCH first_picture_ms {:.0}", ms(t));
        let t1 = std::time::Instant::now();
        rig.v.show_table = true;
        rig.frame();
        println!("BENCH table_first_frame_ms {:.0}", ms(t1));
        rig.frames(5);
        let mut still: Vec<f64> = (0..30)
            .map(|_| {
                let t = std::time::Instant::now();
                rig.one_frame(Vec::new(), Modifiers::NONE);
                ms(t)
            })
            .collect();
        still.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("BENCH table_frame_ms median {:.2} worst {:.2}", still[15], still[29]);
        // a filter: until the rows it leaves are the ones shown
        let t2 = std::time::Instant::now();
        rig.v.add_table_filter(table::RowFilter::parse_strict("+alice").unwrap());
        let mut worst = 0.0f64;
        let mut frames = 0;
        loop {
            let tf = std::time::Instant::now();
            rig.one_frame(Vec::new(), Modifiers::NONE);
            worst = worst.max(ms(tf));
            frames += 1;
            if !rig.v.table_filtering() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        println!("BENCH filter_ms {:.0} (frames meanwhile {}, the longest {:.0} ms; rows left {})", ms(t2), frames, worst, rig.v.table_raw_rows().len());
        rig.frames(3);
        let t3 = std::time::Instant::now();
        rig.v.show_table = false;
        rig.frames(3);
        println!("BENCH back_to_graph_ms {:.0}", ms(t3));
        #[cfg(unix)]
        {
            // the most memory the process held (bytes on macOS, KiB on Linux)
            #[repr(C)]
            struct RUsage {
                times: [i64; 4],
                maxrss: i64,
                rest: [i64; 13],
            }
            extern "C" {
                fn getrusage(who: i32, usage: *mut RUsage) -> i32;
            }
            let mut u = RUsage { times: [0; 4], maxrss: 0, rest: [0; 13] };
            // SAFETY: the struct is as long as the system's `rusage`, and outlives the call
            if unsafe { getrusage(0, &mut u) } == 0 {
                let bytes = if cfg!(target_os = "macos") { u.maxrss } else { u.maxrss * 1024 };
                println!("BENCH peak_memory_mb {:.0}", bytes as f64 / 1048576.0);
            }
        }
    }
}

//! What the hunt found, once the findings have lit up: the findings as a
//! list the analyst scrolls (time, origin, account, destination, state,
//! score, the hunt's explanation), a click selecting one in the graph;
//! the spread of scores and the threshold to filter by, right there.

use super::*;
use crate::view::icons as ic;
use crate::view::theme;

pub(super) struct Finding {
    pub src: u32,
    pub dst: u32,
    pub user: u32,
    pub first: i64,
    pub last: i64,
    pub count: u64,
    pub hunt: u8,
    pub score: f32,
    pub why: String,
}

pub(super) struct HuntReport {
    /// rows per hunt state, in `HUNT_NAMES` order
    pub counts: [usize; 6],
    /// the connections the hunt flagged, rarest first
    pub findings: Vec<Finding>,
    /// rows per ten points of score
    pub hist: [usize; 11],
}

impl Viewer {
    pub(super) fn build_report(&self) -> HuntReport {
        let mut counts = [0usize; 6];
        let mut hist = [0usize; 11];
        let mut agg: HashMap<(u32, u32, u32), Finding> = HashMap::new();
        for e in &self.store.edges {
            counts[e.hunt as usize] += 1;
            if !e.score.is_nan() {
                hist[((e.score / 10.0).floor() as usize).min(10)] += 1;
            }
            if !matches!(e.hunt, super::super::store::H_SIGNIFICANT | super::super::store::H_CANDIDATE) {
                continue;
            }
            let s = if e.score.is_nan() { 0.0 } else { e.score };
            let f = agg.entry((e.src, e.dst, e.user)).or_insert(Finding { src: e.src, dst: e.dst, user: e.user, first: e.t, last: e.t, count: 0, hunt: e.hunt, score: s, why: self.store.whys.name(e.why).to_string() });
            f.count += 1;
            f.first = f.first.min(e.t);
            f.last = f.last.max(e.t);
            if hunt_rank(e.hunt) < hunt_rank(f.hunt) || (e.hunt == f.hunt && s > f.score) {
                f.hunt = e.hunt;
                f.score = s;
                f.why = self.store.whys.name(e.why).to_string();
            }
        }
        let mut findings: Vec<Finding> = agg.into_values().collect();
        findings.sort_by(|a, b| hunt_rank(a.hunt).cmp(&hunt_rank(b.hunt)).then(b.score.partial_cmp(&a.score).unwrap()).then(a.first.cmp(&b.first)));
        HuntReport { counts, findings, hist }
    }

    /// Select this finding's edge in the graph (widening the view to the
    /// findings if it is not drawn) and bring the camera to it.
    fn go_to_finding(&mut self, src: u32, dst: u32, user: u32) {
        let find = |g: &GraphView| g.edges.iter().position(|e| e.src == src && e.dst == dst && (e.user == Some(user) || e.users.contains(&user)));
        let mut k = find(&self.graph);
        if k.is_none() {
            self.draft.view = View::Findings;
            self.draft.min_score = 0;
            self.requery(false);
            k = find(&self.graph);
        }
        let Some(k) = k else {
            self.status = "That connection is outside the current filters.".into();
            return;
        };
        self.selected = Some(Sel::Edge(k));
        self.tab = chrome::Tab::Selection;
        self.show_inspector = true;
        self.load_rows(k);
        let (a, b) = (self.scene.edges.get(k).map(|l| (l.a as usize, l.b as usize))).unwrap_or((0, 0));
        if a < self.layout.pos.len() && b < self.layout.pos.len() {
            let pa = self.layout.pos[a];
            let pb = self.layout.pos[b];
            self.cam_t = V2::new((pa.x + pb.x) / 2.0, (pa.y + pb.y) / 2.0);
            self.zoom_t = self.zoom_t.max(0.9);
        }
    }

    pub(super) fn report_window(&mut self, ctx: &egui::Context) {
        if self.hunt_report.is_none() {
            return;
        }
        let mut open = true;
        let mut apply: Option<u8> = None;
        let mut close = false;
        let mut go: Option<(u32, u32, u32)> = None;
        let canvas = self.canvas_rect;
        let (counts, hist, n_findings) = {
            let rep = self.hunt_report.as_ref().unwrap();
            (rep.counts, rep.hist, rep.findings.len())
        };
        let sig = counts[super::super::store::H_SIGNIFICANT as usize];
        let cand = counts[super::super::store::H_CANDIDATE as usize];
        let hab = counts[super::super::store::H_HABITUAL as usize];
        let ne = counts[super::super::store::H_NOT_EVALUATED as usize];
        let base = counts[super::super::store::H_BASELINE as usize];
        let mut top_n = self.report_top;
        let mut needle = std::mem::take(&mut self.report_find);
        egui::Window::new(format!("{}  The hunt is done", ic::DETECTIVE)).id(egui::Id::unique("hunt-report")).open(&mut open).collapsible(true).resizable(true).default_pos(Pos2::new(canvas.left() + 16.0, canvas.top() + 16.0)).default_size(Vec2::new(760.0, 640.0)).show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(t) = &self.logo_small {
                    ui.image((t.id(), Vec2::new(64.0, 40.0)));
                }
                ui.vertical(|ui| {
                    ui.label(theme::semibold(format!("{} connection(s) worth a look", n_findings), 15.0));
                    ui.label(egui::RichText::new("Every new connection after the start was tested against what the network did before it. Click a finding to see it in the graph and in the inspector.").color(theme::MUTED).size(12.5));
                });
            });
            ui.horizontal_wrapped(|ui| {
                theme::pill(ui, sig > 0, &format!("{} significant", sig), SIGNIFICANT).on_hover_text(HELP_SIGNIFICANT);
                theme::pill(ui, cand > 0, &format!("{} candidate", cand), CANDIDATE).on_hover_text(HELP_CANDIDATE);
                theme::pill(ui, false, &format!("{} habitual", hab), theme::MUTED).on_hover_text(HELP_HABITUAL);
                theme::pill(ui, false, &format!("{} not evaluated", ne), theme::MUTED).on_hover_text(HELP_NOT_EVALUATED);
                theme::pill(ui, false, &format!("{} baseline", base), theme::MUTED).on_hover_text(HELP_BASELINE);
                ui.label(egui::RichText::new("rows of the timeline, by state").color(theme::DIM).size(11.0)).on_hover_text("Every row of the CSV got one of these in its hunt column. Hover a pill for what it means.");
            });

            // ── the findings ──
            ui.horizontal(|ui| {
                theme::section(ui, "Findings");
                ui.add_space(8.0);
                for n in [10usize, 25, 50, usize::MAX] {
                    let label = if n == usize::MAX { "all".to_string() } else { format!("top {}", n) };
                    if theme::pill(ui, top_n == n, &label, theme::CYAN).clicked() {
                        top_n = n;
                    }
                }
                ui.add(egui::TextEdit::singleline(&mut needle).hint_text(format!("{}  host or account", ic::MAGNIFYING_GLASS)).desired_width(180.0));
            });
            let needle_u = needle.trim().to_uppercase();
            let rows: Vec<(u32, u32, u32, String, String, String, String, u64, u8, u8, String)> = {
                let rep = self.hunt_report.as_ref().unwrap();
                rep.findings
                    .iter()
                    .filter(|f| {
                        if needle_u.is_empty() {
                            return true;
                        }
                        self.store.hosts.name(f.src).to_uppercase().contains(&needle_u) || self.store.hosts.name(f.dst).to_uppercase().contains(&needle_u) || self.store.users.name(f.user).to_uppercase().contains(&needle_u)
                    })
                    .take(top_n)
                    .map(|f| (f.src, f.dst, f.user, fmt_time(f.first), self.store.hosts.name(f.src).to_string(), self.store.hosts.name(f.dst).to_string(), self.store.users.name(f.user).to_string(), f.count, f.hunt, f.score.round() as u8, f.why.clone()))
                    .collect()
            };
            let list_h = (ui.available_height() - 250.0).max(160.0);
            egui::ScrollArea::vertical().max_height(list_h).auto_shrink([false, true]).show(ui, |ui| {
                egui::Grid::new("report-findings").num_columns(7).spacing([12.0, 3.0]).striped(true).min_col_width(40.0).show(ui, |ui| {
                    for (h, help) in [
                        ("first seen", "The time of the first event of this connection (UTC). The connection may repeat after it."),
                        ("origin  →  destination", "The host the logon came from and the host it went to: one connection is one origin, one destination and one account."),
                        ("account", "The account the logon used. A machine account ends in $."),
                        ("events", "How many rows of the timeline this connection has: the same origin, destination and account, over and over. One event is one logon."),
                        ("state", HELP_STATE),
                        ("score", HELP_SCORE),
                        ("why", "The hunt's explanation: what it compared and what it found. Hover a cell to read it whole; the inspector shows it too."),
                    ] {
                        ui.label(egui::RichText::new(h).small().color(theme::DIM)).on_hover_text(help);
                    }
                    ui.end_row();
                    for (src, dst, user, t, sname, dname, uname, count, hunt, score, why) in &rows {
                        let selected = matches!(self.selected, Some(Sel::Edge(k)) if self.graph.edges.get(k).map_or(false, |e| e.src == *src && e.dst == *dst && (e.user == Some(*user) || e.users.contains(user))));
                        let c = hunt_color(*hunt).unwrap_or(theme::MUTED);
                        let link = |ui: &mut egui::Ui, text: egui::RichText| -> bool { ui.add(egui::Button::new(text).frame(false).fill(if selected { draw::fade(theme::CYAN, 0.18) } else { Color32::TRANSPARENT })).clicked() };
                        let mut clicked = false;
                        let cell = |ui: &mut egui::Ui, text: egui::RichText, help: String| -> bool {
                            ui.add(egui::Button::new(text).frame(false).fill(if selected { draw::fade(theme::CYAN, 0.18) } else { Color32::TRANSPARENT })).on_hover_text(help).clicked()
                        };
                        let _ = link;
                        clicked |= cell(ui, egui::RichText::new(&t[..16]).monospace().size(11.5).color(theme::MUTED), format!("First event of this connection: {} UTC. Click to see it in the graph.", t));
                        clicked |= cell(ui, egui::RichText::new(format!("{}  {}  {}", sname, ic::ARROW_RIGHT, dname)).size(12.5).color(TEXT), format!("From {} to {}. Click to select the connection in the graph and open it in the inspector.", sname, dname));
                        clicked |= cell(ui, egui::RichText::new(if uname.is_empty() { "(no account)".to_string() } else { uname.clone() }).size(12.5).color(theme::MUTED), if uname.is_empty() { "The logon carried no account (a connection without authentication).".to_string() } else if uname.ends_with('$') { format!("{}: a machine account (the computer itself), not a person.", uname) } else { format!("The account {} used for the logon.", uname) });
                        clicked |= cell(ui, egui::RichText::new(format!("{}", count)).size(12.5).color(TEXT), format!("{} event(s): the same origin, destination and account repeated {} time(s) in the timeline. The hunt judged the connection, not each repeat.", count, count));
                        clicked |= cell(ui, egui::RichText::new(HUNT_NAMES[*hunt as usize]).size(12.0).color(c), match *hunt { super::super::store::H_SIGNIFICANT => HELP_SIGNIFICANT.to_string(), _ => HELP_CANDIDATE.to_string() });
                        clicked |= cell(ui, theme::medium(format!("{}", score), 12.5).color(TEXT), format!("Score {}: {}. {}", score, crate::csv_out::score_words(*score), HELP_SCORE));
                        let short: String = if why.chars().count() > 70 { format!("{}…", why.chars().take(69).collect::<String>()) } else { why.clone() };
                        let r = ui.add(egui::Button::new(egui::RichText::new(short).size(11.5).color(theme::MUTED)).frame(false).fill(if selected { draw::fade(theme::CYAN, 0.18) } else { Color32::TRANSPARENT }));
                        let r = r.on_hover_text(if why.is_empty() { "The hunt left no explanation on this row.".to_string() } else { format!("The hunt's explanation:\n{}", why) });
                        clicked |= r.clicked();
                        if clicked {
                            go = Some((*src, *dst, *user));
                        }
                        ui.end_row();
                    }
                });
                if rows.is_empty() {
                    ui.label(egui::RichText::new("Nothing flagged. The baseline before the start may be too short, or the network really was quiet.").color(theme::MUTED));
                }
            });

            // ── the scores and the bar ──
            theme::section(ui, "Scores, and where to set the bar");
            ui.horizontal(|ui| {
                let (r, p) = ui.allocate_painter(Vec2::new(ui.available_width() - 8.0, 44.0), Sense::hover());
                let r = r.on_hover_text("Rows of the timeline by score, ten points a bar (log scale). Grey below 10: no rarer than chance. Orange from 10: one in ten and rarer. Red from 30: one in a thousand and rarer. Bars below the threshold you set fade.");
                let max = hist.iter().copied().max().unwrap_or(1).max(1) as f32;
                let w = r.rect.width() / 11.0;
                for (i, n) in hist.iter().enumerate() {
                    let x = r.rect.left() + i as f32 * w;
                    let h = ((*n as f32).ln_1p() / max.ln_1p()) * 30.0;
                    let col = if i >= 3 { SIGNIFICANT } else if i >= 1 { CANDIDATE } else { theme::MUTED };
                    let on = (i * 10) as u8 >= self.draft.min_score || self.draft.min_score == 0;
                    p.rect_filled(Rect::from_min_max(Pos2::new(x + 2.0, r.rect.bottom() - 12.0 - h.max(1.0)), Pos2::new(x + w - 2.0, r.rect.bottom() - 12.0)), CornerRadius::same(2), draw::fade(col, if on { 0.85 } else { 0.25 }));
                    p.text(Pos2::new(x + w / 2.0, r.rect.bottom() - 2.0), Align2::CENTER_BOTTOM, format!("{}", i * 10), FontId::proportional(9.5), theme::DIM);
                }
            });
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("score ≥").color(theme::MUTED));
                ui.spacing_mut().slider_width = 200.0;
                ui.add(egui::Slider::new(&mut self.draft.min_score, 0..=100).show_value(true));
                ui.label(egui::RichText::new(if self.draft.min_score == 0 { "any score".to_string() } else { crate::csv_out::score_words(self.draft.min_score).to_string() }).color(theme::DIM).size(11.5));
                for (label, v) in [("1 in 20", 13u8), ("1 in 100", 20), ("1 in 1000", 30)] {
                    if ui.add(egui::Button::new(egui::RichText::new(format!("≥ {}  {}", v, label)).size(11.5))).clicked() {
                        apply = Some(v);
                    }
                }
            });
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(theme::semibold(format!("{}  Show the findings with this score", ic::FIRE), 13.0).color(theme::ACCENT_INK)).fill(theme::ACCENT).stroke(Stroke::NONE).min_size(Vec2::new(0.0, 30.0))).clicked() {
                    apply = Some(self.draft.min_score);
                }
                if ui.button("Close").on_hover_text("Close this window").clicked() {
                    close = true;
                }
                ui.label(egui::RichText::new("13 is one in twenty (alpha 0.05), 30 one in a thousand, 60 one in a million. The slider in the filter pane does the same at any time.").color(theme::DIM).size(11.0));
            });
        });
        self.report_top = top_n;
        self.report_find = needle;
        if let Some((s, d, u)) = go {
            self.go_to_finding(s, d, u);
        }
        if let Some(v) = apply {
            self.draft.min_score = v;
            self.draft.view = View::Findings;
            self.requery(false);
            self.show_filters = true;
        }
        if close || !open {
            self.hunt_report = None;
        }
    }
}

const HELP_SIGNIFICANT: &str = "significant: a connection new from the earliest day the attacker could have been in on, rarer than chance at the alpha you asked (0.05: one in twenty) once every test of the run is taken together (Benjamini-Hochberg). The strongest state.";
const HELP_CANDIDATE: &str = "candidate: a connection new after the start, tested, but not rare enough to be significant at the alpha. Worth a look, not an alarm.";
const HELP_HABITUAL: &str = "habitual: a connection the network already made before the earliest day the attacker could have been in. Not tested (p = 1).";
const HELP_NOT_EVALUATED: &str = "not evaluated: a row the hunt could not test, for instance a destination with no comparable coverage in the baseline.";
const HELP_BASELINE: &str = "baseline: a row before the earliest day the attacker could have been in. It is what the new connections are compared against.";
const HELP_STATE: &str = "What the hunt made of the connection: significant (rarer than chance at the alpha), candidate (new and tested, not rare enough), habitual (seen before the start), not evaluated, baseline (before the start). Hover a value for more.";
const HELP_SCORE: &str = "hunt_score: how rare the connection is among the connections of normal days, 0 to 100 (-10 log10 of the share of baseline connections that look at least as unusual). 0: like any other. 13: one in twenty. 20: one in a hundred. 30: one in a thousand. 40: one in ten thousand. The same scale as the rules of the other tools; whether it is significant is the state, not the score. The slider below keeps only the rows at or above a score.";

#[cfg(test)]
mod wording_tests {
    use super::{HELP_BASELINE, HELP_HABITUAL, HELP_SIGNIFICANT};

    const DAY: &str = "the earliest day the attacker could have been in";

    /// The date the hunt takes is not the day the analyst starts working: it is the earliest day
    /// the attacker could have been in. The three states are explained with it.
    #[test]
    fn the_states_are_explained_with_the_day_the_attacker_could_have_been_in() {
        for help in [HELP_SIGNIFICANT, HELP_HABITUAL, HELP_BASELINE] {
            assert!(help.contains(DAY), "{help}");
        }
    }

    /// The wording that confused that date with the start of the analyst's work is in no source
    /// file, nor in the README or the docs.
    #[test]
    fn nothing_calls_that_date_the_start_of_the_investigation() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let old = [["investigation", "starts"].join(" "), ["start of the", "investigation"].join(" "), ["investigation", "started"].join(" "), ["investigation's", "start"].join(" ")];
        let mut files = vec![root.join("README.md")];
        let mut dirs = vec![root.join("src"), root.join("docs")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs" || e == "md") {
                    files.push(path);
                }
            }
        }
        let mut bad = Vec::new();
        for path in files {
            let text = std::fs::read_to_string(&path).unwrap_or_default().to_lowercase();
            for (n, line) in text.lines().enumerate() {
                if old.iter().any(|o| line.contains(o.as_str())) {
                    bad.push(format!("{}:{}", path.display(), n + 1));
                }
            }
        }
        assert!(bad.is_empty(), "the old wording is back: {bad:?}");
    }

    #[test]
    fn the_readme_asks_for_that_day() {
        let readme = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md")).unwrap();
        assert_eq!(readme.matches(DAY).count(), 3);
    }
}

//! Timeline mode: the open CSVs row by row, in the file's own 19 columns,
//! as written. The other face of the graph: a connection or a host of the
//! graph shows its rows here, a row here shows its connection there, and
//! the rows on screen open in a spreadsheet or an editor. Rows are drawn
//! on demand, so a million of them scroll as fast as fifteen.

use super::viewers::{self, ViewerApp};
use super::*;
use crate::view::icons as ic;
use crate::view::theme;
use crate::view::theme::icon_button;

/// The file's own columns, as `csv_out::HEADER` names them, and their widths.
const RAW_WIDTHS: [f32; 19] = [210.0, 170.0, 140.0, 64.0, 74.0, 150.0, 130.0, 150.0, 120.0, 140.0, 130.0, 100.0, 260.0, 320.0, 92.0, 76.0, 280.0, 80.0, 200.0];
/// The room the buttons at the end of the timeline's bar take (Open in, the
/// size of the text, Columns, the folder), at most.
const TOOLS_WIDTH: f32 = 420.0;
/// The margin with the row's line in its file: the window's, not a column.
const GUTTER: f32 = 62.0;

fn raw_columns() -> Vec<&'static str> {
    crate::csv_out::HEADER.split(',').collect()
}

/// A column of the file by its name, in any case.
pub(super) fn column_named(name: &str) -> Option<usize> {
    raw_columns().iter().position(|c| c.eq_ignore_ascii_case(name.trim()))
}

/// How the analyst left the timeline: the size of its text, the width of
/// each column, the columns hidden. The analyst's, not the case's: kept in
/// the viewer's own settings, for every timeline.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(super) struct TableLook {
    pub font: f32,
    /// the width of a column the analyst set by hand (see `fixed`), at
    /// `BASE_FONT`
    pub widths: [f32; 19],
    pub hidden: [bool; 19],
    /// columns whose width the analyst dragged: the others take the width
    /// of what they hold
    pub fixed: [bool; 19],
}

impl Default for TableLook {
    fn default() -> Self {
        TableLook { font: 12.0, widths: RAW_WIDTHS, hidden: [false; 19], fixed: [false; 19] }
    }
}

impl TableLook {
    pub const FONT: (f32, f32) = (8.0, 24.0);
    pub const WIDTH: (f32, f32) = (36.0, 1200.0);

    fn path() -> Option<std::path::PathBuf> {
        super::ingest::config_file("timeline.json")
    }

    pub fn load() -> TableLook {
        let mut l: TableLook = Self::path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        l.font = l.font.clamp(Self::FONT.0, Self::FONT.1);
        for w in l.widths.iter_mut() {
            *w = w.clamp(Self::WIDTH.0, Self::WIDTH.1);
        }
        // a timeline with every column hidden shows nothing to bring one back from
        if l.hidden.iter().all(|h| *h) {
            l.hidden = [false; 19];
        }
        l
    }

    /// Keep the look in the window's own settings. A look that cannot be
    /// kept is said (`E-VIEW-SETTINGS`): it was lost without a word, and
    /// the widths set by hand were gone at the next start.
    pub fn save(&self) -> Result<(), String> {
        match Self::path() {
            Some(p) => self.save_to(&p),
            None => Err(crate::view::codes::msg(crate::view::codes::SETTINGS, "the look of the timeline (text size, widths, hidden columns) cannot be kept: this system gives no settings folder (no HOME, no APPDATA)")),
        }
    }

    /// The same into a file: written whole next to it and put in its place.
    pub fn save_to(&self, path: &std::path::Path) -> Result<(), String> {
        let cannot = |e: std::io::Error| crate::view::codes::msg(crate::view::codes::SETTINGS, format!("the look of the timeline (text size, widths, hidden columns) cannot be kept in {}: {}. It stays as it is until the window closes", path.display(), e));
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(cannot)?;
        }
        let text = serde_json::to_string_pretty(self).map_err(|e| cannot(std::io::Error::other(e)))?;
        crate::view::views::write_whole(path, &text).map_err(cannot)
    }

    pub fn set_font(&mut self, size: f32) {
        self.font = (size * 2.0).round() / 2.0;
        self.font = self.font.clamp(Self::FONT.0, Self::FONT.1);
    }

    pub fn set_width(&mut self, col: usize, width: f32) {
        if let Some(w) = self.widths.get_mut(col) {
            *w = width.clamp(Self::WIDTH.0, Self::WIDTH.1);
        }
    }

    /// The size of text the widths are measured at.
    pub const BASE_FONT: f32 = 12.0;

    /// How much the columns follow the text: smaller text, narrower
    /// columns, so more of the row is in sight (which is what smaller
    /// text is asked for).
    pub fn scale(&self) -> f32 {
        self.font / Self::BASE_FONT
    }

    /// The width a column is drawn with, at this size of text.
    pub fn width(&self, col: usize) -> f32 {
        (self.widths[col] * self.scale()).round().max(16.0)
    }

    /// The margin with the row's line, at this size of text.
    pub fn gutter(&self) -> f32 {
        (GUTTER * self.scale()).round().max(30.0)
    }

    /// A column dragged to this width on screen.
    pub fn set_drawn_width(&mut self, col: usize, drawn: f32) {
        self.set_width(col, drawn / self.scale());
    }

    /// The height of a row at this size of text.
    pub fn row_height(&self) -> f32 {
        (self.font * 1.5).round()
    }

    /// The columns shown, in the file's order.
    pub fn shown(&self) -> Vec<usize> {
        (0..19).filter(|c| !self.hidden[*c]).collect()
    }

    /// The room between two columns, at this size of text: what tells one
    /// value from the next, and no more. In the header it is the handle
    /// that drags the width of the column before it.
    pub fn gap(&self) -> f32 {
        (12.0 * self.scale()).round().max(6.0)
    }

    /// The width a column is drawn with: the one the analyst dragged, or
    /// the one that fits what it holds.
    pub fn drawn(&self, fitted: &[f32; 19]) -> [f32; 19] {
        let mut out = *fitted;
        for c in 0..19 {
            if self.fixed[c] {
                out[c] = self.width(c);
            }
        }
        out
    }

    /// The column at a horizontal position, `x` measured from where the
    /// first column starts (each column is its width and the gap after it).
    pub fn column_at(&self, x: f32, drawn: &[f32; 19]) -> Option<usize> {
        let mut left = 0.0;
        for c in self.shown() {
            let right = left + drawn[c] + self.gap();
            if x >= left && x < right {
                return Some(c);
            }
            left = right;
        }
        None
    }
}

/// The filter box of a column: a text, which Enter applies as "contains",
/// and a tick that makes it "does not contain". Gives the filter when it
/// is applied (by Enter or its button); the box is then empty again.
fn filter_box(ui: &mut egui::Ui, col: Option<usize>, text: &mut String, not: &mut bool, focus: &mut bool) -> Option<RowFilter> {
    let edit = ui.add(egui::TextEdit::singleline(text).desired_width(250.0).hint_text("text, in any case: Enter applies (empty: the column is empty)"));
    if *focus {
        edit.request_focus();
        *focus = false;
    }
    let mut apply = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    ui.horizontal(|ui| {
        ui.checkbox(not, "does not contain").on_hover_text("Ticked: the rows whose column holds the text are left out");
        if ui.button(egui::RichText::new("Apply").color(theme::ACCENT)).on_hover_text("The same as Enter in the box. It adds to the filters there").clicked() {
            apply = true;
        }
    });
    if !apply || (col.is_none() && text.trim().is_empty()) {
        return None;
    }
    let f = RowFilter::new(col, text, *not);
    text.clear();
    *not = false;
    Some(f)
}

/// The value a column is made to fit: of these, the one that 19 of 20 are
/// no longer than (by characters). Empty when there is none.
pub(super) fn fit_value(values: &mut Vec<String>) -> String {
    if values.is_empty() {
        return String::new();
    }
    values.sort_by_key(|v| v.chars().count());
    let last = values.len() - 1;
    let at = ((last as f32 * 0.95).ceil() as usize).min(last);
    std::mem::take(&mut values[at])
}

/// How many of the rows shown are read to fit the columns to them.
const FIT_SAMPLE: usize = 240;

/// One filter of the timeline: the rows whose column (or any column) holds
/// the text, or the ones that do not. Any case; an empty text is "the
/// column is empty". Filters add up: a row is shown when it passes all.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct RowFilter {
    /// the column, in the file's order; None: any column
    pub col: Option<usize>,
    /// lower case
    pub text: String,
    /// true: the rows that do NOT hold it
    pub negate: bool,
}

impl RowFilter {
    pub fn new(col: Option<usize>, text: &str, negate: bool) -> RowFilter {
        RowFilter { col, text: text.trim().to_lowercase(), negate }
    }

    /// `+user:alice`, `-event_type:logoff`, `+10.0.0.5`: the sign (none is
    /// `+`), a column by its name in the file or any column, the text.
    pub fn parse(s: &str) -> Option<RowFilter> {
        let s = s.trim();
        let (negate, rest) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s.strip_prefix('+').unwrap_or(s)),
        };
        if rest.is_empty() {
            return None;
        }
        let cols = raw_columns();
        match rest.split_once(':').and_then(|(c, t)| cols.iter().position(|n| n.eq_ignore_ascii_case(c.trim())).map(|i| (i, t))) {
            Some((i, t)) => Some(RowFilter::new(Some(i), t, negate)),
            None => Some(RowFilter::new(None, rest, negate)),
        }
    }

    /// The same for the command line (`--filter`), where a typing mistake
    /// must be said and not read as a text to look for: the part before a
    /// colon, when it is a word, has to be a column of the timeline or
    /// `any` (`any:http://x` looks for a text that has a colon in it).
    pub fn parse_strict(s: &str) -> Result<RowFilter, String> {
        use crate::view::codes;
        let t = s.trim();
        let (negate, rest) = match t.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, t.strip_prefix('+').unwrap_or(t)),
        };
        if rest.trim().is_empty() {
            return Err(codes::msg(codes::FILTER_OPTION, format!("--filter `{}`: no text. A filter is +TEXT (rows that hold it), -TEXT (rows that do not), or +COLUMN:TEXT / -COLUMN:TEXT for one column", s)));
        }
        if let Some((c, text)) = rest.split_once(':') {
            let word = c.trim();
            if word.eq_ignore_ascii_case("any") {
                if text.trim().is_empty() {
                    return Err(codes::msg(codes::FILTER_OPTION, format!("--filter `{}`: no text after any:", s)));
                }
                return Ok(RowFilter::new(None, text, negate));
            }
            let is_word = !word.is_empty() && word.chars().all(|ch| ch.is_ascii_alphabetic() || ch == '_');
            if is_word && column_named(word).is_none() {
                return Err(codes::msg(codes::FILTER_OPTION, format!("--filter `{}`: `{}` is not a column of the timeline. The columns: {}. For a text with a colon in any column: any:{}", s, word, crate::csv_out::HEADER, rest)));
            }
        }
        RowFilter::parse(t).ok_or_else(|| codes::msg(codes::FILTER_OPTION, format!("--filter `{}`: no text", s)))
    }

    /// The filter in words, for its chip.
    pub fn label(&self) -> String {
        let cols = raw_columns();
        let what = match (self.col.and_then(|c| cols.get(c)), self.text.is_empty()) {
            (Some(c), true) => format!("{} is empty", c),
            (Some(c), false) => format!("{}: {}", c, self.text),
            (None, _) => self.text.clone(),
        };
        format!("{} {}", if self.negate { "−" } else { "+" }, what)
    }

    /// Whether a row passes: `lower` is its text in lower case, `fields`
    /// its columns (lower case too).
    fn passes(&self, lower: &str, fields: &[std::borrow::Cow<str>]) -> bool {
        let hit = match self.col {
            Some(c) => {
                let v = fields.get(c).map(|v| v.trim()).unwrap_or("");
                if self.text.is_empty() { v.is_empty() } else { v.contains(&self.text) }
            }
            None => lower.contains(&self.text),
        };
        hit != self.negate
    }
}

/// Whether a row (its text as the file has it) holds the find box and
/// passes every filter.
pub(super) fn row_passes(text: &str, find: &str, filters: &[RowFilter]) -> bool {
    let lower = text.to_lowercase();
    if !find.is_empty() && !lower.contains(find) {
        return false;
    }
    if filters.is_empty() {
        return true;
    }
    let mut fields: Vec<std::borrow::Cow<str>> = Vec::with_capacity(20);
    crate::graph_hunt_common::engine::split_csv_into(&lower, &mut fields);
    filters.iter().all(|f| f.passes(&lower, &fields))
}

/// The name a row of the timeline is drawn under: the same from frame to
/// frame, wherever the row is on screen.
pub(super) fn row_id(row: (u16, u32)) -> egui::Id {
    egui::Id::new(("timeline-row", row.0, row.1))
}

/// Where the rows must be scrolled to for row `idx` to be whole in sight,
/// when they are at `offset` and `height` of them shows: None when it
/// already is. The least move: a row above comes to the top, one below to
/// the bottom. Before the first frame (no height yet) the row goes near
/// the top.
pub(super) fn reveal_offset(idx: usize, row_h: f32, offset: f32, height: f32) -> Option<f32> {
    let top = idx as f32 * row_h;
    if height <= row_h {
        return Some((top - 3.0 * row_h).max(0.0));
    }
    if top < offset {
        Some(top)
    } else if top + row_h > offset + height {
        Some(top + row_h - height)
    } else {
        None
    }
}

/// `--select`: a row by its line in the file, `LINE` or `FILE:LINE` (the
/// header is line 1, the first row 2), as `--rows` names them, but one.
pub(crate) fn parse_select(text: &str) -> Result<(u16, u32), String> {
    use crate::view::codes;
    let t = text.trim();
    let (file, line) = match t.split_once(':') {
        Some((f, l)) => (f.trim().parse::<u16>().ok().filter(|f| *f >= 1), l.trim()),
        None => (Some(1), t),
    };
    match (file, line.parse::<u32>().ok().filter(|l| *l >= 2)) {
        (Some(f), Some(l)) => Ok((f - 1, l - 2)),
        _ => Err(codes::msg(codes::SELECT_OPTION, format!("--select {}: not a row of a timeline. It is one line of the file, LINE or FILE:LINE (the header is line 1, the first row 2): --select 57, or --select 2:57 for the second -f", text))),
    }
}

/// How a step of the keys moves the row picked.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum RowStep {
    By(i64),
    First,
    Last,
}

/// The row a step of the keys picks, among `n` rows shown: from the one
/// picked (`at`), or with none picked from the first in sight (`top`).
/// It stops at the ends; None when there is no row.
pub(super) fn step_row(n: usize, at: Option<usize>, top: usize, step: RowStep) -> Option<usize> {
    if n == 0 {
        return None;
    }
    let last = n - 1;
    Some(match (step, at) {
        (RowStep::First, _) => 0,
        (RowStep::Last, _) => last,
        (RowStep::By(_), None) => top.min(last),
        (RowStep::By(d), Some(i)) => (i as i64 + d).clamp(0, last as i64) as usize,
    })
}

/// The detail of the row picked in the timeline: its 19 columns as the
/// file has them, and what the analyst is writing on it. It is of the row
/// until another is picked: nothing has to be held, hovered or kept open
/// for it to stay.
pub(super) struct RowPanel {
    pub row: (u16, u32),
    /// the 19 columns; empty when the row could not be read
    pub fields: Vec<String>,
    /// a verdict chosen and not written yet
    pub pending: Option<u8>,
    /// the notes box, and the notes the file has
    pub notes: String,
    pub notes_saved: String,
    /// what came of the last writing, or of reading the row; and whether it failed
    pub msg: String,
    pub failed: bool,
}

impl RowPanel {
    /// The verdict the file has on the row.
    pub fn verdict(&self) -> u8 {
        self.fields.get(17).map_or(0, |v| crate::view::store::verdict_code(v.trim()))
    }

    /// Something chosen or typed that the file does not have yet.
    pub fn dirty(&self) -> bool {
        self.pending.is_some_and(|v| v != self.verdict()) || self.notes.trim() != self.notes_saved.trim()
    }
}

/// A narrowing of the Timeline's rows under way on a thread of its own.
pub(super) struct NarrowJob {
    /// what the rows are for: the same key the rows shown are kept under
    key: (String, usize, usize, u64),
    rx: std::sync::mpsc::Receiver<Result<Vec<(u16, u32)>, String>>,
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// bytes of the files read so far
    done: std::sync::Arc<std::sync::atomic::AtomicU64>,
    total: u64,
    rows: usize,
    started: std::time::Instant,
}

/// The rows of these files that the scope (rows in the files' order, when
/// there is one) and the filters leave, read from the files once. `done`
/// counts the bytes read; None when `cancel` was set meanwhile.
pub(super) fn narrow_rows(files: &[(u16, String, u64)], scope: Option<&[(u16, u32)]>, find: &str, filters: &[RowFilter], cancel: &std::sync::atomic::AtomicBool, done: &std::sync::atomic::AtomicU64) -> Result<Option<Vec<(u16, u32)>>, String> {
    use std::sync::atomic::Ordering::Relaxed;
    let mut out = Vec::new();
    for (f, path, len) in files {
        let within: Option<&[(u16, u32)]> = scope.map(|s| {
            let a = s.partition_point(|r| r.0 < *f);
            let b = s.partition_point(|r| r.0 <= *f);
            &s[a..b]
        });
        if within.is_some_and(|w| w.is_empty()) {
            done.fetch_add(*len, Relaxed);
            continue;
        }
        let rd = std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(path).map_err(|e| format!("{}: {}", path, e))?);
        let (mut next, mut read) = (0usize, 0u64);
        // line 0 of the file is the header: data row k is file line k + 1
        for (k, line) in crate::csv_out::records(rd).enumerate() {
            let line = line.map_err(|e| format!("{}: {}", path, e))?;
            read += line.len() as u64 + 1;
            if k % 4096 == 0 {
                if cancel.load(Relaxed) {
                    return Ok(None);
                }
                done.fetch_add(std::mem::take(&mut read), Relaxed);
            }
            if k == 0 {
                continue;
            }
            let row = (k - 1) as u32;
            if let Some(w) = within {
                while next < w.len() && w[next].1 < row {
                    next += 1;
                }
                if next >= w.len() {
                    break;
                }
                if w[next].1 != row {
                    continue;
                }
            }
            if row_passes(line.trim_end_matches(['\r', '\n']), find, filters) {
                out.push((*f, row));
            }
        }
    }
    Ok(Some(out))
}

/// The rows the table is narrowed to: those of a connection or of a host.
pub(super) struct TableScope {
    pub label: String,
    pub rows: Vec<(u16, u32)>,
}

enum RowAct {
    Select((u16, u32)),
    /// Ctrl + click: one more row, or one fewer
    Toggle((u16, u32)),
    /// Shift + click: every row from the one picked to this one
    Range((u16, u32)),
    /// exactly the rows picked (or this one), in the graph
    Exact((u16, u32)),
    /// the rows picked (or this one), in agentc00pr's viewer
    Agent((u16, u32)),
    Graph((u16, u32)),
    /// the row (or the rows picked, when it is one of them) as the file has them
    Copy((u16, u32)),
    /// the value of one cell
    CopyCell(String),
    Connection((u16, u32)),
}

/// What Ctrl + C copies in the timeline: the rows picked, when nothing else
/// takes the keys (a text field with the focus, text selected in a label,
/// which egui copies itself).
pub(super) fn copy_key_takes_rows(pressed: bool, focused_widget: bool, label_selection: bool, picked: bool) -> bool {
    pressed && !focused_widget && !label_selection && picked
}

/// Rows as their files have them, one line each, in the order given; each
/// run of rows of the same file is read in one pass.
pub(super) fn rows_text(store: &Store, rows: &[(u16, u32)]) -> std::io::Result<String> {
    let mut out: Vec<String> = Vec::with_capacity(rows.len());
    let mut i = 0;
    while i < rows.len() {
        let file = rows[i].0;
        let j = rows[i..].iter().position(|r| r.0 != file).map_or(rows.len(), |p| i + p);
        let lines: Vec<u32> = rows[i..j].iter().map(|r| r.1).collect();
        out.extend(store.raw_texts(file, &lines)?);
        i = j;
    }
    Ok(out.join("\n"))
}

/// One field as CSV writes it.
fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// A name for a file out of a label.
fn file_label(label: &str) -> String {
    let s: String = label.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).collect();
    let s = s.trim_matches('_').to_string();
    let cut: String = s.chars().take(60).collect();
    if cut.is_empty() { "rows".to_string() } else { cut }
}

/// Write these rows to `path` as a timeline of their own: the header and
/// each record exactly as the file has them when the rows come from files
/// with one header; else in the 19 columns every layout is read as.
/// Nothing is added: the copy has the columns of the timeline and no other.
pub(super) fn write_rows(store: &Store, rows: &[(u16, u32)], path: &std::path::Path) -> std::io::Result<usize> {
    use std::io::Write;
    let mut files: Vec<u16> = rows.iter().map(|r| r.0).collect();
    files.sort_unstable();
    files.dedup();
    let headers: Vec<String> = files.iter().map(|f| store.header_text(*f)).collect::<std::io::Result<Vec<String>>>()?;
    let bare = |h: &str| h.trim_start_matches('\u{feff}').to_string();
    let same = headers.windows(2).all(|w| bare(&w[0]) == bare(&w[1]));
    let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
    if same && !headers.is_empty() {
        writeln!(out, "{}", headers[0])?;
        let mut k = 0usize;
        while k < rows.len() {
            let f = rows[k].0;
            let mut j = k;
            while j < rows.len() && rows[j].0 == f {
                j += 1;
            }
            let lines: Vec<u32> = rows[k..j].iter().map(|r| r.1).collect();
            for text in store.raw_texts(f, &lines)? {
                writeln!(out, "{}", text)?;
            }
            k = j;
        }
    } else {
        writeln!(out, "{}", crate::csv_out::HEADER)?;
        for (f, l) in rows {
            let fields = store.raw_row(*f, *l)?;
            writeln!(out, "{}", fields.iter().map(|s| csv_field(s)).collect::<Vec<_>>().join(","))?;
        }
    }
    out.flush()?;
    Ok(rows.len())
}

impl Viewer {
    /// The programs a timeline opens in: found once, on first use.
    /// A copy of these rows (the timeline's own columns), opened in a
    /// program of the list, or in the system's CSV application.
    pub(super) fn rows_in_program(&mut self, rows: &[(u16, u32)], label: &str, viewer: Option<usize>) {
        let path = match self.write_rows_copy(rows, label) {
            Ok(p) => p,
            Err(e) => {
                self.status = format!("Cannot write the copy of the rows: {}", e);
                return;
            }
        };
        let apps = self.viewer_list();
        let (name, r) = match viewer.and_then(|i| apps.get(i)) {
            Some(a) => (a.name.clone(), viewers::launch(a, &path, None)),
            None => ("the system's application".to_string(), super::ingest::open_external(&path)),
        };
        self.status = match r {
            Ok(()) => format!("Opened {} row(s) of {} in {} ({})", rows.len(), label, name, path),
            Err(e) => format!("Cannot open {} in {}: {}", path, name, e),
        };
    }

    pub(super) fn viewer_list(&mut self) -> Vec<ViewerApp> {
        if self.viewer_apps.is_none() {
            self.viewer_apps = Some(viewers::all());
        }
        self.viewer_apps.clone().unwrap_or_default()
    }

    /// The rows shown (file, row): every row of the open files, or the
    /// rows the table is narrowed to, that hold the find box; cached.
    /// Whether the rows of the Timeline are being narrowed away from the window.
    pub(super) fn table_filtering(&self) -> bool {
        self.table_narrow.is_some()
    }

    /// The rows of the Timeline: every row, or the ones the scope and the
    /// filters leave. Narrowing reads the rows from the files, so it costs
    /// by the row: up to [`Viewer::table_sync_max`] rows it is done here,
    /// in the frame; past that a thread does it, the rows shown stay the
    /// ones they were until it ends, and the bar over the table says how far
    /// it is, with a Cancel that puts the filters back as they were.
    pub(super) fn table_raw_rows(&mut self) -> std::rc::Rc<Vec<(u16, u32)>> {
        let key = (String::new(), self.store.files.len(), self.store.rows_total, self.table_scope_gen);
        if self.table_raw_key == key {
            return self.table_raw_rows.clone();
        }
        // a narrowing under way for rows that are no longer the ones wanted
        if self.table_narrow.as_ref().is_some_and(|j| j.key != key) {
            self.stop_narrowing();
        }
        let filters = self.table_filters.clone();
        let plain = key.0.is_empty() && filters.is_empty();
        let to_read = match &self.table_scope {
            Some(sc) => sc.rows.len(),
            None => self.store.rows_total,
        };
        if !plain && to_read > self.table_sync_max {
            if self.table_narrow.is_none() {
                self.table_narrow = Some(self.start_narrowing(key.clone(), filters));
            }
            let job = self.table_narrow.as_ref().unwrap();
            match job.rx.try_recv() {
                Ok(Ok(out)) => {
                    self.table_narrow = None;
                    self.install_table_rows(out, key);
                }
                Ok(Err(e)) => {
                    self.table_narrow = None;
                    self.status = format!("Cannot read the timeline to filter it: {}", e);
                    self.install_table_rows(Vec::new(), key);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.table_narrow = None;
                    self.status = "The filtering stopped before it ended".to_string();
                    self.install_table_rows(Vec::new(), key);
                }
            }
            return self.table_raw_rows.clone();
        }
        let mut out = Vec::new();
        match &self.table_scope {
            Some(sc) if plain => out = sc.rows.clone(),
            Some(sc) => {
                let mut k = 0usize;
                while k < sc.rows.len() {
                    let f = sc.rows[k].0;
                    let mut j = k;
                    while j < sc.rows.len() && sc.rows[j].0 == f {
                        j += 1;
                    }
                    let lines: Vec<u32> = sc.rows[k..j].iter().map(|r| r.1).collect();
                    match self.store.raw_texts(f, &lines) {
                        Ok(texts) => out.extend(lines.iter().zip(texts).filter(|(_, t)| row_passes(t, &key.0, &filters)).map(|(l, _)| (f, *l))),
                        Err(e) => self.status = format!("Cannot read {}: {}", self.store.files[f as usize].path, e),
                    }
                    k = j;
                }
            }
            None => {
                for f in 0..self.store.files.len() as u16 {
                    if plain {
                        out.extend((0..self.store.file_rows(f) as u32).map(|l| (f, l)));
                    } else {
                        match self.store.file_rows_where(f, &|t| row_passes(t, &key.0, &filters)) {
                            Ok(v) => out.extend(v.into_iter().map(|l| (f, l))),
                            Err(e) => self.status = format!("Cannot read {}: {}", self.store.files[f as usize].path, e),
                        }
                    }
                }
            }
        }
        self.install_table_rows(out, key);
        self.table_raw_rows.clone()
    }

    /// These rows are the ones the Timeline shows from now on.
    fn install_table_rows(&mut self, out: Vec<(u16, u32)>, key: (String, usize, usize, u64)) {
        // the row picked stays picked while it is among the rows shown (a
        // filter added or taken off does not lose the place); the rows are
        // in the files' order, so each is looked for by halves
        if self.table_sel.is_some_and(|s| out.binary_search(&s).is_err()) {
            self.table_sel = None;
        }
        self.table_multi.retain(|r| out.binary_search(r).is_ok());
        self.table_reveal = true;
        self.table_raw_longest = out.iter().map(|r| r.1).max().unwrap_or(0);
        self.table_raw_rows = std::rc::Rc::new(out);
        self.table_raw_cache.clear();
        self.table_raw_key = key;
        self.table_shown = (self.table_filters.clone(), self.table_scope.as_ref().map(|s| TableScope { label: s.label.clone(), rows: s.rows.clone() }));
    }

    /// A thread that reads the rows and keeps the ones the scope and the
    /// filters leave.
    fn start_narrowing(&self, key: (String, usize, usize, u64), filters: Vec<RowFilter>) -> NarrowJob {
        let files: Vec<(u16, String, u64)> = self.store.files.iter().enumerate().map(|(k, f)| (k as u16, f.path.clone(), f.len)).collect();
        let total: u64 = files.iter().map(|f| f.2).sum();
        let scope = self.table_scope.as_ref().map(|s| s.rows.clone());
        let rows = scope.as_ref().map_or(self.store.rows_total, |s| s.len());
        let (cancel, done) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)));
        let (tx, rx) = std::sync::mpsc::channel();
        let (c2, d2, find) = (cancel.clone(), done.clone(), key.0.clone());
        let spawned = std::thread::Builder::new().name("masstin-filter".into()).spawn(move || {
            if let Some(r) = narrow_rows(&files, scope.as_deref(), &find, &filters, &c2, &d2).transpose() {
                let _ = tx.send(r);
            }
        });
        if let Err(e) = spawned {
            // no thread to be had: said, instead of a bar that never ends
            let (tx2, rx2) = std::sync::mpsc::channel();
            let _ = tx2.send(Err(format!("no thread could be started: {}", e)));
            return NarrowJob { key, rx: rx2, cancel, done, total, rows, started: std::time::Instant::now() };
        }
        NarrowJob { key, rx, cancel, done, total, rows, started: std::time::Instant::now() }
    }

    /// The narrowing under way is told to stop; its thread ends at its next look.
    fn stop_narrowing(&mut self) {
        if let Some(job) = self.table_narrow.take() {
            job.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Cancel on the bar: the narrowing stops and the filters and the scope
    /// go back to the ones of the rows shown.
    pub(super) fn cancel_narrowing(&mut self) {
        if self.table_narrow.is_none() {
            return;
        }
        self.stop_narrowing();
        self.table_filters = self.table_shown.0.clone();
        self.table_scope = self.table_shown.1.as_ref().map(|s| TableScope { label: s.label.clone(), rows: s.rows.clone() });
        // the rows shown are the ones of these filters: nothing to read again
        self.table_scope_gen += 1;
        self.table_raw_key.3 = self.table_scope_gen;
        self.status = "Filtering cancelled: the rows are the ones shown before".to_string();
    }

    /// How far the narrowing under way is, 0 to 1, and how many rows it reads.
    pub(super) fn narrowing_progress(&self) -> Option<(f32, usize, f32)> {
        let j = self.table_narrow.as_ref()?;
        let done = j.done.load(std::sync::atomic::Ordering::Relaxed);
        Some((if j.total == 0 { 0.0 } else { (done as f32 / j.total as f32).clamp(0.0, 1.0) }, j.rows, j.started.elapsed().as_secs_f32()))
    }

    /// The width each column needs for what it holds among the rows shown,
    /// at the size of text in use: its longest value, and of its name as
    /// much as a short name takes (a long name over short values is cut,
    /// and read whole on hover). Read off a sample of the rows, once per
    /// set of rows and size of text.
    fn fitted_widths(&mut self, ui: &egui::Ui, rows: &[(u16, u32)]) -> [f32; 19] {
        let font = self.table_look.font;
        let key = (self.table_raw_key.clone(), font.to_bits());
        if let Some((k, w)) = &self.table_fit {
            if *k == key {
                return *w;
            }
        }
        // The value each column is made to fit, by its characters: the one
        // 19 of 20 are no longer than. Made to fit its longest value, a
        // column is as wide as the one row in a thousand that has a path
        // in it, and empty in all the others; that value is cut, and the
        // column dragged when it is the one wanted.
        let mut values: Vec<Vec<String>> = vec![Vec::new(); 19];
        let step = (rows.len() / FIT_SAMPLE).max(1);
        for r in rows.iter().step_by(step).take(FIT_SAMPLE) {
            let Ok(fields) = self.store.raw_row(r.0, r.1) else { continue };
            for (c, v) in fields.into_iter().enumerate().take(19) {
                values[c].push(v);
            }
        }
        let longest: Vec<String> = values.into_iter().map(|mut v| fit_value(&mut v)).collect();
        let cols = raw_columns();
        let (name_room, most) = (font * 7.0, font * 30.0);
        let mut out = [0.0f32; 19];
        for c in 0..19 {
            let value = if longest[c].is_empty() { 0.0 } else { ui.painter().layout_no_wrap(longest[c].clone(), FontId::proportional(font), TEXT).size().x };
            let name = ui.painter().layout_no_wrap(cols[c].to_string(), FontId::monospace(font - 1.5), TEXT).size().x;
            // a little over the measure: the sample is not every row
            out[c] = (value * 1.04 + 2.0).min(most).max(name.min(name_room)).ceil();
        }
        self.table_fit = Some((key, out));
        out
    }

    /// One more filter on the timeline (the same one twice is once).
    pub(super) fn add_table_filter(&mut self, f: RowFilter) {
        if !self.table_filters.contains(&f) {
            self.table_filters.push(f);
            self.table_scope_gen += 1;
        }
    }

    /// Timeline mode on these rows only.
    pub(super) fn show_rows_in_timeline(&mut self, label: String, mut rows: Vec<(u16, u32)>) {
        rows.sort_unstable();
        rows.dedup();
        self.status = format!("Timeline: {} row(s) of {}", rows.len(), label);
        self.table_scope = Some(TableScope { label, rows });
        self.table_scope_gen += 1;
        self.table_find.clear();
        self.show_table = true;
    }

    pub(super) fn rows_of_graph_edge(&self, k: usize) -> Vec<(u16, u32)> {
        self.graph.edges[k].rows.iter().map(|&ei| (self.store.edges[ei as usize].file, self.store.edges[ei as usize].line)).collect()
    }

    pub(super) fn graph_edge_label(&self, k: usize) -> String {
        let e = &self.graph.edges[k];
        let who = match e.user {
            Some(u) => format!(" as {}", self.store.users.name(u)),
            None => String::new(),
        };
        format!("{} -> {}{}", self.store.hosts.name(e.src), self.store.hosts.name(e.dst), who)
    }

    /// The rows of a connection of the graph, in the timeline.
    pub(super) fn timeline_of_edge(&mut self, k: usize) {
        if k >= self.graph.edges.len() {
            return;
        }
        let (label, rows) = (self.graph_edge_label(k), self.rows_of_graph_edge(k));
        self.show_rows_in_timeline(label, rows);
    }

    /// The rows of every connection of a host that the graph shows, in the
    /// timeline.
    pub(super) fn timeline_of_node(&mut self, i: usize) {
        let Some(n) = self.graph.nodes.get(i) else { return };
        let host = n.host;
        let rows: Vec<(u16, u32)> = (0..self.graph.edges.len()).filter(|&k| self.graph.edges[k].src == host || self.graph.edges[k].dst == host).flat_map(|k| self.rows_of_graph_edge(k)).collect();
        let label = self.store.hosts.name(host).to_string();
        self.show_rows_in_timeline(label, rows);
    }

    /// The connection of the graph a row belongs to, if the graph shows it.
    fn graph_edge_of_row(&self, row: (u16, u32)) -> Result<usize, &'static str> {
        let ei = self.store.edge_at(row.0, row.1).ok_or("this row has no origin: the graph does not draw it")? as u32;
        match &self.row_edge_map {
            Some(map) => map.get(&ei).map(|k| *k as usize),
            None => self.graph.edges.iter().position(|g| g.rows.contains(&ei)),
        }
        .ok_or("the connection of this row is not in the graph as it is filtered now (try Everything, or clear the filters)")
    }

    /// Which connection of the graph each row is drawn in: made once per
    /// graph, so picking a row (and walking the rows with the keys) does
    /// not search every connection each time.
    fn ensure_row_edge_map(&mut self) {
        if self.row_edge_map.is_none() {
            let mut map: HashMap<u32, u32> = HashMap::with_capacity(self.graph.events.len());
            for (k, g) in self.graph.edges.iter().enumerate() {
                for &ei in &g.rows {
                    map.entry(ei).or_insert(k as u32);
                }
            }
            self.row_edge_map = Some(map);
        }
    }

    /// A row picked in the timeline: its connection in the inspector, when
    /// the graph has it.
    pub(super) fn pick_row(&mut self, row: (u16, u32)) {
        self.table_sel = Some(row);
        self.ensure_row_edge_map();
        // (its rows are read when the inspector draws the connection, not
        // here: walking the timeline with the keys reads one row, not 300)
        if let Ok(k) = self.graph_edge_of_row(row) {
            self.selected = Some(Sel::Edge(k));
            self.tab = Tab::Selection;
        }
    }

    /// Exactly these rows in the graph: one edge per row (ungrouped), the
    /// hosts they name and nothing else, whatever the filters say. Rows
    /// without an origin have no edge to draw.
    pub(super) fn rows_to_graph_view(&mut self, rows: &[(u16, u32)]) {
        let mut edges: Vec<u32> = rows.iter().filter_map(|r| self.store.edge_at(r.0, r.1)).map(|e| e as u32).collect();
        edges.sort_unstable();
        edges.dedup();
        let asked = rows.len();
        if edges.is_empty() {
            self.status = format!("Of the {} row(s) selected none names an origin other than its destination: the graph has nothing to draw of them", asked);
            return;
        }
        let n = edges.len();
        self.overlay = Some(Overlay { title: format!("{} row(s) selected in the timeline", n), edges, labels: HashMap::new(), hops: HashMap::new(), exact: true });
        self.selected = None;
        self.show_table = false;
        self.fit_pending = true;
        self.requery(true);
        let left = if asked > n { format!(" ({} of the {} selected have no origin and are not drawn)", asked - n, asked) } else { String::new() };
        self.status = format!("Graph: exactly the {} row(s) selected, one edge per row{}", n, left);
    }

    /// Exactly the events these conditions name (`--event`), in the graph:
    /// the events of any of them, one edge each.
    pub(super) fn events_to_graph_view(&mut self, conds: &[String]) {
        let mut parsed: Vec<EventCond> = Vec::new();
        for c in conds {
            match parse_event(c) {
                Ok(p) => parsed.push(p),
                Err(e) => {
                    self.status = e;
                    return;
                }
            }
        }
        let mut hit = vec![0usize; parsed.len()];
        let mut edges: Vec<u32> = Vec::new();
        for (ei, e) in self.store.edges.iter().enumerate() {
            let mut any = false;
            for (k, c) in parsed.iter().enumerate() {
                if c.t.is_some_and(|t| t != e.t) {
                    continue;
                }
                // the account asked for, by its name (the row's domain is not asked
                // about unless the name carries one: `alice@DEV`)
                if !c.user.is_empty() {
                    let have = self.store.users.name(e.user);
                    let asked = crate::graph_hunt_common::account::account_shown(&c.user, "", "");
                    let same = if asked.contains('@') { have.eq_ignore_ascii_case(&asked) } else { have.split('@').next().unwrap_or(have).eq_ignore_ascii_case(&asked) };
                    if !same {
                        continue;
                    }
                }
                if !c.origin.is_empty() && !host_answers(&self.store.aliases[e.src as usize], &c.origin) {
                    continue;
                }
                if !c.destination.is_empty() && !host_answers(&self.store.aliases[e.dst as usize], &c.destination) {
                    continue;
                }
                // the instant itself, when it was given: read off the row
                if !c.fraction.is_empty() {
                    let raw = self.store.raw_row(e.file, e.line).ok().and_then(|r| r.into_iter().next()).unwrap_or_default();
                    let got: String = raw.get(19..).and_then(|r| r.strip_prefix('.')).map(|r| r.chars().take_while(|ch| ch.is_ascii_digit()).collect::<String>()).unwrap_or_default();
                    if got.trim_end_matches('0') != c.fraction {
                        continue;
                    }
                }
                hit[k] += 1;
                any = true;
            }
            if any {
                edges.push(ei as u32);
            }
        }
        let unanswered = hit.iter().filter(|h| **h == 0).count();
        if edges.is_empty() {
            self.status = format!("None of the {} event(s) asked for is in the graph of this timeline: no row with an origin answers (the time is UTC; an event from a host to itself has no edge)", parsed.len());
            return;
        }
        let n = edges.len();
        self.overlay = Some(Overlay { title: format!("{} event(s) asked for", n), edges, labels: HashMap::new(), hops: HashMap::new(), exact: true });
        self.selected = None;
        self.show_table = false;
        self.fit_pending = true;
        self.requery(true);
        let left = if unanswered > 0 { format!(" ({} of the {} asked for have no event with an origin here)", unanswered, parsed.len()) } else { String::new() };
        self.status = format!("Graph: exactly the {} event(s) that answer to the {} asked for, one edge per event{}", n, parsed.len(), left);
    }

    /// From a row to its connection in the graph. A connection the graph
    /// does not show as it is filtered now is brought in with the
    /// neighbourhood of its origin.
    pub(super) fn row_to_graph(&mut self, row: (u16, u32)) {
        self.table_sel = Some(row);
        let mut found = self.graph_edge_of_row(row);
        let mut widened = false;
        if found.is_err() {
            if let Some(ei) = self.store.edge_at(row.0, row.1) {
                let origin = self.store.hosts.name(self.store.edges[ei].src).to_string();
                self.draft.view = View::Around;
                self.draft.around = origin;
                self.requery(false);
                found = self.graph_edge_of_row(row);
                widened = found.is_ok();
            }
        }
        match found {
            Ok(k) if widened => {
                self.selected = Some(Sel::Edge(k));
                self.tab = Tab::Selection;
                self.show_inspector = true;
                self.load_rows(k);
                self.show_table = false;
                self.status = format!("Graph: {} (the view was not showing it: now the neighbourhood of its origin)", self.graph_edge_label(k));
            }
            Ok(k) => {
                self.selected = Some(Sel::Edge(k));
                self.tab = Tab::Selection;
                self.show_inspector = true;
                self.load_rows(k);
                self.show_table = false;
                self.status = format!("Graph: {}", self.graph_edge_label(k));
            }
            // still not drawn (its kind of event is filtered out): the
            // graph on its origin, which is where the row happens
            Err(_) if self.store.edge_at(row.0, row.1).is_some() => {
                let ei = self.store.edge_at(row.0, row.1).unwrap();
                let src = self.store.edges[ei].src;
                if let Some(i) = self.graph.nodes.iter().position(|n| n.host == src) {
                    self.selected = Some(Sel::Node(i));
                    self.tab = Tab::Selection;
                    self.show_inspector = true;
                }
                self.show_table = false;
                self.status = format!("Line {}: the filters hide this row; the graph shows the neighbourhood of its origin, {}", row.1 + 2, self.store.hosts.name(src));
            }
            Err(why) => self.status = format!("Line {}: {}", row.1 + 2, why),
        }
    }

    /// Open what the timeline shows in a program: the rows on screen as a
    /// copy when the table is narrowed, else (or when asked) the file.
    pub(super) fn open_rows_in(&mut self, viewer: Option<usize>, whole: bool) {
        let narrowed = self.table_scope.is_some() || !self.table_filters.is_empty();
        let (path, line) = if whole || !narrowed {
            let f = self.table_sel.map(|s| s.0).unwrap_or(0);
            let Some(info) = self.store.files.get(f as usize) else { return };
            // line 1 of the file is the header
            (info.path.clone(), self.table_sel.filter(|s| s.0 == f).map(|s| s.1 + 2))
        } else {
            let rows = self.table_raw_rows();
            let filters = self.table_filters.iter().map(|f| f.label()).collect::<Vec<_>>().join(" ");
            let label = match &self.table_scope {
                Some(sc) if filters.is_empty() => sc.label.clone(),
                Some(sc) => format!("{} {}", sc.label, filters),
                None => filters,
            };
            match self.write_rows_copy(&rows, &label) {
                Ok(p) => (p, None),
                Err(e) => {
                    self.status = format!("Cannot write the copy of the rows: {}", e);
                    return;
                }
            }
        };
        let apps = self.viewer_list();
        let (name, r) = match viewer.and_then(|i| apps.get(i)) {
            Some(a) => (a.name.clone(), viewers::launch(a, &path, line)),
            None => ("the system's application".to_string(), super::ingest::open_external(&path)),
        };
        self.status = match r {
            Ok(()) => format!("Opened {} in {}", path, name),
            Err(e) => format!("Cannot open {} in {}: {}", path, name, e),
        };
    }

    /// The copy of these rows, next to nothing of the case: in the
    /// system's temporary folder, named after the timeline and the rows.
    /// The rows as the file has them, one line each, in the order given.
    pub(super) fn rows_text(&self, rows: &[(u16, u32)]) -> std::io::Result<String> {
        rows_text(&self.store, rows)
    }

    pub(super) fn write_rows_copy(&mut self, rows: &[(u16, u32)], label: &str) -> std::io::Result<String> {
        let dir = std::env::temp_dir().join(format!("masstin_view_{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let stem = self.store.files.first().and_then(|f| std::path::Path::new(&f.path).file_stem().map(|s| s.to_string_lossy().to_string())).unwrap_or_else(|| "timeline".to_string());
        let path = dir.join(format!("{}.{}.csv", stem, file_label(label)));
        write_rows(&self.store, rows, &path)?;
        Ok(path.to_string_lossy().to_string())
    }

    /// Timeline mode: the whole centre of the window.
    pub(super) fn timeline_view(&mut self, ui: &mut egui::Ui) {
        if self.store.files.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label(egui::RichText::new("No timeline open: Evidence > Open timeline…, or drop a CSV on the window").color(theme::MUTED));
            });
            return;
        }
        let ctx = ui.ctx().clone();
        self.sync_row_panel();
        let shown = self.table_raw_rows().len();
        let total = self.store.rows_total;
        let narrowed = self.table_scope.is_some() || !self.table_filters.is_empty();
        let apps = self.viewer_list();
        let mut clear_scope = false;
        let mut new_filter: Option<RowFilter> = None;
        let mut drop_filter: Option<usize> = None;
        let mut clear_filters = false;
        let mut open_req: Option<(Option<usize>, bool)> = None;
        let mut add_program = false;
        let mut to_agent = false;
        let mut forget: Option<String> = None;
        let mut reveal = false;
        egui::Frame::new().inner_margin(egui::Margin::symmetric(12, 8)).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                if let Some(sc) = &self.table_scope {
                    let chip = egui::Button::new(egui::RichText::new(format!("{}  {}   {}", ic::FUNNEL, sc.label, ic::X)).color(theme::ACCENT_INK)).fill(theme::ACCENT).corner_radius(CornerRadius::same(8)).min_size(Vec2::new(0.0, 26.0));
                    if ui.add(chip).on_hover_text("The timeline shows the rows of this only. Click to go back to every row").clicked() {
                        clear_scope = true;
                    }
                }
                // A filter, typed: of which column (or any), the text, and a tick
                // when it is the rows that do NOT hold it. Enter applies it; it
                // adds to the filters there and the box is free for the next.
                let cols = raw_columns();
                egui::ComboBox::from_id_salt("timeline-filter-column").width(130.0).height(520.0).selected_text(match self.table_find_col {
                    Some(c) => cols[c],
                    None => "any column",
                }).show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.table_find_col, None, "any column");
                    for (ci, name) in cols.iter().enumerate() {
                        ui.selectable_value(&mut self.table_find_col, Some(ci), *name);
                    }
                }).response.on_hover_text("The column the text is looked for in");
                let edit = ui.add(egui::TextEdit::singleline(&mut self.table_find).desired_width(180.0).hint_text(format!("{}  contains… (Enter applies)", ic::MAGNIFYING_GLASS)));
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.checkbox(&mut self.table_find_not, "does not contain").on_hover_text("Ticked: the rows that hold the text are left out");
                // (a column with no text is "the column is empty"; any column needs a text)
                let can = self.table_find_col.is_some() || !self.table_find.trim().is_empty();
                let add = ui.add_enabled(can, egui::Button::new(egui::RichText::new("Add filter").color(theme::ACCENT)).min_size(Vec2::new(0.0, 24.0))).on_hover_text("The same as Enter in the box").clicked();
                if can && (enter || add) {
                    new_filter = Some(RowFilter::new(self.table_find_col, &self.table_find, self.table_find_not));
                    self.table_find.clear();
                    self.table_find_not = false;
                    edit.request_focus();
                }
                let label = if narrowed { format!("{} of {} rows", shown, total) } else { format!("{} rows, all of the file(s)", shown) };
                ui.label(egui::RichText::new(label).color(theme::MUTED).size(12.5));
                // The buttons at the right end of the bar, when the bar has room
                // for them after the filter; on a bar too narrow (the detail of a
                // row open on a small window) they take a line of their own
                // instead of being drawn over the filter.
                let room = ui.available_width();
                let layout = if room < TOOLS_WIDTH {
                    ui.end_row();
                    egui::Layout::left_to_right(egui::Align::Center)
                } else {
                    egui::Layout::right_to_left(egui::Align::Center)
                };
                ui.allocate_ui_with_layout(Vec2::new(if room < TOOLS_WIDTH { TOOLS_WIDTH } else { room }, 26.0), layout, |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if ui.add(egui::Button::new(egui::RichText::new(ic::FOLDER_OPEN).size(14.0)).min_size(Vec2::new(30.0, 26.0))).on_hover_text("Show the timeline's file in its folder").clicked() {
                        reveal = true;
                    }
                    // the columns shown, and their widths as they came
                    let n_hidden = self.table_look.hidden.iter().filter(|h| **h).count();
                    ui.menu_button(if n_hidden > 0 { format!("{}  Columns ({} hidden)", ic::TABLE, n_hidden) } else { format!("{}  Columns", ic::TABLE) }, |ui| {
                        ui.set_min_width(230.0);
                        ui.label(egui::RichText::new("The columns of the file to show. Nothing changes in the file").color(theme::MUTED).small());
                        for (ci, name) in raw_columns().iter().enumerate() {
                            let mut on = !self.table_look.hidden[ci];
                            if ui.checkbox(&mut on, *name).changed() {
                                // the last one shown stays
                                if on || self.table_look.hidden.iter().filter(|h| !**h).count() > 1 {
                                    self.table_look.hidden[ci] = !on;
                                    self.table_look_dirty = true;
                                }
                            }
                        }
                        ui.separator();
                        if ui.button("Show every column").on_hover_text("Bring back every column that was hidden").clicked() {
                            self.table_look.hidden = [false; 19];
                            self.table_look_dirty = true;
                        }
                        if ui.button("Fit every column to what it holds").on_hover_text("Each column as wide as its values among the rows shown, and no wider: what a column is by itself. A column you dragged keeps your width until this").clicked() {
                            self.table_look.fixed = [false; 19];
                            self.table_look_dirty = true;
                        }
                    });
                    // the size of the text
                    if ui.add(egui::Button::new("A+").min_size(Vec2::new(30.0, 26.0))).on_hover_text("Larger text").clicked() {
                        self.table_look.set_font(self.table_look.font + 1.0);
                        self.table_look_dirty = true;
                    }
                    ui.label(egui::RichText::new(format!("{} pt", self.table_look.font)).color(theme::MUTED).size(12.0)).on_hover_text("The size of the timeline's text");
                    if ui.add(egui::Button::new("A-").min_size(Vec2::new(30.0, 26.0))).on_hover_text("Smaller text").clicked() {
                        self.table_look.set_font(self.table_look.font - 1.0);
                        self.table_look_dirty = true;
                    }
                    ui.menu_button(format!("{}  Open in…", ic::APP_WINDOW), |ui| {
                        ui.set_min_width(300.0);
                        if narrowed {
                            ui.label(egui::RichText::new(format!("The {} row(s) shown, as a copy with the timeline's own columns", shown)).color(theme::MUTED).small());
                            ui.checkbox(&mut self.table_open_whole, "The whole file instead").on_hover_text("Open the timeline itself, not a copy of the rows shown. A program that can go to a line (Visual Studio Code, Notepad++) opens it at the selected row");
                            ui.separator();
                        }
                        let whole = self.table_open_whole || !narrowed;
                        if icon_button(ui, ic::APP_WINDOW, "The system's CSV application").clicked() {
                            ui.close();
                            open_req = Some((None, whole));
                        }
                        for (i, a) in apps.iter().enumerate() {
                            ui.horizontal(|ui| {
                                if icon_button(ui, ic::APP_WINDOW, &a.name).on_hover_text(a.args.last().unwrap_or(&a.program)).clicked() {
                                    ui.close();
                                    open_req = Some((Some(i), whole));
                                }
                                if a.custom && ui.small_button(ic::X).on_hover_text("Take this program off the list").clicked() {
                                    forget = Some(a.args.last().cloned().unwrap_or_else(|| a.program.clone()));
                                }
                            });
                        }
                        ui.separator();
                        if icon_button(ui, ic::APP_WINDOW, "agentc00pr: into a case…").on_hover_text("The case workbench of the family. The timelines open here go into a case of agentc00pr, with the evidence they were read from").clicked() {
                            ui.close();
                            to_agent = true;
                        }
                        if icon_button(ui, ic::PLUS, "Add a program…").on_hover_text("Any program that opens a CSV: it stays on this list").clicked() {
                            ui.close();
                            add_program = true;
                        }
                    });
                });
            });
        });
        // the filters that add up, each a chip that takes it off
        if !self.table_filters.is_empty() {
            egui::Frame::new().inner_margin(egui::Margin { left: 12, right: 12, top: 0, bottom: 8 }).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                    ui.label(egui::RichText::new(format!("{}  filters", ic::FUNNEL)).color(theme::MUTED).size(12.0));
                    for (i, f) in self.table_filters.iter().enumerate() {
                        let color = if f.negate { EDGE_FAIL } else { theme::ACCENT };
                        let chip = egui::Button::new(egui::RichText::new(format!("{}   {}", f.label(), ic::X)).color(color).size(12.0)).fill(draw::fade(color, 0.14)).stroke(Stroke::new(1.0, draw::fade(color, 0.5))).corner_radius(CornerRadius::same(8));
                        if ui.add(chip).on_hover_text(if f.negate { "Rows that hold this are left out. Click to take the filter off" } else { "Only rows that hold this are shown. Click to take the filter off" }).clicked() {
                            drop_filter = Some(i);
                        }
                    }
                    if ui.add(egui::Button::new(egui::RichText::new("clear all").color(theme::MUTED).size(12.0)).frame(false)).clicked() {
                        clear_filters = true;
                    }
                });
            });
        }
        // a narrowing under way: how far it is, and a way out of it
        if let Some((part, rows, secs)) = self.narrowing_progress() {
            let mut cancel = false;
            egui::Frame::new().inner_margin(egui::Margin { left: 12, right: 12, top: 0, bottom: 8 }).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::ProgressBar::new(part).desired_width(220.0).desired_height(6.0).fill(theme::CYAN));
                    ui.label(egui::RichText::new(format!("Filtering {} rows… {:.0} %{}", group_digits(rows), part * 100.0, if secs >= 2.0 { format!(" · {:.0} s", secs) } else { String::new() })).color(theme::MUTED).small());
                    if ui.small_button("Cancel").on_hover_text("Stop reading the rows and go back to the ones shown, with the filters as they were").clicked() {
                        cancel = true;
                    }
                });
            });
            if cancel {
                self.cancel_narrowing();
            }
            // looked at again shortly: the thread says nothing to the window by itself
            ctx.request_repaint_after(std::time::Duration::from_millis(60));
        }
        theme::hairline(ui);
        let (act, from_rows) = self.timeline_rows(ui);
        // the look is kept once it is settled (not at every step of a drag)
        if self.table_look_dirty && !ui.input(|i| i.pointer.any_down()) {
            if let Err(e) = self.table_look.save() {
                self.status = e;
            }
            self.table_look_dirty = false;
        }
        if from_rows.is_some() {
            new_filter = from_rows;
        }
        if let Some(f) = new_filter {
            self.add_table_filter(f);
        }
        if let Some(i) = drop_filter {
            self.table_filters.remove(i);
            self.table_scope_gen += 1;
        }
        if clear_filters {
            self.table_filters.clear();
            self.table_scope_gen += 1;
        }

        if clear_scope {
            self.table_scope = None;
            self.table_scope_gen += 1;
        }
        let picked = self.table_sel.or_else(|| self.table_multi.iter().next().copied());
        let pressed = ctx.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy)));
        let focused = ctx.memory(|m| m.focused().is_some());
        let selecting = ctx.plugin::<egui::text_selection::LabelSelectionState>().lock().has_selection();
        let act = match (act, picked) {
            (None, Some(row)) if copy_key_takes_rows(pressed, focused, selecting, true) => Some(RowAct::Copy(row)),
            (a, _) => a,
        };
        if let Some(a) = act {
            self.row_act(&ctx, a);
        }
        if let Some((viewer, whole)) = open_req {
            self.open_rows_in(viewer, whole);
        }
        if to_agent {
            self.open_agentc00pr();
        }
        if add_program {
            if let Some(p) = rfd::FileDialog::new().set_title("A program to open timelines with").pick_file() {
                let p = p.to_string_lossy().to_string();
                let mut list = viewers::load_custom();
                if !list.contains(&p) {
                    list.push(p);
                }
                match viewers::save_custom(&list) {
                    Ok(()) => self.viewer_apps = None,
                    Err(e) => self.status = format!("Cannot keep the program: {}", e),
                }
            }
        }
        if let Some(p) = forget {
            let list: Vec<String> = viewers::load_custom().into_iter().filter(|x| x != &p).collect();
            if viewers::save_custom(&list).is_ok() {
                self.viewer_apps = None;
            }
        }
        if reveal {
            let f = self.table_sel.map(|s| s.0 as usize).unwrap_or(0);
            if let Some(info) = self.store.files.get(f) {
                if let Err(e) = super::ingest::reveal_in_folder(&info.path) {
                    self.status = format!("Cannot show {}: {}", info.path, e);
                }
            }
        }
    }

    /// What was asked of a row: by a click on it, its menu, or its panel.
    fn row_act(&mut self, ctx: &egui::Context, act: RowAct) {
        match act {
            RowAct::Select(row) => {
                self.table_multi.clear();
                self.pick_row(row)
            }
            RowAct::Toggle(row) => {
                // the row picked before is the first of the selection
                if self.table_multi.is_empty() {
                    if let Some(prev) = self.table_sel {
                        self.table_multi.insert(prev);
                    }
                }
                if !self.table_multi.remove(&row) {
                    self.table_multi.insert(row);
                }
                self.table_sel = Some(row);
                self.status = format!("Timeline: {} row(s) selected (right-click: show exactly them in the graph)", self.table_multi.len());
            }
            RowAct::Range(row) => {
                let shown = self.table_raw_rows();
                let anchor = self.table_sel.unwrap_or(row);
                if let (Ok(a), Ok(b)) = (shown.binary_search(&anchor), shown.binary_search(&row)) {
                    self.table_multi.extend(shown[a.min(b)..=a.max(b)].iter().copied());
                }
                self.status = format!("Timeline: {} row(s) selected (right-click: show exactly them in the graph)", self.table_multi.len());
            }
            RowAct::Exact(row) => {
                let rows: Vec<(u16, u32)> = if self.table_multi.contains(&row) { self.table_multi.iter().copied().collect() } else { vec![row] };
                self.rows_to_graph_view(&rows);
            }
            RowAct::Agent(row) => {
                let rows: Vec<(u16, u32)> = if self.table_multi.contains(&row) { self.table_multi.iter().copied().collect() } else { vec![row] };
                let what = if rows.len() > 1 { format!("the {} rows picked", rows.len()) } else { format!("line {}", row.1 + 2) };
                self.rows_to_agentc00pr(&rows, &what);
            }
            RowAct::Graph(row) => self.row_to_graph(row),
            RowAct::Copy(row) => {
                let mut rows: Vec<(u16, u32)> = if self.table_multi.contains(&row) && self.table_multi.len() > 1 { self.table_multi.iter().copied().collect() } else { vec![row] };
                rows.sort_unstable();
                match self.rows_text(&rows) {
                    Ok(t) => {
                        ctx.copy_text(t);
                        self.status = if rows.len() > 1 { format!("{} rows copied", rows.len()) } else { format!("Line {} copied", row.1 + 2) };
                    }
                    Err(e) => self.status = format!("Cannot read the row: {}", e),
                }
            }
            RowAct::CopyCell(value) => {
                self.status = format!("Copied: {}", value.chars().take(80).collect::<String>());
                ctx.copy_text(value);
            }
            RowAct::Connection(row) => match self.graph_edge_of_row(row) {
                Ok(k) => self.timeline_of_edge(k),
                Err(why) => self.status = format!("Line {}: {}", row.1 + 2, why),
            },
        }
    }

    /// The rows, in the file's 19 columns, read from the file as they
    /// scroll into view. The margin on the left is the row's line in its
    /// file (1 is the header), the number an editor shows.
    fn timeline_rows(&mut self, ui: &mut egui::Ui) -> (Option<RowAct>, Option<RowFilter>) {
        let look = self.table_look.clone();
        let row_h = look.row_height();
        let cols = raw_columns();
        let shown = look.shown();
        let gap = look.gap();
        let mut resize: Option<(usize, f32)> = None;
        let mut refit: Option<usize> = None;
        let mut hide: Option<usize> = None;
        // (the list is shared, not copied: a frame costs the rows in sight,
        // not the rows of the timeline)
        let rows = self.table_raw_rows();
        // every column as wide as what it holds among the rows shown (or as
        // the analyst dragged it), and the margin as wide as its longest line
        let fitted = self.fitted_widths(ui, &rows);
        let drawn = look.drawn(&fitted);
        let several_files = self.store.files.len() > 1;
        let longest = self.table_raw_longest as usize + 2;
        // the row picked, brought into sight when it was picked with the keys
        // or the rows changed under it: the least scroll that shows it whole
        let mut scroll_to: Option<f32> = None;
        if std::mem::take(&mut self.table_reveal) {
            if let Some(Ok(idx)) = self.table_sel.map(|s| rows.binary_search(&s)) {
                scroll_to = reveal_offset(idx, row_h, self.table_view.0, self.table_view.1);
            }
        }
        let gutter = {
            let text = if several_files { format!("{}:{}", self.store.files.len(), longest) } else { longest.to_string() };
            (ui.painter().layout_no_wrap(text, FontId::monospace(look.font - 1.0), TEXT).size().x + 4.0).ceil().max(look.font * 2.0)
        };
        let width: f32 = gutter + gap + shown.iter().map(|c| drawn[*c] + gap).sum::<f32>();
        if self.table_raw_cache.len() > 4000 {
            self.table_raw_cache.clear();
        }
        let several = self.store.files.len() > 1;
        let mut act: Option<RowAct> = None;
        let mut filter: Option<RowFilter> = None;
        egui::ScrollArea::both().id_salt("table-raw").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_min_width(width);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.add_sized([gutter, row_h], egui::Label::new(egui::RichText::new("line").size(look.font - 1.5).color(theme::DIM)).truncate()).on_hover_text("The row's line in its file (1 is the header). It is not a column of the timeline");
                ui.add_space(gap);
                // A column's name: a right click (or a click) opens what can be
                // done with the column: filter by a text it contains or does
                // not, hide it. The gap after it drags its width.
                for &ci in &shown {
                    let (name, w) = (cols[ci], drawn[ci]);
                    let on = self.table_filters.iter().any(|f| f.col == Some(ci));
                    // the name starts where the values start, and is cut where they end
                    let (cell, resp) = ui.allocate_exact_size(Vec2::new(w, row_h), Sense::click());
                    let color = if on { theme::ACCENT } else if resp.hovered() { TEXT } else { theme::MUTED };
                    let mut inner = ui.new_child(egui::UiBuilder::new().max_rect(cell).layout(egui::Layout::left_to_right(egui::Align::Center)));
                    inner.add(egui::Label::new(egui::RichText::new(name).size(look.font - 1.5).monospace().color(color)).truncate().selectable(false));
                    let resp = resp.on_hover_text(format!("{}: right click (or click) to filter by a text it contains or does not, or to hide the column. Drag its right edge for its width", name));
                    let open = (resp.clicked() || resp.secondary_clicked()).then_some(egui::SetOpenCommand::Toggle);
                    if open.is_some() {
                        // opened: an empty box, ready to be typed in
                        self.table_filter_draft = (ci, String::new());
                        self.table_filter_not = false;
                        self.table_filter_focus = true;
                    }
                    let mut menu = |ui: &mut egui::Ui| {
                        ui.set_min_width(260.0);
                        ui.label(theme::semibold(name, 12.5).color(TEXT));
                        ui.label(egui::RichText::new("the rows whose column contains…").color(theme::MUTED).small());
                        if let Some(f) = filter_box(ui, Some(ci), &mut self.table_filter_draft.1, &mut self.table_filter_not, &mut self.table_filter_focus) {
                            filter = Some(f);
                            ui.close();
                        }
                        ui.separator();
                        if icon_button(ui, ic::EYE_SLASH, "Hide this column").on_hover_text("Columns, on the bar above, brings it back").clicked() {
                            hide = Some(ci);
                            ui.close();
                        }
                        if icon_button(ui, ic::CORNERS_OUT, "Fit it to what it holds").on_hover_text("As wide as its values among the rows shown, and no wider (what it is unless you drag it)").clicked() {
                            refit = Some(ci);
                            ui.close();
                        }
                        theme::menu_help(ui, "A column of the timeline. Type a text and press Enter to keep only the rows whose column contains it; tick «does not contain» to leave them out instead. Filters add up, and each is a chip above the table that a click removes.");
                    };
                    // one menu, opened by either button of the mouse; a click inside it
                    // (in its box, to type) does not close it
                    egui::Popup::menu(&resp).open_memory(open).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(&mut menu);
                    // the handle of its width
                    let (grip, grip_resp) = ui.allocate_exact_size(Vec2::new(gap, row_h), Sense::drag());
                    let hot = grip_resp.hovered() || grip_resp.dragged();
                    if hot {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeHorizontal);
                    }
                    ui.painter().vline(grip.center().x, grip.y_range().shrink(3.0), Stroke::new(if hot { 2.0 } else { 1.0 }, if hot { theme::ACCENT } else { theme::BORDER }));
                    if grip_resp.dragged() {
                        resize = Some((ci, w + grip_resp.drag_delta().x));
                    }
                }
            });
            // a line under the names, close to them: the rows start right below
            {
                let r = ui.available_rect_before_wrap();
                let y = ui.cursor().top();
                ui.painter().hline(r.left()..=r.right(), y, Stroke::new(1.0, theme::BORDER));
                ui.add_space(3.0);
            }
            // (set here too: the rows that fit are counted with this spacing, and with
            // the default one fewer rows were drawn than the window has room for)
            ui.spacing_mut().item_spacing.y = 0.0;
            let mut area = egui::ScrollArea::vertical().id_salt("table-raw-rows").auto_shrink([false, false]);
            if let Some(y) = scroll_to {
                area = area.vertical_scroll_offset(y);
            }
            let mut first_in_sight = 0usize;
            let scrolled = area.show_rows(ui, row_h, rows.len(), |ui, range| {
                first_in_sight = range.start;
                ui.spacing_mut().item_spacing.y = 0.0;
                // a row is as tall as its text asks, not as a button is
                ui.spacing_mut().interact_size.y = row_h;
                for i in range {
                    let key = rows[i];
                    if !self.table_raw_cache.contains_key(&key) {
                        let fields = self.store.raw_row(key.0, key.1).unwrap_or_else(|e| vec![format!("cannot read the row: {}", e)]);
                        self.table_raw_cache.insert(key, fields);
                    }
                    let fields = &self.table_raw_cache[&key];
                    let r = ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        let num = if several { format!("{}:{}", key.0 + 1, key.1 + 2) } else { (key.1 + 2).to_string() };
                        ui.add_sized([gutter, row_h], egui::Label::new(egui::RichText::new(num).size(look.font - 1.0).monospace().color(theme::DIM)).selectable(false));
                        for &k in &shown {
                            let w = drawn[k];
                            let text = fields.get(k).map(|s| s.as_str()).unwrap_or("");
                            let color = match k {
                                0 | 3 | 4 | 11 => theme::MUTED,
                                13 | 16 => theme::DIM,
                                14 => match text {
                                    "significant" => SIGNIFICANT,
                                    "candidate" => CANDIDATE,
                                    _ => theme::MUTED,
                                },
                                2 if text == "FAILED_LOGON" => EDGE_FAIL,
                                _ => TEXT,
                            };
                            // a value starts at the left of its column: centred, every
                            // short value left its room empty on both sides
                            let (cell, _) = ui.allocate_exact_size(Vec2::new(w, row_h), Sense::hover());
                            if !text.is_empty() && ui.is_rect_visible(cell) {
                                let mut inner = ui.new_child(egui::UiBuilder::new().max_rect(cell).layout(egui::Layout::left_to_right(egui::Align::Center)));
                                inner.add(egui::Label::new(egui::RichText::new(text).size(look.font).color(color)).truncate().selectable(false));
                            }
                        }
                    });
                    let rect = r.response.rect.expand2(Vec2::new(4.0, 0.0));
                    let resp = ui.interact(rect, row_id(key), Sense::click());
                    let picked = self.table_sel == Some(key) || self.table_multi.contains(&key);
                    if picked {
                        ui.painter().rect_filled(rect, CornerRadius::ZERO, Color32::from_rgba_unmultiplied(theme::ACCENT.r(), theme::ACCENT.g(), theme::ACCENT.b(), 46));
                        // the one whose detail is in the panel, among the picked
                        if self.table_sel == Some(key) {
                            ui.painter().rect_filled(Rect::from_min_size(rect.left_top(), Vec2::new(3.0, rect.height())), CornerRadius::ZERO, theme::ACCENT);
                        }
                    } else if resp.hovered() {
                        ui.painter().rect_filled(rect, CornerRadius::ZERO, Color32::from_rgba_unmultiplied(255, 255, 255, 12));
                    } else if i % 2 == 1 {
                        ui.painter().rect_filled(rect, CornerRadius::ZERO, Color32::from_rgba_unmultiplied(255, 255, 255, 4));
                    }
                    if resp.clicked() {
                        let mods = ui.input(|i| i.modifiers);
                        act = Some(if mods.command { RowAct::Toggle(key) } else if mods.shift { RowAct::Range(key) } else { RowAct::Select(key) });
                    } else if resp.secondary_clicked() && !self.table_multi.contains(&key) {
                        // a right click on a row outside the selection is about that row
                        act = Some(RowAct::Select(key));
                    }
                    if resp.secondary_clicked() {
                        // the cell under the click: its column by where the pointer is
                        self.table_ctx_cell = resp.interact_pointer_pos().and_then(|p| look.column_at(p.x - (r.response.rect.left() + gutter + gap), &drawn)).map(|ci| (ci, fields.get(ci).cloned().unwrap_or_default()));
                        // its filter box starts with the cell's value, ready to be changed
                        if let Some((ci, v)) = &self.table_ctx_cell {
                            self.table_filter_draft = (*ci, v.trim().to_string());
                            self.table_filter_not = false;
                            self.table_filter_focus = true;
                        }
                    }
                    egui::Popup::context_menu(&resp).close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside).show(|ui| {
                        ui.set_min_width(250.0);
                        ui.label(egui::RichText::new(format!("line {}", key.1 + 2)).color(theme::MUTED).small());
                        // the cell clicked: keep only its value, or leave it out
                        if let Some((ci, value)) = self.table_ctx_cell.clone() {
                            let name = cols.get(ci).copied().unwrap_or("");
                            let _ = value;
                            ui.label(theme::semibold(name, 12.5).color(TEXT));
                            ui.label(egui::RichText::new("the rows whose column contains… (this cell's value, to change)").color(theme::MUTED).small());
                            if let Some(f) = filter_box(ui, Some(ci), &mut self.table_filter_draft.1, &mut self.table_filter_not, &mut self.table_filter_focus) {
                                ui.close();
                                filter = Some(f);
                            }
                            ui.separator();
                        }
                        if icon_button(ui, ic::GRAPH, "Show its connection in the graph").on_hover_text("Graph mode, with the connection of this row selected").clicked() {
                            ui.close();
                            act = Some(RowAct::Graph(key));
                        }
                        let n_sel = if self.table_multi.contains(&key) { self.table_multi.len() } else { 1 };
                        let label = if n_sel > 1 { format!("Show exactly these {} rows in the graph", n_sel) } else { "Show exactly this row in the graph".to_string() };
                        if icon_button(ui, ic::CROSSHAIR, &label).on_hover_text("A graph of the selection alone: one edge per row, ungrouped, and only the hosts they name. Ctrl + click and Shift + click pick several rows").clicked() {
                            ui.close();
                            act = Some(RowAct::Exact(key));
                        }
                        let label = if n_sel > 1 { format!("Show these {} rows in agentc00pr", n_sel) } else { "Show this row in agentc00pr".to_string() };
                        if icon_button(ui, ic::APP_WINDOW, &label).on_hover_text("agentc00pr's viewer on the case this timeline is in, showing only these rows: its filters, its notables, the other tools' rows of the same moment. A timeline that is in no case yet is taken to one first").clicked() {
                            ui.close();
                            act = Some(RowAct::Agent(key));
                        }
                        if icon_button(ui, ic::FUNNEL, "Only the rows of its connection").clicked() {
                            ui.close();
                            act = Some(RowAct::Connection(key));
                        }
                        ui.separator();
                        if let Some((ci, value)) = self.table_ctx_cell.clone() {
                            let name = cols.get(ci).copied().unwrap_or("");
                            if icon_button(ui, ic::LINK, &format!("Copy the cell ({})", name)).on_hover_text("This cell's value, as the file has it").clicked() {
                                ui.close();
                                act = Some(RowAct::CopyCell(value));
                            }
                        }
                        let label = if n_sel > 1 { format!("Copy these {} rows", n_sel) } else { "Copy the row".to_string() };
                        if icon_button(ui, ic::LINK, &label).on_hover_text("As the file has them, one line each. Ctrl + C copies the rows picked too").clicked() {
                            ui.close();
                            act = Some(RowAct::Copy(key));
                        }
                    });
                }
            });
            // (the first row drawn is the one cut by the top edge, or the one at it)
            self.table_view = (first_in_sight as f32 * row_h, scrolled.inner_rect.height());
        });
        if let Some((ci, w)) = resize {
            // a column dragged keeps the width it was given
            self.table_look.set_drawn_width(ci, w);
            self.table_look.fixed[ci] = true;
            self.table_look_dirty = true;
        }
        if let Some(ci) = refit {
            self.table_look.fixed[ci] = false;
            self.table_look_dirty = true;
        }
        if let Some(ci) = hide {
            // the last column shown stays
            if self.table_look.hidden.iter().filter(|h| !**h).count() > 1 {
                self.table_look.hidden[ci] = true;
                self.table_look_dirty = true;
            }
        }
        (act, filter)
    }
}

/// The names of the 19 columns and a row's values, one under the other,
/// each value whole: wrapped over as many lines as it takes, and text
/// that can be selected. A right click on a value filters by it or copies
/// it. Gives the filter asked for, if one was.
pub(super) fn fields_block(ui: &mut egui::Ui, salt: &str, names: &[&str], values: &[String], copied: &mut Option<String>) -> Option<RowFilter> {
    let mut filter = None;
    let name_w = 132.0;
    // the columns the row leaves empty take one line between them all
    let mut empty: Vec<&str> = Vec::new();
    ui.spacing_mut().item_spacing.y = 2.0;
    for (ci, name) in names.iter().enumerate() {
        let value = values.get(ci).map(|s| s.as_str()).unwrap_or("");
        if value.trim().is_empty() {
            empty.push(name);
            continue;
        }
        ui.push_id((salt, ci), |ui| {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let (cell, _) = ui.allocate_exact_size(Vec2::new(name_w, 17.0), Sense::hover());
                ui.painter().text(cell.left_top() + Vec2::new(0.0, 2.0), Align2::LEFT_TOP, *name, FontId::monospace(11.0), theme::MUTED);
                let color = match ci {
                    14 => match value {
                        "significant" => SIGNIFICANT,
                        "candidate" => CANDIDATE,
                        _ => TEXT,
                    },
                    17 => verdict_color(crate::view::store::verdict_code(value.trim())).unwrap_or(TEXT),
                    2 if value == "FAILED_LOGON" => EDGE_FAIL,
                    _ => TEXT,
                };
                let resp = ui.add(egui::Label::new(egui::RichText::new(value).color(color).size(12.5)).wrap());
                resp.context_menu(|ui| {
                    ui.set_min_width(230.0);
                    ui.label(egui::RichText::new(*name).monospace().small().color(theme::MUTED));
                    if icon_button(ui, ic::FUNNEL, "Only the rows with this value").on_hover_text("A filter on this column: the rows whose column contains this value").clicked() {
                        filter = Some(RowFilter::new(Some(ci), value, false));
                        ui.close();
                    }
                    if icon_button(ui, ic::EYE_SLASH, "Leave these rows out").on_hover_text("A filter on this column: the rows whose column contains this value are not shown").clicked() {
                        filter = Some(RowFilter::new(Some(ci), value, true));
                        ui.close();
                    }
                    if icon_button(ui, ic::LINK, "Copy the value").clicked() {
                        *copied = Some(value.to_string());
                        ui.close();
                    }
                });
            });
        });
    }
    if !empty.is_empty() {
        ui.add_space(2.0);
        ui.add(egui::Label::new(egui::RichText::new(format!("empty in this row: {}", empty.join(", "))).color(theme::DIM).size(11.0)).wrap());
    }
    filter
}

impl Viewer {
    /// The panel's row is the row picked: read when another is picked, and
    /// what was being written on the one left is kept for when it is
    /// picked again.
    pub(super) fn sync_row_panel(&mut self) {
        let Some(row) = self.table_sel else {
            if let Some(p) = self.row_panel.take() {
                self.keep_row_draft(p);
            }
            return;
        };
        if self.row_panel.as_ref().is_some_and(|p| p.row == row) {
            return;
        }
        if let Some(p) = self.row_panel.take() {
            self.keep_row_draft(p);
        }
        self.row_panel = Some(self.read_row_panel(row));
    }

    fn keep_row_draft(&mut self, p: RowPanel) {
        if p.dirty() {
            self.status = format!("Line {}: what you were writing on it is kept (not written to the timeline yet); pick the row again to go on", p.row.1 + 2);
            self.row_drafts.insert(p.row, (p.pending, p.notes));
        } else {
            self.row_drafts.remove(&p.row);
        }
    }

    fn read_row_panel(&mut self, row: (u16, u32)) -> RowPanel {
        use crate::view::codes;
        let mut p = match self.store.raw_row(row.0, row.1) {
            Ok(fields) => {
                let notes = fields.get(18).cloned().unwrap_or_default();
                RowPanel { row, fields, pending: None, notes: notes.clone(), notes_saved: notes, msg: String::new(), failed: false }
            }
            Err(e) => RowPanel { row, fields: Vec::new(), pending: None, notes: String::new(), notes_saved: String::new(), msg: codes::msg(codes::ROW_READ, format!("line {} cannot be read from its file: {}", row.1 + 2, e)), failed: true },
        };
        if let Some((pending, notes)) = self.row_drafts.get(&row).cloned() {
            p.pending = pending;
            p.notes = notes;
        }
        p
    }

    /// Why a mark cannot be written now, if it cannot: a hunt under way is
    /// rewriting these same files, and a mark written now would be lost
    /// when the hunt replaces them, or the other way round.
    pub(super) fn marks_blocked(&self) -> Option<String> {
        if self.job.as_ref().is_some_and(|j| j.kind == tasks::JobKind::Hunt && j.done.is_none()) {
            return Some(crate::view::codes::msg(crate::view::codes::MARK_HUNT, "A hunt is writing this timeline: mark it when the hunt ends (what you wrote stays in the box)"));
        }
        None
    }

    /// Write the panel's verdict and notes on its row, and on no other.
    pub(super) fn write_row_mark(&mut self) {
        let Some(p) = self.row_panel.as_ref() else { return };
        let (row, verdict, notes) = (p.row, p.pending.unwrap_or_else(|| p.verdict()), p.notes.trim().to_string());
        if let Some(why) = self.marks_blocked() {
            self.status = why.clone();
            if let Some(p) = self.row_panel.as_mut() {
                p.msg = why;
                p.failed = true;
            }
            return;
        }
        match self.store.mark(&[row], verdict, &notes) {
            Ok(_) => {
                self.row_drafts.remove(&row);
                self.table_raw_cache.remove(&row);
                // the connection it is drawn in counts its verdicts again
                self.keep_edge_draft();
                self.rows = None;
                self.ensure_row_edge_map();
                if let Ok(k) = self.graph_edge_of_row(row) {
                    let mut counts = [0u32; 4];
                    for &ei in &self.graph.edges[k].rows {
                        counts[self.store.edges[ei as usize].verdict as usize] += 1;
                    }
                    self.graph.edges[k].verdicts = counts;
                }
                let mut p = self.read_row_panel(row);
                p.msg = format!("Written on line {} of the timeline", row.1 + 2);
                self.status = p.msg.clone();
                self.row_panel = Some(p);
            }
            Err(e) => {
                let text = e.to_string();
                if crate::view::codes::of(&text) == Some(crate::view::codes::STALE) {
                    self.stale = true;
                }
                self.status = format!("Line {} not marked: {}", row.1 + 2, text);
                if let Some(p) = self.row_panel.as_mut() {
                    p.msg = text;
                    p.failed = true;
                }
            }
        }
    }

    /// Move the row picked with the keys: one row, a page, to an end.
    /// With `extend` (Shift) the rows passed over join the picked ones.
    pub(super) fn move_row(&mut self, step: RowStep, extend: bool) {
        let rows = self.table_raw_rows();
        let row_h = self.table_look.row_height().max(1.0);
        let at = self.table_sel.and_then(|s| rows.binary_search(&s).ok());
        let top = (self.table_view.0 / row_h).ceil().max(0.0) as usize;
        let Some(to) = step_row(rows.len(), at, top, step) else { return };
        if extend {
            let from = at.unwrap_or(to);
            self.table_multi.extend(rows[from.min(to)..=from.max(to)].iter().copied());
        } else {
            self.table_multi.clear();
        }
        self.pick_row(rows[to]);
        self.table_reveal = true;
    }

    /// A window is open over the timeline or the graph: the keys are its.
    pub(super) fn any_dialog_open(&self) -> bool {
        self.mark_dialog.is_some()
            || self.note_draft.is_some()
            || self.host_edit.is_some()
            || self.edge_edit.is_some()
            || self.merge_edit.is_some()
            || self.confirm_delete.is_some()
            || self.confirm_cost.is_some()
            || self.hunt_report.is_some()
            || self.show_help
            || self.show_about
            || self.show_when
            || self.show_save
            || self.show_rules
            || self.show_labels
            || self.show_merges
            || self.show_subnets_window
            || self.show_last_log
            || self.show_questions
            || self.show_paths
            || self.show_export
            || self.show_story
            || self.show_db
            || self.show_cortex
            || self.show_merge
            || self.show_hunt
            || self.ingest.open
            || self.loading()
    }

    /// Close the window on top, of the ones a key may close (a wizard with
    /// work in it, a job under way and a question that needs its answer
    /// keep their own buttons). Says whether one was closed.
    pub(super) fn close_top_dialog(&mut self) -> bool {
        if self.confirm_delete.take().is_some() || self.mark_dialog.take().is_some() || self.note_draft.take().is_some() || self.host_edit.take().is_some() || self.edge_edit.take().is_some() || self.merge_edit.take().is_some() {
            return true;
        }
        for flag in [
            &mut self.show_help,
            &mut self.show_about,
            &mut self.show_when,
            &mut self.show_save,
            &mut self.show_rules,
            &mut self.show_labels,
            &mut self.show_merges,
            &mut self.show_subnets_window,
            &mut self.show_last_log,
            &mut self.show_questions,
            &mut self.show_paths,
            &mut self.show_export,
            &mut self.show_story,
            &mut self.show_db,
            &mut self.show_cortex,
            &mut self.show_merge,
            &mut self.show_hunt,
        ] {
            if *flag {
                *flag = false;
                return true;
            }
        }
        self.hunt_report.take().is_some()
    }

    /// Esc: the window on top closes; with none open, the rows picked with
    /// Ctrl or Shift are let go, then the row (or the host or connection)
    /// picked. In a text box that has the keys, Esc leaves the box and no
    /// more; a menu, a presentation and a recording keep the key.
    pub(super) fn escape_key(&mut self, ctx: &egui::Context) {
        // (egui lets go of the box that has the keys before the frame starts,
        // on the same Esc: whether one had them is what the frame before saw)
        let focused = ctx.memory(|m| m.focused());
        let had_keys = std::mem::replace(&mut self.keys_in_box, focused.is_some());
        if self.presenting || self.export.is_some() || !ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            return;
        }
        // a text box with the keys: Esc leaves the box, and that is all it does
        if had_keys || focused.is_some() {
            if let Some(id) = focused {
                ctx.memory_mut(|m| m.surrender_focus(id));
            }
            self.keys_in_box = false;
            return;
        }
        if egui::Popup::is_any_open(ctx) {
            return;
        }
        if self.close_top_dialog() {
            return;
        }
        if self.show_table {
            if !self.table_multi.is_empty() {
                self.table_multi.clear();
            } else {
                self.table_sel = None;
            }
        } else {
            self.selected = None;
        }
    }

    /// The keys of the timeline, when nothing else has them (a text box, a
    /// menu, a window over it) and no Ctrl, Cmd or Alt is held: Down / J
    /// and Up / K pick the next and the previous row, Page Down / Page Up a
    /// page away, Home / End the first and the last; Shift held, the rows
    /// passed over are picked too; Enter brings the panel with the detail
    /// of the row.
    pub(super) fn timeline_keys(&mut self, ctx: &egui::Context) {
        if self.store.files.is_empty() || self.any_dialog_open() || ctx.memory(|m| m.focused().is_some()) || egui::Popup::is_any_open(ctx) {
            return;
        }
        let page = ((self.table_view.1 / self.table_look.row_height().max(1.0)).floor() as i64 - 1).max(1);
        let (step, extend, enter) = ctx.input(|i| {
            if i.modifiers.ctrl || i.modifiers.command || i.modifiers.mac_cmd || i.modifiers.alt {
                return (None, false, false);
            }
            let step = if i.key_pressed(egui::Key::ArrowDown) || i.key_pressed(egui::Key::J) {
                Some(RowStep::By(1))
            } else if i.key_pressed(egui::Key::ArrowUp) || i.key_pressed(egui::Key::K) {
                Some(RowStep::By(-1))
            } else if i.key_pressed(egui::Key::PageDown) {
                Some(RowStep::By(page))
            } else if i.key_pressed(egui::Key::PageUp) {
                Some(RowStep::By(-page))
            } else if i.key_pressed(egui::Key::Home) {
                Some(RowStep::First)
            } else if i.key_pressed(egui::Key::End) {
                Some(RowStep::Last)
            } else {
                None
            };
            (step, i.modifiers.shift, i.key_pressed(egui::Key::Enter))
        });
        if let Some(step) = step {
            self.move_row(step, extend);
        }
        if enter && self.table_sel.is_some() {
            self.show_inspector = true;
        }
    }

    /// `--select`: Timeline mode, on this row, its detail in the panel.
    pub(super) fn select_row_at_start(&mut self, row: (u16, u32)) {
        self.show_table = true;
        let rows = self.table_raw_rows();
        if rows.binary_search(&row).is_ok() {
            self.pick_row(row);
            self.show_inspector = true;
            self.table_reveal = true;
            self.status = format!("Timeline: line {}", row.1 + 2);
        } else {
            self.status = crate::view::codes::msg(crate::view::codes::SELECT_OPTION, format!("--select: line {} is not among the rows shown (the timeline has {} rows; a --filter may leave it out)", row.1 + 2, self.store.rows_total));
        }
    }

    /// Every couple of seconds: did a timeline change on disk under the
    /// window (another program wrote it: a hunt from a console, a case
    /// tool's marks, a parse again)? Then the lines here are no longer its
    /// lines; the window says so and nothing is written until it is read
    /// again. Not while the window itself is writing or reading them.
    pub(super) fn watch_files(&mut self, ctx: &egui::Context) {
        if self.store.files.is_empty() || self.stale {
            return;
        }
        let every = std::time::Duration::from_secs(2);
        if self.stale_checked.elapsed() < every {
            return;
        }
        self.stale_checked = std::time::Instant::now();
        let busy = self.loading() || self.hunt_loading.is_some() || self.job.as_ref().is_some_and(|j| j.done.is_none());
        if !busy && self.store.changed() {
            self.stale = true;
            self.status = crate::view::codes::msg(crate::view::codes::STALE, "The timeline changed on disk since it was read: read it again before marking");
        }
        // looked at again in two seconds while the window is the one in use;
        // a window left behind another asks for nothing, and looks again on
        // the first frame it draws when it is back
        if ctx.input(|i| i.focused) {
            ctx.request_repaint_after(every);
        }
    }

    /// The bar that says the timeline changed on disk, with the way out.
    pub(super) fn stale_bar(&mut self, ui: &mut egui::Ui) {
        let mut again = false;
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("{}  The timeline changed on disk since it was read: the rows shown may not be the file's any more, and no verdict or note is written until it is read again.", ic::WARNING)).color(CANDIDATE).size(12.5));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(egui::Button::new(theme::semibold(format!("{}  Read it again", ic::ARROW_CLOCKWISE), 12.5).color(theme::ACCENT_INK)).fill(CANDIDATE).stroke(Stroke::NONE)).on_hover_text("Reads the timeline from disk again. The row picked is picked again by what it is, wherever it is now; what you were writing on it stays in the box").clicked() {
                    again = true;
                }
                ui.label(egui::RichText::new(crate::view::codes::STALE).monospace().color(theme::DIM).size(11.0));
            });
        });
        if again {
            self.reload();
        }
    }

    /// A store read again takes the place of the one shown: what was read
    /// from the old one is forgotten, and the row picked is picked again
    /// by what it is (its 14 event columns), on its line or wherever it is
    /// now; a row that is no longer there is let go. What was being written
    /// on it goes with it.
    pub(super) fn adopt_store(&mut self, store: Store) {
        let sel = self.table_sel;
        let panel = self.row_panel.take().filter(|p| Some(p.row) == sel && p.fields.len() >= 14);
        let draft = panel.as_ref().filter(|p| p.dirty()).map(|p| (p.pending, p.notes.clone())).or_else(|| sel.and_then(|r| self.row_drafts.get(&r).cloned()));
        self.store = store;
        self.table_raw_cache.clear();
        self.table_raw_key.1 = usize::MAX;
        self.table_fit = None;
        self.keep_edge_draft();
        self.rows = None;
        self.row_edge_map = None;
        self.edge_row_open = None;
        self.stale = false;
        self.stale_checked = std::time::Instant::now();
        self.row_drafts.clear();
        self.table_multi.clear();
        // a narrowing to rows keeps the ones the files still have
        if let Some(sc) = self.table_scope.as_mut() {
            let store = &self.store;
            sc.rows.retain(|r| (r.1 as usize) < store.file_rows(r.0));
        }
        self.table_sel = match (sel, &panel) {
            (Some(row), Some(p)) => self.store.find_row(row, &p.fields[..14]),
            _ => None,
        };
        if let (Some(row), Some(d)) = (self.table_sel, draft) {
            self.row_drafts.insert(row, d);
        }
        self.table_reveal = true;
    }

    /// The side panel of Timeline mode: the row picked, whole. Its 19
    /// columns one under the other with every value complete, the hunt's
    /// reasons, and the verdict and the notes of that row alone.
    pub(super) fn row_panel(&mut self, ui: &mut egui::Ui) {
        self.sync_row_panel();
        let Some(p) = self.row_panel.as_ref() else { return };
        let row = p.row;
        let cols = raw_columns();
        let several = self.store.files.len() > 1;
        let f = |k: usize| p.fields.get(k).map(|s| s.trim().to_string()).unwrap_or_default();
        let mut step: Option<RowStep> = None;
        let mut close = false;
        let mut act: Option<RowAct> = None;
        let mut filter: Option<RowFilter> = None;
        let mut copied: Option<String> = None;
        let mut save = false;
        let mut revert = false;
        let (mut pending, mut notes) = (p.pending, p.notes.clone());
        let (verdict, dirty, msg, failed, readable) = (p.verdict(), p.dirty(), p.msg.clone(), p.failed, !p.fields.is_empty());
        let fields = p.fields.clone();
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            ui.label(theme::semibold(format!("{}  Line {}", ic::TABLE, row.1 + 2), 14.0).color(TEXT)).on_hover_text("The row's line in its file (1 is the header): the number an editor shows");
            if several {
                let name = self.store.files.get(row.0 as usize).map(|i| std::path::Path::new(&i.path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()).unwrap_or_default();
                ui.add(egui::Label::new(egui::RichText::new(name).color(theme::DIM).size(11.5)).truncate());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                if ui.add(egui::Button::new(egui::RichText::new(ic::X).size(13.0)).frame(false)).on_hover_text("Close the detail (Esc lets the row go). The Inspector button of the bar brings it back").clicked() {
                    close = true;
                }
                if ui.add(egui::Button::new("next").min_size(Vec2::new(0.0, 22.0))).on_hover_text("The next row shown (Down, or J)").clicked() {
                    step = Some(RowStep::By(1));
                }
                if ui.add(egui::Button::new("previous").min_size(Vec2::new(0.0, 22.0))).on_hover_text("The previous row shown (Up, or K)").clicked() {
                    step = Some(RowStep::By(-1));
                }
            });
        });
        theme::hairline(ui);
        // the mark of the row stays at the foot of the panel, in sight
        // however long the row is; the row scrolls above it
        if readable {
            egui::Panel::bottom("row-mark").frame(egui::Frame::new().inner_margin(egui::Margin { left: 0, right: 0, top: 6, bottom: 0 })).show_separator_line(true).resizable(false).show(ui, |ui| {
            // the analyst's mark, on this row alone
            theme::section_help(ui, "Mark this row", "A verdict and notes on this row, and on no other: they are written into the timeline's own columns `verdict` and `notes`, at once, when you press the button. The same from a console: masstin -a mark -f TIMELINE --rows LINE --verdict WORD --notes TEXT.");
            let current = pending.unwrap_or(verdict);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for v in 1..4u8 {
                    let c = verdict_color(v).unwrap_or(theme::MUTED);
                    if ui.add(egui::Button::selectable(current == v, egui::RichText::new(VERDICT_NAMES[v as usize]).color(c))).clicked() {
                        pending = Some(v);
                    }
                }
                if ui.add(egui::Button::selectable(current == 0, "no verdict")).on_hover_text("The row with no verdict: the column empty").clicked() {
                    pending = Some(0);
                }
            });
            ui.add_space(2.0);
            ui.add(egui::TextEdit::multiline(&mut notes).id_salt("row-notes").desired_rows(2).desired_width(f32::INFINITY).hint_text("notes on this row (written into the timeline)"));
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let button = egui::Button::new(theme::semibold("Write on this row", 13.0).color(if dirty { theme::ACCENT_INK } else { theme::MUTED })).fill(if dirty { ACCENT } else { theme::FIELD }).stroke(Stroke::NONE);
                if ui.add_enabled(dirty, button).on_hover_text("The verdict chosen and the notes, into this row of the timeline").on_disabled_hover_text("Nothing to write: the row has this verdict and these notes").clicked() {
                    save = true;
                }
                if dirty {
                    if ui.add(egui::Button::new(egui::RichText::new("undo").color(theme::MUTED)).frame(false)).on_hover_text("Back to what the timeline has on this row").clicked() {
                        revert = true;
                    }
                    ui.label(egui::RichText::new("not written yet").color(CANDIDATE).small());
                }
            });
            if !msg.is_empty() {
                ui.add(egui::Label::new(egui::RichText::new(&msg).color(if failed { SIGNIFICANT } else { theme::MUTED }).small()).wrap());
            }
            });
        }
        egui::ScrollArea::vertical().id_salt("row-panel").auto_shrink([false, false]).show(ui, |ui| {
            if !readable {
                ui.add_space(6.0);
                ui.label(egui::RichText::new(&msg).color(SIGNIFICANT));
                return;
            }
            // what the row is, in a glance
            ui.add_space(4.0);
            ui.label(egui::RichText::new(f(0)).monospace().size(15.0).color(TEXT));
            let who = crate::graph_hunt_common::account::account_shown(&f(5), &f(6), &f(1));
            let from = match (f(7).as_str(), f(8).as_str()) {
                ("" | "-", "" | "-") => String::new(),
                ("" | "-", ip) => ip.to_string(),
                (name, "" | "-") => name.to_string(),
                (name, ip) => format!("{} ({})", name, ip),
            };
            ui.add(egui::Label::new(theme::medium(if from.is_empty() { format!("{} on {}", if who.is_empty() { "(no account)" } else { &who }, f(1)) } else { format!("{}   {}  to  {}", if who.is_empty() { "(no account)" } else { &who }, from, f(1)) }, 13.5).color(TEXT)).wrap());
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                let event = f(2);
                if !event.is_empty() {
                    let _ = theme::pill(ui, true, &event, if event == "FAILED_LOGON" { EDGE_FAIL } else { EDGE_OK });
                }
                if !f(3).is_empty() || !f(4).is_empty() {
                    let _ = theme::pill(ui, true, &format!("event {} · logon type {}", if f(3).is_empty() { "-".to_string() } else { f(3) }, if f(4).is_empty() { "-".to_string() } else { f(4) }), theme::MUTED);
                }
                let hunt = crate::view::store::hunt_code(&f(14));
                if hunt != 0 {
                    let score = f(15);
                    let _ = theme::pill(ui, true, &if score.is_empty() { HUNT_NAMES[hunt as usize].to_string() } else { format!("{} · score {}", HUNT_NAMES[hunt as usize], score) }, hunt_color(hunt).unwrap_or(theme::MUTED));
                }
                if verdict != 0 {
                    let _ = theme::pill(ui, true, VERDICT_NAMES[verdict as usize], verdict_color(verdict).unwrap_or(theme::MUTED));
                }
            });
            // what the row says of itself, whole: the text an analyst reads first
            // (in the table it is cut to its column)
            let detail = f(12);
            if !detail.is_empty() {
                ui.add_space(6.0);
                egui::Frame::new().fill(theme::PANEL_2).stroke(Stroke::new(1.0, theme::BORDER)).corner_radius(CornerRadius::same(6)).inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(egui::Label::new(egui::RichText::new(detail).color(TEXT).size(12.5)).wrap());
                });
            }
            // why the hunt says so: its reasons, one per line
            let why = f(16);
            if !why.is_empty() {
                ui.add_space(6.0);
                for reason in why.split("; ").filter(|r| !r.trim().is_empty()) {
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(egui::RichText::new("·").color(theme::MUTED));
                        ui.add(egui::Label::new(egui::RichText::new(reason.trim()).color(TEXT).size(12.5)).wrap());
                    });
                }
            }
            // the row whole
            ui.add_space(8.0);
            theme::section_help(ui, "The row, whole", "The 19 columns of the timeline as the file has them, each value complete. Select a text to copy it; right-click a value to filter the timeline by it or to copy it.");
            if let Some(fl) = fields_block(ui, "row", &cols, &fields, &mut copied) {
                filter = Some(fl);
            }
            // where to go from it
            ui.add_space(10.0);
            theme::section(ui, "From this row");
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                if ui.button(format!("{}  Its connection in the graph", ic::GRAPH)).on_hover_text("Graph mode, with the connection this row belongs to selected").clicked() {
                    act = Some(RowAct::Graph(row));
                }
                if ui.button(format!("{}  The rows of its connection", ic::FUNNEL)).on_hover_text("The timeline narrowed to the rows of the same connection: same origin, destination and account").clicked() {
                    act = Some(RowAct::Connection(row));
                }
                if ui.button(format!("{}  Copy the row", ic::LINK)).on_hover_text("The row as the file has it, one line (Ctrl + C does the same)").clicked() {
                    act = Some(RowAct::Copy(row));
                }
                if ui.button(format!("{}  agentc00pr", ic::APP_WINDOW)).on_hover_text("agentc00pr's viewer on the case this timeline is in, showing this event").clicked() {
                    act = Some(RowAct::Agent(row));
                }
            });
            ui.add_space(8.0);
        });
        if let Some(p) = self.row_panel.as_mut() {
            p.pending = pending;
            p.notes = notes;
            if revert {
                p.pending = None;
                p.notes = p.notes_saved.clone();
                p.msg.clear();
                p.failed = false;
            }
        }
        if revert {
            self.row_drafts.remove(&row);
        }
        if save {
            self.write_row_mark();
        }
        if let Some(text) = copied {
            self.status = format!("Copied: {}", text.chars().take(80).collect::<String>());
            ui.ctx().copy_text(text);
        }
        if let Some(fl) = filter {
            self.add_table_filter(fl);
        }
        if let Some(a) = act {
            self.row_act(&ui.ctx().clone(), a);
        }
        if let Some(s) = step {
            self.move_row(s, false);
        }
        if close {
            self.show_inspector = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The look of the timeline: text size, widths and hidden columns, within
    /// bounds, and which column a click falls on.
    #[test]
    fn the_look_of_the_timeline_stays_usable() {
        let mut l = TableLook::default();
        assert_eq!((l.font, l.shown().len(), l.row_height()), (12.0, 19, 18.0));
        // a column is made to fit what 19 of 20 of its values are no longer than
        let mut v: Vec<String> = (0..20).map(|k| "x".repeat(k + 1)).collect();
        v.push("y".repeat(500));
        assert_eq!(fit_value(&mut v).len(), 20);
        assert_eq!(fit_value(&mut vec!["only".to_string()]), "only");
        assert_eq!(fit_value(&mut Vec::new()), "");
        l.set_font(14.3);
        assert_eq!(l.font, 14.5);
        l.set_font(100.0);
        assert_eq!(l.font, TableLook::FONT.1);
        l.set_font(1.0);
        assert_eq!(l.font, TableLook::FONT.0);
        // the columns follow the text: at 8 pt they take two thirds of their room
        assert_eq!((l.width(0), l.gutter()), (140.0, 41.0));
        l.set_drawn_width(0, 100.0);
        assert_eq!((l.widths[0], l.width(0)), (150.0, 100.0));
        l.set_font(12.0);
        assert_eq!(l.width(0), 150.0);
        l.set_width(0, 5.0);
        assert_eq!(l.widths[0], TableLook::WIDTH.0);
        l.set_width(0, 300.0);
        l.set_width(99, 300.0);
        assert_eq!(l.widths[0], 300.0);
        // a column takes the width of what it holds, unless the analyst dragged it
        let fitted = [50.0f32; 19];
        assert_eq!(l.drawn(&fitted)[0], 50.0);
        l.fixed[0] = true;
        let drawn = l.drawn(&fitted);
        assert_eq!((drawn[0], drawn[1], l.gap()), (300.0, 50.0, 12.0));
        // a click by where it falls: column 0 is 300 wide and the gap after it
        assert_eq!(l.column_at(0.0, &drawn), Some(0));
        assert_eq!(l.column_at(311.0, &drawn), Some(0));
        assert_eq!(l.column_at(312.0, &drawn), Some(1));
        assert_eq!(l.column_at(-1.0, &drawn), None);
        // hidden columns take no room
        l.hidden[0] = true;
        l.hidden[1] = true;
        assert_eq!(l.shown()[0], 2);
        assert_eq!(l.column_at(0.0, &drawn), Some(2));
        assert_eq!(l.column_at(1.0e6, &drawn), None);
        // the gap follows the text, and stays a gap
        l.set_font(8.0);
        assert_eq!(l.gap(), 8.0);
        l.set_font(12.0);
        // by its name in the file
        assert_eq!((column_named("TARGET_USER_NAME"), column_named(" hunt_score "), column_named("line")), (Some(5), Some(15), None));
        // what was kept reads back; what does not read is the defaults
        let back: TableLook = serde_json::from_str(&serde_json::to_string(&l).unwrap()).unwrap();
        assert_eq!(back, l);
        assert_eq!(serde_json::from_str::<TableLook>("{\"font\": 15.0}").unwrap().widths, RAW_WIDTHS);
    }

    /// Filters of the timeline: contains by default, one way or the other,
    /// by a column or by any, and they add up.
    #[test]
    fn filters_add_up_and_go_both_ways() {
        let row = "2026-11-03T08:00:00+00:00,SRV01.corp.test,SUCCESSFUL_LOGON,4624,3,Alice,CORP,WS01,10.0.0.5,,,0x1,,Security.evtx,significant,42,new,,";
        let f = |s: &str| RowFilter::parse(s).unwrap();
        // the sign, the column by its name in the file, any case
        assert_eq!(f("+target_user_name:ALI"), RowFilter { col: Some(5), text: "ali".into(), negate: false });
        assert_eq!(f("-event_type:logoff"), RowFilter { col: Some(2), text: "logoff".into(), negate: true });
        assert_eq!(f("10.0.0.5"), RowFilter { col: None, text: "10.0.0.5".into(), negate: false });
        assert_eq!(f("-nosuchcolumn:x"), RowFilter { col: None, text: "nosuchcolumn:x".into(), negate: true });
        assert_eq!(RowFilter::parse(""), None);
        assert_eq!((f("+target_user_name:ali").label(), f("-10.0").label(), RowFilter::new(Some(7), "", false).label()), ("+ target_user_name: ali".to_string(), "− 10.0".to_string(), "+ src_computer is empty".to_string()));
        let pass = |find: &str, fs: &[&str]| row_passes(row, find, &fs.iter().map(|s| f(s)).collect::<Vec<_>>());
        assert!(pass("", &[]));
        assert!(pass("alice", &[]) && !pass("bob", &[]));
        // contains, in its column only
        assert!(pass("", &["+target_user_name:ali"]) && !pass("", &["+src_computer:ali"]));
        assert!(pass("", &["-target_user_name:bob"]) && !pass("", &["-target_user_name:ali"]));
        // any column
        assert!(pass("", &["+10.0.0"]) && !pass("", &["-10.0.0"]));
        // they add up: every one must hold
        assert!(pass("", &["+target_user_name:alice", "+event_id:4624", "-event_type:failed"]));
        assert!(!pass("", &["+target_user_name:alice", "-event_id:4624"]));
        assert!(!pass("srv01", &["+target_user_name:bob"]));
        // an empty text is "the column is empty"
        assert!(row_passes(row, "", &[RowFilter::new(Some(9), "", false)]) && !row_passes(row, "", &[RowFilter::new(Some(7), "", false)]));
        assert!(row_passes(row, "", &[RowFilter::new(Some(7), "", true)]));
    }

    fn timeline(name: &str, rows: &[&str]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("masstin_table_{}_{}", std::process::id(), name));
        let mut s = format!("{}\n", crate::csv_out::HEADER);
        for r in rows {
            s.push_str(r);
            s.push('\n');
        }
        std::fs::write(&p, s).unwrap();
        p
    }

    fn row(t: &str, dst: &str, user: &str, src: &str, detail: &str) -> String {
        format!("{t},{dst},SUCCESSFUL_LOGON,4624,3,{user},CORP,{src},10.0.0.5,,,0x1,{detail},Security.evtx,,,,,")
    }

    /// The copy of some rows is a timeline of its own with the file's own
    /// header and the records as written: 19 columns, nothing added.
    #[test]
    fn the_copy_of_rows_has_the_files_columns_and_text() {
        let rows = [
            row("2026-01-01T08:00:00+00:00", "SRV01", "alice", "WS01", "plain"),
            row("2026-01-01T09:00:00+00:00", "SRV02", "bob", "WS02", "\"a, quoted \"\"detail\"\"\""),
            row("2026-01-01T10:00:00+00:00", "SRV01", "carol", "WS03", "\"two\nlines\""),
            row("2026-01-01T11:00:00+00:00", "SRV03", "dave", "WS04", "last"),
        ];
        let refs: Vec<&str> = rows.iter().map(|s| s.as_str()).collect();
        let path = timeline("copy.csv", &refs);
        let store = Store::load(&[path.to_string_lossy().to_string()], 0.05).unwrap();
        assert_eq!(store.file_rows(0), 4);
        let out = path.with_extension("out.csv");
        assert_eq!(write_rows(&store, &[(0, 1), (0, 2)], &out).unwrap(), 2);
        let text = std::fs::read_to_string(&out).unwrap();
        assert_eq!(text, format!("{}\n{}\n{}\n", crate::csv_out::HEADER, rows[1], rows[2]), "the header and the two records, byte for byte");
        // it reads back as a timeline of two rows of 19 columns
        let again = Store::load(&[out.to_string_lossy().to_string()], 0.05).unwrap();
        assert_eq!(again.file_rows(0), 2);
        assert_eq!(again.raw_row(0, 0).unwrap().len(), 19);
        assert_eq!(again.raw_row(0, 1).unwrap()[12], "two\nlines");
        assert_eq!(store.raw_texts(0, &[3]).unwrap(), vec![rows[3].clone()]);
        assert_eq!(store.header_text(0).unwrap(), crate::csv_out::HEADER);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn a_label_makes_a_file_name() {
        assert_eq!(file_label("WS01 -> SRV01 as CORP\\alice"), "WS01_-__SRV01_as_CORP_alice");
        assert_eq!(file_label("../../x"), ".._.._x");
        assert_eq!(file_label("///"), "rows");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("plain"), "plain");
    }

    /// Copying rows gives them as their files have them, one line each, in
    /// the order asked, across files, a quoted multi-line field whole.
    #[test]
    fn copied_rows_are_the_files_text_in_order() {
        let a = [
            row("2026-01-01T08:00:00+00:00", "SRV01", "alice", "WS01", "plain"),
            row("2026-01-01T09:00:00+00:00", "SRV02", "bob", "WS02", "\"two\nlines\""),
            row("2026-01-01T10:00:00+00:00", "SRV03", "carol", "WS03", "\"a, b\""),
        ];
        let b = [row("2026-01-02T08:00:00+00:00", "SRV09", "dave", "WS09", "other file")];
        let pa = timeline("rows_text_a.csv", &a.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        let pb = timeline("rows_text_b.csv", &b.iter().map(|s| s.as_str()).collect::<Vec<_>>());
        let store = Store::load(&[pa.to_string_lossy().to_string(), pb.to_string_lossy().to_string()], 0.05).unwrap();
        assert_eq!(rows_text(&store, &[(0, 0)]).unwrap(), a[0]);
        assert_eq!(rows_text(&store, &[(0, 0), (0, 1), (0, 2)]).unwrap(), format!("{}\n{}\n{}", a[0], a[1], a[2]));
        assert_eq!(rows_text(&store, &[(0, 2), (1, 0), (0, 1)]).unwrap(), format!("{}\n{}\n{}", a[2], b[0], a[1]), "the order given, files mixed");
        assert_eq!(rows_text(&store, &[]).unwrap(), "");
        assert!(rows_text(&store, &[(0, 9)]).is_err(), "a row that is not there says so");
        let _ = std::fs::remove_file(pa);
        let _ = std::fs::remove_file(pb);
    }

    /// Ctrl + C copies the rows picked only when nothing else takes it.
    #[test]
    fn the_copy_key_takes_the_rows_only_when_free() {
        assert!(copy_key_takes_rows(true, false, false, true));
        assert!(!copy_key_takes_rows(false, false, false, true), "no key, no copy");
        assert!(!copy_key_takes_rows(true, true, false, true), "a text field with the focus copies its own text");
        assert!(!copy_key_takes_rows(true, false, true, true), "text selected in a label is what is copied");
        assert!(!copy_key_takes_rows(true, false, false, false), "no row picked");
    }

    /// Without eframe's `clipboard` feature every copy (Copy the row, Copy
    /// the cell, Ctrl + C on selected text) silently goes nowhere, and without
    /// `links` no link opens: the manifest must keep both.
    #[test]
    fn the_build_keeps_the_clipboard_and_links() {
        let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        let line = manifest.lines().find(|l| l.trim_start().starts_with("eframe =")).expect("eframe dependency");
        assert!(line.contains("\"clipboard\""), "eframe without the clipboard: {line}");
        assert!(line.contains("\"links\""), "eframe without links: {line}");
    }
}

/// The timeline as an analyst uses it, on a window that is not on screen:
/// rows picked with the mouse and the keys, the detail of a row, its mark.
#[cfg(test)]
mod row_tests {
    use super::super::headless::{row, Rig};
    use super::*;
    use egui::{Key, Modifiers};

    const LONG: &str = "ran C:\\Windows\\Temp\\svc-update.exe with the arguments /install /quiet /norestart /log C:\\ProgramData\\update\\install.log as a service named UpdateSvc started by services.exe on behalf of the session";

    /// Twelve rows on WS01 -> SRV01 .. SRV12, one a day; row 3 has a long
    /// detail, row 5 is a logoff with no origin (not an edge of the graph).
    fn twelve() -> Vec<String> {
        (0..12u32)
            .map(|k| match k {
                3 => row(k + 1, 10, "WS01", "SRV04", "alice", "SUCCESSFUL_LOGON", LONG, "significant,43,new destination for the account; outside its hours,,"),
                5 => row(k + 1, 10, "", "SRV06", "bob", "LOGOFF", "", ",,,,"),
                _ => row(k + 1, 10, "WS01", &format!("SRV{:02}", k + 1), if k % 2 == 0 { "alice" } else { "bob" }, "SUCCESSFUL_LOGON", "", ",,,,"),
            })
            .collect()
    }

    fn timeline(name: &str) -> Rig {
        let mut rig = Rig::open(name, &twelve());
        rig.v.show_table = true;
        rig.frames(3);
        rig
    }

    /// What the window was told about: a row is picked with one click and
    /// its detail stays, whole, with nothing held: the pointer gone
    /// elsewhere, frames passing, the rows scrolled, a filter added.
    #[test]
    fn a_row_picked_keeps_its_detail_with_nothing_held() {
        let mut rig = timeline("held-row");
        assert!(rig.v.table_sel.is_none());
        // in the table the long value is cut to its column: it is not on screen whole
        assert!(!rig.sees(LONG), "the cell shows the value cut");
        rig.shot("before");
        rig.click_row(3);
        rig.shot("picked");
        assert_eq!(rig.v.table_sel, Some((0, 3)));
        assert!(rig.sees(LONG), "the detail of the row picked shows the value whole");
        assert!(rig.sees("Line 5"));
        assert!(rig.sees("new destination for the account") && rig.sees("outside its hours"), "the hunt's reasons, one per line");
        assert!(rig.sees("Write on this row"), "the mark of the row is in sight without scrolling");
        rig.shot("picked");
        // the pointer leaves the row and the window is left alone
        rig.hover(egui::pos2(300.0, 600.0));
        rig.frames(30);
        assert_eq!(rig.v.table_sel, Some((0, 3)));
        assert!(rig.sees(LONG), "nothing held, and the detail is still there");
        // a click on the panel itself (its text) is not a click on another row
        rig.click(egui::pos2(1100.0, 500.0));
        assert_eq!(rig.v.table_sel, Some((0, 3)));
        // a filter that keeps the row keeps it picked
        rig.v.add_table_filter(RowFilter::new(Some(5), "alice", false));
        rig.frames(3);
        assert_eq!(rig.v.table_sel, Some((0, 3)));
        assert!(rig.sees(LONG));
        // one that leaves it out lets it go: no detail of a row that is not shown
        rig.v.add_table_filter(RowFilter::new(Some(1), "SRV01", false));
        rig.frames(3);
        assert_eq!(rig.v.table_sel, None);
        assert!(!rig.sees(LONG));
    }

    /// The keys walk the rows: Down / J, Up / K, a page, the ends; they stop
    /// at the ends, start from the first row in sight, and bring the row
    /// picked into sight. Held with Ctrl or Cmd they are not the timeline's,
    /// and typed into a text box they are text.
    #[test]
    fn the_keys_walk_the_rows() {
        let many: Vec<String> = (0..200u32).map(|k| row(1 + k / 24, k % 24, "WS01", &format!("SRV{:03}", k), "alice", "SUCCESSFUL_LOGON", "", ",,,,")).collect();
        let mut rig = Rig::open("keys", &many);
        rig.v.show_table = true;
        rig.frames(3);
        // nothing picked: the first key picks the first row in sight
        rig.key(Key::ArrowDown);
        assert_eq!(rig.v.table_sel, Some((0, 0)));
        rig.key(Key::ArrowDown);
        rig.key(Key::J);
        assert_eq!(rig.v.table_sel, Some((0, 2)));
        rig.key(Key::K);
        rig.key(Key::ArrowUp);
        rig.key(Key::ArrowUp);
        assert_eq!(rig.v.table_sel, Some((0, 0)), "it stops at the first row");
        // the detail follows the row with no click
        assert!(rig.sees("Line 2"));
        // with Ctrl, Cmd or Alt held the key is somebody else's
        for held in [Modifiers::CTRL, Modifiers::COMMAND, Modifiers::ALT] {
            rig.key_with(Key::ArrowDown, held);
            rig.key_with(Key::J, held);
        }
        assert_eq!(rig.v.table_sel, Some((0, 0)));
        // the ends, and the row picked is brought into sight
        rig.key(Key::End);
        assert_eq!(rig.v.table_sel, Some((0, 199)));
        assert!(rig.row_rect((0, 199)).is_some_and(|r| r.bottom() <= 720.0), "the last row is drawn, in sight");
        rig.key(Key::ArrowDown);
        assert_eq!(rig.v.table_sel, Some((0, 199)), "it stops at the last row");
        rig.key(Key::PageUp);
        let after_page = rig.v.table_sel.unwrap().1;
        assert!(after_page < 199 && after_page > 150, "a page is the rows in sight, less one: {after_page}");
        rig.key(Key::PageDown);
        assert_eq!(rig.v.table_sel, Some((0, 199)));
        rig.key(Key::Home);
        assert_eq!(rig.v.table_sel, Some((0, 0)));
        assert!(rig.row_rect((0, 0)).is_some());
        // Shift held: the rows passed over are picked too
        rig.key_with(Key::ArrowDown, Modifiers::SHIFT);
        rig.key_with(Key::ArrowDown, Modifiers::SHIFT);
        assert_eq!(rig.v.table_sel, Some((0, 2)));
        assert_eq!(rig.v.table_multi.iter().copied().collect::<Vec<_>>(), vec![(0, 0), (0, 1), (0, 2)]);
        // a plain step lets them go
        rig.key(Key::ArrowDown);
        assert!(rig.v.table_multi.is_empty());
        assert_eq!(rig.v.table_sel, Some((0, 3)));
        // typed in the filter box, a J is a letter of the filter
        let find = egui::pos2(240.0, 102.0);
        rig.click(find);
        rig.type_text("j");
        rig.key(Key::J);
        rig.key(Key::K);
        assert_eq!(rig.v.table_find, "j");
        assert_eq!(rig.v.table_sel, Some((0, 3)), "the keys were the box's");
        // Enter brings the detail back when the panel was closed
        rig.key(Key::Escape); // the box lets go of the keys
        rig.v.table_find.clear();
        rig.v.show_inspector = false;
        rig.frames(2);
        assert!(!rig.sees("Line 5"));
        assert!(rig.ctx.memory(|m| m.focused()).is_none(), "Esc left the box");
        rig.key(Key::Enter);
        assert!(rig.v.show_inspector, "Enter brings the panel");
        assert!(rig.sees("Line 5"));
        rig.shot("keys");
    }

    /// Esc closes the window on top first; with none, it lets go of the
    /// rows picked with Shift, then of the row.
    #[test]
    fn esc_closes_a_window_before_it_lets_a_row_go() {
        let mut rig = timeline("esc");
        rig.click_row(2);
        rig.key_with(Key::ArrowDown, Modifiers::SHIFT);
        assert_eq!(rig.v.table_multi.len(), 2);
        rig.v.show_help = true;
        rig.v.show_about = true;
        rig.frames(2);
        // with a window open the arrows are not the timeline's
        rig.key(Key::ArrowDown);
        assert_eq!(rig.v.table_sel, Some((0, 3)));
        rig.key(Key::Escape);
        assert!(!rig.v.show_help && rig.v.show_about, "one window per press");
        rig.key(Key::Escape);
        assert!(!rig.v.show_about);
        assert_eq!((rig.v.table_sel, rig.v.table_multi.len()), (Some((0, 3)), 2), "the rows are still picked");
        rig.key(Key::Escape);
        assert_eq!((rig.v.table_sel, rig.v.table_multi.len()), (Some((0, 3)), 0));
        rig.key(Key::Escape);
        assert_eq!(rig.v.table_sel, None);
        // in Graph mode it lets go of what is picked there
        rig.v.show_table = false;
        rig.v.selected = Some(Sel::Node(0));
        rig.frames(2);
        rig.key(Key::Escape);
        assert_eq!(rig.v.selected, None);
    }

    /// A verdict and notes from the panel go on the row picked and on no
    /// other, whether the graph draws the row or not; what was typed and
    /// not written waits on its row.
    #[test]
    fn the_panel_marks_its_row_and_no_other() {
        let mut rig = timeline("mark");
        let file = || std::fs::read_to_string(&rig_csv("mark")).unwrap();
        fn rig_csv(name: &str) -> std::path::PathBuf {
            std::env::temp_dir().join(format!("masstin-view-tests-{}", std::process::id())).join(name).join("timeline.csv")
        }
        rig.click_row(3);
        {
            let p = rig.v.row_panel.as_mut().unwrap();
            assert!(!p.dirty());
            p.pending = Some(2);
            p.notes = "seen in the EDR too, ask the owner".to_string();
            assert!(p.dirty());
        }
        rig.frame();
        assert!(rig.sees("not written yet"));
        // another row is picked before writing: the draft is kept, not written
        rig.key(Key::ArrowDown);
        assert_eq!(rig.v.table_sel, Some((0, 4)));
        assert!(!file().contains("ask the owner"));
        assert!(rig.v.status.contains("kept"), "{}", rig.v.status);
        rig.key(Key::ArrowUp);
        let p = rig.v.row_panel.as_ref().unwrap();
        assert_eq!((p.row, p.pending, p.notes.as_str()), ((0, 3), Some(2), "seen in the EDR too, ask the owner"));
        rig.v.write_row_mark();
        rig.frames(2);
        let lines: Vec<String> = file().lines().map(str::to_string).collect();
        assert!(lines[4].ends_with(",confirmed,\"seen in the EDR too, ask the owner\""), "{}", lines[4]);
        assert_eq!(lines.iter().filter(|l| l.contains("confirmed")).count(), 1, "one row marked");
        assert!(lines[4].contains("significant,43,"), "the hunt's columns are kept");
        let p = rig.v.row_panel.as_ref().unwrap();
        assert!(!p.dirty() && !p.failed && p.verdict() == 2, "{}", p.msg);
        assert!(rig.v.row_drafts.is_empty());
        // the table shows it without reading the timeline again
        assert_eq!(rig.v.table_raw_cache.get(&(0, 3)).map(|f| f[17].clone()), Some("confirmed".to_string()));
        // a row the graph does not draw (a logoff, no origin) is marked the same
        rig.click_row(5);
        assert!(rig.v.store.edge_at(0, 5).is_none());
        rig.v.row_panel.as_mut().unwrap().pending = Some(3);
        rig.v.write_row_mark();
        let lines: Vec<String> = file().lines().map(str::to_string).collect();
        assert!(lines[6].ends_with(",benign,"), "{}", lines[6]);
        // taking a verdict off, and the notes with it
        rig.click_row(3);
        {
            let p = rig.v.row_panel.as_mut().unwrap();
            p.pending = Some(0);
            p.notes.clear();
        }
        rig.v.write_row_mark();
        assert!(!file().contains("confirmed") && !file().contains("ask the owner"));
        rig.shot("marked");
    }

    /// A timeline that another program wrote under the window: no mark is
    /// written on lines that are no longer the rows shown, the window says
    /// so, and read again the row picked is found by what it is.
    #[test]
    fn a_timeline_changed_on_disk_is_not_written_on() {
        let mut rig = timeline("stale");
        rig.click_row(3);
        rig.v.row_panel.as_mut().unwrap().pending = Some(1);
        rig.v.row_panel.as_mut().unwrap().notes = "mine".to_string();
        // another program puts two rows before every other (a parse again)
        let text = std::fs::read_to_string(&rig.csv).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        lines.insert(1, row(1, 1, "WS09", "SRV90", "carol", "SUCCESSFUL_LOGON", "", ",,,,"));
        lines.insert(1, row(1, 0, "WS09", "SRV91", "carol", "SUCCESSFUL_LOGON", "", ",,,,"));
        let changed = format!("{}\n", lines.join("\n"));
        std::fs::write(&rig.csv, &changed).unwrap();
        rig.v.write_row_mark();
        let p = rig.v.row_panel.as_ref().unwrap();
        assert!(p.failed && p.msg.contains("[E-VIEW-STALE]"), "{}", p.msg);
        assert_eq!(std::fs::read_to_string(&rig.csv).unwrap(), changed, "nothing written");
        assert!(rig.v.stale);
        rig.frames(2);
        assert!(rig.sees("Read it again"));
        rig.shot("stale");
        // what was being written is still in the box
        assert_eq!(rig.v.row_panel.as_ref().unwrap().notes, "mine");
        // read again: the row is the same row, two lines further down
        let store = Store::load(&[rig.csv.to_string_lossy().to_string()], 0.05).unwrap();
        rig.v.adopt_store(store);
        rig.frames(3);
        assert!(!rig.v.stale);
        assert_eq!(rig.v.table_sel, Some((0, 5)));
        let p = rig.v.row_panel.as_ref().unwrap();
        assert_eq!((p.row, p.pending, p.notes.as_str(), p.fields[1].as_str()), ((0, 5), Some(1), "mine", "SRV04"));
        rig.v.write_row_mark();
        let after = std::fs::read_to_string(&rig.csv).unwrap();
        assert!(after.lines().nth(6).unwrap().ends_with(",suspicious,mine"), "{}", after);
        // a row that is gone when the timeline is read again is let go
        let kept: Vec<&str> = after.lines().enumerate().filter(|(k, _)| *k != 6).map(|(_, l)| l).collect();
        std::fs::write(&rig.csv, format!("{}\n", kept.join("\n"))).unwrap();
        let store = Store::load(&[rig.csv.to_string_lossy().to_string()], 0.05).unwrap();
        rig.v.adopt_store(store);
        rig.frames(2);
        assert_eq!(rig.v.table_sel, None);
    }

    /// The watch that notices a timeline written by somebody else.
    #[test]
    fn the_window_notices_a_timeline_written_by_another() {
        let mut rig = timeline("watch");
        rig.v.stale_checked = std::time::Instant::now() - std::time::Duration::from_secs(5);
        rig.frame();
        assert!(!rig.v.stale, "nothing changed");
        // the window's own marks are not somebody else's
        rig.click_row(1);
        rig.v.row_panel.as_mut().unwrap().pending = Some(1);
        rig.v.write_row_mark();
        rig.v.stale_checked = std::time::Instant::now() - std::time::Duration::from_secs(5);
        rig.frame();
        assert!(!rig.v.stale, "its own writing is known");
        let mut text = std::fs::read_to_string(&rig.csv).unwrap();
        text.push_str(&row(20, 1, "WS09", "SRV90", "carol", "SUCCESSFUL_LOGON", "", ",,,,"));
        text.push('\n');
        std::fs::write(&rig.csv, text).unwrap();
        rig.v.stale_checked = std::time::Instant::now() - std::time::Duration::from_secs(5);
        rig.frame();
        assert!(rig.v.stale);
        assert!(rig.v.status.contains("[E-VIEW-STALE]"));
    }

    /// After a hunt (or any reading again) the rows the table had read are
    /// forgotten: it showed the columns of the file before the hunt.
    #[test]
    fn rows_read_before_a_hunt_are_read_again_after_it() {
        let mut rig = timeline("after-hunt");
        rig.frames(2);
        assert_eq!(rig.v.table_raw_cache.get(&(0, 0)).map(|f| f[14].clone()), Some(String::new()));
        // the hunt writes its columns into the same file, the same rows
        let text = std::fs::read_to_string(&rig.csv).unwrap();
        let hunted: Vec<String> = text.lines().enumerate().map(|(k, l)| if k == 1 { format!("{}candidate,21,rare hour,,", l.trim_end_matches(",,,,")) } else { l.to_string() }).collect();
        std::fs::write(&rig.csv, format!("{}\n", hunted.join("\n"))).unwrap();
        let store = Store::load(&[rig.csv.to_string_lossy().to_string()], 0.05).unwrap();
        rig.v.adopt_store(store);
        rig.frames(2);
        assert_eq!(rig.v.table_raw_cache.get(&(0, 0)).map(|f| f[14].clone()), Some("candidate".to_string()));
    }

    /// A frame costs the rows in sight, not the rows of the timeline: the
    /// list of rows is one list, shared, and only the rows drawn are read.
    #[test]
    fn a_frame_does_not_copy_the_rows() {
        let many: Vec<String> = (0..5000u32).map(|k| row(1 + (k / 24) % 28, k % 24, "WS01", &format!("SRV{:04}", k), "alice", "SUCCESSFUL_LOGON", "", ",,,,")).collect();
        let mut rig = Rig::open("big", &many);
        rig.v.show_table = true;
        rig.frames(3);
        let first = rig.v.table_raw_rows();
        rig.frames(3);
        assert!(std::rc::Rc::ptr_eq(&first, &rig.v.table_raw_rows()), "the same list from frame to frame");
        assert_eq!((first.len(), rig.v.table_raw_longest), (5000, 4999));
        assert!(rig.v.table_raw_cache.len() < 100, "only the rows in sight are read: {}", rig.v.table_raw_cache.len());
        // picking rows one after another does not search the connections each time
        rig.key(Key::ArrowDown);
        assert!(rig.v.row_edge_map.is_some());
    }

    #[test]
    fn the_steps_of_the_keys_and_the_scroll_that_shows_a_row() {
        assert_eq!(step_row(0, None, 0, RowStep::By(1)), None);
        assert_eq!(step_row(10, None, 4, RowStep::By(1)), Some(4));
        assert_eq!(step_row(10, None, 40, RowStep::By(-1)), Some(9));
        assert_eq!(step_row(10, Some(3), 0, RowStep::By(1)), Some(4));
        assert_eq!(step_row(10, Some(0), 0, RowStep::By(-1)), Some(0));
        assert_eq!(step_row(10, Some(8), 0, RowStep::By(25)), Some(9));
        assert_eq!(step_row(10, Some(8), 0, RowStep::First), Some(0));
        assert_eq!(step_row(10, None, 3, RowStep::Last), Some(9));
        // rows of 18: 0..540 in sight when scrolled to 0 with 540 of height
        assert_eq!(reveal_offset(5, 18.0, 0.0, 540.0), None);
        assert_eq!(reveal_offset(29, 18.0, 0.0, 540.0), None, "the last one whole in sight");
        assert_eq!(reveal_offset(30, 18.0, 0.0, 540.0), Some(18.0), "one below: the least scroll that shows it");
        assert_eq!(reveal_offset(2, 18.0, 90.0, 540.0), Some(36.0), "one above comes to the top");
        assert_eq!(reveal_offset(100, 18.0, 0.0, 0.0), Some(1746.0), "before the first frame: near the top");
        assert_eq!(reveal_offset(1, 18.0, 0.0, 0.0), Some(0.0));
    }

    #[test]
    fn select_and_filter_are_read_from_the_command_line() {
        assert_eq!(parse_select("57"), Ok((0, 55)));
        assert_eq!(parse_select(" 2:2 "), Ok((1, 0)));
        for bad in ["", "1", "0:5", "x", "5,6", "2:"] {
            let e = parse_select(bad).unwrap_err();
            assert!(e.starts_with("[E-VIEW-SELECT]"), "{bad}: {e}");
        }
        assert_eq!(RowFilter::parse_strict("+target_user_name:Alice"), Ok(RowFilter { col: Some(5), text: "alice".into(), negate: false }));
        assert_eq!(RowFilter::parse_strict("-EVENT_TYPE:logoff"), Ok(RowFilter { col: Some(2), text: "logoff".into(), negate: true }));
        assert_eq!(RowFilter::parse_strict("10.0.0.5:445"), Ok(RowFilter { col: None, text: "10.0.0.5:445".into(), negate: false }));
        assert_eq!(RowFilter::parse_strict("any:http://x"), Ok(RowFilter { col: None, text: "http://x".into(), negate: false }));
        assert_eq!(RowFilter::parse_strict("+src_ip:"), Ok(RowFilter { col: Some(8), text: String::new(), negate: false }));
        for bad in ["", "+", "-", "user:alice", "+any:", "-hostname:x"] {
            let e = RowFilter::parse_strict(bad).unwrap_err();
            assert!(e.starts_with("[E-VIEW-FILTER]"), "{bad}: {e}");
        }
        assert!(RowFilter::parse_strict("user:alice").unwrap_err().contains("target_user_name"), "the columns are named");
    }

    /// `--filter` and `--select`: the window opens in Timeline mode,
    /// narrowed, on the row, its detail shown.
    #[test]
    fn the_window_opens_on_a_row_asked_for() {
        let dir = super::super::headless::scratch("select");
        let csv = dir.join("timeline.csv");
        std::fs::write(&csv, format!("{}\n{}\n", crate::csv_out::HEADER, twelve().join("\n"))).unwrap();
        let files = vec![csv.to_string_lossy().to_string()];
        let opts = |filters: &[&str], select: Option<&str>| crate::view::Options { files: files.clone(), alpha: 0.05, focus: None, rows: None, events: Vec::new(), start: None, end: None, renderer: None, case: None, filters: filters.iter().map(|s| s.to_string()).collect(), select: select.map(str::to_string), motion: false };
        let mut rig = Rig::open_with("select", &csv, opts(&["+target_user_name:alice"], Some("5")));
        assert!(rig.v.show_table && rig.v.show_inspector);
        assert_eq!(rig.v.table_sel, Some((0, 3)));
        assert_eq!(rig.v.table_raw_rows().len(), 7, "alice's rows");
        assert!(rig.sees("Line 5") && rig.sees(LONG));
        rig.shot("opened");
        // a row the filter leaves out is said, with its code
        let rig = Rig::open_with("select", &csv, opts(&["+target_user_name:alice"], Some("3")));
        assert!(rig.v.status.starts_with("[E-VIEW-SELECT]"), "{}", rig.v.status);
        assert_eq!(rig.v.table_sel, None);
        // before any window: what the options ask is checked
        assert!(crate::view::check_options(&opts(&[], Some("57"))).is_ok());
        assert!(crate::view::check_options(&opts(&["nope:x"], None)).unwrap_err().starts_with("[E-VIEW-FILTER]"));
        assert!(crate::view::check_options(&opts(&[], Some("1"))).unwrap_err().starts_with("[E-VIEW-SELECT]"));
        let mut o = opts(&[], None);
        o.rows = Some("1,x".into());
        assert!(crate::view::check_options(&o).unwrap_err().starts_with("[E-VIEW-ROWS]"));
        o.rows = None;
        o.renderer = Some("vulkan".into());
        assert!(crate::view::check_options(&o).unwrap_err().starts_with("[E-VIEW-RENDERER]"));
        o.renderer = Some("Software".into());
        assert!(crate::view::check_options(&o).is_ok());
    }

    /// While a hunt writes the timeline no mark is written, and what was
    /// typed stays in the box for when it ends.
    #[test]
    fn no_mark_while_a_hunt_writes_the_timeline() {
        let mut rig = timeline("hunting");
        let before = std::fs::read_to_string(&rig.csv).unwrap();
        rig.click_row(2);
        rig.v.row_panel.as_mut().unwrap().pending = Some(1);
        rig.v.row_panel.as_mut().unwrap().notes = "typed during the hunt".into();
        rig.v.job = Some(tasks::Job::idle(tasks::JobKind::Hunt));
        rig.v.write_row_mark();
        let p = rig.v.row_panel.as_ref().unwrap();
        assert!(p.failed && p.msg.starts_with("[E-VIEW-MARK-HUNT]"), "{}", p.msg);
        assert_eq!((p.pending, p.notes.as_str()), (Some(1), "typed during the hunt"));
        assert_eq!(std::fs::read_to_string(&rig.csv).unwrap(), before);
        // the connection's own mark is refused the same way
        rig.v.mark_rows(0, &[(0, 2)], 1);
        assert!(rig.v.mark_msg.starts_with("[E-VIEW-MARK-HUNT]"), "{}", rig.v.mark_msg);
        assert_eq!(std::fs::read_to_string(&rig.csv).unwrap(), before);
        // a job of another kind (a parse of other evidence) does not write this file
        rig.v.job = None;
        rig.v.write_row_mark();
        assert!(!rig.v.row_panel.as_ref().unwrap().failed);
        assert!(std::fs::read_to_string(&rig.csv).unwrap().contains("typed during the hunt"));
    }

    /// A row whose file is gone says so in its panel, with its code, and
    /// the window goes on.
    #[test]
    fn a_row_that_cannot_be_read_says_so() {
        let mut rig = timeline("unreadable");
        std::fs::remove_file(&rig.csv).unwrap();
        rig.v.table_raw_cache.clear();
        rig.click_row(2);
        let p = rig.v.row_panel.as_ref().unwrap();
        assert!(p.failed && p.fields.is_empty() && p.msg.starts_with("[E-VIEW-ROW-READ]"), "{}", p.msg);
        assert!(rig.sees("[E-VIEW-ROW-READ]"));
        rig.frames(5);
        rig.key(Key::ArrowDown);
        assert_eq!(rig.v.table_sel, Some((0, 3)));
    }

    /// The look of the timeline that cannot be kept is said, not lost
    /// without a word; kept, it is written whole.
    #[test]
    fn a_look_that_cannot_be_kept_is_said() {
        let dir = super::super::headless::scratch("look");
        let l = TableLook { font: 15.0, ..TableLook::default() };
        let good = dir.join("settings").join("timeline.json");
        l.save_to(&good).unwrap();
        assert_eq!(serde_json::from_str::<TableLook>(&std::fs::read_to_string(&good).unwrap()).unwrap(), l);
        assert_eq!(std::fs::read_dir(good.parent().unwrap()).unwrap().count(), 1, "nothing left beside it");
        // a folder that cannot be made: a file is where it would go
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let e = l.save_to(&blocker.join("timeline.json")).unwrap_err();
        assert!(e.starts_with("[E-VIEW-SETTINGS]") && e.contains("timeline.json"), "{e}");
    }

    /// The row of a connection's list is read whole with a click, and stays
    /// until it is closed: its detail was only whole while the pointer was
    /// held over it.
    #[test]
    fn a_row_of_a_connection_opens_whole_in_the_inspector() {
        let mut rig = Rig::open("edge-row", &twelve());
        rig.v.filter.view = View::All;
        rig.v.draft.view = View::All;
        rig.v.requery(true);
        let k = rig.v.graph.edges.iter().position(|g| rig.v.store.hosts.name(g.dst) == "SRV04").expect("the connection to SRV04");
        rig.v.selected = Some(Sel::Edge(k));
        rig.v.tab = Tab::Selection;
        rig.frames(3);
        assert!(!rig.sees(LONG), "the list cuts the detail");
        rig.v.open_edge_row((0, 3));
        rig.frames(2);
        assert!(rig.sees(LONG), "the row open shows it whole");
        rig.hover(egui::pos2(300.0, 300.0));
        rig.frames(20);
        assert!(rig.sees(LONG), "with the pointer elsewhere too");
        rig.shot("edge-row");
        // the same click closes it
        rig.v.open_edge_row((0, 3));
        rig.frames(2);
        assert!(!rig.sees(LONG));
        // another connection picked: the row open is not of it
        rig.v.open_edge_row((0, 3));
        let other = rig.v.graph.edges.iter().position(|g| rig.v.store.hosts.name(g.dst) == "SRV01").unwrap();
        rig.v.selected = Some(Sel::Edge(other));
        rig.frames(2);
        assert!(!rig.sees(LONG));
    }

    /// At 1280 x 720, the size of a small laptop and of a shared screen,
    /// nothing of the bars is drawn over anything else: the tools of the
    /// picture that do not fit wait in a menu.
    #[test]
    fn the_bars_fit_a_window_of_1280() {
        use super::super::chrome::tools_that_fit;
        assert_eq!(tools_that_fit(2000.0, 7), 7);
        assert_eq!(tools_that_fit(452.0 + 36.0 * 7.0, 7), 7, "just room for all");
        assert_eq!(tools_that_fit(452.0 + 36.0 * 7.0 - 1.0, 7), 5, "one place is the menu's");
        assert_eq!(tools_that_fit(452.0 + 36.0, 7), 0, "only the menu");
        assert_eq!(tools_that_fit(100.0, 7), 0);
        let mut rig = Rig::open("bars", &twelve());
        rig.v.filter.view = View::All;
        rig.v.draft.view = View::All;
        rig.v.requery(true);
        rig.frames(3);
        // at the least width the window takes, at 1280 and as it opens by itself
        for width in [900.0, 1280.0, 1460.0, 1920.0] {
            rig.resize(width, 720.0);
            rig.frames(3);
            rig.shot("graph");
            // the widgets of the toolbar: none is drawn over another
            let bar: Vec<egui::Rect> = rig.widgets.iter().copied().filter(|r| r.top() >= 38.0 && r.bottom() <= 80.0 && r.width() > 8.0 && r.width() < 400.0).collect();
            assert!(bar.len() >= 9, "the toolbar's buttons were found: {}", bar.len());
            for (i, a) in bar.iter().enumerate() {
                for b in bar.iter().skip(i + 1) {
                    let inside = a.contains_rect(*b) || b.contains_rect(*a);
                    assert!(inside || !a.shrink(1.0).intersects(b.shrink(1.0)), "at {width} wide two buttons of the toolbar overlap: {a:?} and {b:?}");
                }
            }
            if width >= 1460.0 {
                assert!(bar.len() >= 19, "every tool of the picture is on the bar at {width}: {}", bar.len());
            }
        }
    }
}

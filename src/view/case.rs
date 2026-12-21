//! What the window keeps: the timelines it is open on, the saved views,
//! the style, the merged hosts, the subnets (`views`), the presentation
//! (`story`) and the notes on hosts, connections and the case. One object,
//! in one file. The marks (`verdict`, `notes` of a row) are not here: they
//! are cells of the CSV.
//!
//! Where that object is:
//!
//! - **the timeline's own place**, with nothing asked: the one
//!   `timeline_file` describes for the first timeline. Inside a case of
//!   agentc00pr (a folder above the timeline holds a `case.json`) it is the
//!   one file of the case, `<case>/case.agentc00pr`, under the timeline's
//!   key, and nothing is written next to the timeline; outside a case it is
//!   `<name>.masstin` next to the timeline. It is the same place the parsers
//!   and the hunt write their records to, and it is written only when there
//!   is something to keep.
//! - **a case the analyst saved by name** (`Save as a case…`, `--case`): a
//!   `.masstin` wherever they want it (a folder of their own, not the share
//!   the evidence sits on), naming one timeline or several. While it is open
//!   nothing is written next to the timelines.
//!
//! Whoever writes the object changes its own keys and leaves every other
//! as it is on disk, the ones this version does not know too.
//!
//! Older versions kept three files next to the timeline when it had no
//! masstin file (`<timeline>.views.json`, `.story.json`, `.notes.json`).
//! They are read once, written into the one file, read back to check, and
//! removed (`of_timeline`). `-a state --adopt` takes the same files from
//! any folder, as a copy (`super::adopt`); both read them with [`read_side`].
//!
//! The object is read key by key, and inside a key part by part
//! (`crate::tolerant`): a value of another type, or a word of an
//! enumeration a later masstin added, sets that part aside and no more.
//! The rest is used, the part is said once (`E-VIEW-STATE-UNREAD`), and
//! every writing puts it back as it was found ([`Aside`]), with the fields
//! this masstin does not know.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::notes::{Note, Notes};
use super::present::{Look, Recording, StepOverride, Story, Stretch};
use super::views::{SavedView, ViewsFile};
use crate::tolerant::{self, Unread};

/// The extension a case file carries.
pub const EXT: &str = "masstin";

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CaseFile {
    /// the format's version
    #[serde(default)]
    pub masstin_case: u32,
    /// the timelines, as they were opened
    #[serde(default)]
    pub timelines: Vec<String>,
    #[serde(default)]
    pub views: ViewsFile,
    #[serde(default)]
    pub story: Story,
    #[serde(default)]
    pub notes: Vec<Note>,
    /// the keys as they were read, for the writing: what this masstin did
    /// not read of them, and the fields it does not know, go back as found
    #[serde(skip)]
    pub aside: Aside,
}

/// The keys of the object the window reads and writes, besides the
/// format's version.
pub const KEYS: [&str; 4] = ["timelines", "views", "story", "notes"];

/// What was read of each key of a case, kept for the writing: the JSON as
/// found, what this masstin understood of it, and the parts it did not
/// read. See `crate::tolerant::weave`.
#[derive(Clone, Default)]
pub struct Aside {
    parts: BTreeMap<&'static str, Part>,
    /// the parts that did not read, each a line with `E-VIEW-STATE-UNREAD`
    pub said: Vec<String>,
}

#[derive(Clone)]
struct Part {
    raw: Value,
    base: Value,
    unread: Vec<Unread>,
}

impl Aside {
    /// The parts that did not read, as `key.path` (`story.timing`, `notes[3]`).
    pub fn unread(&self) -> Vec<String> {
        self.parts.iter().flat_map(|(k, p)| p.unread.iter().map(move |u| tolerant::named(k, &u.path))).collect()
    }
}

/// `views` as this masstin reads it, and the parts it does not: a saved
/// view, a merge or a subnet that does not read is set aside alone, the
/// style in use whole.
pub fn read_views(raw: &Value) -> (ViewsFile, Vec<Unread>) {
    let mut unread = Vec::new();
    let good = tolerant::good_fields(
        raw,
        "",
        &tolerant::reads::<ViewsFile>(),
        &|k, v, at, u| match k {
            "views" => Some(tolerant::good_items(v, at, &tolerant::reads::<SavedView>(), u)),
            "merges" | "subnets" => Some(tolerant::good_items(v, at, &tolerant::reads::<(String, String)>(), u)),
            _ => None,
        },
        &mut unread,
    );
    let views = tolerant::typed(raw, good, &mut unread);
    (views, unread)
}

/// `story` as this masstin reads it, and the parts it does not: a field
/// alone, a step or a stretch alone, a field of the look or of the
/// recording alone.
pub fn read_story(raw: &Value) -> (Story, Vec<Unread>) {
    let mut unread = Vec::new();
    let good = tolerant::good_fields(
        raw,
        "",
        &tolerant::reads::<Story>(),
        &|k, v, at, u| match k {
            "steps" => Some(tolerant::good_entries(v, at, &tolerant::reads::<StepOverride>(), u)),
            "stretches" => Some(tolerant::good_items(v, at, &tolerant::reads::<Stretch>(), u)),
            "look" => Some(tolerant::good_fields(v, at, &tolerant::reads::<Look>(), &tolerant::whole, u)),
            "recording" => Some(tolerant::good_fields(v, at, &tolerant::reads::<Recording>(), &tolerant::whole, u)),
            _ => None,
        },
        &mut unread,
    );
    let story = tolerant::typed(raw, good, &mut unread);
    (story, unread)
}

/// `notes` (the list) as this masstin reads it, and the notes it does not.
pub fn read_notes(raw: &Value) -> (Vec<Note>, Vec<Unread>) {
    let mut unread = Vec::new();
    let good = tolerant::good_items(raw, "", &tolerant::reads::<Note>(), &mut unread);
    let notes = tolerant::typed(raw, good, &mut unread);
    (notes, unread)
}

fn put(disk: &mut serde_json::Map<String, Value>, mine: &serde_json::Map<String, Value>) {
    for (k, v) in mine {
        // (the version a file already says is the one of the masstin that made it)
        if k == "masstin_case" && disk.get(k).is_some_and(|d| !d.is_null()) {
            continue;
        }
        disk.insert(k.clone(), v.clone());
    }
}

/// `case.masstin`, whatever the case of the extension.
pub fn is_case(path: &str) -> bool {
    Path::new(path).extension().map_or(false, |e| e.eq_ignore_ascii_case(EXT))
}

impl CaseFile {
    /// The case in the file at `path`: a `.masstin` (or masstin's key of a
    /// per-timeline `.agentc00pr` an older version left).
    pub fn load(path: &Path) -> Result<CaseFile, String> {
        match crate::timeline_file::read_object(path) {
            Ok(Some(m)) => Ok(CaseFile::read(&m, &path.display().to_string())),
            Ok(None) => Err(format!("cannot read the case {}: it is not there", path.display())),
            Err(e) if e.to_string().contains(crate::timeline_file::E_CORRUPT) => Err(format!("{} is not a masstin case: {}", path.display(), e)),
            Err(e) => Err(format!("cannot read the case {}: {}", path.display(), e)),
        }
    }

    /// The case in an object as the file has it, key by key: a key (or a
    /// part of one) that does not read is set aside and said in
    /// `aside.said`, with `place` as where it is kept; the others are used.
    pub fn read(m: &serde_json::Map<String, Value>, place: &str) -> CaseFile {
        let mut c = CaseFile { masstin_case: m.get("masstin_case").and_then(|v| v.as_u64()).unwrap_or(0) as u32, ..Default::default() };
        for key in KEYS {
            if let Some(raw) = m.get(key).filter(|v| !v.is_null()) {
                c.take(key, raw, place);
            }
        }
        c
    }

    /// Read one key of the case from its JSON (see [`read`](Self::read)).
    pub fn take(&mut self, key: &'static str, raw: &Value, place: &str) {
        let (base, unread) = match key {
            "views" => {
                let (v, u) = read_views(raw);
                self.views = v;
                (serde_json::to_value(&self.views), u)
            }
            "story" => {
                let (v, u) = read_story(raw);
                self.story = v;
                (serde_json::to_value(&self.story), u)
            }
            "notes" => {
                let (v, u) = read_notes(raw);
                self.notes = v;
                (serde_json::to_value(&self.notes), u)
            }
            "timelines" => {
                let mut u = Vec::new();
                let good = tolerant::good_items(raw, "", &tolerant::reads::<String>(), &mut u);
                self.timelines = tolerant::typed(raw, good, &mut u);
                (serde_json::to_value(&self.timelines), u)
            }
            _ => return,
        };
        self.aside.said.extend(unread.iter().map(|u| tolerant::warning(place, key, u)));
        self.aside.parts.insert(key, Part { raw: raw.clone(), base: base.unwrap_or(Value::Null), unread });
    }

    /// Write the case into the file at `path`. Only the keys of the case are
    /// changed (`masstin_case`, `timelines`, `views`, `story`, `notes`):
    /// every other key the file has stays as it is on disk now, what the
    /// parsers and the hunt wrote and what this version does not know alike.
    /// Nothing is written when the file already says the same.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let mine = self.keys()?;
        crate::timeline_file::update_object(path, &|disk| put(disk, &mine))
    }

    /// The keys of the case, as they are written: what the case holds now,
    /// with what was set aside when each key was read put back as found.
    fn keys(&self) -> std::io::Result<serde_json::Map<String, serde_json::Value>> {
        let mut c = self.clone();
        c.masstin_case = 1;
        match serde_json::to_value(&c).map_err(std::io::Error::other)? {
            serde_json::Value::Object(mut mine) => {
                for (k, v) in mine.iter_mut() {
                    if let Some(p) = self.aside.parts.get(k.as_str()) {
                        *v = tolerant::weave(&p.raw, v.take(), &p.base, &p.unread);
                    }
                }
                Ok(mine)
            }
            _ => Err(std::io::Error::other("the case is not an object")),
        }
    }

    /// Write the case into the place of a timeline (`timeline_file::Home`:
    /// its own file, or its key in the file of its agentc00pr case), now,
    /// and say how it went. The object names its timeline. See [`save`](Self::save)
    /// for what is changed and what is left.
    pub fn save_at(&self, home: &crate::timeline_file::Home, timeline: &str) -> std::io::Result<()> {
        let mine = self.keys()?;
        crate::timeline_file::update_at(home, &|disk| {
            let was_empty = disk.is_empty();
            put(disk, &mine);
            crate::timeline_file::named_for(timeline, disk, was_empty);
        })
    }

    /// The same, without waiting on the disk: the change is handed to the
    /// one thread that writes that file in this program
    /// (`timeline_file::later`), which puts the changes that come close
    /// together into one writing. What goes wrong is said by
    /// `timeline_file::problems`. For the window. `timeline` is None for a
    /// case the analyst named, which is of no one timeline.
    pub fn save_later(&self, home: &crate::timeline_file::Home, timeline: Option<&str>) -> std::io::Result<()> {
        let mine = self.keys()?;
        let timeline = timeline.map(|t| t.to_string());
        crate::timeline_file::later(home, move |disk| {
            let was_empty = disk.is_empty();
            put(disk, &mine);
            if let Some(t) = &timeline {
                crate::timeline_file::named_for(t, disk, was_empty);
            }
        });
        Ok(())
    }

    /// The case at the place of a timeline.
    pub fn load_at(home: &crate::timeline_file::Home) -> Result<CaseFile, String> {
        match crate::timeline_file::read_at(home) {
            Ok(Some(m)) => Ok(CaseFile::read(&m, &home.to_string())),
            Ok(None) => Err(format!("cannot read the case {}: it is not there", home)),
            Err(e) => Err(format!("cannot read the case {}: {}", home, e)),
        }
    }

    /// A new case on these timelines, starting from what is already kept of
    /// the first of them (its views, its story, its notes).
    pub fn starting_from(timelines: &[String]) -> CaseFile {
        let mut c = CaseFile { masstin_case: 1, timelines: timelines.to_vec(), ..Default::default() };
        if let Some(own) = of_timeline(timelines) {
            c.views = own.case.views;
            c.story = own.case.story;
            c.notes = own.case.notes;
            c.aside = own.case.aside;
            c.aside.parts.remove("timelines");
        }
        c
    }

    /// The timelines where they are now: as written, or else, a case and its
    /// timelines having been moved together, by name next to the case file.
    /// Returns the ones found and the ones that are not.
    pub fn locate(&self, case_path: &Path) -> (Vec<String>, Vec<String>) {
        let dir = case_path.parent().map(Path::to_path_buf).unwrap_or_default();
        let (mut found, mut missing) = (Vec::new(), Vec::new());
        for t in &self.timelines {
            let p = PathBuf::from(t);
            if p.is_file() {
                found.push(t.clone());
                continue;
            }
            match p.file_name().map(|n| dir.join(n)).filter(|q| q.is_file()) {
                Some(q) => found.push(q.to_string_lossy().to_string()),
                None => missing.push(t.clone()),
            }
        }
        (found, missing)
    }
}

/// What the window keeps of a timeline with nothing asked, and where.
pub struct Own {
    /// the timeline's own place (see `timeline_file::home_of`), there or
    /// not yet: its `.masstin`, or its key in the `case.agentc00pr` of the
    /// agentc00pr case it is inside of
    pub home: crate::timeline_file::Home,
    /// what it holds of the window's, or a new case on the timelines
    pub case: CaseFile,
    /// what went wrong on the way, each with its code; empty when nothing did
    pub said: Vec<String>,
    /// Some: the file is there and is not a JSON object, or is the one of
    /// another timeline, so nothing is written to it (the text says why).
    /// A key of it that does not read does not freeze it: see `case.aside`
    pub frozen: Option<String>,
}

/// What a side file of an older version holds.
pub enum SideRead {
    /// what goes under its key (for the notes, the list), as the file has
    /// it, and the parts of it this masstin does not read
    Holds(Value, Vec<Unread>),
    /// nothing: no bytes, blanks, an object with nothing set
    Empty,
    /// it is not what its name says, with why (a text that follows the
    /// file's name: "is not JSON (…)")
    Not(String),
}

/// One of the side files older versions kept (`key`: `views`, `story` or
/// `notes`), read and checked by its content: it is text, JSON, an object,
/// it has keys of what masstin kept under that name, and at least one of
/// them reads. Nothing is written.
pub fn read_side(key: &str, path: &Path) -> SideRead {
    let what = match key {
        "views" => "views",
        "story" => "story",
        _ => "notes",
    };
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => return SideRead::Not(format!("cannot be read ({e})")),
    };
    let Ok(text) = std::str::from_utf8(&bytes) else { return SideRead::Not(format!("is not text (UTF-8), so it is not the {what} masstin kept there")) };
    let text = text.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return SideRead::Empty;
    }
    let root = match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(root)) => root,
        Ok(_) => return SideRead::Not(format!("is JSON but not an object, so it does not read as the {what} masstin kept there")),
        Err(e) => return SideRead::Not(format!("is not JSON ({e}): cut short, or edited by hand; it does not read as the {what} masstin kept there")),
    };
    if root.is_empty() {
        return SideRead::Empty;
    }
    let known: Vec<String> = match key {
        "views" => ["views", "last_style", "merges", "subnets"].iter().map(|k| k.to_string()).collect(),
        "story" => serde_json::to_value(Story::default()).ok().and_then(|v| v.as_object().map(|o| o.keys().cloned().collect())).unwrap_or_default(),
        _ => vec!["notes".to_string()],
    };
    let present: Vec<&String> = root.keys().filter(|k| known.contains(*k)).collect();
    if present.is_empty() {
        return SideRead::Not(format!("does not read as the {what} masstin kept there: it has none of its keys ({}{})", known.iter().take(4).cloned().collect::<Vec<_>>().join(", "), if known.len() > 4 { ", …" } else { "" }));
    }
    let value = if key == "notes" { root["notes"].clone() } else { Value::Object(root.clone()) };
    let (unread, unset) = match key {
        "views" => {
            let none = |k: &str| root.get(k).is_none_or(|v| v.is_null() || v.as_array().is_some_and(|a| a.is_empty()));
            (read_views(&value).1, ["views", "last_style", "merges", "subnets"].iter().all(|k| none(k)))
        }
        "story" => {
            let (story, unread) = read_story(&value);
            let unset = unread.is_empty() && present.len() == root.len() && story == Story::default();
            (unread, unset)
        }
        _ => (read_notes(&value).1, value.as_array().is_some_and(|a| a.is_empty())),
    };
    // a key does not read: set aside whole, or a list every item of which was
    let dead = |k: &str, v: &Value| unread.iter().any(|u| u.path == k) || v.as_array().is_some_and(|a| !a.is_empty() && (0..a.len()).all(|i| unread.iter().any(|u| u.path == tolerant::item(k, i))));
    let none_reads = unread.iter().any(|u| u.path.is_empty()) || if key == "notes" { dead("", &value) } else { present.iter().all(|k| dead(k, &root[k.as_str()])) };
    if none_reads {
        let first = unread.first().map(|u| format!(" (`{}`: {})", tolerant::named(key, &u.path), u.why)).unwrap_or_default();
        return SideRead::Not(format!("does not read as the {what} masstin kept there{first}"));
    }
    if unset {
        return SideRead::Empty;
    }
    SideRead::Holds(value, unread)
}

/// The parts of what the window keeps of a timeline that this masstin does
/// not read, each a line with `E-VIEW-STATE-UNREAD`; empty when all read.
/// Nothing is written. For `-a state`, which says what the window says.
pub fn unread_of(timeline: &str) -> Vec<String> {
    match crate::timeline_file::held(timeline) {
        Ok(Some((home, m))) => CaseFile::read(&m, &home.to_string()).aside.said,
        _ => Vec::new(),
    }
}

/// The side files older versions kept next to a timeline: the key each is
/// in the one file, and its path.
pub fn side_files(first: &str) -> [(&'static str, PathBuf); 3] {
    [("views", ViewsFile::path_for(first)), ("story", Story::path_for(first)), ("notes", Notes::path_for(first))]
}

/// The file of the first of these timelines, the one place the window
/// keeps things in when no case was named: where it is, and what it holds.
/// None only when no timeline is given.
///
/// What older versions left is put in its place on the way (see
/// `timeline_file::settle` for the file itself). The three side files
/// (`.views.json`, `.story.json`, `.notes.json`), each for a key the one
/// file does not have yet: read, written into the one file, read back to
/// check they are the same, and only then removed. One that does not read
/// is left where it is and not used (`E-VIEW-STATE-ADOPT`). Nothing is
/// written when there is nothing to take.
pub fn of_timeline(timelines: &[String]) -> Option<Own> {
    use crate::timeline_file as tf;
    let first = timelines.first()?;
    let mut said = Vec::new();
    let home = tf::settle(first).unwrap_or_else(|e| {
        said.push(e.to_string());
        tf::home_of(first)
    });
    let mut frozen = None;
    let raw = match tf::read_at(&home) {
        // (a file under this timeline's name that is another timeline's is not read as this one's)
        Ok(Some(m)) if !home.in_case() && !tf::is_of(&m, first) => {
            frozen = Some(format!("[{}] {} is the file of another timeline: nothing of {} is written to it", tf::E_OTHER, home, first));
            None
        }
        Ok(Some(m)) => Some(m),
        // nothing there: what an older place still holds, when it could not be moved
        Ok(None) => tf::read_all(first),
        Err(e) => {
            frozen = Some(e.to_string());
            None
        }
    };
    // (key by key: one that does not read is set aside and said, the others are used)
    let mut case = match &raw {
        None => CaseFile::default(),
        Some(m) => CaseFile::read(m, &home.to_string()),
    };
    said.extend(case.aside.said.iter().cloned());
    case.masstin_case = 1;
    if case.timelines.is_empty() {
        case.timelines = timelines.iter().map(|t| absolute(t)).collect();
    }
    // the side files of older versions, for the keys the one file has not
    let has = |k: &str| raw.as_ref().is_some_and(|m| m.contains_key(k));
    let mut taken: Vec<(&str, PathBuf)> = Vec::new();
    for (key, side) in side_files(first) {
        if has(key) || !side.is_file() {
            continue;
        }
        match read_side(key, &side) {
            SideRead::Not(why) => said.push(format!("[{}] {} {}: it is left where it is and not used", tf::E_ADOPT, side.display(), why)),
            SideRead::Empty => taken.push((key, side)),
            SideRead::Holds(value, _) => {
                let before = case.aside.said.len();
                case.take(key, &value, &side.display().to_string());
                said.extend(case.aside.said[before..].iter().cloned());
                taken.push((key, side));
            }
        }
    }
    if let Some(why) = &frozen {
        said.push(why.clone());
    } else if !taken.is_empty() {
        let part = |c: &CaseFile, key: &str| serde_json::to_value(c).ok().and_then(|v| v.get(key).cloned());
        match case.save_at(&home, first).map_err(|e| e.to_string()).and_then(|()| CaseFile::load_at(&home)) {
            Ok(back) => {
                for (key, side) in &taken {
                    if part(&back, key) != part(&case, key) {
                        said.push(format!("[{}] {} was written into {} and did not read back the same: it is left where it is", tf::E_ADOPT, side.display(), home));
                    } else if let Err(e) = std::fs::remove_file(side) {
                        said.push(format!("[{}] {} is now in {} and could not be removed: {}", tf::E_ADOPT, side.display(), home, e));
                    }
                }
            }
            Err(e) => said.push(format!("{} (the views, story and notes next to the timeline are used from where they are)", e)),
        }
    }
    Some(Own { home, case, said, frozen })
}

/// The path as an absolute one, so a case names its timelines wherever it is
/// opened from.
pub fn absolute(path: &str) -> String {
    std::path::absolute(path).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| path.to_string())
}

/// The case `-a view --case` asks for: the file if it is there (the timelines
/// given, if any, replace the ones it names), a new one on the timelines given
/// otherwise. Written at once, so the case exists from the start.
pub fn open_for(path: &Path, timelines: &[String]) -> Result<CaseFile, String> {
    let mut c = if path.is_file() {
        CaseFile::load(path)?
    } else if timelines.is_empty() {
        return Err(format!("the case {} does not exist yet: give its timelines with -f to start it", path.display()));
    } else {
        CaseFile::starting_from(timelines)
    };
    if timelines.is_empty() {
        let (found, missing) = c.locate(path);
        if !missing.is_empty() {
            return Err(format!("the case {} names timelines that are not there: {}", path.display(), missing.join(", ")));
        }
        c.timelines = found;
    } else {
        c.timelines = timelines.iter().map(|t| absolute(t)).collect();
    }
    c.save(path).map_err(|e| format!("cannot write the case {}: {}", path.display(), e))?;
    Ok(c)
}

/// `D:\x\timeline.csv` -> `timeline.masstin`, the name a new case is offered.
pub fn suggested_name(first_csv: Option<&str>) -> String {
    let stem = first_csv.and_then(|f| Path::new(f).file_stem()).map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "case".into());
    format!("{}.{}", stem, EXT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::notes::NoteTarget;

    #[test]
    fn a_case_keeps_everything_and_finds_moved_timelines() {
        let dir = std::env::temp_dir().join(format!("masstin-case-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("share")).unwrap();
        let csv = dir.join("share").join("timeline.csv");
        std::fs::write(&csv, "x\n").unwrap();
        let csv = csv.to_string_lossy().to_string();

        let mut c = CaseFile::starting_from(&[csv.clone()]);
        c.views.merges.push(("10.0.0.5".into(), "SRV01".into()));
        c.story.title = "the intrusion".into();
        let mut n = Notes::default();
        n.add(NoteTarget::Free, "start here");
        c.notes = n.notes;
        let case = dir.join("cases").join("acme.masstin");
        c.save(&case).unwrap();
        // nothing went next to the timeline
        assert_eq!(std::fs::read_dir(dir.join("share")).unwrap().count(), 1);

        // what masstin wrote into that file meanwhile stays when the case is saved again
        let mut disk: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&case).unwrap()).unwrap();
        disk["hunt"] = serde_json::json!({"masstin_hunt": 1, "alpha": 0.05});
        disk["ingests"] = serde_json::json!([{"action": "parse"}]);
        std::fs::write(&case, disk.to_string()).unwrap();
        c.save(&case).unwrap();
        let disk: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&case).unwrap()).unwrap();
        assert_eq!((disk["hunt"]["alpha"].as_f64(), disk["ingests"][0]["action"].as_str(), disk["story"]["title"].as_str()), (Some(0.05), Some("parse"), Some("the intrusion")));

        let back = CaseFile::load(&case).unwrap();
        assert_eq!(back.masstin_case, 1);
        assert_eq!(back.views.merges, vec![("10.0.0.5".to_string(), "SRV01".to_string())]);
        assert_eq!(back.story.title, "the intrusion");
        assert_eq!(back.notes.len(), 1);
        assert_eq!(back.locate(&case), (vec![csv.clone()], vec![]));

        // the case and its timeline moved to another folder together
        let moved = dir.join("elsewhere");
        std::fs::create_dir_all(&moved).unwrap();
        std::fs::rename(&case, moved.join("acme.masstin")).unwrap();
        std::fs::rename(&csv, moved.join("timeline.csv")).unwrap();
        let (found, missing) = back.locate(&moved.join("acme.masstin"));
        assert_eq!(found, vec![moved.join("timeline.csv").to_string_lossy().to_string()]);
        assert!(missing.is_empty());
        let (found, missing) = back.locate(&dir.join("acme.masstin"));
        assert!(found.is_empty());
        assert_eq!(missing, vec![csv]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_masstin_file_of_a_timeline_is_its_case() {
        let dir = std::env::temp_dir().join(format!("masstin-case-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let csv = dir.join("timeline.csv").to_string_lossy().to_string();
        std::fs::write(&csv, "x\n").unwrap();
        // no masstin file: its place is known, and nothing is made by looking
        let own = of_timeline(&[csv.clone()]).unwrap();
        assert_eq!(own.home, crate::timeline_file::Home::own(&dir.join("timeline.masstin")));
        assert!(own.said.is_empty() && own.frozen.is_none() && own.case.notes.is_empty());
        assert_eq!(own.case.timelines, vec![absolute(&csv)]);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "only the timeline");
        // views kept next to the timeline by an older version, then a hunt writes the masstin file
        let mut vf = ViewsFile::default();
        vf.merges.push(("10.0.0.5".into(), "SRV01".into()));
        std::fs::write(ViewsFile::path_for(&csv), serde_json::to_string_pretty(&vf).unwrap()).unwrap();
        crate::timeline_file::set(&csv, "hunt", serde_json::json!({"masstin_hunt": 1, "alpha": 0.05})).unwrap();
        let own = of_timeline(&[csv.clone()]).unwrap();
        let (path, mut c) = (own.home.file, own.case);
        assert_eq!(path, dir.join("timeline.masstin"));
        assert!(own.said.is_empty(), "{:?}", own.said);
        assert_eq!(c.views.merges, vec![("10.0.0.5".to_string(), "SRV01".to_string())], "what was next to the timeline is taken");
        assert!(!ViewsFile::path_for(&csv).exists(), "and the side file is gone once the one file holds it");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "the timeline and its one file");
        // saved as the case: the hunt stays, and the file is the one read
        c.views.merges.push(("10.0.0.6".into(), "SRV02".into()));
        c.save(&path).unwrap();
        let back = of_timeline(&[csv.clone()]).unwrap().case;
        assert_eq!(back.views.merges.len(), 2);
        assert_eq!(crate::timeline_file::get(&csv, "hunt").unwrap()["alpha"].as_f64(), Some(0.05));
        // something else under that name: said with its code, never written over
        std::fs::write(&path, "not json").unwrap();
        let own = of_timeline(&[csv]).unwrap();
        assert!(own.frozen.as_ref().is_some_and(|w| w.starts_with("[E-VIEW-STATE-CORRUPT] ")), "{:?}", own.frozen);
        assert!(own.case.views.merges.is_empty());
        assert!(own.case.save(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn folder(name: &str) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("masstin-case-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let csv = dir.join("WS01.csv").to_string_lossy().to_string();
        std::fs::write(&csv, "x\n").unwrap();
        (dir, csv)
    }

    fn listed(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    /// The three side files an older version left, with something in each.
    fn old_side_files(csv: &str) {
        let mut vf = ViewsFile::default();
        vf.merges.push(("10.0.0.5".into(), "SRV01".into()));
        vf.subnets.push(("10.0.0.0/24".into(), "servers".into()));
        std::fs::write(ViewsFile::path_for(csv), serde_json::to_string_pretty(&vf).unwrap()).unwrap();
        let story = Story { title: "the intrusion".into(), ..Default::default() };
        std::fs::write(Story::path_for(csv), serde_json::to_string_pretty(&story).unwrap()).unwrap();
        let mut n = Notes::default();
        n.add(NoteTarget::Host("SRV01".into()), "pivot box");
        std::fs::write(Notes::path_for(csv), serde_json::to_string_pretty(&n).unwrap()).unwrap();
    }

    #[test]
    fn the_side_files_of_older_versions_go_into_the_one_file_and_away() {
        let (dir, csv) = folder("sides");
        old_side_files(&csv);
        assert_eq!(listed(&dir), ["WS01.csv", "WS01.notes.json", "WS01.story.json", "WS01.views.json"]);
        let own = of_timeline(&[csv.clone()]).unwrap();
        assert!(own.said.is_empty(), "{:?}", own.said);
        assert_eq!(listed(&dir), ["WS01.csv", "WS01.masstin"], "one file where there were three");
        assert_eq!((own.case.views.merges.len(), own.case.views.subnets.len(), own.case.story.title.as_str(), own.case.notes.len()), (1, 1, "the intrusion", 1));
        // and it reads back the same the next time
        let again = of_timeline(&[csv.clone()]).unwrap();
        assert_eq!(serde_json::to_value(&again.case).unwrap(), serde_json::to_value(&own.case).unwrap());
        assert_eq!(again.case.notes[0].text, "pivot box");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A case of agentc00pr with a timeline where a tool writes it:
    /// `(case, case/processed/WS01/masstin, the CSV)`.
    fn case_folder(name: &str) -> (PathBuf, PathBuf, String) {
        let case = std::env::temp_dir().join(format!("masstin-case-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&case);
        let host = case.join("processed").join("WS01").join("masstin");
        std::fs::create_dir_all(&host).unwrap();
        std::fs::write(case.join("case.json"), "{}").unwrap();
        let csv = host.join("WS01.csv").to_string_lossy().to_string();
        std::fs::write(&csv, "x\n").unwrap();
        (case, host, csv)
    }

    const SLOT: &str = "processed/WS01/masstin/WS01.csv";

    #[test]
    fn inside_a_case_the_side_files_go_into_the_file_of_the_case_and_nothing_stays_next_to_the_timeline() {
        let (case, host, csv) = case_folder("sides-in-case");
        old_side_files(&csv);
        let file = case.join("case.agentc00pr");
        std::fs::write(&file, r#"{"agentc00pr_file": 2, "timelines": {"processed/WS01/masstin/WS01.csv": {"caarea": {"k": 1}}}}"#).unwrap();
        let own = of_timeline(&[csv.clone()]).unwrap();
        assert!(own.said.is_empty(), "{:?}", own.said);
        assert_eq!(own.home, crate::timeline_file::Home { file: file.clone(), slot: Some(SLOT.to_string()) });
        assert_eq!(listed(&host), ["WS01.csv"], "no .masstin, no side file: the timeline alone");
        assert_eq!(listed(&case), ["case.agentc00pr", "case.json", "processed"]);
        let whole: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(whole["timelines"][SLOT]["caarea"]["k"], 1);
        assert_eq!(whole["timelines"][SLOT]["masstin"]["story"]["title"], "the intrusion");
        assert_eq!(whole["timelines"][SLOT]["masstin"]["notes"][0]["text"], "pivot box");
        assert_eq!(whole["timelines"][SLOT]["masstin"]["timeline"], "WS01.csv");
        assert_eq!(CaseFile::load_at(&own.home).unwrap().views.merges.len(), 1);
        // the same with a `.masstin` and a per-timeline file of agentc00pr's of before next to it
        let (case, host, csv) = case_folder("olds-in-case");
        std::fs::write(Story::path_for(&csv), serde_json::to_string_pretty(&Story { title: "the intrusion".into(), ..Default::default() }).unwrap()).unwrap();
        std::fs::write(host.join("WS01.masstin"), r#"{"masstin_case": 1, "hunt": {"alpha": 0.05}, "notes": [{"when": "2026-01-01 10:00:00", "target": "Free", "text": "kept"}]}"#).unwrap();
        let own = of_timeline(&[csv.clone()]).unwrap();
        assert!(own.said.is_empty(), "{:?}", own.said);
        assert_eq!(listed(&host), ["WS01.csv"]);
        assert_eq!((own.case.notes[0].text.as_str(), own.case.story.title.as_str()), ("kept", "the intrusion"));
        assert_eq!(crate::timeline_file::get(&csv, "hunt").unwrap()["alpha"].as_f64(), Some(0.05));
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn a_side_file_is_only_taken_for_a_key_the_one_file_has_not() {
        let (dir, csv) = folder("sides-some");
        old_side_files(&csv);
        // the one file already has notes of its own (and no views, no story)
        std::fs::write(dir.join("WS01.masstin"), r#"{"masstin_case": 1, "notes": [{"when": "2026-01-01 10:00:00", "target": "Free", "text": "kept"}]}"#).unwrap();
        let own = of_timeline(&[csv.clone()]).unwrap();
        assert!(own.said.is_empty(), "{:?}", own.said);
        assert_eq!(own.case.notes.len(), 1);
        assert_eq!(own.case.notes[0].text, "kept", "the one file's notes are the ones in use");
        assert_eq!(own.case.story.title, "the intrusion");
        assert_eq!(listed(&dir), ["WS01.csv", "WS01.masstin", "WS01.notes.json"], "the notes file was not taken, so it is not removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_side_file_that_does_not_read_is_left_where_it_is() {
        let (dir, csv) = folder("sides-bad");
        old_side_files(&csv);
        std::fs::write(ViewsFile::path_for(&csv), "{\"views\": [{\"name\": \"my filter\", ").unwrap();
        let own = of_timeline(&[csv.clone()]).unwrap();
        assert_eq!(own.said.len(), 1, "{:?}", own.said);
        assert!(own.said[0].starts_with("[E-VIEW-STATE-ADOPT] ") && own.said[0].contains("WS01.views.json"), "{:?}", own.said);
        assert_eq!(listed(&dir), ["WS01.csv", "WS01.masstin", "WS01.views.json"], "kept as it is, and no copy of it made");
        assert_eq!(std::fs::read_to_string(ViewsFile::path_for(&csv)).unwrap(), "{\"views\": [{\"name\": \"my filter\", ");
        assert_eq!(own.case.story.title, "the intrusion", "the two that read were taken");
        // an empty one holds nothing: it just goes
        let (dir2, csv2) = folder("sides-empty");
        std::fs::write(Notes::path_for(&csv2), "").unwrap();
        let own = of_timeline(&[csv2]).unwrap();
        assert!(own.said.is_empty(), "{:?}", own.said);
        assert!(!listed(&dir2).iter().any(|n| n.ends_with(".notes.json")), "{:?}", listed(&dir2));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[cfg(unix)]
    #[test]
    fn side_files_on_a_folder_that_cannot_be_written_are_used_from_where_they_are() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, csv) = folder("sides-ro");
        old_side_files(&csv);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let own = of_timeline(&[csv.clone()]).unwrap();
        let listed = listed(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(own.case.story.title, "the intrusion", "what they hold is in use");
        if !listed.contains(&"WS01.masstin".to_string()) {
            assert_eq!(listed, ["WS01.csv", "WS01.notes.json", "WS01.story.json", "WS01.views.json"]);
            assert!(own.said.iter().any(|s| s.contains("E-VIEW-STATE-WRITE")), "{:?}", own.said);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saving_keeps_every_key_that_is_not_the_cases() {
        for in_case in [false, true] {
            let (dir, host, csv) = if in_case {
                case_folder("foreign-in-case")
            } else {
                let (dir, csv) = folder("foreign");
                (dir.clone(), dir, csv)
            };
            let path = if in_case { dir.join("case.agentc00pr") } else { dir.join("WS01.masstin") };
            let own = r#"{"masstin_case": 1, "timelines": [], "hunt": {"alpha": 0.05}, "ingests": [{"action": "parse"}], "hosts": [1], "agentc00pr": {"case": "/c"}, "of_a_later_version": {"deep": [1, 2, 3]}, "another": "text"}"#;
            let text = if in_case { format!(r#"{{"agentc00pr_file": 2, "rev": 4, "zz": null, "timelines": {{"other.csv": {{"masstin": {{"notes": [1]}}}}, "processed/WS01/masstin/WS01.csv": {{"caarea": {{"procs": 9}}, "masstin": {}}}}}}}"#, own) } else { own.to_string() };
            std::fs::write(&path, text).unwrap();
            let own = of_timeline(&[csv.clone()]).unwrap();
            assert_eq!(own.home.file, path);
            let mut c = own.case;
            c.story.title = "kept".into();
            c.save_at(&own.home, &csv).unwrap();
            // and through the writer the window uses
            c.views.merges.push(("10.0.0.5".into(), "SRV01".into()));
            c.save_later(&own.home, Some(&csv)).unwrap();
            crate::timeline_file::flush();
            let whole: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let mine = if in_case { &whole["timelines"][SLOT]["masstin"] } else { &whole };
            assert_eq!(mine["story"]["title"], "kept");
            assert_eq!(mine["views"]["merges"][0][1], "SRV01");
            assert_eq!(mine["of_a_later_version"], serde_json::json!({"deep": [1, 2, 3]}), "a key this version does not know");
            assert_eq!(mine["another"], "text");
            assert_eq!((mine["hunt"]["alpha"].as_f64(), mine["ingests"][0]["action"].as_str(), mine["hosts"][0].as_u64(), mine["agentc00pr"]["case"].as_str()), (Some(0.05), Some("parse"), Some(1), Some("/c")));
            assert_eq!(mine["timeline"], "WS01.csv", "the object names its timeline");
            if in_case {
                assert_eq!(whole["timelines"][SLOT]["caarea"]["procs"], 9, "another tool's object of the same timeline");
                assert_eq!(whole["timelines"]["other.csv"], serde_json::json!({"masstin": {"notes": [1]}}), "another timeline");
                assert!(whole.as_object().unwrap().contains_key("zz"));
                assert_eq!((whole["agentc00pr_file"].as_u64(), whole["rev"].as_u64()), (Some(2), Some(6)));
                assert_eq!(listed(&host), ["WS01.csv"], "nothing next to the timeline");
            } else {
                assert_eq!(listed(&dir).len(), 2, "{:?}", listed(&dir));
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A whole key of another shape: before, the window used none of the file and wrote
    /// nothing to it. Now that key alone is set aside, said, and written back as found.
    #[test]
    fn a_key_of_another_shape_is_set_aside_alone_and_the_file_is_still_written() {
        let (dir, csv) = folder("shape");
        let path = dir.join("WS01.masstin");
        std::fs::write(&path, r#"{"views": [1, 2, 3], "story": {"title": "kept"}, "hunt": {"alpha": 0.05}}"#).unwrap();
        let own = of_timeline(&[csv.clone()]).unwrap();
        assert!(own.frozen.is_none(), "{:?}", own.frozen);
        assert_eq!(own.said.len(), 1, "{:?}", own.said);
        assert!(own.said[0].starts_with("[E-VIEW-STATE-UNREAD] ") && own.said[0].contains("`views` holds a value this masstin does not read") && own.said[0].contains("[1,2,3]") && own.said[0].contains("WS01.masstin"), "{:?}", own.said);
        assert_eq!(own.case.story.title, "kept", "the other keys are in use");
        assert!(own.case.views.views.is_empty() && own.case.views.merges.is_empty());
        assert_eq!(own.case.aside.unread(), ["views"]);
        // nothing is written by reading
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"views": [1, 2, 3], "story": {"title": "kept"}, "hunt": {"alpha": 0.05}}"#);
        // the window saves (a note, a merge made in this masstin): the key is as found
        let mut c = own.case;
        c.notes.push(Note { when: "2026-01-01 10:00:00".into(), target: NoteTarget::Free, text: "new".into() });
        c.views.merges.push(("10.0.0.5".into(), "SRV01".into()));
        c.save_at(&own.home, &csv).unwrap();
        let disk = on_disk(&path);
        assert_eq!(disk["views"], serde_json::json!([1, 2, 3]), "never replaced by what this masstin has");
        assert_eq!((disk["notes"][0]["text"].as_str(), disk["story"]["title"].as_str(), disk["hunt"]["alpha"].as_f64()), (Some("new"), Some("kept"), Some(0.05)));
        // and read again it says the same once more, with the note
        let again = of_timeline(&[csv]).unwrap();
        assert_eq!((again.said.len(), again.case.notes.len()), (1, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn on_disk(path: &Path) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// A style as masstin writes one, with every field.
    fn style() -> serde_json::Value {
        serde_json::to_value(crate::view::views::Style::default()).unwrap()
    }

    fn view(name: &str) -> serde_json::Value {
        serde_json::json!({"name": name, "filter": {}, "style": style()})
    }

    /// The object of a timeline with one thing a later masstin could have written in each
    /// key, next to things this one reads; and for each, where it is and what it is.
    fn of_a_later_masstin() -> (serde_json::Value, Vec<(&'static str, serde_json::Value)>) {
        let mut bad_style = style();
        bad_style["color_by"] = serde_json::json!("Blue");
        let mut bad_view = view("coloured by a field of later");
        bad_view["style"] = bad_style.clone();
        let mut odd_filter = view("typed wrong");
        odd_filter["filter"] = serde_json::json!({"hops": "two"});
        let mut extra_view = view("with more");
        extra_view["pinned"] = serde_json::json!(true);
        extra_view["filter"] = serde_json::json!({"user": "alice", "since_build": 9});
        let whole = serde_json::json!({
            "masstin_case": 3,
            "timeline": "WS01.csv",
            "timelines": ["/ev/WS01.csv", 7],
            "views": {
                "views": [view("first"), bad_view.clone(), extra_view.clone(), odd_filter.clone()],
                "last_style": bad_style.clone(),
                "merges": [["10.0.0.5", "SRV01"], ["10.0.0.6"], ["10.0.0.7", "SRV02", "more"]],
                "subnets": [["10.0.0.0/24", "servers"], {"cidr": "10.1.0.0/16"}],
                "layout": {"of_a_later_masstin": [1, 2]},
            },
            "story": {
                "title": "the intrusion",
                "timing": "Fast",
                "step_secs": "slow",
                "pace": 2,
                "logo_pos": "Middle",
                "steps": {"WS01.csv:2": {"caption": "first hop", "emphasis": true, "zoom": 2.0}, "WS01.csv:9": {"skip": "yes"}},
                "stretches": [{"from": "2026-01-01 10:00", "timing": "Compressed"}, {"timing": "Warp"}],
                "look": {"focus": false, "accent": [1, 2], "bloom": true},
                "recording": {"format": "Webm", "fps": 30},
            },
            "notes": [
                {"when": "2026-01-01 10:00:00", "target": "Free", "text": "start here"},
                {"when": "2026-01-01 10:01:00", "target": {"Subnet": "10.0.0.0/24"}, "text": "a target of later"},
                {"when": "2026-01-01 10:02:00", "target": {"Host": "SRV01"}, "text": "pivot box", "colour": "red"},
                {"when": 5, "target": "Free", "text": "typed wrong"},
                "not a note",
            ],
            "hunt": {"masstin_hunt": 1, "alpha": 0.05},
            "of_a_later_masstin": {"deep": [1, {"x": 2}]},
        });
        let unread = vec![
            ("timelines[1]", serde_json::json!(7)),
            ("views.views[1]", bad_view),
            ("views.views[3]", odd_filter),
            ("views.last_style", bad_style),
            ("views.merges[1]", serde_json::json!(["10.0.0.6"])),
            ("views.merges[2]", serde_json::json!(["10.0.0.7", "SRV02", "more"])),
            ("views.subnets[1]", serde_json::json!({"cidr": "10.1.0.0/16"})),
            ("story.timing", serde_json::json!("Fast")),
            ("story.step_secs", serde_json::json!("slow")),
            ("story.logo_pos", serde_json::json!("Middle")),
            ("story.steps.WS01.csv:9", serde_json::json!({"skip": "yes"})),
            ("story.stretches[1]", serde_json::json!({"timing": "Warp"})),
            ("story.look.accent", serde_json::json!([1, 2])),
            ("story.recording.format", serde_json::json!("Webm")),
            ("notes[1]", serde_json::json!({"when": "2026-01-01 10:01:00", "target": {"Subnet": "10.0.0.0/24"}, "text": "a target of later"})),
            ("notes[3]", serde_json::json!({"when": 5, "target": "Free", "text": "typed wrong"})),
            ("notes[4]", serde_json::json!("not a note")),
        ];
        (whole, unread)
    }

    /// The value at `views.views[1]`, `story.steps.WS01.csv:9`… of an object.
    fn at<'a>(whole: &'a serde_json::Value, path: &str) -> &'a serde_json::Value {
        let (key, rest) = path.split_once(['.', '[']).map_or((path, ""), |(k, r)| (k, r));
        let mut v = &whole[key];
        if rest.is_empty() {
            return v;
        }
        let rest = &path[key.len()..];
        // (the keys of the steps have dots in them: they are named whole)
        if let Some(step) = rest.strip_prefix(".steps.") {
            return &v["steps"][step];
        }
        for part in rest.split(['.', '[']).filter(|p| !p.is_empty()) {
            v = match part.strip_suffix(']') {
                Some(i) => &v[i.parse::<usize>().unwrap()],
                None => &v[part],
            };
        }
        v
    }

    #[test]
    fn what_a_later_masstin_wrote_is_set_aside_part_by_part_and_the_rest_is_in_use() {
        for in_case in [false, true] {
            let (dir, _host, csv) = if in_case {
                case_folder("later-in-case")
            } else {
                let (dir, csv) = folder("later");
                (dir.clone(), dir, csv)
            };
            let path = if in_case { dir.join("case.agentc00pr") } else { dir.join("WS01.masstin") };
            let (whole, unread) = of_a_later_masstin();
            let text = if in_case { serde_json::json!({"agentc00pr_file": 2, "rev": 4, "timelines": {SLOT: {"masstin": whole.clone(), "caarea": {"k": 1}}}}).to_string() } else { whole.to_string() };
            std::fs::write(&path, &text).unwrap();
            let own = of_timeline(&[csv.clone()]).unwrap();
            assert!(own.frozen.is_none(), "{:?}", own.frozen);
            // each part that does not read is said once, with its code, its name and its value
            assert_eq!(own.said.len(), unread.len(), "{:#?}", own.said);
            for (name, value) in &unread {
                let line = own.said.iter().find(|l| l.contains(&format!("`{name}` holds"))).unwrap_or_else(|| panic!("{name} is not said: {:#?}", own.said));
                assert!(line.starts_with("[E-VIEW-STATE-UNREAD] "), "{line}");
                assert!(line.contains(&crate::tolerant::short(value)), "{name}: the value is not in {line}");
                assert!(line.contains(&*path.file_name().unwrap().to_string_lossy()), "{line}");
            }
            // the rest is in use
            let c = &own.case;
            assert_eq!(c.views.views.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(), ["first", "with more"]);
            assert_eq!(c.views.views[1].filter.user, "alice", "a field nobody knows next to one that reads");
            assert!(c.views.last_style.is_none());
            assert_eq!(c.views.merges, vec![("10.0.0.5".to_string(), "SRV01".to_string())]);
            assert_eq!(c.views.subnets, vec![("10.0.0.0/24".to_string(), "servers".to_string())]);
            assert_eq!((c.story.title.as_str(), c.story.timing, c.story.step_secs), ("the intrusion", Story::default().timing, Story::default().step_secs));
            assert_eq!(c.story.steps.len(), 1);
            assert_eq!(c.story.steps["WS01.csv:2"].caption.as_deref(), Some("first hop"));
            assert_eq!(c.story.stretches.len(), 1);
            assert!(!c.story.look.focus && c.story.look.accent.is_none());
            assert_eq!(c.story.recording.fps, 30);
            assert_eq!(c.notes.iter().map(|n| n.text.as_str()).collect::<Vec<_>>(), ["start here", "pivot box"]);
            assert_eq!(c.timelines, vec!["/ev/WS01.csv".to_string()]);
            // reading wrote nothing
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

            // saved as it is: nothing changed, so nothing is written (not a byte, not a rev)
            own.case.save_at(&own.home, &csv).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "a save of what was read writes nothing");

            // the window changes every key, and the very parts that were set aside
            let mut c = own.case.clone();
            c.views.views.push(serde_json::from_value(view("made here")).unwrap());
            c.views.views[1].filter.user = "bob".into();
            c.views.last_style = Some(crate::view::views::Style::default());
            c.views.merges.push(("10.0.0.9".into(), "SRV09".into()));
            c.story.title = "renamed".into();
            c.story.timing = crate::view::present::Timing::Compressed;
            c.story.look.accent = Some([9, 9, 9]);
            c.story.steps.get_mut("WS01.csv:2").unwrap().skip = true;
            c.notes.remove(0);
            c.notes.push(Note { when: "2026-01-02 08:00:00".into(), target: NoteTarget::Free, text: "written here".into() });
            c.save_at(&own.home, &csv).unwrap();
            // and through the writer the window uses
            c.story.title = "renamed twice".into();
            c.save_later(&own.home, Some(&csv)).unwrap();
            crate::timeline_file::flush();
            let disk = on_disk(&path);
            let mine = if in_case { &disk["timelines"][SLOT]["masstin"] } else { &disk };
            // every part that did not read is there as it was found
            for (name, value) in &unread {
                if *name == "timelines[1]" {
                    continue;
                }
                assert_eq!(at(mine, name), value, "{name} was not written back as found");
            }
            assert!(mine["timelines"].as_array().unwrap().contains(&serde_json::json!(7)), "{}", mine["timelines"]);
            // the fields nobody knows, at every depth
            assert_eq!(mine["views"]["layout"], serde_json::json!({"of_a_later_masstin": [1, 2]}));
            assert_eq!(mine["story"]["pace"], 2);
            assert_eq!(mine["story"]["look"]["bloom"], true);
            assert_eq!(mine["story"]["steps"]["WS01.csv:2"]["zoom"].as_f64(), Some(2.0));
            let more = mine["views"]["views"].as_array().unwrap().iter().find(|v| v["name"] == "with more").unwrap();
            assert_eq!((more["pinned"].clone(), more["filter"]["since_build"].clone(), more["filter"]["user"].clone()), (serde_json::json!(true), serde_json::json!(9), serde_json::json!("bob")));
            let pivot = mine["notes"].as_array().unwrap().iter().find(|n| n["text"] == "pivot box").unwrap();
            assert_eq!(pivot["colour"], "red");
            assert_eq!(mine["of_a_later_masstin"], serde_json::json!({"deep": [1, {"x": 2}]}));
            assert_eq!(mine["masstin_case"], 3, "the version a later masstin wrote is not put back to this one's");
            assert_eq!(mine["hunt"]["alpha"].as_f64(), Some(0.05));
            // what was changed here is there too
            assert_eq!(mine["story"]["title"], "renamed twice");
            assert_eq!(mine["story"]["steps"]["WS01.csv:2"]["skip"], true);
            assert_eq!(mine["views"]["views"].as_array().unwrap().iter().map(|v| v["name"].as_str().unwrap().to_string()).collect::<Vec<_>>(), ["first", "coloured by a field of later", "with more", "typed wrong", "made here"]);
            assert_eq!(mine["views"]["merges"].as_array().unwrap().len(), 4);
            let texts: Vec<&str> = mine["notes"].as_array().unwrap().iter().filter_map(|n| n["text"].as_str()).collect();
            assert_eq!(texts, ["pivot box", "a target of later", "written here", "typed wrong"], "the note removed here is gone, the ones set aside are at the places they had");
            if in_case {
                assert_eq!(disk["timelines"][SLOT]["caarea"]["k"], 1);
            }
            // read again by this masstin: the same parts set aside, the same in use plus the changes
            let again = of_timeline(&[csv.clone()]).unwrap();
            assert_eq!(again.said.len(), unread.len(), "{:#?}", again.said);
            assert_eq!((again.case.story.title.as_str(), again.case.notes.len(), again.case.views.views.len()), ("renamed twice", 2, 3));
            // and a save of that reading writes nothing more
            let before = std::fs::read_to_string(&path).unwrap();
            again.case.save_at(&again.home, &csv).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// One thing wrong at a time, for each key: the key's other parts and the other keys load.
    #[test]
    fn one_value_that_does_not_read_freezes_nothing_else() {
        let mut blue = style();
        blue["node_style"] = serde_json::json!("Hologram");
        let cases: Vec<(&str, serde_json::Value, &str)> = vec![
            // an enumeration word of later, a value of another type, in each key
            ("views", serde_json::json!({"last_style": blue, "merges": [["a", "b"]]}), "views.last_style"),
            ("views", serde_json::json!({"views": "none", "merges": [["a", "b"]]}), "views.views"),
            ("views", serde_json::json!({"merges": {"a": "b"}}), "views.merges"),
            ("views", serde_json::json!("all of them"), "views"),
            ("story", serde_json::json!({"title": "t", "timing": "Fast"}), "story.timing"),
            ("story", serde_json::json!({"title": 9}), "story.title"),
            ("story", serde_json::json!({"steps": [1]}), "story.steps"),
            ("story", serde_json::json!({"look": 5}), "story.look"),
            ("story", serde_json::json!([]), "story"),
            ("notes", serde_json::json!([{"when": "w", "target": "Nowhere", "text": "t"}]), "notes[0]"),
            ("notes", serde_json::json!({"notes": []}), "notes"),
            ("notes", serde_json::json!(4), "notes"),
            ("timelines", serde_json::json!("WS01.csv"), "timelines"),
        ];
        for (key, value, name) in cases {
            let (dir, csv) = folder("one-bad");
            let path = dir.join("WS01.masstin");
            let mut whole = serde_json::json!({"masstin_case": 1, "views": {"subnets": [["10.0.0.0/24", "servers"]]}, "story": {"title": "the story"}, "notes": [{"when": "2026-01-01 10:00:00", "target": "Free", "text": "a note"}]});
            whole[key] = value.clone();
            std::fs::write(&path, whole.to_string()).unwrap();
            let own = of_timeline(&[csv.clone()]).unwrap();
            assert!(own.frozen.is_none(), "{name}: {:?}", own.frozen);
            assert_eq!(own.said.len(), 1, "{name}: {:#?}", own.said);
            assert!(own.said[0].starts_with("[E-VIEW-STATE-UNREAD] ") && own.said[0].contains(&format!("`{name}` holds")), "{name}: {}", own.said[0]);
            // the other keys
            if key != "views" {
                assert_eq!(own.case.views.subnets.len(), 1, "{name}");
            }
            if key != "story" {
                assert_eq!(own.case.story.title, "the story", "{name}");
            }
            if key != "notes" {
                assert_eq!(own.case.notes.len(), 1, "{name}");
            }
            // a change of another key is written, and this one is as found
            let mut c = own.case;
            let other = if key == "story" { "notes" } else { "story" };
            if key == "story" {
                c.notes.push(Note { when: "w".into(), target: NoteTarget::Free, text: "more".into() });
            } else {
                c.story.title = "changed".into();
            }
            c.save_at(&own.home, &csv).unwrap();
            let disk = on_disk(&path);
            assert_ne!(disk[other], whole[other], "{name}: the change of `{other}` is written");
            assert_eq!(at(&disk, name), at(&whole, name), "{name}: written back as found");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_case_saved_by_name_reads_part_by_part_too() {
        let (dir, csv) = folder("named-later");
        let named = dir.join("incident.masstin");
        std::fs::write(&named, serde_json::json!({"masstin_case": 1, "timelines": [csv.clone()], "story": {"title": "t", "timing": "Fast"}, "notes": [{"when": "w", "target": "Free", "text": "kept"}, 3]}).to_string()).unwrap();
        let c = CaseFile::load(&named).unwrap();
        assert_eq!(c.aside.said.len(), 2, "{:#?}", c.aside.said);
        assert!(c.aside.said.iter().all(|l| l.starts_with("[E-VIEW-STATE-UNREAD] ") && l.contains("incident.masstin")), "{:#?}", c.aside.said);
        assert_eq!(c.aside.unread(), ["notes[1]", "story.timing"]);
        assert_eq!((c.story.title.as_str(), c.notes.len(), c.timelines.len()), ("t", 1, 1));
        let mut c = c;
        c.story.title = "new".into();
        c.save(&named).unwrap();
        let disk = on_disk(&named);
        assert_eq!((disk["story"]["timing"].clone(), disk["notes"][1].clone(), disk["story"]["title"].clone()), (serde_json::json!("Fast"), serde_json::json!(3), serde_json::json!("new")));
        // `-a state` says the same lines the window says
        std::fs::write(dir.join("WS01.masstin"), r#"{"story": {"timing": "Fast"}}"#).unwrap();
        let said = unread_of(&csv);
        assert_eq!(said.len(), 1);
        assert!(said[0].contains("`story.timing` holds"), "{:?}", said);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The side files, checked by what is in them and not by their name alone.
    #[test]
    fn a_side_file_is_told_by_its_content() {
        let (dir, _csv) = folder("side-content");
        let read = |key: &str, text: &str| {
            let p = dir.join(format!("x.{key}.json"));
            std::fs::write(&p, text).unwrap();
            read_side(key, &p)
        };
        let not = |r: SideRead| match r {
            SideRead::Not(why) => why,
            SideRead::Empty => panic!("read as empty"),
            SideRead::Holds(v, _) => panic!("read as {v}"),
        };
        // nothing in it
        for (key, text) in [("views", ""), ("story", "  \n"), ("notes", "\u{feff}"), ("views", "{}"), ("views", r#"{"views": [], "last_style": null, "merges": [], "subnets": []}"#), ("notes", r#"{"notes": []}"#)] {
            assert!(matches!(read(key, text), SideRead::Empty), "{key} {text}");
        }
        let default_story = serde_json::to_string(&Story::default()).unwrap();
        assert!(matches!(read("story", &default_story), SideRead::Empty), "a story with nothing set");
        // not what the name says
        assert!(not(read("views", "{\"views\": [")).contains("is not JSON"));
        assert!(not(read("views", "[1, 2]")).contains("not an object"));
        assert!(not(read("views", r#"{"title": "a story under the name of the views"}"#)).contains("none of its keys"));
        assert!(not(read("story", r#"{"notes": []}"#)).contains("none of its keys"));
        assert!(not(read("notes", r#"{"views": []}"#)).contains("none of its keys"));
        assert!(not(read("notes", r#"{"notes": "pivot box"}"#)).contains("`notes`"));
        assert!(not(read("notes", r#"{"notes": [1, 2]}"#)).contains("`notes[0]`"));
        assert!(not(read("views", r#"{"views": {}}"#)).contains("`views.views`"));
        assert!(not(read("views", r#"{"views": [{"foo": 1}]}"#)).contains("`views.views[0]`"));
        assert!(not(read("story", r#"{"title": 7}"#)).contains("`story.title`"));
        let p = dir.join("x.story.json");
        std::fs::write(&p, [0xff, 0xfe, 0x00, 0x41]).unwrap();
        assert!(not(read_side("story", &p)).contains("is not text"));
        assert!(not(read_side("views", &dir.join("not-there.views.json"))).contains("cannot be read"));
        // what it holds: the JSON as the file has it, a field nobody knows too; for the notes, the list
        match read("views", r#"{"merges": [["a", "b"]], "of_later": 1}"#) {
            SideRead::Holds(v, unread) => assert!(v == serde_json::json!({"merges": [["a", "b"]], "of_later": 1}) && unread.is_empty()),
            _ => panic!(),
        }
        match read("notes", r#"{"notes": [{"when": "w", "target": "Free", "text": "t"}, 5]}"#) {
            SideRead::Holds(v, unread) => assert!(v.as_array().is_some_and(|a| a.len() == 2) && unread.len() == 1 && unread[0].path == "[1]"),
            _ => panic!(),
        }
        match read("story", r#"{"title": "t", "timing": "Fast"}"#) {
            SideRead::Holds(_, unread) => assert_eq!(unread[0].path, "timing"),
            _ => panic!(),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names() {
        assert!(is_case(r"D:\cases\acme.masstin"));
        assert!(is_case("acme.MASSTIN"));
        assert!(!is_case("timeline.csv"));
        assert_eq!(suggested_name(Some("/share/ev/timeline.csv")), "timeline.masstin");
        assert_eq!(suggested_name(None), "case.masstin");
    }
}

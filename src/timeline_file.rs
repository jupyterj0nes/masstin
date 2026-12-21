//! What masstin keeps about a timeline, in one file.
//!
//! Where that file is depends on whether the timeline is inside a case of
//! agentc00pr (the case workbench of the family):
//!
//! - Outside a case: `DIR/BASE.masstin` next to the timeline `DIR/NAME.csv`,
//!   BASE being NAME without a `.masstin` at its end (`WS01.masstin.csv` ->
//!   `WS01.masstin`, not `WS01.masstin.masstin`). Made only when there is
//!   something to keep.
//! - Inside a case (one of the folders above the timeline holds a
//!   `case.json`; the nearest one is the case): ONE file for the whole case,
//!   `<case folder>/case.agentc00pr`, and nothing next to the timeline. Its
//!   layout:
//!   `{"agentc00pr_file": 2, "rev": N, "timelines": {"processed/WS01/masstin/WS01.csv": {"masstin": {...}}}}`,
//!   the key of a timeline being its path from the case folder, with forward
//!   slashes. masstin writes its own object alone: other top-level keys,
//!   other timelines and the objects of other tools under the same timeline
//!   stay as found. masstin never writes `case.json`.
//!
//! Both files are written by `crate::casefile`, under a lock on the file
//! itself, so that no writing of another window or another tool is lost.
//!
//! The object is the same in both places. It names its timeline (`timeline`,
//! the file name of the CSV), and besides what the analyst keeps there from
//! the window (`views`, `story`, `notes`: see `view::case`) it carries what
//! masstin itself knows of the timeline, each under its own key:
//!
//! - `ingests`: what the timeline was read from (see `ingest_record`)
//! - `hunt`: what its hunt was run with (see `graph_hunt_common::record`)
//! - `hosts`: whose an address is (see `graph_hunt_common::hostmap`)
//! - `agentc00pr`: the case of agentc00pr the timeline was taken to
//!
//! All of it is small (kilobytes) and none of it can be worked out again
//! from the rows, so all of it is in the one file: masstin keeps nothing in
//! the `cache/` folder of a case.
//!
//! One file, not one per record. Whoever writes a key leaves every other
//! key as it was, the ones it does not know too. The 19 columns are not
//! touched by any of it.
//!
//! Two timelines of one folder can ask for the same name: `WS01.csv` and
//! `WS01.masstin.csv` both give `WS01.masstin`. The object says which
//! timeline it is of, and `WS01.csv` has the name: `WS01.masstin.csv` then
//! keeps its part in `WS01.masstin.masstin`.
//!
//! Files of before are taken in, checked and removed (see [`settle`]): a
//! `BASE.masstin` next to a timeline of a case, a doubled name, or a
//! per-timeline `NAME.agentc00pr` (a layout tried before: one file of
//! agentc00pr's for each timeline, with masstin's part under `"masstin"`).
//!
//! A case the analyst saved by name (`Save as a case…`, `--case`) is none of
//! this: it is a `.masstin` wherever they chose, written whole through
//! [`update_object`].

use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

use crate::casefile;
pub use crate::casefile::{CASE_FILE, CASE_FORMAT, CASE_MARK};

/// The extension of masstin's own file.
pub const EXT: &str = "masstin";
/// The extension of agentc00pr's files.
pub const AGENT_EXT: &str = "agentc00pr";
/// masstin's key in the file of a case.
pub const TOOL: &str = "masstin";

/// The file is there and is not what it should be (not JSON, not an object):
/// it is left as it is and nothing is written over it.
pub const E_CORRUPT: &str = "E-VIEW-STATE-CORRUPT";
/// The file could not be written (a folder without write permission, a full disk).
pub const E_WRITE: &str = "E-VIEW-STATE-WRITE";
/// An older file (the doubled name, a file next to a timeline of a case, a
/// per-timeline file of agentc00pr's, a side file of the window) could not be
/// taken into the one file: it is left where it is.
pub const E_ADOPT: &str = "E-VIEW-STATE-ADOPT";
/// Another program held the file for longer than masstin waits for it.
pub const E_BUSY: &str = "E-VIEW-STATE-BUSY";
/// `-a state --part` names a part the file does not hold, or has nowhere to write it.
pub const E_PART: &str = "E-VIEW-STATE-PART";
/// The file under the name this timeline would use is the one of another timeline.
pub const E_OTHER: &str = "E-VIEW-STATE-OTHER";
/// A warning: the folder gives no file locks (a network share). What masstin
/// keeps is written and checked by reading back, but two programs saving in
/// the same instant could lose a change.
pub const E_NOLOCK: &str = "E-VIEW-STATE-NOLOCK";
/// A warning: a part of what is kept holds a value this build does not read
/// (another type, a word of an enumeration a later build added). The part is
/// left as it is and written back as found; the rest is in use.
pub const E_UNREAD: &str = "E-VIEW-STATE-UNREAD";
/// `-a state --adopt`: the key a file would go under is already kept for
/// the timeline. What is kept stays; the file is not taken.
pub const E_ADOPT_KEPT: &str = "E-VIEW-STATE-ADOPT-KEPT";
/// `-a state --adopt`: a file with nothing in it to take.
pub const E_ADOPT_EMPTY: &str = "E-VIEW-STATE-ADOPT-EMPTY";
/// `-a state --adopt`: a file that is not one masstin keeps things in.
pub const E_ADOPT_NOT_MINE: &str = "E-VIEW-STATE-ADOPT-NOT-MINE";
/// `-a state --adopt`: a report of masstin's hunt, a document nothing reads back.
pub const E_ADOPT_DOCUMENT: &str = "E-VIEW-STATE-ADOPT-DOCUMENT";
/// What `masstin -a state --adopt` ends with when the file of what is kept
/// could not be written (0: every file was taken or left for a reason said).
pub const EXIT_NOT_WRITTEN: i32 = 3;

/// The code of this family a message carries between brackets, if it carries one.
pub fn code_in(message: &str) -> Option<&'static str> {
    let a = message.find("[E-VIEW-STATE-")?;
    let rest = &message[a + 1..];
    let b = rest.find(']')?;
    [E_CORRUPT, E_WRITE, E_ADOPT, E_BUSY, E_PART, E_OTHER, E_NOLOCK, E_UNREAD, E_ADOPT_KEPT, E_ADOPT_EMPTY, E_ADOPT_NOT_MINE, E_ADOPT_DOCUMENT].into_iter().find(|c| *c == &rest[..b])
}

/// An error with a code of this family in front.
pub fn coded(code: &str, text: String) -> std::io::Error {
    std::io::Error::other(format!("[{}] {}", code, text))
}

/// An error of the file routine, with masstin's code for it.
fn said(e: casefile::Error) -> std::io::Error {
    match e {
        casefile::Error::Corrupt(p) => not_an_object(&p),
        casefile::Error::Write(p, e) => coded(E_WRITE, format!("{} cannot be written: {}. What is kept stays in memory until the window closes; check the folder's permissions and its free space", p.display(), e)),
        casefile::Error::Busy(p) => coded(E_BUSY, format!("{} was held by another program for more than {} seconds: masstin's part was not written. It is written at the next change, or try again when the other program is done", p.display(), casefile::WAIT.as_secs())),
        casefile::Error::Read(_, e) => e,
    }
}

/// Where what masstin keeps of a timeline is: a file, and in the file of a
/// case the key of the timeline there (its path from the case folder, with
/// forward slashes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Home {
    pub file: PathBuf,
    pub slot: Option<String>,
}

impl Home {
    /// A file of masstin's own, the whole of it.
    pub fn own(file: &Path) -> Home {
        Home { file: file.to_path_buf(), slot: None }
    }

    /// Whether it is the file of a case of agentc00pr.
    pub fn in_case(&self) -> bool {
        self.slot.is_some()
    }
}

impl std::fmt::Display for Home {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.slot {
            Some(slot) => write!(f, "{} (timeline \"{}\")", self.file.display(), slot),
            None => write!(f, "{}", self.file.display()),
        }
    }
}

/// The case of agentc00pr a timeline is inside of, when it is: the nearest
/// folder above it that holds a `case.json`, and the path of the timeline
/// from that folder with forward slashes. Nothing else decides it: the
/// `AGENTC00PR_CASE` of the environment names the case to offer in the
/// window, never where a timeline outside that case keeps its part.
pub fn case_of(timeline: &str) -> Option<(PathBuf, String)> {
    casefile::case_of(Path::new(timeline))
}

/// The place in the file of its case, for a timeline inside one.
pub fn case_home(timeline: &str) -> Option<Home> {
    case_of(timeline).map(|(dir, slot)| Home { file: dir.join(CASE_FILE), slot: Some(slot) })
}

/// The name of the timeline's file without `.csv`, or `timeline`.
fn name_of(timeline: &str) -> String {
    Path::new(timeline).file_stem().map(|s| s.to_string_lossy().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "timeline".to_string())
}

/// `NAME` without a `.masstin` at its end, whatever its case.
fn base_of(name: &str) -> &str {
    let cut = name.len().saturating_sub(EXT.len() + 1);
    match name.get(cut..) {
        Some(tail) if cut > 0 && tail.len() == EXT.len() + 1 && tail.starts_with('.') && tail[1..].eq_ignore_ascii_case(EXT) => &name[..cut],
        _ => name,
    }
}

/// masstin's own file of a timeline: `timeline.csv` -> `timeline.masstin`,
/// `WS01.masstin.csv` -> `WS01.masstin`, next to it.
pub fn path_for(timeline: &str) -> PathBuf {
    let name = name_of(timeline);
    Path::new(timeline).with_file_name(format!("{}.{}", base_of(&name), EXT))
}

/// The name with the extension twice: `WS01.masstin.csv` ->
/// `WS01.masstin.masstin`. It is the name that file had before, still read,
/// and the one such a timeline keeps when `WS01.masstin` is the file of
/// `WS01.csv`. None for a timeline whose name gives no such one.
pub fn doubled_path_for(timeline: &str) -> Option<PathBuf> {
    let name = name_of(timeline);
    (base_of(&name).len() != name.len()).then(|| Path::new(timeline).with_file_name(format!("{}.{}", name, EXT)))
}

/// The file of agentc00pr's that a layout tried before kept next to each
/// timeline: `WS01.masstin.csv` -> `WS01.masstin.agentc00pr`. Never written
/// now: read only to take masstin's part out of it.
pub fn agent_path_for(timeline: &str) -> PathBuf {
    Path::new(timeline).with_file_name(format!("{}.{}", name_of(timeline), AGENT_EXT))
}

/// Whether a path is a file of agentc00pr's (by its extension).
pub fn is_agent_file(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case(AGENT_EXT))
}

/// A path as given, made absolute (not resolved: a mapped drive stays the
/// drive the analyst typed).
pub fn absolute(p: &str) -> String {
    std::path::absolute(p).map(|a| a.to_string_lossy().to_string()).unwrap_or_else(|_| p.to_string())
}

fn parse(text: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

/// The text of a file, None when it is not there.
fn text_of(path: &Path) -> std::io::Result<Option<String>> {
    casefile::read_text(path).map_err(said)
}

fn not_an_object(path: &Path) -> std::io::Error {
    coded(E_CORRUPT, format!("{} is there and cannot be read as what masstin keeps (a JSON object): it is left as it is and nothing is written to it. Repair it or move it away", path.display()))
}

/// The file name of a timeline as its object carries it.
fn file_name(timeline: &str) -> String {
    Path::new(timeline).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()
}

/// The file name the object says it is of, lower case; None when it does not say.
fn timeline_named(object: &Map<String, Value>) -> Option<String> {
    let t = object.get("timeline")?.as_str()?;
    let name = t.rsplit(['/', '\\']).next().unwrap_or(t).trim();
    (!name.is_empty()).then(|| name.to_lowercase())
}

/// Whether an object is the one of this timeline: it names it, or names none
/// (a file written before objects named their timeline).
pub fn is_of(object: &Map<String, Value>, timeline: &str) -> bool {
    timeline_named(object).is_none_or(|n| n == file_name(timeline).to_lowercase())
}

/// Whether a file of masstin's found next to a timeline of a case is that
/// timeline's own (what the parsers, the hunt and the window make by
/// themselves) and so goes into the file of the case: it names the timeline,
/// or it names no more than one. A case the analyst saved on several
/// timelines under that name is theirs: it is left where it is.
fn of_one_timeline(own: &Map<String, Value>, timeline: &str) -> bool {
    match timeline_named(own) {
        Some(n) => n == file_name(timeline).to_lowercase(),
        None => own.get("timelines").and_then(|t| t.as_array()).is_none_or(|t| t.len() <= 1),
    }
}

/// masstin's object in a file named by its path: the whole of a `.masstin`,
/// the `"masstin"` key of a per-timeline `.agentc00pr` of before. None when
/// the file (or the key) is not there; an error (`E-VIEW-STATE-CORRUPT`)
/// when it is there and does not read.
pub fn read_object(path: &Path) -> std::io::Result<Option<Map<String, Value>>> {
    let Some(text) = text_of(path)? else { return Ok(None) };
    let mut whole = parse(&text).ok_or_else(|| not_an_object(path))?;
    if !is_agent_file(path) {
        return Ok(Some(whole));
    }
    match whole.remove(TOOL) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m)),
        Some(_) => Err(not_an_object(path)),
    }
}

/// masstin's object at a place, as the file has it: the whole of its own
/// file, or `timelines[slot].masstin` of the file of a case. None when it is
/// not there; `E-VIEW-STATE-CORRUPT` when the file does not read.
pub fn read_at(home: &Home) -> std::io::Result<Option<Map<String, Value>>> {
    match &home.slot {
        None => read_object(&home.file),
        Some(slot) => match casefile::read(&home.file, Some(slot), TOOL).map_err(said)? {
            Some(m) => Ok(Some(m)),
            // nothing of masstin's there: because there is none, or because what holds the
            // timelines (or this timeline) is not an object, which a writing would refuse
            None => match text_of(&home.file)?.as_deref().and_then(parse) {
                Some(whole) if whole.get("timelines").is_some_and(|t| !t.is_object() || t.get(slot).is_some_and(|o| !o.is_object())) => Err(not_an_object(&home.file)),
                _ => Ok(None),
            },
        },
    }
}

/// Change the object in a file of masstin's own at `path` and write it (see
/// [`update_at`]): the timeline's file outside a case, or a case the analyst
/// saved by name.
pub fn update_object(path: &Path, change: &dyn Fn(&mut Map<String, Value>)) -> std::io::Result<()> {
    update_at(&Home::own(path), change)
}

/// Change masstin's object at a place and write it (`casefile::update`):
/// under a lock on the file itself, read again, `change` given masstin's
/// object as it is there (empty when new), everything else in the file left
/// as found, written beside the file and put in its place. No writing of
/// another window or another tool is lost. Nothing is written when the
/// change leaves the file as it is, and no file is made to hold nothing. A
/// file that does not read is never written over (`E-VIEW-STATE-CORRUPT`);
/// one held by another program for five seconds is `E-VIEW-STATE-BUSY`.
pub fn update_at(home: &Home, change: &dyn Fn(&mut Map<String, Value>)) -> std::io::Result<()> {
    let path = home.file.as_path();
    if is_agent_file(path) && home.slot.is_none() {
        return Err(coded(E_WRITE, format!("{} is a file of agentc00pr's, a place masstin does not write whole: what it keeps of a timeline goes to its own file, or under the timeline's key in the {} of its case", path.display(), CASE_FILE)));
    }
    // the file has one writer in this program: when a keeper has it, the
    // writing is its own (the list of keepers is let go before the disk is
    // touched: nobody waits on it)
    let keeper = keepers().lock().unwrap_or_else(|e| e.into_inner()).get(home).cloned();
    let write = || match &keeper {
        Some(keeper) => keeper.now(change),
        None => casefile::update(path, home.slot.as_deref(), TOOL, change),
    };
    let done = match write() {
        // a file of masstin's own in a folder that is not there yet (a case saved by name
        // into a new folder): the folder is made, now that there is something to put in it
        Err(casefile::Error::Write(_, e)) if home.slot.is_none() && e.kind() == std::io::ErrorKind::NotFound && path.parent().is_some_and(|d| !d.as_os_str().is_empty() && !d.is_dir()) => match std::fs::create_dir_all(path.parent().unwrap_or(path)) {
            Ok(()) => write(),
            Err(e) => Err(casefile::Error::Write(path.to_path_buf(), e)),
        },
        done => done,
    };
    if done.as_ref().is_ok_and(|o| *o == casefile::Outcome::WrittenUnlocked) {
        notes().lock().unwrap_or_else(|e| e.into_inner()).extend(no_lock(path));
    }
    done.map(|_| ()).map_err(said)
}

// ---------------------------------------------------------------- one writer, for the window

type Keepers = std::sync::Mutex<std::collections::HashMap<Home, std::sync::Arc<casefile::Keeper>>>;

fn keepers() -> &'static Keepers {
    static KEEPERS: std::sync::OnceLock<Keepers> = std::sync::OnceLock::new();
    KEEPERS.get_or_init(Default::default)
}

fn notes() -> &'static std::sync::Mutex<Vec<String>> {
    static NOTES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    &NOTES
}

/// Says once for each folder (`E-VIEW-STATE-NOLOCK`) that it gives no file
/// locks. The line, when it was said now.
fn no_lock(file: &Path) -> Option<String> {
    static SAID: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());
    let folder = file.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    if said.contains(&folder) {
        return None;
    }
    said.push(folder.clone());
    let line = format!("[{}] {} gives no file locks (a network share does this): what masstin keeps there is written and read back to check it, but two programs saving in the same instant could lose a change. Keep the case on a local disk to rule that out", E_NOLOCK, folder.display());
    eprintln!("masstin: {line}");
    Some(line)
}

/// Ask for a change of masstin's object at a place, to be written by the one
/// thread that owns that file in this program (`casefile::Keeper`): this
/// returns at once, changes that come close together go into one writing
/// (one every 300 ms at the most), and [`flush`] writes what waits. What
/// goes wrong is said by [`problems`]. For the window, which must not wait
/// on the disk. The change is run again on what the file holds when it is
/// written, so it says which keys to set, not what the whole object is.
pub fn later(home: &Home, change: impl Fn(&mut Map<String, Value>) + Send + 'static) {
    let keeper = keepers().lock().unwrap_or_else(|e| e.into_inner()).get(home).cloned();
    let keeper = match keeper {
        Some(keeper) => keeper,
        None => {
            // (read outside the list, so that opening one does not hold the others)
            let new = std::sync::Arc::new(casefile::Keeper::open(&home.file, home.slot.as_deref(), TOOL));
            keepers().lock().unwrap_or_else(|e| e.into_inner()).entry(home.clone()).or_insert(new).clone()
        }
    };
    keeper.change(change);
}

/// masstin's object at a place as the keeper of [`later`] has it: last
/// written or read, with the changes asked for since, and whether all of
/// them are in the file. None when nothing was asked of that place. No disk.
pub fn snapshot(home: &Home) -> Option<(std::sync::Arc<Map<String, Value>>, bool)> {
    let keepers = keepers().lock().unwrap_or_else(|e| e.into_inner());
    keepers.get(home).map(|k| (k.snapshot(), k.settled()))
}

/// Write everything asked for with [`later`], now, and return when it is in
/// its files (or has failed: see [`problems`]).
pub fn flush() {
    let all: Vec<_> = keepers().lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
    for keeper in all {
        keeper.flush();
    }
}

/// What went wrong with the writings of [`later`], and the warnings of the
/// file routine, since this was last asked: each a line with its code. Of
/// every place of this program: see [`problems_at`] for one.
pub fn problems() -> Vec<String> {
    let mut out = std::mem::take(&mut *notes().lock().unwrap_or_else(|e| e.into_inner()));
    let all: Vec<_> = keepers().lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(h, k)| (h.clone(), k.clone())).collect();
    for (home, keeper) in all.iter() {
        if keeper.wrote_unlocked() {
            out.extend(no_lock(&home.file));
        }
        out.extend(keeper.problems().into_iter().map(|e| said(e).to_string()));
    }
    out
}

/// What went wrong with the writings of [`later`] at one place since this
/// was last asked, and the warning that its folder gives no locks: each a
/// line with its code. For a window, which says what concerns its own file.
pub fn problems_at(home: &Home) -> Vec<String> {
    let Some(keeper) = keepers().lock().unwrap_or_else(|e| e.into_inner()).get(home).cloned() else { return Vec::new() };
    let mut out = Vec::new();
    if keeper.wrote_unlocked() {
        out.extend(no_lock(&home.file));
    }
    out.extend(keeper.problems().into_iter().map(|e| said(e).to_string()));
    out
}

// ---------------------------------------------------------------- files of before, and the place

/// Copies masstin's object from a file of before to its place, reads it
/// back, and only when it reads the same removes it from where it was: the
/// file itself, or masstin's key of a per-timeline file of agentc00pr's (the
/// file too, when nothing else is left in it). A failure leaves both as they
/// were.
fn adopt(from: &Path, to: &Home) -> std::io::Result<()> {
    let Some(old) = read_object(from)? else { return Ok(()) };
    update_at(to, &|m| *m = old.clone())?;
    if read_at(to)?.as_ref() != Some(&old) {
        return Err(coded(E_ADOPT, format!("{} was copied into {} and did not read back the same: both are left as they are", from.display(), to)));
    }
    let gone = if is_agent_file(from) { without_key(from) } else { std::fs::remove_file(from) };
    gone.map_err(|e| coded(E_ADOPT, format!("{} is now in {} and could not be removed: {}", from.display(), to, e)))
}

/// Takes masstin's key out of a per-timeline file of agentc00pr's; the file
/// goes too when only its format number is left (the other tools take their
/// own keys out themselves).
fn without_key(path: &Path) -> std::io::Result<()> {
    let Some(text) = text_of(path)? else { return Ok(()) };
    let mut whole = parse(&text).ok_or_else(|| not_an_object(path))?;
    whole.remove(TOOL);
    if whole.keys().all(|k| k == "agentc00pr_file") {
        return std::fs::remove_file(path);
    }
    write_whole(path, &serde_json::to_string_pretty(&Value::Object(whole)).map_err(std::io::Error::other)?)
}

/// The file of before, next to a timeline of a case, that holds this
/// timeline's part: masstin's own under the right name or the doubled one,
/// or a per-timeline file of agentc00pr's. One that does not read, or that
/// is a case the analyst saved on several timelines, is not it.
fn old_holding(timeline: &str) -> Option<PathBuf> {
    let old_agent = agent_path_for(timeline);
    [Some(path_for(timeline)), doubled_path_for(timeline)]
        .into_iter()
        .flatten()
        .find(|p| p.is_file() && read_object(p).ok().flatten().is_some_and(|m| is_of(&m, timeline) && of_one_timeline(&m, timeline)))
        .or_else(|| read_object(&old_agent).ok().flatten().map(|_| old_agent))
}

/// Where what masstin keeps of a timeline goes, without writing anything:
/// the file of its case when it is inside one, masstin's own next to it
/// otherwise (whether either exists yet or not).
pub fn home_of(timeline: &str) -> Home {
    if let Some(home) = case_home(timeline) {
        return home;
    }
    let own = path_for(timeline);
    match doubled_path_for(timeline) {
        // the right name is the file of another timeline: this one keeps the doubled name
        Some(doubled) if read_object(&own).ok().flatten().is_some_and(|m| !is_of(&m, timeline)) => Home::own(&doubled),
        _ => Home::own(&own),
    }
}

/// Put what older versions left into its place, and say where masstin's
/// part of this timeline is kept (see [`home_of`]):
///
/// - inside a case, when the file of the case has nothing of masstin's for
///   this timeline yet: a `BASE.masstin`, a doubled name or a per-timeline
///   `NAME.agentc00pr` next to the timeline goes into `case.agentc00pr`, is
///   read back to check it is the same, and only then is removed. Nothing is
///   left next to the timeline. (A `.masstin` there that names several
///   timelines and not this one is a case the analyst saved: it stays.)
/// - outside a case, the own file still has the doubled name
///   (`X.masstin.masstin`) while `X.masstin` is free: it is written under
///   the right one, checked, and the doubled one removed. The same for
///   masstin's part of a per-timeline `NAME.agentc00pr` when there is no own
///   file.
/// - `X.masstin` holds the part of `X.masstin.csv` and this timeline is
///   `X.csv`: that part moves to `X.masstin.masstin` the same way, and
///   `X.masstin` is this timeline's.
///
/// A failure (`E-VIEW-STATE-ADOPT`, or the code of what stopped it) leaves
/// the files as they were. `E-VIEW-STATE-OTHER` when the name is taken by a
/// timeline that has no other name to go to.
pub fn settle(timeline: &str) -> std::io::Result<Home> {
    if let Some(home) = case_home(timeline) {
        if read_at(&home)?.is_none() {
            if let Some(from) = old_holding(timeline) {
                adopt(&from, &home)?;
            }
        }
        return Ok(home);
    }
    let own = path_for(timeline);
    let doubled = doubled_path_for(timeline);
    let old_agent = agent_path_for(timeline);
    let there = read_object(&own)?;
    let from_agent = |to: &Path| -> std::io::Result<()> {
        if !to.exists() && read_object(&old_agent)?.is_some() {
            adopt(&old_agent, &Home::own(to))?;
        }
        Ok(())
    };
    match (doubled, there) {
        (Some(d), Some(m)) if !is_of(&m, timeline) => {
            from_agent(&d)?;
            Ok(Home::own(&d))
        }
        (Some(d), None) => {
            if d.is_file() {
                adopt(&d, &Home::own(&own))?;
            } else {
                from_agent(&own)?;
            }
            Ok(Home::own(&own))
        }
        (None, Some(m)) if !is_of(&m, timeline) => {
            // the timeline that has another name to go to (`X.masstin.csv`) goes to it
            let theirs = Path::new(timeline).with_file_name(format!("{}.{}.csv", name_of(timeline), EXT)).to_string_lossy().to_string();
            let room = doubled_path_for(&theirs).filter(|p| !p.exists());
            match room {
                Some(to) if timeline_named(&m).as_deref() == Some(file_name(&theirs).to_lowercase().as_str()) => {
                    adopt(&own, &Home::own(&to))?;
                    Ok(Home::own(&own))
                }
                _ => Err(coded(E_OTHER, format!("{} is the file of another timeline ({}): what masstin keeps of {} is not written there. Rename one of the two timelines", own.display(), timeline_named(&m).unwrap_or_default(), timeline))),
            }
        }
        (_, None) => {
            from_agent(&own)?;
            Ok(Home::own(&own))
        }
        _ => Ok(Home::own(&own)),
    }
}

/// The whole of what masstin keeps of a timeline, with the place it was
/// read from: its home, or a file of before, read where it is. Nothing is
/// written. An error when the file in use is there and does not read
/// (`E-VIEW-STATE-CORRUPT`).
pub fn held(timeline: &str) -> std::io::Result<Option<(Home, Map<String, Value>)>> {
    if let Some(home) = case_home(timeline) {
        if let Some(m) = read_at(&home)? {
            return Ok(Some((home, m)));
        }
        // nothing in the file of the case yet: what a file of before still holds
        return Ok(old_holding(timeline).and_then(|p| read_object(&p).ok().flatten().map(|m| (Home::own(&p), m))));
    }
    for p in [Some(path_for(timeline)), doubled_path_for(timeline)].into_iter().flatten() {
        if let Some(m) = read_object(&p)? {
            if is_of(&m, timeline) {
                return Ok(Some((Home::own(&p), m)));
            }
        }
    }
    let old_agent = agent_path_for(timeline);
    Ok(read_object(&old_agent)?.map(|m| (Home::own(&old_agent), m)))
}

/// The whole of what masstin keeps of a timeline, when it reads (see [`held`]).
pub fn read_all(timeline: &str) -> Option<Map<String, Value>> {
    held(timeline).ok().flatten().map(|(_, m)| m)
}

/// One key of what masstin keeps of a timeline.
pub fn get(timeline: &str, key: &str) -> Option<Value> {
    read_all(timeline)?.remove(key).filter(|v| !v.is_null())
}

/// What an object that is made new starts with, and the name of its
/// timeline when it has none: a case on that one timeline.
pub fn named_for(timeline: &str, m: &mut Map<String, Value>, was_empty: bool) {
    if m.is_empty() {
        return;
    }
    if was_empty {
        m.entry("masstin_case".to_string()).or_insert(Value::from(1));
        m.entry("timelines".to_string()).or_insert(Value::from(vec![absolute(timeline)]));
    }
    if !m.contains_key("timeline") {
        m.insert("timeline".to_string(), Value::from(file_name(timeline)));
    }
}

/// Change what masstin keeps of a timeline, leaving the keys the change
/// does not touch as they are. It goes where [`settle`] says; the own file
/// is made when it is not there: a case on that one timeline. The object
/// names its timeline.
pub fn change(timeline: &str, with: &dyn Fn(&mut Map<String, Value>)) -> std::io::Result<Home> {
    let home = settle(timeline)?;
    update_at(&home, &|m| {
        let was_empty = m.is_empty();
        with(m);
        named_for(timeline, m, was_empty);
    })?;
    Ok(home)
}

/// Write one key of what masstin keeps of a timeline, leaving the others as
/// they are. Returns the file it is in: the `case.agentc00pr` of the case
/// the timeline is inside of, or the timeline's own `.masstin`.
pub fn set(timeline: &str, key: &str, value: Value) -> std::io::Result<PathBuf> {
    change(timeline, &|m| {
        m.insert(key.to_string(), value.clone());
    })
    .map(|home| home.file)
}

/// What `-a state` says of a timeline: which of the two places masstin's
/// part is kept in and why, and what it holds, one line a key.
pub fn describe(timeline: &str) -> Vec<String> {
    let home = home_of(timeline);
    let mut out = Vec::new();
    match (case_of(timeline), &home.slot) {
        (Some((dir, _)), Some(slot)) => out.push(format!("Kept in: {} under timelines[\"{}\"].{} (the timeline is inside the agentc00pr case {}: that folder holds a {}; one file for the whole case, nothing next to the timeline)", home.file.display(), slot, TOOL, dir.display(), CASE_MARK)),
        _ => out.push(format!("Kept in: {} (the timeline is in no agentc00pr case: no folder above it holds a {}; masstin's own file, next to the timeline)", home.file.display(), CASE_MARK)),
    }
    let object = match held(timeline) {
        Err(e) => {
            out.push(e.to_string());
            return out;
        }
        Ok(Some((from, m))) => {
            if from != home {
                out.push(format!("Read from: {} (a place of before: it moves to the one above, and is removed, the next time masstin writes or the window opens)", from.file.display()));
            }
            Some(m)
        }
        Ok(None) => None,
    };
    match object {
        None => match read_at(&home) {
            Ok(Some(m)) if !home.in_case() && !is_of(&m, timeline) => out.push(format!("[{}] that file is the one of another timeline ({}): nothing of {} is kept in it", E_OTHER, timeline_named(&m).unwrap_or_default(), timeline)),
            Err(e) => out.push(e.to_string()),
            _ => out.push("Nothing is kept yet: it is written when there is something to keep (a parse, a hunt, a saved view, a note, a story)".to_string()),
        },
        Some(m) => {
            let bytes = serde_json::to_string_pretty(&Value::Object(m.clone())).map_or(0, |t| t.len());
            for (k, v) in &m {
                out.push(format!("  {:<14} {}", k, summary(k, v)));
            }
            out.push(format!("Size: {} bytes of JSON", bytes));
        }
    }
    out
}

/// What a key holds, in a few words.
fn summary(key: &str, v: &Value) -> String {
    let n = |v: Option<&Value>| v.and_then(|a| a.as_array()).map_or(0, |a| a.len());
    match (key, v) {
        ("masstin_case", v) => format!("the format's version, {}", v),
        ("timeline", Value::String(s)) => format!("the timeline it is of: {}", s),
        ("timelines", Value::Array(a)) => format!("{} timeline(s): {}", a.len(), a.iter().filter_map(|t| t.as_str()).collect::<Vec<_>>().join(", ")),
        ("views", v) => format!("{} saved view(s), {} merged host(s), {} subnet(s){}", n(v.get("views")), n(v.get("merges")), n(v.get("subnets")), if v.get("last_style").is_some_and(|s| !s.is_null()) { ", the style in use" } else { "" }),
        ("story", v) => format!("the presentation: title \"{}\", {} step(s) changed by hand", v.get("title").and_then(|t| t.as_str()).unwrap_or(""), v.get("steps").and_then(|s| s.as_object()).map_or(0, |s| s.len())),
        ("notes", Value::Array(a)) => format!("{} note(s) on hosts, connections and the case", a.len()),
        ("ingests", Value::Array(a)) => format!("{} run(s) of the parsers that made the timeline", a.len()),
        ("hunt", _) => "what the hunt was run with".to_string(),
        ("hosts", Value::Array(a)) => format!("{} fact(s) on whose an address is", a.len()),
        ("agentc00pr", v) => format!("the agentc00pr case it was taken to: {}", v.get("case").and_then(|c| c.as_str()).unwrap_or("?")),
        (_, Value::Array(a)) => format!("{} item(s) (not masstin's: kept as found)", a.len()),
        (_, Value::Object(o)) => format!("{} key(s) (not masstin's: kept as found)", o.len()),
        (_, _) => "(not masstin's: kept as found)".to_string(),
    }
}

/// One part of what masstin keeps of a timeline, as JSON text: a key
/// (`views`, `story`, `notes`, `ingests`, `hunt`, `hosts`…) or `all`.
pub fn part(timeline: &str, key: &str) -> std::io::Result<String> {
    let v = match (key, held(timeline)?.map(|(_, m)| m)) {
        (_, None) => return Err(coded(E_PART, format!("nothing is kept of {} yet: there is no part `{}` to write", timeline, key))),
        ("all", Some(m)) => Value::Object(m),
        (k, Some(mut m)) => match m.remove(k) {
            Some(v) => v,
            None => return Err(coded(E_PART, format!("`{}` is not a part kept of {}. The parts it has: {}, or `all`", k, timeline, m.keys().cloned().collect::<Vec<_>>().join(", ")))),
        },
    };
    serde_json::to_string_pretty(&v).map_err(std::io::Error::other)
}

/// The whole text, or the file as it was: never half of it.
pub fn write_whole(path: &Path, text: &str) -> std::io::Result<()> {
    casefile::write_whole(path, TOOL, text)
}

/// Adds one to a number kept for a timeline under `key`, in the object of
/// `tool` (the whole object, in masstin's own file), as one writing of its
/// own. For the tests of the file routine with several processes: the sum
/// at the end says whether a writing was lost.
pub fn add_one(timeline: &str, tool: &str, key: &str) -> std::io::Result<()> {
    let home = home_of(timeline);
    casefile::update(&home.file, home.slot.as_deref(), tool, &|m| {
        let n = m.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
        m.insert(key.to_string(), Value::from(n + 1));
    })
    .map(|_| ())
    .map_err(said)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("masstin_onefile_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A case of agentc00pr with the folder a tool writes its timelines of a
    /// host in: `(case, case/processed/WS01/masstin)`.
    fn case_folder(name: &str) -> (PathBuf, PathBuf) {
        let case = folder(name);
        std::fs::write(case.join(CASE_MARK), "{\"name\": \"one\"}").unwrap();
        let host = case.join("processed").join("WS01").join("masstin");
        std::fs::create_dir_all(&host).unwrap();
        (case, host)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    fn on_disk(path: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn s(p: &Path) -> String {
        p.to_string_lossy().to_string()
    }

    #[test]
    fn one_file_per_timeline_and_a_key_leaves_the_others() {
        let dir = folder("keys");
        let tl = s(&dir.join("case.2026.csv"));
        assert_eq!(path_for(&tl), dir.join("case.2026.masstin"));
        assert!(read_all(&tl).is_none() && get(&tl, "hunt").is_none());
        // made on the first key: a case on that timeline, which it names
        let path = set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        assert_eq!(path, dir.join("case.2026.masstin"));
        let all = read_all(&tl).unwrap();
        assert_eq!(all["masstin_case"], 1);
        assert_eq!(all["timelines"], json!([tl.clone()]));
        assert_eq!(all["timeline"], "case.2026.csv");
        // a second key, and what someone else keeps there, stay
        let mut all = all;
        all.insert("notes".into(), json!([{"text": "start here"}]));
        all.insert("of_a_later_version".into(), json!({"deep": [1, {"x": 2}]}));
        std::fs::write(&path, serde_json::to_string(&Value::Object(all)).unwrap()).unwrap();
        set(&tl, "ingests", json!([{"action": "parse"}])).unwrap();
        set(&tl, "hunt", json!({"alpha": 0.01})).unwrap();
        let all = read_all(&tl).unwrap();
        assert_eq!((all["hunt"]["alpha"].as_f64(), all["ingests"][0]["action"].as_str(), all["notes"][0]["text"].as_str()), (Some(0.01), Some("parse"), Some("start here")));
        assert_eq!(all["of_a_later_version"], json!({"deep": [1, {"x": 2}]}), "a key nobody knows, at every depth");
        // only this file was written: no lock file, no temporary file, no file of a case
        assert_eq!(names(&dir), ["case.2026.masstin"]);
        // something else under that name is not written over
        std::fs::write(&path, "not json").unwrap();
        assert!(set(&tl, "hunt", Value::Null).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
        assert!(read_all(&tl).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_names_of_the_files() {
        let f = |t: &str| path_for(t).file_name().unwrap().to_string_lossy().to_string();
        assert_eq!(f("/ev/WS01.csv"), "WS01.masstin");
        assert_eq!(f("/ev/WS01.masstin.csv"), "WS01.masstin", "not WS01.masstin.masstin");
        assert_eq!(f("/ev/WS01.MASSTIN.csv"), "WS01.masstin");
        assert_eq!(f("/ev/case.2026.csv"), "case.2026.masstin");
        assert_eq!(f("/ev/masstin.csv"), "masstin.masstin", "a timeline called masstin has no `.masstin` to take off");
        assert_eq!(f("/ev/.masstin.csv"), ".masstin.masstin");
        assert_eq!(f("/ev/xmasstin.csv"), "xmasstin.masstin");
        assert_eq!(path_for("/ev/WS01.masstin.csv").parent(), Some(Path::new("/ev")));
        let d = |t: &str| doubled_path_for(t).map(|p| p.file_name().unwrap().to_string_lossy().to_string());
        assert_eq!(d("/ev/WS01.masstin.csv").as_deref(), Some("WS01.masstin.masstin"));
        assert_eq!(d("/ev/WS01.csv"), None);
        let a = |t: &str| agent_path_for(t).file_name().unwrap().to_string_lossy().to_string();
        assert_eq!(a("/ev/WS01.masstin.csv"), "WS01.masstin.agentc00pr", "the per-timeline file of before kept the whole name");
        assert!(is_agent_file(Path::new("/ev/WS01.AgentC00pr")) && !is_agent_file(Path::new("/ev/WS01.masstin")));
        assert_eq!((CASE_FILE, CASE_MARK, CASE_FORMAT), ("case.agentc00pr", "case.json", 2));
    }

    #[test]
    fn the_case_is_found_walking_up_and_the_nearest_one_wins() {
        let (case, host) = case_folder("walk");
        let tl = s(&host.join("WS01.masstin.csv"));
        assert_eq!(case_of(&tl), Some((case.clone(), "processed/WS01/masstin/WS01.masstin.csv".to_string())));
        assert_eq!(home_of(&tl), Home { file: case.join(CASE_FILE), slot: Some("processed/WS01/masstin/WS01.masstin.csv".to_string()) });
        // a timeline in the case folder itself
        assert_eq!(case_of(&s(&case.join("merged.csv"))), Some((case.clone(), "merged.csv".to_string())));
        // a case inside a case: the nearest folder with a case.json is the case
        std::fs::write(case.join("processed").join(CASE_MARK), "{}").unwrap();
        assert_eq!(case_of(&tl), Some((case.join("processed"), "WS01/masstin/WS01.masstin.csv".to_string())));
        // a folder called case.json is not the mark
        std::fs::remove_file(case.join("processed").join(CASE_MARK)).unwrap();
        std::fs::create_dir(host.join(CASE_MARK)).unwrap();
        assert_eq!(case_of(&tl).map(|c| c.0), Some(case.clone()));
        // nothing was written by looking
        assert_eq!(names(&case), [CASE_MARK, "processed"]);
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn inside_a_case_everything_goes_into_the_one_file_of_the_case_and_nothing_next_to_the_timeline() {
        let (case, host) = case_folder("case");
        let tl = s(&host.join("WS01.masstin.csv"));
        std::fs::write(&tl, "x\n").unwrap();
        let file = case.join(CASE_FILE);
        // what agentc00pr and another tool already keep there
        std::fs::write(&file, r#"{"agentc00pr_file": 2, "rev": 7, "agentc00pr": {"opened": 3}, "later": true, "timelines": {"processed/WS01/masstin/WS01.masstin.csv": {"caarea": {"window": {"view": "hunt"}}}, "processed/SRV01/caarea/SRV01.csv": {"caarea": {"k": [1, 2]}}}}"#).unwrap();
        assert!(read_all(&tl).is_none(), "masstin has nothing there yet");
        // the three writers of the command line: the ingest, the hunt, the host map
        assert_eq!(set(&tl, "ingests", json!([{"action": "parse"}])).unwrap(), file);
        set(&tl, "hunt", json!({"masstin_hunt": 1, "alpha": 0.05})).unwrap();
        set(&tl, "hosts", json!([{"address": "10.0.0.5", "host": "SRV01"}])).unwrap();
        assert_eq!(names(&host), ["WS01.masstin.csv"], "next to the timeline: the timeline, and nothing else");
        assert_eq!(names(&case), [CASE_FILE, CASE_MARK, "processed"], "no lock file and no temporary file in the case folder");
        assert_eq!(std::fs::read_to_string(case.join(CASE_MARK)).unwrap(), "{\"name\": \"one\"}", "case.json is agentc00pr's: not touched");
        let whole = on_disk(&file);
        assert_eq!(whole["agentc00pr_file"], 2);
        assert_eq!(whole["rev"], 10, "three writings, one more each");
        assert_eq!(whole["agentc00pr"], json!({"opened": 3}));
        assert_eq!(whole["later"], true, "a key nobody knows is as it was");
        assert_eq!(whole["timelines"]["processed/SRV01/caarea/SRV01.csv"], json!({"caarea": {"k": [1, 2]}}), "another timeline is as it was");
        let of_timeline = &whole["timelines"]["processed/WS01/masstin/WS01.masstin.csv"];
        assert_eq!(of_timeline["caarea"], json!({"window": {"view": "hunt"}}), "another tool's object of the same timeline is as it was");
        let mine = &of_timeline["masstin"];
        assert_eq!((mine["masstin_case"].as_u64(), mine["hunt"]["alpha"].as_f64(), mine["ingests"][0]["action"].as_str(), mine["hosts"][0]["host"].as_str()), (Some(1), Some(0.05), Some("parse"), Some("SRV01")));
        assert_eq!(mine["timeline"], "WS01.masstin.csv");
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.05));
        // the object is the one the own file holds outside a case
        let dir2 = folder("case_twin");
        let tl2 = s(&dir2.join("WS01.masstin.csv"));
        set(&tl2, "ingests", json!([{"action": "parse"}])).unwrap();
        set(&tl2, "hunt", json!({"masstin_hunt": 1, "alpha": 0.05})).unwrap();
        set(&tl2, "hosts", json!([{"address": "10.0.0.5", "host": "SRV01"}])).unwrap();
        let (mut own, mut key) = (on_disk(&dir2.join("WS01.masstin")), mine.clone());
        own["timelines"] = Value::Null;
        key["timelines"] = Value::Null;
        assert_eq!(own, key);
        assert_eq!(names(&dir2), ["WS01.masstin"], "and outside a case no file of a case is made");
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn a_timeline_outside_every_case_never_makes_the_file_of_a_case() {
        // a case next door, and one below: neither is above the timeline
        let dir = folder("outside");
        std::fs::create_dir_all(dir.join("case-a").join("processed")).unwrap();
        std::fs::write(dir.join("case-a").join(CASE_MARK), "{}").unwrap();
        std::fs::create_dir_all(dir.join("ev").join("sub")).unwrap();
        std::fs::write(dir.join("ev").join("sub").join(CASE_MARK), "{}").unwrap();
        let tl = s(&dir.join("ev").join("WS01.csv"));
        assert_eq!(case_of(&tl), None);
        set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        // the case the timeline was taken to is a key of its own file, not a place to write
        set(&tl, "agentc00pr", json!({"case": s(&dir.join("case-a"))})).unwrap();
        assert_eq!(names(&dir.join("ev")), ["WS01.masstin", "sub"]);
        assert_eq!(names(&dir.join("case-a")), [CASE_MARK, "processed"]);
        assert_eq!(names(&dir.join("ev").join("sub")), [CASE_MARK]);
        assert!(describe(&tl)[0].contains("in no agentc00pr case"), "{:?}", describe(&tl));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_was_left_next_to_a_timeline_of_a_case_goes_into_the_file_of_the_case() {
        // a BASE.masstin
        let (case, host) = case_folder("adopt_own");
        let tl = s(&host.join("WS01.csv"));
        std::fs::write(&tl, "x\n").unwrap();
        let own = host.join("WS01.masstin");
        std::fs::write(&own, r#"{"masstin_case": 1, "timelines": ["/ev/WS01.csv"], "hunt": {"alpha": 0.01}, "theirs": [1]}"#).unwrap();
        let before = on_disk(&own);
        // reading does not move anything, and says where it read
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.01));
        assert!(own.is_file() && !case.join(CASE_FILE).exists());
        assert!(describe(&tl).iter().any(|l| l.starts_with("Read from: ") && l.contains("WS01.masstin")), "{:?}", describe(&tl));
        // the next writing (or the window opening) does
        let home = settle(&tl).unwrap();
        assert_eq!(home, Home { file: case.join(CASE_FILE), slot: Some("processed/WS01/masstin/WS01.csv".into()) });
        assert_eq!(names(&host), ["WS01.csv"], "the own file is removed once its content is in the file of the case");
        assert_eq!(on_disk(&case.join(CASE_FILE))["timelines"]["processed/WS01/masstin/WS01.csv"]["masstin"], before);
        // an object already there is not replaced by an own file that turns up later
        std::fs::write(&own, r#"{"masstin_case": 1, "hunt": {"alpha": 0.5}}"#).unwrap();
        settle(&tl).unwrap();
        assert!(own.is_file(), "left alone: the object in the file of the case is the one in use");
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.01));
        let _ = std::fs::remove_dir_all(&case);

        // a doubled name
        let (case, host) = case_folder("adopt_doubled");
        let tl = s(&host.join("WS01.masstin.csv"));
        std::fs::write(host.join("WS01.masstin.masstin"), r#"{"masstin_case": 1, "hunt": {"alpha": 0.02}}"#).unwrap();
        set(&tl, "ingests", json!([{"action": "parse"}])).unwrap();
        assert_eq!(names(&host), Vec::<String>::new());
        let mine = on_disk(&case.join(CASE_FILE))["timelines"]["processed/WS01/masstin/WS01.masstin.csv"]["masstin"].clone();
        assert_eq!((mine["hunt"]["alpha"].as_f64(), mine["ingests"][0]["action"].as_str()), (Some(0.02), Some("parse")));
        let _ = std::fs::remove_dir_all(&case);

        // a per-timeline NAME.agentc00pr with nothing but masstin's key and its mark: the file goes
        let (case, host) = case_folder("adopt_agent");
        let tl = s(&host.join("WS01.csv"));
        let agent = host.join("WS01.agentc00pr");
        std::fs::write(&agent, r#"{"agentc00pr_file": 1, "masstin": {"masstin_case": 1, "notes": [{"text": "pivot box"}]}}"#).unwrap();
        assert_eq!(get(&tl, "notes").unwrap()[0]["text"], "pivot box");
        settle(&tl).unwrap();
        assert_eq!(names(&host), Vec::<String>::new());
        assert_eq!(get(&tl, "notes").unwrap()[0]["text"], "pivot box");
        // with another tool's key in it: only masstin's key is taken out
        let tl2 = s(&host.join("SRV01.csv"));
        let agent2 = host.join("SRV01.agentc00pr");
        std::fs::write(&agent2, r#"{"agentc00pr_file": 1, "caarea": {"procs": 9}, "masstin": {"hunt": {"alpha": 0.05}}, "zz": null}"#).unwrap();
        settle(&tl2).unwrap();
        assert_eq!(on_disk(&agent2), json!({"agentc00pr_file": 1, "caarea": {"procs": 9}, "zz": null}), "the others take their own keys out themselves");
        assert_eq!(names(&host), ["SRV01.agentc00pr"]);
        assert_eq!(get(&tl2, "hunt").unwrap()["alpha"].as_f64(), Some(0.05));
        let whole = on_disk(&case.join(CASE_FILE));
        assert_eq!(whole["timelines"].as_object().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn a_case_the_analyst_saved_on_several_timelines_is_not_taken_into_the_file_of_the_case() {
        let (case, host) = case_folder("adopt_named");
        let tl = s(&host.join("WS01.csv"));
        let own = host.join("WS01.masstin");
        std::fs::write(&own, r#"{"masstin_case": 1, "timelines": ["/ev/WS01.csv", "/ev/SRV01.csv"], "notes": []}"#).unwrap();
        assert_eq!(settle(&tl).unwrap().file, case.join(CASE_FILE));
        assert!(own.is_file(), "the analyst's case stays theirs");
        assert!(read_all(&tl).is_none());
        assert!(!case.join(CASE_FILE).exists(), "and no file is made to hold nothing");
        // the window's own file on several timelines names its timeline: that one is taken
        std::fs::write(&own, r#"{"masstin_case": 1, "timeline": "WS01.csv", "timelines": ["/ev/WS01.csv", "/ev/SRV01.csv"], "notes": [{"text": "kept"}]}"#).unwrap();
        settle(&tl).unwrap();
        assert_eq!(names(&host), Vec::<String>::new());
        assert_eq!(get(&tl, "notes").unwrap()[0]["text"], "kept");
        // and an own file that does not read stays, and stops nothing
        std::fs::write(&own, "not json").unwrap();
        assert!(set(&tl, "hunt", json!({"alpha": 0.05})).is_ok());
        assert_eq!(std::fs::read_to_string(&own).unwrap(), "not json");
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn outside_a_case_a_per_timeline_file_of_agentc00pr_is_read_and_taken_into_the_own_file() {
        let dir = folder("old_agent");
        let tl = s(&dir.join("WS01.masstin.csv"));
        std::fs::write(&tl, "x\n").unwrap();
        let agent = dir.join("WS01.masstin.agentc00pr");
        std::fs::write(&agent, r#"{"agentc00pr_file": 1, "agentc00pr": {"case": "/cases/one"}, "masstin": {"masstin_case": 1, "hunt": {"alpha": 0.05}, "theirs": 4}}"#).unwrap();
        // read where it is
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.05));
        let said = describe(&tl);
        assert!(said[0].contains("WS01.masstin (") && said[1].starts_with("Read from: ") && said[1].contains("WS01.masstin.agentc00pr"), "{:?}", said);
        assert_eq!(names(&dir), ["WS01.masstin.agentc00pr", "WS01.masstin.csv"]);
        // written: into BASE.masstin, with everything it had; the key leaves the old file
        assert_eq!(set(&tl, "ingests", json!([{"action": "parse"}])).unwrap(), dir.join("WS01.masstin"));
        assert_eq!(names(&dir), ["WS01.masstin", "WS01.masstin.agentc00pr", "WS01.masstin.csv"]);
        assert_eq!(on_disk(&agent), json!({"agentc00pr_file": 1, "agentc00pr": {"case": "/cases/one"}}));
        let now = on_disk(&dir.join("WS01.masstin"));
        assert_eq!((now["hunt"]["alpha"].as_f64(), now["theirs"].as_u64(), now["ingests"][0]["action"].as_str()), (Some(0.05), Some(4), Some("parse")));
        // masstin never writes a per-timeline file of agentc00pr's
        let e = update_object(&agent, &|m| {
            m.insert("hunt".into(), Value::Null);
        })
        .unwrap_err();
        assert!(e.to_string().starts_with("[E-VIEW-STATE-WRITE] "), "{e}");
        // with nothing else in it, the old file goes
        let dir2 = folder("old_agent_alone");
        let tl2 = s(&dir2.join("WS01.csv"));
        std::fs::write(dir2.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1, "masstin": {"hunt": {"alpha": 0.05}}}"#).unwrap();
        settle(&tl2).unwrap();
        assert_eq!(names(&dir2), ["WS01.masstin"]);
        // an own file already there is the one in use: the old key stays where it is
        let dir3 = folder("old_agent_both");
        let tl3 = s(&dir3.join("WS01.csv"));
        std::fs::write(dir3.join("WS01.masstin"), r#"{"hunt": {"alpha": 0.01}}"#).unwrap();
        std::fs::write(dir3.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1, "masstin": {"hunt": {"alpha": 0.9}}}"#).unwrap();
        settle(&tl3).unwrap();
        assert_eq!(get(&tl3, "hunt").unwrap()["alpha"].as_f64(), Some(0.01));
        assert_eq!(names(&dir3), ["WS01.agentc00pr", "WS01.masstin"]);
        for d in [dir, dir2, dir3] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn the_doubled_name_is_read_and_put_right_on_the_next_writing() {
        let dir = folder("doubled");
        let tl = s(&dir.join("WS01.masstin.csv"));
        let doubled = dir.join("WS01.masstin.masstin");
        std::fs::write(&doubled, r#"{"masstin_case": 1, "hunt": {"alpha": 0.02}, "theirs": [1]}"#).unwrap();
        // read where it is
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.02));
        assert!(doubled.is_file());
        assert!(describe(&tl)[1].contains("a place of before"), "{:?}", describe(&tl));
        // written: under the right name, with everything it had
        let home = set(&tl, "ingests", json!([{"action": "parse"}])).unwrap();
        assert_eq!(home, dir.join("WS01.masstin"));
        assert_eq!(names(&dir), ["WS01.masstin"]);
        let now = on_disk(&home);
        assert_eq!((now["hunt"]["alpha"].as_f64(), now["theirs"][0].as_u64(), now["ingests"][0]["action"].as_str()), (Some(0.02), Some(1), Some("parse")));
        // with both there, the right name is the one in use and the doubled one is left
        std::fs::write(&doubled, r#"{"hunt": {"alpha": 0.9}}"#).unwrap();
        assert_eq!(settle(&tl).unwrap().file, home);
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.02));
        assert!(doubled.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_timelines_that_would_share_a_name_keep_a_file_each() {
        // WS01.csv first: it has the name, and WS01.masstin.csv keeps the doubled one
        let dir = folder("shared_a");
        let (plain, dotted) = (s(&dir.join("WS01.csv")), s(&dir.join("WS01.masstin.csv")));
        assert_eq!(set(&plain, "hunt", json!({"alpha": 0.01})).unwrap(), dir.join("WS01.masstin"));
        assert_eq!(home_of(&dotted), Home::own(&dir.join("WS01.masstin.masstin")));
        assert!(read_all(&dotted).is_none(), "the file of the other timeline is not read as this one's");
        assert_eq!(set(&dotted, "hunt", json!({"alpha": 0.09})).unwrap(), dir.join("WS01.masstin.masstin"));
        assert_eq!(names(&dir), ["WS01.masstin", "WS01.masstin.masstin"]);
        assert_eq!((get(&plain, "hunt").unwrap()["alpha"].as_f64(), get(&dotted, "hunt").unwrap()["alpha"].as_f64()), (Some(0.01), Some(0.09)));
        assert_eq!((on_disk(&dir.join("WS01.masstin"))["timeline"].clone(), on_disk(&dir.join("WS01.masstin.masstin"))["timeline"].clone()), (json!("WS01.csv"), json!("WS01.masstin.csv")));
        // written again, each stays in its own
        set(&plain, "ingests", json!([1])).unwrap();
        set(&dotted, "ingests", json!([2])).unwrap();
        assert_eq!((get(&plain, "ingests").unwrap(), get(&dotted, "ingests").unwrap()), (json!([1]), json!([2])));
        assert_eq!(names(&dir).len(), 2);

        // WS01.masstin.csv first: it took the name; when WS01.csv comes, it moves to the doubled one
        let dir2 = folder("shared_b");
        let (plain, dotted) = (s(&dir2.join("WS01.csv")), s(&dir2.join("WS01.masstin.csv")));
        assert_eq!(set(&dotted, "hunt", json!({"alpha": 0.09})).unwrap(), dir2.join("WS01.masstin"));
        assert!(read_all(&plain).is_none());
        assert!(describe(&plain).iter().any(|l| l.contains(E_OTHER)), "{:?}", describe(&plain));
        assert_eq!(set(&plain, "hunt", json!({"alpha": 0.01})).unwrap(), dir2.join("WS01.masstin"));
        assert_eq!(names(&dir2), ["WS01.masstin", "WS01.masstin.masstin"]);
        assert_eq!((get(&plain, "hunt").unwrap()["alpha"].as_f64(), get(&dotted, "hunt").unwrap()["alpha"].as_f64()), (Some(0.01), Some(0.09)));

        // a name taken by a timeline with no other name to go to: said, and nothing written over
        let dir3 = folder("shared_c");
        let tl = s(&dir3.join("WS01.csv"));
        let taken = dir3.join("WS01.masstin");
        std::fs::write(&taken, r#"{"timeline": "other.csv", "hunt": {"alpha": 0.5}}"#).unwrap();
        let e = set(&tl, "hunt", json!({"alpha": 0.01})).unwrap_err().to_string();
        assert!(e.starts_with("[E-VIEW-STATE-OTHER] ") && e.contains("other.csv"), "{e}");
        assert_eq!(on_disk(&taken)["hunt"]["alpha"].as_f64(), Some(0.5));
        assert_eq!(names(&dir3), ["WS01.masstin"]);
        // inside a case there is no name to share: each timeline has its own key
        let (case, host) = case_folder("shared_case");
        let (plain, dotted) = (s(&host.join("WS01.csv")), s(&host.join("WS01.masstin.csv")));
        set(&plain, "hunt", json!({"alpha": 0.01})).unwrap();
        set(&dotted, "hunt", json!({"alpha": 0.09})).unwrap();
        assert_eq!((get(&plain, "hunt").unwrap()["alpha"].as_f64(), get(&dotted, "hunt").unwrap()["alpha"].as_f64()), (Some(0.01), Some(0.09)));
        assert_eq!(names(&host), Vec::<String>::new());
        for d in [dir, dir2, dir3, case] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_file_that_does_not_read_is_left_alone() {
        for (name, body) in [("WS01.masstin", "{\"hunt\": "), ("WS01.masstin", "[1, 2]"), ("WS01.agentc00pr", "{\"masstin\": {\"hunt\""), ("WS01.agentc00pr", "{\"masstin\": 7}")] {
            let dir = folder("corrupt");
            let tl = s(&dir.join("WS01.csv"));
            let file = dir.join(name);
            std::fs::write(&file, body).unwrap();
            let e = set(&tl, "hunt", json!({"alpha": 0.05})).unwrap_err().to_string();
            assert!(e.starts_with("[E-VIEW-STATE-CORRUPT] "), "{name} {body}: {e}");
            assert!(e.contains(name), "{e}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), body, "not a byte changed");
            assert_eq!(names(&dir), [name], "nothing made beside it");
            assert!(read_all(&tl).is_none() && get(&tl, "hunt").is_none());
            assert!(read_object(&file).is_err());
            assert!(describe(&tl).iter().any(|l| l.contains(E_CORRUPT)), "{:?}", describe(&tl));
            assert!(part(&tl, "hunt").unwrap_err().to_string().contains(E_CORRUPT));
            let _ = std::fs::remove_dir_all(&dir);
        }
        // the file of a case: broken as a whole, or under masstin's key of this timeline
        for body in ["{\"timelines\": ", "[1, 2]", "{\"timelines\": 7}", "{\"timelines\": {\"processed/WS01/masstin/WS01.csv\": {\"masstin\": [1]}}}"] {
            let (case, host) = case_folder("corrupt_case");
            let tl = s(&host.join("WS01.csv"));
            let file = case.join(CASE_FILE);
            std::fs::write(&file, body).unwrap();
            let e = set(&tl, "hunt", json!({"alpha": 0.05})).unwrap_err().to_string();
            assert!(e.starts_with("[E-VIEW-STATE-CORRUPT] ") && e.contains(CASE_FILE), "{body}: {e}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), body, "not a byte changed");
            assert_eq!(names(&case), [CASE_FILE, CASE_MARK, "processed"]);
            assert_eq!(names(&host), Vec::<String>::new(), "and no file of masstin's own is made instead");
            assert!(describe(&tl).iter().any(|l| l.contains(E_CORRUPT)), "{:?}", describe(&tl));
            let _ = std::fs::remove_dir_all(&case);
        }
    }

    #[test]
    fn two_tools_and_two_timelines_one_after_the_other_keep_each_others_objects() {
        let (case, host) = case_folder("two");
        let (a, b) = (s(&host.join("WS01.csv")), s(&host.join("SRV01.csv")));
        let file = case.join(CASE_FILE);
        let other = |timeline: &str, key: &str, v: Value| {
            let slot = case_of(timeline).unwrap().1;
            casefile::update(&file, Some(&slot), "caarea", &|m| {
                m.insert(key.to_string(), v.clone());
            })
            .unwrap();
        };
        // the parser, the other tool, the window (its own keys), the hunt, the other tool, the window again
        set(&a, "ingests", json!([{"action": "parse"}])).unwrap();
        other(&a, "window", json!({"view": "hunt"}));
        update_at(&home_of(&a), &|m| {
            m.insert("views".into(), json!({"views": [{"name": "mine"}]}));
            m.insert("notes".into(), json!([{"text": "start here"}]));
        })
        .unwrap();
        set(&b, "hunt", json!({"alpha": 0.05})).unwrap();
        other(&b, "window", json!({"view": "tree"}));
        set(&a, "hunt", json!({"alpha": 0.01})).unwrap();
        update_at(&home_of(&a), &|m| {
            m.insert("views".into(), json!({"views": []}));
        })
        .unwrap();
        let whole = on_disk(&file);
        let (ta, tb) = (&whole["timelines"]["processed/WS01/masstin/WS01.csv"], &whole["timelines"]["processed/WS01/masstin/SRV01.csv"]);
        assert_eq!(ta["masstin"]["ingests"][0]["action"], "parse");
        assert_eq!(ta["masstin"]["hunt"]["alpha"].as_f64(), Some(0.01));
        assert_eq!(ta["masstin"]["notes"][0]["text"], "start here");
        assert_eq!(ta["masstin"]["views"]["views"], json!([]));
        assert_eq!(ta["caarea"], json!({"window": {"view": "hunt"}}));
        assert_eq!(tb["masstin"]["hunt"]["alpha"].as_f64(), Some(0.05));
        assert_eq!(tb["caarea"], json!({"window": {"view": "tree"}}));
        assert_eq!(whole["rev"], 7);
        assert_eq!(names(&case), [CASE_FILE, CASE_MARK, "processed"]);
        assert_eq!(names(&host), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn two_tools_and_two_timelines_writing_at_the_same_time_lose_nothing() {
        const TIMES: u64 = 60;
        let (case, host) = case_folder("same_time");
        let file = case.join(CASE_FILE);
        let timelines = [s(&host.join("WS01.csv")), s(&host.join("SRV01.csv"))];
        // four writers: masstin and another tool, on each of the two timelines, each adding
        // one to its own number; masstin through this module, the other through the routine
        std::thread::scope(|scope| {
            for (k, timeline) in timelines.iter().enumerate() {
                let file = &file;
                scope.spawn(move || {
                    for _ in 0..TIMES {
                        change(timeline, &|m| {
                            let n = m.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
                            m.insert("n".into(), Value::from(n + 1));
                        })
                        .unwrap();
                    }
                });
                scope.spawn(move || {
                    let slot = case_of(timeline).unwrap().1;
                    for _ in 0..TIMES {
                        casefile::update(file, Some(&slot), if k == 0 { "caarea" } else { "faramir" }, &|m| {
                            let n = m.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
                            m.insert("n".into(), Value::from(n + 1));
                        })
                        .unwrap();
                    }
                });
            }
        });
        let whole = on_disk(&file);
        let (ta, tb) = (&whole["timelines"]["processed/WS01/masstin/WS01.csv"], &whole["timelines"]["processed/WS01/masstin/SRV01.csv"]);
        assert_eq!((ta["masstin"]["n"].as_u64(), ta["caarea"]["n"].as_u64(), tb["masstin"]["n"].as_u64(), tb["faramir"]["n"].as_u64()), (Some(TIMES), Some(TIMES), Some(TIMES), Some(TIMES)), "{whole}");
        assert_eq!(whole["rev"], 4 * TIMES, "the file counted every writing");
        assert_eq!(names(&case), [CASE_FILE, CASE_MARK, "processed"], "no lock file, no temporary file");
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn nothing_is_written_when_nothing_changes() {
        let dir = folder("same");
        let tl = s(&dir.join("WS01.csv"));
        let home = set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        let stamp = std::fs::metadata(&home).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        assert_eq!(std::fs::metadata(&home).unwrap().modified().unwrap(), stamp);
        // in the file of a case the count of writings stays too
        let (case, host) = case_folder("same_case");
        let tl = s(&host.join("WS01.csv"));
        set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        assert_eq!(casefile::rev(&case.join(CASE_FILE)), Some(1));
        // and no file is made to hold nothing
        let tl2 = s(&host.join("SRV01.csv"));
        change(&tl2, &|_| {}).unwrap();
        assert_eq!(on_disk(&case.join(CASE_FILE))["timelines"].as_object().unwrap().len(), 1);
        let dir2 = folder("same_nothing");
        change(&s(&dir2.join("WS01.csv")), &|_| {}).unwrap();
        assert_eq!(names(&dir2), Vec::<String>::new());
        for d in [dir, case, dir2] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_written_says_so_and_leaves_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder("readonly");
        let tl = s(&dir.join("WS01.csv"));
        std::fs::write(&tl, "x\n").unwrap();
        let home = set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        let before = std::fs::read_to_string(&home).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let r = set(&tl, "hunt", json!({"alpha": 0.9}));
        let listed = names(&dir);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        // (a root user writes anywhere: nothing to check then)
        if let Err(e) = r {
            assert!(e.to_string().starts_with("[E-VIEW-STATE-WRITE] "), "{e}");
            assert_eq!(std::fs::read_to_string(&home).unwrap(), before);
            assert_eq!(listed, ["WS01.csv", "WS01.masstin"]);
            // reading still works
            assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.05));
        }
        // the folder of a case that cannot be written: said, nothing left, and nothing next to the timeline
        let (case, host) = case_folder("readonly_case");
        let tl = s(&host.join("WS01.csv"));
        std::fs::set_permissions(&case, std::fs::Permissions::from_mode(0o555)).unwrap();
        let r = set(&tl, "hunt", json!({"alpha": 0.9}));
        let listed = names(&case);
        std::fs::set_permissions(&case, std::fs::Permissions::from_mode(0o755)).unwrap();
        if let Err(e) = r {
            assert!(e.to_string().starts_with("[E-VIEW-STATE-WRITE] "), "{e}");
            assert_eq!(listed, [CASE_MARK, "processed"]);
            assert_eq!(names(&host), Vec::<String>::new());
        }
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn where_it_is_kept_why_and_a_part_of_it() {
        let dir = folder("describe");
        let tl = s(&dir.join("WS01.csv"));
        let said = describe(&tl);
        assert!(said[0].starts_with("Kept in: ") && said[0].contains("WS01.masstin (the timeline is in no agentc00pr case: no folder above it holds a case.json"), "{:?}", said);
        assert!(said[1].starts_with("Nothing is kept yet"), "{:?}", said);
        assert!(part(&tl, "hunt").unwrap_err().to_string().starts_with("[E-VIEW-STATE-PART] "));
        set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        set(&tl, "ingests", json!([{"action": "parse"}])).unwrap();
        let said = describe(&tl).join("\n");
        for want in ["hunt", "ingests", "1 run(s) of the parsers", "timelines", "masstin_case", "the timeline it is of: WS01.csv", "Size: "] {
            assert!(said.contains(want), "{want}: {said}");
        }
        assert_eq!(serde_json::from_str::<Value>(&part(&tl, "hunt").unwrap()).unwrap(), json!({"alpha": 0.05}));
        assert_eq!(serde_json::from_str::<Value>(&part(&tl, "all").unwrap()).unwrap()["ingests"][0]["action"], "parse");
        let e = part(&tl, "story").unwrap_err().to_string();
        assert!(e.starts_with("[E-VIEW-STATE-PART] ") && e.contains("hunt") && e.contains("ingests"), "{e}");
        // inside a case it says which file, which key, and why
        let (case, host) = case_folder("describe_case");
        let tl = s(&host.join("WS01.csv"));
        let said = describe(&tl);
        assert!(said[0].starts_with("Kept in: ") && said[0].contains(CASE_FILE) && said[0].contains("timelines[\"processed/WS01/masstin/WS01.csv\"].masstin") && said[0].contains("is inside the agentc00pr case") && said[0].contains("that folder holds a case.json"), "{:?}", said);
        assert!(said[1].starts_with("Nothing is kept yet"), "{:?}", said);
        assert!(!case.join(CASE_FILE).exists(), "saying where is not writing");
        set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        assert!(describe(&tl).join("\n").contains("what the hunt was run with"));
        assert_eq!(serde_json::from_str::<Value>(&part(&tl, "hunt").unwrap()).unwrap(), json!({"alpha": 0.05}));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&case);
    }

    #[test]
    fn the_window_hands_its_changes_to_one_writer_that_puts_them_together() {
        let (case, host) = case_folder("keeper");
        let tl = s(&host.join("WS01.csv"));
        let home = home_of(&tl);
        let file = case.join(CASE_FILE);
        assert!(snapshot(&home).is_none(), "nothing asked of that place yet");
        // forty changes in a burst: asking does not wait on the disk
        let began = std::time::Instant::now();
        for k in 0..40u64 {
            later(&home, move |m| {
                m.insert("n".into(), Value::from(k));
                m.insert(format!("k{}", k % 4), Value::from(k));
            });
        }
        let asked_in = began.elapsed();
        // the snapshot has them all at once, whatever the disk has
        let (seen, _) = snapshot(&home).unwrap();
        assert_eq!((seen["n"].as_u64(), seen["k3"].as_u64()), (Some(39), Some(39)));
        flush();
        let (seen, settled) = snapshot(&home).unwrap();
        assert!(settled);
        assert_eq!(seen["n"], 39);
        let whole = on_disk(&file);
        assert_eq!(whole["timelines"]["processed/WS01/masstin/WS01.csv"]["masstin"], json!({"n": 39, "k0": 36, "k1": 37, "k2": 38, "k3": 39}));
        let writings = whole["rev"].as_u64().unwrap();
        assert!(writings <= 3, "forty changes in a burst are a few writings, not forty: {writings}");
        assert!(asked_in < std::time::Duration::from_secs(2), "{asked_in:?}");
        // a writing of the command line on the same place goes through the same writer, in order
        set(&tl, "hunt", json!({"alpha": 0.05})).unwrap();
        later(&home, |m| {
            m.insert("n".into(), Value::from(100));
        });
        flush();
        let mine = on_disk(&file)["timelines"]["processed/WS01/masstin/WS01.csv"]["masstin"].clone();
        assert_eq!((mine["n"].as_u64(), mine["hunt"]["alpha"].as_f64(), mine["timeline"].as_str()), (Some(100), Some(0.05), Some("WS01.csv")));
        // what another tool wrote meanwhile is there after the writer's next writing
        casefile::update(&file, Some("processed/WS01/masstin/WS01.csv"), "caarea", &|m| {
            m.insert("k".into(), Value::from(1));
        })
        .unwrap();
        later(&home, |m| {
            m.insert("n".into(), Value::from(101));
        });
        flush();
        let of_timeline = on_disk(&file)["timelines"]["processed/WS01/masstin/WS01.csv"].clone();
        assert_eq!((of_timeline["caarea"]["k"].as_u64(), of_timeline["masstin"]["n"].as_u64()), (Some(1), Some(101)));
        assert_eq!(names(&host), Vec::<String>::new());
        // a file that does not read: the change stays asked for, and the file as it is
        let dir = folder("keeper_corrupt");
        let own = Home::own(&dir.join("WS01.masstin"));
        std::fs::write(&own.file, "not json").unwrap();
        later(&own, |m| {
            m.insert("n".into(), Value::from(1));
        });
        flush();
        assert_eq!(std::fs::read_to_string(&own.file).unwrap(), "not json");
        assert_eq!(snapshot(&own).map(|(m, settled)| (m["n"].as_u64(), settled)), Some((Some(1), false)), "kept in memory, not yet in the file");
        // repaired: the change goes in with the next writing
        std::fs::write(&own.file, "{}").unwrap();
        flush();
        later(&own, |m| {
            m.insert("m".into(), Value::from(2));
        });
        flush();
        assert_eq!(on_disk(&own.file), json!({"n": 1, "m": 2}));
        let _ = std::fs::remove_dir_all(&case);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_without_locks_is_said_once() {
        let dir = folder("nolock");
        let line = no_lock(&dir.join("case.agentc00pr")).expect("said the first time");
        assert!(line.starts_with("[E-VIEW-STATE-NOLOCK] ") && line.contains(&*dir.to_string_lossy()), "{line}");
        assert!(no_lock(&dir.join("case.agentc00pr")).is_none(), "and not again for that folder");
        assert!(no_lock(&dir.join("WS01.masstin")).is_none(), "whatever the file in it");
        assert!(no_lock(&dir.join("sub").join("case.agentc00pr")).is_some(), "another folder is said for itself");
        // the errors of the file routine carry masstin's codes
        assert!(said(casefile::Error::Busy(dir.join("x"))).to_string().starts_with("[E-VIEW-STATE-BUSY] "));
        assert!(said(casefile::Error::Corrupt(dir.join("x"))).to_string().starts_with("[E-VIEW-STATE-CORRUPT] "));
        assert!(said(casefile::Error::Write(dir.join("x"), std::io::Error::other("full"))).to_string().starts_with("[E-VIEW-STATE-WRITE] "));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What masstin writes into the file of a case for a large collection:
    /// 2000 machines' worth of host facts, 50 runs of the parsers with 40
    /// sources each, a hunt, 30 saved views, 200 notes. It is what is
    /// remembered, not the rows: its size does not depend on how many rows
    /// the timeline has.
    #[test]
    fn the_object_of_a_large_collection_is_small() {
        let (case, host) = case_folder("size");
        let tl = s(&host.join("WS01.csv"));
        let facts: Vec<Value> = (0..2000u32).flat_map(|k| [json!({"host": format!("WS{:04}", k), "address": format!("10.{}.{}.{}", k / 65536, (k / 256) % 256, k % 256), "kind": "own", "from": "2026-01-01 00:00:00", "to": "2026-03-01 00:00:00", "source": format!("WS{:04}/SYSTEM", k)}), json!({"host": "DC01", "address": "10.0.0.1", "kind": "locator", "from": "2026-01-01 00:00:00", "to": "2026-03-01 00:00:00", "source": format!("WS{:04}/GroupPolicy", k)})]).collect();
        set(&tl, "hosts", Value::from(facts)).unwrap();
        let ingests: Vec<Value> = (0..50u32).map(|k| json!({"action": "parse", "sources": (0..40u32).map(|j| format!("/evidence/batch{:02}/WS{:04}.zip", k, k * 40 + j)).collect::<Vec<_>>(), "command": format!("masstin -a parse -d /evidence/batch{:02} -o WS01.csv", k), "started": "2026-03-01 10:00:00", "masstin_version": "1.0.0"})).collect();
        set(&tl, "ingests", Value::from(ingests)).unwrap();
        set(&tl, "hunt", json!({"masstin_hunt": 1, "alpha": 0.05, "investigation_from": "2026-02-01 00:00:00", "connections": 2_000_000u64, "significant": 412})).unwrap();
        set(&tl, "notes", Value::from((0..200u32).map(|k| json!({"when": "2026-03-01 10:00:00", "target": {"Host": format!("WS{:04}", k)}, "text": "seen from the jump host, to check against the VPN log"})).collect::<Vec<_>>())).unwrap();
        let whole = serde_json::to_string_pretty(&Value::Object(read_all(&tl).unwrap())).unwrap();
        let by_key: Vec<(String, usize)> = read_all(&tl).unwrap().iter().map(|(k, v)| (k.clone(), serde_json::to_string_pretty(v).unwrap().len())).collect();
        eprintln!("masstin's object of a 2000-machine collection: {} bytes of JSON; by key: {:?}; the file of the case: {} bytes", whole.len(), by_key, std::fs::metadata(case.join(CASE_FILE)).unwrap().len());
        assert!(whole.len() < 2 * 1024 * 1024, "{} bytes", whole.len());
        // and a writing of it stays quick
        let began = std::time::Instant::now();
        set(&tl, "hunt", json!({"masstin_hunt": 1, "alpha": 0.01})).unwrap();
        assert!(began.elapsed() < std::time::Duration::from_secs(2), "{:?}", began.elapsed());
        let _ = std::fs::remove_dir_all(&case);
    }
}

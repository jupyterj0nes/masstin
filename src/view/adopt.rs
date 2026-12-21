//! `masstin -a state -f TIMELINE.csv --adopt FILE…`: take files that an
//! older masstin wrote for a timeline into what is kept for this one.
//!
//! The files may be in another folder and carry the name of another
//! timeline: a program that copies a timeline somewhere (agentc00pr
//! importing it into a case) gives the files that were next to the
//! original, and masstin, which owns their format, reads them, checks
//! them and puts them where it keeps things for the copy: the
//! `case.agentc00pr` of the case the copy is inside of, or `BASE.masstin`
//! next to it. It is a copy: the files given are never changed or removed.
//!
//! What each file is is told by the end of its name and checked by its
//! content:
//!
//! | name ends in | kind | what is done |
//! |---|---|---|
//! | `.views.json` | `views` | goes under `views` |
//! | `.story.json` | `story` | goes under `story` |
//! | `.notes.json` | `notes` | its `notes` list goes under `notes` |
//! | `.masstin` | `state` | a file of masstin's own of another timeline: each of its keys goes under the same key (not `masstin_case`, `timeline`, `timelines`, which name the other timeline) |
//! | `.agentc00pr` | `agentc00pr_state` | a per-timeline file of agentc00pr's of before: the keys of its `masstin` object, the same way |
//! | `.hunt.md` | `hunt_report` | nothing: a report of the hunt is a document masstin never reads back (`document`) |
//! | anything else | `other` | nothing: it is not masstin's (`not_mine`) |
//!
//! A key the timeline already has is never written over. The writing is
//! one, under the lock of the file (`timeline_file::update_at`), and what
//! is there is decided inside it, so another program writing at the same
//! moment loses nothing and no key is taken twice. Nothing is written when
//! nothing is taken: a second run leaves the file as it is, byte for byte.

use std::path::Path;

use serde_json::{json, Value};

use super::case::{self, CaseFile, SideRead};
use crate::timeline_file as tf;

/// The version of the JSON this prints (`masstin_adopt`).
pub const FORMAT: u32 = 1;

/// What happened to one file given.
#[derive(Clone, Debug, PartialEq)]
pub struct File {
    /// the file, as given
    pub path: String,
    /// `views`, `story`, `notes`, `state`, `agentc00pr_state`, `hunt_report`, `other`
    pub kind: &'static str,
    /// `taken`, `kept_existing`, `empty`, `unreadable`, `not_mine`,
    /// `document`, `not_written`
    pub outcome: &'static str,
    /// the code of why it was not taken; None when it was
    pub code: Option<&'static str>,
    /// the key it goes under, for a file that holds one key
    pub key: Option<&'static str>,
    /// the keys written for the timeline from this file
    pub keys_taken: Vec<String>,
    /// the keys the timeline already had, left as they were
    pub keys_kept: Vec<String>,
    /// the parts of the file this masstin does not read (`views.views[2]`):
    /// taken as found with the rest, each said with `E-VIEW-STATE-UNREAD`
    pub unread: Vec<String>,
    /// a sentence on it
    pub detail: String,
}

/// What `--adopt` did.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub timeline: String,
    /// the file what is kept for the timeline is in
    pub kept_in: String,
    /// inside an agentc00pr case, the timeline's key in that file
    pub slot: Option<String>,
    /// whether that file was written
    pub changed: bool,
    /// Some: the file could not be written, with why (its code in front)
    pub error: Option<String>,
    pub files: Vec<File>,
}

impl Report {
    /// The result for a program: one object, a `files` list with one
    /// object a file given, in the order given.
    pub fn json(&self) -> Value {
        json!({
            "masstin_adopt": FORMAT,
            "timeline": self.timeline,
            "kept_in": self.kept_in,
            "slot": self.slot,
            "changed": self.changed,
            "rev": crate::casefile::rev(Path::new(&self.kept_in)),
            "error": self.error,
            "files": self.files.iter().map(|f| json!({
                "path": f.path,
                "kind": f.kind,
                "outcome": f.outcome,
                "code": f.code,
                "key": f.key,
                "keys_taken": f.keys_taken,
                "keys_kept": f.keys_kept,
                "unread": f.unread,
                "detail": f.detail,
            })).collect::<Vec<_>>(),
        })
    }

    /// The same for a person: where it is kept, a line a file, and a count.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![format!("Timeline: {}", self.timeline), format!("Kept in: {}{}", self.kept_in, self.slot.as_ref().map(|s| format!(" under timelines[\"{}\"].{}", s, tf::TOOL)).unwrap_or_default())];
        for f in &self.files {
            out.push(format!("{}: {}: {}{}", f.path, f.outcome, f.detail, f.code.map(|c| format!(" [{c}]")).unwrap_or_default()));
        }
        let taken = self.files.iter().filter(|f| f.outcome == "taken").count();
        out.push(match &self.error {
            Some(e) => format!("Not written: {}", e),
            None if self.changed => format!("{} of {} file(s) taken; the files given are as they were", taken, self.files.len()),
            None => format!("Nothing taken of {} file(s): what is kept was not written; the files given are as they were", self.files.len()),
        });
        out
    }
}

/// What a file given is, before anything is written.
enum Plan {
    /// nothing to write for it
    Done(File),
    /// these keys, each for a key the timeline has not
    Take(File, Vec<(String, Value)>),
}

fn kind_of(path: &Path) -> &'static str {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    [(".views.json", "views"), (".story.json", "story"), (".notes.json", "notes"), (".hunt.md", "hunt_report"), (".masstin", "state"), (".agentc00pr", "agentc00pr_state")].into_iter().find(|(end, _)| name.ends_with(end) && name.len() > end.len()).map_or("other", |(_, kind)| kind)
}

/// The first line a report of masstin's hunt opens with (`graph_hunt_common::report`).
const REPORT_OPENS: &str = "# graph-hunt report";

fn look(given: &str) -> Plan {
    let path = Path::new(given);
    let kind = kind_of(path);
    let file = |outcome: &'static str, code: Option<&'static str>, detail: String| File { path: given.to_string(), kind, outcome, code, key: None, keys_taken: Vec::new(), keys_kept: Vec::new(), unread: Vec::new(), detail };
    let done = |outcome, code, detail: String| Plan::Done(file(outcome, Some(code), detail));
    if kind == "other" {
        return done("not_mine", tf::E_ADOPT_NOT_MINE, "not taken: by its name it is not a file masstin keeps things in (those are NAME.views.json, NAME.story.json, NAME.notes.json, NAME.masstin and a per-timeline NAME.agentc00pr). It is left as it is".to_string());
    }
    if !path.is_file() {
        return done("unreadable", tf::E_ADOPT, "not taken: it is not there, or is not a file".to_string());
    }
    match kind {
        "views" | "story" | "notes" => {
            let key = kind;
            match case::read_side(key, path) {
                SideRead::Not(why) => Plan::Done(File { key: Some(key), ..file("unreadable", Some(tf::E_ADOPT), format!("not taken: it {why}. It is left as it is")) }),
                SideRead::Empty => Plan::Done(File { key: Some(key), ..file("empty", Some(tf::E_ADOPT_EMPTY), "nothing in it to take (no bytes, or nothing set)".to_string()) }),
                SideRead::Holds(value, unread) => Plan::Take(File { key: Some(key), unread: unread.iter().map(|u| crate::tolerant::named(key, &u.path)).collect(), ..file("taken", None, String::new()) }, vec![(key.to_string(), value)]),
            }
        }
        "hunt_report" => match std::fs::read(path) {
            Err(e) => done("unreadable", tf::E_ADOPT, format!("not taken: it cannot be read ({e})")),
            Ok(b) => {
                let text = String::from_utf8_lossy(&b);
                let text = text.trim_start_matches('\u{feff}').trim_start();
                if text.is_empty() {
                    done("empty", tf::E_ADOPT_EMPTY, "nothing in it (no bytes)".to_string())
                } else if text.starts_with(REPORT_OPENS) {
                    done("document", tf::E_ADOPT_DOCUMENT, "not taken: a report of masstin's hunt is a document for people; masstin keeps nothing of it and never reads it back. Where it goes is for whoever copies the timeline to decide. It is left as it is".to_string())
                } else {
                    done("not_mine", tf::E_ADOPT_NOT_MINE, format!("not taken: it does not open with `{REPORT_OPENS}`, so it is not the report masstin's hunt writes. It is left as it is"))
                }
            }
        },
        _ => {
            let whole_case = path.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(tf::CASE_FILE));
            if whole_case {
                return done("not_mine", tf::E_ADOPT_NOT_MINE, format!("not taken: {} is the file of a whole agentc00pr case, not of one timeline; masstin reads a timeline of that case from it where it is", tf::CASE_FILE));
            }
            let object = match tf::read_object(path) {
                Err(e) => return done("unreadable", tf::E_ADOPT, format!("not taken: {e}")),
                Ok(None) if kind == "agentc00pr_state" => return done("not_mine", tf::E_ADOPT_NOT_MINE, "not taken: it holds no `masstin` object, so nothing in it is masstin's. It is left as it is".to_string()),
                Ok(None) => return done("unreadable", tf::E_ADOPT, "not taken: it is not there".to_string()),
                Ok(Some(m)) => m,
            };
            let several = object.get("timelines").and_then(|t| t.as_array()).map_or(0, |t| t.len());
            if kind == "state" && several > 1 && !object.contains_key("timeline") {
                return done("not_mine", tf::E_ADOPT_NOT_MINE, format!("not taken: it is a case saved on {several} timelines, which is of no one timeline. Open it with `masstin -a view --case`. It is left as it is"));
            }
            let unread = CaseFile::read(&object, given).aside.unread();
            let pairs: Vec<(String, Value)> = object.into_iter().filter(|(k, v)| !matches!(k.as_str(), "masstin_case" | "timeline" | "timelines") && !v.is_null()).collect();
            if pairs.is_empty() {
                return done("empty", tf::E_ADOPT_EMPTY, "nothing in it to take (no key besides the ones that name its timeline)".to_string());
            }
            Plan::Take(File { unread, ..file("taken", None, String::new()) }, pairs)
        }
    }
}

/// What the writing did with one key of one file.
#[derive(Clone, PartialEq)]
enum Did {
    Taken,
    /// already there; whether what is there is what the file holds
    Kept(bool),
}

/// Take the files given into what is kept for `timeline` (see the module).
/// Nothing is written when nothing is to be taken, and the files given are
/// only read.
pub fn adopt(timeline: &str, files: &[String]) -> Report {
    let plans: Vec<Plan> = files.iter().map(|f| look(f)).collect();
    let wanted = plans.iter().any(|p| matches!(p, Plan::Take(..)));
    // a file given that is one of this timeline's own places of before is
    // copied like the others: `settle` would move it, and remove it
    // (the same file through a link or a mapped folder is the same file)
    let abs = |p: &Path| std::fs::canonicalize(p).or_else(|_| std::path::absolute(p)).unwrap_or_else(|_| p.to_path_buf());
    let own_places: Vec<std::path::PathBuf> = [Some(tf::path_for(timeline)), tf::doubled_path_for(timeline), Some(tf::agent_path_for(timeline))].into_iter().flatten().map(|p| abs(&p)).collect();
    let one_is_own = files.iter().any(|f| own_places.contains(&abs(Path::new(f))));
    let mut error: Option<String> = None;
    let home = if wanted && !one_is_own {
        tf::settle(timeline).unwrap_or_else(|e| {
            error = Some(e.to_string());
            tf::home_of(timeline)
        })
    } else {
        tf::home_of(timeline)
    };
    // (outside a case a file under this timeline's name can be another timeline's)
    if error.is_none() && wanted && !home.in_case() {
        if let Ok(Some(there)) = tf::read_at(&home) {
            if !tf::is_of(&there, timeline) {
                error = Some(format!("[{}] {} is the file of another timeline: nothing of {} is written to it. Rename one of the two timelines", tf::E_OTHER, home, timeline));
            }
        }
    }
    let did: std::sync::Mutex<Vec<(usize, String, Did)>> = std::sync::Mutex::new(Vec::new());
    if wanted && error.is_none() {
        let wrote = tf::update_at(&home, &|m| {
            // (the routine may run this more than once: what counts is the last run)
            let mut did = did.lock().unwrap_or_else(|e| e.into_inner());
            did.clear();
            let was_empty = m.is_empty();
            let mut any = false;
            for (i, plan) in plans.iter().enumerate() {
                let Plan::Take(_, pairs) = plan else { continue };
                for (k, v) in pairs {
                    match m.get(k) {
                        Some(had) if !had.is_null() => did.push((i, k.clone(), Did::Kept(had == v))),
                        _ => {
                            m.insert(k.clone(), v.clone());
                            any = true;
                            did.push((i, k.clone(), Did::Taken));
                        }
                    }
                }
            }
            if any {
                tf::named_for(timeline, m, was_empty);
            }
        });
        if let Err(e) = wrote {
            error = Some(e.to_string());
        }
    }
    let did = did.into_inner().unwrap_or_else(|e| e.into_inner());
    // (whether the file was written: nothing is, when every key was already there)
    let changed = error.is_none() && did.iter().any(|(_, _, d)| *d == Did::Taken);
    // read back: every key taken is there as the file had it
    let back = if changed { tf::read_at(&home).ok().flatten() } else { None };
    let place = home.to_string();
    let mut out = Vec::new();
    for (i, plan) in plans.into_iter().enumerate() {
        let (mut file, pairs) = match plan {
            Plan::Done(file) => {
                out.push(file);
                continue;
            }
            Plan::Take(file, pairs) => (file, pairs),
        };
        if let Some(e) = &error {
            file.outcome = "not_written";
            file.code = tf::code_in(e).or(Some(tf::E_WRITE));
            file.detail = format!("not taken: what is kept for the timeline could not be written ({e}). The file is as it was");
            out.push(file);
            continue;
        }
        let mut same = true;
        let mut lost = Vec::new();
        for (k, d) in did.iter().filter(|(j, _, _)| *j == i).map(|(_, k, d)| (k, d)) {
            match d {
                Did::Taken if back.as_ref().and_then(|b| b.get(k)) == pairs.iter().find(|(pk, _)| pk == k).map(|(_, v)| v) => file.keys_taken.push(k.clone()),
                Did::Taken => lost.push(k.clone()),
                Did::Kept(s) => {
                    same &= *s;
                    file.keys_kept.push(k.clone());
                }
            }
        }
        let keys = |v: &[String]| v.iter().map(|k| format!("`{k}`")).collect::<Vec<_>>().join(", ");
        let unread = if file.unread.is_empty() { String::new() } else { format!(". This masstin does not read {} of it: taken as found with the rest, and said with {} when the timeline is opened", keys(&file.unread), tf::E_UNREAD) };
        if !lost.is_empty() {
            file.outcome = "not_written";
            file.code = Some(tf::E_ADOPT);
            file.detail = format!("not taken: {} was written into {} and did not read back the same. The file is as it was", keys(&lost), place);
            error = Some(format!("[{}] {} of {} did not read back the same from {}", tf::E_ADOPT, keys(&lost), file.path, place));
        } else if !file.keys_taken.is_empty() {
            file.outcome = "taken";
            file.code = None;
            let kept = if file.keys_kept.is_empty() { String::new() } else { format!("; {} already kept for the timeline, left as kept", keys(&file.keys_kept)) };
            file.detail = format!("read into {} as {}{}{}. The file is as it was", place, keys(&file.keys_taken), kept, unread);
        } else {
            file.outcome = "kept_existing";
            file.code = Some(tf::E_ADOPT_KEPT);
            file.detail = format!("not taken: {} already holds {} for this timeline{}, and a key that is kept is never written over. The file is as it was", place, keys(&file.keys_kept), if same { " (the same as the file's)" } else { " (not the same as the file's: what masstin's own file brought, or what was written since)" });
        }
        out.push(file);
    }
    Report { timeline: tf::absolute(timeline), kept_in: home.file.to_string_lossy().to_string(), slot: home.slot.clone(), changed, error, files: out }
}

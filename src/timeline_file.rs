//! What masstin keeps about a timeline, in one file next to it.
//!
//! For a timeline `DIR/NAME.csv` that file is one of two:
//!
//! - `DIR/NAME.agentc00pr`, the file of agentc00pr (the case workbench),
//!   when it is there: a JSON object with one key per tool, and masstin's
//!   part under `"masstin"`. masstin never makes that file and never
//!   touches another tool's key; while it is there masstin makes no file of
//!   its own.
//! - `DIR/BASE.masstin` otherwise, BASE being NAME without a `.masstin` at
//!   its end (`WS01.masstin.csv` -> `WS01.masstin`, not
//!   `WS01.masstin.masstin`). Made only when there is something to keep.
//!
//! The object is the same in both places. It names the timeline, and
//! besides what the analyst keeps there from the window (`views`, `story`,
//! `notes`: see `view::case`) it carries what masstin itself knows of the
//! timeline, each under its own key:
//!
//! - `ingests`: what the timeline was read from (see `ingest_record`)
//! - `hunt`: what its hunt was run with (see `graph_hunt_common::record`)
//! - `hosts`: whose an address is (see `graph_hunt_common::hostmap`)
//! - `agentc00pr`: the case of agentc00pr the timeline was taken to
//!
//! One file, not one per record. Whoever writes a key leaves every other
//! key as it was, the ones it does not know too. The 19 columns are not
//! touched by any of it.

use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// The extension of masstin's own file.
pub const EXT: &str = "masstin";
/// The extension of agentc00pr's file.
pub const AGENT_EXT: &str = "agentc00pr";
/// masstin's key in agentc00pr's file.
pub const TOOL: &str = "masstin";

/// The file is there and is not what it should be (not JSON, not an object):
/// it is left as it is and nothing is written over it.
pub const E_CORRUPT: &str = "E-VIEW-STATE-CORRUPT";
/// The file could not be written (a folder without write permission, a full disk).
pub const E_WRITE: &str = "E-VIEW-STATE-WRITE";
/// An older file (the doubled name, a file of masstin's beside agentc00pr's,
/// a side file of the window) could not be taken into the one file: it is
/// left where it is.
pub const E_ADOPT: &str = "E-VIEW-STATE-ADOPT";
/// Another program kept writing the file while masstin tried to.
pub const E_BUSY: &str = "E-VIEW-STATE-BUSY";
/// `-a state --part` names a part the file does not hold, or has nowhere to write it.
pub const E_PART: &str = "E-VIEW-STATE-PART";

fn coded(code: &str, text: String) -> std::io::Error {
    std::io::Error::other(format!("[{}] {}", code, text))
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

/// The name that file had before for a timeline called `X.masstin.csv`:
/// `X.masstin.masstin`. Still read; taken under the right name on the next
/// writing. None for a timeline whose name never gave a doubled one.
pub fn doubled_path_for(timeline: &str) -> Option<PathBuf> {
    let name = name_of(timeline);
    (base_of(&name).len() != name.len()).then(|| Path::new(timeline).with_file_name(format!("{}.{}", name, EXT)))
}

/// agentc00pr's file of a timeline: `WS01.masstin.csv` -> `WS01.masstin.agentc00pr`.
pub fn agent_path_for(timeline: &str) -> PathBuf {
    Path::new(timeline).with_file_name(format!("{}.{}", name_of(timeline), AGENT_EXT))
}

/// Whether a path is a file of agentc00pr's (by its extension).
pub fn is_agent_file(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case(AGENT_EXT))
}

/// Where what masstin keeps of a timeline goes: agentc00pr's file when it
/// is there, masstin's own otherwise (whether it exists yet or not).
pub fn home_of(timeline: &str) -> PathBuf {
    let agent = agent_path_for(timeline);
    if agent.is_file() { agent } else { path_for(timeline) }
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
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn not_an_object(path: &Path) -> std::io::Error {
    coded(E_CORRUPT, format!("{} is there and cannot be read as what masstin keeps (a JSON object): it is left as it is and nothing is written to it. Repair it or move it away", path.display()))
}

/// masstin's object in the file at `path`: the whole of a `.masstin`, the
/// `"masstin"` key of a `.agentc00pr`. None when the file (or the key) is
/// not there; an error (`E-VIEW-STATE-CORRUPT`) when it is there and does
/// not read.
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

/// Change masstin's object in the file at `path` and write it: the file is
/// read again, `change` is given masstin's object as it is there (empty
/// when new), and everything else in the file stays as found: the other
/// tools' keys of a `.agentc00pr`, and every key of masstin's object that
/// `change` does not touch. Written beside the file under a name of its
/// own and put in its place; when the file changed on disk meanwhile, the
/// change is made again on what is there now. Nothing is written when the
/// change leaves the file as it is. A file that does not read is never
/// written over (`E-VIEW-STATE-CORRUPT`).
pub fn update_object(path: &Path, change: &dyn Fn(&mut Map<String, Value>)) -> std::io::Result<()> {
    let agent = is_agent_file(path);
    for _ in 0..8 {
        let before = text_of(path)?;
        let mut whole = match &before {
            Some(t) => parse(t).ok_or_else(|| not_an_object(path))?,
            None => Map::new(),
        };
        if agent {
            if before.is_none() {
                whole.insert("agentc00pr_file".to_string(), Value::from(1));
            }
            let mut mine = match whole.remove(TOOL) {
                None | Some(Value::Null) => Map::new(),
                Some(Value::Object(m)) => m,
                Some(_) => return Err(not_an_object(path)),
            };
            change(&mut mine);
            whole.insert(TOOL.to_string(), Value::Object(mine));
        } else {
            change(&mut whole);
        }
        let text = serde_json::to_string_pretty(&Value::Object(whole)).map_err(std::io::Error::other)?;
        if before.as_deref() == Some(text.as_str()) {
            return Ok(());
        }
        let cannot = |e: std::io::Error| coded(E_WRITE, format!("{} cannot be written: {}. What is kept stays in memory until the window closes; check the folder's permissions and its free space", path.display(), e));
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            if !dir.is_dir() {
                std::fs::create_dir_all(dir).map_err(cannot)?;
            }
        }
        let tmp = tmp_beside(path);
        std::fs::write(&tmp, &text).map_err(cannot)?;
        // someone wrote the file since it was read: their keys are theirs,
        // so the change is made again on what is there now
        if text_of(path).ok().flatten() != before {
            let _ = std::fs::remove_file(&tmp);
            continue;
        }
        return match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(cannot(e))
            }
        };
    }
    Err(coded(E_BUSY, format!("{} kept being written by another program: masstin's part was not written. Try again when the other program is done", path.display())))
}

/// `<file>.masstin-tmp-<pid>-<n>`: a name no other writing of this process
/// or of another has.
fn tmp_beside(path: &Path) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".masstin-tmp-{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    PathBuf::from(tmp)
}

/// Whether masstin's own file is the one of a single timeline (what the
/// parsers, the hunt and the window make by themselves), not a case the
/// analyst saved on several: only the first is taken into agentc00pr's file.
fn of_one_timeline(own: &Map<String, Value>) -> bool {
    own.get("timelines").and_then(|t| t.as_array()).map_or(true, |t| t.len() <= 1)
}

/// Put what older versions left into its place, and say where masstin's
/// part of this timeline is kept (see [`home_of`]):
///
/// - agentc00pr's file is there, masstin has no key in it and a file of
///   masstin's own is next to the timeline: its content goes under the key,
///   is read back to check it is the same, and only then the own file is
///   removed. A case saved on several timelines is not taken: it is the
///   analyst's file.
/// - no file of agentc00pr's, and the own file still has the doubled name
///   (`X.masstin.masstin`): it is written under the right one, checked, and
///   the doubled one removed.
///
/// A failure (`E-VIEW-STATE-ADOPT`, or the code of what stopped it) leaves
/// both files as they were.
pub fn settle(timeline: &str) -> std::io::Result<PathBuf> {
    let own = path_for(timeline);
    let doubled = doubled_path_for(timeline).filter(|d| d.is_file());
    let agent = agent_path_for(timeline);
    let adopt = |from: &Path, to: &Path| -> std::io::Result<()> {
        let Some(old) = read_object(from)? else { return Ok(()) };
        update_object(to, &|m| *m = old.clone())?;
        if read_object(to)?.as_ref() != Some(&old) {
            return Err(coded(E_ADOPT, format!("{} was copied into {} and did not read back the same: both are left as they are", from.display(), to.display())));
        }
        std::fs::remove_file(from).map_err(|e| coded(E_ADOPT, format!("{} is now in {} and could not be removed: {}", from.display(), to.display(), e)))
    };
    if agent.is_file() {
        if read_object(&agent)?.is_none() {
            for from in [Some(own), doubled].into_iter().flatten().filter(|p| p.is_file()) {
                // a file that does not read, or a case on several timelines, stays
                if read_object(&from).ok().flatten().is_some_and(|m| of_one_timeline(&m)) {
                    adopt(&from, &agent)?;
                    break;
                }
            }
        }
        return Ok(agent);
    }
    if let Some(d) = doubled {
        if !own.exists() {
            adopt(&d, &own)?;
        }
    }
    Ok(own)
}

/// The whole of what masstin keeps of a timeline, when it reads. Nothing
/// is written: a file an older version left is read where it is.
pub fn read_all(timeline: &str) -> Option<Map<String, Value>> {
    let agent = agent_path_for(timeline);
    if agent.is_file() {
        match read_object(&agent) {
            Ok(Some(m)) => return Some(m),
            Ok(None) => {}
            Err(_) => return None,
        }
    }
    let own = [Some(path_for(timeline)), doubled_path_for(timeline)].into_iter().flatten().find(|p| p.is_file())?;
    let m = read_object(&own).ok().flatten()?;
    (!agent.is_file() || of_one_timeline(&m)).then_some(m)
}

/// One key of what masstin keeps of a timeline.
pub fn get(timeline: &str, key: &str) -> Option<Value> {
    read_all(timeline)?.remove(key).filter(|v| !v.is_null())
}

/// Write one key of what masstin keeps of a timeline, leaving the others
/// as they are. It goes where [`home_of`] says; the own file is made when
/// it is not there: a case on that one timeline. A file under that name
/// that is not a masstin file is not written over.
pub fn set(timeline: &str, key: &str, value: Value) -> std::io::Result<PathBuf> {
    let home = settle(timeline)?;
    let tl = absolute(timeline);
    update_object(&home, &|m| {
        if m.is_empty() {
            m.insert("masstin_case".to_string(), Value::from(1));
            m.insert("timelines".to_string(), Value::from(vec![tl.clone()]));
        }
        m.insert(key.to_string(), value.clone());
    })?;
    Ok(home)
}

/// What `-a state` says of a timeline: where masstin's part is kept and
/// what it holds, one line a key.
pub fn describe(timeline: &str) -> Vec<String> {
    let agent = agent_path_for(timeline);
    let own = [Some(path_for(timeline)), doubled_path_for(timeline)].into_iter().flatten().find(|p| p.is_file());
    let mut out = Vec::new();
    let home = home_of(timeline);
    let read = if agent.is_file() { read_object(&agent) } else { Ok(None) };
    let (from, object) = match (read, &own) {
        (Err(e), _) => {
            out.push(format!("Kept in: {} (the \"{}\" key of agentc00pr's file)", agent.display(), TOOL));
            out.push(e.to_string());
            return out;
        }
        (Ok(Some(m)), _) => (agent.clone(), Ok(Some(m))),
        (Ok(None), Some(p)) => (p.clone(), read_object(p)),
        (Ok(None), None) => (home.clone(), Ok(None)),
    };
    if is_agent_file(&from) {
        out.push(format!("Kept in: {} (the \"{}\" key of agentc00pr's file; masstin makes no file of its own while it is there)", from.display(), TOOL));
    } else if from != home {
        out.push(format!("Kept in: {} (an older place: it moves to {} the next time masstin writes it)", from.display(), home.display()));
    } else {
        out.push(format!("Kept in: {}", from.display()));
    }
    match object {
        Err(e) => out.push(e.to_string()),
        Ok(None) => out.push("Nothing is kept yet: the file is made when there is something to keep (a parse, a hunt, a saved view, a note, a story)".to_string()),
        Ok(Some(m)) => {
            for (k, v) in &m {
                out.push(format!("  {:<14} {}", k, summary(k, v)));
            }
        }
    }
    out
}

/// What a key holds, in a few words.
fn summary(key: &str, v: &Value) -> String {
    let n = |v: Option<&Value>| v.and_then(|a| a.as_array()).map_or(0, |a| a.len());
    match (key, v) {
        ("masstin_case", v) => format!("the format's version, {}", v),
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
    let all = read_all(timeline);
    let v = match (key, all) {
        (_, None) => {
            // say why: a file that does not read has its own code
            for l in describe(timeline) {
                if l.contains(E_CORRUPT) {
                    return Err(std::io::Error::other(l));
                }
            }
            return Err(coded(E_PART, format!("nothing is kept of {} yet: there is no part `{}` to write", timeline, key)));
        }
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
    let tmp = tmp_beside(path);
    std::fs::write(&tmp, text)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_file_per_timeline_and_a_key_leaves_the_others() {
        let dir = std::env::temp_dir().join(format!("masstin_timeline_file_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tl = dir.join("case.2026.csv").to_string_lossy().to_string();
        assert_eq!(path_for(&tl), dir.join("case.2026.masstin"));
        assert!(read_all(&tl).is_none() && get(&tl, "hunt").is_none());
        // made on the first key: a case on that timeline
        let path = set(&tl, "hunt", serde_json::json!({"alpha": 0.05})).unwrap();
        assert_eq!(path, dir.join("case.2026.masstin"));
        let all = read_all(&tl).unwrap();
        assert_eq!(all["masstin_case"], 1);
        assert_eq!(all["timelines"], serde_json::json!([tl.clone()]));
        // a second key, and what someone else keeps there, stay
        let mut all = all;
        all.insert("notes".into(), serde_json::json!([{"text": "start here"}]));
        std::fs::write(&path, serde_json::to_string(&Value::Object(all)).unwrap()).unwrap();
        set(&tl, "ingests", serde_json::json!([{"action": "parse"}])).unwrap();
        set(&tl, "hunt", serde_json::json!({"alpha": 0.01})).unwrap();
        let all = read_all(&tl).unwrap();
        assert_eq!((all["hunt"]["alpha"].as_f64(), all["ingests"][0]["action"].as_str(), all["notes"][0]["text"].as_str()), (Some(0.01), Some("parse"), Some("start here")));
        // only this file was written
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        // something else under that name is not written over
        std::fs::write(&path, "not json").unwrap();
        assert!(set(&tl, "hunt", Value::Null).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
        assert!(read_all(&tl).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("masstin_onefile_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    fn json(path: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn the_names_of_the_two_files() {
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
        assert_eq!(a("/ev/WS01.masstin.csv"), "WS01.masstin.agentc00pr", "agentc00pr's file keeps the whole name");
        assert_eq!(a("/ev/WS01.csv"), "WS01.agentc00pr");
        assert!(is_agent_file(Path::new("/ev/WS01.AgentC00pr")) && !is_agent_file(Path::new("/ev/WS01.masstin")));
    }

    #[test]
    fn with_the_file_of_agentc00pr_everything_goes_under_masstins_key() {
        let dir = folder("agent");
        let tl = dir.join("WS01.masstin.csv").to_string_lossy().to_string();
        std::fs::write(&tl, "x\n").unwrap();
        let agent = dir.join("WS01.masstin.agentc00pr");
        std::fs::write(&agent, r#"{"agentc00pr_file": 1, "agentc00pr": {"case": "/cases/one"}, "caarea": {"views": [1, 2]}, "later": true}"#).unwrap();
        assert_eq!(home_of(&tl), agent);
        assert!(read_all(&tl).is_none(), "masstin has no key yet");
        // the three writers of the command line: the ingest, the hunt, the host map
        assert_eq!(set(&tl, "ingests", serde_json::json!([{"action": "parse"}])).unwrap(), agent);
        set(&tl, "hunt", serde_json::json!({"masstin_hunt": 1, "alpha": 0.05})).unwrap();
        set(&tl, "hosts", serde_json::json!([{"address": "10.0.0.5", "host": "SRV01"}])).unwrap();
        assert_eq!(names(&dir), ["WS01.masstin.agentc00pr", "WS01.masstin.csv"], "no .masstin was made, and no temp file is left");
        let whole = json(&agent);
        assert_eq!(whole["agentc00pr_file"], 1);
        assert_eq!(whole["agentc00pr"]["case"], "/cases/one");
        assert_eq!(whole["caarea"], serde_json::json!({"views": [1, 2]}), "another tool's key is as it was");
        assert_eq!(whole["later"], true, "a key nobody knows is as it was");
        let mine = &whole["masstin"];
        assert_eq!((mine["masstin_case"].as_u64(), mine["hunt"]["alpha"].as_f64(), mine["ingests"][0]["action"].as_str(), mine["hosts"][0]["host"].as_str()), (Some(1), Some(0.05), Some("parse"), Some("SRV01")));
        assert_eq!(mine["timelines"], serde_json::json!([tl.clone()]));
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.05));
        // the object under the key is the one the own file would hold
        let dir2 = folder("agent_twin");
        let tl2 = dir2.join("WS01.masstin.csv").to_string_lossy().to_string();
        set(&tl2, "ingests", serde_json::json!([{"action": "parse"}])).unwrap();
        set(&tl2, "hunt", serde_json::json!({"masstin_hunt": 1, "alpha": 0.05})).unwrap();
        set(&tl2, "hosts", serde_json::json!([{"address": "10.0.0.5", "host": "SRV01"}])).unwrap();
        let (mut own, mut key) = (json(&dir2.join("WS01.masstin")), mine.clone());
        own["timelines"] = Value::Null;
        key["timelines"] = Value::Null;
        assert_eq!(own, key);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn the_own_file_is_taken_into_the_file_of_agentc00pr_once() {
        let dir = folder("adopt");
        let tl = dir.join("WS01.csv").to_string_lossy().to_string();
        set(&tl, "hunt", serde_json::json!({"alpha": 0.01})).unwrap();
        let own = dir.join("WS01.masstin");
        let before = json(&own);
        // agentc00pr makes its file afterwards
        let agent = dir.join("WS01.agentc00pr");
        std::fs::write(&agent, r#"{"agentc00pr_file": 1, "agentc00pr": {}}"#).unwrap();
        // reading does not move anything
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.01));
        assert!(own.is_file());
        // the next writing (or the window opening) does
        assert_eq!(settle(&tl).unwrap(), agent);
        assert!(!own.exists(), "the own file is removed once its content is under the key");
        assert_eq!(json(&agent)["masstin"], before);
        assert_eq!(names(&dir), ["WS01.agentc00pr"]);
        // a key already there is not replaced by an own file that turns up later
        std::fs::write(&own, r#"{"masstin_case": 1, "hunt": {"alpha": 0.5}}"#).unwrap();
        assert_eq!(settle(&tl).unwrap(), agent);
        assert!(own.is_file(), "left alone: the key is the one in use");
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.01));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_case_on_several_timelines_is_not_taken_into_the_file_of_agentc00pr() {
        let dir = folder("adopt_case");
        let tl = dir.join("WS01.csv").to_string_lossy().to_string();
        let own = dir.join("WS01.masstin");
        std::fs::write(&own, r#"{"masstin_case": 1, "timelines": ["/ev/WS01.csv", "/ev/SRV01.csv"], "notes": []}"#).unwrap();
        std::fs::write(dir.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1}"#).unwrap();
        assert_eq!(settle(&tl).unwrap(), dir.join("WS01.agentc00pr"));
        assert!(own.is_file(), "the analyst's case stays theirs");
        assert!(read_all(&tl).is_none());
        // and an own file that does not read stays too
        std::fs::write(&own, "not json").unwrap();
        assert!(settle(&tl).is_ok());
        assert_eq!(std::fs::read_to_string(&own).unwrap(), "not json");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_doubled_name_is_read_and_put_right_on_the_next_writing() {
        let dir = folder("doubled");
        let tl = dir.join("WS01.masstin.csv").to_string_lossy().to_string();
        let doubled = dir.join("WS01.masstin.masstin");
        std::fs::write(&doubled, r#"{"masstin_case": 1, "hunt": {"alpha": 0.02}, "theirs": [1]}"#).unwrap();
        // read where it is
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.02));
        assert!(doubled.is_file());
        assert!(describe(&tl)[0].contains("an older place"), "{:?}", describe(&tl));
        // written: under the right name, with everything it had
        let home = set(&tl, "ingests", serde_json::json!([{"action": "parse"}])).unwrap();
        assert_eq!(home, dir.join("WS01.masstin"));
        assert_eq!(names(&dir), ["WS01.masstin"]);
        let now = json(&home);
        assert_eq!((now["hunt"]["alpha"].as_f64(), now["theirs"][0].as_u64(), now["ingests"][0]["action"].as_str()), (Some(0.02), Some(1), Some("parse")));
        // with both there, the right name is the one in use and the doubled one is left
        std::fs::write(&doubled, r#"{"hunt": {"alpha": 0.9}}"#).unwrap();
        assert_eq!(settle(&tl).unwrap(), home);
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.02));
        assert!(doubled.is_file());
        // and with the file of agentc00pr, a doubled one goes under the key
        let dir = folder("doubled_agent");
        let tl = dir.join("WS01.masstin.csv").to_string_lossy().to_string();
        std::fs::write(dir.join("WS01.masstin.masstin"), r#"{"masstin_case": 1, "hunt": {"alpha": 0.02}}"#).unwrap();
        std::fs::write(dir.join("WS01.masstin.agentc00pr"), r#"{"agentc00pr_file": 1}"#).unwrap();
        settle(&tl).unwrap();
        assert_eq!(names(&dir), ["WS01.masstin.agentc00pr"]);
        assert_eq!(get(&tl, "hunt").unwrap()["alpha"].as_f64(), Some(0.02));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_does_not_read_is_left_alone() {
        for (name, body) in [("WS01.masstin", "{\"hunt\": "), ("WS01.masstin", "[1, 2]"), ("WS01.agentc00pr", "{\"masstin\": {\"hunt\""), ("WS01.agentc00pr", "{\"masstin\": 7}")] {
            let dir = folder("corrupt");
            let tl = dir.join("WS01.csv").to_string_lossy().to_string();
            let file = dir.join(name);
            std::fs::write(&file, body).unwrap();
            let e = set(&tl, "hunt", serde_json::json!({"alpha": 0.05})).unwrap_err().to_string();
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
    }

    #[test]
    fn two_writers_one_after_the_other_keep_each_others_keys() {
        for agent in [false, true] {
            let dir = folder("two");
            let tl = dir.join("WS01.csv").to_string_lossy().to_string();
            if agent {
                std::fs::write(dir.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1}"#).unwrap();
            }
            let home = home_of(&tl);
            // the parser, then the window (its own keys), then the hunt, then the window again
            set(&tl, "ingests", serde_json::json!([{"action": "parse"}])).unwrap();
            update_object(&home, &|m| {
                m.insert("views".into(), serde_json::json!({"views": [{"name": "mine"}]}));
                m.insert("notes".into(), serde_json::json!([{"text": "start here"}]));
            })
            .unwrap();
            set(&tl, "hunt", serde_json::json!({"alpha": 0.05})).unwrap();
            update_object(&home, &|m| {
                m.insert("views".into(), serde_json::json!({"views": []}));
            })
            .unwrap();
            let all = read_all(&tl).unwrap();
            assert_eq!(all["ingests"][0]["action"], "parse");
            assert_eq!(all["hunt"]["alpha"].as_f64(), Some(0.05));
            assert_eq!(all["notes"][0]["text"], "start here");
            assert_eq!(all["views"]["views"], serde_json::json!([]));
            assert_eq!(names(&dir).len(), 1, "{:?}", names(&dir));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_file_written_by_someone_else_meanwhile_is_merged_again() {
        let dir = folder("race");
        let agent = dir.join("WS01.agentc00pr");
        std::fs::write(&agent, r#"{"agentc00pr_file": 1}"#).unwrap();
        // the other tool writes its key between masstin's reading and its writing
        let n = std::cell::Cell::new(0);
        update_object(&agent, &|m| {
            n.set(n.get() + 1);
            if n.get() == 1 {
                std::fs::write(&agent, r#"{"agentc00pr_file": 1, "caarea": {"procs": 3}}"#).unwrap();
            }
            m.insert("hunt".into(), serde_json::json!({"alpha": 0.05}));
        })
        .unwrap();
        assert_eq!(n.get(), 2, "the change was made again on what was there");
        let whole = json(&agent);
        assert_eq!(whole["caarea"]["procs"], 3, "the other tool's key, written meanwhile, is kept");
        assert_eq!(whole["masstin"]["hunt"]["alpha"].as_f64(), Some(0.05));
        assert_eq!(names(&dir), ["WS01.agentc00pr"]);
        // a file that never stops changing: given up, with its code, and no temp left
        let k = std::cell::Cell::new(0);
        let e = update_object(&agent, &|m| {
            k.set(k.get() + 1);
            std::fs::write(&agent, format!("{{\"agentc00pr_file\": 1, \"n\": {}}}", k.get())).unwrap();
            m.insert("hunt".into(), Value::Null);
        })
        .unwrap_err();
        assert!(e.to_string().starts_with("[E-VIEW-STATE-BUSY] "), "{e}");
        assert_eq!(names(&dir), ["WS01.agentc00pr"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_is_written_when_nothing_changes() {
        let dir = folder("same");
        let tl = dir.join("WS01.csv").to_string_lossy().to_string();
        let home = set(&tl, "hunt", serde_json::json!({"alpha": 0.05})).unwrap();
        let stamp = std::fs::metadata(&home).unwrap().modified().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        set(&tl, "hunt", serde_json::json!({"alpha": 0.05})).unwrap();
        assert_eq!(std::fs::metadata(&home).unwrap().modified().unwrap(), stamp);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_written_says_so_and_leaves_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder("readonly");
        let tl = dir.join("WS01.csv").to_string_lossy().to_string();
        std::fs::write(&tl, "x\n").unwrap();
        let home = set(&tl, "hunt", serde_json::json!({"alpha": 0.05})).unwrap();
        let before = std::fs::read_to_string(&home).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let r = set(&tl, "hunt", serde_json::json!({"alpha": 0.9}));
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
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn where_it_is_kept_and_a_part_of_it() {
        let dir = folder("describe");
        let tl = dir.join("WS01.csv").to_string_lossy().to_string();
        let said = describe(&tl);
        assert!(said[0].starts_with("Kept in: ") && said[0].ends_with("WS01.masstin"), "{:?}", said);
        assert!(said[1].starts_with("Nothing is kept yet"), "{:?}", said);
        assert!(part(&tl, "hunt").unwrap_err().to_string().starts_with("[E-VIEW-STATE-PART] "));
        set(&tl, "hunt", serde_json::json!({"alpha": 0.05})).unwrap();
        set(&tl, "ingests", serde_json::json!([{"action": "parse"}])).unwrap();
        let said = describe(&tl).join("\n");
        for want in ["hunt", "ingests", "1 run(s) of the parsers", "timelines", "masstin_case"] {
            assert!(said.contains(want), "{want}: {said}");
        }
        assert_eq!(serde_json::from_str::<Value>(&part(&tl, "hunt").unwrap()).unwrap(), serde_json::json!({"alpha": 0.05}));
        assert_eq!(serde_json::from_str::<Value>(&part(&tl, "all").unwrap()).unwrap()["ingests"][0]["action"], "parse");
        let e = part(&tl, "story").unwrap_err().to_string();
        assert!(e.starts_with("[E-VIEW-STATE-PART] ") && e.contains("hunt") && e.contains("ingests"), "{e}");
        // under agentc00pr's key it says so
        std::fs::write(dir.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1}"#).unwrap();
        settle(&tl).unwrap();
        let said = describe(&tl);
        assert!(said[0].contains("WS01.agentc00pr") && said[0].contains("\"masstin\" key"), "{:?}", said);
        assert_eq!(serde_json::from_str::<Value>(&part(&tl, "hunt").unwrap()).unwrap(), serde_json::json!({"alpha": 0.05}));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

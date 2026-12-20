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
//! removed (`of_timeline`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::notes::{Note, Notes};
use super::present::Story;
use super::views::ViewsFile;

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
            Ok(Some(m)) => serde_json::from_value(serde_json::Value::Object(m)).map_err(|e| format!("{} is not a masstin case: {}", path.display(), e)),
            Ok(None) => Err(format!("cannot read the case {}: it is not there", path.display())),
            Err(e) if e.to_string().contains(crate::timeline_file::E_CORRUPT) => Err(format!("{} is not a masstin case: {}", path.display(), e)),
            Err(e) => Err(format!("cannot read the case {}: {}", path.display(), e)),
        }
    }

    /// Write the case into the file at `path`. Only the keys of the case are
    /// changed (`masstin_case`, `timelines`, `views`, `story`, `notes`):
    /// every other key the file has stays as it is on disk now, what the
    /// parsers and the hunt wrote and what this version does not know alike.
    /// Nothing is written when the file already says the same.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let mine = self.keys()?;
        crate::timeline_file::update_object(path, &|disk| {
            for (k, v) in &mine {
                disk.insert(k.clone(), v.clone());
            }
        })
    }

    /// The keys of the case, as they are written.
    fn keys(&self) -> std::io::Result<serde_json::Map<String, serde_json::Value>> {
        let mut c = self.clone();
        c.masstin_case = 1;
        match serde_json::to_value(&c).map_err(std::io::Error::other)? {
            serde_json::Value::Object(mine) => Ok(mine),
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
            for (k, v) in &mine {
                disk.insert(k.clone(), v.clone());
            }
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
            for (k, v) in &mine {
                disk.insert(k.clone(), v.clone());
            }
            if let Some(t) = &timeline {
                crate::timeline_file::named_for(t, disk, was_empty);
            }
        });
        Ok(())
    }

    /// The case at the place of a timeline.
    pub fn load_at(home: &crate::timeline_file::Home) -> Result<CaseFile, String> {
        match crate::timeline_file::read_at(home) {
            Ok(Some(m)) => serde_json::from_value(serde_json::Value::Object(m)).map_err(|e| format!("{} is not a masstin case: {}", home, e)),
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
    /// Some: the file is there and does not read as a case, so nothing is
    /// written to it (the text says why)
    pub frozen: Option<String>,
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
    let mut case = match &raw {
        None => CaseFile::default(),
        Some(m) => serde_json::from_value::<CaseFile>(serde_json::Value::Object(m.clone())).unwrap_or_else(|e| {
            frozen = Some(format!("[{}] {} holds something that is not what the window keeps there ({}): it is left as it is and nothing is written to it", tf::E_CORRUPT, home, e));
            CaseFile::default()
        }),
    };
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
        let text = match std::fs::read_to_string(&side) {
            Ok(t) => t,
            Err(e) => {
                said.push(format!("[{}] {} cannot be read ({}): it is left where it is and not used", tf::E_ADOPT, side.display(), e));
                continue;
            }
        };
        let read = text.trim().is_empty()
            || match key {
                "views" => serde_json::from_str::<ViewsFile>(&text).map(|v| case.views = v).is_ok(),
                "story" => serde_json::from_str::<Story>(&text).map(|v| case.story = v).is_ok(),
                _ => serde_json::from_str::<Notes>(&text).map(|v| case.notes = v.notes).is_ok(),
            };
        if read {
            taken.push((key, side));
        } else {
            said.push(format!("[{}] {} does not read as the {} masstin kept there: it is left where it is and not used", tf::E_ADOPT, side.display(), key));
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

    #[test]
    fn a_file_whose_keys_are_not_the_windows_is_not_written_over() {
        let (dir, csv) = folder("shape");
        let path = dir.join("WS01.masstin");
        std::fs::write(&path, r#"{"views": [1, 2, 3]}"#).unwrap();
        let own = of_timeline(&[csv]).unwrap();
        assert!(own.frozen.as_ref().is_some_and(|w| w.starts_with("[E-VIEW-STATE-CORRUPT] ")), "{:?}", own.frozen);
        assert_eq!(own.said.len(), 1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), r#"{"views": [1, 2, 3]}"#);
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

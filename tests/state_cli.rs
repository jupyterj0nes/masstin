//! `masstin -a state` from a console, and the one file of an agentc00pr case written by
//! several processes at once.

use std::path::{Path, PathBuf};

fn folder(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("masstin_state_cli_{}_{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
    v.sort();
    v
}

fn masstin(args: &[&str]) -> (bool, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_masstin")).args(args).env_remove("AGENTC00PR_CASE").output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
}

fn json(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// A timeline of two rows in the nineteen columns.
fn timeline(path: &Path) {
    let header = "time_created,dst_computer,event_type,event_id,logon_type,target_user_name,target_domain_name,src_computer,src_ip,subject_user_name,subject_domain_name,logon_id,detail,log_filename,hunt,hunt_score,hunt_why,verdict,notes";
    let rows = ["2026-01-01T10:00:00Z,SRV01,SUCCESSFUL_LOGON,4624,3,alice,CORP,WS01,10.0.0.5,,,0x1,,Security.evtx,,,,,", "2026-01-01T11:00:00Z,SRV02,SUCCESSFUL_LOGON,4624,3,bob,CORP,WS01,10.0.0.5,,,0x2,,Security.evtx,,,,,"];
    std::fs::write(path, format!("{}\n{}\n", header, rows.join("\n"))).unwrap();
}

#[test]
fn state_says_which_of_the_two_places_and_why() {
    // outside a case
    let d = folder("where");
    let csv = d.join("WS01.masstin.csv");
    timeline(&csv);
    let (ok, out, err) = masstin(&["-a", "state", "-f", csv.to_str().unwrap()]);
    assert!(ok, "{out}{err}");
    assert!(out.contains("Kept in: ") && out.contains("WS01.masstin (the timeline is in no agentc00pr case: no folder above it holds a case.json"), "{out}");
    assert!(out.contains("Nothing is kept yet"), "{out}");
    assert_eq!(names(&d), ["WS01.masstin.csv"], "saying where writes nothing");

    // inside a case: found walking up from processed/<host>/<tool>/
    let case = folder("where_case");
    std::fs::write(case.join("case.json"), "{}").unwrap();
    let host = case.join("processed").join("WS01").join("masstin");
    std::fs::create_dir_all(&host).unwrap();
    let csv = host.join("WS01.csv");
    timeline(&csv);
    // (a per-timeline file an older version left, with masstin's key)
    std::fs::write(host.join("WS01.agentc00pr"), r#"{"agentc00pr_file": 1, "masstin": {"masstin_case": 1, "hunt": {"masstin_hunt": 1, "alpha": 0.05}}}"#).unwrap();
    let (ok, out, err) = masstin(&["-a", "state", "-f", csv.to_str().unwrap()]);
    assert!(ok, "{out}{err}");
    assert!(out.contains("case.agentc00pr under timelines[\"processed/WS01/masstin/WS01.csv\"].masstin (the timeline is inside the agentc00pr case"), "{out}");
    assert!(out.contains("that folder holds a case.json"), "{out}");
    assert!(out.contains("Read from: ") && out.contains("WS01.agentc00pr"), "{out}");
    assert!(out.contains("what the hunt was run with") && out.contains("Size: "), "{out}");
    assert_eq!(names(&case), ["case.json", "processed"], "saying where writes nothing: no case.agentc00pr yet");
    assert_eq!(names(&host), ["WS01.agentc00pr", "WS01.csv"]);
    // a part comes out, from where it is
    let part = d.join("hunt.json");
    let (ok, out, err) = masstin(&["-a", "state", "-f", csv.to_str().unwrap(), "--part", "hunt", "-o", part.to_str().unwrap()]);
    assert!(ok, "{out}{err}");
    assert_eq!(json(&part)["alpha"].as_f64(), Some(0.05));
    let (ok, out, err) = masstin(&["-a", "state", "-f", csv.to_str().unwrap(), "--part", "story"]);
    assert!(!ok && format!("{out}{err}").contains("E-VIEW-STATE-PART"), "{out}{err}");
    // the --help of the action explains the two places
    let (_, out, _) = masstin(&["--help"]);
    for want in ["case.agentc00pr", "case.json", "BASE.masstin", "E-VIEW-STATE-NOLOCK"] {
        assert!(out.contains(want), "--help does not say {want}");
    }
    assert!(!out.contains("state-add"), "the option of the tests is not in the help");
    for dir in [d, case] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Six processes at once on the file of one case, two timelines and two tools, three hundred
/// writings each: every writing is a run of the whole routine (lock, read, change, write
/// beside, rename), and each adds one to a number: a writing lost would leave the sum short.
#[test]
fn several_processes_writing_the_file_of_a_case_at_once_lose_no_writing() {
    const PROCESSES: u64 = 6;
    const TIMES: u64 = 300;
    let d = folder("lossless");
    std::fs::write(d.join("case.json"), "{}").unwrap();
    let host = d.join("processed").join("WS01").join("masstin");
    std::fs::create_dir_all(&host).unwrap();
    let timelines = [host.join("WS01.csv"), host.join("SRV01.csv")];
    // something of somebody else's in the file, to be found as it was
    std::fs::write(d.join("case.agentc00pr"), r#"{"agentc00pr_file": 2, "unknown": {"deep": [1, {"x": 2}]}, "timelines": {"other.csv": {"faramir": {"k": [1]}}}}"#).unwrap();
    let exe = env!("CARGO_BIN_EXE_masstin");
    let children: Vec<std::process::Child> = (0..PROCESSES)
        .map(|i| {
            // three processes a timeline; two of the three as masstin, one as another tool,
            // all of them on the same number of their tool
            let tool = if i % 3 == 2 { "caarea" } else { "masstin" };
            let timeline = &timelines[(i % 2) as usize];
            std::process::Command::new(exe).args(["-a", "state", "-f", timeline.to_str().unwrap(), "--state-add", &format!("{}:n:{}", tool, TIMES)]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap()
        })
        .collect();
    for child in children {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(String::from_utf8_lossy(&out.stdout).contains(&format!("{} writings made", TIMES)), "{}", String::from_utf8_lossy(&out.stdout));
    }
    let v = json(&d.join("case.agentc00pr"));
    let mut sum = 0;
    for (slot, timeline) in [("processed/WS01/masstin/WS01.csv", 0u64), ("processed/WS01/masstin/SRV01.csv", 1)] {
        for tool in ["masstin", "caarea"] {
            let writers = (0..PROCESSES).filter(|i| i % 2 == timeline && (i % 3 == 2) == (tool == "caarea")).count() as u64;
            assert_eq!(v["timelines"][slot][tool]["n"].as_u64().unwrap_or(0), writers * TIMES, "{slot} {tool}: {v}");
            sum += writers * TIMES;
        }
    }
    assert_eq!(sum, PROCESSES * TIMES, "every process counted");
    assert_eq!(v["rev"], PROCESSES * TIMES, "and the file counted every writing");
    assert_eq!(v["unknown"], serde_json::json!({"deep": [1, {"x": 2}]}));
    assert_eq!(v["timelines"]["other.csv"], serde_json::json!({"faramir": {"k": [1]}}));
    assert_eq!(names(&d), ["case.agentc00pr", "case.json", "processed"], "no lock file and no temporary file is left");
    assert_eq!(names(&host), Vec::<String>::new(), "and nothing next to the timelines");

    // outside a case the same routine writes masstin's own file: four processes, one number
    let plain = folder("lossless_own");
    let timeline = plain.join("WS01.csv");
    let children: Vec<std::process::Child> = (0..4).map(|_| std::process::Command::new(exe).args(["-a", "state", "-f", timeline.to_str().unwrap(), "--state-add", &format!("masstin:n:{}", TIMES)]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap()).collect();
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    assert_eq!(json(&plain.join("WS01.masstin"))["n"], 4 * TIMES);
    assert_eq!(names(&plain), ["WS01.masstin"]);
    for dir in [d, plain] {
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ---------------------------------------------------------------- `-a state --adopt`

/// The command with its exit code.
fn run(args: &[&str]) -> (i32, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_masstin")).args(args).env_remove("AGENTC00PR_CASE").output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
}

/// `-a state -f CSV --adopt FILES… --json`: the exit code and the object it prints.
fn adopt(csv: &Path, files: &[&Path]) -> (i32, serde_json::Value) {
    let mut args = vec!["-a", "state", "-f", csv.to_str().unwrap(), "--json", "--adopt"];
    args.extend(files.iter().map(|f| f.to_str().unwrap()));
    let (code, out, err) = run(&args);
    let v = serde_json::from_str(&out).unwrap_or_else(|e| panic!("the standard output is not one JSON object ({e}):\n{out}\n{err}"));
    (code, v)
}

/// The object of one file given, by the end of its path.
fn of<'a>(report: &'a serde_json::Value, end: &str) -> &'a serde_json::Value {
    report["files"].as_array().unwrap().iter().find(|f| f["path"].as_str().unwrap().ends_with(end)).unwrap_or_else(|| panic!("no file ending in {end} in {report}"))
}

/// Every file of a folder with its bytes: to say that nothing changed.
fn bytes_of(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.path().is_file()).map(|e| (e.file_name().to_string_lossy().to_string(), std::fs::read(e.path()).unwrap())).collect();
    v.sort();
    v
}

fn views() -> serde_json::Value {
    let style = serde_json::json!({"color_by": "Result", "caption": "User", "shapes_by_role": false, "node_scale": 1.0, "edge_scale": 0.8, "font_scale": 1.0, "rules": [], "node_style": "Realistic"});
    serde_json::json!({"views": [{"name": "lateral from SRV01", "filter": {"view": "Around", "around": "SRV01", "user": "alice"}, "style": style, "places": [["SRV01", 10.5, -4.0]]}], "last_style": style, "merges": [["10.0.0.5", "SRV01"]], "subnets": [["10.0.0.0/24", "servers"]]})
}

fn story() -> serde_json::Value {
    serde_json::json!({"title": "the intrusion", "timing": "Compressed", "steps": {"WS01.csv:2": {"caption": "first logon of bob", "emphasis": true}}})
}

fn notes() -> serde_json::Value {
    serde_json::json!({"notes": [{"when": "2026-11-03 10:00:00", "target": {"Host": "SRV01"}, "text": "pivot box"}, {"when": "2026-11-03 10:05:00", "target": "Free", "text": "start with bob"}]})
}

const REPORT: &str = "# graph-hunt report\n\nBaseline: every event before 2026-11-03 00:00:00 (UTC).\n";

/// A folder `results` with the timeline `WS01.csv` and everything older builds and other
/// tools left next to it.
fn origin(d: &Path) -> PathBuf {
    let r = d.join("results");
    std::fs::create_dir_all(&r).unwrap();
    timeline(&r.join("WS01.csv"));
    std::fs::write(r.join("WS01.views.json"), serde_json::to_string_pretty(&views()).unwrap()).unwrap();
    std::fs::write(r.join("WS01.story.json"), serde_json::to_string_pretty(&story()).unwrap()).unwrap();
    std::fs::write(r.join("WS01.notes.json"), serde_json::to_string_pretty(&notes()).unwrap()).unwrap();
    std::fs::write(r.join("WS01.hunt.md"), REPORT).unwrap();
    std::fs::write(r.join("WS01.procs.csv"), "row,parent_row,parent_state,ppid,exit,session\n0,,unknown,0,,0x1a\n").unwrap();
    std::fs::write(r.join("WS01.hunt.csv"), "rank,significant,p_value\n").unwrap();
    r
}

const SIDES: [&str; 6] = ["WS01.views.json", "WS01.story.json", "WS01.notes.json", "WS01.hunt.md", "WS01.procs.csv", "WS01.hunt.csv"];

/// A case of agentc00pr with the copy of the timeline where an import puts it:
/// `(case, the copy, its key in case.agentc00pr)`.
fn case_with_copy(d: &Path) -> (PathBuf, PathBuf, &'static str) {
    let case = d.join("case");
    let host = case.join("processed").join("WS01").join("masstin");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(case.join("case.json"), "{}").unwrap();
    let copy = host.join("WS01.masstin.csv");
    timeline(&copy);
    (case, copy, "processed/WS01/masstin/WS01.masstin.csv")
}

#[test]
fn adopt_takes_every_kind_into_the_file_of_the_case_and_leaves_the_files_given_as_they_were() {
    let d = folder("adopt_case");
    let r = origin(&d);
    let (case, copy, slot) = case_with_copy(&d);
    // what agentc00pr and another tool already keep in the file of the case
    std::fs::write(case.join("case.agentc00pr"), format!(r#"{{"agentc00pr_file": 2, "rev": 7, "agentc00pr": {{"opened": 3}}, "timelines": {{"{slot}": {{"caarea": {{"window": {{"view": "tree"}}}}}}, "other.csv": {{"masstin": {{"notes": [1]}}}}}}}}"#)).unwrap();
    let before = bytes_of(&r);
    let files: Vec<PathBuf> = SIDES.iter().map(|n| r.join(n)).collect();
    let files: Vec<&Path> = files.iter().map(|p| p.as_path()).collect();
    let (code, report) = adopt(&copy, &files);
    assert_eq!(code, 0, "{report}");
    // (masstin resolves the path given with -f, links and all, as every action does: the
    // timeline and the file it is kept in are named by their resolved paths)
    let (case, copy) = (std::fs::canonicalize(&case).unwrap(), std::fs::canonicalize(&copy).unwrap());
    // the shape a program reads
    assert_eq!(report["masstin_adopt"], 1);
    assert_eq!(report["timeline"], copy.to_str().unwrap());
    assert_eq!(report["kept_in"], case.join("case.agentc00pr").to_str().unwrap());
    assert_eq!(report["files"][0]["path"], files[0].to_str().unwrap(), "a file given is named as it was given");
    assert_eq!(report["slot"], slot);
    assert_eq!((report["changed"].clone(), report["rev"].clone(), report["error"].clone()), (serde_json::json!(true), serde_json::json!(8), serde_json::Value::Null));
    let got: Vec<(String, String, String, serde_json::Value, serde_json::Value)> = report["files"].as_array().unwrap().iter().map(|f| (Path::new(f["path"].as_str().unwrap()).file_name().unwrap().to_string_lossy().to_string(), f["kind"].as_str().unwrap().to_string(), f["outcome"].as_str().unwrap().to_string(), f["code"].clone(), f["key"].clone())).collect();
    let s = |v: &str| serde_json::json!(v);
    let null = serde_json::Value::Null;
    assert_eq!(
        got,
        vec![
            ("WS01.views.json".into(), "views".into(), "taken".into(), null.clone(), s("views")),
            ("WS01.story.json".into(), "story".into(), "taken".into(), null.clone(), s("story")),
            ("WS01.notes.json".into(), "notes".into(), "taken".into(), null.clone(), s("notes")),
            ("WS01.hunt.md".into(), "hunt_report".into(), "document".into(), s("E-VIEW-STATE-ADOPT-DOCUMENT"), null.clone()),
            ("WS01.procs.csv".into(), "other".into(), "not_mine".into(), s("E-VIEW-STATE-ADOPT-NOT-MINE"), null.clone()),
            ("WS01.hunt.csv".into(), "other".into(), "not_mine".into(), s("E-VIEW-STATE-ADOPT-NOT-MINE"), null.clone()),
        ],
        "in the order given"
    );
    for f in report["files"].as_array().unwrap() {
        let keys: Vec<&str> = f.as_object().unwrap().keys().map(|k| k.as_str()).collect();
        for want in ["path", "kind", "outcome", "code", "key", "keys_taken", "keys_kept", "unread", "detail"] {
            assert!(keys.contains(&want), "{want} is not in {f}");
        }
        assert!(!f["detail"].as_str().unwrap().is_empty());
    }
    assert_eq!(of(&report, "WS01.views.json")["keys_taken"], serde_json::json!(["views"]));
    assert!(of(&report, "WS01.views.json")["detail"].as_str().unwrap().contains("read into") && of(&report, "WS01.views.json")["detail"].as_str().unwrap().contains("as `views`"));
    // where masstin keeps things for the copy: its object in the file of the case
    let whole = json(&case.join("case.agentc00pr"));
    let m = &whole["timelines"][slot]["masstin"];
    assert_eq!(m["views"], views(), "as the file has it");
    assert_eq!(m["story"], story());
    assert_eq!(m["notes"], notes()["notes"], "the list, not the object that held it");
    assert_eq!((m["masstin_case"].clone(), m["timeline"].clone()), (serde_json::json!(1), s("WS01.masstin.csv")), "the object names the copy, as one masstin makes");
    assert_eq!(m["timelines"], serde_json::json!([copy.to_str().unwrap()]));
    assert_eq!(m.as_object().unwrap().len(), 6, "{m}");
    // nobody else's part was touched
    assert_eq!(whole["timelines"][slot]["caarea"], serde_json::json!({"window": {"view": "tree"}}));
    assert_eq!(whole["timelines"]["other.csv"], serde_json::json!({"masstin": {"notes": [1]}}));
    assert_eq!((whole["agentc00pr"].clone(), whole["agentc00pr_file"].clone(), whole["rev"].clone()), (serde_json::json!({"opened": 3}), serde_json::json!(2), serde_json::json!(8)), "one writing for the three files");
    // nothing next to the copy, nothing left in the case folder, the files given untouched
    assert_eq!(names(copy.parent().unwrap()), ["WS01.masstin.csv"]);
    assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"]);
    assert_eq!(bytes_of(&r), before, "the files given are the same bytes");

    // a second run changes nothing: the same bytes, the same rev
    let after_first = std::fs::read(case.join("case.agentc00pr")).unwrap();
    let (code, report) = adopt(&copy, &files);
    assert_eq!(code, 0);
    assert_eq!((report["changed"].clone(), report["rev"].clone()), (serde_json::json!(false), serde_json::json!(8)));
    for name in ["WS01.views.json", "WS01.story.json", "WS01.notes.json"] {
        let f = of(&report, name);
        assert_eq!((f["outcome"].clone(), f["code"].clone()), (s("kept_existing"), s("E-VIEW-STATE-ADOPT-KEPT")), "{f}");
        assert_eq!(f["keys_kept"].as_array().unwrap().len(), 1);
        assert!(f["detail"].as_str().unwrap().contains("the same as the file's") && f["detail"].as_str().unwrap().contains("never written over"), "{f}");
    }
    assert_eq!(std::fs::read(case.join("case.agentc00pr")).unwrap(), after_first);
    assert_eq!(bytes_of(&r), before);
    // the window of masstin then reads it: `-a state` names the keys
    let (code, out, _) = run(&["-a", "state", "-f", copy.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(out.contains("1 saved view(s), 1 merged host(s), 1 subnet(s)") && out.contains("title \"the intrusion\"") && out.contains("2 note(s)"), "{out}");
    assert!(!out.contains("E-VIEW-STATE-"), "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_outside_a_case_writes_the_own_file_and_says_it_to_a_person() {
    let d = folder("adopt_own");
    let r = origin(&d);
    // masstin's own file of the original came along too, with what the parsers and the hunt wrote
    std::fs::write(r.join("WS01.masstin"), r#"{"masstin_case": 1, "timeline": "WS01.csv", "timelines": ["/results/WS01.csv"], "hunt": {"masstin_hunt": 1, "alpha": 0.05}, "ingests": [{"action": "parse"}], "of_a_later_masstin": {"deep": [1]}}"#).unwrap();
    let before = bytes_of(&r);
    let other = d.join("elsewhere");
    std::fs::create_dir_all(&other).unwrap();
    let copy = other.join("SRV09.masstin.csv");
    timeline(&copy);
    let (other, copy) = (std::fs::canonicalize(&other).unwrap(), std::fs::canonicalize(&copy).unwrap());
    // without --json: lines for a person on the standard output
    let mut args = vec!["-a".to_string(), "state".into(), "-f".into(), copy.to_str().unwrap().to_string(), "--adopt".into(), r.join("WS01.masstin").to_str().unwrap().to_string()];
    args.extend(SIDES.iter().map(|n| r.join(n).to_str().unwrap().to_string()));
    let args: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    let (code, out, err) = run(&args);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.starts_with("Timeline: "), "{out}");
    assert!(out.contains(&format!("Kept in: {}", other.join("SRV09.masstin").display())), "{out}");
    assert!(out.contains("WS01.masstin: taken: read into") && out.contains("`hunt`") && out.contains("`ingests`") && out.contains("`of_a_later_masstin`"), "{out}");
    assert!(out.contains("WS01.notes.json: taken: read into"), "{out}");
    assert!(out.contains("WS01.hunt.md: document: ") && out.contains("[E-VIEW-STATE-ADOPT-DOCUMENT]"), "{out}");
    assert!(out.contains("WS01.procs.csv: not_mine: ") && out.contains("[E-VIEW-STATE-ADOPT-NOT-MINE]"), "{out}");
    assert!(out.contains("4 of 7 file(s) taken; the files given are as they were"), "{out}");
    // BASE.masstin of the copy, and nothing else next to it
    assert_eq!(names(&other), ["SRV09.masstin", "SRV09.masstin.csv"], "BASE.masstin, not a doubled name, no side file");
    let m = json(&other.join("SRV09.masstin"));
    assert_eq!((m["views"].clone(), m["story"].clone(), m["notes"].clone()), (views(), story(), notes()["notes"].clone()));
    assert_eq!((m["hunt"]["alpha"].as_f64(), m["ingests"][0]["action"].as_str(), m["of_a_later_masstin"].clone()), (Some(0.05), Some("parse"), serde_json::json!({"deep": [1]})), "the keys of masstin's own file, the one a later masstin wrote too");
    assert_eq!(m["timeline"], "SRV09.masstin.csv", "the names of the other timeline are not brought along");
    assert_eq!(m["timelines"], serde_json::json!([copy.to_str().unwrap()]));
    assert_eq!(bytes_of(&r), before, "the files given are the same bytes");
    assert!(!d.join("case.agentc00pr").exists() && !other.join("case.agentc00pr").exists(), "outside a case no file of a case is made");
    // a second run: nothing written (the same bytes), every file left for a reason
    let first = std::fs::read(other.join("SRV09.masstin")).unwrap();
    let (code, out, _) = run(&args);
    assert_eq!(code, 0);
    assert!(out.contains("Nothing taken of 7 file(s)") && out.matches("kept_existing").count() == 4, "{out}");
    assert_eq!(std::fs::read(other.join("SRV09.masstin")).unwrap(), first);
    assert_eq!(names(&other), ["SRV09.masstin", "SRV09.masstin.csv"]);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_leaves_alone_what_is_absent_empty_corrupt_or_not_what_its_name_says_and_still_takes_the_rest() {
    let s = |v: &str| serde_json::json!(v);
    // each kind in each state, alone: the outcome, the code, and nothing written
    let cases: Vec<(&str, Option<Vec<u8>>, &str, &str)> = vec![
        ("WS01.views.json", None, "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.story.json", None, "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.notes.json", None, "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.masstin", None, "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.agentc00pr", None, "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.hunt.md", None, "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.procs.csv", None, "not_mine", "E-VIEW-STATE-ADOPT-NOT-MINE"),
        ("WS01.views.json", Some(b"".to_vec()), "empty", "E-VIEW-STATE-ADOPT-EMPTY"),
        ("WS01.story.json", Some(b"  \n".to_vec()), "empty", "E-VIEW-STATE-ADOPT-EMPTY"),
        ("WS01.notes.json", Some("\u{feff}".as_bytes().to_vec()), "empty", "E-VIEW-STATE-ADOPT-EMPTY"),
        ("WS01.views.json", Some(br#"{"views": [], "last_style": null, "merges": [], "subnets": []}"#.to_vec()), "empty", "E-VIEW-STATE-ADOPT-EMPTY"),
        ("WS01.story.json", Some(b"{}".to_vec()), "empty", "E-VIEW-STATE-ADOPT-EMPTY"),
        ("WS01.notes.json", Some(br#"{"notes": []}"#.to_vec()), "empty", "E-VIEW-STATE-ADOPT-EMPTY"),
        ("WS01.hunt.md", Some(b"".to_vec()), "empty", "E-VIEW-STATE-ADOPT-EMPTY"),
        ("WS01.masstin", Some(br#"{"masstin_case": 1, "timeline": "WS01.csv", "timelines": ["/x/WS01.csv"]}"#.to_vec()), "empty", "E-VIEW-STATE-ADOPT-EMPTY"),
        ("WS01.views.json", Some(b"{\"views\": [".to_vec()), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.story.json", Some(vec![0xff, 0xfe, 0x00, 0x41]), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.notes.json", Some(b"[1, 2]".to_vec()), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.masstin", Some(b"{ cut short".to_vec()), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.agentc00pr", Some(br#"{"masstin": 7}"#.to_vec()), "unreadable", "E-VIEW-STATE-ADOPT"),
        // JSON, and not what the name says
        ("WS01.views.json", Some(story().to_string().into_bytes()), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.story.json", Some(notes().to_string().into_bytes()), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.notes.json", Some(views().to_string().into_bytes()), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.notes.json", Some(br#"{"notes": "pivot box"}"#.to_vec()), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.views.json", Some(br#"{"views": {"a": 1}}"#.to_vec()), "unreadable", "E-VIEW-STATE-ADOPT"),
        ("WS01.hunt.md", Some(b"# my own notes\n".to_vec()), "not_mine", "E-VIEW-STATE-ADOPT-NOT-MINE"),
        ("WS01.agentc00pr", Some(br#"{"agentc00pr_file": 1, "caarea": {"procs": 9}}"#.to_vec()), "not_mine", "E-VIEW-STATE-ADOPT-NOT-MINE"),
        ("case.agentc00pr", Some(br#"{"agentc00pr_file": 2, "timelines": {}}"#.to_vec()), "not_mine", "E-VIEW-STATE-ADOPT-NOT-MINE"),
        ("WS01.masstin", Some(br#"{"masstin_case": 1, "timelines": ["/x/a.csv", "/x/b.csv"], "notes": []}"#.to_vec()), "not_mine", "E-VIEW-STATE-ADOPT-NOT-MINE"),
        ("WS01.report.docx", Some(b"x".to_vec()), "not_mine", "E-VIEW-STATE-ADOPT-NOT-MINE"),
        ("WS01.views.json.bak", Some(views().to_string().into_bytes()), "not_mine", "E-VIEW-STATE-ADOPT-NOT-MINE"),
    ];
    for (k, (name, content, outcome, code)) in cases.iter().enumerate() {
        let d = folder(&format!("adopt_left_{k}"));
        let r = d.join("results");
        std::fs::create_dir_all(&r).unwrap();
        let (case, copy, _) = case_with_copy(&d);
        if let Some(bytes) = content {
            std::fs::write(r.join(name), bytes).unwrap();
        }
        let before = bytes_of(&r);
        let (exit, report) = adopt(&copy, &[&r.join(name)]);
        let f = &report["files"][0];
        assert_eq!((f["outcome"].clone(), f["code"].clone()), (s(outcome), s(code)), "{name} {content:?}: {f}");
        assert_eq!(exit, 0, "{name}: a file left for a reason said is not a failure");
        assert_eq!((report["changed"].clone(), report["error"].clone(), report["rev"].clone()), (serde_json::json!(false), serde_json::Value::Null, serde_json::Value::Null), "{name}");
        assert_eq!(names(&case), ["case.json", "processed"], "{name}: nothing to take, so no file is made");
        assert_eq!(names(copy.parent().unwrap()), ["WS01.masstin.csv"]);
        assert_eq!(bytes_of(&r), before, "{name}: left as it is");
        let _ = std::fs::remove_dir_all(&d);
    }
    // together: the ones that do not read are said, the others still go
    let d = folder("adopt_left_mixed");
    let r = origin(&d);
    std::fs::write(r.join("WS01.views.json"), "{\"views\": [").unwrap();
    std::fs::write(r.join("WS01.story.json"), "").unwrap();
    let before = bytes_of(&r);
    let (case, copy, slot) = case_with_copy(&d);
    let (exit, report) = adopt(&copy, &[&r.join("WS01.views.json"), &r.join("WS01.story.json"), &r.join("WS01.notes.json"), &r.join("missing.notes.json"), &r.join("WS01.hunt.md")]);
    assert_eq!(exit, 0);
    assert_eq!(report["files"].as_array().unwrap().iter().map(|f| f["outcome"].as_str().unwrap()).collect::<Vec<_>>(), ["unreadable", "empty", "taken", "unreadable", "document"]);
    assert!(of(&report, "WS01.views.json")["detail"].as_str().unwrap().contains("is not JSON"), "{report}");
    let m = json(&case.join("case.agentc00pr"))["timelines"][slot]["masstin"].clone();
    assert_eq!(m["notes"], notes()["notes"]);
    assert!(m.get("views").is_none() && m.get("story").is_none(), "{m}");
    assert_eq!(bytes_of(&r), before);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_never_writes_over_a_key_that_is_kept() {
    let s = |v: &str| serde_json::json!(v);
    let d = folder("adopt_kept");
    let r = origin(&d);
    let (case, copy, slot) = case_with_copy(&d);
    // masstin already keeps notes and a hunt for the copy (written in its window since)
    let file = case.join("case.agentc00pr");
    std::fs::write(&file, format!(r#"{{"agentc00pr_file": 2, "rev": 3, "timelines": {{"{slot}": {{"masstin": {{"masstin_case": 1, "timeline": "WS01.masstin.csv", "notes": [{{"when": "2026-11-04 08:00:00", "target": "Free", "text": "written in the case"}}], "hunt": {{"alpha": 0.01}}}}}}}}}}"#)).unwrap();
    std::fs::write(r.join("WS01.masstin"), r#"{"masstin_case": 1, "timeline": "WS01.csv", "hunt": {"alpha": 0.05}, "ingests": [{"action": "parse"}]}"#).unwrap();
    // two files for one key: the first given is the one taken
    std::fs::write(r.join("old.story.json"), r#"{"title": "an older story"}"#).unwrap();
    let (exit, report) = adopt(&copy, &[&r.join("WS01.masstin"), &r.join("WS01.notes.json"), &r.join("WS01.story.json"), &r.join("old.story.json"), &r.join("WS01.views.json")]);
    assert_eq!(exit, 0, "{report}");
    let own = of(&report, "WS01.masstin");
    assert_eq!((own["outcome"].clone(), own["key"].clone(), own["keys_taken"].clone(), own["keys_kept"].clone()), (s("taken"), serde_json::Value::Null, serde_json::json!(["ingests"]), serde_json::json!(["hunt"])), "a file of several keys: the ones that were not there are taken");
    let n = of(&report, "WS01.notes.json");
    assert_eq!((n["outcome"].clone(), n["code"].clone(), n["keys_kept"].clone()), (s("kept_existing"), s("E-VIEW-STATE-ADOPT-KEPT"), serde_json::json!(["notes"])));
    assert!(n["detail"].as_str().unwrap().contains("not the same as the file's"), "{n}");
    assert_eq!(of(&report, "WS01.story.json")["outcome"], "taken");
    assert_eq!(of(&report, "old.story.json")["outcome"], "kept_existing");
    assert_eq!(of(&report, "WS01.views.json")["outcome"], "taken");
    let whole = json(&file);
    let m = &whole["timelines"][slot]["masstin"];
    assert_eq!(m["notes"][0]["text"], "written in the case", "what was kept stays");
    assert_eq!(m["hunt"]["alpha"].as_f64(), Some(0.01));
    assert_eq!((m["ingests"][0]["action"].as_str(), m["story"]["title"].as_str(), m["views"].clone()), (Some("parse"), Some("the intrusion"), views()));
    assert_eq!(m["timeline"], "WS01.masstin.csv");
    assert!(m.get("timelines").is_none(), "the object was not new: nothing is added to name it");
    assert_eq!(whole["rev"], 4);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_ends_with_3_when_what_is_kept_cannot_be_written() {
    let s = |v: &str| serde_json::json!(v);
    // the file of the case does not parse: never written over
    let d = folder("adopt_corrupt");
    let r = origin(&d);
    let (case, copy, _) = case_with_copy(&d);
    std::fs::write(case.join("case.agentc00pr"), "{ cut short").unwrap();
    let (exit, report) = adopt(&copy, &[&r.join("WS01.notes.json"), &r.join("WS01.hunt.md"), &r.join("WS01.views.json")]);
    assert_eq!(exit, 3, "{report}");
    assert!(report["error"].as_str().unwrap().starts_with("[E-VIEW-STATE-CORRUPT] "), "{report}");
    assert_eq!(report["changed"], false);
    for name in ["WS01.notes.json", "WS01.views.json"] {
        let f = of(&report, name);
        assert_eq!((f["outcome"].clone(), f["code"].clone()), (s("not_written"), s("E-VIEW-STATE-CORRUPT")), "{f}");
    }
    assert_eq!(of(&report, "WS01.hunt.md")["outcome"], "document", "a file that was never to be written says what it always says");
    assert_eq!(std::fs::read_to_string(case.join("case.agentc00pr")).unwrap(), "{ cut short");
    assert_eq!(names(copy.parent().unwrap()), ["WS01.masstin.csv"], "and no file of masstin's own is made instead");
    // for a person: the line, and the same exit code
    let (exit, out, _) = run(&["-a", "state", "-f", copy.to_str().unwrap(), "--adopt", r.join("WS01.notes.json").to_str().unwrap()]);
    assert_eq!(exit, 3);
    assert!(out.contains("not_written") && out.contains("Not written: [E-VIEW-STATE-CORRUPT]"), "{out}");
    // with nothing to write, a file of the case that does not parse stops nothing
    let (exit, report) = adopt(&copy, &[&r.join("WS01.hunt.md"), &r.join("WS01.procs.csv")]);
    assert_eq!((exit, report["error"].clone()), (0, serde_json::Value::Null));

    // outside a case, the name is taken by another timeline
    let other = d.join("taken");
    std::fs::create_dir_all(&other).unwrap();
    timeline(&other.join("WS01.csv"));
    std::fs::write(other.join("WS01.masstin"), r#"{"timeline": "another.csv", "hunt": {"alpha": 0.5}}"#).unwrap();
    let (exit, report) = adopt(&other.join("WS01.csv"), &[&r.join("WS01.notes.json")]);
    assert_eq!(exit, 3);
    assert_eq!(report["files"][0]["code"], "E-VIEW-STATE-OTHER", "{report}");
    assert_eq!(json(&other.join("WS01.masstin")), serde_json::json!({"timeline": "another.csv", "hunt": {"alpha": 0.5}}));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let d2 = folder("adopt_readonly");
        let r = origin(&d2);
        let (case, copy, _) = case_with_copy(&d2);
        std::fs::set_permissions(&case, std::fs::Permissions::from_mode(0o555)).unwrap();
        let (exit, report) = adopt(&copy, &[&r.join("WS01.notes.json")]);
        let listed = names(&case);
        std::fs::set_permissions(&case, std::fs::Permissions::from_mode(0o755)).unwrap();
        // (a root user writes anywhere: nothing to check then)
        if !listed.contains(&"case.agentc00pr".to_string()) {
            assert_eq!(exit, 3, "{report}");
            assert_eq!((report["files"][0]["outcome"].clone(), report["files"][0]["code"].clone()), (s("not_written"), s("E-VIEW-STATE-WRITE")), "{report}");
            assert_eq!(listed, ["case.json", "processed"]);
        }
        let _ = std::fs::remove_dir_all(&d2);
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_takes_a_file_with_a_part_this_masstin_does_not_read_as_found_and_state_says_it() {
    let d = folder("adopt_later");
    let r = d.join("results");
    std::fs::create_dir_all(&r).unwrap();
    let later_story = serde_json::json!({"title": "the intrusion", "timing": "Fast", "pace": 2});
    let later_notes = serde_json::json!({"notes": [{"when": "2026-11-03 10:00:00", "target": "Free", "text": "start"}, {"when": "2026-11-03 10:01:00", "target": {"Subnet": "10.0.0.0/24"}, "text": "of later"}]});
    std::fs::write(r.join("WS01.story.json"), later_story.to_string()).unwrap();
    std::fs::write(r.join("WS01.notes.json"), later_notes.to_string()).unwrap();
    let (case, copy, slot) = case_with_copy(&d);
    let (exit, report) = adopt(&copy, &[&r.join("WS01.story.json"), &r.join("WS01.notes.json")]);
    assert_eq!(exit, 0, "{report}");
    assert_eq!((of(&report, "story.json")["outcome"].clone(), of(&report, "story.json")["unread"].clone()), (serde_json::json!("taken"), serde_json::json!(["story.timing"])));
    assert_eq!(of(&report, "notes.json")["unread"], serde_json::json!(["notes[1]"]));
    assert!(of(&report, "notes.json")["detail"].as_str().unwrap().contains("E-VIEW-STATE-UNREAD"), "{report}");
    let m = json(&case.join("case.agentc00pr"))["timelines"][slot]["masstin"].clone();
    assert_eq!((m["story"].clone(), m["notes"].clone()), (later_story, later_notes["notes"].clone()), "as found, the parts of later too");
    // `-a state` says what the window says: the parts, with the code; and it still ends well
    let (exit, out, _) = run(&["-a", "state", "-f", copy.to_str().unwrap()]);
    assert_eq!(exit, 0);
    assert!(out.contains("[E-VIEW-STATE-UNREAD]") && out.contains("`story.timing` holds a value this masstin does not read") && out.contains("\"Fast\"") && out.contains("`notes[1]` holds"), "{out}");
    assert!(out.contains("title \"the intrusion\""), "{out}");
    // the keys the parsers and the hunt keep are said the same way
    let plain = d.join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    timeline(&plain.join("WS01.csv"));
    std::fs::write(plain.join("WS01.masstin"), r#"{"timeline": "WS01.csv", "hosts": [{"host": "DC01", "address": "10.0.0.1", "kind": "own"}, {"host": 7}], "hunt": {"masstin_hunt": 1, "alpha": "five"}, "ingests": [3]}"#).unwrap();
    let (exit, out, _) = run(&["-a", "state", "-f", plain.join("WS01.csv").to_str().unwrap()]);
    assert_eq!(exit, 0);
    for want in ["`hosts[1]` holds", "`hunt.alpha` holds", "`ingests[0]` holds"] {
        assert!(out.contains(want), "{want}: {out}");
    }
    assert_eq!(out.matches("[E-VIEW-STATE-UNREAD]").count(), 3, "{out}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_only_reads_a_file_given_that_is_the_timelines_own_file_of_before() {
    // `WS01.masstin.masstin` next to `WS01.masstin.csv` is a place masstin itself would move
    // from (and remove) on its next writing: given to --adopt, it is copied and stays
    let d = folder("adopt_own_place");
    let csv = d.join("WS01.masstin.csv");
    timeline(&csv);
    let doubled = d.join("WS01.masstin.masstin");
    std::fs::write(&doubled, r#"{"masstin_case": 1, "hunt": {"alpha": 0.02}}"#).unwrap();
    let r = origin(&d);
    let (exit, report) = adopt(&csv, &[&doubled, &r.join("WS01.notes.json")]);
    assert_eq!(exit, 0, "{report}");
    assert_eq!(report["files"].as_array().unwrap().iter().map(|f| f["outcome"].as_str().unwrap()).collect::<Vec<_>>(), ["taken", "taken"]);
    assert_eq!(std::fs::read_to_string(&doubled).unwrap(), r#"{"masstin_case": 1, "hunt": {"alpha": 0.02}}"#, "only read");
    let m = json(&d.join("WS01.masstin"));
    assert_eq!((m["hunt"]["alpha"].as_f64(), m["notes"].clone()), (Some(0.02), notes()["notes"].clone()));
    // the file it is kept in, given as a file to take: every key is already there
    let (exit, report) = adopt(&csv, &[&d.join("WS01.masstin")]);
    assert_eq!((exit, report["files"][0]["outcome"].as_str()), (0, Some("kept_existing")), "{report}");
    assert_eq!(report["changed"], false);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn adopt_is_asked_for_one_timeline_that_is_there_and_help_explains_it() {
    let d = folder("adopt_usage");
    let r = origin(&d);
    let a = d.join("a.csv");
    let b = d.join("b.csv");
    timeline(&a);
    timeline(&b);
    let notes = r.join("WS01.notes.json");
    let (exit, out, err) = run(&["-a", "state", "-f", a.to_str().unwrap(), "-f", b.to_str().unwrap(), "--adopt", notes.to_str().unwrap()]);
    assert!(exit == 1 && format!("{out}{err}").contains("E-VIEW-STATE-ADOPT") && format!("{out}{err}").contains("one timeline"), "{exit} {out}{err}");
    let (exit, out, err) = run(&["-a", "state", "-f", d.join("missing.csv").to_str().unwrap(), "--adopt", notes.to_str().unwrap()]);
    assert!(exit == 1 && format!("{out}{err}").contains("E-VIEW-OPEN"), "{exit} {out}{err}");
    let (exit, out, err) = run(&["-a", "state", "-f", a.to_str().unwrap(), "--json"]);
    assert!(exit == 1 && format!("{out}{err}").contains("--json goes with"), "{exit} {out}{err}");
    assert_eq!(names(&d), ["a.csv", "b.csv", "results"], "nothing was written by any of them");
    // --adopt given twice is the same as its files after one
    let (exit, out, _) = run(&["-a", "state", "-f", a.to_str().unwrap(), "--adopt", notes.to_str().unwrap(), "--adopt", r.join("WS01.story.json").to_str().unwrap(), "--json"]);
    assert_eq!(exit, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["files"].as_array().unwrap().len(), 2);
    assert_eq!(names(&d), ["a.csv", "a.masstin", "b.csv", "results"]);
    let (_, out, _) = run(&["--help"]);
    for want in ["--adopt", "--json", "kept_existing", "not_mine", "E-VIEW-STATE-ADOPT-KEPT", "E-VIEW-STATE-ADOPT-EMPTY", "E-VIEW-STATE-ADOPT-NOT-MINE", "E-VIEW-STATE-ADOPT-DOCUMENT", "E-VIEW-STATE-UNREAD", "never changed, moved or removed", "masstin_adopt", "with 3 when"] {
        assert!(out.contains(want), "--help does not say {want}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Adopting at the same moment as other writers of the same file: four processes take the
/// same three files for one timeline while four others (masstin on that timeline and on
/// another, and another tool) add one to a number a hundred and fifty times each. Every key
/// is taken by exactly one of the four, as the file had it, and no writing of the others is lost.
#[test]
fn adopt_at_the_same_time_as_other_writers_loses_nothing_and_takes_each_key_once() {
    const TIMES: u64 = 150;
    let d = folder("adopt_same_time");
    let r = origin(&d);
    let (case, copy, slot) = case_with_copy(&d);
    let other = copy.with_file_name("SRV01.csv");
    let exe = env!("CARGO_BIN_EXE_masstin");
    let writers: Vec<std::process::Child> = [(&copy, "masstin"), (&copy, "caarea"), (&other, "masstin"), (&other, "caarea")]
        .iter()
        .map(|(timeline, tool)| std::process::Command::new(exe).args(["-a", "state", "-f", timeline.to_str().unwrap(), "--state-add", &format!("{}:n:{}", tool, TIMES)]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn().unwrap())
        .collect();
    let adopters: Vec<std::process::Child> = (0..4)
        .map(|_| std::process::Command::new(exe).args(["-a", "state", "-f", copy.to_str().unwrap(), "--json", "--adopt", r.join("WS01.views.json").to_str().unwrap(), r.join("WS01.story.json").to_str().unwrap(), r.join("WS01.notes.json").to_str().unwrap()]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap())
        .collect();
    let mut taken = std::collections::BTreeMap::new();
    for child in adopters {
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        for f in report["files"].as_array().unwrap() {
            let outcome = f["outcome"].as_str().unwrap();
            assert!(outcome == "taken" || outcome == "kept_existing", "{f}");
            if outcome == "taken" {
                *taken.entry(f["key"].as_str().unwrap().to_string()).or_insert(0) += 1;
            }
        }
    }
    for child in writers {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    assert_eq!(taken.into_iter().collect::<Vec<_>>(), [("notes".to_string(), 1), ("story".to_string(), 1), ("views".to_string(), 1)], "each key taken by exactly one of the four");
    let whole = json(&case.join("case.agentc00pr"));
    let m = &whole["timelines"][slot]["masstin"];
    assert_eq!((m["views"].clone(), m["story"].clone(), m["notes"].clone()), (views(), story(), notes()["notes"].clone()));
    assert_eq!((m["n"].as_u64(), whole["timelines"][slot]["caarea"]["n"].as_u64()), (Some(TIMES), Some(TIMES)), "no writing of the others on the same timeline was lost");
    let t2 = &whole["timelines"]["processed/WS01/masstin/SRV01.csv"];
    assert_eq!((t2["masstin"]["n"].as_u64(), t2["caarea"]["n"].as_u64()), (Some(TIMES), Some(TIMES)));
    let rev = whole["rev"].as_u64().unwrap();
    assert!((4 * TIMES + 1..=4 * TIMES + 3).contains(&rev), "every writing counted, and the three keys in one to three writings: {rev}");
    assert_eq!(names(&case), ["case.agentc00pr", "case.json", "processed"], "no lock file, no temporary file");
    assert_eq!(names(copy.parent().unwrap()), ["WS01.masstin.csv"]);
    let _ = std::fs::remove_dir_all(&d);
}

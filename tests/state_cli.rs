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
    let (ok, out, err) = masstin(&["-a", "state", "-f", csv.to_str().unwrap()]);
    assert!(ok, "{out}{err}");
    assert!(out.contains("case.agentc00pr under timelines[\"processed/WS01/masstin/WS01.csv\"].masstin (the timeline is inside the agentc00pr case"), "{out}");
    assert!(out.contains("that folder holds a case.json"), "{out}");
    assert!(out.contains("Nothing is kept yet"), "{out}");
    assert_eq!(names(&case), ["case.json", "processed"], "saying where writes nothing: no case.agentc00pr yet");
    assert_eq!(names(&host), ["WS01.csv"]);
    // something is kept (here by the routine of the tests, as a hunt would): it is said, and a part comes out
    std::fs::write(case.join("case.agentc00pr"), r#"{"agentc00pr_file": 2, "timelines": {"processed/WS01/masstin/WS01.csv": {"masstin": {"masstin_case": 1, "timeline": "WS01.csv", "hunt": {"masstin_hunt": 1, "alpha": 0.05}}}}}"#).unwrap();
    let (ok, out, err) = masstin(&["-a", "state", "-f", csv.to_str().unwrap()]);
    assert!(ok, "{out}{err}");
    assert!(out.contains("what the hunt was run with") && out.contains("Size: "), "{out}");
    assert_eq!(names(&host), ["WS01.csv"]);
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

// ---------------------------------------------------------------- one layout, and no other file

/// The command with its exit code.
fn run(args: &[&str]) -> (i32, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_masstin")).args(args).env_remove("AGENTC00PR_CASE").output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
}

/// Every file of a folder with its bytes: to say that nothing changed.
fn bytes_of(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.path().is_file()).map(|e| (e.file_name().to_string_lossy().to_string(), std::fs::read(e.path()).unwrap())).collect();
    v.sort();
    v
}

/// What an earlier build kept next to a timeline `NAME.csv` (BASE being NAME without a
/// `.masstin` at its end): the three side files, a per-timeline file of agentc00pr's, the
/// doubled name. One of them is not even JSON.
fn files_of_an_earlier_build(dir: &Path, name: &str, base: &str) {
    std::fs::write(dir.join(format!("{base}.views.json")), r#"{"views": [], "last_style": null, "merges": [["10.0.0.5", "SRV01"]], "subnets": [["10.0.0.0/24", "servers"]]}"#).unwrap();
    std::fs::write(dir.join(format!("{base}.story.json")), r#"{"title": "the intrusion"}"#).unwrap();
    std::fs::write(dir.join(format!("{base}.notes.json")), "{\"notes\": [{\"when\": ").unwrap();
    std::fs::write(dir.join(format!("{name}.agentc00pr")), r#"{"agentc00pr_file": 1, "masstin": {"masstin_case": 1, "hunt": {"masstin_hunt": 1, "alpha": 0.9}}}"#).unwrap();
    std::fs::write(dir.join(format!("{name}.masstin")), r#"{"masstin_case": 1, "hunt": {"masstin_hunt": 1, "alpha": 0.9}}"#).unwrap();
}

/// `-a state`, with and without `--part`, on a timeline that has the files of an earlier
/// build next to it: they are not read, not named, not changed and not removed, in a case and
/// outside one; and what is kept now is written to the one place and read from it.
#[test]
fn state_does_not_look_at_the_files_of_an_earlier_build() {
    for in_case in [false, true] {
        let d = folder(if in_case { "others_case" } else { "others" });
        let host = if in_case {
            std::fs::write(d.join("case.json"), "{}").unwrap();
            d.join("processed").join("WS01").join("masstin")
        } else {
            d.clone()
        };
        std::fs::create_dir_all(&host).unwrap();
        let csv = host.join("WS01.masstin.csv");
        timeline(&csv);
        files_of_an_earlier_build(&host, "WS01.masstin", "WS01");
        if in_case {
            // (inside a case a BASE.masstin next to the timeline is one of them too)
            std::fs::write(host.join("WS01.masstin"), r#"{"masstin_case": 1, "timeline": "WS01.masstin.csv", "hunt": {"masstin_hunt": 1, "alpha": 0.9}}"#).unwrap();
        }
        let before = bytes_of(&host);
        let f = csv.to_str().unwrap();
        let (code, out, err) = run(&["-a", "state", "-f", f]);
        assert_eq!(code, 0, "{out}{err}");
        assert!(out.contains("Nothing is kept yet"), "{out}");
        let said = format!("{out}{err}");
        for name in ["views.json", "story.json", "notes.json", "WS01.masstin.agentc00pr", "WS01.masstin.masstin", "Read from", "E-VIEW-STATE"] {
            assert!(!said.contains(name), "`{name}` is said:\n{said}");
        }
        let (code, out, err) = run(&["-a", "state", "-f", f, "--part", "hunt"]);
        assert!(code != 0 && format!("{out}{err}").contains("E-VIEW-STATE-PART"), "{out}{err}");
        assert_eq!(bytes_of(&host), before, "not a file made, changed or removed");
        assert!(!d.join("case.agentc00pr").exists());
        // a writing (the routine of the tests, through the same code as the parsers and the hunt)
        let (code, out, err) = run(&["-a", "state", "-f", f, "--state-add", "masstin:n:1"]);
        assert_eq!(code, 0, "{out}{err}");
        let kept = if in_case { json(&d.join("case.agentc00pr"))["timelines"]["processed/WS01/masstin/WS01.masstin.csv"]["masstin"].clone() } else { json(&host.join("WS01.masstin")) };
        assert_eq!(kept, serde_json::json!({"n": 1}), "what is kept now, and nothing of theirs");
        let (code, out, err) = run(&["-a", "state", "-f", f, "--part", "all"]);
        assert_eq!(code, 0, "{out}{err}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&out).unwrap(), serde_json::json!({"n": 1}));
        let mut after = bytes_of(&host);
        if !in_case {
            after.retain(|(n, _)| n != "WS01.masstin");
        }
        assert_eq!(after, before, "the files of the earlier build are as they were");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The options that took such files in are gone: asking for them is an error of the
/// command line, and the help says there is no way in.
#[test]
fn there_is_no_option_to_take_the_files_of_an_earlier_build_in() {
    let d = folder("no_adopt");
    let csv = d.join("WS01.csv");
    timeline(&csv);
    std::fs::write(d.join("WS01.notes.json"), r#"{"notes": []}"#).unwrap();
    let before = bytes_of(&d);
    for args in [vec!["-a", "state", "-f", csv.to_str().unwrap(), "--adopt", d.join("WS01.notes.json").to_str().unwrap()], vec!["-a", "state", "-f", csv.to_str().unwrap(), "--json"]] {
        let (code, out, err) = run(&args);
        assert!(code != 0 && err.contains("unexpected argument"), "{code}\n{out}\n{err}");
    }
    assert_eq!(bytes_of(&d), before);
    let (_, help, _) = masstin(&["--help"]);
    for gone in ["--adopt", "--json", "E-VIEW-STATE-ADOPT", "Read from:"] {
        assert!(!help.contains(gone), "--help still says {gone}");
    }
    for want in ["No other file is looked at", "E-VIEW-STATE-UNREAD", "--part"] {
        assert!(help.contains(want), "--help does not say {want}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// `-a state` says what the window says of a part this masstin does not read (a word of an
/// enumeration a later masstin added, a value of another type): the part, with the code; it
/// still ends well, and the file is as it was.
#[test]
fn state_says_the_parts_this_masstin_does_not_read() {
    let d = folder("later");
    // inside a case: what the window keeps
    let case = d.join("case");
    let host = case.join("processed").join("WS01").join("masstin");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(case.join("case.json"), "{}").unwrap();
    let csv = host.join("WS01.masstin.csv");
    timeline(&csv);
    let later = serde_json::json!({"agentc00pr_file": 2, "rev": 1, "timelines": {"processed/WS01/masstin/WS01.masstin.csv": {"masstin": {
        "masstin_case": 1,
        "timeline": "WS01.masstin.csv",
        "story": {"title": "the intrusion", "timing": "Fast", "pace": 2},
        "notes": [{"when": "2026-11-03 10:00:00", "target": "Free", "text": "start"}, {"when": "2026-11-03 10:01:00", "target": {"Subnet": "10.0.0.0/24"}, "text": "of later"}],
    }}}});
    std::fs::write(case.join("case.agentc00pr"), later.to_string()).unwrap();
    let (exit, out, _) = run(&["-a", "state", "-f", csv.to_str().unwrap()]);
    assert_eq!(exit, 0);
    assert!(out.contains("[E-VIEW-STATE-UNREAD]") && out.contains("`story.timing` holds a value this masstin does not read") && out.contains("\"Fast\"") && out.contains("`notes[1]` holds"), "{out}");
    assert!(out.contains("title \"the intrusion\""), "{out}");
    assert_eq!(std::fs::read_to_string(case.join("case.agentc00pr")).unwrap(), later.to_string(), "saying it writes nothing");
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

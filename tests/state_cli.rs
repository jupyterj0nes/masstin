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

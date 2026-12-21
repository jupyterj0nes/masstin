// =============================================================================
//   MountPoints2 registry parser
//   Extracts lateral movement evidence from NTUSER.DAT registry hives.
//   Each ##SERVER#SHARE subkey under MountPoints2 indicates the user
//   connected to a remote share — with LastWriteTime as timestamp.
//
//   Hives are read through the `dirtyhive` crate (shared with faramir): a dirty
//   hive first gets its .LOG1/.LOG2 found and replayed in memory (new-format
//   entries verified by their Marvin32 hashes, old Windows 7/8 DIRT logs too),
//   then the clean copy is handed to nt_hive2. Every nt_hive2 call dirtyhive
//   makes is wrapped: a hive with a corrupt/unreadable cell is skipped with a
//   diagnostic instead of panicking the whole run (nt_hive2 reads cells lazily,
//   so a bad cell only surfaces while the tree is walked — see parse_hostcfg
//   for the same guard on the SYSTEM hive). Deleted ##SERVER#SHARE keys are
//   recovered from the free cells of the replayed hive, so a connection the
//   user removed from Explorer still shows up.
// =============================================================================

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use dirtyhive::{Deleted, Hive, LogPolicy, OpenOptions};

use crate::parse::LogData;

/// The MountPoints2 key, split into its components for a case-insensitive walk
/// (dirtyhive 0.2 has no path lookup, so the tree is descended by name).
const MOUNTPOINTS2_PATH: [&str; 6] = ["Software", "Microsoft", "Windows", "CurrentVersion", "Explorer", "MountPoints2"];

/// ISO-8601, UTC, the shape the timeline uses.
const TS_FORMAT: &str = "%Y-%m-%dT%H:%M:%S+00:00";

/// Parse all NTUSER.DAT files in a directory and extract MountPoints2 entries.
/// Files should be named: username_NTUSER.DAT
pub fn parse_mountpoints(ntuser_dir: &Path, src_hostname: &str) -> Vec<LogData> {
    let mut events = Vec::new();

    // Collect all NTUSER.DAT files recursively (they may be in partition_N/ subdirs)
    let mut dat_files = Vec::new();
    collect_ntuser_files(ntuser_dir, &mut dat_files);

    for path in &dat_files {
        let filename = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        // `<user>_NTUSER.DAT`, in any case. The user is cut off the file
        // name itself: its upper-case copy can have another length (`ı`
        // becomes `I`), and a position taken from one cut the other in the
        // middle of a character.
        const SUFFIX: &str = "_NTUSER.DAT";
        let cut = filename.len().saturating_sub(SUFFIX.len());
        if !filename.is_char_boundary(cut) || !filename[cut..].eq_ignore_ascii_case(SUFFIX) {
            continue;
        }
        let username = if cut == 0 { "unknown".to_string() } else { filename[..cut].to_string() };

        if crate::parse::is_debug_mode() {
            eprintln!("[DEBUG] MountPoints2: parsing {}'s NTUSER.DAT...", username);
        }
        // dirtyhive already makes every nt_hive2 call panic-safe; this
        // catch_unwind is a final net around the whole read (and masstin's own
        // code around it) so one hive can never abort the run, matching
        // parse_hostcfg's guard on the SYSTEM hive.
        match catch_unwind(AssertUnwindSafe(|| parse_single_ntuser(path, &username, src_hostname))) {
            Ok(Ok(new_events)) => {
                if crate::parse::is_debug_mode() {
                    eprintln!("[DEBUG] MountPoints2: {} remote shares from {}", new_events.len(), username);
                }
                events.extend(new_events);
            }
            Ok(Err(e)) => {
                if crate::parse::is_debug_mode() {
                    eprintln!("[DEBUG] MountPoints2: FAILED {}: {}", filename, e);
                }
            }
            Err(_) => {
                if crate::parse::is_debug_mode() {
                    eprintln!("[DEBUG] MountPoints2: PANIC parsing {} (dirty/corrupt hive cell), skipping this hive", filename);
                }
            }
        }
    }

    events
}

/// `##SERVER#SHARE` -> (`\\SERVER\SHARE`, `SERVER`), for network share keys only.
pub(crate) fn share_of(key_name: &str) -> Option<(String, String)> {
    if !key_name.starts_with("##") {
        return None;
    }
    let unc_path = key_name.replace('#', "\\");
    let server = unc_path.trim_start_matches('\\').split('\\').next().unwrap_or("").to_string();
    if server.is_empty() {
        return None;
    }
    Some((unc_path, server))
}

/// What the `detail` of a row read from a repaired hive ends with.
const REPAIRED_NOTE: &str = " (hive damaged: read from a copy repaired in memory)";

fn event(timestamp: String, server: &str, unc_path: &str, username: &str, src_hostname: &str, file: &str, deleted: bool) -> LogData {
    LogData {
        time_created: timestamp,
        computer: server.to_string(),
        event_type: "CONNECT".to_string(),
        event_id: "MountPoints2".to_string(),
        subject_user_name: String::new(),
        subject_domain_name: String::new(),
        target_user_name: username.to_string(),
        target_domain_name: String::new(),
        logon_type: String::new(),
        workstation_name: src_hostname.to_string(),
        // the machine the hive came from is the source; its address is not
        // in the hive. (The server's own address used to be written here:
        // a share mounted by IP read as a connection from the server to
        // itself, which every loader drops.)
        ip_address: String::new(),
        logon_id: String::new(),
        filename: file.to_string(),
        detail: if deleted {
            format!("MountPoints2: {} (deleted key, recovered from a free hive cell)", unc_path)
        } else {
            format!("MountPoints2: {}", unc_path)
        },
    }
}

/// The outcome of walking down to the MountPoints2 key.
enum Reach {
    /// The key was reached.
    Found(dirtyhive::Key),
    /// A component is genuinely absent (the account has no such key): a real 0.
    Absent,
    /// nt_hive2 could not read a subkey list on the path (a corrupt/unreadable
    /// cell): the key may be there but is unreachable until the hive is repaired.
    Blocked,
}

/// Descend a key tree by name, component by component (case-insensitive).
/// In debug mode it says where it stopped and why.
fn descend(hive: &mut Hive, from: dirtyhive::Key, parts: &[&str]) -> Reach {
    let mut current = from;
    for part in parts {
        let here = if current.path.is_empty() { "<root>".to_string() } else { current.path.clone() };
        let children = match hive.subkeys(&current) {
            Ok(c) => c,
            Err(e) => {
                if crate::parse::is_debug_mode() {
                    eprintln!("[DEBUG] MountPoints2:   cannot read children of '{here}' ({e}); MountPoints2 unreachable without repair");
                }
                return Reach::Blocked;
            }
        };
        match children.into_iter().find(|k| k.name.eq_ignore_ascii_case(part)) {
            Some(k) => current = k,
            None => {
                if crate::parse::is_debug_mode() {
                    eprintln!("[DEBUG] MountPoints2:   '{part}' not present under '{here}' (no such key)");
                }
                return Reach::Absent;
            }
        }
    }
    Reach::Found(current)
}

/// Read the live and deleted MountPoints2 shares of an already-opened hive.
/// Returns the events and whether nt_hive2 was blocked by an unreadable cell on
/// the way to (or inside) MountPoints2 — the signal the caller uses to repair.
fn collect_shares(hive: &mut Hive, username: &str, src_hostname: &str, dat_path_str: &str) -> (Vec<LogData>, bool) {
    let mut events = Vec::new();
    let mut blocked = false;

    // Live keys
    match hive.root() {
        Ok(root) => match descend(hive, root, &MOUNTPOINTS2_PATH) {
            Reach::Found(mp2) => match hive.subkeys(&mp2) {
                Ok(subkeys) => {
                    for sub in subkeys {
                        let Some((unc_path, server)) = share_of(&sub.name) else { continue };
                        let timestamp = sub.last_written.format(TS_FORMAT).to_string();
                        events.push(event(timestamp, &server, &unc_path, username, src_hostname, dat_path_str, false));
                    }
                }
                Err(_) => blocked = true,
            },
            Reach::Absent => {}
            Reach::Blocked => blocked = true,
        },
        Err(_) => blocked = true,
    }

    // Deleted ##SERVER#SHARE keys still in the free cells of the hive. dirtyhive
    // rebuilds each deleted key's path through its parent chain; a key whose
    // parent is MountPoints2 is the one that matters.
    for entry in hive.deleted() {
        let Deleted::Key(dk) = entry else { continue };
        let parent = dk.path.rsplit_once('\\').map(|(p, _)| p).unwrap_or("");
        if !parent.to_ascii_lowercase().ends_with("mountpoints2") {
            continue;
        }
        let Some((unc_path, server)) = share_of(&dk.name) else { continue };
        let Some(ts) = dk.last_written else { continue };
        events.push(event(ts.format(TS_FORMAT).to_string(), &server, &unc_path, username, src_hostname, dat_path_str, true));
    }

    (events, blocked)
}

/// Parse a single NTUSER.DAT and extract MountPoints2 remote share entries, live and deleted.
///
/// When nt_hive2 cannot read a subkey list on the way to MountPoints2 (a damaged
/// hive — a cell whose signature is gone, a list pointing out of the file), the
/// replayed bytes are repaired in memory (crate::hive_repair, ported from
/// faramir): the readable cells are kept, the unreadable ones dropped from their
/// parents' lists, and orphaned keys put back by the parent they name. The
/// repaired copy is re-opened and read again, so MountPoints2 is recovered
/// whenever it sits in a cell that reads — matching what faramir recovers.
fn parse_single_ntuser(path: &Path, username: &str, src_hostname: &str) -> Result<Vec<LogData>, String> {
    let label = path.display().to_string();
    // Logs sit beside the hive (`<user>_NTUSER.DAT.LOG1` / `.LOG2`); dirtyhive
    // finds and replays them, and recovers deleted cells (the default).
    let opts = OpenOptions::new().search_root(path.parent().unwrap_or(path).to_path_buf());
    let mut hive = Hive::open(path, &opts).map_err(|e| format!("{label}: {e}"))?;

    if crate::parse::is_debug_mode() {
        eprintln!("[DEBUG] MountPoints2: {label}: {}", hive.info().summary());
    }

    let (events, blocked) = collect_shares(&mut hive, username, src_hostname, &label);
    if !blocked {
        return Ok(events);
    }

    // The hive is damaged: repair the replayed bytes (logs already applied) and
    // read the recoverable tree. The evidence file is never written.
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("NTUSER.DAT").to_string();
    let raw = hive.bytes().to_vec();
    drop(hive);
    let Some((repaired, done)) = crate::hive_repair::repair(raw) else {
        if crate::parse::is_debug_mode() {
            eprintln!("[DEBUG] MountPoints2:   repair could not rebuild a readable tree; keeping what was read ({} share(s))", events.len());
        }
        return Ok(events);
    };
    if crate::parse::is_debug_mode() {
        eprintln!("[DEBUG] MountPoints2:   repaired damaged hive: {done}");
    }
    // Logs are already in `repaired`; do not look for them again.
    let mut rh = match Hive::from_bytes(repaired, &name, &OpenOptions::new().logs(LogPolicy::None)) {
        Ok(h) => h,
        Err(e) => {
            if crate::parse::is_debug_mode() {
                eprintln!("[DEBUG] MountPoints2:   repaired hive did not re-open ({e}); keeping what was read");
            }
            return Ok(events);
        }
    };
    let (mut repaired_events, _) = collect_shares(&mut rh, username, src_hostname, &label);
    // A row read from the repaired copy says so: a key put back by the parent it names, or
    // written in place of one that does not read, was not in the evidence that way.
    for e in &mut repaired_events {
        e.detail.push_str(REPAIRED_NOTE);
    }
    crate::banner::print_warning(&format!("MountPoints2: {label} is damaged and was read from a copy repaired in memory ({done}); its rows say so"));
    // The repaired read supersedes the blocked one (which got at most the free
    // cells before stopping); keep whichever found more.
    Ok(if repaired_events.len() >= events.len() { repaired_events } else { events })
}

/// Recursively collect all *_NTUSER.DAT files from a directory tree
fn collect_ntuser_files(dir: &Path, results: &mut Vec<std::path::PathBuf>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_ntuser_files(&path, results);
        } else if path.is_file() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let upper = name.to_uppercase();
            // the ending already leaves the .LOG1/.LOG2 out; a profile may be named john.logan
            if upper.ends_with("_NTUSER.DAT") {
                results.push(path);
            }
        }
    }
}

/// If the server name looks like an IP address, return it
pub(crate) fn extract_ip_if_present(server: &str) -> String {
    if server.chars().all(|c| c.is_ascii_digit() || c == '.') && server.contains('.') {
        server.to_string()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_names() {
        assert_eq!(share_of("##10.0.0.5#C$"), Some(("\\\\10.0.0.5\\C$".to_string(), "10.0.0.5".to_string())));
        assert_eq!(share_of("##FS01#Projects").unwrap().1, "FS01");
        assert!(share_of("{f5bd6a54-0000-0000-0000-100000000000}").is_none());
        assert_eq!(extract_ip_if_present("10.0.0.5"), "10.0.0.5");
        assert_eq!(extract_ip_if_present("FS01"), "");
    }

    #[test]
    fn a_share_mounted_by_address_is_a_connection_to_it_not_from_it() {
        let e = event("2026-11-16T08:59:03Z".into(), "192.0.2.37", r"\192.0.2.37\SYSVOL", "alice.smith", "SRV01", "alice.smith_NTUSER.DAT", false);
        assert_eq!((e.computer.as_str(), e.workstation_name.as_str(), e.ip_address.as_str()), ("192.0.2.37", "SRV01", ""));
    }

    /// A hive with a key that does not read: the shares that read come out of the copy
    /// repaired in memory, their rows say so, and the file is as it was. A profile whose
    /// name holds `.log` is read like any other.
    #[test]
    fn a_damaged_hive_gives_its_readable_shares_and_the_rows_say_it_was_repaired() {
        const MP2: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2";
        let mut b = dirtyhive::testing::HiveBuilder::ntuser("john.logan");
        b.sz(&format!("{MP2}\\##FS01#Projects"), "_LabelFromReg", "p");
        b.sz(&format!("{MP2}\\##FS02#Data"), "_LabelFromReg", "d");
        let whole = b.build();
        let dir = std::env::temp_dir().join(format!("masstin_mp2_repair_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("john.logan_NTUSER.DAT");
        std::fs::write(&file, &whole).unwrap();
        let sound = parse_mountpoints(&dir, "WS01");
        let mut servers: Vec<&str> = sound.iter().map(|e| e.computer.as_str()).collect();
        servers.sort();
        assert_eq!(servers, ["FS01", "FS02"]);
        assert!(sound.iter().all(|e| e.target_user_name == "john.logan" && !e.detail.contains("repaired")), "{:?}", sound.iter().map(|e| &e.detail).collect::<Vec<_>>());
        // the key of the second share loses its signature
        let name = b"##FS02#Data";
        let at = whole.windows(name.len()).position(|w| w == name).unwrap() - 80;
        let mut damaged = whole.clone();
        assert_eq!(&damaged[at + 4..at + 6], b"nk");
        damaged[at + 4..at + 6].copy_from_slice(b"xx");
        std::fs::write(&file, &damaged).unwrap();
        let rows = parse_mountpoints(&dir, "WS01");
        assert!(rows.iter().any(|e| e.computer == "FS01"), "{:?}", rows.iter().map(|e| &e.detail).collect::<Vec<_>>());
        for e in rows.iter().filter(|e| e.computer == "FS01") {
            assert!(e.detail.starts_with("MountPoints2: \\\\FS01\\Projects") && e.detail.ends_with(REPAIRED_NOTE), "{}", e.detail);
        }
        assert_eq!(std::fs::read(&file).unwrap(), damaged, "the evidence is not written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_user_is_cut_off_the_file_name_whatever_its_letters() {
        let dir = std::env::temp_dir().join(format!("masstin_mp2_names_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // not hives: the point is that the names are taken without a panic
        // (`ı` is two bytes and its upper case `I` one)
        for n in ["yıldız_NTUSER.DAT", "ııııııııııı_ntuser.dat", "_NTUSER.DAT", "ß_NTUSER.DAT", "NTUSER.DAT", "x_NTUSER.DAT.LOG1"] {
            std::fs::write(dir.join(n), b"not a hive").unwrap();
        }
        assert!(parse_mountpoints(&dir, "LAB").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The hive of a lab user after a share was mapped by address as a drive
    /// and opened in Explorer: `MASSTIN_MP2_LAB=<dir with <user>_NTUSER.DAT
    /// and its logs>`, and `MASSTIN_MP2_LAB_SERVER=<the address the share was
    /// mapped by>`; skipped with a notice when either is unset. The share is
    /// a connection from the machine of the hive to the server; the server's
    /// address is the destination and never the source.
    #[test]
    fn lab_hive_share_mapped_by_address() {
        let (Ok(dir), Ok(server)) = (std::env::var("MASSTIN_MP2_LAB"), std::env::var("MASSTIN_MP2_LAB_SERVER")) else {
            eprintln!("skipped: MASSTIN_MP2_LAB (the folder of the hive) and MASSTIN_MP2_LAB_SERVER (the address of the share) are not both set");
            return;
        };
        let events = parse_mountpoints(Path::new(&dir), "DC01");
        for e in &events {
            println!("{} | dst {} | src {} / [{}] | {} | {}", e.time_created, e.computer, e.workstation_name, e.ip_address, e.target_user_name, e.detail);
        }
        let by_ip: Vec<_> = events.iter().filter(|e| e.computer == server).collect();
        assert!(!by_ip.is_empty(), "the share mapped by address");
        assert!(events.iter().all(|e| e.ip_address.is_empty() && e.workstation_name == "DC01"));
    }

    /// Real hive from the lab: `MASSTIN_MP2_FIXTURE=<dir with user_NTUSER.DAT and its logs>`.
    /// Expects live and deleted share keys and prints what was found.
    #[test]
    fn real_hive_from_env() {
        let Ok(dir) = std::env::var("MASSTIN_MP2_FIXTURE") else { return };
        let events = parse_mountpoints(Path::new(&dir), "LAB");
        for e in &events {
            println!("{} | {} | {} | {}", e.time_created, e.computer, e.target_user_name, e.detail);
        }
        assert!(events.iter().any(|e| !e.detail.contains("deleted")), "live share keys");
        assert!(events.iter().any(|e| e.detail.contains("deleted")), "deleted share keys");
    }

    /// A dirty hive whose nt_hive2 traversal panics on a corrupt cell is
    /// skipped, not fatal: `MASSTIN_MP2_DIRTY=<dir with a known-bad
    /// _NTUSER.DAT>`. The call returns (possibly empty) without unwinding.
    #[test]
    fn a_dirty_hive_does_not_abort_the_run() {
        let Ok(dir) = std::env::var("MASSTIN_MP2_DIRTY") else { return };
        let _ = parse_mountpoints(Path::new(&dir), "LAB");
    }
}

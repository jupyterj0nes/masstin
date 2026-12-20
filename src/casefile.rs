//! One JSON file that several programs write, each its own part, without losing a writing.
//!
//! This file is the same in every tool of the family: it uses the standard library and
//! `serde_json` and nothing of the tool it is in, which gives its name as an argument. Copy
//! it whole.
//!
//! Two kinds of file are written through it:
//!
//! - a tool's own file next to a timeline (`DIR/BASE.<tool>`): the whole JSON object is the
//!   tool's (`slot` is `None`);
//! - the one file of a case of agentc00pr, `<case folder>/case.agentc00pr`:
//!   `{"agentc00pr_file": 2, "timelines": {"<path of the CSV from the case folder, with
//!   forward slashes>": {"<tool>": {...}}}}`. A tool writes its own object of one timeline
//!   (`slot` is that path) and leaves every other key, timeline and tool as found.
//!
//! A timeline is inside a case when a folder above it holds a `case.json` ([`case_of`]); the
//! nearest one is the case. The tools never write `case.json`.
//!
//! How a writing is made ([`update`]), so that no writing of another program is lost:
//!
//! 1. The file is opened (made whole when it is not there, in a way that lets one of two
//!    makers win: see [`make`]) and an exclusive advisory lock is taken on the file itself
//!    (`std::fs::File::try_lock`, tried every few milliseconds for [`WAIT`] at the most).
//!    There is no lock file.
//! 2. With the lock held, the path is checked to still name the file that was locked (device
//!    and inode on Unix, volume serial number and file index on Windows). A writer that
//!    waited holds the file of before the other writer's rename: it lets go and starts again
//!    on the file that is at the path now.
//! 3. The content is read through the locked handle, the tool's object is changed, and the
//!    whole is written to a file of its own name beside it
//!    (`case.agentc00pr.<tool>-tmp-<pid>-<n>`), synced to the disk, and renamed over the
//!    path. The lock goes with the handle.
//!
//! The lock is held for the reading, the change, the writing beside and the rename, and
//! nothing else: what the change needs is worked out before `update` is called.
//!
//! Every writing of the file of a case adds one to its top-level `"rev"`: a program that
//! holds what it read under an older `rev` knows the file has moved on ([`rev`]). `update`
//! itself always changes what is in the file now, never a copy read before.
//!
//! Readers take no lock: a rename puts a whole file in the place of a whole file. A reading
//! that fails because a writer is in the file (Windows, below), or that finds a file that
//! does not parse and is still changing, is tried again for up to [`READ_WAIT`].
//!
//! Where the file system refuses locks (SMB and NFS shares often do: `ENOTSUP`, `ENOLCK`),
//! the writing is still made: re-read, compare, rename, then read back to check the tool's
//! object landed, again when it did not. [`update`] then says [`Outcome::WrittenUnlocked`],
//! for the tool to warn once that two programs saving in the same instant in that folder
//! could lose a change.
//!
//! Inside one program the file has one writer: a [`Keeper`] owns it, takes changes over a
//! channel, puts the ones that come close together into one writing (one every [`PACE`] at
//! the most, at once on [`Keeper::flush`] and on drop), and gives whoever draws a snapshot
//! (`Arc`) that is swapped after each writing. Asking for a change or for the snapshot
//! never waits on the disk.
//!
//! Windows (not compiled or run by the author of this file; see [`same_file`] and
//! [`read_text`]): the lock of `LockFileEx` is mandatory for other handles over the whole
//! file, so a reader that opens the file while a writer holds it gets a lock violation for
//! the milliseconds the writing takes, and `read_text` tries again. The handle that is
//! locked is opened for reading. The rename over a file that is open and locked relies on
//! the standard library opening files with `FILE_SHARE_DELETE`.

use serde_json::{Map, Value};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The file that says a folder is a case of agentc00pr (never written by a tool).
pub const CASE_MARK: &str = "case.json";
/// The one file of a case the tools keep their parts in.
pub const CASE_FILE: &str = "case.agentc00pr";
/// The layout of that file.
pub const CASE_FORMAT: u64 = 2;
/// The folder of a case for what can be computed again (agentc00pr may delete it).
pub const CACHE_DIR: &str = "cache";
/// How long a writer waits for the lock before it says the file is busy.
pub const WAIT: Duration = Duration::from_secs(5);
/// How long a reader tries again when a writer is in the file.
pub const READ_WAIT: Duration = Duration::from_secs(2);
/// The least time between two writings of a [`Keeper`].
pub const PACE: Duration = Duration::from_millis(300);

/// What [`update`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The change left the file as it is, or there was no file and nothing to put in one.
    Unchanged,
    /// Written, under the lock.
    Written,
    /// Written without a lock, because the file system refused one: checked by reading
    /// back, but two programs writing in the same instant could still lose a change.
    WrittenUnlocked,
}

/// Why a file was not read or written.
#[derive(Debug)]
pub enum Error {
    /// The file is there and is not a JSON object, or the tool's part of it is not one: it
    /// is left as it is and never written over.
    Corrupt(PathBuf),
    /// The file (or the temporary one beside it) could not be written.
    Write(PathBuf, std::io::Error),
    /// Another program held the lock for longer than [`WAIT`].
    Busy(PathBuf),
    /// The file could not be read.
    Read(PathBuf, std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Corrupt(p) => write!(f, "{} is not a JSON object (or the part asked for in it is not one)", p.display()),
            Error::Write(p, e) => write!(f, "{} cannot be written: {}", p.display(), e),
            Error::Busy(p) => write!(f, "{} was held by another program for more than {} s", p.display(), WAIT.as_secs()),
            Error::Read(p, e) => write!(f, "{} cannot be read: {}", p.display(), e),
        }
    }
}

impl std::error::Error for Error {}

/// The case of agentc00pr a timeline is inside of, when it is: the nearest folder above it
/// that holds a `case.json`, and the path of the timeline from that folder with forward
/// slashes (`processed/WS01/caarea/WS01.csv`). Nothing else decides it: a timeline outside
/// every case has none, whatever an environment variable names.
pub fn case_of(timeline: &Path) -> Option<(PathBuf, String)> {
    let full = std::path::absolute(timeline).ok()?;
    let mut folder = full.parent();
    while let Some(dir) = folder {
        if dir.join(CASE_MARK).is_file() {
            let rel = full.strip_prefix(dir).ok()?;
            let slot: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
            return Some((dir.to_path_buf(), slot.join("/")));
        }
        folder = dir.parent();
    }
    None
}

/// Where a tool keeps what it can compute again for one timeline of a case:
/// `<case>/cache/<tool>/<path of the timeline from the case folder>.json`
/// (`cache/caarea/processed/WS01/caarea/WS01.csv.json`). A part of the path that would
/// lead out of the folder (`..`) is written as `__`.
pub fn cache_file(case_dir: &Path, tool: &str, slot: &str) -> PathBuf {
    let mut p = case_dir.join(CACHE_DIR).join(tool);
    let parts: Vec<&str> = slot.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    for (i, part) in parts.iter().enumerate() {
        let part = if *part == ".." { "__" } else { part };
        p.push(if i + 1 == parts.len() { format!("{}.json", part) } else { part.to_string() });
    }
    p
}

fn parse(text: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

/// The text of a file, None when it is not there. No lock is taken.
///
/// Windows: while a writer holds its lock, reading the file through another handle fails
/// with `ERROR_LOCK_VIOLATION` (33), and opening it in the instant of the rename can fail
/// with `ERROR_SHARING_VIOLATION` (32) or access denied (5). A writing takes milliseconds:
/// the reading is tried again for [`READ_WAIT`]. (Expected from the documentation of
/// `LockFileEx`; not run.)
pub fn read_text(path: &Path) -> Result<Option<String>, Error> {
    let until = Instant::now() + READ_WAIT;
    loop {
        match std::fs::read_to_string(path) {
            Ok(t) => return Ok(Some(t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Err(Error::Corrupt(path.to_path_buf())),
            Err(e) if cfg!(windows) && Instant::now() < until && matches!(e.raw_os_error(), Some(5 | 32 | 33)) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(Error::Read(path.to_path_buf(), e)),
        }
    }
}

/// How long a file that does not parse must stay the same to be taken as broken, not as
/// one a writer is in the middle of.
const STILL: Duration = Duration::from_millis(150);

/// The whole of a file as a JSON object, None when the file is not there. A file that does
/// not parse is read again: while its content keeps changing a writer is in it (a file
/// system where a writing is not one step), and the reading goes on for [`READ_WAIT`]; one
/// that stays the same for [`STILL`] is what it is, [`Error::Corrupt`].
fn read_whole(path: &Path) -> Result<Option<Map<String, Value>>, Error> {
    let until = Instant::now() + READ_WAIT;
    let mut last: Option<(String, Instant)> = None;
    loop {
        let Some(text) = read_text(path)? else { return Ok(None) };
        if let Some(whole) = parse(&text) {
            return Ok(Some(whole));
        }
        let now = Instant::now();
        match &last {
            Some((seen, since)) if *seen == text => {
                if now.duration_since(*since) >= STILL {
                    return Err(Error::Corrupt(path.to_path_buf()));
                }
            }
            _ => last = Some((text, now)),
        }
        if now > until {
            return Err(Error::Corrupt(path.to_path_buf()));
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

/// The `"rev"` of a file: how many writings it has had. None when the file is not there or
/// does not read, 0 when it has none yet.
pub fn rev(path: &Path) -> Option<u64> {
    Some(read_whole(path).ok()??.get("rev").and_then(|r| r.as_u64()).unwrap_or(0))
}

/// The tool's object out of the whole of a file: the whole itself (`slot` None), or
/// `timelines[slot][tool]`.
fn part_of(whole: &Map<String, Value>, slot: Option<&str>, tool: &str, path: &Path) -> Result<Option<Map<String, Value>>, Error> {
    let Some(slot) = slot else { return Ok(Some(whole.clone())) };
    match whole.get("timelines").and_then(|t| t.get(slot)).and_then(|t| t.get(tool)) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m.clone())),
        Some(_) => Err(Error::Corrupt(path.to_path_buf())),
    }
}

/// A tool's object in a file: the whole of its own file (`slot` None), or
/// `timelines[slot][tool]` of the file of a case. None when the file or the object is not
/// there; [`Error::Corrupt`] when the file is there and is not what it should be.
pub fn read(path: &Path, slot: Option<&str>, tool: &str) -> Result<Option<Map<String, Value>>, Error> {
    let Some(whole) = read_whole(path)? else { return Ok(None) };
    part_of(&whole, slot, tool, path)
}

/// Changes the tool's object inside the whole of a file. True when the object is left with
/// nothing in it.
fn change_in(whole: &mut Map<String, Value>, slot: Option<&str>, tool: &str, change: &dyn Fn(&mut Map<String, Value>), path: &Path) -> Result<bool, Error> {
    let corrupt = || Error::Corrupt(path.to_path_buf());
    let Some(slot) = slot else {
        change(whole);
        return Ok(whole.is_empty());
    };
    let timelines = whole.entry("timelines".to_string()).or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(timelines) = timelines else { return Err(corrupt()) };
    let of_timeline = timelines.entry(slot.to_string()).or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(of_timeline) = of_timeline else { return Err(corrupt()) };
    let mut mine = match of_timeline.remove(tool) {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m,
        Some(_) => return Err(corrupt()),
    };
    change(&mut mine);
    let nothing = mine.is_empty();
    // an object left empty is not kept, and neither is the entry of a timeline no tool
    // keeps anything of
    if !nothing {
        of_timeline.insert(tool.to_string(), Value::Object(mine));
    }
    if of_timeline.is_empty() {
        timelines.remove(slot);
    }
    Ok(nothing)
}

/// `<file>.<tool>-tmp-<pid>-<n>`: a name no other writing of this process or of another has.
fn tmp_beside(path: &Path, tool: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}-tmp-{}-{}", tool, std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    PathBuf::from(tmp)
}

/// The whole text in the place of the file, or the file as it was: written beside it under
/// a name of its own, synced to the disk, and renamed over it. The folders above it are
/// made when they are not there.
pub fn write_whole(path: &Path, tool: &str, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty() && !d.is_dir()) {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = tmp_beside(path, tool);
    let done = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// Whether the path still names the file this handle has open.
#[cfg(unix)]
fn same_file(held: &std::fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (held.metadata(), std::fs::metadata(path)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// Whether the path still names the file this handle has open: the same volume serial
/// number and file index (`GetFileInformationByHandle`, declared here so that nothing
/// outside the standard library is needed; the standard library's own accessors for the two
/// numbers are not stable).
///
/// Not compiled or run by the author of this file: check it on Windows before relying on
/// it. A creation time cannot stand in for the file index: NTFS gives a file renamed over
/// another one the creation time of the one it replaced.
#[cfg(windows)]
fn same_file(held: &std::fs::File, path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        attributes: u32,
        creation: [u32; 2],
        access: [u32; 2],
        write: [u32; 2],
        volume: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(file: *mut std::ffi::c_void, info: *mut Info) -> i32;
    }
    let id = |f: &std::fs::File| {
        let mut info = Info::default();
        // SAFETY: a documented Win32 call that fills the struct it is given, for a handle
        // that is open for as long as `f` is borrowed.
        let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as *mut std::ffi::c_void, &mut info) };
        (ok != 0).then_some((info.volume, info.index_high, info.index_low))
    };
    match (id(held), std::fs::File::open(path).ok().as_ref().and_then(id)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(not(any(unix, windows)))]
fn same_file(_held: &std::fs::File, path: &Path) -> bool {
    path.is_file()
}

/// What a file holds the moment it is made, before its first writing.
fn first_text(slot: Option<&str>) -> String {
    match slot {
        Some(_) => format!("{{\"agentc00pr_file\":{},\"timelines\":{{}}}}", CASE_FORMAT),
        None => "{}".to_string(),
    }
}

/// Makes the file with its first content, unless it is there by now. Nobody ever sees it
/// half made: the content is written to a file of its own name beside it, and that file is
/// given the name too (a hard link, which fails when the name is taken), so of two makers
/// one wins and the other finds the file made. On a file system with no hard links (FAT,
/// exFAT) the file is made with `create_new` and then written: for that instant another
/// writer could find it empty, and would say it does not read.
fn make(path: &Path, tool: &str, text: &str) -> std::io::Result<()> {
    let tmp = tmp_beside(path, tool);
    let written = (|| {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists || path.is_file() => Ok(()),
        Err(_) => match std::fs::OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut f) => f.write_all(text.as_bytes()).and_then(|_| f.sync_all()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        },
    }
}

/// Change a tool's object in a file and write it, losing no writing of another program
/// (see the top of this file for how). `change` is given the tool's object as it is in the
/// file now (empty when new); everything else in the file stays as found, and so does every
/// key of the object that `change` does not touch. `change` may be called more than once.
///
/// [`Outcome::Unchanged`]: the change left the file as it is, or there was no file and
/// nothing to put in one (none is made to hold nothing).
/// [`Error::Corrupt`]: the file does not read; it is not written over.
/// [`Error::Busy`]: the lock was not had in [`WAIT`]; the caller keeps what it wanted to
/// write and tries at its next change.
pub fn update(path: &Path, slot: Option<&str>, tool: &str, change: &dyn Fn(&mut Map<String, Value>)) -> Result<Outcome, Error> {
    update_with(path, slot, tool, change, &|f| f.try_lock())
}

/// [`update`], with the way the lock is asked for given by the caller: the tests give one
/// that refuses, as a network share does.
pub fn update_with(path: &Path, slot: Option<&str>, tool: &str, change: &dyn Fn(&mut Map<String, Value>), try_lock: &dyn Fn(&std::fs::File) -> Result<(), std::fs::TryLockError>) -> Result<Outcome, Error> {
    let until = Instant::now() + WAIT;
    let cannot = |e: std::io::Error| Error::Write(path.to_path_buf(), e);
    let corrupt = || Error::Corrupt(path.to_path_buf());
    loop {
        if Instant::now() > until {
            return Err(Error::Busy(path.to_path_buf()));
        }
        // 1. the file, made when it is not there and there is something to keep in it
        // (opened for reading: that is enough for the lock, and all the handle is used for)
        let mut held = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut whole = parse(&first_text(slot)).unwrap_or_default();
                if change_in(&mut whole, slot, tool, change, path)? {
                    return Ok(Outcome::Unchanged);
                }
                make(path, tool, &first_text(slot)).map_err(cannot)?;
                continue;
            }
            Err(e) => return Err(Error::Read(path.to_path_buf(), e)),
        };
        // 2. the lock, on the file itself
        let mut locked = true;
        loop {
            match try_lock(&held) {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() > until {
                        return Err(Error::Busy(path.to_path_buf()));
                    }
                    std::thread::sleep(Duration::from_millis(3));
                }
                // the file system gives no locks (a network share): the writing is made
                // without one, and checked by reading back
                Err(std::fs::TryLockError::Error(_)) => {
                    locked = false;
                    break;
                }
            }
        }
        // the file locked is the one of before another writer's rename: again, on the new one
        if !same_file(&held, path) {
            continue;
        }
        // 3. read through the handle that holds the lock, change, write beside, rename over
        let mut before = String::new();
        if held.seek(std::io::SeekFrom::Start(0)).and_then(|_| held.read_to_string(&mut before)).is_err() {
            return Err(corrupt());
        }
        let was = parse(&before).ok_or_else(corrupt)?;
        let mut whole = was.clone();
        change_in(&mut whole, slot, tool, change, path)?;
        // the count of writings is the file's, not the change's
        if slot.is_some() {
            match was.get("rev") {
                Some(r) => whole.insert("rev".to_string(), r.clone()),
                None => whole.remove("rev"),
            };
        }
        if whole == was {
            return Ok(Outcome::Unchanged);
        }
        if slot.is_some() {
            whole.insert("rev".to_string(), Value::from(was.get("rev").and_then(|r| r.as_u64()).unwrap_or(0) + 1));
        }
        let mine = part_of(&whole, slot, tool, path)?;
        let text = serde_json::to_string_pretty(&Value::Object(whole)).map_err(|e| cannot(std::io::Error::other(e)))?;
        let tmp = tmp_beside(path, tool);
        let written = (|| {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()
        })();
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(cannot(e));
        }
        // (with no lock to hold the others off: not over a file that changed meanwhile)
        if !locked && read_text(path).ok().flatten().as_deref() != Some(before.as_str()) {
            let _ = std::fs::remove_file(&tmp);
            continue;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(cannot(e));
        }
        if locked {
            // the lock goes with `held`, here
            return Ok(Outcome::Written);
        }
        // no lock: read back. A writer that had read the file before this writing and put
        // its own in place just after took this one out: made again on what is there now
        if read(path, slot, tool).ok().flatten() == mine || (slot.is_none() && mine.as_ref().is_some_and(|m| m.is_empty())) {
            return Ok(Outcome::WrittenUnlocked);
        }
    }
}

// ---------------------------------------------------------------- one writer in a program

type Change = Box<dyn Fn(&mut Map<String, Value>) + Send>;

enum Ask {
    Change(Change),
    /// Write what waits now, and answer when it is done.
    Flush(std::sync::mpsc::Sender<()>),
}

struct Kept {
    /// The tool's object as last written or read, with the changes asked for since.
    snapshot: std::sync::Mutex<std::sync::Arc<Map<String, Value>>>,
    /// What went wrong, for whoever asks: each kind said once until a writing goes well.
    problems: std::sync::Mutex<Vec<Error>>,
    /// Changes asked for and not yet in the file.
    waiting: std::sync::atomic::AtomicUsize,
    /// Writings made, and whether one was made without a lock.
    writings: std::sync::atomic::AtomicU64,
    unlocked: std::sync::atomic::AtomicBool,
    /// Held by whoever is in the file: the writer thread, or a caller of `now`.
    in_file: std::sync::Mutex<()>,
}

/// The one writer of a tool's object in a file, inside one program.
///
/// A thread of its own owns the file. [`Keeper::change`] hands it a change and returns at
/// once: the change is in the snapshot already, and in the file a moment later. Changes
/// that come within [`PACE`] of the last writing go into the file together, in the order
/// they were asked for. [`Keeper::flush`] (and dropping the keeper) writes what waits and
/// returns when it is in the file. A writing that fails ([`Error::Busy`], a folder that
/// cannot be written) keeps its changes: they go with the next writing, and the failure is
/// there for [`Keeper::problems`].
pub struct Keeper {
    path: PathBuf,
    slot: Option<String>,
    tool: String,
    kept: std::sync::Arc<Kept>,
    tx: Option<std::sync::mpsc::Sender<Ask>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Keeper {
    /// The keeper of `tool`'s object in the file at `path` (`slot`: the timeline's key in
    /// the file of a case; None for the tool's own file). The object is read once, here.
    pub fn open(path: &Path, slot: Option<&str>, tool: &str) -> Keeper {
        use std::sync::{atomic, mpsc, Arc, Mutex};
        let first = read(path, slot, tool).ok().flatten().unwrap_or_default();
        let kept = Arc::new(Kept {
            snapshot: Mutex::new(Arc::new(first)),
            problems: Mutex::new(Vec::new()),
            waiting: atomic::AtomicUsize::new(0),
            writings: atomic::AtomicU64::new(0),
            unlocked: atomic::AtomicBool::new(false),
            in_file: Mutex::new(()),
        });
        let (tx, rx) = mpsc::channel::<Ask>();
        let (path_, slot_, tool_, kept_) = (path.to_path_buf(), slot.map(|s| s.to_string()), tool.to_string(), kept.clone());
        let thread = std::thread::Builder::new().name(format!("{}-state", tool)).spawn(move || {
            let mut queue: Vec<Change> = Vec::new();
            let mut last = Instant::now() - PACE;
            let write = |queue: &mut Vec<Change>, last: &mut Instant| {
                if queue.is_empty() {
                    return;
                }
                let _one = kept_.in_file.lock().unwrap_or_else(|e| e.into_inner());
                let after = Mutex::new(None);
                let done = update(&path_, slot_.as_deref(), &tool_, &|m| {
                    for change in queue.iter() {
                        change(m);
                    }
                    *after.lock().unwrap_or_else(|e| e.into_inner()) = Some(m.clone());
                });
                *last = Instant::now();
                match done {
                    Ok(outcome) => {
                        if outcome != Outcome::Unchanged {
                            kept_.writings.fetch_add(1, atomic::Ordering::SeqCst);
                        }
                        if outcome == Outcome::WrittenUnlocked {
                            kept_.unlocked.store(true, atomic::Ordering::SeqCst);
                        }
                        // what the file holds now, the changes of the other programs with it
                        // (unless more changes were asked for meanwhile: they are in the
                        // snapshot and not yet in the file)
                        let n = queue.len();
                        queue.clear();
                        let mut snapshot = kept_.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        if kept_.waiting.fetch_sub(n, atomic::Ordering::SeqCst) == n {
                            if let Some(m) = after.into_inner().unwrap_or_else(|e| e.into_inner()) {
                                *snapshot = Arc::new(m);
                            }
                        }
                        kept_.problems.lock().unwrap_or_else(|e| e.into_inner()).clear();
                    }
                    Err(e) => {
                        // the changes stay: they go with the next writing
                        let mut problems = kept_.problems.lock().unwrap_or_else(|e| e.into_inner());
                        if !problems.iter().any(|p| std::mem::discriminant(p) == std::mem::discriminant(&e)) {
                            problems.push(e);
                        }
                    }
                }
            };
            loop {
                // with nothing waiting, sleep until asked; with something, until its time
                let ask = if queue.is_empty() {
                    rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
                } else {
                    rx.recv_timeout((last + PACE).saturating_duration_since(Instant::now()))
                };
                match ask {
                    Ok(Ask::Change(c)) => queue.push(c),
                    Ok(Ask::Flush(done)) => {
                        write(&mut queue, &mut last);
                        let _ = done.send(());
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => write(&mut queue, &mut last),
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        write(&mut queue, &mut last);
                        return;
                    }
                }
            }
        });
        Keeper { path: path.to_path_buf(), slot: slot.map(|s| s.to_string()), tool: tool.to_string(), kept, tx: Some(tx), thread: thread.ok() }
    }

    /// The tool's object: as last written or read, with every change asked for since. The
    /// disk is not touched.
    pub fn snapshot(&self) -> std::sync::Arc<Map<String, Value>> {
        self.kept.snapshot.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Ask for a change. It is in the snapshot when this returns, and in the file within
    /// [`PACE`]; the disk is not waited for. The change is run again on what the file holds
    /// when it is written, so it must say what to change, not what the whole is.
    pub fn change(&self, change: impl Fn(&mut Map<String, Value>) + Send + 'static) {
        use std::sync::{atomic, Arc};
        {
            let mut snapshot = self.kept.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            let mut next = (**snapshot).clone();
            change(&mut next);
            *snapshot = Arc::new(next);
            self.kept.waiting.fetch_add(1, atomic::Ordering::SeqCst);
        }
        if let Some(tx) = &self.tx {
            let _ = tx.send(Ask::Change(Box::new(change)));
        }
    }

    /// Write what waits, now, and return when it is in the file (or has failed: see
    /// [`Keeper::problems`]).
    pub fn flush(&self) {
        let (done, wait) = std::sync::mpsc::channel();
        if self.tx.as_ref().is_some_and(|tx| tx.send(Ask::Flush(done)).is_ok()) {
            let _ = wait.recv();
        }
    }

    /// A change made by the caller itself, now, with its outcome: for a command that must
    /// know before it goes on. What waits is written first; while this is in the file the
    /// writer thread is not.
    pub fn now(&self, change: &dyn Fn(&mut Map<String, Value>)) -> Result<Outcome, Error> {
        self.flush();
        let _one = self.kept.in_file.lock().unwrap_or_else(|e| e.into_inner());
        let after = std::sync::Mutex::new(None);
        let done = update(&self.path, self.slot.as_deref(), &self.tool, &|m| {
            change(m);
            *after.lock().unwrap_or_else(|e| e.into_inner()) = Some(m.clone());
        })?;
        if let Some(m) = after.into_inner().unwrap_or_else(|e| e.into_inner()) {
            let mut snapshot = self.kept.snapshot.lock().unwrap_or_else(|e| e.into_inner());
            if self.kept.waiting.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                *snapshot = std::sync::Arc::new(m);
            }
        }
        Ok(done)
    }

    /// Whether every change asked for is in the file.
    pub fn settled(&self) -> bool {
        self.kept.waiting.load(std::sync::atomic::Ordering::SeqCst) == 0
    }

    /// What went wrong since this was last asked, each kind once.
    pub fn problems(&self) -> Vec<Error> {
        std::mem::take(&mut *self.kept.problems.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// How many writings this keeper has made.
    pub fn writings(&self) -> u64 {
        self.kept.writings.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether a writing was made without a lock (the folder gives none), once: the tool
    /// warns the first time this says so.
    pub fn wrote_unlocked(&self) -> bool {
        self.kept.unlocked.swap(false, std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        // the channel closed: the thread writes what waits and ends
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("casefile_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        v.sort();
        v
    }

    fn on_disk(path: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// One key written; true when the file was.
    fn set(path: &Path, slot: Option<&str>, tool: &str, key: &str, v: Value) -> Result<bool, Error> {
        update(path, slot, tool, &|m| {
            m.insert(key.to_string(), v.clone());
        })
        .map(|o| o != Outcome::Unchanged)
    }

    /// A lock asked for of a file system that gives none.
    fn refused(_: &std::fs::File) -> Result<(), std::fs::TryLockError> {
        Err(std::fs::TryLockError::Error(std::io::Error::from(std::io::ErrorKind::Unsupported)))
    }

    #[test]
    fn the_case_is_the_nearest_folder_above_with_a_case_json() {
        let d = folder("walk");
        let tool = d.join("processed").join("WS01").join("caarea");
        std::fs::create_dir_all(&tool).unwrap();
        assert_eq!(case_of(&tool.join("WS01.csv")), None);
        std::fs::write(d.join(CASE_MARK), "{}").unwrap();
        assert_eq!(case_of(&tool.join("WS01.csv")), Some((d.clone(), "processed/WS01/caarea/WS01.csv".to_string())));
        assert_eq!(case_of(&d.join("top.csv")), Some((d.clone(), "top.csv".to_string())));
        // a case inside the case is the nearer one
        std::fs::write(tool.join(CASE_MARK), "{}").unwrap();
        assert_eq!(case_of(&tool.join("WS01.csv")), Some((tool.clone(), "WS01.csv".to_string())));
        // a folder named like the mark is not one
        let other = folder("walk_dir");
        std::fs::create_dir_all(other.join(CASE_MARK)).unwrap();
        assert_eq!(case_of(&other.join("x.csv")), None);
        assert_eq!(cache_file(&d, "caarea", "processed/WS01/caarea/WS01.csv"), d.join("cache").join("caarea").join("processed").join("WS01").join("caarea").join("WS01.csv.json"));
        assert_eq!(cache_file(&d, "caarea", "../x.csv"), d.join("cache").join("caarea").join("__").join("x.csv.json"));
        for dir in [d, other] {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_tool_writes_its_own_object_and_leaves_the_rest_as_found() {
        let d = folder("parts");
        let file = d.join(CASE_FILE);
        // nothing to keep: no file is made
        assert_eq!(update(&file, Some("a.csv"), "caarea", &|_| {}).unwrap(), Outcome::Unchanged);
        assert!(!file.exists());
        assert_eq!(read(&file, Some("a.csv"), "caarea").unwrap(), None);
        assert!(set(&file, Some("a.csv"), "caarea", "window", json!({"view": "hunt"})).unwrap());
        assert_eq!(on_disk(&file), json!({"agentc00pr_file": 2, "rev": 1, "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}}}}}));
        assert!(!set(&file, Some("a.csv"), "caarea", "window", json!({"view": "hunt"})).unwrap(), "the same again is not a writing");
        assert_eq!(rev(&file), Some(1), "and does not count as one");
        std::fs::write(&file, r#"{"agentc00pr_file": 2, "unknown": [1, {"x": 2}], "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}, "later": 1}, "masstin": {"v": 1}}, "b.csv": {"faramir": {}}}}"#).unwrap();
        set(&file, Some("a.csv"), "caarea", "hunt", json!(3)).unwrap();
        set(&file, Some("b.csv"), "caarea", "x", json!(1)).unwrap();
        set(&file, Some("a.csv"), "masstin", "v", json!(2)).unwrap();
        assert_eq!(on_disk(&file), json!({"agentc00pr_file": 2, "rev": 3, "unknown": [1, {"x": 2}], "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}, "later": 1, "hunt": 3}, "masstin": {"v": 2}}, "b.csv": {"faramir": {}, "caarea": {"x": 1}}}}), "a file with no count yet starts one: three writings");
        // a change that puts its own count in the file does not move it
        update(&file, Some("a.csv"), "caarea", &|m| {
            m.insert("hunt".to_string(), json!(4));
        })
        .unwrap();
        assert_eq!(rev(&file), Some(4));
        assert_eq!(rev(&d.join("none")), None);
        // an object emptied is taken out, and the timeline with it when nothing else is in it
        update(&file, Some("b.csv"), "caarea", &|m| m.clear()).unwrap();
        assert_eq!(on_disk(&file)["timelines"]["b.csv"], json!({"faramir": {}}));
        // an own file: the whole object
        let own = d.join("WS01.caarea");
        set(&own, None, "caarea", "window", json!(1)).unwrap();
        std::fs::write(&own, r#"{"window": 1, "theirs": {"deep": [1]}}"#).unwrap();
        set(&own, None, "caarea", "hunt", json!(2)).unwrap();
        assert_eq!(on_disk(&own), json!({"window": 1, "theirs": {"deep": [1]}, "hunt": 2}), "a tool's own file is its object and nothing else: no count in it");
        assert_eq!(names(&d), ["WS01.caarea", CASE_FILE], "no lock file, no temporary file");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_that_does_not_read_is_never_written_over() {
        let d = folder("corrupt");
        let file = d.join(CASE_FILE);
        for broken in ["{\"timelines\": ", "[1, 2]", "", "{\"timelines\": 7}", "{\"timelines\": {\"a.csv\": {\"caarea\": [1]}}}"] {
            std::fs::write(&file, broken).unwrap();
            assert!(matches!(set(&file, Some("a.csv"), "caarea", "k", json!(1)), Err(Error::Corrupt(_))), "{broken}");
            assert_eq!(std::fs::read_to_string(&file).unwrap(), broken, "not a byte changed");
            assert_eq!(names(&d), [CASE_FILE]);
        }
        std::fs::write(&file, [0xff, 0xfe, 0x00]).unwrap();
        assert!(matches!(set(&file, Some("a.csv"), "caarea", "k", json!(1)), Err(Error::Corrupt(_))));
        assert!(matches!(read(&file, Some("a.csv"), "caarea"), Err(Error::Corrupt(_))));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_writer_waits_for_the_lock_and_says_busy_when_it_is_held_too_long() {
        let d = folder("busy");
        let file = d.join(CASE_FILE);
        set(&file, Some("a.csv"), "caarea", "k", json!(0)).unwrap();
        // held for a moment by somebody: the writer waits and writes
        let held = std::fs::File::open(&file).unwrap();
        held.lock().unwrap();
        let waiter = {
            let file = file.clone();
            std::thread::spawn(move || {
                let began = Instant::now();
                set(&file, Some("a.csv"), "caarea", "k", json!(1)).map(|_| began.elapsed())
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["k"], 0, "nothing is written while the lock is held");
        drop(held);
        let waited = waiter.join().unwrap().unwrap();
        assert!(waited >= Duration::from_millis(250), "{:?}", waited);
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["k"], 1);
        // held for good: busy after the wait, the file untouched, nothing left beside it
        let held = std::fs::File::open(&file).unwrap();
        held.lock().unwrap();
        let began = Instant::now();
        assert!(matches!(set(&file, Some("a.csv"), "caarea", "k", json!(2)), Err(Error::Busy(_))));
        assert!(began.elapsed() >= WAIT && began.elapsed() < WAIT + Duration::from_secs(3));
        drop(held);
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["k"], 1);
        assert_eq!(names(&d), [CASE_FILE]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn many_writers_at_once_lose_no_writing() {
        // eight threads, two tools, three timelines, each adding one to a number of its own
        // and to one all of them share: every single addition is there at the end
        let d = folder("threads");
        let file = d.join(CASE_FILE);
        const EACH: u64 = 60;
        let add = |m: &mut Map<String, Value>, key: &str| {
            let n = m.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
            m.insert(key.to_string(), json!(n + 1));
        };
        let threads: Vec<_> = (0..8u64)
            .map(|i| {
                let file = file.clone();
                std::thread::spawn(move || {
                    let tool = if i % 2 == 0 { "caarea" } else { "masstin" };
                    let slot = format!("t{}.csv", i % 3);
                    for _ in 0..EACH {
                        update(&file, Some(&slot), tool, &|m| add(m, &format!("own{}", i))).unwrap();
                        update(&file, Some("shared.csv"), tool, &|m| add(m, "all")).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let v = on_disk(&file);
        for i in 0..8u64 {
            let tool = if i % 2 == 0 { "caarea" } else { "masstin" };
            assert_eq!(v["timelines"][format!("t{}.csv", i % 3)][tool][format!("own{}", i)], EACH, "{v}");
        }
        assert_eq!(v["timelines"]["shared.csv"]["caarea"]["all"], 4 * EACH);
        assert_eq!(v["timelines"]["shared.csv"]["masstin"]["all"], 4 * EACH);
        assert_eq!(names(&d), [CASE_FILE], "no temporary file is left");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn where_the_folder_gives_no_lock_the_writing_is_still_made_and_says_so() {
        let d = folder("nolock");
        let file = d.join(CASE_FILE);
        let add = |m: &mut Map<String, Value>, key: &str| {
            let n = m.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
            m.insert(key.to_string(), json!(n + 1));
        };
        // made, written, and the outcome says there was no lock
        assert_eq!(update_with(&file, Some("a.csv"), "caarea", &|m| add(m, "n"), &refused).unwrap(), Outcome::WrittenUnlocked);
        assert_eq!(update_with(&file, Some("a.csv"), "caarea", &|m| add(m, "n"), &refused).unwrap(), Outcome::WrittenUnlocked);
        assert_eq!(update_with(&file, Some("a.csv"), "caarea", &|_| {}, &refused).unwrap(), Outcome::Unchanged);
        assert_eq!(on_disk(&file), json!({"agentc00pr_file": 2, "rev": 2, "timelines": {"a.csv": {"caarea": {"n": 2}}}}));
        // a file that does not read is still never written over
        let broken = d.join("broken.agentc00pr");
        std::fs::write(&broken, "{\"timelines\": ").unwrap();
        assert!(matches!(update_with(&broken, Some("a.csv"), "caarea", &|m| add(m, "n"), &refused), Err(Error::Corrupt(_))));
        assert_eq!(std::fs::read_to_string(&broken).unwrap(), "{\"timelines\": ");
        std::fs::remove_file(&broken).unwrap();
        // one writer after another, each on what the one before left: nothing lost
        for _ in 0..20 {
            update_with(&file, Some("a.csv"), "caarea", &|m| add(m, "n"), &refused).unwrap();
            update_with(&file, Some("a.csv"), "masstin", &|m| add(m, "n"), &refused).unwrap();
        }
        let v = on_disk(&file);
        assert_eq!((&v["timelines"]["a.csv"]["caarea"]["n"], &v["timelines"]["a.csv"]["masstin"]["n"]), (&json!(22), &json!(20)));
        // several at once with no lock: the file is whole at every moment and at the end,
        // every writer's object is there, and what each wrote last was read back before it
        // went on (the one thing no check without a lock can rule out, two writings in the
        // same instant, is what the warning is for)
        let threads: Vec<_> = (0..4u64)
            .map(|i| {
                let file = file.clone();
                std::thread::spawn(move || {
                    for n in 0..25u64 {
                        let key = format!("k{}", i);
                        assert_eq!(
                            update_with(&file, Some("b.csv"), &format!("tool{}", i), &|m| {
                                m.insert(key.clone(), json!(n));
                            }, &refused)
                            .unwrap(),
                            Outcome::WrittenUnlocked
                        );
                        assert!(read(&file, Some("b.csv"), "caarea").is_ok(), "a reader never finds half a file");
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let v = on_disk(&file);
        for i in 0..4u64 {
            assert!(v["timelines"]["b.csv"][format!("tool{}", i)][format!("k{}", i)].as_u64().is_some(), "{v}");
        }
        assert_eq!(v["timelines"]["a.csv"]["caarea"]["n"], 22);
        assert_eq!(names(&d), [CASE_FILE], "no temporary file is left");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_reader_tries_again_while_a_writer_is_in_the_file() {
        let d = folder("reader");
        let file = d.join(CASE_FILE);
        // a file system where a writing is not one step: half a file for a moment, then whole
        std::fs::write(&file, "{\"agentc00pr_file\": 2, \"timelines\": {\"a.csv\": {\"caa").unwrap();
        let writer = {
            let file = file.clone();
            std::thread::spawn(move || {
                for cut in [60, 80] {
                    std::thread::sleep(Duration::from_millis(60));
                    std::fs::write(&file, &r#"{"agentc00pr_file": 2, "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}}}}}"#[..cut]).unwrap();
                }
                std::thread::sleep(Duration::from_millis(60));
                std::fs::write(&file, r#"{"agentc00pr_file": 2, "timelines": {"a.csv": {"caarea": {"window": {"view": "hunt"}}}}}"#).unwrap();
            })
        };
        assert_eq!(read(&file, Some("a.csv"), "caarea").unwrap(), json!({"window": {"view": "hunt"}}).as_object().cloned());
        writer.join().unwrap();
        // a file that is broken and stays so is said after a moment, not after the whole wait
        std::fs::write(&file, "{\"timelines\": ").unwrap();
        let began = Instant::now();
        assert!(matches!(read(&file, Some("a.csv"), "caarea"), Err(Error::Corrupt(_))));
        assert!(began.elapsed() < Duration::from_millis(500), "{:?}", began.elapsed());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_keeper_is_the_one_writer_puts_changes_together_and_never_makes_its_caller_wait() {
        let d = folder("keeper");
        let file = d.join(CASE_FILE);
        std::fs::write(&file, r#"{"agentc00pr_file": 2, "timelines": {"a.csv": {"caarea": {"window": {"view": "timeline"}}, "masstin": {"v": 1}}}}"#).unwrap();
        let keeper = Keeper::open(&file, Some("a.csv"), "caarea");
        assert_eq!(keeper.snapshot().get("window"), Some(&json!({"view": "timeline"})), "read once, when opened");
        // somebody holds the file: asking for a change still returns at once, and the
        // snapshot has it
        let held = std::fs::File::open(&file).unwrap();
        held.lock().unwrap();
        let began = Instant::now();
        for n in 0..200u64 {
            keeper.change(move |m| {
                m.insert("n".to_string(), json!(n));
            });
        }
        let first = keeper.snapshot();
        assert!(began.elapsed() < Duration::from_millis(200), "two hundred changes asked for in {:?}", began.elapsed());
        assert_eq!(first.get("n"), Some(&json!(199)));
        assert!(!keeper.settled());
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"].get("n"), None, "nothing is in the file while it is held");
        // another program writes its part and a key of caarea's object before the keeper gets its turn
        drop(held);
        update(&file, Some("a.csv"), "masstin", &|m| {
            m.insert("v".to_string(), json!(2));
        })
        .unwrap();
        update(&file, Some("a.csv"), "caarea", &|m| {
            m.insert("theirs".to_string(), json!("kept"));
        })
        .unwrap();
        keeper.flush();
        assert!(keeper.settled() && keeper.problems().is_empty());
        let v = on_disk(&file);
        assert_eq!(v["timelines"]["a.csv"]["caarea"], json!({"window": {"view": "timeline"}, "theirs": "kept", "n": 199}));
        assert_eq!(v["timelines"]["a.csv"]["masstin"], json!({"v": 2}));
        assert!(keeper.writings() <= 3, "two hundred changes went into {} writings", keeper.writings());
        // the snapshot is swapped after the writing: it has what the other program wrote too,
        // and the one taken before is as it was
        assert_eq!(keeper.snapshot().get("theirs"), Some(&json!("kept")));
        assert_eq!(first.get("theirs"), None);
        // changes a moment apart: one writing every PACE at the most
        let before = keeper.writings();
        let began = Instant::now();
        while began.elapsed() < PACE * 3 {
            keeper.change(|m| {
                let n = m.get("ticks").and_then(|v| v.as_u64()).unwrap_or(0);
                m.insert("ticks".to_string(), json!(n + 1));
            });
            std::thread::sleep(Duration::from_millis(10));
        }
        let asked = keeper.snapshot().get("ticks").and_then(|v| v.as_u64()).unwrap();
        keeper.flush();
        assert!(asked > 20 && keeper.writings() - before <= 5, "{} changes, {} writings", asked, keeper.writings() - before);
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["ticks"], asked, "and none of them is lost");
        // the same asked again changes nothing: no writing
        let before = keeper.writings();
        keeper.change(|m| {
            m.insert("n".to_string(), json!(199));
        });
        keeper.flush();
        assert_eq!(keeper.writings(), before);
        // a change made now, with its outcome
        assert_eq!(keeper.now(&|m| {
            m.insert("now".to_string(), json!(true));
        })
        .unwrap(), Outcome::Written);
        assert_eq!(keeper.snapshot().get("now"), Some(&json!(true)));
        // dropped with a change waiting: it is written before the keeper is gone
        keeper.change(|m| {
            m.insert("last".to_string(), json!("word"));
        });
        drop(keeper);
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["last"], "word");
        // a file that cannot be written: the change stays in the snapshot, the problem is
        // said once, and it goes into the file when the file is put right
        let keeper = Keeper::open(&file, Some("a.csv"), "caarea");
        let good = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, "{\"timelines\": ").unwrap();
        keeper.change(|m| {
            m.insert("after".to_string(), json!(1));
        });
        keeper.flush();
        keeper.change(|m| {
            m.insert("after".to_string(), json!(2));
        });
        keeper.flush();
        let problems = keeper.problems();
        assert!(problems.len() == 1 && matches!(problems[0], Error::Corrupt(_)), "{:?}", problems);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "{\"timelines\": ", "never written over");
        assert_eq!(keeper.snapshot().get("after"), Some(&json!(2)));
        std::fs::write(&file, good).unwrap();
        keeper.flush();
        assert_eq!(on_disk(&file)["timelines"]["a.csv"]["caarea"]["after"], 2);
        assert!(keeper.settled());
        drop(keeper);
        assert_eq!(names(&d), [CASE_FILE]);
        let _ = std::fs::remove_dir_all(&d);
    }
}

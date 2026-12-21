//! The codes of what can go wrong in the window and in the commands that
//! do what the window does (`-a mark`, `view --rows`, `view --filter`…).
//!
//! A message carries its code between brackets, `[E-VIEW-STALE]`, the way
//! the rules' messages do (`[E-RULE-TIME-BASE]`): a text to look for in
//! docs/viewer.md, which has one entry per code, and a thing a program
//! that runs masstin can tell apart without reading the sentence. Every
//! code here is in that document and has a test that provokes it
//! (`every_code_is_documented` holds the first; the second is by hand).

/// The timeline changed on disk since the window read it.
pub const STALE: &str = "E-VIEW-STALE";
/// A row asked for is not in the file as it was read.
pub const ROW_GONE: &str = "E-VIEW-ROW-GONE";
/// A row has not the timeline's columns: it has no tail to write on.
pub const ROW_SHAPE: &str = "E-VIEW-ROW-SHAPE";
/// A row could not be read from its file.
pub const ROW_READ: &str = "E-VIEW-ROW-READ";
/// The timeline could not be written with a mark.
pub const MARK_WRITE: &str = "E-VIEW-MARK-WRITE";
/// A hunt is writing the timeline: no mark until it ends.
pub const MARK_HUNT: &str = "E-VIEW-MARK-HUNT";
/// A verdict that is not one of the four.
pub const MARK_VERDICT: &str = "E-VIEW-MARK-VERDICT";
/// `-a mark` without rows, or without anything to write on them.
pub const MARK_NOTHING: &str = "E-VIEW-MARK-NOTHING";
/// A note that a row of a CSV cannot hold as it is.
pub const MARK_NOTE: &str = "E-VIEW-MARK-NOTE";
/// A file that is not a masstin timeline.
pub const NOT_TIMELINE: &str = "E-VIEW-NOT-TIMELINE";
/// A timeline that cannot be opened or read.
pub const OPEN: &str = "E-VIEW-OPEN";
/// A record whose quote never closes: the rows after it are inside it.
pub const QUOTE: &str = "E-VIEW-QUOTE";
/// `--rows` that does not name rows.
pub const ROWS_OPTION: &str = "E-VIEW-ROWS";
/// `--event` that does not name an event.
pub const EVENT_OPTION: &str = "E-VIEW-EVENT";
/// `--filter` that does not name a filter of the timeline.
pub const FILTER_OPTION: &str = "E-VIEW-FILTER";
/// `--select` that does not name a row.
pub const SELECT_OPTION: &str = "E-VIEW-SELECT";
/// `--renderer` that is neither of the two.
pub const RENDERER: &str = "E-VIEW-RENDERER";
/// The window's own settings could not be kept.
pub const SETTINGS: &str = "E-VIEW-SETTINGS";
/// agentc00pr was not found on this machine.
pub const AGENT_MISSING: &str = "E-VIEW-AGENT-MISSING";
/// agentc00pr answered with an error, or could not be started.
pub const AGENT_FAILED: &str = "E-VIEW-AGENT-FAILED";
/// Nothing to hand to agentc00pr: no timeline open, or rows without an event.
pub const AGENT_NOTHING: &str = "E-VIEW-AGENT-NOTHING";
/// The one file of a timeline (or a case) is there and does not read.
pub const STATE_CORRUPT: &str = crate::timeline_file::E_CORRUPT;
/// The one file of a timeline (or a case) could not be written.
pub const STATE_WRITE: &str = crate::timeline_file::E_WRITE;
/// A file an older version left could not be taken into the one file.
pub const STATE_ADOPT: &str = crate::timeline_file::E_ADOPT;
/// Another program kept writing the one file.
pub const STATE_BUSY: &str = crate::timeline_file::E_BUSY;
/// `-a state --part` that names no part kept.
pub const STATE_PART: &str = crate::timeline_file::E_PART;
/// The file under the name a timeline would use is another timeline's.
pub const STATE_OTHER: &str = crate::timeline_file::E_OTHER;
/// A warning: the folder of the file gives no file locks (a network share).
pub const STATE_NOLOCK: &str = crate::timeline_file::E_NOLOCK;
/// A warning: a part of what is kept holds a value this masstin does not read.
pub const STATE_UNREAD: &str = crate::timeline_file::E_UNREAD;
/// `-a state --adopt`: the timeline already keeps the key a file would go under.
pub const STATE_ADOPT_KEPT: &str = crate::timeline_file::E_ADOPT_KEPT;
/// `-a state --adopt`: a file with nothing in it to take.
pub const STATE_ADOPT_EMPTY: &str = crate::timeline_file::E_ADOPT_EMPTY;
/// `-a state --adopt`: a file that is not one masstin keeps things in.
pub const STATE_ADOPT_NOT_MINE: &str = crate::timeline_file::E_ADOPT_NOT_MINE;
/// `-a state --adopt`: a report of the hunt, a document nothing reads back.
pub const STATE_ADOPT_DOCUMENT: &str = crate::timeline_file::E_ADOPT_DOCUMENT;
/// A timeline that takes more memory than the machine has free.
pub const MEMORY: &str = "E-VIEW-MEMORY";
/// OpenGL could not open the window and the CPU could not draw it either.
pub const WINDOW: &str = "E-VIEW-WINDOW";

/// Every code, with what it means in a line.
pub const ALL: &[(&str, &str)] = &[
    (STALE, "the timeline changed on disk since it was read"),
    (ROW_GONE, "a row asked for is not in the file as it was read"),
    (ROW_SHAPE, "a row has not the timeline's columns"),
    (ROW_READ, "a row could not be read from its file"),
    (MARK_WRITE, "the timeline could not be written with a mark"),
    (MARK_HUNT, "a hunt is writing the timeline"),
    (MARK_VERDICT, "a verdict that is not one of the four"),
    (MARK_NOTHING, "nothing to mark, or nothing to write"),
    (MARK_NOTE, "a note a row cannot hold as it is"),
    (NOT_TIMELINE, "a file that is not a masstin timeline"),
    (OPEN, "a timeline that cannot be opened or read"),
    (QUOTE, "a record whose quote never closes"),
    (ROWS_OPTION, "--rows that does not name rows"),
    (EVENT_OPTION, "--event that does not name an event"),
    (FILTER_OPTION, "--filter that does not name a filter"),
    (SELECT_OPTION, "--select that does not name a row"),
    (RENDERER, "--renderer that is neither glow nor software"),
    (SETTINGS, "the window's own settings could not be kept"),
    (AGENT_MISSING, "agentc00pr was not found"),
    (AGENT_FAILED, "agentc00pr answered with an error"),
    (AGENT_NOTHING, "nothing to hand to agentc00pr"),
    (STATE_CORRUPT, "the file of what is kept is there and does not read"),
    (STATE_WRITE, "the file of what is kept could not be written"),
    (STATE_ADOPT, "a file of an older version could not be taken into the one file"),
    (STATE_BUSY, "another program kept writing the file of what is kept"),
    (STATE_PART, "--part that names no part kept"),
    (STATE_OTHER, "the file under the name a timeline would use is another timeline's"),
    (STATE_NOLOCK, "a warning: the folder gives no file locks, so two programs saving at once could lose a change"),
    (STATE_UNREAD, "a warning: a part of what is kept holds a value this masstin does not read; it is left as found and the rest is used"),
    (STATE_ADOPT_KEPT, "--adopt: the timeline already keeps that key, which is never written over"),
    (STATE_ADOPT_EMPTY, "--adopt: a file with nothing in it to take"),
    (STATE_ADOPT_NOT_MINE, "--adopt: a file that is not one masstin keeps things in"),
    (STATE_ADOPT_DOCUMENT, "--adopt: a report of the hunt, a document masstin never reads back"),
    (MEMORY, "a timeline that does not fit in the memory that is free"),
    (WINDOW, "neither OpenGL nor the CPU could open the window"),
];

/// A message with its code in front: `[E-VIEW-STALE] the text`.
pub fn msg(code: &str, text: impl AsRef<str>) -> String {
    format!("[{}] {}", code, text.as_ref())
}

/// The same as an I/O error.
pub fn io(code: &str, text: impl AsRef<str>) -> std::io::Error {
    std::io::Error::other(msg(code, text))
}

/// The code a message carries, if it carries one of these.
pub fn of(message: &str) -> Option<&'static str> {
    let a = message.find("[E-")?;
    let rest = &message[a + 1..];
    let b = rest.find(']')?;
    ALL.iter().map(|(c, _)| *c).find(|c| *c == &rest[..b])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_carries_its_code() {
        assert_eq!(msg(STALE, "changed"), "[E-VIEW-STALE] changed");
        assert_eq!(of("cannot write: [E-VIEW-STALE] changed"), Some(STALE));
        assert_eq!(of(&io(ROW_GONE, "line 9").to_string()), Some(ROW_GONE));
        assert_eq!(of("no code here"), None);
        assert_eq!(of("[E-RULE-TIME-BASE] another family"), None);
        assert_eq!(of("[E-VIEW-STALE"), None);
    }

    /// One entry per code in the manual, each code once in the list, and
    /// no code in the manual that the window does not have.
    #[test]
    fn every_code_is_documented() {
        let doc = include_str!("../../docs/viewer.md");
        for (k, (code, what)) in ALL.iter().enumerate() {
            assert!(code.starts_with("E-VIEW-") && code.chars().all(|c| c.is_ascii_uppercase() || c == '-'), "{code}");
            assert!(!what.is_empty());
            assert!(!ALL[..k].iter().any(|(c, _)| c == code), "{code} twice");
            assert!(doc.contains(&format!("| `{}` |", code)), "{code} has no entry in docs/viewer.md");
        }
        let mut at = 0;
        while let Some(k) = doc[at..].find("`E-VIEW-") {
            let rest = &doc[at + k + 1..];
            let code = &rest[..rest.find('`').unwrap()];
            assert!(ALL.iter().any(|(c, _)| *c == code), "docs/viewer.md names {code}, which the window does not have");
            at += k + 1;
        }
    }
}

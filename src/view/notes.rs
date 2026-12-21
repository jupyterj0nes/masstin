//! The analyst's free notes: on a host, on a connection, or on the case
//! itself. Rows have their own `notes` column in the CSV; these are the
//! ones that have no row to live in. Kept under `notes` in the one file of
//! the timeline or in the case (see `case`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoteTarget {
    Free,
    Host(String),
    Edge { src: String, dst: String, user: String },
}

impl NoteTarget {
    pub fn label(&self) -> String {
        match self {
            NoteTarget::Free => "the case".to_string(),
            NoteTarget::Host(h) => h.clone(),
            NoteTarget::Edge { src, dst, user } => {
                if user.is_empty() {
                    format!("{} -> {}", src, dst)
                } else {
                    format!("{} -> {} as {}", src, dst, user)
                }
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Note {
    /// UTC, `YYYY-MM-DD HH:MM:SS`
    pub when: String,
    pub target: NoteTarget,
    pub text: String,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Notes {
    #[serde(skip)]
    pub path: PathBuf,
    #[serde(default)]
    pub notes: Vec<Note>,
}

impl Notes {
    pub fn add(&mut self, target: NoteTarget, text: &str) {
        self.notes.push(Note { when: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(), target, text: text.trim().to_string() });
    }

    /// The notes on one host (by name).
    pub fn on_host<'a>(&'a self, host: &'a str) -> impl Iterator<Item = &'a Note> + 'a {
        self.notes.iter().filter(move |n| matches!(&n.target, NoteTarget::Host(h) if h.eq_ignore_ascii_case(host)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_round_trip_as_json() {
        let mut n = Notes::default();
        n.add(NoteTarget::Host("SRV01".into()), "  pivot box  ");
        n.add(NoteTarget::Free, "first look");
        let back: Notes = serde_json::from_str(&serde_json::to_string(&n).unwrap()).unwrap();
        assert_eq!(back.notes.len(), 2);
        assert_eq!(back.notes[0].text, "pivot box");
        assert_eq!(back.on_host("srv01").count(), 1);
        assert_eq!(back.notes[1].target.label(), "the case");
    }
}

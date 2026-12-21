//! Reading what is kept part by part, and writing it back with what did
//! not read.
//!
//! What masstin keeps of a timeline is JSON that several builds of masstin
//! write over time. Read whole into the types of one build, one value of
//! another type, or a word of an enumeration a later build added, made the
//! whole object unreadable: nothing of it was used and nothing was written.
//!
//! Here a value is read by its parts: the fields of an object that has a
//! default for each (`good_fields`), the items of a list (`good_items`),
//! the entries of a table (`good_entries`). A part that does not read is
//! set aside ([`Unread`]: where it is, the JSON as found, why) and the
//! rest is used. Each is said once with `E-VIEW-STATE-UNREAD`.
//!
//! Writing puts the parts set aside back as they were found ([`weave`]):
//! what this build wrote of a value, with the parts of the value as it was
//! read that this build did not read or does not know (a field of a later
//! build) kept as found. So a later build finds them intact.
//!
//! Example: `"story": {"title": "the intrusion", "timing": "Fast", "pace":
//! 2}` read by a build that knows `Fixed` and `Compressed`: the title is
//! used, `story.timing` is set aside (the story plays with the default
//! timing), and a save after the title is changed writes `{"title": "new",
//! "timing": "Fast", "pace": 2, …the other fields…}`.

use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

pub use crate::timeline_file::E_UNREAD;

/// A part of what is kept that this build could not read.
#[derive(Clone, Debug, PartialEq)]
pub struct Unread {
    /// where it is inside the value read: `timing`, `views[2]`,
    /// `steps.WS01.csv:9`, `[3]` (an item of a list read at its root), or
    /// empty for the whole value
    pub path: String,
    /// the JSON as it was found
    pub value: Value,
    /// what the reader said of it
    pub why: String,
}

/// The path of a field of an object at `at`.
pub fn field(at: &str, key: &str) -> String {
    if at.is_empty() {
        key.to_string()
    } else {
        format!("{at}.{key}")
    }
}

/// The path of an item of a list at `at`.
pub fn item(at: &str, i: usize) -> String {
    format!("{at}[{i}]")
}

/// `key` and a path inside it as one name: `views.views[2]`, `notes[3]`, `story`.
pub fn named(key: &str, path: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else if path.starts_with('[') {
        format!("{key}{path}")
    } else {
        format!("{key}.{path}")
    }
}

/// Whether a value reads as a `T`: None when it does, else what the reader says.
pub fn reads<T: DeserializeOwned>() -> impl Fn(&Value) -> Option<String> {
    |v: &Value| T::deserialize(v).err().map(|e| e.to_string())
}

/// A check of a value: None when it reads.
pub type Check<'a> = &'a dyn Fn(&Value) -> Option<String>;
/// A look inside a field that does not read whole: the part of it that
/// reads (what does not is added to the list), or None to set it aside whole.
pub type Inside<'a> = &'a dyn Fn(&str, &Value, &str, &mut Vec<Unread>) -> Option<Value>;

/// For a field with no parts to look into.
pub fn whole(_: &str, _: &Value, _: &str, _: &mut Vec<Unread>) -> Option<Value> {
    None
}

fn one(key: &str, value: Value) -> Value {
    let mut m = Map::new();
    m.insert(key.to_string(), value);
    Value::Object(m)
}

/// The items of a list that read, in their order. A value that is not a
/// list is set aside whole, and the list is empty.
pub fn good_items(v: &Value, at: &str, reads: Check, unread: &mut Vec<Unread>) -> Value {
    let Some(list) = v.as_array() else {
        unread.push(Unread { path: at.to_string(), value: v.clone(), why: "it is not a list".to_string() });
        return Value::Array(Vec::new());
    };
    let mut good = Vec::with_capacity(list.len());
    for (i, x) in list.iter().enumerate() {
        match reads(x) {
            None => good.push(x.clone()),
            Some(why) => unread.push(Unread { path: item(at, i), value: x.clone(), why }),
        }
    }
    Value::Array(good)
}

/// The entries of a table (an object of any keys) that read. A value that
/// is not an object is set aside whole, and the table is empty.
pub fn good_entries(v: &Value, at: &str, reads: Check, unread: &mut Vec<Unread>) -> Value {
    let Some(table) = v.as_object() else {
        unread.push(Unread { path: at.to_string(), value: v.clone(), why: "it is not an object".to_string() });
        return Value::Object(Map::new());
    };
    let mut good = Map::new();
    for (k, x) in table {
        match reads(x) {
            None => {
                good.insert(k.clone(), x.clone());
            }
            Some(why) => unread.push(Unread { path: field(at, k), value: x.clone(), why }),
        }
    }
    Value::Object(good)
}

/// The fields of an object that read, for a type with a default for every
/// field: `reads` says whether an object reads as the type, and is asked
/// for each field alone. A field that does not read is looked into with
/// `inside`, and set aside whole when that gives nothing that reads. A
/// value that is not an object is set aside whole, and the object is empty.
pub fn good_fields(v: &Value, at: &str, reads: Check, inside: Inside, unread: &mut Vec<Unread>) -> Value {
    let Some(object) = v.as_object() else {
        unread.push(Unread { path: at.to_string(), value: v.clone(), why: "it is not an object".to_string() });
        return Value::Object(Map::new());
    };
    if reads(v).is_none() {
        return v.clone();
    }
    let mut good = Map::new();
    for (k, x) in object {
        let Some(why) = reads(&one(k, x.clone())) else {
            good.insert(k.clone(), x.clone());
            continue;
        };
        let here = field(at, k);
        let before = unread.len();
        match inside(k, x, &here, unread).filter(|part| reads(&one(k, part.clone())).is_none()) {
            Some(part) => {
                good.insert(k.clone(), part);
            }
            None => {
                unread.truncate(before);
                unread.push(Unread { path: here, value: x.clone(), why });
            }
        }
    }
    Value::Object(good)
}

/// The value read as a `T` after its parts that do not read were taken
/// out (`good`); should it still not read, the whole is set aside and the
/// default is used.
pub fn typed<T: DeserializeOwned + Default>(raw: &Value, good: Value, unread: &mut Vec<Unread>) -> T {
    match serde_json::from_value(good) {
        Ok(t) => t,
        Err(e) => {
            unread.clear();
            unread.push(Unread { path: String::new(), value: raw.clone(), why: e.to_string() });
            T::default()
        }
    }
}

/// A value in a few characters, for a message.
pub fn short(v: &Value) -> String {
    let s = v.to_string();
    match s.char_indices().nth(80) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s,
    }
}

/// The line that says a part was not read: its code, where it is kept,
/// the key and the path, the value, why, and what happens to it.
pub fn warning(place: &str, key: &str, u: &Unread) -> String {
    format!("[{}] {}: `{}` holds a value this masstin does not read ({}): {}. It is left as it is and written back as found; the rest of what is kept is in use, and a change made to this part in this masstin is not kept", E_UNREAD, place, named(key, &u.path), u.why, short(&u.value))
}

/// Where a key of a timeline is kept, for the line of [`warning`], when
/// only the timeline is known.
pub fn kept_of(timeline: &str) -> String {
    format!("what is kept of {timeline}")
}

/// Says the parts of a key that did not read, each once in this process.
pub fn say(timeline: &str, key: &str, unread: &[Unread]) {
    for u in unread {
        say_once(&warning(&kept_of(timeline), key, u));
    }
}

/// Says a line on the console once in this process.
pub fn say_once(line: &str) {
    static SAID: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    if !said.iter().any(|s| s == line) {
        said.push(line.to_string());
        eprintln!("masstin: {line}");
    }
}

/// What to write for a value: `new`, what this build has of it now, with
/// everything of `old` (the JSON as it was read) that this build did not
/// read or does not know kept as found. `base` is what this build
/// understood of `old` when it read it (the typed value, written out), so
/// that what changed since is told from what was never read:
///
/// - a part at one of the `unread` paths is always `old`'s;
/// - a part that is as it was read (`new` equal to `base`) is `old`'s, in
///   `old`'s own writing (numbers and absent fields are not rewritten);
/// - an object: `new`'s fields, each woven with `old`'s; a field of `old`
///   that `base` has not (one this build does not know, or one set aside)
///   is kept; one that `base` has and `new` has not was removed, and goes;
/// - a list: an item of `new` that is one `base` had is `old`'s item as
///   found, wherever it is now; an item that is none of them is woven with
///   the one that was at its place when that one is nowhere else (an item
///   changed where it is keeps the fields this build does not know; one
///   changed and moved at once is written as this build has it); the items
///   set aside go back at the places they had;
/// - anything else is `new`.
pub fn weave(old: &Value, new: Value, base: &Value, unread: &[Unread]) -> Value {
    let paths: std::collections::HashSet<&str> = unread.iter().map(|u| u.path.as_str()).collect();
    woven(old, new, base, "", &paths)
}

fn woven(old: &Value, new: Value, base: &Value, at: &str, unread: &std::collections::HashSet<&str>) -> Value {
    if unread.contains(at) || new == *base {
        return old.clone();
    }
    match (old, new, base) {
        (Value::Object(o), Value::Object(n), Value::Object(b)) => {
            // (in the order the file had them, then what is new)
            let mut n = n;
            let mut out = Map::new();
            for (k, ox) in o {
                let here = field(at, k);
                match (n.remove(k), b.get(k)) {
                    (Some(x), Some(bx)) => out.insert(k.clone(), woven(ox, x, bx, &here, unread)),
                    (Some(_), None) if unread.contains(here.as_str()) => out.insert(k.clone(), ox.clone()),
                    (Some(x), None) => out.insert(k.clone(), x),
                    (None, bx) if bx.is_none() || unread.contains(here.as_str()) => out.insert(k.clone(), ox.clone()),
                    (None, _) => None,
                };
            }
            out.extend(n);
            Value::Object(out)
        }
        (Value::Array(o), Value::Array(n), Value::Array(b)) => {
            // the items of `old` that were read, in order, are the items of `base`
            let aside: Vec<usize> = (0..o.len()).filter(|i| unread.contains(item(at, *i).as_str())).collect();
            let read: Vec<usize> = (0..o.len()).filter(|i| !aside.contains(i)).collect();
            let mut out: Vec<Value> = if read.len() != b.len() {
                n
            } else {
                let mut used = vec![false; b.len()];
                let mut out: Vec<Option<Value>> = vec![None; n.len()];
                for (i, x) in n.iter().enumerate() {
                    let same = |j: &usize| !used[*j] && b[*j] == *x;
                    if let Some(j) = Some(i).filter(|j| *j < b.len()).filter(same).or_else(|| (0..b.len()).find(same)) {
                        used[j] = true;
                        out[i] = Some(o[read[j]].clone());
                    }
                }
                n.into_iter()
                    .enumerate()
                    .map(|(i, x)| match out[i].take() {
                        Some(found) => found,
                        // changed where it was: the item that was at its place, when no item of now is that one
                        None if i < b.len() && !used[i] => woven(&o[read[i]], x, &b[i], &item(at, read[i]), unread),
                        None => x,
                    })
                    .collect()
            };
            for i in aside {
                let at = i.min(out.len());
                out.insert(at, o[i].clone());
            }
            Value::Array(out)
        }
        (_, new, _) => new,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use serde_json::json;

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    enum Colour {
        Red,
        Green,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    struct Inner {
        on: bool,
        colour: Colour,
    }

    impl Default for Inner {
        fn default() -> Self {
            Inner { on: true, colour: Colour::Red }
        }
    }

    #[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize)]
    #[serde(default)]
    struct Kept {
        title: String,
        count: u32,
        colour: Option<Colour>,
        inner: Inner,
        list: Vec<Inner>,
        table: std::collections::BTreeMap<String, Inner>,
    }

    fn read(raw: &Value) -> (Kept, Vec<Unread>) {
        let mut unread = Vec::new();
        let none: Inside = &whole;
        let good = good_fields(
            raw,
            "",
            &reads::<Kept>(),
            &|k, v, at, u| match k {
                "inner" => Some(good_fields(v, at, &reads::<Inner>(), none, u)),
                "list" => Some(good_items(v, at, &reads::<Inner>(), u)),
                "table" => Some(good_entries(v, at, &reads::<Inner>(), u)),
                _ => None,
            },
            &mut unread,
        );
        let kept = typed(raw, good, &mut unread);
        (kept, unread)
    }

    fn paths(unread: &[Unread]) -> Vec<&str> {
        unread.iter().map(|u| u.path.as_str()).collect()
    }

    fn write(raw: &Value, was: &Kept, unread: &[Unread], now: &Kept) -> Value {
        weave(raw, serde_json::to_value(now).unwrap(), &serde_json::to_value(was).unwrap(), unread)
    }

    #[test]
    fn a_value_that_reads_whole_has_nothing_set_aside_and_is_written_back_as_found() {
        let raw = json!({"title": "t", "count": 3, "inner": {"on": false}, "list": [{"colour": "Green"}]});
        let (kept, unread) = read(&raw);
        assert!(unread.is_empty());
        assert_eq!((kept.title.as_str(), kept.count, kept.inner.on, kept.list.len()), ("t", 3, false, 1));
        // nothing changed: the JSON as found, not the one with every default written out
        assert_eq!(write(&raw, &kept, &unread, &kept), raw);
    }

    #[test]
    fn a_word_of_an_enumeration_this_build_has_not_is_set_aside_and_the_rest_is_read() {
        let raw = json!({"title": "t", "colour": "Blue", "count": 2});
        let (kept, unread) = read(&raw);
        assert_eq!((kept.title.as_str(), kept.count, kept.colour.clone()), ("t", 2, None));
        assert_eq!(paths(&unread), ["colour"]);
        assert_eq!(unread[0].value, json!("Blue"));
        assert!(unread[0].why.contains("Blue"), "{}", unread[0].why);
        // written after a change of something else: the word is there as found
        let mut now = kept.clone();
        now.title = "new".into();
        let out = write(&raw, &kept, &unread, &now);
        assert_eq!((out["title"].clone(), out["colour"].clone(), out["count"].clone()), (json!("new"), json!("Blue"), json!(2)));
        // and even after a change of that very field in this build
        now.colour = Some(Colour::Green);
        assert_eq!(write(&raw, &kept, &unread, &now)["colour"], "Blue");
    }

    #[test]
    fn a_value_of_another_type_is_set_aside_at_the_depth_it_is_at() {
        let raw = json!({"title": 7, "count": "three", "inner": {"on": "yes", "colour": "Green"}, "list": [{"on": true}, {"colour": 4}, 9, {"on": false}], "table": {"a": {"on": true}, "b": 5}});
        let (kept, unread) = read(&raw);
        let mut set_aside = paths(&unread);
        set_aside.sort();
        assert_eq!(set_aside, ["count", "inner.on", "list[1]", "list[2]", "table.b", "title"]);
        assert_eq!(kept.title, "");
        assert_eq!(kept.inner, Inner { on: true, colour: Colour::Green }, "the field of the inner object that reads is used");
        assert_eq!(kept.list, vec![Inner { on: true, colour: Colour::Red }, Inner { on: false, colour: Colour::Red }]);
        assert_eq!(kept.table.len(), 1);
        // unchanged: as found
        assert_eq!(write(&raw, &kept, &unread, &kept), raw);
        // an item added, one removed, an entry added: the items set aside go back where they were
        let mut now = kept.clone();
        now.list.remove(0);
        now.list.push(Inner { on: true, colour: Colour::Green });
        now.table.insert("c".into(), Inner::default());
        now.inner.colour = Colour::Red;
        let out = write(&raw, &kept, &unread, &now);
        assert_eq!(out["list"], json!([{"on": false}, {"colour": 4}, 9, {"on": true, "colour": "Green"}]));
        assert_eq!(out["table"], json!({"a": {"on": true}, "b": 5, "c": {"on": true, "colour": "Red"}}));
        assert_eq!(out["inner"], json!({"on": "yes", "colour": "Red"}));
        assert_eq!((out["title"].clone(), out["count"].clone()), (json!(7), json!("three")));
    }

    #[test]
    fn a_field_of_a_later_build_is_kept_at_every_depth() {
        let raw = json!({"title": "t", "later": {"deep": [1]}, "inner": {"on": false, "glow": 0.5}, "list": [{"on": true, "tag": "x"}, {"on": false, "tag": "y"}], "table": {"a": {"on": true, "tag": "z"}}});
        let (kept, unread) = read(&raw);
        assert!(unread.is_empty(), "a field nobody knows is not something that does not read");
        // a change next to each of them
        let mut now = kept.clone();
        now.title = "new".into();
        now.inner.on = true;
        now.list[1].colour = Colour::Green;
        now.table.get_mut("a").unwrap().on = false;
        let out = write(&raw, &kept, &unread, &now);
        assert_eq!(out["later"], json!({"deep": [1]}));
        assert_eq!(out["inner"], json!({"on": true, "glow": 0.5, "colour": "Red"}));
        assert_eq!(out["list"], json!([{"on": true, "tag": "x"}, {"on": false, "tag": "y", "colour": "Green"}]), "the item not changed is as found, the changed one keeps its field");
        assert_eq!(out["table"]["a"], json!({"on": false, "tag": "z", "colour": "Red"}));
        // an entry of the table removed in this build goes, with its unknown field
        now.table.clear();
        assert_eq!(write(&raw, &kept, &unread, &now)["table"], json!({}));
        // an item of the list moved keeps what it had
        let mut now = kept.clone();
        now.list.swap(0, 1);
        assert_eq!(write(&raw, &kept, &unread, &now)["list"], json!([{"on": false, "tag": "y"}, {"on": true, "tag": "x"}]));
    }

    #[test]
    fn a_value_that_is_not_what_holds_the_parts_is_set_aside_whole() {
        for raw in [json!([1, 2, 3]), json!("text"), json!(7)] {
            let (kept, unread) = read(&raw);
            assert_eq!(kept, Kept::default());
            assert_eq!(paths(&unread), [""]);
            let mut now = kept.clone();
            now.title = "typed in this build".into();
            assert_eq!(write(&raw, &kept, &unread, &now), raw, "never replaced by what this build has");
        }
        // a list where a table should be, a number where a list should be
        let raw = json!({"list": 5, "table": [1], "title": "t"});
        let (kept, unread) = read(&raw);
        assert_eq!(paths(&unread), ["list", "table"]);
        assert_eq!(kept.title, "t");
        let mut now = kept.clone();
        now.list.push(Inner::default());
        now.title = "n".into();
        let out = write(&raw, &kept, &unread, &now);
        assert_eq!((out["list"].clone(), out["table"].clone(), out["title"].clone()), (json!(5), json!([1]), json!("n")));
    }

    #[test]
    fn the_line_names_the_place_the_key_the_value_and_why() {
        let u = Unread { path: "views[2]".into(), value: json!({"name": "x", "style": {"color_by": "Blue"}}), why: "unknown variant `Blue`".into() };
        let line = warning("/ev/WS01.masstin", "views", &u);
        assert!(line.starts_with("[E-VIEW-STATE-UNREAD] /ev/WS01.masstin: `views.views[2]` holds a value this masstin does not read (unknown variant `Blue`): {\"name\":\"x\""), "{line}");
        assert!(line.contains("written back as found"), "{line}");
        assert_eq!((named("notes", "[3]"), named("story", ""), named("story", "look.accent")), ("notes[3]".to_string(), "story".to_string(), "story.look.accent".to_string()));
        assert!(short(&json!("x".repeat(200))).chars().count() <= 81);
    }
}

//! A hive with cells that are not what they say.
//!
//! The registry reader stops, with a panic, on the first cell it cannot read:
//! a key whose signature is gone, a list of subkeys that points outside the
//! file, a value whose header is cut. Caught where a technique runs, that
//! leaves the technique without anything it would have read from that hive.
//!
//! Here the tree is walked once, from the root, asking the reader itself
//! whether it can read each key. What it cannot read is taken out of the list
//! that points to it, in a copy of the hive held in memory: a key out of its
//! parent's list of subkeys, a value out of its key's list of values. The
//! reader then finds a tree it can walk whole, and the techniques read what
//! is left. The evidence file is never written.
//!
//! A key that is taken out takes with it everything below it, and so does a
//! list of subkeys that is not one: but the keys below are often whole. Each
//! key says which key is its parent, so they are looked for among the cells
//! of the hive, the ones the walk did not reach and the reader reads, and put
//! back: under their parent when it was read, or under a key written in its
//! place, with the name the damaged one still shows, when it was not. What is
//! written for that (a list, a key) goes after the end of the hive, in a bin
//! of its own.
//!
//! This is only done for a hive on which a technique has already stopped.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;

use nt_hive2::{CleanHive, Hive, HiveParseMode, KeyNodeWithMagic, Offset};

thread_local! {
    /// The reader is being asked what it can read: a cell it stops on is an
    /// answer, not something to say.
    static PROBING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// `true` while this thread is finding the cells of a hive that cannot be
/// read. The panics raised then are the reader's way of saying no, one for
/// each such cell: the program's panic hook leaves them out.
pub fn probing() -> bool {
    PROBING.with(|p| p.get())
}

/// The size of the base block: cell offsets count from its end.
const BASE: usize = 4096;
/// The size bins are a multiple of.
const BIN: usize = 4096;
/// "No list": the offset a key without subkeys or values carries.
const NONE: u32 = u32::MAX;
/// More values than a key has: a count that is itself damage.
const MAX_VALUES: u32 = 100_000;

// Where things are in a key cell (the four bytes of the cell's size included).
const NK_FLAGS: usize = 6;
const NK_TIME: usize = 8;
const NK_PARENT: usize = 20;
const NK_SUBKEYS: usize = 24;
const NK_SUBKEYS_LIST: usize = 32;
const NK_VALUES: usize = 40;
const NK_VALUES_LIST: usize = 44;
const NK_NAME_LEN: usize = 76;
const NK_NAME: usize = 80;
/// The name of a key is written one byte for each character.
const NK_ASCII_NAME: u16 = 0x20;
/// How many times the cells are gone through for keys the walk did not reach.
const ROUNDS: usize = 8;
/// How many keys in a row can each be the one written in place of a parent.
const MEND_DEPTH: usize = 4;
/// The most keys one list written here holds.
const LIST_ITEMS: usize = 1000;

/// What was taken out so that the rest can be read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Repaired {
    /// Keys that could not be read, with everything below them.
    pub keys: usize,
    /// Values that could not be read, of keys that are kept.
    pub values: usize,
    /// Lists that could not be read: the subkeys, or the values, of that key are lost.
    pub lists: usize,
    /// Keys that were read.
    pub kept: usize,
    /// Of the keys read, the ones the walk did not reach and were put back by
    /// the parent they name.
    pub found: usize,
    /// Keys written in place of a parent that could not be read.
    pub stand_ins: usize,
    /// Whether the work allowed for one hive ran out: what was not tried by then is left out.
    pub cut_short: bool,
}

impl Repaired {
    pub fn anything(&self) -> bool {
        self.keys + self.values + self.lists > 0
    }
}

impl std::fmt::Display for Repaired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} keys, {} values and {} lists left out; {} keys read", self.keys, self.values, self.lists, self.kept)?;
        if self.found > 0 {
            write!(f, ", {} of them put back by the parent they name; {} written in place of a key that could not be read", self.found, self.stand_ins)?;
        }
        if self.cut_short {
            write!(f, "; the work allowed for one hive ran out, the rest was not tried")?;
        }
        Ok(())
    }
}

/// The hive's bytes, read by the reader and changed here in turn.
#[derive(Clone)]
struct Shared {
    buf: Rc<RefCell<Vec<u8>>>,
    pos: u64,
    /// Where what the reader is given ends: the hive and what was written
    /// after it so far, not the room kept for more. What is read here is
    /// what will be read in what is given back.
    end: Rc<std::cell::Cell<usize>>,
}

impl Read for Shared {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let buf = self.buf.borrow();
        let end = self.end.get().min(buf.len());
        let start = (self.pos as usize).min(end);
        let n = out.len().min(end - start);
        out[..n].copy_from_slice(&buf[start..start + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Shared {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let len = self.buf.borrow().len() as i64;
        let new = match to {
            SeekFrom::Start(n) => n as i64,
            SeekFrom::End(n) => len.saturating_add(n),
            SeekFrom::Current(n) => (self.pos as i64).saturating_add(n),
        };
        if new < 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before the start"));
        }
        // The reader of the hive that is given back refuses to go past its last
        // byte, and a key with a value there stops it: the reader passes over a
        // value it cannot read, not over one it cannot go to. The buffer here is
        // longer than what is given back (the room kept for what may be written),
        // so going past what the reader is shown has to be refused here too: a
        // hive that was cut short (carved, truncated) has cells that point there.
        // (Only where the reader goes to a cell, which it does from the start:
        // it also goes to the end once, to take the length of what it is given.)
        if matches!(to, SeekFrom::Start(_)) && new as u64 >= self.end.get() as u64 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "cannot seek beyond end of file"));
        }
        self.pos = new as u64;
        Ok(self.pos)
    }
}

struct Walk {
    buf: Rc<RefCell<Vec<u8>>>,
    reader: Hive<Shared, CleanHive>,
    done: Repaired,
    /// A list of one value, past the end of the hive: where a value is tried
    /// on its own, so that nothing of the hive is written while trying.
    scratch: u32,
    /// Where the hive ends in the file: a cell of it does not go past.
    hive_end: usize,
    /// Whether a cell was written after the hive: then the bin they are in is kept.
    added: bool,
    /// Where the next cell written after the hive goes.
    top: usize,
    /// The same, for the reader.
    end: Rc<std::cell::Cell<usize>>,
    /// The key written in place of each one that could not be read.
    mended: HashMap<u32, u32>,
    /// The keys taken out of a list because the reader does not read them.
    dropped: Vec<u32>,
    /// The lists of subkeys gone through: one reached again is not gone through twice.
    lists_done: HashSet<u32>,
    /// How many more times the reader may be asked. Every key is asked once, and a key that
    /// does not read once per value: a hive written to make that a product (many keys that
    /// share one long list of values) would otherwise keep a run busy for days.
    probes_left: u64,
}

impl Walk {
    /// Where what starts at `p` has to end: a cell of the hive inside the
    /// hive, a cell written here inside what was written.
    fn limit(&self, p: usize) -> usize {
        if p < self.hive_end {
            self.hive_end
        } else {
            self.top
        }
    }

    /// Where a cell offset is in the file, when `need` bytes from there are in it.
    fn at(&self, off: u32, need: usize) -> Option<usize> {
        if off == NONE {
            return None;
        }
        let p = BASE.checked_add(off as usize)?;
        (p.checked_add(need)? <= self.limit(p)).then_some(p)
    }

    fn u16(&self, p: usize) -> u16 {
        let b = self.buf.borrow();
        u16::from_le_bytes([b[p], b[p + 1]])
    }

    fn u32(&self, p: usize) -> u32 {
        let b = self.buf.borrow();
        u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
    }

    fn put32(&self, p: usize, v: u32) {
        self.buf.borrow_mut()[p..p + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Whether the cell at `off` is in use and at least `need` bytes long, its
    /// size included: only then is it written to.
    fn cell_holds(&self, off: u32, need: usize) -> bool {
        match self.at(off, need) {
            Some(p) => {
                // (the reader goes to the end of the cell: all of it has to be there)
                let size = self.u32(p) as i32;
                size < 0 && size.unsigned_abs() as usize >= need && p + size.unsigned_abs() as usize <= self.limit(p)
            }
            None => false,
        }
    }

    /// Whether the reader reads the key at `off`, values included.
    fn reads(&mut self, off: u32) -> bool {
        let Some(p) = self.at(off, NK_NAME) else { return false };
        // (a key holds its name: one whose name runs out of its cell is not one)
        if !self.cell_holds(off, NK_NAME + self.u16(p + NK_NAME_LEN) as usize) {
            return false;
        }
        if self.probes_left == 0 {
            self.done.cut_short = true;
            return false;
        }
        self.probes_left -= 1;
        let reader = &mut self.reader;
        matches!(catch_unwind(AssertUnwindSafe(|| reader.read_structure::<KeyNodeWithMagic>(Offset(off)).is_ok())), Ok(true))
    }

    /// A key the reader cannot read may be one with a value it cannot read:
    /// the values are tried one at a time and the ones that read are kept.
    /// `false` when the key cannot be read even without values.
    fn keep_readable_values(&mut self, off: u32) -> bool {
        let Some(nk) = self.at(off, 80) else { return false };
        if &self.buf.borrow()[nk + 4..nk + 6] != b"nk" {
            return false;
        }
        let count = self.u32(nk + NK_VALUES);
        let list = self.u32(nk + NK_VALUES_LIST);
        if count == 0 {
            return false;
        }
        self.put32(nk + NK_VALUES, 0);
        if !self.reads(off) {
            self.put32(nk + NK_VALUES, count);
            return false;
        }
        // the key reads without its values: which of them read. A list that is
        // not a cell of its own, long enough, is not written to: the values go.
        if count > MAX_VALUES || !self.cell_holds(list, 4 + 4 * count as usize) {
            // (how many there were is not known: the count is part of the damage)
            self.done.lists += 1;
            return true;
        }
        let slots = BASE + list as usize + 4;
        let all: Vec<u32> = (0..count as usize).map(|i| self.u32(slots + 4 * i)).collect();
        let mut kept = Vec::new();
        let try_at = BASE + self.scratch as usize + 4;
        self.put32(nk + NK_VALUES, 1);
        self.put32(nk + NK_VALUES_LIST, self.scratch);
        for v in &all {
            self.put32(try_at, *v);
            if self.reads(off) {
                kept.push(*v);
            }
        }
        self.put32(nk + NK_VALUES_LIST, list);
        for (i, v) in kept.iter().enumerate() {
            self.put32(slots + 4 * i, *v);
        }
        self.put32(nk + NK_VALUES, kept.len() as u32);
        if !self.reads(off) {
            // (each read on its own and not together: none is kept)
            self.put32(nk + NK_VALUES, 0);
            kept.clear();
        }
        self.done.values += all.len() - kept.len();
        true
    }

    /// The offsets a list of subkeys holds, with where each is written.
    /// `None` when the list is not one.
    fn list_items(&self, list: u32) -> Option<(usize, usize, Vec<u32>, bool)> {
        let p = self.at(list, 8)?;
        // (a cell in use carries its size negated: the reader takes no other)
        if (self.u32(p) as i32) >= 0 {
            return None;
        }
        let (magic, count) = ([self.buf.borrow()[p + 4], self.buf.borrow()[p + 5]], self.u16(p + 6) as usize);
        let (step, root) = match &magic {
            b"li" => (4, false),
            b"lf" | b"lh" => (8, false),
            b"ri" => (4, true),
            _ => return None,
        };
        if !self.cell_holds(list, 8 + step * count) {
            return None;
        }
        Some((p, step, (0..count).map(|i| self.u32(p + 8 + step * i)).collect(), root))
    }

    /// Writes back the items of a list that are kept.
    fn write_list(&self, p: usize, step: usize, keep: &[usize]) {
        let mut b = self.buf.borrow_mut();
        for (to, from) in keep.iter().enumerate() {
            if to != *from {
                let (src, dst) = (p + 8 + step * from, p + 8 + step * to);
                b.copy_within(src..src + step, dst);
            }
        }
        b[p + 6..p + 8].copy_from_slice(&(keep.len() as u16).to_le_bytes());
    }

    /// Goes through one leaf list: keeps the keys that read. Returns them.
    fn leaf(&mut self, list: u32, seen: &mut HashSet<u32>) -> Option<Vec<u32>> {
        let (p, step, items, root) = self.list_items(list)?;
        if root {
            return None;
        }
        // A list two keys name, or one a list of lists holds twice: the second time every
        // key of it has been seen, and writing it down as empty would take them from the
        // first key too. The second way in is the one cut.
        if !self.lists_done.insert(list) {
            return None;
        }
        let mut keep = Vec::new();
        let mut kids = Vec::new();
        for (i, off) in items.iter().enumerate() {
            // (a key reached twice is a loop: the second way in is cut)
            let first = seen.insert(*off);
            if first && (self.reads(*off) || self.keep_readable_values(*off)) {
                keep.push(i);
                kids.push(*off);
            } else {
                self.done.keys += 1;
                if first {
                    self.dropped.push(*off);
                }
            }
        }
        if keep.len() != items.len() {
            self.write_list(p, step, &keep);
        }
        Some(kids)
    }

    /// Writes a cell after the hive and says where it is.
    /// `None` when the room kept for that is full.
    fn alloc(&mut self, body: &[u8]) -> Option<u32> {
        let mut b = self.buf.borrow_mut();
        let size = (4 + body.len()).next_multiple_of(8);
        let at = self.top;
        if at + size > b.len() {
            return None;
        }
        b[at..at + 4].copy_from_slice(&(-(size as i32)).to_le_bytes());
        b[at + 4..at + 4 + body.len()].copy_from_slice(body);
        self.top = at + size;
        self.end.set(self.top);
        self.added = true;
        Some((at - BASE) as u32)
    }

    /// The subkeys a key has now, through whatever list it has.
    fn children(&self, key: u32) -> Vec<u32> {
        let Some(nk) = self.at(key, NK_NAME) else { return Vec::new() };
        let (count, list) = (self.u32(nk + NK_SUBKEYS), self.u32(nk + NK_SUBKEYS_LIST));
        if count == 0 {
            return Vec::new();
        }
        match self.list_items(list) {
            Some((_, _, items, false)) => items,
            Some((_, _, lists, true)) => lists.iter().filter_map(|l| self.list_items(*l)).filter(|l| !l.3).flat_map(|l| l.2).collect(),
            None => Vec::new(),
        }
    }

    /// Gives `key` these subkeys besides the ones it has, in a list written
    /// anew. `false` when it could not be written: the key is as it was.
    fn attach(&mut self, key: u32, kids: &[u32]) -> bool {
        let Some(nk) = self.at(key, NK_NAME) else { return false };
        let mut all = self.children(key);
        let mut have: HashSet<u32> = all.iter().copied().collect();
        for k in kids {
            if have.insert(*k) {
                all.push(*k);
            }
        }
        let leaf = |w: &mut Walk, magic: &[u8; 2], items: &[u32]| {
            let mut body = magic.to_vec();
            body.extend((items.len() as u16).to_le_bytes());
            body.extend(items.iter().flat_map(|i| i.to_le_bytes()));
            w.alloc(&body)
        };
        let list = if all.len() <= LIST_ITEMS {
            leaf(self, b"li", &all)
        } else {
            let leaves: Option<Vec<u32>> = all.chunks(LIST_ITEMS).map(|c| leaf(self, b"li", c)).collect();
            leaves.and_then(|l| leaf(self, b"ri", &l))
        };
        let Some(list) = list else { return false };
        self.put32(nk + NK_SUBKEYS, all.len() as u32);
        self.put32(nk + NK_SUBKEYS_LIST, list);
        true
    }

    /// The name a damaged key cell still shows, when it shows one: `(its bytes, one byte for each character)`.
    fn name_left(&self, p: usize) -> Option<(Vec<u8>, bool)> {
        let len = self.u16(p + NK_NAME_LEN) as usize;
        if len == 0 || len > 512 || p + NK_NAME + len > self.hive_end {
            return None;
        }
        let raw = self.buf.borrow()[p + NK_NAME..p + NK_NAME + len].to_vec();
        let printable = |c: u32| (0x20..0x7F).contains(&c) && c != u32::from(b'\\');
        if raw.iter().all(|b| printable(u32::from(*b))) {
            return Some((raw, true));
        }
        let wide = len.is_multiple_of(2) && raw.chunks_exact(2).all(|c| {
            let u = u16::from_le_bytes([c[0], c[1]]);
            u >= 0x20 && u != u16::from(b'\\') && !(0xD800..0xE000).contains(&u)
        });
        wide.then_some((raw, false))
    }

    /// A key written in place of the one at `off`, which the reader cannot
    /// read and which keys that are read name as their parent: with the name
    /// the cell still shows, or one that says where it was, and no value
    /// that does not read. It is put under the parent the cell names; `None`
    /// when that one cannot be found either.
    fn mend(&mut self, off: u32, kept: &mut HashSet<u32>, depth: usize) -> Option<u32> {
        if let Some(m) = self.mended.get(&off) {
            return Some(*m);
        }
        let p = BASE.checked_add(off as usize).filter(|p| off.is_multiple_of(8) && p + NK_NAME <= self.hive_end)?;
        if depth > MEND_DEPTH {
            return None;
        }
        let parent = self.u32(p + NK_PARENT);
        let above = if kept.contains(&parent) { parent } else { self.mend(parent, kept, depth + 1)? };
        let (name, ascii) = self.name_left(p).unwrap_or_else(|| (format!("(key at 0x{off:x}, name not readable)").into_bytes(), true));
        let mut body = vec![0u8; NK_NAME - 4];
        let put = |body: &mut Vec<u8>, at: usize, v: &[u8]| body[at - 4..at - 4 + v.len()].copy_from_slice(v);
        put(&mut body, 4, b"nk");
        put(&mut body, NK_FLAGS, &(if ascii { NK_ASCII_NAME } else { 0 }).to_le_bytes());
        let time = self.buf.borrow()[p + NK_TIME..p + NK_TIME + 8].to_vec();
        put(&mut body, NK_TIME, &time);
        put(&mut body, NK_PARENT, &above.to_le_bytes());
        put(&mut body, NK_SUBKEYS_LIST, &NONE.to_le_bytes());
        put(&mut body, NK_SUBKEYS_LIST + 4, &NONE.to_le_bytes());
        // the values the damaged cell names are tried: the ones that read are kept
        put(&mut body, NK_VALUES, &self.u32(p + NK_VALUES).to_le_bytes());
        put(&mut body, NK_VALUES_LIST, &self.u32(p + NK_VALUES_LIST).to_le_bytes());
        put(&mut body, 48, &NONE.to_le_bytes());
        put(&mut body, 52, &NONE.to_le_bytes());
        put(&mut body, NK_NAME_LEN, &(name.len() as u16).to_le_bytes());
        body.extend(&name);
        let new = self.alloc(&body)?;
        if !self.reads(new) && !self.keep_readable_values(new) {
            let nk = BASE + new as usize;
            self.put32(nk + NK_VALUES, 0);
            self.put32(nk + NK_VALUES_LIST, NONE);
            if !self.reads(new) {
                return None;
            }
        }
        if !self.attach(above, &[new]) {
            return None;
        }
        self.mended.insert(off, new);
        kept.insert(new);
        self.done.kept += 1;
        self.done.stand_ins += 1;
        Some(new)
    }

    /// The keys among the cells of the hive that the walk did not reach and the reader reads.
    fn unreached(&mut self, kept: &HashSet<u32>) -> Vec<u32> {
        let mut out = Vec::new();
        let end = (self.hive_end - BASE) as u32;
        let mut off = 32u32;
        while off.saturating_add(NK_NAME as u32) <= end {
            let p = BASE + off as usize;
            let is_key = (self.u32(p) as i32) < 0 && &self.buf.borrow()[p + 4..p + 6] == b"nk";
            if is_key && !kept.contains(&off) && self.cell_holds(off, NK_NAME) && (self.reads(off) || self.keep_readable_values(off)) {
                out.push(off);
            }
            off += 8;
        }
        out
    }

    /// Puts back the keys the walk did not reach, by the parent each names.
    fn adopt(&mut self, kept: &mut HashSet<u32>, seen: &mut HashSet<u32>) {
        for _ in 0..ROUNDS {
            if self.probes_left == 0 {
                break;
            }
            let before = kept.len();
            // a key that was taken out and still shows its name and the parent
            // that listed it: one is written in its place, with its values that read
            for off in std::mem::take(&mut self.dropped) {
                let Some(p) = BASE.checked_add(off as usize).filter(|p| p + NK_NAME <= self.hive_end) else { continue };
                if kept.contains(&self.u32(p + NK_PARENT)) && self.name_left(p).is_some() && !self.mended.contains_key(&off) && self.mend(off, kept, 0).is_some() {
                    self.done.found += 1;
                }
            }
            let orphans = self.unreached(kept);
            let among: HashSet<u32> = orphans.iter().copied().collect();
            // the ones whose parent is not itself one of them: where a lost branch starts
            let mut tops: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
            for o in &orphans {
                let parent = self.u32(BASE + *o as usize + NK_PARENT);
                if !among.contains(&parent) {
                    tops.entry(parent).or_default().push(*o);
                }
            }
            for (parent, kids) in tops {
                let stand_ins = self.done.stand_ins;
                let under = if kept.contains(&parent) { Some(parent) } else { self.mend(parent, kept, 0) };
                let Some(under) = under else { continue };
                // (a key already reached another way is not put twice)
                let kids: Vec<u32> = kids.into_iter().filter(|k| seen.insert(*k)).collect();
                if !self.attach(under, &kids) {
                    continue;
                }
                let read = self.done.kept;
                for k in kids {
                    self.walk(k, seen, kept);
                }
                self.done.found += self.done.kept - read + (self.done.stand_ins - stand_ins);
            }
            if kept.len() == before {
                break;
            }
        }
    }

    fn walk(&mut self, root: u32, seen: &mut HashSet<u32>, kept: &mut HashSet<u32>) {
        seen.insert(root);
        let mut todo = vec![root];
        while let Some(off) = todo.pop() {
            self.done.kept += 1;
            kept.insert(off);
            let Some(nk) = self.at(off, 80) else { continue };
            let (count, list) = (self.u32(nk + NK_SUBKEYS), self.u32(nk + NK_SUBKEYS_LIST));
            if count == 0 || list == NONE {
                continue;
            }
            let kids = match self.list_items(list) {
                None => None,
                Some((_, _, _, false)) => self.leaf(list, seen),
                Some((p, step, lists, true)) => {
                    let (mut keep, mut kids) = (Vec::new(), Vec::new());
                    for (i, l) in lists.iter().enumerate() {
                        match self.leaf(*l, seen) {
                            Some(k) => {
                                keep.push(i);
                                kids.extend(k);
                            }
                            None => self.done.lists += 1,
                        }
                    }
                    if keep.len() != lists.len() {
                        self.write_list(p, step, &keep);
                    }
                    Some(kids)
                }
            };
            match kids {
                Some(k) => {
                    if k.len() as u32 != count {
                        self.put32(nk + NK_SUBKEYS, k.len() as u32);
                    }
                    todo.extend(k);
                }
                None => {
                    // the list itself is not one: the key is kept, without subkeys
                    self.done.lists += 1;
                    self.put32(nk + NK_SUBKEYS, 0);
                    self.put32(nk + NK_SUBKEYS_LIST, NONE);
                }
            }
        }
    }
}

/// Takes out of `bytes` (a whole hive, base block first) what the reader
/// cannot read. `None` when the hive has no root that reads: there is nothing
/// to keep.
pub fn repair(bytes: Vec<u8>) -> Option<(Vec<u8>, Repaired)> {
    // (put back when this returns and when it unwinds: a flag left set would silence
    // every later panic of the run)
    struct Quiet;
    impl Drop for Quiet {
        fn drop(&mut self) {
            PROBING.with(|p| p.set(false));
        }
    }
    PROBING.with(|p| p.set(true));
    let _quiet = Quiet;
    repair_inner(bytes)
}

/// How many times the reader may be asked about a hive of this many bytes: every key it can
/// hold once (a key is 80 bytes or more) and two million more for the values and the keys
/// the walk did not reach.
fn probes_for(len: usize) -> u64 {
    2_000_000 + (len / 64) as u64
}

fn repair_inner(bytes: Vec<u8>) -> Option<(Vec<u8>, Repaired)> {
    if bytes.len() < BASE + 80 || &bytes[..4] != b"regf" {
        return None;
    }
    let root = u32::from_le_bytes([bytes[0x24], bytes[0x25], bytes[0x26], bytes[0x27]]);
    let (whole, mut bytes) = (bytes.len(), bytes);
    // after the hive, at the start of what would be its next bin: the header
    // of a bin, the cell values are tried in, and whatever is written later
    // (the reader takes the length of what it is given once: the room for
    // what may be written is there from the start. A key is 80 bytes or more
    // and takes 4 in a list: an eighth of the hive holds every list anew)
    let bin = BASE + (whole - BASE).next_multiple_of(BIN);
    let room = (whole / 8 + 16 * BIN).next_multiple_of(BIN);
    u32::try_from(bin + room).ok()?;
    bytes.resize(bin, 0);
    bytes.extend_from_slice(b"hbin");
    bytes.extend_from_slice(&((bin - BASE) as u32).to_le_bytes());
    bytes.extend_from_slice(&[0u8; 24]);
    let scratch = (bytes.len() - BASE) as u32;
    bytes.extend_from_slice(&(-16i32).to_le_bytes());
    bytes.extend_from_slice(&[0u8; 12]);
    let top = bytes.len();
    bytes.resize(bin + room, 0);
    let buf = Rc::new(RefCell::new(bytes));
    let end = Rc::new(std::cell::Cell::new(top));
    let shared = Shared { buf: buf.clone(), pos: 0, end: end.clone() };
    let reader = catch_unwind(AssertUnwindSafe(|| Hive::new(shared, HiveParseMode::Normal(Offset(root))))).ok()?.ok()?.treat_hive_as_clean();
    let mut w = Walk { buf, reader, done: Repaired::default(), scratch, hive_end: whole, added: false, top, end, mended: HashMap::new(), dropped: Vec::new(), lists_done: HashSet::new(), probes_left: probes_for(whole) };
    if !w.reads(root) && !w.keep_readable_values(root) {
        return None;
    }
    let (mut seen, mut kept) = (HashSet::new(), HashSet::new());
    w.walk(root, &mut seen, &mut kept);
    // only a hive that lost a key or a list can have keys the walk did not reach
    if w.done.keys + w.done.lists > 0 {
        w.adopt(&mut kept, &mut seen);
    }
    let Walk { buf, reader, done, added, top, .. } = w;
    drop(reader);
    let mut bytes = Rc::try_unwrap(buf).ok()?.into_inner();
    // (a hive nothing was taken out of is given back as it was; otherwise
    // what the reader was shown while it was asked is what is given back,
    // the start of the bin after the hive included)
    if !added && !done.anything() {
        bytes.truncate(whole);
        return Some((bytes, done));
    }
    bytes.truncate(top);
    // what was written is a bin of the hive: the rest of it is one free cell,
    // and the base block says the hive goes that far
    let rest = (BIN - (bytes.len() - bin) % BIN) % BIN;
    if rest > 0 {
        let at = bytes.len();
        bytes.resize(at + rest, 0);
        bytes[at..at + 4].copy_from_slice(&(rest as i32).to_le_bytes());
    }
    let size = (bytes.len() - bin) as u32;
    bytes[bin + 8..bin + 12].copy_from_slice(&size.to_le_bytes());
    let data = (bytes.len() - BASE) as u32;
    bytes[0x28..0x2C].copy_from_slice(&data.to_le_bytes());
    let sum = match bytes[..0x1FC].chunks_exact(4).fold(0u32, |x, c| x ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]])) {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        s => s,
    };
    bytes[0x1FC..0x200].copy_from_slice(&sum.to_le_bytes());
    Some((bytes, done))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dirtyhive::testing::HiveBuilder;
    use dirtyhive::{Hive as Opened, LogPolicy, OpenOptions};

    const MP2: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2";

    fn hive() -> Vec<u8> {
        let mut b = HiveBuilder::ntuser("alice");
        b.sz(&format!("{MP2}\\##srv01#share"), "_LabelFromReg", "share");
        b.sz(&format!("{MP2}\\##srv02#data"), "_LabelFromReg", "data");
        b.sz("Other\\Branch", "v", "x");
        b.build()
    }

    /// Where the cell of the key of this name starts, counted from the first bin.
    fn key_named(bytes: &[u8], name: &str) -> u32 {
        let n = name.as_bytes();
        let mut found = Vec::new();
        let mut p = BASE + 32;
        while p + NK_NAME + n.len() <= bytes.len() {
            if &bytes[p + 4..p + 6] == b"nk" && u16::from_le_bytes([bytes[p + NK_NAME_LEN], bytes[p + NK_NAME_LEN + 1]]) as usize == n.len() && &bytes[p + NK_NAME..p + NK_NAME + n.len()] == n {
                found.push((p - BASE) as u32);
            }
            p += 8;
        }
        assert_eq!(found.len(), 1, "{name}: {found:?}");
        found[0]
    }

    fn names_under(bytes: Vec<u8>, path: &str) -> Vec<String> {
        let mut h = Opened::from_bytes(bytes, "NTUSER.DAT", &OpenOptions::new().logs(LogPolicy::None)).unwrap();
        let Some(key) = h.key(path).unwrap() else { return Vec::new() };
        let mut names: Vec<String> = h.subkeys(&key).unwrap().into_iter().map(|k| k.name).collect();
        names.sort();
        names
    }

    #[test]
    fn a_hive_with_nothing_wrong_comes_back_as_it_was() {
        let whole = hive();
        let (bytes, done) = repair(whole.clone()).unwrap();
        assert!(!done.anything() && !done.cut_short, "{done}");
        assert_eq!(bytes, whole);
        assert!(!probing(), "the flag is put back");
    }

    #[test]
    fn a_key_that_does_not_read_is_left_out_and_its_siblings_stay() {
        let mut bytes = hive();
        let bad = BASE + key_named(&bytes, "##srv02#data") as usize;
        bytes[bad + 4..bad + 6].copy_from_slice(b"xx");
        let (bytes, done) = repair(bytes).unwrap();
        assert!(done.keys >= 1, "{done}");
        assert!(names_under(bytes, MP2).contains(&"##srv01#share".to_string()));
    }

    /// Two keys that name the same list of subkeys: the second is the one left without
    /// them. The list used to be written down as empty, which took them from the first too.
    #[test]
    fn a_list_two_keys_name_keeps_its_keys_under_the_first() {
        let mut bytes = hive();
        let mp2 = BASE + key_named(&bytes, "MountPoints2") as usize;
        let other = BASE + key_named(&bytes, "Other") as usize;
        let (count, list) = (bytes[mp2 + NK_SUBKEYS..mp2 + NK_SUBKEYS + 4].to_vec(), bytes[mp2 + NK_SUBKEYS_LIST..mp2 + NK_SUBKEYS_LIST + 4].to_vec());
        bytes[other + NK_SUBKEYS..other + NK_SUBKEYS + 4].copy_from_slice(&count);
        bytes[other + NK_SUBKEYS_LIST..other + NK_SUBKEYS_LIST + 4].copy_from_slice(&list);
        let (bytes, done) = repair(bytes).unwrap();
        assert!(done.lists >= 1, "{done}");
        let mut all = names_under(bytes.clone(), MP2);
        all.extend(names_under(bytes, "Other"));
        all.sort();
        // (`Branch`, which the second key lost with its list, is put back by the parent it names)
        assert_eq!(all, ["##srv01#share", "##srv02#data", "Branch"], "each key once");
    }

    #[test]
    fn the_work_allowed_grows_with_the_hive_and_ends() {
        assert!(probes_for(0) >= 2_000_000);
        // every key a hive can hold is asked about once at least
        assert!(probes_for(1 << 30) >= (1u64 << 30) / 80);
    }
}

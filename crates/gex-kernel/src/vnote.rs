//! Vnode notes: what XNU's `VNOP_*` wrappers post to a vnode's knotes
//! (`bsd/vfs/kpi_vfs.c`'s `post_event_if_success`), said by the filesystems
//! where they make the change, for a Darwin process's EVFILT_VNODE,
//! EVFILT_READ and EVFILT_WRITE knotes on the file.
//!
//! A vnode is an inode of one filesystem, as inotify names it
//! ([`crate::inotify::Key`]). Listeners live beside the filesystems, so a
//! change made by any process reaches every process's knotes; like
//! inotify, a host-mounted tree hears only the changes gex makes to it.
//!
//! In the page each process is a Worker of its own, and the root is the
//! global kernel's tree, named in every process by [`PAGE_ROOT`]: a
//! process's listens on it are kept there ([`serve`]), and a note the tree
//! posts is left for each listening process and rings it; its thread calls
//! give the note to its listeners ([`take_inbox`]).

use crate::inotify::Key;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// `NOTE_*` (`bsd/sys/event.h`).
pub mod note {
    pub const DELETE: u32 = 0x01;
    pub const WRITE: u32 = 0x02;
    pub const EXTEND: u32 = 0x04;
    pub const ATTRIB: u32 = 0x08;
    pub const LINK: u32 = 0x10;
    pub const RENAME: u32 = 0x20;
    pub const REVOKE: u32 = 0x40;
    pub const NONE: u32 = 0x80;
    pub const FUNLOCK: u32 = 0x100;
}

/// Who hears a vnode's notes.
pub type Listener = Arc<dyn Fn(u32) + Send + Sync>;

#[derive(Default)]
struct Registry {
    by_key: HashMap<Key, Vec<(u64, Listener)>>,
    keys: HashMap<u64, Key>,
    next: u64,
}

static LISTENERS: AtomicUsize = AtomicUsize::new(0);

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    REGISTRY.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether anyone listens: a filesystem asks before working out a note.
/// (In the global kernel, the page's processes' listens count.)
#[inline]
pub fn any() -> bool {
    LISTENERS.load(Ordering::Relaxed) != 0 || SYSTEM_LISTENS.load(Ordering::Relaxed) != 0
}

/// How many listens of the page's processes the global kernel keeps.
static SYSTEM_LISTENS: AtomicUsize = AtomicUsize::new(0);

/// What a process of the page names the global kernel's tree by, in a
/// vnode's [`Key`] (its `fs`): no filesystem's own key (an address).
pub const PAGE_ROOT: usize = 1;

/// Hear `key`'s notes; the id to stop with.
pub fn listen(key: Key, f: Listener) -> u64 {
    let id = {
        let mut r = registry();
        r.next += 1;
        let id = r.next;
        r.by_key.entry(key).or_default().push((id, f));
        r.keys.insert(id, key);
        LISTENERS.fetch_add(1, Ordering::Relaxed);
        id
    };
    // (a vnode of the global kernel's tree: heard there)
    if key.fs == PAGE_ROOT {
        if let Some(r) = crate::darwin::share::remote() {
            let mut req = crate::darwin::held::me().to_le_bytes().to_vec();
            req.extend_from_slice(&key.ino.to_le_bytes());
            req.extend_from_slice(&id.to_le_bytes());
            req.extend_from_slice(&crate::darwin::timer::bell_queue().to_le_bytes());
            crate::darwin::share::call(r, crate::darwin::share::op::VNOTE_LISTEN, &req, &mut []);
        }
    }
    id
}

pub fn unlisten(id: u64) {
    let gone = {
        let mut r = registry();
        match r.keys.remove(&id) {
            Some(key) => {
                if let Some(v) = r.by_key.get_mut(&key) {
                    v.retain(|(i, _)| *i != id);
                    if v.is_empty() {
                        r.by_key.remove(&key);
                    }
                }
                LISTENERS.fetch_sub(1, Ordering::Relaxed);
                Some(key)
            }
            None => None,
        }
    };
    if gone.is_some_and(|k| k.fs == PAGE_ROOT) {
        if let Some(r) = crate::darwin::share::remote() {
            let mut req = crate::darwin::held::me().to_le_bytes().to_vec();
            req.extend_from_slice(&id.to_le_bytes());
            crate::darwin::share::call(r, crate::darwin::share::op::VNOTE_FORGET, &req, &mut []);
        }
    }
}

/// `notes` happened to `key`.
pub fn post(key: Key, notes: u32) {
    // (in a process of the page, a vnode of the global kernel's tree: told
    // there, to every process listening, this one too)
    if key.fs == PAGE_ROOT {
        if let Some(r) = crate::darwin::share::remote() {
            let mut req = key.ino.to_le_bytes().to_vec();
            req.extend_from_slice(&notes.to_le_bytes());
            crate::darwin::share::call(r, crate::darwin::share::op::VNOTE_POST, &req, &mut []);
            return;
        }
    }
    // (in the global kernel, a vnode of the page's tree: its processes'
    // listeners told too)
    let root = ROOT.load(Ordering::Relaxed);
    if root != 0 && key.fs == root {
        system_post(key.ino, notes);
    }
    if !any() {
        return;
    }
    let who: Vec<Listener> = registry().by_key.get(&key).map(|v| v.iter().map(|(_, f)| Arc::clone(f)).collect()).unwrap_or_default();
    for f in who {
        f(notes);
    }
}

/// The global kernel's tree's own key (its `fs`), which the processes of
/// the page name by [`PAGE_ROOT`]; none elsewhere.
static ROOT: AtomicUsize = AtomicUsize::new(0);

/// The global kernel: its tree, the page's root, has key `fs`.
pub fn set_page_root(fs: usize) {
    ROOT.store(fs, Ordering::Relaxed);
}

/// The global kernel's: who listens to each vnode of the page's tree (the
/// listening process, its listener's id there, the queue its thread calls
/// sleep on), and each process's notes not yet taken.
#[derive(Default)]
struct System {
    listens: HashMap<u64, Vec<(i32, u64, u32)>>,
    inbox: HashMap<i32, Vec<(u64, u32)>>,
}

static SYSTEM: Mutex<Option<System>> = Mutex::new(None);

fn system<R>(f: impl FnOnce(&mut System) -> R) -> R {
    let mut g = SYSTEM.lock().unwrap_or_else(|e| e.into_inner());
    let s = g.get_or_insert_with(System::default);
    let r = f(s);
    SYSTEM_LISTENS.store(s.listens.values().map(Vec::len).sum(), Ordering::Relaxed);
    r
}

/// A note of the tree's inode `ino`, left for each process of the page
/// that listens to it, and that process rung.
fn system_post(ino: u64, notes: u32) {
    let bells = system(|s| {
        let Some(l) = s.listens.get(&ino).cloned() else { return Vec::new() };
        let mut bells = Vec::new();
        for (listener, id, bell) in l {
            s.inbox.entry(listener).or_default().push((id, notes));
            if !bells.contains(&bell) {
                bells.push(bell);
            }
        }
        bells
    });
    for b in bells {
        crate::wait::notify(b);
    }
}

/// The global kernel's [`crate::darwin::share::op::VNOTE_LISTEN`],
/// `VNOTE_FORGET`, `VNOTE_POST` and `VNOTE_TAKE`.
pub(crate) fn serve(o: u32, req: &[u8], out: &mut [u8]) -> i64 {
    use crate::darwin::share::op;
    const EINVAL: i64 = 22;
    let i32_at = |at: usize| i32::from_le_bytes(req[at..at + 4].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(req[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(req[at..at + 8].try_into().unwrap());
    match (o, req.len()) {
        (op::VNOTE_LISTEN, 24) => {
            let (listener, ino, id, bell) = (i32_at(0), u64_at(4), u64_at(12), u32_at(20));
            system(|s| s.listens.entry(ino).or_default().push((listener, id, bell)));
            0
        }
        (op::VNOTE_FORGET, 12) => {
            let (listener, id) = (i32_at(0), u64_at(4));
            system(|s| {
                for v in s.listens.values_mut() {
                    v.retain(|&(l, i, _)| !(l == listener && i == id));
                }
                s.listens.retain(|_, v| !v.is_empty());
                if let Some(b) = s.inbox.get_mut(&listener) {
                    b.retain(|&(i, _)| i != id);
                }
            });
            0
        }
        (op::VNOTE_POST, 12) => {
            system_post(u64_at(0), u32_at(8));
            0
        }
        (op::VNOTE_TAKE, 4) => {
            let listener = i32_at(0);
            system(|s| {
                let need = s.inbox.get(&listener).map_or(0, Vec::len) * 12;
                if need > out.len() {
                    return need as i64;
                }
                for (k, (id, notes)) in s.inbox.remove(&listener).unwrap_or_default().into_iter().enumerate() {
                    out[k * 12..k * 12 + 8].copy_from_slice(&id.to_le_bytes());
                    out[k * 12 + 8..k * 12 + 12].copy_from_slice(&notes.to_le_bytes());
                }
                need as i64
            })
        }
        _ => -EINVAL,
    }
}

/// Process `pid` of the page has ended: what it listened to, and what it
/// had not taken, let go.
pub(crate) fn system_exited(pid: i32) {
    system(|s| {
        for v in s.listens.values_mut() {
            v.retain(|&(l, ..)| l != pid);
        }
        s.listens.retain(|_, v| !v.is_empty());
        s.inbox.remove(&pid);
    });
}

/// Whether the global kernel has left notes for this process (asked
/// without taking them): for its thread-call runner, which a note's ring
/// wakes. False natively, and with no listener.
pub fn inbox_waiting() -> bool {
    let Some(r) = crate::darwin::share::remote() else { return false };
    if !any() {
        return false;
    }
    (r.call)(crate::darwin::share::op::VNOTE_TAKE, &crate::darwin::held::me().to_le_bytes(), &mut []) > 0
}

/// In the page, the notes the global kernel left for this process, given
/// to its listeners: whether there were any.
pub fn take_inbox() -> bool {
    let Some(r) = crate::darwin::share::remote() else { return false };
    if !any() {
        return false;
    }
    let b = crate::darwin::share::call_read(r, crate::darwin::share::op::VNOTE_TAKE, &crate::darwin::held::me().to_le_bytes());
    if b.is_empty() {
        return false;
    }
    for c in b.chunks_exact(12) {
        let id = u64::from_le_bytes(c[..8].try_into().unwrap());
        let notes = u32::from_le_bytes(c[8..12].try_into().unwrap());
        let f = {
            let r = registry();
            r.keys.get(&id).and_then(|k| r.by_key.get(k)).and_then(|v| v.iter().find(|(i, _)| *i == id)).map(|(_, f)| Arc::clone(f))
        };
        if let Some(f) = f {
            f(notes);
        }
    }
    true
}

/// A forked child's Worker (the page), its memory a copy of its parent's:
/// no listeners (a kqueue is not inherited).
pub(crate) fn fork_reset() {
    LISTENERS.store(0, std::sync::atomic::Ordering::Release);
    if let Some(m) = REGISTRY.get() {
        crate::fork_forget(m, Registry::default(), "its note listeners");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::darwin::share::op;

    fn take(pid: i32) -> Vec<(u64, u32)> {
        let mut o = [0u8; 96];
        let n = serve(op::VNOTE_TAKE, &pid.to_le_bytes(), &mut o) as usize;
        o[..n].chunks_exact(12).map(|c| (u64::from_le_bytes(c[..8].try_into().unwrap()), u32::from_le_bytes(c[8..].try_into().unwrap()))).collect()
    }

    #[test]
    fn a_note_of_the_pages_tree_waits_for_each_process_that_listens() {
        let listen = |pid: i32, ino: u64, id: u64| {
            let mut r = pid.to_le_bytes().to_vec();
            r.extend_from_slice(&ino.to_le_bytes());
            r.extend_from_slice(&id.to_le_bytes());
            r.extend_from_slice(&0u32.to_le_bytes());
            serve(op::VNOTE_LISTEN, &r, &mut [])
        };
        let post = |ino: u64, notes: u32| {
            let mut r = ino.to_le_bytes().to_vec();
            r.extend_from_slice(&notes.to_le_bytes());
            serve(op::VNOTE_POST, &r, &mut [])
        };
        let ino = 0x7e57_0001;
        assert_eq!(listen(9101, ino, 1), 0);
        assert_eq!(listen(9102, ino, 4), 0);
        assert!(any(), "the page's listens count");
        assert_eq!(post(ino, note::WRITE), 0);
        assert_eq!(post(ino + 1, note::WRITE), 0, "a vnode nobody listens to");
        assert_eq!(serve(op::VNOTE_TAKE, &9101i32.to_le_bytes(), &mut []), 12, "asked without taking");
        assert_eq!(take(9101), vec![(1, note::WRITE)]);
        assert_eq!(take(9101), vec![]);
        // A forget drops its notes not taken; an exit, everything.
        let mut f = 9102i32.to_le_bytes().to_vec();
        f.extend_from_slice(&4u64.to_le_bytes());
        assert_eq!(serve(op::VNOTE_FORGET, &f, &mut []), 0);
        assert_eq!(take(9102), vec![]);
        system_exited(9101);
        assert_eq!(post(ino, note::ATTRIB), 0);
        assert_eq!(take(9101), vec![]);
    }
}

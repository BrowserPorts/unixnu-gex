//! Process notes: what XNU's `proc_knote` posts to a process's knotes
//! (`p_klist`): its exit with the status, its reap, a fork with the child,
//! an exec, a signal posted to it. Said where the process table and the
//! Darwin kernel make the change, for a Darwin process's EVFILT_PROC knotes
//! on the process, which may be in any process.
//!
//! Hints are XNU's: `NOTE_*` in the top bits, the data (a pid, a signal, a
//! wait status) in `NOTE_PDATAMASK`, with Darwin's numbers.
//!
//! Natively one table holds every listener. In the page each process
//! listens in its own memory and tells the global kernel what it listens
//! to, with the wait queue its thread calls sleep on; a note posted
//! anywhere goes to the global kernel, which leaves it in each listening
//! process's inbox and rings that process, whose thread calls take the
//! inbox to its listeners ([`take_inbox`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// `NOTE_*` for EVFILT_PROC (`bsd/sys/event.h`).
pub mod note {
    pub const EXIT: u32 = 0x8000_0000;
    pub const FORK: u32 = 0x4000_0000;
    pub const EXEC: u32 = 0x2000_0000;
    pub const REAP: u32 = 0x1000_0000;
    pub const SIGNAL: u32 = 0x0800_0000;
    pub const EXITSTATUS: u32 = 0x0400_0000;
    pub const EXIT_DETAIL: u32 = 0x0200_0000;
    pub const PDATAMASK: u32 = 0x000f_ffff;
    pub const TRACK: u32 = 0x1;
    pub const TRACKERR: u32 = 0x2;
    pub const CHILD: u32 = 0x4;
}

/// Who hears a process's notes: each hint, and for NOTE_EXIT the
/// NOTE_EXIT_DETAIL bits of what ended the process (none otherwise).
pub type Listener = Arc<dyn Fn(u32, u32) + Send + Sync>;

#[derive(Default)]
struct Registry {
    by_pid: HashMap<i32, Vec<(u64, Listener)>>,
    pids: HashMap<u64, i32>,
    next: u64,
}

static LISTENERS: AtomicUsize = AtomicUsize::new(0);

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> std::sync::MutexGuard<'static, Registry> {
    REGISTRY.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether anyone listens.
#[inline]
pub fn any() -> bool {
    LISTENERS.load(Ordering::Relaxed) != 0
}

/// Hear `pid`'s notes; the id to stop with.
pub fn listen(pid: i32, f: Listener) -> u64 {
    let id = {
        let mut r = registry();
        r.next += 1;
        let id = r.next;
        r.by_pid.entry(pid).or_default().push((id, f));
        r.pids.insert(id, pid);
        LISTENERS.fetch_add(1, Ordering::Relaxed);
        id
    };
    if let Some(r) = crate::darwin::share::remote() {
        let mut req = crate::darwin::held::me().to_le_bytes().to_vec();
        req.extend_from_slice(&pid.to_le_bytes());
        req.extend_from_slice(&id.to_le_bytes());
        req.extend_from_slice(&crate::darwin::timer::bell_queue().to_le_bytes());
        crate::darwin::share::call(r, crate::darwin::share::op::PNOTE_LISTEN, &req, &mut []);
    }
    id
}

pub fn unlisten(id: u64) {
    let gone = {
        let mut r = registry();
        match r.pids.remove(&id) {
            Some(pid) => {
                if let Some(v) = r.by_pid.get_mut(&pid) {
                    v.retain(|(i, _)| *i != id);
                    if v.is_empty() {
                        r.by_pid.remove(&pid);
                    }
                }
                LISTENERS.fetch_sub(1, Ordering::Relaxed);
                true
            }
            None => false,
        }
    };
    if let (true, Some(r)) = (gone, crate::darwin::share::remote()) {
        let mut req = crate::darwin::held::me().to_le_bytes().to_vec();
        req.extend_from_slice(&id.to_le_bytes());
        crate::darwin::share::call(r, crate::darwin::share::op::PNOTE_FORGET, &req, &mut []);
    }
}

/// `proc_knote(pid, hint)`.
pub fn post(pid: i32, hint: u32) {
    post_exit(pid, hint, 0);
}

/// `proc_knote(pid, hint)` for a process's end, with its exit detail: in
/// the page, through the global kernel to every process listening, this
/// one too; elsewhere to this kernel's listeners and, in the global
/// kernel, to the page's.
pub fn post_exit(pid: i32, hint: u32, detail: u32) {
    if let Some(r) = crate::darwin::share::remote() {
        let mut req = pid.to_le_bytes().to_vec();
        req.extend_from_slice(&hint.to_le_bytes());
        req.extend_from_slice(&detail.to_le_bytes());
        crate::darwin::share::call(r, crate::darwin::share::op::PNOTE_POST, &req, &mut []);
        return;
    }
    system_post(pid, hint, detail);
    if !any() {
        return;
    }
    let who: Vec<Listener> = registry().by_pid.get(&pid).map(|v| v.iter().map(|(_, f)| Arc::clone(f)).collect()).unwrap_or_default();
    for f in who {
        f(hint, detail);
    }
}

/// The global kernel's: who listens to each process of the page (the
/// listening process, its listener's id there, and the wait queue its
/// thread calls sleep on), and each listening process's notes not yet
/// taken.
#[derive(Default)]
struct System {
    listens: HashMap<i32, Vec<(i32, u64, u32)>>,
    inbox: HashMap<i32, Vec<(u64, u32, u32)>>,
}

static SYSTEM: Mutex<Option<System>> = Mutex::new(None);

fn system<R>(f: impl FnOnce(&mut System) -> R) -> R {
    f(SYSTEM.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(System::default))
}

/// A note of process `pid`'s, left for each process of the page that
/// listens to it, and that process rung.
fn system_post(pid: i32, hint: u32, detail: u32) {
    let bells = system(|s| {
        let Some(l) = s.listens.get(&pid).cloned() else { return Vec::new() };
        let mut bells = Vec::new();
        for (listener, id, bell) in l {
            s.inbox.entry(listener).or_default().push((id, hint, detail));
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

/// The global kernel's [`crate::darwin::share::op::PNOTE_LISTEN`],
/// `PNOTE_FORGET`, `PNOTE_POST` and `PNOTE_TAKE`.
pub(crate) fn serve(o: u32, req: &[u8], out: &mut [u8]) -> i64 {
    use crate::darwin::share::op;
    const EINVAL: i64 = 22;
    let i32_at = |at: usize| i32::from_le_bytes(req[at..at + 4].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(req[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(req[at..at + 8].try_into().unwrap());
    match (o, req.len()) {
        (op::PNOTE_LISTEN, 20) => {
            let (listener, pid, id, bell) = (i32_at(0), i32_at(4), u64_at(8), u32_at(16));
            system(|s| s.listens.entry(pid).or_default().push((listener, id, bell)));
            0
        }
        (op::PNOTE_FORGET, 12) => {
            let (listener, id) = (i32_at(0), u64_at(4));
            system(|s| {
                for v in s.listens.values_mut() {
                    v.retain(|&(l, i, _)| !(l == listener && i == id));
                }
                s.listens.retain(|_, v| !v.is_empty());
                if let Some(b) = s.inbox.get_mut(&listener) {
                    b.retain(|&(i, ..)| i != id);
                }
            });
            0
        }
        (op::PNOTE_POST, 12) => {
            system_post(i32_at(0), u32_at(4), u32_at(8));
            0
        }
        (op::PNOTE_TAKE, 4) => {
            let listener = i32_at(0);
            system(|s| {
                let pending = s.inbox.get(&listener).map_or(0, Vec::len);
                let need = pending * 16;
                if need > out.len() {
                    return need as i64;
                }
                for (k, (id, hint, detail)) in s.inbox.remove(&listener).unwrap_or_default().into_iter().enumerate() {
                    out[k * 16..k * 16 + 8].copy_from_slice(&id.to_le_bytes());
                    out[k * 16 + 8..k * 16 + 12].copy_from_slice(&hint.to_le_bytes());
                    out[k * 16 + 12..k * 16 + 16].copy_from_slice(&detail.to_le_bytes());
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
/// wakes. False natively, and for a process with no listener.
pub fn inbox_waiting() -> bool {
    let Some(r) = crate::darwin::share::remote() else { return false };
    if !any() {
        return false;
    }
    (r.call)(crate::darwin::share::op::PNOTE_TAKE, &crate::darwin::held::me().to_le_bytes(), &mut []) > 0
}

/// In the page, the notes the global kernel left for this process, given
/// to its listeners: whether there were any.
pub fn take_inbox() -> bool {
    let Some(r) = crate::darwin::share::remote() else { return false };
    let b = crate::darwin::share::call_read(r, crate::darwin::share::op::PNOTE_TAKE, &crate::darwin::held::me().to_le_bytes());
    if b.is_empty() {
        return false;
    }
    for c in b.chunks_exact(16) {
        let id = u64::from_le_bytes(c[..8].try_into().unwrap());
        let (hint, detail) = (u32::from_le_bytes(c[8..12].try_into().unwrap()), u32::from_le_bytes(c[12..16].try_into().unwrap()));
        let f = {
            let r = registry();
            r.pids.get(&id).and_then(|pid| r.by_pid.get(pid)).and_then(|v| v.iter().find(|(i, _)| *i == id)).map(|(_, f)| Arc::clone(f))
        };
        if let Some(f) = f {
            f(hint, detail);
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

    /// The global kernel keeps who listens to a process of the page and
    /// leaves each note for the listening process, until it takes them or
    /// ends.
    #[test]
    fn a_note_waits_for_the_process_that_listens() {
        let (target, listener): (i32, i32) = (9_001, 9_002);
        let listen = |id: u64| {
            let mut req = listener.to_le_bytes().to_vec();
            req.extend_from_slice(&target.to_le_bytes());
            req.extend_from_slice(&id.to_le_bytes());
            req.extend_from_slice(&0u32.to_le_bytes());
            assert_eq!(serve(op::PNOTE_LISTEN, &req, &mut []), 0);
        };
        let post = |hint: u32| {
            let mut req = target.to_le_bytes().to_vec();
            req.extend_from_slice(&hint.to_le_bytes());
            req.extend_from_slice(&7u32.to_le_bytes());
            assert_eq!(serve(op::PNOTE_POST, &req, &mut []), 0);
        };
        let take = || {
            let mut out = [0u8; 64];
            let n = serve(op::PNOTE_TAKE, &listener.to_le_bytes(), &mut out) as usize;
            out[..n].chunks(16).map(|c| (u64::from_le_bytes(c[..8].try_into().unwrap()), u32::from_le_bytes(c[8..12].try_into().unwrap()))).collect::<Vec<_>>()
        };
        listen(3);
        post(note::EXEC);
        post(note::EXIT | 5);
        assert_eq!(take(), vec![(3, note::EXEC), (3, note::EXIT | 5)]);
        assert!(take().is_empty(), "taken once");
        let mut forget = listener.to_le_bytes().to_vec();
        forget.extend_from_slice(&3u64.to_le_bytes());
        assert_eq!(serve(op::PNOTE_FORGET, &forget, &mut []), 0);
        post(note::EXEC);
        assert!(take().is_empty(), "no longer listening");
        listen(4);
        post(note::FORK);
        system_exited(listener);
        assert!(take().is_empty(), "an ended process's notes let go");
        assert_eq!(serve(op::PNOTE_POST, &[0; 4], &mut []), -22);
    }
}

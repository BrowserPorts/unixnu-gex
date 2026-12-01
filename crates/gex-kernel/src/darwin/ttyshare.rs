//! The system's terminals in the page.
//!
//! XNU keeps one of each terminal (`km_tty[0]`, each pty's), one `constty`,
//! one table of the ptys' slots and one session for each number: a terminal
//! one process opens, every process reaches, and a change one makes, every
//! process sees. In the page each process is an instance of this crate of
//! its own ([`super::share`]), so the terminals, the console's choice of
//! one, the ptys' tables, the terminal devices' records ([`super::ttydev`])
//! and the sessions' terminal state are the global kernel's, which keeps
//! them as each process gave them back. A terminal's lock, a session's
//! lock or a look at a table takes them whole for as long as natively the
//! lock is held ([`hold`]), and gives them back with what it changed.
//!
//! A terminal's wait queues are the system's (each process's copy names
//! the same queue), and a thread of another process asleep on one of its
//! channels is woken through that process's task
//! ([`super::tty::take_remote_wakes`]), its call going on there.
//!
//! Natively (and in the global kernel itself) every terminal is this
//! kernel's own, and none of this does anything.

use std::cell::Cell;
use std::sync::{Arc, Mutex, MutexGuard};

use super::ipc::wire::{Bad, Get, Put};
use super::lockf::Waker;
use super::share::{self, remote, Taking, Whole};
use super::tty::{TakeUp, Tty, TtyCell};

/// The thread of this process holding the system's terminals: the
/// process's lock of them, which another of its threads waits for.
static HOLDER: Mutex<()> = Mutex::new(());

thread_local! {
    /// How deep this thread's calls are in holds of the system's terminals.
    static DEPTH: Cell<usize> = const { Cell::new(0) };
    /// How deep this thread is in kernel calls ([`Call`]).
    static IN_CALL: Cell<usize> = const { Cell::new(0) };
}

/// A thread's kernel call (a Darwin call, its thread calls): the terminals
/// it reaches are the system's, held. Outside one (the host's own look at a
/// process's devices, at its start or for a readiness probe, made without
/// the process's kernel lock), a look is at this process's copy as its last
/// call left it, and takes nothing from the global kernel: a hold there
/// would wait for the process's other threads, one of which may be in a
/// call waiting for this one. Every change to a terminal is a call's.
pub(crate) struct Call;

impl Call {
    pub(crate) fn enter() -> Call {
        IN_CALL.with(|c| c.set(c.get() + 1));
        Call
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        IN_CALL.with(|c| c.set(c.get() - 1));
    }
}

/// A hold of the system's terminals: the outermost of a thread's has the
/// process's lock of them, and gives them back when it goes; one inside it
/// counts its depth; one natively, or outside a kernel call, is nothing.
pub(crate) struct Hold(HoldKind);

enum HoldKind {
    None,
    Nested,
    Outer(Outer),
}

struct Outer(#[allow(dead_code)] MutexGuard<'static, ()>);

impl Drop for Hold {
    fn drop(&mut self) {
        let outer = match std::mem::replace(&mut self.0, HoldKind::None) {
            HoldKind::None => return,
            HoldKind::Nested => {
                DEPTH.with(|d| d.set(d.get().checked_sub(1).expect("gex: a hold of the system's terminals let go after the hold it was taken in")));
                return;
            }
            HoldKind::Outer(o) => o,
        };
        // Still held while encoded: a lock taken there is this one's.
        share::give_whole(Whole::Ttys, &encode());
        DEPTH.with(|d| d.set(0));
        drop(outer);
    }
}

/// Take the system's terminals (this thread's calls in them until the
/// hold goes, the process's other threads' waiting), what other processes
/// changed taken up first. Nothing natively.
pub(crate) fn hold() -> Hold {
    if remote().is_none() || IN_CALL.with(|c| c.get()) == 0 {
        return Hold(HoldKind::None);
    }
    if DEPTH.with(|d| d.get()) > 0 {
        DEPTH.with(|d| d.set(d.get() + 1));
        return Hold(HoldKind::Nested);
    }
    let outer = Outer(HOLDER.lock().unwrap_or_else(|e| e.into_inner()));
    DEPTH.with(|d| d.set(1));
    let b = share::take_whole(Whole::Ttys, "kernel call").expect("the system's terminals in the page");
    // None given back yet: this process's are the system's (none made).
    if !b.is_empty() {
        if let Err(e) = apply(&b) {
            panic!("gex: the global kernel's terminals are not ones this process can take up ({e:?})");
        }
    }
    Hold(HoldKind::Outer(outer))
}

/// This process and its threads' waker parts ([`Waker`]): its pid, the
/// inbox of its lock wakes and the bell of its thread calls, which a
/// sleeper of its own taken up again is woken by.
static LOCAL: Mutex<Option<(i32, Arc<Mutex<Vec<i32>>>, Arc<super::timer::Bell>)>> = Mutex::new(None);

/// This process's waker parts, for the sleepers of its own the system's
/// terminals carry: before its Darwin calls, when they are new.
pub(crate) fn set_local(pid: i32, inbox: &Arc<Mutex<Vec<i32>>>, bell: &Arc<super::timer::Bell>) {
    if remote().is_none() {
        return;
    }
    let mut g = LOCAL.lock().unwrap_or_else(|e| e.into_inner());
    let same = g.as_ref().is_some_and(|(p, i, b)| *p == pid && Arc::ptr_eq(i, inbox) && Arc::ptr_eq(b, bell));
    if !same {
        *g = Some((pid, Arc::clone(inbox), Arc::clone(bell)));
    }
}

/// What a take-up here has ([`TakeUp`]): the sessions taken up, and this
/// process's wakers.
struct Here;

impl TakeUp for Here {
    fn session(&mut self, sid: i32, serial: u64) -> Arc<super::ctty::Session> {
        super::ctty::session_of(sid, serial)
    }

    fn waker(&mut self, pid: i32, tid: i32) -> Option<Waker> {
        let g = LOCAL.lock().unwrap_or_else(|e| e.into_inner());
        let (me, inbox, bell) = g.as_ref()?;
        (*me == pid).then(|| Waker { pid, tid, inbox: Arc::clone(inbox), bell: Arc::clone(bell) })
    }

    fn sync_waker(&mut self, pid: i32, id: u64) -> Option<Arc<super::tty::SyncWake>> {
        (pid == super::held::me()).then(|| super::tty::sync_wake_of(id)).flatten()
    }
}

/// A terminal by its place: `km_tty[0]`, a ptmx slot, a BSD pty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Name {
    Km,
    Ptmx(usize),
    Bsd(usize),
}

fn put_name(p: &mut Put, n: Name) {
    match n {
        Name::Km => p.u8(0),
        Name::Ptmx(i) => {
            p.u8(1);
            p.len(i);
        }
        Name::Bsd(i) => {
            p.u8(2);
            p.len(i);
        }
    }
}

fn get_name(g: &mut Get<'_>) -> Result<Name, Bad> {
    Ok(match g.u8()? {
        0 => Name::Km,
        1 => Name::Ptmx(g.u64()? as usize),
        2 => Name::Bsd(g.u64()? as usize),
        _ => return Err(g.bad("a terminal's name")),
    })
}

fn put_node(p: &mut Put, n: super::ptmx::PtsNode) {
    p.u32(n.uid);
    p.u32(n.gid);
    p.u32(n.mode);
}

fn get_node(g: &mut Get<'_>) -> Result<super::ptmx::PtsNode, Bad> {
    Ok(super::ptmx::PtsNode { uid: g.u32()?, gid: g.u32()?, mode: g.u32()? })
}

/// This process's terminals, each with its name.
fn named() -> Vec<(Name, Arc<TtyCell>)> {
    let mut out = Vec::new();
    if let Some(k) = super::km::km_made() {
        out.push((Name::Km, k));
    }
    let (slots, _) = super::ptmx::slots();
    out.extend(slots.into_iter().enumerate().filter_map(|(i, e)| e.map(|(c, _, _)| (Name::Ptmx(i), c))));
    let (bsd, _) = super::ptmx::bsd_ttys();
    out.extend(bsd.into_iter().enumerate().filter_map(|(i, e)| e.map(|c| (Name::Bsd(i), c))));
    out
}

/// A terminal's state into `p`.
fn put_tty(p: &mut Put, c: &TtyCell) {
    c.put_state(p, super::held::me());
}

/// The system's terminals as this process holds them: the sessions, the
/// console's terminal, the ptys' slots (each with its terminal, open bits
/// and node) and BSD ptys, `ptmx_max`, `constty`, then the devices'
/// records.
fn encode() -> Vec<u8> {
    let names = named();
    let name_of = |c: &Arc<TtyCell>| names.iter().find(|(_, t)| Arc::ptr_eq(t, c)).map(|(n, _)| *n);
    let mut p = Put(Vec::new());
    super::ctty::sessions_put(&mut p, &mut |p, tty| p.opt(tty.and_then(name_of), put_name));
    p.opt(super::km::km_made(), |p, k| put_tty(p, &k));
    let (slots, free) = super::ptmx::slots();
    p.len(slots.len());
    for e in &slots {
        p.opt(e.as_ref(), |p, (c, open, node)| {
            put_tty(p, c);
            p.u32(*open);
            p.opt(*node, put_node);
        });
    }
    p.len(free);
    let (bsd, nodes) = super::ptmx::bsd_ttys();
    p.len(bsd.len());
    for e in &bsd {
        p.opt(e.as_ref(), |p, c| put_tty(p, c));
    }
    p.len(nodes.len());
    for &n in &nodes {
        put_node(&mut p, n);
    }
    p.i32(super::ptmx::ptmx_max_raw());
    p.opt(super::tty::constty_raw().as_ref().and_then(name_of), put_name);
    super::ttydev::devs_put(&mut p);
    p.0
}

/// Take up the system's terminals [`encode`] gave: each terminal this
/// process has at the same place keeps its cell (its state the system's),
/// one it has not is made; the sessions' terminals named after.
fn apply(b: &[u8]) -> Result<(), Bad> {
    let g = &mut Get::new(b);
    let sessions = super::ctty::sessions_get(g, &mut |g| g.opt(get_name))?;
    let mut here = Here;
    if let Some(t) = g.opt(|g| Tty::get(g, &mut here))? {
        super::km::km_tty().set_state(t);
    }
    let (old, _) = super::ptmx::slots();
    let n = g.len()?;
    let mut slots = Vec::with_capacity(n);
    for i in 0..n {
        let e = g.opt(|g| Ok((Tty::get(g, &mut here)?, g.u32()?, g.opt(get_node)?)))?;
        slots.push(e.map(|(t, open, node)| (keep(old.get(i).and_then(|o| o.as_ref()).map(|o| &o.0), t), open, node)));
    }
    let free = g.u64()? as usize;
    super::ptmx::set_slots(slots, free);
    let (old, _) = super::ptmx::bsd_ttys();
    let n = g.len()?;
    let mut bsd = Vec::with_capacity(n);
    for i in 0..n {
        let t = g.opt(|g| Tty::get(g, &mut here))?;
        bsd.push(t.map(|t| keep(old.get(i).and_then(|o| o.as_ref()), t)));
    }
    let mut nodes = Vec::new();
    for _ in 0..g.len()? {
        nodes.push(get_node(g)?);
    }
    super::ptmx::set_bsd_ttys(bsd, nodes);
    super::ptmx::set_ptmx_max_raw(g.i32()?);
    let names = named();
    let cell_of = |n: Name| names.iter().find(|(m, _)| *m == n).map(|(_, c)| Arc::clone(c));
    let constty = g.opt(get_name)?;
    super::tty::set_constty_raw(constty.and_then(cell_of));
    super::ttydev::devs_get(g)?;
    if !g.done() {
        return Err(g.bad("bytes past the terminals"));
    }
    for (s, name) in sessions {
        s.lock().ttyp = name.and_then(cell_of);
    }
    Ok(())
}

/// A terminal's cell here: this process's at that place, given the
/// system's state, or a new one.
fn keep(old: Option<&Arc<TtyCell>>, t: Tty) -> Arc<TtyCell> {
    match old {
        Some(c) => {
            c.set_state(t);
            Arc::clone(c)
        }
        None => TtyCell::of_state(t),
    }
}

/// The system's terminals, as the global kernel keeps them: the bytes the
/// last holder gave back (none before the first) and who holds them.
struct System {
    bytes: Vec<u8>,
    taken: Option<(i32, String)>,
}

static SYSTEM: Mutex<System> = Mutex::new(System { bytes: Vec::new(), taken: None });

fn system() -> MutexGuard<'static, System> {
    SYSTEM.lock().unwrap_or_else(|e| e.into_inner())
}

/// A process of the page takes the system's terminals, in its kernel call
/// `call`, with `room` bytes for them.
pub(crate) fn system_take(pid: i32, call: String, room: usize) -> Taking {
    let mut s = system();
    if s.taken.is_some() {
        return Taking::Held;
    }
    if s.bytes.len() > room {
        return Taking::Long(s.bytes.len());
    }
    s.taken = Some((pid, call));
    Taking::Got(s.bytes.clone())
}

/// Its holder gives them back. `EINVAL` from a process that does not hold
/// them.
pub(crate) fn system_put(pid: i32, b: &[u8]) -> Result<(), i64> {
    let mut s = system();
    if !s.taken.as_ref().is_some_and(|(p, _)| *p == pid) {
        return Err(22);
    }
    s.bytes = b.to_vec();
    s.taken = None;
    Ok(())
}

/// Process `pid` of the page has exited: the terminals, if it held them,
/// as they were last given back, the loss recorded. Whether it held them.
pub(crate) fn system_exited(pid: i32) -> bool {
    let mut s = system();
    if !s.taken.as_ref().is_some_and(|(p, _)| *p == pid) {
        return false;
    }
    let (_, call) = s.taken.take().expect("held");
    drop(s);
    share::note_lost(pid, &share::lost_in_call(pid, "the system's terminals", &call));
    true
}


/// A forked child's Worker (the page), its memory a copy of its parent's:
/// no terminal sleeper of its own yet.
pub(crate) fn fork_reset() {
    crate::fork_forget(&LOCAL, None, "its terminal sleepers");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_goes_through_the_bytes() {
        for n in [Name::Km, Name::Ptmx(3), Name::Bsd(15)] {
            let mut p = Put(Vec::new());
            put_name(&mut p, n);
            let g = &mut Get::new(&p.0);
            assert_eq!(get_name(g).unwrap(), n);
            assert!(g.done());
        }
    }

    #[test]
    fn the_system_terminals_are_held_by_one() {
        assert!(matches!(system_take(5, "open".into(), 1024), Taking::Got(b) if b.is_empty()));
        assert!(matches!(system_take(6, "open".into(), 1024), Taking::Held));
        assert_eq!(system_put(6, b"x"), Err(22));
        assert_eq!(system_put(5, b"ttys"), Ok(()));
        assert!(matches!(system_take(6, "read".into(), 2), Taking::Long(4)));
        assert!(matches!(system_take(6, "read".into(), 1024), Taking::Got(b) if b == b"ttys"));
        assert!(system_exited(6));
        assert!(!system_exited(6));
    }
}

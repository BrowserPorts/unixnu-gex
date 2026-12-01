//! Sessions and process groups as a terminal sees them (`struct session`
//! and `struct pgrp`, `bsd/kern/kern_proc.c`): a session's controlling
//! terminal (`s_ttyvp`, `s_ttyp`, `s_ttypgrpid`, `s_ttydev`), its leader,
//! and the identity of a process group a terminal holds as its foreground
//! group.
//!
//! The process table keeps the members of each session and group by
//! number. A session here is the object a number named when it was made:
//! a terminal holds the session it was attached to, and a later session
//! of the same number is another one (`tp->t_session == sessp` compares
//! the objects). A group is named by its number and the serial the table
//! gave it when it was made, for the same reason.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use super::tty::TtyCell;

/// `NODEV`.
pub const NODEV: u32 = u32::MAX;
/// `NO_PID`.
pub const NO_PID: i32 = -1;

/// A process group: its number and the serial of the group that number
/// names now (the table's, made when the group was).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pgrp {
    pub id: i32,
    pub serial: u64,
}

/// The vnode a session's controlling terminal was attached through
/// (`s_ttyvp`, `s_ttyvid`): the device's node and the generation it had,
/// which a revoke moves on (`vnode_getwithvid` failing after it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TtyVnode {
    pub dev: u32,
    pub vid: u64,
}

/// `struct session`'s terminal state, under `s_mlock`.
#[derive(Default)]
pub struct SessionState {
    /// `s_leader`: the session leader while it lives.
    pub leader: Option<i32>,
    /// `s_ttyvp` and `s_ttyvid`.
    pub ttyvp: Option<TtyVnode>,
    /// `s_ttyp`.
    pub ttyp: Option<Arc<TtyCell>>,
    /// `s_ttypgrpid`.
    pub ttypgrpid: i32,
    /// `s_ttydev`.
    pub ttydev: u32,
    /// `S_CTTYREF`: `/dev/tty` has opened the terminal for the session.
    pub cttyref: bool,
}

/// `struct session`.
pub struct Session {
    pub sid: i32,
    /// Which session of that number it is: the system's count of sessions
    /// made when it was ([`next_serial`]).
    pub serial: u64,
    state: Mutex<SessionState>,
}

/// The sessions made so far, the system's: each session's serial.
static SESSION_SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The next session's serial.
fn next_serial() -> u64 {
    SESSION_SERIAL.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("sid", &self.sid).finish()
    }
}

impl Session {
    pub fn new(sid: i32, leader: Option<i32>) -> Arc<Session> {
        Arc::new(Session { sid, serial: next_serial(), state: Mutex::new(SessionState { leader, ttypgrpid: NO_PID, ttydev: NODEV, ..Default::default() }) })
    }

    /// `session_lock`: in the page, inside a hold of the system's
    /// terminals, whose sessions they are ([`super::ttyshare`]).
    pub fn lock(&self) -> SessionGuard<'_> {
        let hold = super::ttyshare::hold();
        SessionGuard { g: self.state.lock().unwrap_or_else(|e| e.into_inner()), _hold: hold }
    }
}

/// A locked session (`session_lock` to `session_unlock`); its lock let go
/// before the hold it was taken in.
pub struct SessionGuard<'a> {
    g: MutexGuard<'a, SessionState>,
    _hold: super::ttyshare::Hold,
}

impl std::ops::Deref for SessionGuard<'_> {
    type Target = SessionState;
    fn deref(&self) -> &SessionState {
        &self.g
    }
}

impl std::ops::DerefMut for SessionGuard<'_> {
    fn deref_mut(&mut self) -> &mut SessionState {
        &mut self.g
    }
}

impl SessionState {
    /// `session_set_tty_locked`: the terminal the session now has; the one
    /// it had before.
    pub fn set_tty(&mut self, tp: &Arc<TtyCell>, dev: u32) -> Option<Arc<TtyCell>> {
        self.ttydev = dev;
        self.ttyp.replace(Arc::clone(tp))
    }

    /// `session_clear_tty_locked`: the terminal the session had.
    pub fn clear_tty(&mut self) -> Option<Arc<TtyCell>> {
        self.ttyvp = None;
        self.ttypgrpid = NO_PID;
        self.ttydev = NODEV;
        self.ttyp.take()
    }
}

/// Every session by number: the one `setsid` (or the first process) made
/// for that number. A number stays a session's while a process of it
/// lives, so the table's own reuse of numbers never meets one in use.
static SESSIONS: Mutex<Option<HashMap<i32, Arc<Session>>>> = Mutex::new(None);

/// The session numbered `sid`, made with `leader` if the table has none
/// of that number yet (the first process's, which no `setsid` made).
pub fn session(sid: i32, leader: Option<i32>) -> Arc<Session> {
    let _system = super::ttyshare::hold();
    let mut g = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(g.get_or_insert_with(HashMap::new).entry(sid).or_insert_with(|| Session::new(sid, leader)))
}

/// A process's controlling terminal as kinfo and proc_info report it:
/// its session's `s_ttydev` and `s_ttypgrpid` while it has P_CONTROLT.
pub fn proc_tty(procs: &crate::proc::ProcTable, pid: i32) -> Option<(u32, i32)> {
    let _system = super::ttyshare::hold();
    if !procs.controlt(pid) {
        return None;
    }
    let sid = procs.sid(pid, pid).ok()?;
    let s = session(sid, None);
    let st = s.lock();
    Some((st.ttydev, st.ttypgrpid))
}

/// `setsid`'s new session for `pid`, in place of any older one of that
/// number.
pub fn new_session(pid: i32) -> Arc<Session> {
    let _system = super::ttyshare::hold();
    let s = Session::new(pid, Some(pid));
    SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).insert(pid, Arc::clone(&s));
    s
}

/// The sessions, for another process of the page to take up
/// ([`super::ttyshare`]): the serial count, then each session's number,
/// serial and terminal state, its terminal named by `tty`.
pub(crate) fn sessions_put(p: &mut super::ipc::wire::Put, tty: &mut dyn FnMut(&mut super::ipc::wire::Put, Option<&Arc<TtyCell>>)) {
    p.u64(SESSION_SERIAL.load(std::sync::atomic::Ordering::Acquire));
    let g = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    let mut all: Vec<Arc<Session>> = g.as_ref().map_or_else(Vec::new, |m| m.values().cloned().collect());
    drop(g);
    all.sort_unstable_by_key(|s| s.sid);
    p.len(all.len());
    for s in all {
        p.i32(s.sid);
        p.u64(s.serial);
        let st = s.lock();
        p.opt(st.leader, |p, l| p.i32(l));
        p.opt(st.ttyvp, |p, v| {
            p.u32(v.dev);
            p.u64(v.vid);
        });
        tty(p, st.ttyp.as_ref());
        p.i32(st.ttypgrpid);
        p.u32(st.ttydev);
        p.bool(st.cttyref);
    }
}

/// The sessions [`sessions_put`] gave, in place of this process's: a
/// session of the same number and serial kept (and given that state), the
/// others made. Each one's terminal, as `tty` read its name, is for the
/// caller to give it once the terminals are taken up.
pub(crate) fn sessions_get<N>(g: &mut super::ipc::wire::Get<'_>, tty: &mut dyn FnMut(&mut super::ipc::wire::Get<'_>) -> Result<Option<N>, super::ipc::wire::Bad>) -> Result<Vec<(Arc<Session>, Option<N>)>, super::ipc::wire::Bad> {
    let serials = g.u64()?;
    let mut m = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    let old = m.take().unwrap_or_default();
    let mut new = HashMap::new();
    let mut out = Vec::new();
    for _ in 0..g.len()? {
        let (sid, serial) = (g.i32()?, g.u64()?);
        let leader = g.opt(|g| g.i32())?;
        let ttyvp = g.opt(|g| Ok(TtyVnode { dev: g.u32()?, vid: g.u64()? }))?;
        let name = tty(g)?;
        let (ttypgrpid, ttydev, cttyref) = (g.i32()?, g.u32()?, g.bool()?);
        let s = match old.get(&sid) {
            Some(s) if s.serial == serial => Arc::clone(s),
            _ => Arc::new(Session { sid, serial, state: Mutex::new(SessionState::default()) }),
        };
        {
            let mut st = s.lock();
            *st = SessionState { leader, ttyvp, ttyp: st.ttyp.take(), ttypgrpid, ttydev, cttyref };
        }
        new.insert(sid, Arc::clone(&s));
        out.push((s, name));
    }
    *m = Some(new);
    SESSION_SERIAL.store(serials, std::sync::atomic::Ordering::Release);
    Ok(out)
}

/// The session numbered `sid` of serial `serial`: the table's, or one no
/// longer in it (a terminal's whose session has gone), made.
pub(crate) fn session_of(sid: i32, serial: u64) -> Arc<Session> {
    let g = SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    match g.as_ref().and_then(|m| m.get(&sid)) {
        Some(s) if s.serial == serial => Arc::clone(s),
        _ => Arc::new(Session { sid, serial, state: Mutex::new(SessionState { ttypgrpid: NO_PID, ttydev: NODEV, ..Default::default() }) }),
    }
}

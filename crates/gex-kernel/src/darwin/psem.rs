//! POSIX semaphores (`bsd/kern/posix_sem.c`, xnu-10063.141.1).
//!
//! The names live in one table for the host process, as shared memory's
//! do. Each is a counting semaphore with FIFO wakeups, as the Mach
//! semaphore `semaphore_create(SYNC_POLICY_FIFO)` makes for it, and each
//! open is a descriptor (`DTYPE_PSXSEM`). A waiter in another process is
//! woken as an advisory lock's is: its thread on its process's list, and
//! its bell rung.
//!
//! In the page every process has a memory of its own, and the system's
//! semaphores are the global kernel's ([`serve`]): each process's opens
//! name one there, and a wakeup it hands is left there for the waiter's
//! process, whose thread calls its ring wakes take it ([`wakes_waiting`]).

use super::lockf::Waker;
use super::sysno as sys;
use super::wait::{Wait, WaitResult};
use crate::errno::{Errno, SysResult};
use crate::file::OpenFile;
use crate::syscalls::{Kernel, SyscallOutcome};
use crate::vfs::{FileHandle, Metadata};
use crate::GuestMem;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

/// `PSEMNAMLEN`: the name with its NUL is at most this long.
pub const PSEMNAMLEN: usize = 31;
/// `SEM_VALUE_MAX`.
const SEM_VALUE_MAX: u64 = 32767;
/// `MAXPATHLEN`, what `copyinstr` takes the name into.
const MAXPATHLEN: usize = 1024;
const FREAD: u32 = 1;
const FWRITE: u32 = 2;
const O_CREAT: u32 = 0x200;
const O_EXCL: u32 = 0x800;
const O_EXEC: u32 = 0x4000_0000;
const ALLPERMS: u32 = 0o7777;

/// A waiter's state: still waiting, handed the wakeup, or gone (a signal
/// took it out first).
const WAITING: u8 = 0;
const HANDED: u8 = 1;
const GONE: u8 = 2;

struct Waiter {
    waker: Waker,
    state: Arc<AtomicU8>,
}

#[derive(Default)]
struct Inner {
    count: u64,
    waiters: VecDeque<Waiter>,
    /// `psem_usecount`: the name's reference and each open's.
    usecount: u32,
    /// `PSEM_REMOVED`: unlinked while still open.
    removed: bool,
    /// `psem_creator_pid` and `psem_creator_uniqueid`: its maker's, or the
    /// process's that last opened or unlinked it with no other open.
    creator: (i32, u64),
}

/// A semaphore (`struct pseminfo`).
pub struct Psem {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    inner: Mutex<Inner>,
    /// In the page, the system's semaphore this is ([`serve`]): its count,
    /// waiters and references are there, not in `inner`.
    pub global: Option<u64>,
}

impl std::fmt::Debug for Psem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Psem").field("name", &self.name).field("mode", &self.mode).finish_non_exhaustive()
    }
}

impl Psem {
    /// `psem_usecount`.
    pub fn usecount(&self) -> u32 {
        let _names = names();
        self.inner().usecount
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `semaphore_signal`: the first waiter still waiting is handed the
    /// wakeup; with none, the count goes up.
    fn signal(&self) {
        let mut i = self.inner();
        while let Some(w) = i.waiters.pop_front() {
            if w.state.compare_exchange(WAITING, HANDED, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                w.waker.inbox.lock().unwrap_or_else(|e| e.into_inner()).push(w.waker.tid);
                w.waker.bell.ring();
                return;
            }
        }
        i.count += 1;
    }
}

/// The host process's names (`psemhashtbl`).
static NAMES: Mutex<BTreeMap<String, Arc<Psem>>> = Mutex::new(BTreeMap::new());

fn names() -> std::sync::MutexGuard<'static, BTreeMap<String, Arc<Psem>>> {
    NAMES.lock().unwrap_or_else(|e| e.into_inner())
}

/// An open of a semaphore (`struct psemnode`), which `psem_close` lets go
/// of when its last descriptor closes.
#[derive(Debug)]
pub struct PsemHandle(pub Arc<Psem>);

impl Drop for PsemHandle {
    fn drop(&mut self) {
        // psem_close: with the name gone and no open left, it is deleted,
        // which is the last reference going.
        if let Some(id) = self.0.global {
            sys_ref(id, super::held::me(), false);
            return;
        }
        let _names = names();
        self.0.inner().usecount -= 1;
    }
}

impl FileHandle for PsemHandle {
    fn as_posix_sem(self: Arc<Self>) -> Option<Arc<Psem>> {
        Some(Arc::clone(&self.0))
    }

    /// `fo_no_read` and `fo_no_write`.
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> SysResult {
        Err(Errno::ENXIO)
    }

    fn write_at(&self, _offset: u64, _buf: &[u8]) -> SysResult {
        Err(Errno::ENXIO)
    }

    /// `fstat1` has no case for it.
    fn metadata(&self) -> Result<Metadata, Errno> {
        Err(Errno::EBADF)
    }
}

/// A semaphore wait in progress: the thread's entry in
/// [`super::DTask::psem_waits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cont;

/// What a waiting thread waits on, and its place in the queue.
pub type Waiting = (Arc<Psem>, Arc<AtomicU8>);

impl Kernel {
    /// The name, as `copyinstr` into MAXPATHLEN gives it, no longer than
    /// PSEMNAMLEN with its NUL.
    fn darwin_psem_name(&self, m: &GuestMem<'_>, at: u64) -> Result<String, Errno> {
        let mut buf = vec![0u8; MAXPATHLEN];
        let n = m.read_cstr_into(at, &mut buf)?.ok_or(Errno::ENAMETOOLONG)?;
        if n + 1 > PSEMNAMLEN {
            return Err(Errno::ENAMETOOLONG);
        }
        Ok(buf[..n].iter().map(|&b| char::from(b)).collect())
    }

    /// The Sandbox's answer for an operation on a semaphore of this name,
    /// made by `creator` (its pid and unique id, and whether it is the
    /// calling process: `args[0xe0]`, `args[0xe8]`, `args[0xf0]`).
    fn darwin_psem_mac(&mut self, op: &str, name: &str, creator: (i32, u64, bool)) -> Result<(), Errno> {
        let op = super::mac::OPERATION_NAMES.iter().position(|n| *n == op).expect("a Sandbox operation");
        let a = super::mac::SbArgs { kind: super::sandbox::kind::POSIX_IPC, string: Some(name.chars().map(|c| c as u8).collect()), creator: Some(creator), ..Default::default() };
        match self.darwin_sb_evaluate(op, &a) {
            0 => Ok(()),
            e => Err(super::errno::errno_of(e as i32)),
        }
    }

    /// The creator a check of an existing semaphore names: its record's;
    /// for an open or an unlink of one that nothing has open
    /// (`psem_usecount` 1, the name's own), the calling process, which the
    /// record then names (`0x...a00c30`).
    fn darwin_psem_creator(&self, p: &Psem, claim: bool) -> (i32, u64, bool) {
        if let Some(id) = p.global {
            return sys_creator(id, claim, self.pid, self.dtask.uniqueid);
        }
        let _n = names();
        let mut i = p.inner();
        if claim && i.usecount == 1 {
            i.creator = (self.pid, self.dtask.uniqueid);
            return (self.pid, self.dtask.uniqueid, true);
        }
        (i.creator.0, i.creator.1, false)
    }

    /// `psem_access`: root may; anyone else as `posix_cred_access` says.
    fn darwin_psem_access(&self, p: &Psem, fmode: u32) -> Result<(), Errno> {
        let cred = &self.dtask.cred;
        if cred.uid == 0 {
            return Ok(());
        }
        let req = (if fmode & FREAD != 0 { 0o400 } else { 0 }) | (if fmode & FWRITE != 0 { 0o200 } else { 0 });
        super::cred::posix_cred_access(cred, p.uid, p.gid, p.mode, req)
    }

    /// `sem_open(name, oflag, mode, value)`: a descriptor's number.
    fn darwin_sem_open(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        let name = self.darwin_psem_name(m, a[0])?;
        // falloc's refusal comes before the rest.
        if self.fds.list().len() >= self.fds.limit() {
            return Err(Errno::EMFILE);
        }
        let oflag = a[1] as u32;
        if oflag & O_EXEC != 0 {
            // FFLAGS keeps no access mode, and the file FEXEC, which a
            // descriptor here does not carry.
            self.darwin_unimplemented(format!("sem_open {name:?} with O_EXEC (an execute-only descriptor)"));
            return Err(Errno::EINVAL);
        }
        let mut fmode = super::shm::fflags(oflag);
        let (cmode, value) = (a[2] as u32 & ALLPERMS, a[3] as u32 as u64);
        if fmode & O_CREAT != 0 && value > SEM_VALUE_MAX {
            return Err(Errno::EINVAL);
        }
        // (in the page, the system's semaphores are the global kernel's)
        if super::share::remote().is_some() {
            return self.darwin_sem_open_system(name, fmode, cmode, value);
        }
        // A name another process of the page holds is in its memory: what
        // the open would find, or make, is not this one's to answer.
        let key = name.chars().map(|c| c as u8).collect::<Vec<u8>>();
        if let Some(h) = super::held::elsewhere(super::held::Kind::PsemName, &key, self.pid) {
            self.darwin_elsewhere(&format!("sem_open of the POSIX semaphore name {name:?}"), h);
            return Err(Errno::ENOSYS);
        }
        let found = names().get(&name).cloned();
        if fmode & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL && found.is_some() {
            return Err(Errno::EEXIST);
        }
        if fmode & (O_CREAT | O_EXCL) == O_CREAT && found.is_some() {
            fmode &= !O_CREAT;
        }
        let p = if fmode & O_CREAT != 0 {
            self.darwin_psem_mac("ipc-posix-sem-create", &name, (self.pid, self.dtask.uniqueid, true))?;
            let cred = &self.dtask.cred;
            let p = Arc::new(Psem {
                name: name.clone(),
                mode: cmode,
                uid: cred.uid,
                gid: cred.groups.first().copied().unwrap_or(0),
                inner: Mutex::new(Inner { count: value, usecount: 1, creator: (self.pid, self.dtask.uniqueid), ..Inner::default() }),
                global: None,
            });
            let made = {
                let mut n = names();
                // Another process's create between the look and now is the
                // name it finds.
                match n.get(&name) {
                    Some(_) if fmode & O_EXCL != 0 => return Err(Errno::EEXIST),
                    Some(other) => Err(Arc::clone(other)),
                    None => {
                        n.insert(name.clone(), Arc::clone(&p));
                        Ok(p)
                    }
                }
            };
            match made {
                Ok(p) => {
                    if let Some(h) = super::held::claim(super::held::Kind::PsemName, &key, self.pid) {
                        // Made in another process of the page meanwhile.
                        names().remove(&name);
                        self.darwin_elsewhere(&format!("sem_open of the POSIX semaphore name {name:?}"), h);
                        return Err(Errno::ENOSYS);
                    }
                    p
                }
                Err(other) => other,
            }
        } else {
            let p = found.ok_or(Errno::ENOENT)?;
            let creator = self.darwin_psem_creator(&p, true);
            self.darwin_psem_mac("ipc-posix-sem-open", &name, creator)?;
            self.darwin_psem_access(&p, fmode)?;
            p
        };
        {
            let _n = names();
            p.inner().usecount += 1;
        }
        let handle: Arc<dyn FileHandle> = Arc::new(PsemHandle(p));
        let file = OpenFile::new(handle, format!("/psem:{name}"), super::shm::file_flags(fmode), fmode & FREAD != 0, fmode & FWRITE != 0);
        self.fds.insert(file, false).map(|fd| fd as u64)
    }

    /// `sem_unlink(name)`: the name goes; the semaphore lives while open.
    fn darwin_sem_unlink(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        let name = self.darwin_psem_name(m, a[0])?;
        if super::share::remote().is_some() {
            let p = sys_lookup(&name).ok_or(Errno::ENOENT)?;
            let creator = self.darwin_psem_creator(&p, true);
            self.darwin_psem_mac("ipc-posix-sem-unlink", &name, creator)?;
            self.darwin_psem_access(&p, p.mode)?;
            sys_unlink(p.global.expect("the system's semaphore"), &name);
            return Ok(0);
        }
        let key = name.chars().map(|c| c as u8).collect::<Vec<u8>>();
        let Some(p) = names().get(&name).cloned() else {
            if let Some(h) = super::held::elsewhere(super::held::Kind::PsemName, &key, self.pid) {
                self.darwin_elsewhere(&format!("sem_unlink of the POSIX semaphore name {name:?}"), h);
                return Err(Errno::ENOSYS);
            }
            return Err(Errno::ENOENT);
        };
        let creator = self.darwin_psem_creator(&p, true);
        self.darwin_psem_mac("ipc-posix-sem-unlink", &name, creator)?;
        // psem_access with the semaphore's own mode as the open mode.
        self.darwin_psem_access(&p, p.mode)?;
        let mut n = names();
        if n.get(&name).is_some_and(|q| Arc::ptr_eq(q, &p)) {
            n.remove(&name);
            super::held::let_go(super::held::Kind::PsemName, &key, self.pid);
            let mut i = p.inner();
            i.usecount -= 1;
            i.removed = i.usecount != 0;
        }
        Ok(0)
    }

    /// The semaphore a descriptor is (`fp_get_ftype(DTYPE_PSXSEM)`).
    fn darwin_psem_of(&self, fd: u64) -> Result<Arc<Psem>, Errno> {
        let f = self.fds.get(fd as i32)?;
        Arc::clone(&f.handle).as_posix_sem().ok_or(Errno::EBADF)
    }

    /// `sem_close(sem)`.
    fn darwin_sem_close(&mut self, a: &[u64; 6]) -> Result<u64, Errno> {
        self.darwin_psem_of(a[0])?;
        self.fds.close(a[0] as i32).map(|_| 0)
    }

    /// `sem_trywait(sem)`: `semaphore_timedwait` of no time.
    fn darwin_sem_trywait(&mut self, a: &[u64; 6]) -> Result<u64, Errno> {
        let p = self.darwin_psem_of(a[0])?;
        self.darwin_psem_mac("ipc-posix-sem-wait", &p.name, self.darwin_psem_creator(&p, false))?;
        if let Some(id) = p.global {
            return if sys_call(op::PSEM_TRYWAIT, &id.to_le_bytes(), &mut []) == 0 { Ok(0) } else { Err(Errno::EAGAIN) };
        }
        let mut i = p.inner();
        if i.count == 0 {
            return Err(Errno::EAGAIN);
        }
        i.count -= 1;
        Ok(0)
    }

    /// `sem_post(sem)`.
    fn darwin_sem_post(&mut self, a: &[u64; 6]) -> Result<u64, Errno> {
        let p = self.darwin_psem_of(a[0])?;
        self.darwin_psem_mac("ipc-posix-sem-post", &p.name, self.darwin_psem_creator(&p, false))?;
        match p.global {
            Some(id) => {
                sys_call(op::PSEM_POST, &id.to_le_bytes(), &mut []);
            }
            None => p.signal(),
        }
        Ok(0)
    }

    /// The calls that answer at once.
    pub(crate) fn darwin_psem_call(&mut self, m: &mut GuestMem<'_>, raw: u64, a: &[u64; 6]) -> Option<Result<u64, Errno>> {
        Some(match raw {
            sys::SEM_OPEN => self.darwin_sem_open(m, a),
            sys::SEM_UNLINK => self.darwin_sem_unlink(m, a),
            sys::SEM_CLOSE => self.darwin_sem_close(a),
            sys::SEM_TRYWAIT => self.darwin_sem_trywait(a),
            sys::SEM_POST => self.darwin_sem_post(a),
            _ => return None,
        })
    }

    /// `sem_wait(sem)` and `sem_wait_nocancel`: `semaphore_wait`, which a
    /// signal ends (KERN_ABORTED, EINTR).
    pub(crate) fn darwin_sem_wait(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> SyscallOutcome {
        let r = self.darwin_psem_of(a[0]).and_then(|p| {
            let creator = self.darwin_psem_creator(&p, false);
            self.darwin_psem_mac("ipc-posix-sem-wait", &p.name, creator).map(|()| p)
        });
        let p = match r {
            Ok(p) => p,
            Err(e) => {
                super::thread::bsd_result(m, self.ctx_addr, Err(e), false);
                return SyscallOutcome::Continue;
            }
        };
        let state = Arc::new(AtomicU8::new(WAITING));
        if let Some(id) = p.global {
            let mut req = id.to_le_bytes().to_vec();
            req.extend_from_slice(&self.pid.to_le_bytes());
            req.extend_from_slice(&super::timer::bell_queue().to_le_bytes());
            let mut o = [0u8; 8];
            sys_call(op::PSEM_WAIT, &req, &mut o);
            let waiter = u64::from_le_bytes(o);
            if waiter == 0 {
                super::thread::bsd_result(m, self.ctx_addr, Ok(0), false);
                return SyscallOutcome::Continue;
            }
            waiters().insert(waiter, (self.tid, Arc::clone(&state)));
            self.dtask.psem_waits.insert(self.tid, (p, state));
            return self.darwin_block(m, Wait { deadline: None, cont: super::thread::Finish::Psem(Cont) });
        }
        {
            let mut i = p.inner();
            if i.count > 0 {
                i.count -= 1;
                drop(i);
                super::thread::bsd_result(m, self.ctx_addr, Ok(0), false);
                return SyscallOutcome::Continue;
            }
            i.waiters.push_back(Waiter { waker: self.darwin_waker(), state: Arc::clone(&state) });
        }
        self.dtask.psem_waits.insert(self.tid, (p, state));
        self.darwin_block(m, Wait { deadline: None, cont: super::thread::Finish::Psem(Cont) })
    }

    /// A wait's end: handed the wakeup, or taken out by a signal, unless the
    /// wakeup came first.
    pub(crate) fn darwin_psem_wait_done(&mut self, m: &mut GuestMem<'_>, c: Cont, res: WaitResult) -> Option<SyscallOutcome> {
        let (psem, state) = self.dtask.psem_waits.remove(&self.tid).expect("a semaphore wait");
        let r = match res {
            WaitResult::Awakened if state.load(Ordering::Acquire) == HANDED => Ok(0),
            // Woken for something else: still waiting.
            WaitResult::Awakened => {
                self.dtask.psem_waits.insert(self.tid, (psem, state));
                return Some(self.darwin_block(m, Wait { deadline: None, cont: super::thread::Finish::Psem(c) }));
            }
            _ => {
                if state.compare_exchange(WAITING, GONE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    match psem.global {
                        // Taken back from the system's queue, unless it was
                        // handed the wakeup there first.
                        Some(id) => {
                            let waiter = {
                                let mut w = waiters();
                                let k = w.iter().find(|(_, (_, s))| Arc::ptr_eq(s, &state)).map(|(&k, _)| k).expect("a semaphore wait in the system's queue");
                                w.remove(&k);
                                k
                            };
                            let mut req = id.to_le_bytes().to_vec();
                            req.extend_from_slice(&waiter.to_le_bytes());
                            req.extend_from_slice(&self.pid.to_le_bytes());
                            if sys_call(op::PSEM_CANCEL, &req, &mut []) == 1 { Err(Errno::EINTR) } else { Ok(0) }
                        }
                        None => {
                            psem.inner().waiters.retain(|w| !Arc::ptr_eq(&w.state, &state));
                            Err(Errno::EINTR)
                        }
                    }
                } else {
                    Ok(0)
                }
            }
        };
        super::thread::bsd_result(m, self.ctx_addr, r, false);
        None
    }
}

impl Kernel {
    /// `sem_open` in the page, of the system's semaphores: as
    /// [`Self::darwin_sem_open`] goes on once the name is taken, each look
    /// and change the global kernel's.
    fn darwin_sem_open_system(&mut self, name: String, mut fmode: u32, cmode: u32, value: u64) -> Result<u64, Errno> {
        let found = sys_lookup(&name);
        if fmode & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL && found.is_some() {
            return Err(Errno::EEXIST);
        }
        if fmode & (O_CREAT | O_EXCL) == O_CREAT && found.is_some() {
            fmode &= !O_CREAT;
        }
        let p = if fmode & O_CREAT != 0 {
            self.darwin_psem_mac("ipc-posix-sem-create", &name, (self.pid, self.dtask.uniqueid, true))?;
            let cred = &self.dtask.cred;
            let (uid, gid) = (cred.uid, cred.groups.first().copied().unwrap_or(0));
            // Another process's create between the look and now is the
            // name it finds.
            sys_create(&name, fmode & O_EXCL != 0, cmode, uid, gid, value, (self.pid, self.dtask.uniqueid))?
        } else {
            let p = found.ok_or(Errno::ENOENT)?;
            let creator = self.darwin_psem_creator(&p, true);
            self.darwin_psem_mac("ipc-posix-sem-open", &name, creator)?;
            self.darwin_psem_access(&p, fmode)?;
            p
        };
        let id = p.global.expect("the system's semaphore");
        sys_ref(id, self.pid, true);
        let handle: Arc<dyn FileHandle> = Arc::new(PsemHandle(Arc::new(p)));
        let file = OpenFile::new(handle, format!("/psem:{name}"), super::shm::file_flags(fmode), fmode & FREAD != 0, fmode & FWRITE != 0);
        self.fds.insert(file, false).map(|fd| fd as u64)
    }
}

use super::share::op;

/// A call to the global kernel's semaphores: its answer.
fn sys_call(o: u32, req: &[u8], out: &mut [u8]) -> i64 {
    let r = super::share::remote().expect("the system's semaphores through the global kernel");
    (r.call)(o, req, out)
}

/// A semaphore of the system's as an answer describes it: its id, mode,
/// owner, group, and its creator's unique id (its record is the global
/// kernel's).
const META: usize = 28;

fn put_meta(out: &mut [u8], id: u64, s: &GSem) {
    out[..8].copy_from_slice(&id.to_le_bytes());
    out[8..12].copy_from_slice(&s.mode.to_le_bytes());
    out[12..16].copy_from_slice(&s.uid.to_le_bytes());
    out[16..20].copy_from_slice(&s.gid.to_le_bytes());
    out[20..28].copy_from_slice(&s.creator.1.to_le_bytes());
}

fn of_meta(name: &str, b: &[u8]) -> Psem {
    let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    Psem { name: name.to_string(), mode: u32_at(8), uid: u32_at(12), gid: u32_at(16), inner: Mutex::new(Inner::default()), global: Some(u64::from_le_bytes(b[..8].try_into().unwrap())) }
}

/// The system's semaphore of `name`, if any.
fn sys_lookup(name: &str) -> Option<Psem> {
    let mut o = [0u8; META];
    (sys_call(op::PSEM_LOOKUP, name.as_bytes(), &mut o) == META as i64).then(|| of_meta(name, &o))
}

/// `sem_open`'s create in the system's table: the one made, or (unless
/// `excl`, EEXIST) the one another process made meanwhile.
#[allow(clippy::too_many_arguments)]
fn sys_create(name: &str, excl: bool, mode: u32, uid: u32, gid: u32, value: u64, creator: (i32, u64)) -> Result<Psem, Errno> {
    let mut req = vec![u8::from(excl)];
    for v in [mode, uid, gid] {
        req.extend_from_slice(&v.to_le_bytes());
    }
    req.extend_from_slice(&value.to_le_bytes());
    req.extend_from_slice(&creator.0.to_le_bytes());
    req.extend_from_slice(&creator.1.to_le_bytes());
    req.extend_from_slice(name.as_bytes());
    let mut o = [0u8; META];
    match sys_call(op::PSEM_CREATE, &req, &mut o) {
        n if n == META as i64 => Ok(of_meta(name, &o)),
        -17 => Err(Errno::EEXIST),
        n => panic!("gex: the global kernel answered a semaphore's create with {n}"),
    }
}

/// [`Kernel::darwin_psem_creator`] of the system's semaphore `id`.
fn sys_creator(id: u64, claim: bool, pid: i32, uniqueid: u64) -> (i32, u64, bool) {
    let mut req = id.to_le_bytes().to_vec();
    req.push(u8::from(claim));
    req.extend_from_slice(&pid.to_le_bytes());
    req.extend_from_slice(&uniqueid.to_le_bytes());
    let mut o = [0u8; 13];
    if sys_call(op::PSEM_CREATOR, &req, &mut o) != 13 {
        return (0, 0, false);
    }
    (i32::from_le_bytes(o[..4].try_into().unwrap()), u64::from_le_bytes(o[4..12].try_into().unwrap()), o[12] != 0)
}

/// Process `pid` opens (or closes) the system's semaphore `id`.
pub fn sys_ref(id: u64, pid: i32, open: bool) {
    let mut req = id.to_le_bytes().to_vec();
    req.extend_from_slice(&pid.to_le_bytes());
    req.push(u8::from(open));
    sys_call(op::PSEM_REF, &req, &mut []);
}

fn sys_unlink(id: u64, name: &str) {
    let mut req = id.to_le_bytes().to_vec();
    req.extend_from_slice(name.as_bytes());
    sys_call(op::PSEM_UNLINK, &req, &mut []);
}

/// An open of the system's semaphore `id` another process handed this one
/// (a fork's descriptor, already counted for it).
pub fn system_handle(id: u64, name: &str, mode: u32, uid: u32, gid: u32) -> Arc<dyn FileHandle> {
    Arc::new(PsemHandle(Arc::new(Psem { name: name.to_string(), mode, uid, gid, inner: Mutex::new(Inner::default()), global: Some(id) })))
}

/// This process's waits queued in the system's semaphores: each waiter's
/// id there, its thread and its state.
static WAITERS: Mutex<BTreeMap<u64, (i32, Arc<AtomicU8>)>> = Mutex::new(BTreeMap::new());

fn waiters() -> std::sync::MutexGuard<'static, BTreeMap<u64, (i32, Arc<AtomicU8>)>> {
    WAITERS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether the global kernel has handed a wakeup to one of this process's
/// waits (asked without taking it): for its thread-call runner, which the
/// hand's ring wakes. False natively, and with no wait queued there.
pub fn wakes_waiting() -> bool {
    if super::share::remote().is_none() || waiters().is_empty() {
        return false;
    }
    sys_call(op::PSEM_HANDED, &super::held::me().to_le_bytes(), &mut []) > 0
}

/// The waits the global kernel handed a wakeup, each marked handed and its
/// thread put on `wakes`, the process's list of threads to wake.
pub(crate) fn take_handed(wakes: &Mutex<Vec<i32>>) {
    let Some(r) = super::share::remote() else { return };
    if waiters().is_empty() {
        return;
    }
    let b = super::share::call_read(r, op::PSEM_HANDED, &super::held::me().to_le_bytes());
    for c in b.chunks_exact(8) {
        let id = u64::from_le_bytes(c.try_into().unwrap());
        if let Some((tid, state)) = waiters().remove(&id) {
            if state.compare_exchange(WAITING, HANDED, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                wakes.lock().unwrap_or_else(|e| e.into_inner()).push(tid);
            }
        }
    }
}

/// The global kernel's semaphore: [`Inner`]'s, its waiters each a wait's
/// id, its process and the queue its thread calls sleep on.
struct GSem {
    mode: u32,
    uid: u32,
    gid: u32,
    count: u64,
    waiters: VecDeque<(u64, i32, u32)>,
    usecount: u32,
    creator: (i32, u64),
}

/// The global kernel's: the system's names and semaphores, the waits each
/// process was handed and not taken yet, and each process's opens.
#[derive(Default)]
struct System {
    names: BTreeMap<String, u64>,
    sems: std::collections::HashMap<u64, GSem>,
    next: u64,
    next_waiter: u64,
    handed: std::collections::HashMap<i32, Vec<u64>>,
    opens: std::collections::HashMap<i32, BTreeMap<u64, u32>>,
}

static SYSTEM: Mutex<Option<System>> = Mutex::new(None);

fn system<R>(f: impl FnOnce(&mut System) -> R) -> R {
    f(SYSTEM.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(System::default))
}

impl System {
    /// A reference let go: with none left (no name, no open) it is gone.
    fn unref(&mut self, id: u64) {
        let gone = self.sems.get_mut(&id).is_some_and(|s| {
            s.usecount -= 1;
            s.usecount == 0
        });
        if gone {
            self.sems.remove(&id);
        }
    }
}

/// The global kernel's [`op::PSEM_LOOKUP`] to [`op::PSEM_HANDED`].
pub(crate) fn serve(o: u32, req: &[u8], out: &mut [u8]) -> i64 {
    const EINVAL: i64 = 22;
    const ENOENT: i64 = 2;
    const EEXIST: i64 = 17;
    const EAGAIN: i64 = 35;
    let u32_at = |at: usize| u32::from_le_bytes(req[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(req[at..at + 8].try_into().unwrap());
    let name_at = |at: usize| String::from_utf8_lossy(&req[at..]).into_owned();
    match o {
        op::PSEM_LOOKUP => system(|s| {
            let Some(&id) = s.names.get(&name_at(0)) else { return 0 };
            let (META.., Some(g)) = (out.len(), s.sems.get(&id)) else { return -EINVAL };
            put_meta(out, id, g);
            META as i64
        }),
        op::PSEM_CREATE if req.len() > 33 && out.len() >= META => system(|s| {
            let name = name_at(33);
            let id = match s.names.get(&name) {
                Some(_) if req[0] != 0 => return -EEXIST,
                Some(&id) => id,
                None => {
                    s.next += 1;
                    let id = s.next;
                    s.sems.insert(id, GSem { mode: u32_at(1), uid: u32_at(5), gid: u32_at(9), count: u64_at(13), waiters: VecDeque::new(), usecount: 1, creator: (u32_at(21) as i32, u64_at(25)) });
                    s.names.insert(name, id);
                    id
                }
            };
            put_meta(out, id, &s.sems[&id]);
            META as i64
        }),
        op::PSEM_CREATOR if req.len() == 21 && out.len() >= 13 => system(|s| {
            let (pid, uniqueid) = (u32_at(9) as i32, u64_at(13));
            let Some(g) = s.sems.get_mut(&u64_at(0)) else { return -ENOENT };
            let mine = req[8] != 0 && g.usecount == 1;
            if mine {
                g.creator = (pid, uniqueid);
            }
            out[..4].copy_from_slice(&g.creator.0.to_le_bytes());
            out[4..12].copy_from_slice(&g.creator.1.to_le_bytes());
            out[12] = u8::from(mine);
            13
        }),
        op::PSEM_REF if req.len() == 13 => system(|s| {
            let (id, pid) = (u64_at(0), u32_at(8) as i32);
            if req[12] != 0 {
                let Some(g) = s.sems.get_mut(&id) else { return -ENOENT };
                g.usecount += 1;
                *s.opens.entry(pid).or_default().entry(id).or_default() += 1;
            } else {
                let held = s.opens.get_mut(&pid).and_then(|o| o.get_mut(&id)).is_some_and(|n| {
                    *n -= 1;
                    true
                });
                if !held {
                    return -EINVAL;
                }
                if let Some(o) = s.opens.get_mut(&pid) {
                    o.retain(|_, n| *n != 0);
                }
                s.unref(id);
            }
            0
        }),
        op::PSEM_UNLINK if req.len() >= 8 => system(|s| {
            let (id, name) = (u64_at(0), name_at(8));
            if s.names.get(&name) == Some(&id) {
                s.names.remove(&name);
                s.unref(id);
            }
            0
        }),
        op::PSEM_TRYWAIT if req.len() == 8 => system(|s| {
            let Some(g) = s.sems.get_mut(&u64_at(0)) else { return -ENOENT };
            if g.count == 0 {
                return -EAGAIN;
            }
            g.count -= 1;
            0
        }),
        op::PSEM_POST if req.len() == 8 => {
            // semaphore_signal: the first waiter handed the wakeup, its
            // process rung; with none, the count goes up.
            let bell = system(|s| {
                let g = s.sems.get_mut(&u64_at(0))?;
                match g.waiters.pop_front() {
                    Some((w, pid, bell)) => {
                        s.handed.entry(pid).or_default().push(w);
                        Some(bell)
                    }
                    None => {
                        g.count += 1;
                        None
                    }
                }
            });
            if let Some(b) = bell {
                crate::wait::notify(b);
            }
            0
        }
        op::PSEM_WAIT if req.len() == 16 && out.len() >= 8 => system(|s| {
            let Some(g) = s.sems.get_mut(&u64_at(0)) else { return -ENOENT };
            let w = if g.count > 0 {
                g.count -= 1;
                0
            } else {
                s.next_waiter += 1;
                g.waiters.push_back((s.next_waiter, u32_at(8) as i32, u32_at(12)));
                s.next_waiter
            };
            out[..8].copy_from_slice(&w.to_le_bytes());
            8
        }),
        // 1: taken out of the queue; 0: it was handed the wakeup first
        // (taken back from what its process was handed).
        op::PSEM_CANCEL if req.len() == 20 => system(|s| {
            let (id, w, pid) = (u64_at(0), u64_at(8), u32_at(16) as i32);
            if let Some(g) = s.sems.get_mut(&id) {
                if let Some(i) = g.waiters.iter().position(|&(x, ..)| x == w) {
                    g.waiters.remove(i);
                    return 1;
                }
            }
            if let Some(h) = s.handed.get_mut(&pid) {
                h.retain(|&x| x != w);
            }
            0
        }),
        op::PSEM_HANDED if req.len() == 4 => system(|s| {
            let pid = u32_at(0) as i32;
            let need = s.handed.get(&pid).map_or(0, Vec::len) * 8;
            if need > out.len() {
                return need as i64;
            }
            for (k, w) in s.handed.remove(&pid).unwrap_or_default().into_iter().enumerate() {
                out[k * 8..k * 8 + 8].copy_from_slice(&w.to_le_bytes());
            }
            need as i64
        }),
        _ => -EINVAL,
    }
}

/// Process `pid` of the page has ended: its queued waits gone, what it was
/// handed dropped, and its opens closed (`psem_close` at its descriptors'
/// close).
pub(crate) fn system_exited(pid: i32) {
    system(|s| {
        for g in s.sems.values_mut() {
            g.waiters.retain(|&(_, p, _)| p != pid);
        }
        s.handed.remove(&pid);
        for (id, n) in s.opens.remove(&pid).unwrap_or_default() {
            for _ in 0..n {
                s.unref(id);
            }
        }
    });
}

/// A forked child's Worker (the page), its memory a copy of its parent's:
/// no named semaphores of its own (the system's are elsewhere), and no
/// waits.
pub(crate) fn fork_reset() {
    crate::fork_forget(&NAMES, BTreeMap::new(), "its named semaphores");
    crate::fork_forget(&WAITERS, BTreeMap::new(), "its semaphore waits");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create(name: &str, excl: bool, value: u64) -> i64 {
        let mut req = vec![u8::from(excl)];
        for v in [0o600u32, 501, 20] {
            req.extend_from_slice(&v.to_le_bytes());
        }
        req.extend_from_slice(&value.to_le_bytes());
        req.extend_from_slice(&7i32.to_le_bytes());
        req.extend_from_slice(&70u64.to_le_bytes());
        req.extend_from_slice(name.as_bytes());
        serve(op::PSEM_CREATE, &req, &mut [0u8; META])
    }

    fn id_of(name: &str) -> Option<u64> {
        let mut o = [0u8; META];
        (serve(op::PSEM_LOOKUP, name.as_bytes(), &mut o) == META as i64).then(|| u64::from_le_bytes(o[..8].try_into().unwrap()))
    }

    fn opened(id: u64, pid: i32, open: bool) -> i64 {
        let mut req = id.to_le_bytes().to_vec();
        req.extend_from_slice(&pid.to_le_bytes());
        req.push(u8::from(open));
        serve(op::PSEM_REF, &req, &mut [])
    }

    fn wait(id: u64, pid: i32) -> u64 {
        let mut req = id.to_le_bytes().to_vec();
        req.extend_from_slice(&pid.to_le_bytes());
        req.extend_from_slice(&0u32.to_le_bytes());
        let mut o = [0u8; 8];
        assert_eq!(serve(op::PSEM_WAIT, &req, &mut o), 8);
        u64::from_le_bytes(o)
    }

    fn handed(pid: i32) -> Vec<u64> {
        let mut o = [0u8; 64];
        let n = serve(op::PSEM_HANDED, &pid.to_le_bytes(), &mut o) as usize;
        o[..n].chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect()
    }

    #[test]
    fn the_systems_semaphore_is_one_for_every_process_and_hands_its_wakeups_in_order() {
        let name = "/gex-unit-psem-a";
        assert_eq!(create(name, true, 1), META as i64);
        assert_eq!(create(name, true, 1), -17, "O_EXCL of a name there");
        assert_eq!(create(name, false, 9), META as i64, "the one there, its value kept");
        let id = id_of(name).unwrap();
        assert_eq!(opened(id, 7, true), 0);
        assert_eq!(opened(id, 8, true), 0);
        assert_eq!(serve(op::PSEM_TRYWAIT, &id.to_le_bytes(), &mut []), 0);
        assert_eq!(serve(op::PSEM_TRYWAIT, &id.to_le_bytes(), &mut []), -35);
        // Two waits, in two processes: the posts hand them in order.
        let (w1, w2) = (wait(id, 7), wait(id, 8));
        assert!(w1 != 0 && w2 != 0 && w1 != w2);
        assert_eq!(serve(op::PSEM_HANDED, &7i32.to_le_bytes(), &mut []), 0);
        assert_eq!(serve(op::PSEM_POST, &id.to_le_bytes(), &mut []), 0);
        assert_eq!(serve(op::PSEM_HANDED, &7i32.to_le_bytes(), &mut []), 8, "asked without taking");
        assert_eq!(handed(7), vec![w1]);
        assert_eq!(handed(7), Vec::<u64>::new());
        // The second taken back by a signal before any post: out of the
        // queue, and the next post counts.
        let mut req = id.to_le_bytes().to_vec();
        req.extend_from_slice(&w2.to_le_bytes());
        req.extend_from_slice(&8i32.to_le_bytes());
        assert_eq!(serve(op::PSEM_CANCEL, &req, &mut []), 1);
        assert_eq!(serve(op::PSEM_POST, &id.to_le_bytes(), &mut []), 0);
        assert_eq!(wait(id, 8), 0, "the count the post left");
        // A wait handed its wakeup before the cancel: 0, and not handed twice.
        let w3 = wait(id, 8);
        assert_eq!(serve(op::PSEM_POST, &id.to_le_bytes(), &mut []), 0);
        let mut req = id.to_le_bytes().to_vec();
        req.extend_from_slice(&w3.to_le_bytes());
        req.extend_from_slice(&8i32.to_le_bytes());
        assert_eq!(serve(op::PSEM_CANCEL, &req, &mut []), 0);
        assert_eq!(handed(8), Vec::<u64>::new());
        // Unlinked while open, it lives until its last open goes (process
        // 8's at its exit).
        let mut req = id.to_le_bytes().to_vec();
        req.extend_from_slice(name.as_bytes());
        assert_eq!(serve(op::PSEM_UNLINK, &req, &mut []), 0);
        assert_eq!(id_of(name), None);
        assert_eq!(opened(id, 7, false), 0);
        assert_eq!(opened(id, 7, false), -22, "an open it does not hold");
        assert_eq!(serve(op::PSEM_TRYWAIT, &id.to_le_bytes(), &mut []), -35);
        system_exited(8);
        assert_eq!(serve(op::PSEM_TRYWAIT, &id.to_le_bytes(), &mut []), -2, "gone with its last open");
    }
}

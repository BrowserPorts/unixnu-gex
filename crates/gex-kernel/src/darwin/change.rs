//! What a call changes of another process's state that is its own (its
//! task policy, its nice value, its job state), or reads of it that only
//! the process can give (its usage, from its own ledgers and pages).
//!
//! Natively the caller changes it in the one process table, under its
//! lock. In the page that state is its process's own table's, in that
//! process's memory: the change goes to the global kernel for the process
//! ([`super::share::op::CHANGE_POST`]), its process makes it as its thread
//! calls run ([`Kernel::darwin_changes_apply`]), with the same code a
//! change here runs ([`Kernel::darwin_change_here`]), and the caller waits
//! for it, with its result, as it waits for the lock natively.

use crate::errno::Errno;
use crate::syscalls::Kernel;

/// A change to a process's own state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// `donice`'s: the nice value, and `resetpriority`'s importance.
    Nice(i32),
    /// `do_background_proc`'s: the darwin background, external or not.
    DarwinBg { external: bool, on: bool },
    /// `set_gpudeny_proc`'s.
    GpuDenied(bool),
    /// `proc_set_darwin_role`'s: the task role (EOPNOTSUPP for a process
    /// that is not an application).
    Role(u8),
    /// `proc_set_game_mode`'s.
    GameMode(bool),
    /// `proc_terminate`'s `TASK_POLICY_TERMINATED`.
    Terminated,
    /// `pid_suspend`'s hold (EPERM when it holds one already) and
    /// `pid_resume`'s release (EPERM when it holds none).
    PidSuspend,
    PidResume,
    /// `proc_get_rusage`'s `gather_rusage_info` of a live process: the
    /// task's usage now (a [`super::rusage::Record`]'s bytes), its pages
    /// looked at.
    Usage,
    /// Its descriptor table (`proc_pidfdlist`'s): its size and each open
    /// descriptor and its type.
    FdList,
    /// Descriptor `fd`'s info of `proc_pidfdinfo` flavor `flavor`, made
    /// with the caller's ids.
    FdInfo { flavor: u32, fd: i32, uid: u32, gid: u32 },
    /// Its threads (`proc_pidlistthreads`'): each one's id and TSD base.
    ThreadList,
}

impl Change {
    fn put(&self, p: &mut super::ipc::wire::Put) {
        match *self {
            Change::Nice(n) => {
                p.u8(0);
                p.i32(n);
            }
            Change::DarwinBg { external, on } => {
                p.u8(1);
                p.bool(external);
                p.bool(on);
            }
            Change::GpuDenied(d) => {
                p.u8(2);
                p.bool(d);
            }
            Change::Role(r) => {
                p.u8(3);
                p.u8(r);
            }
            Change::GameMode(on) => {
                p.u8(4);
                p.bool(on);
            }
            Change::Terminated => p.u8(5),
            Change::PidSuspend => p.u8(6),
            Change::PidResume => p.u8(7),
            Change::Usage => p.u8(8),
            Change::FdList => p.u8(9),
            Change::FdInfo { flavor, fd, uid, gid } => {
                p.u8(10);
                p.u32(flavor);
                p.i32(fd);
                p.u32(uid);
                p.u32(gid);
            }
            Change::ThreadList => p.u8(11),
        }
    }

    fn get(g: &mut super::ipc::wire::Get<'_>) -> Result<Change, super::ipc::wire::Bad> {
        Ok(match g.u8()? {
            0 => Change::Nice(g.i32()?),
            1 => Change::DarwinBg { external: g.bool()?, on: g.bool()? },
            2 => Change::GpuDenied(g.bool()?),
            3 => Change::Role(g.u8()?),
            4 => Change::GameMode(g.bool()?),
            5 => Change::Terminated,
            6 => Change::PidSuspend,
            7 => Change::PidResume,
            8 => Change::Usage,
            9 => Change::FdList,
            10 => Change::FdInfo { flavor: g.u32()?, fd: g.i32()?, uid: g.u32()?, gid: g.u32()? },
            11 => Change::ThreadList,
            _ => return Err(g.bad("a change")),
        })
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut p = super::ipc::wire::Put::default();
        self.put(&mut p);
        p.0
    }

    pub(crate) fn of_bytes(b: &[u8]) -> Result<Change, super::ipc::wire::Bad> {
        let g = &mut super::ipc::wire::Get::new(b);
        let c = Change::get(g)?;
        if !g.done() {
            return Err(g.bad("the end of a change"));
        }
        Ok(c)
    }
}

impl Kernel {
    /// Change process `pid`'s state as `c` says: here when this process's
    /// table holds `pid` (natively every process; in the page this process
    /// itself), else through `pid`'s own process in the page, waited for.
    /// A process that has gone has nothing changed (as no cell is found
    /// natively).
    pub(crate) fn darwin_change(&mut self, pid: i32, c: Change) -> Result<(), Errno> {
        if self.procs.holds(pid) || !self.procs.is_shared() {
            return self.darwin_change_here(pid, c);
        }
        // (a process gone: a job's ESRCH, as no cell is found)
        let gone = || match c {
            Change::PidSuspend | Change::PidResume => Err(Errno::ESRCH),
            _ => Ok(()),
        };
        match self.darwin_change_remote(pid, c) {
            Some(r) => r.map(|_| ()),
            None => gone(),
        }
    }

    /// In the page, `c` made by process `pid`'s own kernel, waited for: its
    /// answer, or its error; none when the process ended first (or had).
    pub(crate) fn darwin_change_remote(&mut self, pid: i32, c: Change) -> Option<Result<Vec<u8>, Errno>> {
        let ticket = super::share::change_post(pid, &c.bytes())?;
        if let Some(link) = self.ipc().links.values().find(|l| l.pid == pid).cloned() {
            link.ring();
        }
        // Nothing of the system's held while it waits: the process making
        // it may need the IPC table.
        self.darwin_ipc_leave();
        match super::share::change_wait(pid, ticket)? {
            (0, answer) => Some(Ok(answer)),
            (e, _) => Some(Err(super::errno::errno_of(e))),
        }
    }

    /// Change `pid`'s state, which this process's table holds.
    pub(crate) fn darwin_change_here(&mut self, pid: i32, c: Change) -> Result<(), Errno> {
        match c {
            Change::Nice(n) => {
                self.procs.set_nice(pid, n);
                if let Some(p) = self.procs.task_policy(pid) {
                    // task_importance's refusal for a control application
                    // is not the caller's error.
                    let _ = p.lock().unwrap_or_else(|e| e.into_inner()).set_importance(-n);
                }
            }
            Change::DarwinBg { external, on } => {
                if let Some(p) = self.procs.task_policy(pid) {
                    p.lock().unwrap_or_else(|e| e.into_inner()).set_darwinbg(external, on);
                }
            }
            Change::GpuDenied(deny) => {
                if let Some(p) = self.procs.task_policy(pid) {
                    p.lock().unwrap_or_else(|e| e.into_inner()).gpu_denied = deny;
                }
            }
            Change::Role(role) => {
                let Some(p) = self.procs.task_policy(pid) else { return Ok(()) };
                let mut p = p.lock().unwrap_or_else(|e| e.into_inner());
                if !p.is_app() {
                    return Err(Errno::EOPNOTSUPP);
                }
                p.set_role(role);
            }
            Change::GameMode(on) => {
                if let Some(p) = self.procs.task_policy(pid) {
                    p.lock().unwrap_or_else(|e| e.into_inner()).game_mode = on;
                }
            }
            Change::Terminated => {
                if let Some(cell) = self.procs.task_policy(pid) {
                    let mut p = cell.lock().unwrap_or_else(|e| e.into_inner());
                    p.requested.terminated = true;
                    p.update(false);
                }
            }
            Change::PidSuspend => {
                let job = self.procs.job(pid).ok_or(Errno::ESRCH)?;
                let mut j = job.lock().unwrap_or_else(|e| e.into_inner());
                if j.pidsuspended {
                    return Err(Errno::EPERM);
                }
                j.pidsuspended = true;
                j.holds += 1;
            }
            Change::PidResume => {
                let job = self.procs.job(pid).ok_or(Errno::ESRCH)?;
                {
                    let mut j = job.lock().unwrap_or_else(|e| e.into_inner());
                    if !j.pidsuspended {
                        return Err(Errno::EPERM);
                    }
                    j.pidsuspended = false;
                    j.holds = j.holds.saturating_sub(1);
                }
                // Held threads wait on the host's readiness wake.
                self.fd_activity = true;
            }
            Change::Usage | Change::FdList | Change::FdInfo { .. } | Change::ThreadList => panic!("gex: what a process gives is read, not changed (darwin_changes_apply makes it)"),
        }
        Ok(())
    }

    /// In the page, the changes other processes left for this one, made,
    /// each one's result given back for its caller.
    pub(crate) fn darwin_changes_apply(&mut self, m: &mut crate::GuestMem<'_>) {
        if !self.procs.is_shared() {
            return;
        }
        let pid = self.pid;
        let pending = super::share::change_take(pid);
        if pending.is_empty() {
            return;
        }
        let mut results = Vec::with_capacity(pending.len());
        for (ticket, b) in pending {
            let c = match Change::of_bytes(&b) {
                Ok(c) => c,
                Err(e) => panic!("gex: a change for process {pid} in the global kernel is not one ({e:?})"),
            };
            let (e, answer) = match c {
                Change::Usage => (0, self.darwin_rusage_own(m).wire()),
                Change::FdList => (0, self.darwin_fd_list_answer()),
                Change::FdInfo { flavor, fd, uid, gid } => (0, self.darwin_fd_info_answer(flavor, fd, (uid, gid))),
                Change::ThreadList => (0, self.darwin_thread_list_answer()),
                c => (self.darwin_change_here(pid, c).err().map_or(0, |e| e.0 as i32), Vec::new()),
            };
            results.push((ticket, e, answer));
        }
        // What the changes made of its record, before any caller goes on
        // to read it.
        if self.dtask.record_sent.is_some() {
            self.darwin_record_send();
        }
        for (ticket, e, answer) in results {
            super::share::change_done(pid, ticket, e, &answer);
        }
        crate::wait::notify(super::ipc::wire::table_queue());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_the_same_change_after_its_bytes() {
        for c in [Change::Nice(-3), Change::DarwinBg { external: true, on: false }, Change::GpuDenied(true), Change::Role(4), Change::GameMode(true), Change::Terminated, Change::PidSuspend, Change::PidResume, Change::Usage, Change::FdList, Change::FdInfo { flavor: 2, fd: 7, uid: 501, gid: 20 }, Change::ThreadList] {
            assert_eq!(Change::of_bytes(&c.bytes()), Ok(c));
        }
        assert!(Change::of_bytes(&[12]).is_err());
        assert!(Change::of_bytes(&[8, 0]).is_err());
        assert!(Change::of_bytes(&[0, 1]).is_err());
    }
}

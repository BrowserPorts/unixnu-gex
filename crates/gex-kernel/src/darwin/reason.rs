//! Exit reasons (`bsd/kern/sys_reason.c`): why a process ended, as a
//! namespace and a code, flags, and a kcdata buffer (`kern_cdata.c`) of
//! what was said of it: who sent the signal, a description and payload
//! from userspace. A signal carries one to the thread it is given to; the
//! thread's becomes the process's when the signal ends it.

use crate::GuestMem;
use std::sync::Arc;

/// `OS_REASON_*` namespaces.
pub mod ns {
    pub const JETSAM: u32 = 1;
    pub const SIGNAL: u32 = 2;
    /// `OS_REASON_CODESIGNING`.
    pub const CODESIGNING: u32 = 3;
    /// `OS_REASON_GUARD`.
    pub const GUARD: u32 = 23;
}

/// `OS_REASON_FLAG_*`.
pub mod flag {
    pub const NO_CRASH_REPORT: u64 = 0x1;
    pub const GENERATE_CRASH_REPORT: u64 = 0x2;
    pub const FROM_USERSPACE: u64 = 0x4;
    pub const FAILED_DATA_COPYIN: u64 = 0x8;
    pub const PAYLOAD_TRUNCATED: u64 = 0x10;
    pub const BAD_PARAMS: u64 = 0x20;
    pub const CONSISTENT_FAILURE: u64 = 0x40;
    pub const ONE_TIME_FAILURE: u64 = 0x80;
    pub const NO_CRASHED_TID: u64 = 0x100;
    pub const ABORT: u64 = 0x200;
    pub const CAPTURE_LOGS: u64 = 0x800;
    pub const SECURITY_SENSITIVE: u64 = 0x1000;
    /// `OS_REASON_FLAG_MASK_ALLOWED_FROM_USER`.
    pub const ALLOWED_FROM_USER: u64 = CONSISTENT_FAILURE | ONE_TIME_FAILURE | NO_CRASH_REPORT | ABORT | CAPTURE_LOGS | SECURITY_SENSITIVE;
}

/// `JETSAM_REASON_MEMORY_PERPROCESSLIMIT`.
pub const JETSAM_REASON_MEMORY_PERPROCESSLIMIT: u64 = 7;

/// `CODESIGNING_EXIT_REASON_LAUNCH_CONSTRAINT_VIOLATION`.
pub const CODESIGNING_EXIT_REASON_LAUNCH_CONSTRAINT_VIOLATION: u64 = 4;

/// `OS_REASON_BUFFER_MAX_SIZE`.
const BUFFER_MAX_SIZE: u32 = 5120;
/// `KCDATA_BUFFER_BEGIN_OS_REASON`.
const BUFFER_BEGIN_OS_REASON: u32 = 0x53A2_0900;
use super::kcdata::TYPE_BUFFER_END;
/// `KCDATA_TYPE_PID`, `KCDATA_TYPE_PROCNAME`, `EXIT_REASON_USER_DESC`,
/// `EXIT_REASON_USER_PAYLOAD`.
const TYPE_PID: u32 = 0x36;
const TYPE_PROCNAME: u32 = 0x37;
const USER_DESC: u32 = 0x1002;
const USER_PAYLOAD: u32 = 0x1003;
/// `EXIT_REASON_USER_DESC_MAX_LEN`, `EXIT_REASON_PAYLOAD_MAX_LEN`.
const USER_DESC_MAX_LEN: usize = 1024;
const PAYLOAD_MAX_LEN: u32 = 2048;
/// `sizeof(struct kcdata_item)`, `KCDATA_ALIGNMENT_SIZE`.
const ITEM: u32 = super::kcdata::ITEM as u32;
const ALIGNMENT: u32 = 16;

/// `sizeof(p_name)`: `2 * MAXCOMLEN + 1`.
pub const P_NAME_LEN: usize = 33;

/// A process's `p_name` as the kernel keeps it: zeroed when the process is
/// made, copied whole at fork, and at each exec the image's name and a NUL
/// written over its start (what was past them stays).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PName(pub [u8; P_NAME_LEN]);

impl Default for PName {
    fn default() -> Self {
        PName([0; P_NAME_LEN])
    }
}

impl PName {
    /// `set_proc_name`: the name, cut to `sizeof(p_name) - 1`, and a NUL.
    pub fn set(&mut self, name: &[u8]) {
        let n = name.len().min(P_NAME_LEN - 1);
        self.0[..n].copy_from_slice(&name[..n]);
        self.0[n] = 0;
    }
}

use super::kcdata::Kcdata;

/// `kcdata_estimate_required_buffer_size`.
fn estimate(items: u32, payload: u32) -> u32 {
    items * (ALIGNMENT - 1) + items * ITEM + 2 * ITEM + payload
}

/// An `os_reason`.
#[derive(Clone, Debug)]
pub struct OsReason {
    pub namespace: u32,
    pub code: u64,
    pub flags: u64,
    kcd: Option<Kcdata>,
}

impl OsReason {
    /// `os_reason_create`: no flags, no buffer.
    pub fn new(namespace: u32, code: u64) -> OsReason {
        OsReason { namespace, code, flags: 0, kcd: None }
    }

    /// `os_reason_alloc_buffer`: a fresh buffer of `size` bytes (none for
    /// zero; EINVAL past the maximum, EIO when it cannot hold its BEGIN
    /// item).
    fn alloc_buffer(&mut self, size: u32) -> Result<(), ()> {
        self.kcd = None;
        if size > BUFFER_MAX_SIZE {
            return Err(());
        }
        if size == 0 {
            return Ok(());
        }
        self.kcd = Some(Kcdata::alloc_init(BUFFER_BEGIN_OS_REASON, size as usize, 0).ok_or(())?);
        Ok(())
    }

    /// The buffer's used bytes, as `proc_pidexitreasoninfo` copies them out.
    pub fn data(&self) -> &[u8] {
        self.kcd.as_ref().map_or(&[], |k| &k.bytes()[..k.used_bytes()])
    }

    /// `build_signal_reason(signum, procname)`, sent by process `pid` whose
    /// `p_name` is `name`: OS_REASON_SIGNAL, the signal, the sender's pid
    /// and name (`procname` instead when given; "unknown" for a sender with
    /// no name).
    pub fn signal(signum: u32, pid: i32, name: &[u8; P_NAME_LEN], procname: Option<&[u8]>) -> OsReason {
        let mut r = OsReason::new(ns::SIGNAL, u64::from(signum));
        if r.alloc_buffer(estimate(2, P_NAME_LEN as u32 + 4)).is_err() {
            return r;
        }
        let k = r.kcd.as_mut().expect("a signal reason's buffer");
        if let Ok(at) = k.get_memory_addr(TYPE_PID, 4) {
            k.memcpy(at, &pid.to_le_bytes());
        }
        if let Ok(at) = k.get_memory_addr(TYPE_PROCNAME, P_NAME_LEN as u32) {
            if let Some(p) = procname {
                // strncpy into a buffer of the name's size, its last byte
                // NUL, then that string's length copied.
                let mut t = [0u8; P_NAME_LEN];
                let n = p.iter().position(|&c| c == 0).unwrap_or(p.len()).min(P_NAME_LEN);
                t[..n].copy_from_slice(&p[..n]);
                t[P_NAME_LEN - 1] = 0;
                let len = t.iter().position(|&c| c == 0).unwrap_or(P_NAME_LEN);
                k.memcpy(at, &t[..len]);
            } else if name[0] != 0 {
                k.memcpy(at, &name[..P_NAME_LEN]);
            } else {
                // The kernel copies the bytes of its pointer to "unknown"
                // here (`&default_sender_procname`), not the string: a
                // kernel address no process here has.
                return r;
            }
        }
        r
    }

    /// `build_userspace_exit_reason(namespace, code, payload, payload_size,
    /// reason_string, reason_flags)`: from userspace (only the flags it may
    /// give, and a crash report unless it said none), with the description
    /// and the payload (up to its maximum) read from its memory.
    pub fn userspace(m: &GuestMem<'_>, namespace: u32, code: u64, payload: u64, payload_size: u32, reason_string: u64, reason_flags: u64) -> OsReason {
        let mut r = OsReason::new(namespace, code);
        r.flags |= flag::FROM_USERSPACE;
        r.flags |= reason_flags & flag::ALLOWED_FROM_USER;
        if r.flags & flag::NO_CRASH_REPORT == 0 {
            r.flags |= flag::GENERATE_CRASH_REPORT;
        }
        let (mut items, mut data) = (0u32, 0u32);
        let (mut payload, mut payload_size) = (payload, payload_size);
        if payload != 0 {
            if payload_size == 0 {
                r.flags |= flag::BAD_PARAMS;
                payload = 0;
            } else {
                items += 1;
                if payload_size > PAYLOAD_MAX_LEN {
                    r.flags |= flag::PAYLOAD_TRUNCATED;
                    payload_size = PAYLOAD_MAX_LEN;
                }
                data += payload_size;
            }
        }
        // copyinstr: the string and its NUL; cut to the maximum (its last
        // byte NUL) when it has none in that much.
        let mut desc: Option<Vec<u8>> = None;
        if reason_string != 0 {
            match super::exec::copyinstr(m, reason_string, USER_DESC_MAX_LEN) {
                Ok(mut s) => {
                    s.push(0);
                    items += 1;
                    data += s.len() as u32;
                    desc = Some(s);
                }
                Err(crate::Errno::ENAMETOOLONG) => {
                    let mut s = m.read(reason_string, USER_DESC_MAX_LEN).map(<[u8]>::to_vec).unwrap_or_default();
                    s[USER_DESC_MAX_LEN - 1] = 0;
                    items += 1;
                    data += s.len() as u32;
                    desc = Some(s);
                }
                Err(_) => r.flags |= flag::FAILED_DATA_COPYIN,
            }
        }
        if items != 0 {
            let failed = |r: &mut OsReason| {
                r.flags |= flag::FAILED_DATA_COPYIN;
                let _ = r.alloc_buffer(0);
            };
            if r.alloc_buffer(estimate(items, data)).is_err() {
                failed(&mut r);
                return r;
            }
            let k = r.kcd.as_mut().expect("a userspace reason's buffer");
            if let Some(s) = desc.as_ref().filter(|s| !s.is_empty()) {
                match k.get_memory_addr(USER_DESC, s.len() as u32).ok() {
                    Some(at) => k.memcpy(at, s),
                    None => {
                        failed(&mut r);
                        return r;
                    }
                }
            }
            if payload != 0 {
                let k = r.kcd.as_mut().expect("a userspace reason's buffer");
                let Some(at) = k.get_memory_addr(USER_PAYLOAD, payload_size).ok() else {
                    failed(&mut r);
                    return r;
                };
                match m.read(payload, payload_size as usize) {
                    Ok(b) => k.memcpy(at, &b[..payload_size as usize]),
                    Err(_) => {
                        failed(&mut r);
                        return r;
                    }
                }
            }
        }
        r
    }

    /// A policy's fatal failure, as `mac_proc_check_launch_constraints`
    /// makes it: the namespace, code and flags, and the description as the
    /// `EXIT_REASON_USER_DESC` item of a buffer sized for it (none when the
    /// buffer cannot be had; an empty one when the item cannot).
    pub fn with_desc(namespace: u32, code: u64, flags: u64, desc: &[u8]) -> OsReason {
        let mut r = OsReason { namespace, code, flags, kcd: None };
        if r.alloc_buffer(estimate(1, desc.len() as u32)).is_ok() {
            if let Some(k) = r.kcd.as_mut() {
                if let Ok(at) = k.get_memory_addr(USER_DESC, desc.len() as u32) {
                    k.memcpy(at, desc);
                }
            }
        }
        r
    }

    /// A jetsam kill's: OS_REASON_JETSAM and the cause, no buffer.
    pub fn jetsam(code: u64, flags: u64) -> OsReason {
        OsReason { namespace: ns::JETSAM, code, flags, kcd: None }
    }

    /// `exit_reason_get_string_desc`: the payload of the buffer's
    /// `EXIT_REASON_USER_DESC` item, up to its NUL; none without a buffer,
    /// for one that does not begin as an os_reason's, or without the item.
    /// The walk is `kcdata_iter_find_type`'s over the whole buffer
    /// (`osr_bufsize`), each item valid while it fits, to the end marker.
    pub fn user_desc(&self) -> Option<&[u8]> {
        let b = self.kcd.as_ref()?.bytes();
        let rd32 = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let valid = |at: usize| at + ITEM as usize <= b.len() && at + ITEM as usize + rd32(at + 4) as usize <= b.len();
        if !valid(0) || rd32(0) != BUFFER_BEGIN_OS_REASON {
            return None;
        }
        let mut at = 0;
        while valid(at) && rd32(at) != TYPE_BUFFER_END {
            if rd32(at) == USER_DESC {
                let p = &b[at + ITEM as usize..];
                let n = p.iter().position(|&c| c == 0).unwrap_or(p.len());
                return Some(&p[..n]);
            }
            at += ITEM as usize + rd32(at + 4) as usize;
        }
        None
    }

    /// `struct proc_exitreasonbasicinfo` (packed, 24 bytes).
    pub fn basic_info(&self) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[0..4].copy_from_slice(&self.namespace.to_le_bytes());
        b[4..12].copy_from_slice(&self.code.to_le_bytes());
        b[12..20].copy_from_slice(&self.flags.to_le_bytes());
        b[20..24].copy_from_slice(&(self.data().len() as u32).to_le_bytes());
        b
    }
}

/// A reason as a signal carries it through the generic layers.
pub use crate::signal::Note;

/// The reason a note carries.
pub fn of(note: &Note) -> Option<Arc<OsReason>> {
    Arc::clone(note).downcast::<OsReason>().ok()
}

impl OsReason {
    /// The reason as bytes, for a process table in another memory (the
    /// page's global kernel): its namespace, code and flags, then its
    /// buffer's state ([`Kcdata::parts`]), if it has one.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(32);
        b.extend_from_slice(&self.namespace.to_le_bytes());
        b.extend_from_slice(&self.code.to_le_bytes());
        b.extend_from_slice(&self.flags.to_le_bytes());
        match &self.kcd {
            None => b.push(0),
            Some(k) => {
                let (buf, end, length, flags) = k.parts();
                b.push(1);
                b.extend_from_slice(&(end as u32).to_le_bytes());
                b.extend_from_slice(&(length as u32).to_le_bytes());
                b.extend_from_slice(&flags.to_le_bytes());
                b.extend_from_slice(buf);
            }
        }
        b
    }

    /// A reason as [`OsReason::encode`] gave it; none for bytes it does not
    /// give.
    pub fn decode(b: &[u8]) -> Option<OsReason> {
        let u32_at = |o: usize| b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()));
        let u64_at = |o: usize| b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()));
        let (namespace, code, flags) = (u32_at(0)?, u64_at(4)?, u64_at(12)?);
        let kcd = match *b.get(20)? {
            0 if b.len() == 21 => None,
            1 => {
                let (end, length) = (u32_at(21)? as usize, u32_at(25)? as usize);
                let kflags = u16::from_le_bytes(b.get(29..31)?.try_into().unwrap());
                let buf = b.get(31..)?;
                if buf.len() != length || length > BUFFER_MAX_SIZE as usize {
                    return None;
                }
                Some(Kcdata::from_parts(buf.to_vec(), end, length, kflags)?)
            }
            _ => return None,
        };
        Some(OsReason { namespace, code, flags, kcd })
    }
}

/// A note's reason as bytes ([`OsReason::encode`]); none for a note that
/// carries no reason.
pub fn note_encode(note: &Note) -> Option<Vec<u8>> {
    note.downcast_ref::<OsReason>().map(OsReason::encode)
}

/// A note of the reason `b` encodes ([`OsReason::decode`]).
pub fn note_decode(b: &[u8]) -> Option<Note> {
    OsReason::decode(b).map(|r| Arc::new(r) as Note)
}

/// `kernproc`'s pid and `p_name` ("kernel_task", `process_name`'s strlcpy).
pub fn kernproc() -> (i32, [u8; P_NAME_LEN]) {
    let mut n = [0u8; P_NAME_LEN];
    n[..11].copy_from_slice(b"kernel_task");
    (0, n)
}

/// `build_signal_reason(signum, NULL)` with process `pid` the sender, by its
/// published record; none for a process with no Darwin record.
pub fn signal_from_record(procs: &crate::proc::ProcTable, pid: i32, signum: u32) -> Option<Note> {
    let (r, _) = procs.darwin(pid)?;
    let p = r.downcast::<super::procinfo::Public>().ok()?;
    Some(Arc::new(OsReason::signal(signum, pid, &p.p_name.0, None)))
}

/// `OS_REASON_TOTAL_USER_FAULTS_PER_PROC`.
const USER_FAULTS_PER_PROC: u32 = 5;

impl crate::syscalls::Kernel {
    /// `abort_with_payload_internal(namespace, code, payload, payload_size,
    /// reason_string, reason_flags)`: the reason built (an abort's), then
    /// SIGABRT to this thread if it takes it, else to whichever thread
    /// does, carrying it (`psignal_try_thread_with_reason`).
    pub(crate) fn darwin_abort_with_payload(&mut self, m: &GuestMem<'_>, a: &[u64; 6]) -> Result<u64, crate::Errno> {
        use super::signal::dsig;
        let r = OsReason::userspace(m, a[0] as u32, a[1], a[2], a[3] as u32, a[4], a[5] | flag::ABORT);
        self.darwin_psignal_try_thread(dsig::SIGABRT, Some(Arc::new(r)));
        Ok(0)
    }

    /// `os_fault_with_payload`: `abort_with_payload_internal` with
    /// OS_REASON_IFLAG_USER_FAULT. At most five a process (EQFULL after);
    /// the reason built (an abort's), then a simulated EXC_GUARD
    /// (GUARD_TYPE_USER, flavor 0, the namespace its target; the reason's
    /// code its subcode) by `task_violated_guard`, backtrace only: launchd
    /// is immune (ENOTSUP), and any other task's fault is a corpse
    /// (`task_enqueue_exception_with_corpse`), whose making the call waits
    /// for. Its return code as an errno.
    pub(crate) fn darwin_os_fault_with_payload(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> crate::syscalls::SyscallOutcome {
        const EQFULL: i32 = 106;
        const ENOTSUP: i32 = 45;
        const GUARD_TYPE_USER: i64 = 0x3;
        let done = |k: &mut Self, m: &mut GuestMem<'_>, r: Result<u64, crate::Errno>| {
            super::thread::bsd_result(m, k.ctx_addr, r, false);
            crate::syscalls::SyscallOutcome::Continue
        };
        if self.dtask.user_faults >= USER_FAULTS_PER_PROC {
            return done(self, m, Err(super::errno::errno_of(EQFULL)));
        }
        self.dtask.user_faults += 1;
        let r = OsReason::userspace(m, a[0] as u32, a[1], a[2], a[3] as u32, a[4], a[5] | flag::ABORT);
        // EXC_GUARD_ENCODE_TYPE, _FLAVOR and _TARGET.
        let code = (GUARD_TYPE_USER << 61) | i64::from(r.namespace);
        let subcode = r.code as i64;
        // PROC_VIOLATED_GUARD__SEND_EXC_GUARD: initproc is immune.
        if self.pid == 1 {
            return done(self, m, Err(super::errno::errno_of(ENOTSUP)));
        }
        match self.darwin_enqueue_exception_with_corpse(m, super::exception::EXC_GUARD, [code, subcode], Some(Arc::new(r)), true) {
            Ok(o) => o,
            Err(kr) => done(self, m, super::corpsefork::guard_result(kr)),
        }
    }

    /// `psignal_try_thread_with_reason(p, current_thread(), d, reason)`:
    /// Darwin signal `d` to this thread if it takes it (it may be masked,
    /// and it has not, or it waits for it), else to whichever thread does;
    /// with no reason given, one naming this process
    /// (`build_signal_reason(d, NULL)`) for a signal that kills.
    pub(crate) fn darwin_psignal_try_thread(&mut self, d: u32, note: Option<Note>) {
        let note = note.unwrap_or_else(|| self.darwin_signal_reason(d));
        let l = super::kern::signal_to_linux(d);
        let bit = 1u64 << (l - 1);
        let me = self.tid;
        let (no_sigmask, waited) = self.dtask.threads.map.get(&me).map_or((false, false), |t| (t.cancel.no_sigmask, t.sigwait & super::signal::sigmask(d) != 0));
        let ts = self.thread_signals.get(me);
        let takes = !no_sigmask && ts.as_ref().is_some_and(|t| t.blocked() & bit == 0 || waited);
        match ts.filter(|_| takes) {
            Some(ts) => {
                // To this thread: told to the knotes as any post is, the
                // reason given it if the signal would kill it.
                self.signals.process().record_post(l);
                if self.darwin_signal_kills(me, &ts, d, false) {
                    ts.set_exit_reason_if_none(|| note);
                }
                let src = crate::signal::Source { code: 0, pid: self.pid, uid: self.creds.uid() };
                self.darwin_note_sender(l, Some(src));
                ts.raise_from(l, src);
                self.darwin_psignal(me, l, false);
            }
            None => self.signals.process().raise_noted(l, None, Some(note)),
        }
    }

    /// `terminate_with_payload_internal(pid, namespace, code, payload,
    /// payload_size, reason_string, reason_flags)`: SIGKILL, carrying the
    /// reason built, to a live process the caller may SIGKILL (an abort's
    /// flag kept only for itself); to itself, on this thread.
    pub(crate) fn darwin_terminate_with_payload(&mut self, m: &GuestMem<'_>, a: &[u64; 6], reason_flags: u64) -> Result<u64, crate::Errno> {
        use super::signal::dsig;
        use crate::Errno;
        let pid = a[0] as i32;
        if pid <= 0 {
            return Err(Errno::EINVAL);
        }
        if self.darwin_public(pid).is_none_or(|(_, zombie)| zombie) {
            return Err(Errno::ESRCH);
        }
        if !self.darwin_cansignal(pid, dsig::SIGKILL, true) {
            return Err(Errno::EPERM);
        }
        let mut reason_flags = reason_flags;
        if pid != self.pid {
            reason_flags &= !flag::ABORT;
        }
        let r = OsReason::userspace(m, a[1] as u32, a[2], a[3], a[4] as u32, a[5], reason_flags | flag::NO_CRASHED_TID);
        let note: Note = Arc::new(r);
        let l = super::kern::signal_to_linux(dsig::SIGKILL);
        if pid == self.pid {
            // psignal_thread_with_reason on this thread.
            if let Some(ts) = self.thread_signals.get(self.tid) {
                ts.set_exit_reason_if_none(|| note);
                ts.raise(l, None);
            }
            return Ok(0);
        }
        let _ = self.procs.kill_noted(self.pid, pid, l, Some(note));
        Ok(0)
    }

    /// `proc_pidexitreasoninfo` for process `pid`: its parent's to ask
    /// (EACCES; no process is traced here), ENOENT for none; the basic
    /// record, or the full one with the kcdata buffer copied to where the
    /// caller's record says (ENOMEM unless it fits).
    pub(crate) fn darwin_pidexitreasoninfo(&mut self, m: &mut GuestMem<'_>, pid: i32, buf: u64, basic: bool) -> Result<u64, i32> {
        if self.procs.ppid(pid) != self.pid {
            return Err(13);
        }
        let Some(r) = self.procs.exit_reason(pid).and_then(|n| of(&n)) else { return Err(2) };
        let data = r.data();
        if basic {
            m.write(buf, &r.basic_info()).map_err(|_| 14)?;
            return Ok(24);
        }
        let eri = m.read(buf, 32).map_err(|_| 14)?.to_vec();
        let size = u32::from_le_bytes(eri[20..24].try_into().unwrap());
        let kcd = u64::from_le_bytes(eri[24..32].try_into().unwrap());
        let mut out = eri.clone();
        out[0..4].copy_from_slice(&r.namespace.to_le_bytes());
        out[4..12].copy_from_slice(&r.code.to_le_bytes());
        out[12..20].copy_from_slice(&r.flags.to_le_bytes());
        if kcd == 0 || (size as usize) < data.len() {
            return Err(12);
        }
        out[20..24].copy_from_slice(&(data.len() as u32).to_le_bytes());
        if !data.is_empty() {
            m.write(kcd, data).map_err(|_| 14)?;
        }
        m.write(buf, &out).map_err(|_| 14)?;
        Ok(32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_reason_is_laid_out_as_kcdata() {
        let mut name = [0u8; P_NAME_LEN];
        name[..4].copy_from_slice(b"kill");
        let r = OsReason::signal(9, 42, &name, None);
        assert_eq!((r.namespace, r.code, r.flags), (ns::SIGNAL, 9, 0));
        let d = r.data();
        // BEGIN (no data), PID (4 bytes padded to 16), PROCNAME (33 padded
        // to 48), and the end marker.
        assert_eq!(d.len(), 16 + 32 + 64 + 16);
        assert_eq!(&d[0..16], &[0x00, 0x09, 0xa2, 0x53, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&d[16..24], &[0x36, 0, 0, 0, 16, 0, 0, 0]);
        assert_eq!(u64::from_le_bytes(d[24..32].try_into().unwrap()), 0x80 | 12);
        assert_eq!(&d[32..36], &42i32.to_le_bytes());
        assert_eq!(u32::from_le_bytes(d[48..52].try_into().unwrap()), 0x37);
        assert_eq!(u32::from_le_bytes(d[52..56].try_into().unwrap()), 48);
        assert_eq!(u64::from_le_bytes(d[56..64].try_into().unwrap()), 0x80 | 15);
        assert_eq!(&d[64..68], b"kill");
        assert_eq!(u32::from_le_bytes(d[112..116].try_into().unwrap()), TYPE_BUFFER_END);
    }

    #[test]
    fn a_buffer_too_small_for_its_begin_item_is_none() {
        assert!(Kcdata::alloc_init(BUFFER_BEGIN_OS_REASON, 31, 0).is_none());
        assert!(Kcdata::alloc_init(BUFFER_BEGIN_OS_REASON, 32, 0).is_some());
    }

    /// What crosses to the page's global kernel and back is the reason:
    /// its namespace, code, flags and buffer, the buffer's room and end
    /// as they were (an item added after reads the same).
    #[test]
    fn a_reason_comes_back_from_its_bytes_whole() {
        let mut name = [0u8; P_NAME_LEN];
        name[..6].copy_from_slice(b"sender");
        let mut r = OsReason::signal(15, 7, &name, None);
        r.flags = flag::NO_CRASH_REPORT | flag::FROM_USERSPACE;
        let back = OsReason::decode(&r.encode()).expect("its bytes");
        assert_eq!((back.namespace, back.code, back.flags), (r.namespace, r.code, r.flags));
        assert_eq!(back.data(), r.data());
        assert_eq!(back.encode(), r.encode());
        let bare = OsReason::new(ns::JETSAM, JETSAM_REASON_MEMORY_PERPROCESSLIMIT);
        let back = OsReason::decode(&bare.encode()).expect("its bytes");
        assert_eq!((back.namespace, back.code, back.flags, back.data().len()), (ns::JETSAM, 7, 0, 0));
        // Bytes no reason gives.
        assert!(OsReason::decode(&[0; 20]).is_none());
        let mut cut = r.encode();
        cut.pop();
        assert!(OsReason::decode(&cut).is_none());
    }

    /// The posts of a process of the page, through the global kernel: each
    /// signal in order, with its reason or none.
    #[test]
    fn posts_come_back_in_order_with_their_reasons() {
        let mut name = [0u8; P_NAME_LEN];
        name[..3].copy_from_slice(b"one");
        let note: Note = Arc::new(OsReason::signal(9, 3, &name, None));
        let posts = vec![(14, None), (9, Some(Arc::clone(&note))), (14, None)];
        let back = crate::proc::decode_posts(&crate::proc::encode_posts(&posts));
        assert_eq!(back.iter().map(|(s, n)| (*s, n.is_some())).collect::<Vec<_>>(), vec![(14, false), (9, true), (14, false)]);
        let r = of(back[1].1.as_ref().unwrap()).unwrap();
        assert_eq!((r.namespace, r.code), (ns::SIGNAL, 9));
        assert_eq!(r.data(), of(&note).unwrap().data());
    }
}

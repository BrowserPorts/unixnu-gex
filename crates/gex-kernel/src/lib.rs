//! `gex-kernel` — the Linux personality.
//!
//! A syscall implementation, not a machine emulator. The kernel is
//! a plain Rust library that operates on the guest's linear memory as a byte
//! slice, which is what lets the same code be linked into the native host and
//! compiled to wasm for the browser without a second implementation.

#![forbid(unsafe_code)]

/// An address in the calling process's memory as it crosses between a
/// process's shim and the global kernel module (the remote ops below and the
/// browser's `k_*` imports): 64-bit for every flavour, since one kernel
/// module serves processes with a 32-bit memory and with a memory64
/// (gex-kmem).
pub type PAddr = u64;

/// `GEX_MEM_TRACE`: say where a guest memory fill or copy of 8 MiB or more
/// came from (what a process start spends its memset on).
#[track_caller]
#[inline]
pub fn big_op(what: &str, len: usize) {
    if len >= 8 << 20 {
        big_op_slow(what, len, std::panic::Location::caller());
    }
}

#[cold]
fn big_op_slow(what: &str, len: usize, at: &std::panic::Location<'_>) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("GEX_MEM_TRACE").is_some()) {
        eprintln!("gex-mem: {what} {} MiB at {at}", len >> 20);
    }
}

pub mod cpu;
pub mod cpus;
pub mod darwin;
pub mod errno;
pub mod eventfd;
pub mod hostos;
pub mod inotify;
pub mod vnote;
pub mod procnote;
pub mod locks;
pub mod netlink;
pub mod file;
pub mod fs;
pub mod ftab;
pub mod futex;
pub mod mem;
pub mod net;
pub mod tcploop;
pub mod win;
pub mod pipe;
pub mod phase;
pub mod pidfd;
pub mod proc;
pub mod pty;
pub mod signal;
pub mod stdio;
pub mod sync;
pub mod tar;
pub mod syscalls;
pub mod timerfd;
pub mod tty;
pub mod vfs;
pub mod proclive;
pub mod wait;
pub mod unix;
/// The x87's extended-precision arithmetic (its own crate, shared with the
/// IR interpreter and the code generators).
pub use gex_f80 as f80;
pub mod x86;
pub mod i386;

pub use errno::Errno;
pub use proc::{ProcTable, INIT_PID};
pub use syscalls::{
    clock_ns, monotonic_held, set_monotonic_held, set_guest_clock, share_monotonic_base, share_monotonic_held, system_clock, BlockOp, Child, ChildHandle, ClockFn, CodeMap, Kernel,
    SyscallOutcome, ThreadState,
};
pub use proclive::{KernelProcSource, ProcCell};

/// Guest linear memory, addressed exactly as the guest addresses it.
///
/// Guest virtual address equals byte offset, so the kernel needs
/// no translation layer — just bounds checks, which are also the syscall
/// ABI's `EFAULT` checks.
///
/// Held as a [`gex_atomic::mem::Span`], never as a slice of the whole: in
/// the browser the memory starts at address 0, where a Rust reference may
/// not point, and every accessor makes a slice of only the range it was
/// asked for (see the span's module).
pub struct GuestMem<'a> {
    span: gex_atomic::mem::Span<'a>,
    /// A Darwin process's call, its copies to and from the program checked
    /// as `copyin` and `copyout` check them ([`Self::set_user`]): the
    /// calling thread's context, which the kernel keeps in the runtime's
    /// memory below the floor, exempt.
    user: Option<(u64, u64)>,
    /// Pages a checked copy may write although the table's byte goes
    /// without the write bit ([`Self::set_soft`]).
    soft: Option<std::sync::Arc<SoftPages>>,
}

/// Pages whose bytes in a Darwin process's protection table go without the
/// write bit its mappings allow ([`mem::MemoryMap::withhold`]): a kernel
/// object watches for their first store. The program's own store faults to
/// the kernel; a call's `copyout` to one is let through, as the mapping
/// allows it, and the page is noted here for the object to learn of.
///
/// Also the pages the task's pmap has not entered yet
/// ([`mem::MemoryMap::set_unentered`]), whose bytes go without every bit: a
/// call's copy to or from one is let through as its mapping allows it, as
/// `copyin` and `copyout` fault the page in, and the page is noted for the
/// kernel to enter.
#[derive(Debug, Default)]
pub struct SoftPages {
    /// The pages (by [`gex_abi::PERM_PAGE`]) that go without the write bit.
    pub pages: Vec<u64>,
    /// The pages of them a checked copy wrote.
    pub written: std::sync::Mutex<Vec<u64>>,
    /// The runs of pages not entered, `[first, end)` by page, sorted, with
    /// what their mapping allows (`gex_abi::perm` bits).
    pub unentered: std::sync::Arc<Vec<(u64, u64, u8)>>,
    /// The pages of them a checked copy read or wrote.
    pub touched: std::sync::Mutex<Vec<u64>>,
    /// The runs of pages of a file's private mapping that are the file's
    /// still, `[first, end)` by page, sorted: a copy's write to one is let
    /// through, as its fault copies the page, and noted.
    pub copying: std::sync::Arc<Vec<(u64, u64)>>,
    /// The pages of them a checked copy wrote.
    pub copied: std::sync::Mutex<Vec<u64>>,
}

impl SoftPages {
    /// Whether page `p` is one not entered whose mapping allows `need`.
    fn unentered_allows(&self, p: u64, need: u8) -> bool {
        let i = self.unentered.partition_point(|&(s, _, _)| s <= p);
        i > 0 && {
            let (_, e, prot) = self.unentered[i - 1];
            p < e && prot & need == need
        }
    }
}

impl<'a> GuestMem<'a> {
    pub fn new(bytes: &'a mut [u8]) -> GuestMem<'a> {
        GuestMem { span: gex_atomic::mem::Span::new(bytes), user: None, soft: None }
    }

    /// Let checked copies write `soft`'s pages, noting what they write
    /// there; `None` lets none. What was set before.
    pub fn set_soft(&mut self, soft: Option<std::sync::Arc<SoftPages>>) -> Option<std::sync::Arc<SoftPages>> {
        std::mem::replace(&mut self.soft, soft)
    }

    /// Check what is read and written from now on against the pages'
    /// protections (`gex_abi::PERM_TABLE64`), EFAULT where a page does not
    /// allow it, as a Darwin call's `copyin` and `copyout` fault: `ctx` is
    /// the calling thread's context, the kernel's own. `None` checks
    /// nothing. What was set before.
    pub fn set_user(&mut self, ctx: Option<(u64, u64)>) -> Option<(u64, u64)> {
        std::mem::replace(&mut self.user, ctx)
    }

    /// The same memory, unchecked: the kernel's own reads and writes in a
    /// call ([`Self::set_user`]), not the program's buffers.
    pub fn kernel(&mut self) -> GuestMem<'_> {
        GuestMem { span: self.span.reborrow(), user: None, soft: None }
    }

    /// The protection byte of permission page `p` (`gex_abi::PERM_TABLE64`):
    /// `None` past the table or where memory does not reach.
    fn perm_byte(&self, p: u64) -> Option<u8> {
        if p >= gex_abi::PERM_TABLE_BYTES {
            return None;
        }
        let r = self.range(gex_abi::PERM_TABLE64 + p, 1).ok()?;
        self.slice(r).ok().map(|b| b[0])
    }

    /// Whether `[addr, addr + len)` may be read (`need` the read bit) or
    /// written (the write bit) by a copy in a checked call.
    fn user_allows(&self, addr: u64, len: usize, need: u8) -> bool {
        let Some((cs, ce)) = self.user else { return true };
        if len == 0 {
            return true;
        }
        let end = addr.saturating_add(len as u64);
        if addr >= cs && end <= ce {
            return true;
        }
        let (first, last) = (addr >> gex_abi::PERM_PAGE_SHIFT, (end - 1) >> gex_abi::PERM_PAGE_SHIFT);
        if last >= gex_abi::PERM_TABLE_BYTES {
            return false;
        }
        (first..=last).all(|p| {
            let b = self.perm_byte(p).unwrap_or(0);
            if b & need == need {
                return true;
            }
            // A watched page's write: its mapping allows it.
            match &self.soft {
                Some(soft) if need == gex_abi::perm::WRITE && b & gex_abi::perm::MAPPED != 0 && soft.pages.binary_search(&p).is_ok() => {
                    soft.written.lock().unwrap_or_else(|e| e.into_inner()).push(p);
                    true
                }
                // A file's page a private mapping has not written: the
                // copy's fault copies it.
                Some(soft) if need == gex_abi::perm::WRITE && b & gex_abi::perm::MAPPED != 0 && b & gex_abi::perm::READ != 0 && {
                    let i = soft.copying.partition_point(|&(s, _)| s <= p);
                    i > 0 && p < soft.copying[i - 1].1
                } => {
                    soft.copied.lock().unwrap_or_else(|e| e.into_inner()).push(p);
                    true
                }
                // A page not entered: the copy's fault enters it (and a
                // write's copies it, where it is a file's a private
                // mapping has not written).
                Some(soft) if b & gex_abi::perm::MAPPED != 0 && soft.unentered_allows(p, need) => {
                    soft.touched.lock().unwrap_or_else(|e| e.into_inner()).push(p);
                    let i = soft.copying.partition_point(|&(s, _)| s <= p);
                    if need == gex_abi::perm::WRITE && i > 0 && p < soft.copying[i - 1].1 {
                        soft.copied.lock().unwrap_or_else(|e| e.into_inner()).push(p);
                    }
                    true
                }
                _ => false,
            }
        })
    }

    /// Where a checked call's string read from `start` must stop before
    /// `end`: the first byte of the first page from it that may not be
    /// read (`copyinstr` faults there), else `end`.
    fn user_readable_to(&self, start: usize, end: usize) -> usize {
        let Some((cs, ce)) = self.user else { return end };
        if start as u64 >= cs && end as u64 <= ce {
            return end;
        }
        let page = gex_abi::PERM_PAGE as usize;
        let mut at = start;
        while at < end {
            let p = at as u64 >> gex_abi::PERM_PAGE_SHIFT;
            let b = self.perm_byte(p).unwrap_or(0);
            if b & gex_abi::perm::READ == 0 {
                match &self.soft {
                    Some(soft) if b & gex_abi::perm::MAPPED != 0 && soft.unentered_allows(p, gex_abi::perm::READ) => {
                        soft.touched.lock().unwrap_or_else(|e| e.into_inner()).push(p);
                    }
                    _ => return at,
                }
            }
            at = (at & !(page - 1)) + page;
        }
        end
    }

    fn range_for(&self, addr: u64, len: usize, need: u8) -> Result<std::ops::Range<usize>, Errno> {
        let r = self.range(addr, len)?;
        if !self.user_allows(addr, len, need) {
            static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            if *TRACE.get_or_init(|| std::env::var_os("GEX_TRACE_EFAULT").is_some()) {
                eprintln!("gex: a call's copy of {len} bytes at {addr:#x} faults (need {need:#x})\n{}", std::backtrace::Backtrace::force_capture());
            }
            return Err(Errno::EFAULT);
        }
        Ok(r)
    }

    /// Over a [`gex_atomic::mem::Span`] (the browser's, from address 0 of
    /// its memory).
    pub fn of_span(span: gex_atomic::mem::Span<'a>) -> GuestMem<'a> {
        GuestMem { span, user: None, soft: None }
    }

    /// The memory as one slice, where it is one (a native host's, a
    /// buffer); `None` for the browser's.
    pub fn as_slice_mut(&mut self) -> Option<&mut [u8]> {
        self.span.as_slice_mut()
    }

    /// `r`, checked by [`Self::range`], as a slice: `EFAULT` at address 0
    /// of the browser's memory, which no slice may start at (as for an
    /// unmapped zero page).
    #[inline(always)]
    fn slice(&self, r: std::ops::Range<usize>) -> Result<&[u8], Errno> {
        self.span.get(r.start, r.len()).ok_or(Errno::EFAULT)
    }

    #[inline(always)]
    fn slice_mut(&mut self, r: std::ops::Range<usize>) -> Result<&mut [u8], Errno> {
        self.span.get_mut(r.start, r.len()).ok_or(Errno::EFAULT)
    }

    fn range(&self, addr: u64, len: usize) -> Result<std::ops::Range<usize>, Errno> {
        let start = addr as usize;
        let end = start.checked_add(len).ok_or(Errno::EFAULT)?;
        if addr > usize::MAX as u64 || end > self.limit() {
            return Err(Errno::EFAULT);
        }
        Ok(start..end)
    }

    /// How far the memory may be addressed: the length it was made with,
    /// whatever of it exists ([`Self::limit`] is what does).
    pub fn len(&self) -> usize {
        self.span.len()
    }

    pub fn is_empty(&self) -> bool {
        self.span.is_empty()
    }

    /// The last address this memory really has, read live.
    ///
    /// Not the length it was made with: in the browser that spans the whole
    /// 2 GiB a guest pointer may name, while the memory starts smaller and
    /// grows as the guest maps, so a check against it passed for unbacked
    /// addresses and the access trapped. Live because it moves during a
    /// syscall -- an `mmap` grows the memory then zeroes what it just mapped.
    #[inline(always)]
    fn limit(&self) -> usize {
        #[cfg(target_family = "wasm")]
        {
            #[cfg(target_arch = "wasm32")]
            let pages = core::arch::wasm32::memory_size(0);
            #[cfg(target_arch = "wasm64")]
            let pages = core::arch::wasm64::memory_size(0);
            let live = (pages as u64) << 16;
            (live as usize).min(self.span.len())
        }
        #[cfg(not(target_family = "wasm"))]
        {
            self.span.len()
        }
    }

    /// The 4 bytes at `addr` for an atomic access ([`gex_atomic`]'s, at
    /// offset 0 of them): `None` outside memory.
    pub fn word_mut(&mut self, addr: u64) -> Option<&mut [u8]> {
        if addr % 4 != 0 {
            return None;
        }
        let r = self.range(addr, 4).ok()?;
        self.slice_mut(r).ok()
    }

    pub fn read(&self, addr: u64, len: usize) -> Result<&[u8], Errno> {
        let r = self.range_for(addr, len, gex_abi::perm::READ)?;
        self.slice(r)
    }

    /// A writable slice of guest memory, for a caller that fills it itself.
    ///
    /// Without it a `read` allocates a guest-sized buffer, fills it, and copies
    /// in -- and the guest chooses the size; that made one `apt-get update`
    /// claim 117 arena spans (1,872 MiB). See task 140.
    pub fn read_mut(&mut self, addr: u64, len: usize) -> Result<&mut [u8], Errno> {
        let r = self.range_for(addr, len, gex_abi::perm::WRITE)?;
        self.slice_mut(r)
    }

    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        let r = self.range_for(addr, data.len(), gex_abi::perm::WRITE)?;
        self.slice_mut(r)?.copy_from_slice(data);
        Ok(())
    }

    #[track_caller]
    pub fn zero(&mut self, addr: u64, len: usize) -> Result<(), Errno> {
        big_op("zero", len);
        let r = self.range_for(addr, len, gex_abi::perm::WRITE)?;
        self.slice_mut(r)?.fill(0);
        Ok(())
    }

    /// `len` bytes from `src` to `dst`, both guest addresses, overlap allowed:
    /// no host buffer in between (in the browser every host buffer is shim
    /// heap, and a frame-sized one per frame fragmented it to exhaustion).
    #[track_caller]
    pub fn copy_within(&mut self, src: u64, dst: u64, len: usize) -> Result<(), Errno> {
        big_op("copy_within", len);
        let s = self.range_for(src, len, gex_abi::perm::READ)?;
        let d = self.range_for(dst, len, gex_abi::perm::WRITE)?;
        if !self.span.copy_within(s.start, d.start, len) {
            return Err(Errno::EFAULT);
        }
        Ok(())
    }

    /// As [`Self::zero`], writing only the 4 KiB pages that are not zero
    /// already. For fresh anonymous memory: reading a page the host never
    /// touched costs no memory, writing it commits it, so a large
    /// reservation zeroed with `zero` would cost its whole size in resident
    /// memory (a 1 GiB `PROT_NONE` mmap, ~1 GiB of RSS natively).
    #[track_caller]
    pub fn zero_dirty(&mut self, addr: u64, len: usize) -> Result<(), Errno> {
        big_op("zero_dirty", len);
        let r = self.range(addr, len)?;
        zero_dirty_bytes(self.slice_mut(r)?);
        Ok(())
    }

    /// The host address of guest address 0, where the memory is a host
    /// allocation (a native host's); `None` for the browser's, which no
    /// host page call reaches.
    fn host_base(&mut self) -> Option<usize> {
        self.span.as_slice_mut().map(|s| s.as_mut_ptr() as usize)
    }

    /// Ask the host to do `a` with `len` bytes of guest pages at `addr`
    /// (both page aligned); whether it did. A host without a way to
    /// ([`set_host_vm`]: the browser's memory cannot) leaves them as they
    /// are.
    pub fn advise(&mut self, addr: u64, len: u64, a: HostAdvice) -> Result<bool, Errno> {
        let r = self.range(addr, usize::try_from(len).map_err(|_| Errno::EFAULT)?)?;
        let Some(base) = self.host_base() else { return Ok(false) };
        Ok(HOST_VM.get().is_some_and(|f| f(base + r.start, r.len(), a)))
    }

    /// Map `len` bytes of the host file `fd` from `offset` over the guest's
    /// pages at `addr`, copy on write, as a private mapping of it
    /// ([`set_host_map_file`]); whether the host did. Pages it maps are the
    /// file's until written, so they hold no memory of their own.
    pub fn map_file(&mut self, addr: u64, len: u64, fd: i32, offset: u64) -> Result<bool, Errno> {
        let r = self.range(addr, usize::try_from(len).map_err(|_| Errno::EFAULT)?)?;
        let Some(base) = self.host_base() else { return Ok(false) };
        Ok(HOST_MAP_FILE.get().is_some_and(|f| f(base + r.start, r.len(), fd, offset)))
    }

    /// Map `len` bytes of the host file `fd` (open for writing) from
    /// `offset` over the guest's pages at `addr`, shared
    /// ([`set_host_map_shared`]): the pages are the file's own, a store to
    /// them the file's at once; whether the host did.
    pub fn map_file_shared(&mut self, addr: u64, len: u64, fd: i32, offset: u64) -> Result<bool, Errno> {
        let r = self.range(addr, usize::try_from(len).map_err(|_| Errno::EFAULT)?)?;
        let Some(base) = self.host_base() else { return Ok(false) };
        Ok(HOST_MAP_SHARED.get().is_some_and(|f| f(base + r.start, r.len(), fd, offset)))
    }

    /// `vm_map_msync` of the host's mapping of `len` bytes at `addr` with
    /// `vm_sync_t` flags `flags` ([`set_host_msync`]); whether the host
    /// did.
    pub fn host_msync(&mut self, addr: u64, len: u64, flags: u32) -> Result<bool, Errno> {
        let r = self.range(addr, usize::try_from(len).map_err(|_| Errno::EFAULT)?)?;
        let Some(base) = self.host_base() else { return Ok(false) };
        Ok(HOST_MSYNC.get().is_some_and(|f| f(base + r.start, r.len(), flags)))
    }

    /// The host address of `len` bytes of guest memory at `addr`; `None`
    /// outside the memory or where it is no host allocation.
    pub fn host_addr(&mut self, addr: u64, len: u64) -> Option<usize> {
        let r = self.range(addr, usize::try_from(len).ok()?).ok()?;
        Some(self.host_base()? + r.start)
    }

    /// The host's mapping of the pages at host address `src` over `len`
    /// bytes of this memory at `addr` (both page aligned), replacing what
    /// was there ([`set_host_remap`]): shared with `src` (`copy` false), so
    /// that a write through either is seen through both, or a copy of them
    /// on write; whether the host did.
    pub fn remap_from(&mut self, addr: u64, src: usize, len: u64, copy: bool) -> Result<bool, Errno> {
        let r = self.range(addr, usize::try_from(len).map_err(|_| Errno::EFAULT)?)?;
        let Some(base) = self.host_base() else { return Ok(false) };
        Ok(len != 0 && host_remap(base + r.start, src, r.len(), copy))
    }

    /// The state of each `page`-byte page of `len` bytes at `addr`
    /// ([`page_state`]), as the host keeps it, into `out`; whether the host
    /// could say ([`set_host_pages`]).
    pub fn page_states(&mut self, addr: u64, len: u64, page: u64, out: &mut [u8]) -> Result<bool, Errno> {
        let r = self.range(addr, usize::try_from(len).map_err(|_| Errno::EFAULT)?)?;
        let Some(base) = self.host_base() else { return Ok(false) };
        Ok(HOST_PAGES.get().is_some_and(|f| f(base + r.start, r.len(), page as usize, out)))
    }

    /// Whether the host keeps page states for this memory at all
    /// ([`Self::page_states`]): none for the browser's, which is no host
    /// allocation, nor where no query is installed.
    pub fn host_keeps_page_states(&mut self) -> bool {
        self.host_base().is_some() && HOST_PAGES.get().is_some()
    }

    /// `len` bytes at `addr` (page aligned) read as zero after: the host's
    /// fresh pages where it can give them ([`HostAdvice::Discard`], which
    /// reads nothing and frees what was there), else [`Self::zero_dirty`].
    #[track_caller]
    pub fn discard(&mut self, addr: u64, len: usize) -> Result<(), Errno> {
        if len != 0 && self.advise(addr, len as u64, HostAdvice::Discard)? {
            return Ok(());
        }
        self.zero_dirty(addr, len)
    }

    // The typed accessors: guest memory is little-endian.

    pub fn read_u64(&self, addr: u64) -> Result<u64, Errno> {
        let b: [u8; 8] = self.read(addr, 8)?.try_into().unwrap();
        Ok(u64::from_le_bytes(b))
    }

    pub fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), Errno> {
        self.write(addr, &v.to_le_bytes())
    }

    /// A relaxed compare-and-swap of the aligned word at `addr`, written as
    /// the kernel's own (no protection check): `Ok(Ok(current))` swapped,
    /// `Ok(Err(seen))` it held `seen`; EFAULT outside the memory or
    /// unaligned.
    pub fn cmpxchg_u64(&mut self, addr: u64, current: u64, new: u64) -> Result<Result<u64, u64>, Errno> {
        let r = self.range(addr, 8)?;
        self.span.cmpxchg_u64(r.start, current, new).ok_or(Errno::EFAULT)
    }

    /// A 4-byte word read with one atomic load, for a word another
    /// thread changes under us: a futex word, checked before a wait. An
    /// address not 4-byte aligned is read as [`Self::read_u32`] reads it.
    pub fn load_u32(&self, addr: u64) -> Result<u32, Errno> {
        let b = self.read(addr, 4)?;
        Ok(match gex_atomic::load_word(b) {
            Some(w) => u32::from_le(w),
            None => u32::from_le_bytes(b.try_into().unwrap()),
        })
    }

    pub fn read_u32(&self, addr: u64) -> Result<u32, Errno> {
        let b: [u8; 4] = self.read(addr, 4)?.try_into().unwrap();
        Ok(u32::from_le_bytes(b))
    }

    pub fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), Errno> {
        self.write(addr, &v.to_le_bytes())
    }

    /// 64 bits of a guest bitmap made of C `long`s: a `sigset_t`, an
    /// `fd_set` word. Bit `n` is signal `n + 1` or descriptor `n`.
    pub fn read_bits64(&self, addr: u64) -> Result<u64, Errno> {
        self.read_u64(addr)
    }

    pub fn write_bits64(&mut self, addr: u64, v: u64) -> Result<(), Errno> {
        self.write_u64(addr, v)
    }

    /// Read a NUL-terminated guest string, bounded by `max` bytes.
    /// [`Self::read_cstr`] into `buf`: the string's length, or `None` when
    /// no NUL ends it within `buf` (and memory goes on), for the caller to
    /// read it whole.
    pub fn read_cstr_into(&self, addr: u64, buf: &mut [u8]) -> Result<Option<usize>, Errno> {
        let start = addr as usize;
        let limit = self.limit();
        if start >= limit {
            return Err(Errno::EFAULT);
        }
        let want = (start + buf.len()).min(limit);
        let end = self.user_readable_to(start, want);
        let slice = self.slice(start..end)?;
        match slice.iter().position(|b| *b == 0) {
            Some(n) => {
                buf[..n].copy_from_slice(&slice[..n]);
                Ok(Some(n))
            }
            None if end < want => Err(Errno::EFAULT),
            None if end == limit => Err(Errno::ENAMETOOLONG),
            None => Ok(None),
        }
    }

    pub fn read_cstr(&self, addr: u64, max: usize) -> Result<Vec<u8>, Errno> {
        let start = addr as usize;
        let limit = self.limit();
        if start >= limit {
            return Err(Errno::EFAULT);
        }
        // Clamped to what exists, not what the view claims: a path near the top
        // of the stack is within a page of memory's end, and scanning `max`
        // bytes ran off into pages never mapped.
        let want = (start + max).min(limit);
        let end = self.user_readable_to(start, want);
        let slice = self.slice(start..end)?;
        match slice.iter().position(|b| *b == 0) {
            Some(n) => Ok(slice[..n].to_vec()),
            None if end < want => Err(Errno::EFAULT),
            None => Err(Errno::ENAMETOOLONG),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No guest mapping is ever placed in the runtime's low region (thread
    /// contexts, the kernel's scratch, the dispatch directory).
    #[test]
    fn nothing_guest_visible_lives_in_the_runtime_region() {
        let line = gex_abi::DISPATCH_DIR_END;
        assert!(mem::hits_runtime(0x1000, 0x2000));
        assert!(mem::hits_runtime(line - 0x1000, line));
        assert!(!mem::hits_runtime(line, line + 0x1000));
        let mut map = mem::MemoryMap::new(gex_abi::PIE_BASE);
        let fixed = mem::flags::FIXED | mem::flags::PRIVATE | mem::flags::ANONYMOUS;
        assert!(map.mmap(0x10_0000, 0x1000, mem::prot::READ, fixed, "low").is_err());
        let any = mem::flags::PRIVATE | mem::flags::ANONYMOUS;
        let a = map.mmap(0, 0x1000, mem::prot::READ, any, "anon").unwrap();
        assert!(a >= line);
    }

    /// Every byte of the range reads as zero afterwards, whichever pages were
    /// dirty, including a range that starts and ends mid-page.
    #[test]
    fn page_is_zero_sees_every_byte() {
        let mut buf = vec![0u8; 4096 + 16];
        for off in [0usize, 1, 3, 8] {
            let p = &mut buf[off..off + 4096];
            assert!(super::page_is_zero(p));
            for i in [0usize, 1, 7, 255, 256, 2049, 4095] {
                p[i] = 0x80;
                assert!(!super::page_is_zero(p), "byte {i} at offset {off}");
                p[i] = 0;
            }
        }
    }

    #[test]
    fn zero_dirty_zeroes_what_was_written() {
        let mut buf = vec![0u8; 0x6000];
        buf[0x1000] = 1;
        buf[0x2fff] = 2;
        buf[0x3800] = 3;
        buf[0x5fff] = 4;
        let mut m = GuestMem::new(&mut buf);
        m.zero_dirty(0x1000, 0x4000).unwrap();
        assert!(m.read(0x1000, 0x4000).unwrap().iter().all(|&b| b == 0));
        // Outside the range is left alone.
        assert_eq!(m.read(0x5fff, 1).unwrap()[0], 4);
        let mut buf = vec![7u8; 0x3000];
        let mut m = GuestMem::new(&mut buf);
        m.zero_dirty(0x800, 0x1000).unwrap();
        let b = m.read(0, 0x3000).unwrap();
        assert!(b[0x800..0x1800].iter().all(|&x| x == 0));
        assert!(b[..0x800].iter().chain(&b[0x1800..]).all(|&x| x == 7));
    }
}

/// What a host may be asked to do with guest pages ([`GuestMem::advise`]),
/// the page advice Darwin's VM takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostAdvice {
    /// The contents may be discarded: each page reads as it was or as zero.
    Free,
    /// As [`HostAdvice::Free`], and not counted as the owner's memory while
    /// it is reusable.
    Reusable,
    /// Reusable pages are the owner's again.
    Reuse,
    /// Not wanted soon; the contents stay.
    Deactivate,
    /// Wanted soon: made resident now.
    WillNeed,
    /// Read as zero.
    Zero,
    /// Read as zero, holding no memory until written: the pages replaced by
    /// fresh ones.
    Discard,
}

static HOST_VM: std::sync::OnceLock<fn(usize, usize, HostAdvice) -> bool> = std::sync::OnceLock::new();

/// A guest page's state as the host keeps it ([`GuestMem::page_states`]).
pub mod page_state {
    /// In memory.
    pub const PRESENT: u8 = 0x1;
    /// Out of memory, compressed or paged out, and kept.
    pub const PAGED_OUT: u8 = 0x2;
    /// A file's page (not the owner's own memory).
    pub const EXTERNAL: u8 = 0x4;
    /// Made reusable, and not counted as the owner's.
    pub const REUSABLE: u8 = 0x8;
}

static HOST_PAGES: std::sync::OnceLock<fn(usize, usize, usize, &mut [u8]) -> bool> = std::sync::OnceLock::new();

/// Install the host's page state query: `f(host_address, len, page, out)`
/// fills one [`page_state`] byte per `page` bytes, true when it could.
pub fn set_host_pages(f: fn(usize, usize, usize, &mut [u8]) -> bool) {
    let _ = HOST_PAGES.set(f);
}

static HOST_REMAP: std::sync::OnceLock<fn(usize, usize, usize, bool) -> bool> = std::sync::OnceLock::new();

/// Install the host's mapping of its own pages elsewhere:
/// `f(dst, src, len, copy)` maps the `len` bytes of pages at host address
/// `src` at `dst` in their place, shared, or (`copy`) a copy of them made
/// on write, true when it did. A host whose memory holds no pages of its
/// own to share (the browser's) installs none.
pub fn set_host_remap(f: fn(usize, usize, usize, bool) -> bool) {
    let _ = HOST_REMAP.set(f);
}

static HOST_HOLD: std::sync::OnceLock<(fn(usize) -> Option<usize>, fn(usize, usize))> = std::sync::OnceLock::new();

/// Install the host's own memory apart from any task's: `hold(len)` gives
/// `len` bytes of fresh zero pages, readable and writable, at a host
/// address no guest memory has; `unhold(addr, len)` gives them back. What
/// a kernel object holds of pages no mapping may outlive (a named memory
/// entry's) is kept there, and mapped into a task with
/// [`set_host_remap`].
pub fn set_host_hold(hold: fn(usize) -> Option<usize>, unhold: fn(usize, usize)) {
    let _ = HOST_HOLD.set((hold, unhold));
}

/// [`set_host_hold`]'s `hold`; none on a host without it.
pub fn host_hold(len: usize) -> Option<usize> {
    HOST_HOLD.get().and_then(|(hold, _)| hold(len))
}

/// [`set_host_hold`]'s `unhold`.
/// A forked child's copy of a table its parent's process kept (the page,
/// where a fork's child's memory starts as a copy of its parent's), made
/// the new process's: `fresh` in it, the copy's contents forgotten rather
/// than dropped (what they hold is its parent's, and a drop would let go
/// of it in the system's state). A table one of the parent's threads held
/// at the copy is held for good in the child: a failure, said.
pub(crate) fn fork_forget<T>(m: &std::sync::Mutex<T>, fresh: T, what: &str) {
    let mut g = match m.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => panic!("gex: a forked child's copy of {what} was held by one of its parent's threads as its memory was copied"),
    };
    std::mem::forget(std::mem::replace(&mut *g, fresh));
}

#[cfg(test)]
mod fork_forget_tests {
    use std::sync::{Arc, Mutex};

    /// The copy's contents are forgotten, not dropped: what they hold
    /// stays held.
    #[test]
    fn a_forked_copy_is_forgotten_not_dropped() {
        let held = Arc::new(());
        let m = Mutex::new(vec![Arc::clone(&held)]);
        super::fork_forget(&m, Vec::new(), "a table");
        assert!(m.lock().unwrap().is_empty());
        assert_eq!(Arc::strong_count(&held), 2, "the copy's reference not let go");
    }

    /// A table held at the copy is a failure, said.
    #[test]
    #[should_panic(expected = "held by one of its parent's threads")]
    fn a_table_held_at_the_copy_fails() {
        let m = Mutex::new(1);
        let _g = m.lock().unwrap();
        super::fork_forget(&m, 0, "a table");
    }
}

pub fn host_unhold(addr: usize, len: usize) {
    if let Some((_, unhold)) = HOST_HOLD.get() {
        unhold(addr, len);
    }
}

static HOST_PURGEABLE: std::sync::OnceLock<(fn(usize) -> Option<usize>, fn(usize, usize) -> bool)> = std::sync::OnceLock::new();

/// Install the host's purgeable memory apart from any task's: `hold(len)`
/// gives `len` bytes of fresh zero pages that are the host's purgeable
/// memory (given back with [`set_host_hold`]'s `unhold`), never emptied by
/// the host on its own; `purge(addr, len)` empties them, every mapping of
/// them seeing fresh zero pages after, true when it did.
pub fn set_host_purgeable(hold: fn(usize) -> Option<usize>, purge: fn(usize, usize) -> bool) {
    let _ = HOST_PURGEABLE.set((hold, purge));
}

/// [`set_host_purgeable`]'s `hold`; none on a host without it.
pub fn host_hold_purgeable(len: usize) -> Option<usize> {
    HOST_PURGEABLE.get().and_then(|(hold, _)| hold(len))
}

/// [`set_host_purgeable`]'s `purge`.
pub fn host_purge(addr: usize, len: usize) -> bool {
    HOST_PURGEABLE.get().is_some_and(|(_, purge)| purge(addr, len))
}

/// The state of each `page`-byte page of `len` bytes at host address
/// `addr` (memory the host holds, [`set_host_hold`]) into `out`, as
/// [`GuestMem::page_states`] gives a guest memory's.
pub fn host_page_states(addr: usize, len: usize, page: usize, out: &mut [u8]) -> bool {
    HOST_PAGES.get().is_some_and(|f| f(addr, len, page, out))
}

/// Whether the host can map its pages twice ([`set_host_remap`]).
pub fn host_can_remap() -> bool {
    HOST_REMAP.get().is_some()
}

/// The host's [`set_host_remap`] mapping, between any two host addresses
/// of guest memory (one process's or two); false where it has none.
pub fn host_remap(dst: usize, src: usize, len: usize, copy: bool) -> bool {
    HOST_REMAP.get().is_some_and(|f| f(dst, src, len, copy))
}

static HOST_MAP_FILE: std::sync::OnceLock<fn(usize, usize, i32, u64) -> bool> = std::sync::OnceLock::new();

static HOST_MAP_SHARED: std::sync::OnceLock<fn(usize, usize, i32, u64) -> bool> = std::sync::OnceLock::new();

/// Install the host's shared file mapping over guest pages:
/// `f(host_address, len, fd, offset)` maps the file's own pages there,
/// readable and writable (`fd` is open for writing): the host's object for
/// the file, which its reads and writes of the file go through too; true
/// when it did. A host that has none (the browser's) installs none, and a
/// guest's shared mapping of a file there is not the file's pages.
pub fn set_host_map_shared(f: fn(usize, usize, i32, u64) -> bool) {
    let _ = HOST_MAP_SHARED.set(f);
}

/// Whether the host can map a file's own pages ([`set_host_map_shared`]).
pub fn host_can_map_shared() -> bool {
    HOST_MAP_SHARED.get().is_some()
}

static HOST_MSYNC: std::sync::OnceLock<fn(usize, usize, u32) -> bool> = std::sync::OnceLock::new();

/// Install the host's `vm_map_msync` of its own mappings:
/// `f(host_address, len, vm_sync_flags)`, true when it was made. The host
/// whose file mappings these are is the one that writes their pages back.
pub fn set_host_msync(f: fn(usize, usize, u32) -> bool) {
    let _ = HOST_MSYNC.set(f);
}

/// Install the host's private file mapping over guest pages:
/// `f(host_address, len, fd, offset)`, true when it mapped them.
pub fn set_host_map_file(f: fn(usize, usize, i32, u64) -> bool) {
    let _ = HOST_MAP_FILE.set(f);
}

/// Install the host's page advice: `f(host_address, len, advice)`, true
/// when it was taken. Once per process; later calls are ignored.
pub fn set_host_vm(f: fn(usize, usize, HostAdvice) -> bool) {
    let _ = HOST_VM.set(f);
}

/// Zero `b`, writing only the 4 KiB stretches that are not zero already
/// (counted from the start of `b`). Reading a page the host never touched
/// costs nothing; writing one, even a zero, commits it -- in the browser a
/// page of the tab's resident memory that holds nothing. See
/// [`GuestMem::zero_dirty`].
pub fn zero_dirty_bytes(b: &mut [u8]) {
    for page in b.chunks_mut(4096) {
        if !page_is_zero(page) {
            page.fill(0);
        }
    }
}

/// Whether every byte of `b` is zero. The scan is the whole cost of
/// [`GuestMem::zero_dirty`] for the common clean page, and a 64-bit build
/// for wasm has no SIMD: a byte-wise fold is one load per byte, this is one
/// per eight (an unaligned 64-bit load), four running at once, with an early
/// out every 256 bytes.
fn page_is_zero(b: &[u8]) -> bool {
    let w = |c: &[u8]| u64::from_ne_bytes(c.try_into().unwrap());
    let mut blocks = b.chunks_exact(256);
    let clean = (&mut blocks).all(|c| {
        let (mut a, mut x, mut y, mut z) = (0u64, 0u64, 0u64, 0u64);
        for q in c.chunks_exact(32) {
            a |= w(&q[0..8]);
            x |= w(&q[8..16]);
            y |= w(&q[16..24]);
            z |= w(&q[24..32]);
        }
        a | x | y | z == 0
    });
    clean && blocks.remainder().iter().all(|&v| v == 0)
}

/// Bumped (after the push, under the kernel lock) whenever code is mapped or
/// retired (`Kernel::new_code`, `Kernel::retired_code`): a host checks this
/// before taking the kernel lock to drain them, on every syscall.
pub static CODE_EVENTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn note_code_change() {
    CODE_EVENTS.fetch_add(1, std::sync::atomic::Ordering::Release);
}

/// Why a range of code was retired, for the host's retire-storm diagnostic
/// (a page whose translations are thrown away again and again). Diagnostic
/// only: nothing reads it to decide what to retire.
#[derive(Clone, Copy, Debug)]
pub struct RetireWhy {
    pub start: u64,
    pub end: u64,
    /// The call that retired it: `munmap`, `mprotect`, `mmap-fixed`, `nt-*`.
    pub why: &'static str,
    /// The new protection, for `mprotect`.
    pub prot: u32,
    /// The guest pc of the syscall, 0 when unknown.
    pub pc: u64,
}

static RETIRE_WHY: std::sync::Mutex<Vec<RetireWhy>> = std::sync::Mutex::new(Vec::new());
static RETIRE_WHY_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Keep [`RetireWhy`]s for the host to take (its JIT diagnostics switch);
/// off, [`note_retire_why`] does nothing.
pub fn set_retire_why(on: bool) {
    RETIRE_WHY_ON.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Note why `[start, end)` is retired (beside its `retired_code` push). Kept
/// to the last 1024 not yet taken, so a host that never takes them (native)
/// holds a fixed few KiB.
pub fn note_retire_why(w: RetireWhy) {
    if !RETIRE_WHY_ON.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let mut v = RETIRE_WHY.lock().unwrap_or_else(|e| e.into_inner());
    if v.len() >= 1024 {
        v.remove(0);
    }
    v.push(w);
}

/// The reasons noted since the last call.
pub fn take_retire_why() -> Vec<RetireWhy> {
    std::mem::take(&mut *RETIRE_WHY.lock().unwrap_or_else(|e| e.into_inner()))
}

/// The process is i386 (a 32-bit guest on x86): its GPRs live in 64-bit
/// context slots whose high halves must stay zero, as a 32-bit write leaves
/// them on hardware, so that compiled code may keep and store only the low
/// 32 bits. Every host write of a GPR goes through [`gpr`].
static COMPAT32: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_compat32(on: bool) {
    COMPAT32.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn compat32() -> bool {
    COMPAT32.load(std::sync::atomic::Ordering::Relaxed)
}

/// A GPR value as the host writes it into the context: zero-extended from 32
/// bits for an i386 process (a negative errno included), as it is.
#[inline]
pub fn gpr(v: u64) -> u64 {
    if compat32() {
        v & 0xffff_ffff
    } else {
        v
    }
}

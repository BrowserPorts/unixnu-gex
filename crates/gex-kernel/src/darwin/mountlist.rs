//! The mount list as the system's in the page.
//!
//! XNU keeps one `mountlist` for the system, under `mount_list_lock`, and
//! each mount's state under its own lock: a mount one process makes, every
//! process finds, and an update one makes, every process sees. In the page
//! each process is an instance of this crate of its own ([`super::share`]),
//! so the list ([`super::kern`]'s) is the global kernel's, which it keeps
//! as each process gave it back: a call that changes the list or a mount's
//! state takes it whole for as long as it changes it ([`hold`]), and gives
//! it back with what it changed; every Darwin call first takes up what
//! other processes gave back since ([`follow`]), the mounts they made
//! appended to this process's copy in the list's order (each with its
//! files, as `mount_common` gave them to the process that made it) and
//! every mount's state the system's. A change made outside a hold is a
//! broken kernel, and panics ([`assert_held`]).
//!
//! Natively (and in the global kernel itself) the list is this kernel's
//! own, and none of this does anything.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use super::ipc::wire::{Bad, Get, Put};
use super::kern::{From, Fs, Mount, MountState};
use super::share::{self, remote, Taking, Whole};

/// The thread of this process holding the system's list. A process's
/// threads make their kernel calls at once (only the calls that replace or
/// copy the process take its exec lock), so a hold is the process's
/// `mount_list_lock`: another thread's waits for it.
static HOLDER: Mutex<()> = Mutex::new(());

thread_local! {
    /// How deep this thread's calls are in holds of the system's list.
    static DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// The version of the system's list this process last took up.
static SEEN: AtomicU64 = AtomicU64::new(0);

/// Whether a change to the list or a mount's state may be made here: this
/// thread holds the system's list, or the list is this kernel's own.
pub(crate) fn held() -> bool {
    remote().is_none() || DEPTH.with(|d| d.get()) > 0
}

/// A change to the list or a mount's state is about to be made: where the
/// list is the system's, only inside a hold.
pub(crate) fn assert_held(what: &str) {
    if !held() {
        panic!("gex: {what} outside a hold of the system's mount list: in the page a process's change to it must be the system's (mountlist::hold)");
    }
}

/// A hold of the system's list: the outermost of a thread's has the
/// process's lock of it, and gives the list back when it goes.
pub(crate) struct Hold(Option<Outer>);

/// The outermost hold's: the process's lock of the list.
struct Outer(#[allow(dead_code)] MutexGuard<'static, ()>);

impl Drop for Hold {
    fn drop(&mut self) {
        let Some(outer) = self.0.take() else {
            if remote().is_some() {
                DEPTH.with(|d| d.set(d.get() - 1));
            }
            return;
        };
        // Still held while it is encoded and given back: a nested hold
        // there is this one's.
        share::give_whole(Whole::Mounts, &encode());
        DEPTH.with(|d| d.set(0));
        drop(outer);
    }
}

/// Take the system's list for a change (this thread's calls in it until
/// the hold goes, the process's other threads' waiting), what other
/// processes changed taken up first; one made from the boot when no
/// process has given it yet. Nothing natively.
pub(crate) fn hold() -> Hold {
    if remote().is_none() {
        return Hold(None);
    }
    if DEPTH.with(|d| d.get()) > 0 {
        DEPTH.with(|d| d.set(d.get() + 1));
        return Hold(None);
    }
    let outer = Outer(HOLDER.lock().unwrap_or_else(|e| e.into_inner()));
    // The thread's from here: what taking it up calls (the boot's mounts,
    // their files) nests in it.
    DEPTH.with(|d| d.set(1));
    let b = share::take_whole(Whole::Mounts, "kernel call").expect("the system's mount list in the page");
    if b.is_empty() {
        super::kern::fill_boot_mounts();
    } else if let Err(e) = apply(&b) {
        panic!("gex: the global kernel's mount list is not one this process can take up ({e})");
    }
    Hold(Some(outer))
}

/// Take up what other processes changed of the system's list since this
/// process last did: before each of its Darwin calls. Nothing natively, nor
/// inside a hold (any thread's of this process), nor before any process
/// gave the list.
pub(crate) fn follow() {
    let Some(r) = remote() else { return };
    if DEPTH.with(|d| d.get()) > 0 {
        return;
    }
    // Another thread holding the list has taken it up, and is changing it.
    let _lock = match HOLDER.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    let seen = SEEN.load(Ordering::Acquire);
    let b = share::call_read(r, share::op::MOUNTS_PEEK, &seen.to_le_bytes());
    let Some((v, rest)) = b.split_first_chunk::<8>() else { panic!("gex: the global kernel answered the mount list's peek with {} bytes", b.len()) };
    let version = u64::from_le_bytes(*v);
    if version == seen {
        return;
    }
    if !rest.is_empty() {
        // Taking it up reads the list (every_mount): this process's copy,
        // the process's lock of it had.
        DEPTH.with(|d| d.set(1));
        let r = apply(rest);
        DEPTH.with(|d| d.set(0));
        if let Err(e) = r {
            panic!("gex: the global kernel's mount list is not one this process can take up ({e})");
        }
    }
    SEEN.store(version, Ordering::Release);
}

/// A peek's version asking for the count alone ([`system_count`]).
const COUNT_ONLY: u64 = u64::MAX;

/// How many mounts the system's list has, read without taking it up (a
/// file opened in a process with none of the list yet, of the Linux
/// personality or before its Darwin boot); none before any process gave it.
pub(crate) fn system_count() -> Option<usize> {
    let r = remote()?;
    let b = share::call_read(r, share::op::MOUNTS_PEEK, &COUNT_ONLY.to_le_bytes());
    let (Some(v), Some(n)) = (b.first_chunk::<8>(), b.get(8..16)) else { panic!("gex: the global kernel answered the mount list's count with {} bytes", b.len()) };
    let n = u64::from_le_bytes(n.try_into().expect("8 bytes"));
    (u64::from_le_bytes(*v) != 0).then_some(n as usize)
}

/// The list as this process holds it: the list's generation, the last
/// fsid minor `vfs_getnewfsid` gave (`mntid_gen`), whether a
/// writing mount made the container read-write, how many of the mounts are
/// the boot's, each mount and its state, then the grafts on the mounts'
/// volumes (APFS's, which `apfs_graft` keeps on its host volume) and each
/// host volume's graft counters.
fn encode() -> Vec<u8> {
    let l = super::kern::every_mount_here();
    let mut p = Put(Vec::new());
    p.u64(super::kern::mount_generation());
    p.u32(u32::from(super::kern::mntid_gen()));
    p.bool(super::apfsmount::container_writable());
    p.len(super::kern::boot_mount_count());
    p.len(l.len());
    for m in l {
        put_mount(&mut p, m, &m.state_copy());
    }
    let grafts = super::graftfs::grafts();
    p.len(grafts.len());
    for g in &grafts {
        put_graft(&mut p, g);
    }
    let counters = super::graftfs::all_counters();
    p.len(counters.len());
    for (volume, devc, handed) in counters {
        p.u32(volume);
        p.u8(devc);
        p.u64(handed);
    }
    p.0
}

/// A graft as another process remakes it ([`remake_graft`]): the host
/// volume and its device, the image file and the graft directory, its
/// flags, then its range of the host's object identifiers, its directory's
/// parent, its device and its seal.
fn put_graft(p: &mut Put, g: &super::graftfs::Graft) {
    p.u32(g.host_volume);
    p.u32(g.host_devt);
    p.bytes(g.file_path.as_bytes());
    p.u64(g.file_ino);
    p.bytes(g.dir_path.as_bytes());
    p.u64(g.dir_ino);
    p.u64(g.flags);
    p.u64(g.fs.base);
    p.u64(g.fs.len);
    p.u64(g.fs.dir_parent_ino);
    p.u32(g.fs.devt);
    match &g.fs.seal {
        None => p.bool(false),
        Some(s) => {
            p.bool(true);
            p.bytes(s);
        }
    }
}

/// The list's head as [`encode`] puts it.
struct Head {
    generation: u64,
    mntid_gen: u32,
    container_rw: bool,
    boot: usize,
    mounts: usize,
}

fn head(g: &mut Get) -> Result<Head, Bad> {
    Ok(Head { generation: g.u64()?, mntid_gen: g.u32()?, container_rw: g.bool()?, boot: g.len()?, mounts: g.len()? })
}

/// A graft's record as [`put_graft`] put it.
struct GotGraft {
    host_volume: u32,
    host_devt: u32,
    file_path: String,
    file_ino: u64,
    dir_path: String,
    dir_ino: u64,
    flags: u64,
    base: u64,
    len: u64,
    dir_parent_ino: u64,
    devt: u32,
    seal: Option<Vec<u8>>,
}

fn get_graft(g: &mut Get) -> Result<GotGraft, Bad> {
    let text = |b: Vec<u8>| String::from_utf8(b).map_err(|_| Bad(0, "a graft's path in UTF-8"));
    Ok(GotGraft {
        host_volume: g.u32()?,
        host_devt: g.u32()?,
        file_path: text(g.bytes()?)?,
        file_ino: g.u64()?,
        dir_path: text(g.bytes()?)?,
        dir_ino: g.u64()?,
        flags: g.u64()?,
        base: g.u64()?,
        len: g.u64()?,
        dir_parent_ino: g.u64()?,
        devt: g.u32()?,
        seal: if g.bool()? { Some(g.bytes()?) } else { None },
    })
}

/// A graft another process of the page made, made again here as
/// `apfs_graft` made it there: its image, a file of a volume served from
/// the disk0 image ([`super::kern::is_disk0_served`], which `apfs_graft`
/// asked of it), opened as the kernel's container holds it, and its
/// container's volume at fs index 0 mounted; its range, device and seal as
/// they were made (its root hash authenticated then).
fn remake_graft(r: GotGraft) -> Result<super::graftfs::Graft, String> {
    use super::graftfs::{GraftFs, GraftMount, ImageMedium};
    use crate::vfs::FileSystem;
    let host = super::kern::every_mount_here()
        .into_iter()
        .filter(|m| m.from == From::Volume(r.host_volume) && super::kern::is_disk0_served(m))
        .filter(|m| r.file_path.strip_prefix(m.on.trim_end_matches('/')).is_some_and(|rest| rest.starts_with('/')))
        .max_by_key(|m| m.on.len())
        .ok_or_else(|| {
            let here: Vec<String> = super::kern::every_mount_here().iter().map(|m| format!("{} ({:?})", m.on, m.from)).collect();
            let image = if super::disknode::installed() { "" } else { " (no disk0 image is installed in this process)" };
            format!("the graft on {}: no mount of its host volume {} served from the disk0 image{image} holds its image {}; this process's mounts: {}", r.dir_path, r.host_volume, r.file_path, here.join(", "))
        })?;
    let v = super::storage::volume(r.host_volume).ok_or_else(|| format!("the graft on {}: no volume {}", r.dir_path, r.host_volume))?;
    let vol = super::disknode::volume(r.host_volume).map_err(|e| format!("the graft on {}: its host volume: {e}", r.dir_path))?;
    let live = GraftMount(std::sync::Arc::new(GraftFs::live(vol, v.name, r.host_volume, host.fsid as u32)));
    let rel = r.file_path[host.on.trim_end_matches('/').len() + 1..].to_string();
    let handle = live.open(&rel, 0, 0).map_err(|e| format!("the graft on {}: its image {}: {e:?}", r.dir_path, r.file_path))?;
    let size = handle.metadata().map_err(|e| format!("the graft on {}: its image {}: {e:?}", r.dir_path, r.file_path))?.size;
    let image = match super::graftfs::mount_image(std::sync::Arc::new(ImageMedium::Handle { handle, size })) {
        Ok(Ok(v)) => v,
        Ok(Err(errno)) => return Err(format!("the graft on {}: its image {} has no volume at fs index 0 ({errno})", r.dir_path, r.file_path)),
        Err(e) => return Err(format!("the graft on {}: its image {}: {e}", r.dir_path, r.file_path)),
    };
    let fs = std::sync::Arc::new(GraftFs { vol: image, base: r.base, len: r.len, dir_ino: r.dir_ino, dir_parent_ino: r.dir_parent_ino, devt: r.devt, seal: r.seal, live: None });
    crate::vfs::add_system_mount(&r.dir_path, std::sync::Arc::new(GraftMount(std::sync::Arc::clone(&fs))));
    Ok(super::graftfs::Graft { host_volume: r.host_volume, host_devt: r.host_devt, file_path: r.file_path, file_ino: r.file_ino, dir_path: r.dir_path, dir_ino: r.dir_ino, flags: r.flags, fs })
}

fn put_mount(p: &mut Put, m: &Mount, s: &MountState) {
    p.bytes(m.on.as_bytes());
    match m.from {
        From::Devfs => {
            p.u8(0);
            p.u32(0);
        }
        From::Snapshot(i) => {
            p.u8(1);
            p.u32(i);
        }
        From::Volume(i) => {
            p.u8(2);
            p.u32(i);
        }
        From::Bind { from, lower } => {
            p.u8(3);
            p.bytes(from.as_bytes());
            p.bytes(lower.as_bytes());
        }
    }
    p.u64(m.fsid);
    match m.fs {
        Fs::Apfs => p.u8(0),
        Fs::Devfs => p.u8(1),
        Fs::Bindfs { bsize, iosize } => {
            p.u8(2);
            p.u32(bsize);
            p.u32(iosize);
        }
    }
    p.u8(match m.vol {
        None => 0,
        Some(super::volattrs::Vol::System) => 1,
    });
    p.u32(m.owner);
    p.u32(s.flags);
    p.u32(s.lflag);
    match &s.from_name {
        None => p.bool(false),
        Some(n) => {
            p.bool(true);
            p.bytes(n.as_bytes());
        }
    }
    p.u8(match s.apfs_ro {
        None => 0,
        Some(false) => 1,
        Some(true) => 2,
    });
    match s.stat {
        None => p.bool(false),
        Some(c) => {
            p.bool(true);
            for v in c {
                p.u64(v);
            }
        }
    }
    p.u32(s.kern_flag);
}

/// A mount's record and state as [`put_mount`] put them.
struct Got {
    on: String,
    from: From,
    fsid: u64,
    fs: Fs,
    vol: Option<super::volattrs::Vol>,
    owner: u32,
    state: MountState,
}

fn get_mount(g: &mut Get) -> Result<Got, Bad> {
    let text = |b: Vec<u8>| String::from_utf8(b).map_err(|_| Bad(0, "a mount's text in UTF-8"));
    let on = text(g.bytes()?)?;
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let from = match g.u8()? {
        0 => {
            g.u32()?;
            From::Devfs
        }
        1 => From::Snapshot(g.u32()?),
        2 => From::Volume(g.u32()?),
        3 => From::Bind { from: leak(text(g.bytes()?)?), lower: leak(text(g.bytes()?)?) },
        _ => return Err(Bad(0, "the source of a mount")),
    };
    let fsid = g.u64()?;
    let fs = match g.u8()? {
        0 => Fs::Apfs,
        1 => Fs::Devfs,
        2 => Fs::Bindfs { bsize: g.u32()?, iosize: g.u32()? },
        _ => return Err(Bad(0, "a mount's filesystem")),
    };
    let vol = match g.u8()? {
        0 => None,
        1 => Some(super::volattrs::Vol::System),
        _ => return Err(Bad(0, "a mount's sealed volume")),
    };
    let owner = g.u32()?;
    let flags = g.u32()?;
    let lflag = g.u32()?;
    let from_name = if g.bool()? { Some(text(g.bytes()?)?) } else { None };
    let apfs_ro = match g.u8()? {
        0 => None,
        1 => Some(false),
        2 => Some(true),
        _ => return Err(Bad(0, "a mount's APFS read-only state")),
    };
    let stat = if g.bool()? { Some([g.u64()?, g.u64()?, g.u64()?, g.u64()?, g.u64()?]) } else { None };
    let kern_flag = g.u32()?;
    Ok(Got { on, from, fsid, fs, vol, owner, state: MountState { flags, lflag, from_name, apfs_ro, stat, kern_flag } })
}

/// Take up the system's list `b` ([`encode`]'s): each mount this process
/// has gets the system's state (the same mount, in the same place: the
/// list only grows), and each it has not is appended, a mount made at run
/// time with its files given to this process's file system.
fn apply(b: &[u8]) -> Result<(), String> {
    let g = &mut Get::new(b);
    let Head { generation, mntid_gen, container_rw, boot, mounts: n } = head(g).map_err(|e| format!("its head: {e:?}"))?;
    let mut got = Vec::with_capacity(n);
    for i in 0..n {
        got.push(get_mount(g).map_err(|e| format!("its mount {i}: {e:?}"))?);
    }
    let n = g.len().map_err(|e| format!("its count of grafts: {e:?}"))?;
    let mut grafts = Vec::with_capacity(n);
    for i in 0..n {
        grafts.push(get_graft(g).map_err(|e| format!("its graft {i}: {e:?}"))?);
    }
    let n = g.len().map_err(|e| format!("its count of graft counters: {e:?}"))?;
    let mut counters = Vec::with_capacity(n);
    for i in 0..n {
        counters.push((|| Ok::<_, Bad>((g.u32()?, g.u8()?, g.u64()?)))().map_err(|e| format!("its graft counter {i}: {e:?}"))?);
    }
    if !g.done() {
        return Err("bytes past its last graft counter".into());
    }
    let (added, gone) = super::kern::take_up_mounts(boot, got.into_iter().map(|m| (m.on, m.from, m.fsid, m.fs, m.vol, m.owner, m.state)).collect())?;
    super::kern::set_mount_generation(generation);
    super::kern::set_mntid_gen(u16::try_from(mntid_gen).map_err(|_| format!("its mntid_gen {mntid_gen}, past a u_short"))?);
    if container_rw {
        super::apfsmount::container_made_writable();
    }
    // An unmount another process made: the mount's files gone from this
    // process's file system, its mount point the directory it covered.
    for mnt in gone {
        crate::vfs::add_system_unmount(mnt.on);
    }
    // (one another process mounted and unmounted since has none)
    for mnt in added.into_iter().filter(|m| m.state().lflag & super::kern::MNT_LDEAD == 0) {
        give_files(mnt);
    }
    // The grafts this process has are the list's first, in its order (an
    // ungraft is not modelled: the list only grows); those past them are
    // made again here, after the mounts they are on.
    let have = super::graftfs::grafts();
    if grafts.len() < have.len() {
        return Err(format!("{} grafts for this process's {}: the list only grows", grafts.len(), have.len()));
    }
    let mut made = Vec::new();
    for (i, r) in grafts.into_iter().enumerate() {
        match have.get(i) {
            Some(h) if h.dir_path == r.dir_path && h.file_path == r.file_path => {}
            Some(h) => return Err(format!("its graft {i} of {} on {} for this process's of {} on {}", r.file_path, r.dir_path, h.file_path, h.dir_path)),
            None => made.push(remake_graft(r)?),
        }
    }
    super::graftfs::take_up(made, counters);
    Ok(())
}

/// The files of mount `mnt`, made by another process of the page (at run
/// time, or a booted system's Preboot mount, whose files that process's
/// boot gave it: [`super::super::syscalls::Kernel::darwin_boot_grafts`]),
/// given to this process's file system as they were given to that
/// process's: a volume served from the disk0 image, as the kernel's
/// container holds it ([`super::graftfs::GraftFs::live`]); no other
/// volume's files are modelled ([`super::kern::unmodelled_files`] reports a
/// path below one).
fn give_files(mnt: &'static Mount) {
    // A bindfs mount's are the directory's it binds, which this process's
    // file system binds at its next call ([`super::kern::bind_to_give`]).
    if let From::Bind { lower, .. } = mnt.from {
        super::kern::bind_to_give(mnt.on, lower);
        return;
    }
    // Without a disk0 image no volume's files are served (the process that
    // mounted it was given none either: a path below it is reported).
    let From::Volume(i) = mnt.from else { return };
    if !super::kern::is_disk0_served(mnt) {
        return;
    }
    let Some(v) = super::storage::volume(i) else { return };
    match super::disknode::volume(i) {
        Ok(vol) => {
            let fs = std::sync::Arc::new(super::graftfs::GraftMount(std::sync::Arc::new(super::graftfs::GraftFs::live(vol, v.name, i, mnt.fsid as u32))));
            crate::vfs::add_system_mount(mnt.on, fs);
        }
        Err(why) => super::note_unimplemented(format!("the {} volume's files on {}, which another process of the page mounted, from the disk0 image: {why}", v.name, mnt.on)),
    }
}

/// The system's list, as the global kernel keeps it: the bytes its last
/// holder gave back (none before the first), who holds it, and how many
/// times it has been given back.
struct System {
    bytes: Vec<u8>,
    taken: Option<(i32, String)>,
    version: u64,
}

static SYSTEM: Mutex<System> = Mutex::new(System { bytes: Vec::new(), taken: None, version: 0 });

fn system() -> std::sync::MutexGuard<'static, System> {
    SYSTEM.lock().unwrap_or_else(|e| e.into_inner())
}

/// A process of the page takes the system's list (the global kernel's), in
/// its kernel call `call`, with `room` bytes for it.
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

/// Its holder gives it back: the list as it left it. `EINVAL` from a
/// process that does not hold it.
pub(crate) fn system_put(pid: i32, b: &[u8]) -> Result<(), i64> {
    let mut s = system();
    if !s.taken.as_ref().is_some_and(|(p, _)| *p == pid) {
        return Err(22);
    }
    s.bytes = b.to_vec();
    s.taken = None;
    s.version += 1;
    Ok(())
}

/// Process `pid` of the page has exited: the list, if it held it, as it
/// was last given back, the loss recorded. Whether it held it.
pub(crate) fn system_exited(pid: i32) -> bool {
    let mut s = system();
    if !s.taken.as_ref().is_some_and(|(p, _)| *p == pid) {
        return false;
    }
    let (_, call) = s.taken.take().expect("held");
    drop(s);
    share::note_lost(pid, &share::lost_in_call(pid, "the mount list", &call));
    true
}

/// A peek at the system's list (`MOUNTS_PEEK`): the request the version the
/// asker last took up; the answer the list's version, then, when that is
/// another, the list as last given back. Its length, or the length it
/// needs when `out` is shorter.
pub(crate) fn serve_peek(req: &[u8], out: &mut [u8]) -> i64 {
    let Some(seen) = req.first_chunk::<8>().map(|b| u64::from_le_bytes(*b)) else { return -22 };
    let s = system();
    // [`COUNT_ONLY`]: the version and how many mounts the list has (none
    // before the first give-back).
    if seen == COUNT_ONLY {
        if out.len() < 16 {
            return 16;
        }
        let n = if s.bytes.is_empty() {
            0
        } else {
            match head(&mut Get::new(&s.bytes)) {
                Ok(h) => h.mounts as u64,
                Err(_) => return -22,
            }
        };
        out[..8].copy_from_slice(&s.version.to_le_bytes());
        out[8..16].copy_from_slice(&n.to_le_bytes());
        return 16;
    }
    let n = 8 + if s.version == seen { 0 } else { s.bytes.len() };
    if n > out.len() {
        return n as i64;
    }
    out[..8].copy_from_slice(&s.version.to_le_bytes());
    if s.version != seen {
        out[8..n].copy_from_slice(&s.bytes);
    }
    n as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mount_and_its_state_go_through_the_bytes() {
        let m = Mount::new("/private/xarts", From::Volume(2), 0x0100_0007, 0x1018, Fs::Apfs, None, 0, Some(false));
        let s = MountState { flags: 0x1018, lflag: 0x80, from_name: Some("/dev/disk1s3".into()), apfs_ro: Some(false), stat: Some([1, 2, 3, 4, 5]), kern_flag: 0x40 };
        let mut p = Put(Vec::new());
        put_mount(&mut p, &m, &s);
        let g = &mut Get::new(&p.0);
        let got = get_mount(g).unwrap();
        assert!(g.done());
        assert_eq!((got.on.as_str(), got.from, got.fsid, got.fs, got.vol, got.owner), ("/private/xarts", From::Volume(2), 0x0100_0007, Fs::Apfs, None, 0));
        assert_eq!(got.state, s);
    }

    /// A bindfs mount: the path it was given and the directory it binds,
    /// and the sizes it took from the lower mount.
    #[test]
    fn a_bindfs_mount_goes_through_the_bytes() {
        let from = From::Bind { from: "../update", lower: "/usr/standalone/update" };
        let fs = Fs::Bindfs { bsize: 4096, iosize: 1_048_576 };
        let m = Mount::new("/usr/standalone/firmware", from, 0x2f00_0002, 0x0410_1009, fs, None, 501, None);
        let s = MountState { flags: 0x0410_1009, lflag: 0, from_name: None, apfs_ro: None, stat: Some([9, 8, 7, 6, 5]), kern_flag: 0 };
        let mut p = Put(Vec::new());
        put_mount(&mut p, &m, &s);
        let g = &mut Get::new(&p.0);
        let got = get_mount(g).unwrap();
        assert!(g.done());
        assert_eq!((got.on.as_str(), got.from, got.fsid, got.fs, got.vol, got.owner), ("/usr/standalone/firmware", from, 0x2f00_0002, fs, None, 501));
        assert_eq!(got.state, s);
    }

    #[test]
    fn the_system_list_is_held_by_one_and_peeked_by_version() {
        let mut out = [0u8; 64];
        assert_eq!(serve_peek(&0u64.to_le_bytes(), &mut out), 8);
        assert!(matches!(system_take(5, "mount".into(), 1024), Taking::Got(b) if b.is_empty()));
        assert!(matches!(system_take(6, "mount".into(), 1024), Taking::Held));
        assert_eq!(system_put(6, b"x"), Err(22));
        assert_eq!(system_put(5, b"list"), Ok(()));
        assert_eq!(serve_peek(&0u64.to_le_bytes(), &mut out), 12);
        assert_eq!((&out[..8], &out[8..12]), (&1u64.to_le_bytes()[..], &b"list"[..]));
        assert_eq!(serve_peek(&1u64.to_le_bytes(), &mut out), 8);
        assert_eq!(serve_peek(&0u64.to_le_bytes(), &mut [0u8; 4]), 12);
        assert!(matches!(system_take(6, "mount".into(), 2), Taking::Long(4)));
        assert!(matches!(system_take(6, "mount".into(), 1024), Taking::Got(b) if b == b"list"));
        assert!(!system_exited(5));
        assert!(system_exited(6));
        assert!(matches!(system_take(5, "mount".into(), 1024), Taking::Got(_)));
        assert_eq!(system_put(5, b"list"), Ok(()));
        // The count alone, from the list's head: none of bytes that are not
        // a list.
        assert_eq!(serve_peek(&COUNT_ONLY.to_le_bytes(), &mut out), -22);
        assert!(matches!(system_take(5, "mount".into(), 1024), Taking::Got(_)));
        // (The head as encode puts it: the generation, mntid_gen, the
        // container's state, the boot's count, the mounts'.)
        let mut p = Put(Vec::new());
        p.u64(4);
        p.u32(1);
        p.bool(false);
        p.len(3);
        p.len(5);
        // (A count no larger than the bytes after it: a list's mounts.)
        p.0.extend_from_slice(&[0; 5]);
        assert_eq!(system_put(5, &p.0), Ok(()));
        assert_eq!(serve_peek(&COUNT_ONLY.to_le_bytes(), &mut [0u8; 8]), 16);
        assert_eq!(serve_peek(&COUNT_ONLY.to_le_bytes(), &mut out), 16);
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 5);
    }
}

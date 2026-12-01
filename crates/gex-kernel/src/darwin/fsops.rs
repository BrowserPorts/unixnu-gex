//! The filesystem calls that change names, modes and times, by the rules
//! of XNU's `bsd/vfs/vfs_syscalls.c`, and `getdirentries64`.
//!
//! A file's owner, group, mode and flags are [`super::vattr`]'s; the
//! `chmod`, `chown` and `chflags` families change them as `vnode_authattr`,
//! `vnode_authorize` and `vnode_setattr` let them, and record what they
//! set. The host's file keeps the mode it was made with.

use super::bsd::dirfd;
use super::sysno as sys;
use crate::errno::Errno;
use crate::syscalls::{nr, Kernel};
use crate::GuestMem;

/// Darwin's `AT_*` (`bsd/sys/fcntl.h`).
const AT_SYMLINK_NOFOLLOW: u64 = 0x20;
const AT_SYMLINK_FOLLOW: u64 = 0x40;
const AT_SYMLINK_NOFOLLOW_ANY: u64 = 0x800;
/// Linux's.
const L_AT_SYMLINK_FOLLOW: u64 = 0x400;
const L_AT_REMOVEDIR: u64 = 0x200;

/// `renameatx_np`'s flags (`bsd/sys/stdio.h`).
const RENAME_SECLUDE: u64 = 0x1;
const RENAME_SWAP: u64 = 0x2;
const RENAME_EXCL: u64 = 0x4;
const RENAME_NOFOLLOW_ANY: u64 = 0x10;

/// `ACCESSPERMS`, `ALLPERMS`.
pub(super) const ACCESSPERMS: u64 = 0o777;
const ALLPERMS: u64 = 0o7777;

/// What a call that sets attributes names: a path from a directory
/// (Linux's numbering), its last link followed or not, or a descriptor.
pub(crate) enum SetTarget {
    Path { dirfd: i32, path: u64, follow: bool },
    Fd(i32),
}

/// The call that sets them, whose errors differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Call {
    Chmod,
    Chown,
    Chflags,
    Setattrlist,
    /// `setutimes`, setting the times to now or not.
    Utimes(bool),
}

impl Call {
    fn name(self) -> &'static str {
        match self {
            Call::Chmod => "chmod",
            Call::Chown => "chown",
            Call::Chflags => "chflags",
            Call::Setattrlist => "setattrlist",
            Call::Utimes(_) => "utimes",
        }
    }
}

/// A mode to set: its ALLPERMS.
fn mode_set(mode: u64) -> super::vattr::SetAttr {
    super::vattr::SetAttr { mode: Some((mode & ALLPERMS) as u32), ..Default::default() }
}

/// `GETDIRENTRIES64_EXTENDED_BUFSIZE`, `GETDIRENTRIES_MAXBUFSIZE`,
/// `GETDIRENTRIES64_EOF`.
const GETDIRENTRIES64_EXTENDED_BUFSIZE: u64 = 1024;
const GETDIRENTRIES_MAXBUFSIZE: u64 = 128 * 1024 * 1024;
const GETDIRENTRIES64_EOF: u32 = 1;

/// `DIRENT64_LEN(namlen)`: `struct direntry` is 1048 bytes with its
/// 1024-byte name, 8-aligned.
fn dirent64_len(namlen: usize) -> usize {
    (1048 + namlen - 1023 + 7) & !7
}

/// `DIRENT_LEN(namlen)`: the 4-aligned 32-bit `struct dirent` a filesystem
/// without extended readdir fills (264 bytes with its 256-byte name).
fn dirent_len(namlen: usize) -> usize {
    (264 + (namlen + 1) - 256 + 3) & !3
}

/// Whether `raw` is a vectored read (false) or write (true).
pub(crate) fn vectored(raw: u64) -> Option<bool> {
    match raw {
        sys::READV | sys::READV_NOCANCEL | sys::PREADV | sys::PREADV_NOCANCEL => Some(false),
        sys::WRITEV | sys::WRITEV_NOCANCEL | sys::PWRITEV | sys::PWRITEV_NOCANCEL => Some(true),
        _ => None,
    }
}

impl Kernel {
    /// `kdebug_typefilter(addr, size)`: the filter's page, read-only, its
    /// zeros saying no event passes (ktrace is off here, and the memory
    /// entry of the real thing would be shared with it).
    pub(crate) fn darwin_kdebug_typefilter(&mut self, m: &mut GuestMem<'_>, addr: u64, size: u64) -> Result<u64, Errno> {
        const TYPEFILTER_ALLOC_SIZE: u64 = 16384;
        if addr == 0 || size == 0 {
            return Err(Errno::EINVAL);
        }
        let at = self.darwin_vm_allocate_anywhere(m, TYPEFILTER_ALLOC_SIZE).map_err(|_| Errno::ENOMEM)?;
        self.vm_protect(m, at, TYPEFILTER_ALLOC_SIZE, false, super::mach::prot::READ);
        self.dtask.vm.update(at, at + TYPEFILTER_ALLOC_SIZE, |a| a.inherit = super::vm::inherit::SHARE);
        m.write_u64(addr, at)?;
        Ok(0)
    }

    /// `readv_uio`'s and `writev_uio`'s count and copyin of the vector.
    pub(crate) fn darwin_uio_copyin(&self, m: &GuestMem<'_>, iov: u64, cnt: i32) -> Result<Vec<(u64, u64)>, Errno> {
        const UIO_MAXIOV: i32 = 1024;
        if cnt <= 0 || cnt > UIO_MAXIOV {
            return Err(Errno::EINVAL);
        }
        let mut v = Vec::with_capacity(cnt as usize);
        for i in 0..u64::from(cnt as u32) {
            v.push((m.read_u64(iov + 16 * i)?, m.read_u64(iov + 16 * i + 8)?));
        }
        Ok(v)
    }

    /// A vectored call's way in: its vector, the descriptor and its access
    /// (`preparefileread`, `preparefilewrite`), then
    /// `uio_calculateresid_user`'s limit on its lengths.
    pub(crate) fn darwin_uio_check(&mut self, m: &GuestMem<'_>, write: bool, a: &[u64; 6]) -> Result<(), Errno> {
        let vecs = self.darwin_uio_copyin(m, a[1], a[2] as i32)?;
        let file = self.fds.get(a[0] as i32)?;
        if !(if write { file.writable } else { file.readable }) {
            return Err(Errno::EBADF);
        }
        let mut resid = 0u64;
        for (_, len) in vecs {
            if len > i64::MAX as u64 {
                return Err(Errno::EINVAL);
            }
            resid += len;
            if resid > i64::MAX as u64 {
                return Err(Errno::EINVAL);
            }
        }
        Ok(())
    }

    /// `sys_preadv` and `sys_pwritev`: `valid_for_random_access`, then each
    /// vector transferred at the offset the ones before it reached. Bytes
    /// already moved make an interrupted call a short one (`fp_readv`).
    pub(crate) fn darwin_prwv(&mut self, m: &mut GuestMem<'_>, write: bool, a: &[u64; 6]) -> Result<u64, Errno> {
        let fd = a[0] as i32;
        let file = self.fds.get(fd)?;
        if !(if write { file.writable } else { file.readable }) {
            return Err(Errno::EBADF);
        }
        let random_access = !matches!(file.handle.metadata().map(|md| md.file_type), Err(_) | Ok(crate::vfs::FileType::Socket | crate::vfs::FileType::Fifo))
            && std::sync::Arc::clone(&file.handle).as_kqueue().is_none()
            && std::sync::Arc::clone(&file.handle).as_posix_shm().is_none();
        if !random_access {
            return Err(Errno::ESPIPE);
        }
        if file.is_tty() {
            return Err(Errno::ENXIO);
        }
        let call = if write { nr::PWRITE64 } else { nr::PREAD64 };
        let mut total = 0u64;
        for (base, len) in self.darwin_uio_copyin(m, a[1], a[2] as i32)? {
            if len == 0 {
                continue;
            }
            match self.canonical(m, call, [a[0], base, len, a[3].wrapping_add(total), 0, 0]) {
                Ok(n) => {
                    total += n;
                    if n < len {
                        break;
                    }
                }
                Err(e) if total > 0 && matches!(e, Errno::EINTR | Errno::EAGAIN) => break,
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }

    /// `__pthread_chdir(path)`: this thread's own working directory
    /// (`uu_cdir`), which a failed call leaves unset.
    pub(crate) fn darwin_pthread_chdir(&mut self, m: &mut GuestMem<'_>, path: u64) -> Result<u64, Errno> {
        let me = self.ctx_addr;
        let had = self.thread_fs.of(me).is_some();
        if !had {
            self.thread_fs.set(me, Some(std::sync::Arc::new(self.proc_fs.copy())));
        }
        let r = self.canonical(m, nr::CHDIR, [path, 0, 0, 0, 0, 0]);
        if r.is_err() && !had {
            self.thread_fs.set(me, None);
        }
        r
    }

    /// `__pthread_fchdir(fd)`: this thread's directory set from a
    /// descriptor, or with -1 back to the process's, EBADF if it had none.
    pub(crate) fn darwin_pthread_fchdir(&mut self, m: &mut GuestMem<'_>, fd: i32) -> Result<u64, Errno> {
        let me = self.ctx_addr;
        let had = self.thread_fs.of(me).is_some();
        if fd == -1 {
            if !had {
                return Err(Errno::EBADF);
            }
            self.thread_fs.set(me, None);
            return Ok(0);
        }
        if !had {
            self.thread_fs.set(me, Some(std::sync::Arc::new(self.proc_fs.copy())));
        }
        let r = self.canonical(m, nr::FCHDIR, [fd as u64, 0, 0, 0, 0, 0]);
        if r.is_err() && !had {
            self.thread_fs.set(me, None);
        }
        r
    }

    /// `renameatx_np`'s RENAME_SWAP: neither final link followed, both
    /// names exchanged by the volume in one step.
    fn darwin_rename_swap(&mut self, m: &GuestMem<'_>, a: &[u64; 6], nofollow_any: bool) -> Result<u64, Errno> {
        if nofollow_any {
            self.darwin_no_link_on_the_way(m, a[0], a[1])?;
            self.darwin_no_link_on_the_way(m, a[2], a[3])?;
        }
        let from = self.path_io().at_path(m, dirfd(a[0]) as i32, a[1])?;
        let to = self.path_io().at_path(m, dirfd(a[2]) as i32, a[3])?;
        self.vfs.metadata_nofollow(&from)?;
        self.vfs.metadata_nofollow(&to)?;
        match self.vfs.swap_names(&from, &to) {
            Ok(()) => Ok(0),
            Err(Errno::EOPNOTSUPP) => {
                self.darwin_unimplemented("RENAME_SWAP on a filesystem with no exchange of names".into());
                Err(Errno::EOPNOTSUPP)
            }
            Err(e) => Err(e),
        }
    }

    /// `mount(type, dir, flags, data)` (`__mac_mount` with no label): the
    /// type's name copied in (MFSNAMELEN with its NUL), the directory
    /// looked up (FOLLOW; `MNT_NOFOLLOW` NAMEI_NOFOLLOW_ANY), `MNT_UNION`
    /// EPERM (no CONFIG_UNION_MOUNTS on a release kernel), and the root
    /// volume's root an update, which SECURE_KERNEL allows only read-only
    /// (EPERM); then `mount_common`. CONFIG_IMGSRC_ACCESS is not in a
    /// release kernel: `MNT_IMGSRC_BY_INDEX` is a flag like the others.
    pub(crate) fn darwin_mount(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        // The mount list every process reads: in the page the system's,
        // held for the call.
        let _system = super::mountlist::hold();
        self.darwin_mount_inner(m, a)
    }

    fn darwin_mount_inner(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        const MFSNAMELEN: usize = 15;
        const MNT_RDONLY: u64 = 0x1;
        const MNT_UNION: u64 = 0x20;
        const MNT_ROOTFS: u32 = 0x4000;
        const MNT_UPDATE: u64 = 0x1_0000;
        const MNT_NOFOLLOW: u64 = 0x800_0000;
        let mut flags = a[2] as u32 as u64;
        let mut tb = [0u8; MFSNAMELEN];
        let n = m.read_cstr_into(a[0], &mut tb)?.ok_or(Errno::ENAMETOOLONG)?;
        let fstype = String::from_utf8_lossy(&tb[..n]).into_owned();
        let cwd = super::bsd::AT_FDCWD as u64;
        let nofollow_any = flags & MNT_NOFOLLOW != 0;
        self.darwin_sb_namei(m, cwd, a[1], true, nofollow_any)?;
        if nofollow_any {
            self.darwin_no_link_on_the_way(m, cwd, a[1])?;
        }
        let abs = self.path_io().at_path(m, dirfd(cwd) as i32, a[1])?;
        self.vfs.metadata(&abs)?;
        let at = self.vfs.canonical(&abs);
        if flags & MNT_UNION != 0 {
            return Err(Errno::EPERM);
        }
        // The vnode found: a mount's root (VROOT) when the path is where
        // the topmost mount there is mounted.
        let top = super::kern::mount_of(&at);
        let vroot = (top.on == at).then_some(top);
        if vroot.is_some_and(|r| r.flags() & MNT_ROOTFS != 0) {
            flags |= MNT_UPDATE;
            if flags & MNT_RDONLY == 0 {
                return Err(Errno::EPERM);
            }
        }
        if flags & MNT_UPDATE != 0 {
            // mount_common: an update names a mount's root (EINVAL).
            let Some(mnt) = vroot else { return Err(Errno::EINVAL) };
            return self.darwin_mount_update(m, mnt, a[3], flags);
        }
        self.darwin_mount_common(m, &fstype, &at, a[3], flags)
    }

    /// `mount_common`'s update of mount `mnt` (`MNT_UPDATE`, `vp` its root)
    /// with flags `flags` and the filesystem's arguments at `data`:
    /// - a mount or unmount of it under way: EBUSY; then it is the
    ///   update's (`MNT_LMOUNT`) until the end;
    /// - `MNT_RELOAD` of a writable mount: ENOTSUP; turning off
    ///   `MNT_CPROTECT`: EINVAL; `MNT_REMOVABLE` kept; no mount here backs
    ///   the root (`MNTK_BACKS_ROOT`, a disk image's);
    /// - someone other than the mount's owner must be root (EPERM);
    /// - `mac_mount_check_remount`: Sandbox's hook (slot 88,
    ///   0xfffffff0069f6ed0) asks file-mount-update of the covered vnode
    ///   (`vfs_vnodecovered`; the root vnode for the root,
    ///   `vfs_rootvnode`), with the mount for its filters (`args[0x130]`,
    ///   `args[0x190]` bit 5: the filesystem's name is the mount's); AMFI
    ///   has none;
    /// - not root: `MNT_NOSUID | MNT_NODEV`, and `MNT_NOEXEC` if the mount
    ///   has it;
    /// - the flags: `MNT_RDONLY` asked sets it, or a read-only mount asked
    ///   for none wants read-write (`MNTK_WANTRDWR`; no mount here has
    ///   `MNTK_TYPENAME_OVERRIDE`); the settable flags cleared, then
    ///   `MNT_NOSUID` (SECURE_KERNEL without CONFIG_MNT_SUID: "we can catch
    ///   update mounts as well"), then those asked; `MNT_MULTILABEL` asked
    ///   is set (no filesystem here has VFC_VFSNOMACLABEL);
    /// - a filesystem with VFC_VFSLOCALARGS (APFS): the device's path from
    ///   the arguments; given, looked up (FOLLOW), a block device (ENOTBLK)
    ///   of a major below `nblkdev` (ENXIO), authorized for one not root,
    ///   and the mount's `f_mntfromname` is it; then a read-only mount
    ///   that wants read-write has its device opened for writing;
    /// - VFS_MOUNT; then `MNTK_WANTRDWR` clears `MNT_RDONLY`,
    ///   `MNT_UPDATE | MNT_RELOAD | MNT_FORCE` are cleared, a failure
    ///   puts the flags back as they were, and `vfs_event_signal(VQ_UPDATE)`
    ///   (no EVFILT_FS here); `enablequotas` is HFS's alone.
    fn darwin_mount_update(&mut self, m: &mut GuestMem<'_>, mnt: &'static super::kern::Mount, data: u64, flags: u64) -> Result<u64, Errno> {
        {
            let mut st = mnt.state();
            if st.lflag & (super::kern::MNT_LUNMOUNT | super::kern::MNT_LMOUNT) != 0 {
                return Err(Errno::EBUSY);
            }
            st.lflag |= super::kern::MNT_LMOUNT;
        }
        let r = self.darwin_mount_update_locked(m, mnt, data, flags);
        mnt.state().lflag &= !super::kern::MNT_LMOUNT;
        r
    }

    fn darwin_mount_update_locked(&mut self, m: &mut GuestMem<'_>, mnt: &'static super::kern::Mount, data: u64, mut flags: u64) -> Result<u64, Errno> {
        const MAXPATHLEN: usize = 1024;
        const MNT_RDONLY: u32 = 0x1;
        const MNT_NOEXEC: u32 = 0x4;
        const MNT_NOSUID: u32 = 0x8;
        const MNT_NODEV: u32 = 0x10;
        const MNT_CPROTECT: u32 = 0x80;
        const MNT_REMOVABLE: u32 = 0x200;
        const MNT_UPDATE: u32 = 0x1_0000;
        const MNT_RELOAD: u32 = 0x4_0000;
        const MNT_FORCE: u32 = 0x8_0000;
        const MNT_MULTILABEL: u32 = 0x400_0000;
        const SETTABLE: u32 = MNT_NOSUID | MNT_NOEXEC | MNT_NODEV | 0x2 | 0x20 | 0x40 | 0x20_0000 | 0x10_0000 | 0x40_0000 | 0x200_0000 | 0x1000_0000 | 0x8000_0000 | 0x400 | MNT_CPROTECT;
        const NBLKDEV: u32 = 24;
        const ENOTBLK: i32 = 15;
        let now = mnt.flags();
        if flags as u32 & MNT_RELOAD != 0 && now & MNT_RDONLY == 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        if now & MNT_CPROTECT != 0 && flags as u32 & MNT_CPROTECT == 0 {
            return Err(Errno::EINVAL);
        }
        if now & MNT_REMOVABLE != 0 {
            flags |= u64::from(MNT_REMOVABLE);
        }
        let uid = self.dtask.cred.uid;
        if mnt.owner != uid {
            self.darwin_suser()?;
        }
        // mac_mount_check_remount.
        let covered = self.darwin_covered_vnode(mnt)?;
        let e = self.darwin_mac_check_mount_remount(covered, super::kern::fs_name(mnt));
        if e != 0 {
            return Err(super::errno::errno_of(e as i32));
        }
        if uid != 0 {
            flags |= u64::from(MNT_NOSUID | MNT_NODEV);
            if now & MNT_NOEXEC != 0 {
                flags |= u64::from(MNT_NOEXEC);
            }
        }
        let flags = flags as u32;
        let old = now;
        let mut new = now | (flags & (MNT_RELOAD | MNT_FORCE | MNT_UPDATE));
        let mut wantrdwr = false;
        if flags & MNT_RDONLY != 0 {
            new |= MNT_RDONLY;
        } else if new & MNT_RDONLY != 0 {
            wantrdwr = true;
        }
        new &= !SETTABLE;
        new |= MNT_NOSUID;
        new |= flags & SETTABLE;
        if flags & MNT_MULTILABEL != 0 {
            new |= MNT_MULTILABEL;
        }
        mnt.state().flags = new;
        let r = self.darwin_mount_update_fs(m, mnt, data, &mut new, wantrdwr, MAXPATHLEN, NBLKDEV, ENOTBLK);
        if wantrdwr {
            new &= !MNT_RDONLY;
        }
        new &= !(MNT_UPDATE | MNT_RELOAD | MNT_FORCE);
        mnt.state().flags = if r.is_err() { old } else { new };
        r.map(|()| 0)
    }

    /// The update's device (VFC_VFSLOCALARGS) and VFS_MOUNT, the mount's
    /// flags `flags` as they stand, changed as the filesystem changes them.
    #[allow(clippy::too_many_arguments)]
    fn darwin_mount_update_fs(&mut self, m: &mut GuestMem<'_>, mnt: &'static super::kern::Mount, data: u64, flags: &mut u32, wantrdwr: bool, maxpathlen: usize, nblkdev: u32, enotblk: i32) -> Result<(), Errno> {
        const MNT_RDONLY: u32 = 0x1;
        const MNT_RELOAD: u32 = 0x4_0000;
        match mnt.fs {
            // devfs_mount: an update does nothing.
            super::kern::Fs::Devfs => return Ok(()),
            // bindfs_mount: "Update is a no-op", refused (ENOTSUP); bindfs's
            // vfsconf entry has no VFC_VFSLOCALARGS, so no device path is
            // read before it.
            super::kern::Fs::Bindfs { .. } => return Err(Errno::EOPNOTSUPP),
            super::kern::Fs::Apfs => {}
        }
        let devpath = m.read_u64(data)?;
        if devpath != 0 {
            self.darwin_sb_namei(m, super::bsd::AT_FDCWD as u64, devpath, true, false)?;
            let raw = m.read_cstr(devpath, maxpathlen)?;
            let given = String::from_utf8_lossy(&raw).into_owned();
            let abs = self.path_io().at_path_str(dirfd(super::bsd::AT_FDCWD as u64) as i32, &given)?;
            let dmd = self.vfs.metadata(&abs)?;
            if dmd.file_type != crate::vfs::FileType::BlockDevice {
                return Err(super::errno::errno_of(enotblk));
            }
            let Some(node) = super::devfs::node_of(&dmd) else {
                self.darwin_unimplemented(format!("an update of {} from {abs}: a block device that is not devfs's", mnt.on));
                return Err(Errno::ENXIO);
            };
            if node.major.unwrap_or(0) >= nblkdev {
                return Err(Errno::ENXIO);
            }
            if self.dtask.cred.uid != 0 {
                self.darwin_node_access((node.uid, node.gid, node.mode), true, *flags & MNT_RDONLY == 0)?;
            }
            mnt.state().from_name = Some(given);
        }
        // Named or not (mount_common's `else` pairs with a first mount's
        // open of the device), a read-only mount that wants read-write:
        if *flags & MNT_RDONLY != 0 && wantrdwr {
            // bdevsw's d_open of the mount's device for writing (dkopen),
            // then APFS's write upgrade.
            self.darwin_unimplemented(format!("the read-write upgrade of {}: its device opened for writing and APFS's upgrade (0xfffffff0066d1894)", mnt.on));
            return Err(Errno::EIO);
        }
        // VFS_MOUNT: apfs_vfsop_mount copies in its arguments first.
        let mut raw_args = [0u8; super::apfsmount::ARGS_SIZE];
        raw_args.copy_from_slice(m.read(data + 8, super::apfsmount::ARGS_SIZE)?);
        let args = super::apfsmount::Args::parse(&raw_args);
        let mut ro = mnt.state().apfs_ro.unwrap_or(false);
        match super::apfsmount::vfsop_update(flags, &mut ro, *flags & MNT_RELOAD != 0, wantrdwr, &args) {
            Ok(()) => {
                mnt.state().apfs_ro = Some(ro);
                Ok(())
            }
            Err(super::apfsmount::Refused::Errno(e)) => Err(super::errno::errno_of(e)),
            Err(super::apfsmount::Refused::Unmodelled(u)) => {
                self.darwin_unimplemented(format!("the update of {}: {u}", mnt.on));
                Err(Errno::EIO)
            }
        }
    }

    /// The vnode a mount covers (`vfs_vnodecovered`), as Sandbox reads it:
    /// the directory it is mounted on, on the mount below it; the root
    /// vnode for the root (`vfs_rootvnode`), which covers none.
    pub(super) fn darwin_covered_vnode(&mut self, mnt: &'static super::kern::Mount) -> Result<super::mac::SbVnode, Errno> {
        const MNT_ROOTFS: u32 = 0x4000;
        let md = self.vfs.metadata(mnt.on)?;
        if mnt.flags() & MNT_ROOTFS != 0 {
            return Ok(super::macvfs::sb_vnode_on(mnt, mnt.on, &md));
        }
        let below = super::kern::covered_mount(mnt);
        Ok(super::macvfs::sb_vnode_on(below, mnt.on, &md))
    }

    /// `fmount(type, fd, flags, data)`: a mount on the directory `fd` is
    /// open on, through `mount_common` with `KERNEL_MOUNT_FMOUNT`.
    pub(crate) fn darwin_fmount(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        // The mount list every process reads: in the page the system's,
        // held for the call.
        let _system = super::mountlist::hold();
        const MFSNAMELEN: usize = 15;
        const MNT_UNION: u64 = 0x20;
        const MNT_ROOTFS: u64 = 0x4000;
        const MNT_IMGSRC_BY_INDEX: u64 = 0x2000_0000;
        let flags = a[2] as u32 as u64;
        if flags & (MNT_IMGSRC_BY_INDEX | MNT_ROOTFS) != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        if flags & MNT_UNION != 0 {
            return Err(Errno::EPERM);
        }
        // copyinstr into fstypename[MFSNAMELEN].
        let mut tb = [0u8; MFSNAMELEN];
        let n = m.read_cstr_into(a[0], &mut tb)?.ok_or(Errno::ENAMETOOLONG)?;
        let fstype = String::from_utf8_lossy(&tb[..n]).into_owned();
        // file_vnode: a descriptor that is no vnode's is EINVAL.
        let file = self.fds.get(a[1] as i32)?;
        if self.darwin_vnode_of(&file).is_none() {
            return Err(Errno::EINVAL);
        }
        let at = file.path.clone();
        // vnode_getparent: a volume's root has none; mounted on, or the
        // root, it is busy.
        if at == "/" || super::kern::is_mount_point(&at) {
            return Err(Errno::EBUSY);
        }
        self.darwin_mount_common(m, &fstype, &at, a[3], flags)
    }

    /// `mount_common` of a mount on `at` (not `MNT_UPDATE`) as `fmount`
    /// makes it, as far as it is modelled.
    fn darwin_mount_common(&mut self, m: &mut GuestMem<'_>, fstype: &str, at: &str, data: u64, mut flags: u64) -> Result<u64, Errno> {
        const MAXPATHLEN: usize = 1024;
        const MNT_NOEXEC: u64 = 0x4;
        const MNT_NOSUID: u64 = 0x8;
        const MNT_NODEV: u64 = 0x10;
        const MNT_UPDATE: u64 = 0x1_0000;
        if flags & MNT_UPDATE != 0 {
            // The update of a mount: fmount's directory is never a mount's
            // root (above), whose VROOT the update needs.
            return Err(Errno::EINVAL);
        }
        let issuser = self.dtask.cred.uid == 0;
        // Not root: no set-id programs, no devices, and no execution where
        // the covered directory's volume allows none.
        if !issuser {
            flags |= MNT_NOSUID | MNT_NODEV;
            if super::kern::mount_of(at).flags() as u64 & MNT_NOEXEC != 0 {
                flags |= MNT_NOEXEC;
            }
        }
        // The vfsconf entry of the type: APFS's and bindfs's are the ones
        // modelled.
        let vfc_name: &'static [u8] = match fstype {
            "apfs" => b"apfs",
            "bindfs" => b"bindfs",
            _ => {
                self.darwin_unimplemented(format!("a mount of type {fstype:?} (which filesystems the vfsconf table has: only APFS's and bindfs's mounts are modelled)"));
                return Err(Errno::ENODEV);
            }
        };
        // prepare_coveredvp: a user other than root must own the directory;
        // it must be one; nothing may be mounted on it, nor be mounting.
        let md = self.vfs.metadata(at)?;
        let owner = super::vattr::get(&self.vfs, at, &md, None)?;
        if owner.uid != self.dtask.cred.uid && !issuser {
            return Err(Errno::EPERM);
        }
        if md.file_type != crate::vfs::FileType::Directory {
            return Err(Errno::ENOTDIR);
        }
        let e = self.darwin_mac_check_mount_mount(super::macvfs::sb_vnode(at, &md), vfc_name);
        if e != 0 {
            return Err(super::errno::errno_of(e as i32));
        }
        if fstype == "bindfs" {
            return self.darwin_bindfs_mount(m, at, data, flags);
        }
        // APFS's vfsconf entry has VFC_VFSLOCALARGS: the arguments start
        // with the device's path, which mount_common looks up (FOLLOW) and
        // authorizes, and the filesystem is given what follows it.
        const NBLKDEV: u32 = 24;
        const ENOTBLK: i32 = 15;
        const MNT_RDONLY: u64 = 0x1;
        let devpath = m.read_u64(data)?;
        if devpath == 0 {
            // No device: the filesystem is asked with none.
            self.darwin_unimplemented(format!("mounting {fstype} on {at} with no device (flags {flags:#x}): apfs_vfsop_mount"));
            return Err(Errno::EIO);
        }
        self.darwin_sb_namei(m, super::bsd::AT_FDCWD as u64, devpath, true, false)?;
        let raw = m.read_cstr(devpath, MAXPATHLEN)?;
        let given = String::from_utf8_lossy(&raw).into_owned();
        let abs = self.path_io().at_path_str(super::bsd::dirfd(super::bsd::AT_FDCWD as u64) as i32, &given)?;
        let dmd = self.vfs.metadata(&abs)?;
        let dev = self.vfs.canonical(&abs);
        if dmd.file_type != crate::vfs::FileType::BlockDevice {
            return Err(super::errno::errno_of(ENOTBLK));
        }
        let node = super::devfs::node_of(&dmd).filter(|n| matches!(n.kind, super::devfs::Kind::Disk { .. }));
        let Some(node) = node else {
            self.darwin_unimplemented(format!("mounting {fstype} from {dev}: a block device that is no disk's"));
            return Err(Errno::ENXIO);
        };
        if node.major.unwrap_or(0) >= NBLKDEV {
            return Err(Errno::ENXIO);
        }
        let ronly = flags & MNT_RDONLY != 0;
        if !issuser {
            // vnode_authorize: KAUTH_VNODE_READ_DATA, and WRITE_DATA for a
            // mount that writes.
            self.darwin_node_access((node.uid, node.gid, node.mode), true, !ronly)?;
        }
        // vfs_setmounting: a device a mount is mounted from is busy (the
        // root's, the System volume's, since mountroot), as is the
        // container's medium APFS loaded the container from. One open
        // elsewhere would be too (vcount): no disk node opens here.
        let medium = super::storage::media_by_name(node.name.trim_start_matches('r')).map(|(m, _)| m);
        if medium.is_some_and(super::dkopen::mounted_on) {
            return Err(Errno::EBUSY);
        }
        let e = self.darwin_mac_check_vnode_open(super::macvfs::sb_vnode(&dev, &dmd), if ronly { 1 } else { 3 });
        if e != 0 {
            return Err(super::errno::errno_of(e as i32));
        }
        // VNOP_OPEN(devvp, FREAD, or FREAD|FWRITE): spec_open's block
        // device open, IOMediaBSDClient's dkopen.
        const FREAD: u32 = 0x1;
        const FWRITE: u32 = 0x2;
        let fflags = if ronly { FREAD } else { FREAD | FWRITE };
        self.darwin_dkopen(node.minor, fflags, true, &given)?;
        // The new mount's flags: APFS's vfsconf flags within MNT_VISFLAGMASK
        // (MNT_LOCAL), MNT_RDONLY as asked; on a SECURE_KERNEL without
        // CONFIG_MNT_SUID, the iOS release configuration, MNT_NOSUID always;
        // then the settable flags asked for. MNT_MULTILABEL, which APFS's
        // vfsconf allows (no VFS_TBLNOMACLABEL in its vfe_flags 0x16479),
        // would have the root labelled (vnode_label).
        const MNT_LOCAL: u64 = 0x1000;
        const MNT_MULTILABEL: u64 = 0x400_0000;
        const SETTABLE: u64 = 0x8 | 0x4 | 0x10 | 0x2 | 0x20 | 0x40 | 0x20_0000 | 0x10_0000 | 0x40_0000 | 0x200_0000 | 0x1000_0000 | 0x8000_0000 | 0x400 | 0x80;
        if flags & MNT_MULTILABEL != 0 {
            self.darwin_unimplemented(format!("mounting {fstype} from {given} on {at} with MNT_MULTILABEL: the root's label (vnode_label)"));
            self.darwin_mount_close(node.minor, &given);
            return Err(Errno::EIO);
        }
        let mnt_flag = (MNT_LOCAL | (flags & MNT_RDONLY) | MNT_NOSUID | (flags & SETTABLE)) as u32;
        // VFS_MOUNT: apfs_vfsop_mount, given the arguments after the path.
        let mut raw_args = [0u8; super::apfsmount::ARGS_SIZE];
        match m.read(data + 8, super::apfsmount::ARGS_SIZE) {
            Ok(b) => raw_args.copy_from_slice(b),
            Err(e) => {
                self.darwin_mount_close(node.minor, &given);
                return Err(e);
            }
        }
        let args = super::apfsmount::Args::parse(&raw_args);
        let dev = (node.major.unwrap_or(0) << 24) | node.minor;
        let Some(medium) = medium else {
            self.darwin_unimplemented(format!("mounting {fstype} from {given}: a disk node with no medium"));
            return Err(Errno::EIO);
        };
        let mounted = match super::apfsmount::vfsop_mount(&args, mnt_flag, medium, dev, &given) {
            Ok(v) => v,
            Err(r) => {
                if let super::apfsmount::Refused::Unmodelled(u) = &r {
                    self.darwin_unimplemented(format!("mounting {fstype} from {given} on {at}: {u}"));
                }
                self.darwin_mount_close(node.minor, &given);
                return Err(match r {
                    super::apfsmount::Refused::Errno(e) => super::errno::errno_of(e),
                    super::apfsmount::Refused::Unmodelled(_) => Errno::EIO,
                });
            }
        };
        // A writing mount's own writes, inside apfs_vfsop_mount: the
        // container's update to read-write, then the volume's mount
        // (super::disknode::mount_rw), on the kernel's container in the
        // disk0 image.
        if mounted.flags & MNT_RDONLY as u32 == 0 {
            if let Err(why) = super::disknode::mount_rw(mounted.volume) {
                self.darwin_unimplemented(format!("mounting {fstype} from {given} on {at} read-write: {why}"));
                self.darwin_mount_close(node.minor, &given);
                return Err(Errno::EIO);
            }
        }
        // mac_mount_check_mount_late: Sandbox's (0xfffffff0069fa500), for a
        // writable mount with a mount point and the sync roots not loaded
        // yet, looks up /private/var and asks APFS its volume's role
        // (0x40024a6c): the Data volume's has the sync roots loaded from
        // /private/var/db/Sandbox/syncroots.v2. A removable mount's device
        // is looked into then; neither is modelled.
        const MNT_REMOVABLE: u32 = 0x200;
        let var_role = super::kern::mount_volume(super::kern::mount_of("/private/var")).and_then(super::storage::volume).map(|v| v.role);
        if mounted.flags & MNT_RDONLY as u32 == 0 && var_role == Some(super::storage::role::DATA) {
            self.darwin_unimplemented(format!("mounting {fstype} from {given} on {at}: Sandbox's load of its sync roots (/private/var/db/Sandbox/syncroots.v2) at the first writable mount with /private/var on the Data volume"));
            self.darwin_mount_close(node.minor, &given);
            return Err(Errno::EIO);
        }
        if mounted.flags & MNT_REMOVABLE != 0 {
            self.darwin_unimplemented(format!("mounting {fstype} from {given} on {at}: Sandbox's look at a removable mount's device"));
            self.darwin_mount_close(node.minor, &given);
            return Err(Errno::EIO);
        }
        // The volume's files: the Preboot and xART volumes' as the kernel's
        // container in the disk0 image holds them (super::graftfs::GraftFs::
        // live, read through its object cache, its inode numbers its own,
        // on this mount's device); no other volume's are modelled, and a
        // path below its mount is reported (kern::unmodelled_files_at).
        let files: Option<std::sync::Arc<dyn crate::vfs::FileSystem>> = match super::storage::volume(mounted.volume) {
            Some(v) if super::kern::served_from_disk0(v.role) => match super::disknode::volume(mounted.volume) {
                Ok(vol) => Some(std::sync::Arc::new(super::graftfs::GraftMount(std::sync::Arc::new(super::graftfs::GraftFs::live(vol, v.name, mounted.volume, mounted.fsid0)))) as std::sync::Arc<dyn crate::vfs::FileSystem>),
                Err(why) => {
                    self.darwin_unimplemented(format!("mounting {fstype} from {given} on {at}: the {} volume's files from the disk0 image: {why}", v.name));
                    self.darwin_mount_close(node.minor, &given);
                    return Err(Errno::EIO);
                }
            },
            _ => None,
        };
        // The covered directory's mountedhere, mount_generation, checkdirs
        // (a process whose directory is the covered one now has the
        // mount's root: here every path through the mount point reaches
        // it), VFS_START (APFS has none), mount_list_add, and the device
        // marked mounted on.
        // The mount's owner is the caller (`f_owner`); APFS's volume is
        // read-only as the mount is (the container, written to by a
        // writing mount, is writable after it: nx_ro_to_rw).
        let rdonly = mounted.flags & MNT_RDONLY as u32 != 0;
        if !rdonly {
            super::apfsmount::container_made_writable();
        }
        let mnt = super::kern::mount_list_add(super::kern::Mount::new(Box::leak(at.to_string().into_boxed_str()), super::kern::From::Volume(mounted.volume), u64::from(mounted.fsid0), mounted.flags, super::kern::Fs::Apfs, None, self.dtask.cred.uid, Some(rdonly)));
        if let Some(fs) = files {
            self.vfs.system_mount(mnt.on, fs);
        }
        // IOBSDMountChange: an empty function in this kernel
        // (0xfffffff007852a84 is a `ret`; no IOPOLLED_COREFILE in a release
        // build, whose configuration has no CONFIG_KDP_INTERACTIVE_DEBUGGING):
        // no kernel core file is opened.
        Ok(0)
    }

    /// `mount_common` of a bindfs mount on `at`, from its vfsconf entry on
    /// (bindfs's in the kernel's static table: `vfc_typenum` 23, `vfc_flags`
    /// `MNT_DONTBROWSE | MNT_RDONLY`, `vfc_vfsflags` VFC_VFS64BITREADY, so no
    /// device path in its arguments and `MNT_MULTILABEL` allowed):
    /// - the new mount's flags: the vfsconf flags within `MNT_VISFLAGMASK`,
    ///   `MNT_RDONLY` as asked, the settable flags cleared, `MNT_NOSUID`
    ///   (SECURE_KERNEL without CONFIG_MNT_SUID), those asked, and
    ///   `MNT_MULTILABEL` asked;
    /// - VFS_MOUNT, `bindfs_mount` (bind_vfsops.c): the task entitled to
    ///   com.apple.private.bindfs-allow (EPERM); its argument, the path of
    ///   what it binds, copied in (MAXPATHLEN - 1: ENAMETOOLONG) and looked
    ///   up (`vnode_lookup`, following links, from the caller's directory);
    ///   the mount's flags those without `MNT_IGNORE_OWNERSHIP | MNT_LOCAL`,
    ///   the lower mount's `MNT_LOCAL | MNT_QUARANTINE |
    ///   MNT_IGNORE_OWNERSHIP | MNT_NOEXEC`, and `MNT_DONTBROWSE |
    ///   MNT_MULTILABEL | MNT_NOSUID | MNT_RDONLY` forced; `vfs_getnewfsid`;
    ///   `f_mntfromname` the path as given; `f_bsize`, `f_iosize` and the
    ///   counts the lower mount's `vfs_getattr` gives now (every one
    ///   supported: APFS's, devfs's, bindfs's); `mount_label_associate`,
    ///   which neither policy acts on (Sandbox's, slot 92 of its ops at
    ///   0xfffffff006f8b9b8, is a `ret` at 0xfffffff0069f70a8; AMFI's init
    ///   fills no slot 92);
    /// - `mac_mount_check_mount_late`: Sandbox's looks at writable and
    ///   removable mounts only, and a bindfs mount is neither;
    /// - `MNT_MULTILABEL`, which `bindfs_mount` always sets: VFS_ROOT (the
    ///   root vnode it made) and `vnode_label` of it, which returns at once:
    ///   this kernel has no CONFIG_MACF_LAZY_VNODE_LABELS (its
    ///   `mac_label_vnodes`, 0xfffffff007943294, is in `__DATA,__common`,
    ///   zero, and `security.mac.labelvnodes` is read-only) and the call
    ///   asks no VNODE_LABEL_CREATE;
    /// - the covered directory's `v_mountedhere`, `mount_generation`,
    ///   `checkdirs` (every path through the mount point reaches its root
    ///   here), `bindfs_vfs_start` (nothing), `mount_list_add`; the
    ///   capabilities it reports set no MNTK flag gex keeps;
    ///   `IOBSDMountChange` is a `ret` in this kernel.
    fn darwin_bindfs_mount(&mut self, m: &mut GuestMem<'_>, at: &str, data: u64, flags: u64) -> Result<u64, Errno> {
        const MAXPATHLEN: usize = 1024;
        const BINDFS_ENTITLEMENT: &str = "com.apple.private.bindfs-allow";
        const MNT_RDONLY: u32 = 0x1;
        const MNT_NOEXEC: u32 = 0x4;
        const MNT_NOSUID: u32 = 0x8;
        const MNT_QUARANTINE: u32 = 0x400;
        const MNT_LOCAL: u32 = 0x1000;
        const MNT_DONTBROWSE: u32 = 0x10_0000;
        const MNT_IGNORE_OWNERSHIP: u32 = 0x20_0000;
        const MNT_MULTILABEL: u32 = 0x400_0000;
        const MNT_VISFLAGMASK: u32 = 0xd7f0_f7ff;
        const VFC_FLAGS: u32 = MNT_DONTBROWSE | MNT_RDONLY;
        const SETTABLE: u32 = 0x8 | 0x4 | 0x10 | 0x2 | 0x20 | 0x40 | 0x20_0000 | 0x10_0000 | 0x40_0000 | 0x200_0000 | 0x1000_0000 | 0x8000_0000 | 0x400 | 0x80;
        let flags = flags as u32;
        let mut mnt_flag = VFC_FLAGS & MNT_VISFLAGMASK;
        if flags & MNT_RDONLY != 0 {
            mnt_flag |= MNT_RDONLY;
        }
        mnt_flag &= !SETTABLE;
        mnt_flag |= MNT_NOSUID;
        mnt_flag |= flags & SETTABLE;
        if flags & MNT_MULTILABEL != 0 {
            mnt_flag |= MNT_MULTILABEL;
        }
        // bindfs_mount.
        if !self.darwin_task_entitled(BINDFS_ENTITLEMENT) {
            return Err(Errno::EPERM);
        }
        let raw = m.read_cstr(data, MAXPATHLEN - 1)?;
        let given = String::from_utf8_lossy(&raw).into_owned();
        self.darwin_sb_namei(m, super::bsd::AT_FDCWD as u64, data, true, false)?;
        let lower = self.path_io().at_path_str(dirfd(super::bsd::AT_FDCWD as u64) as i32, &given)?;
        self.vfs.metadata(&lower)?;
        let lower = self.vfs.canonical(&lower);
        let lower_mnt = super::kern::mount_of(&lower);
        let lowerflags = lower_mnt.flags() & (MNT_LOCAL | MNT_QUARANTINE | MNT_IGNORE_OWNERSHIP | MNT_NOEXEC);
        let mnt_flag = (mnt_flag & !(MNT_IGNORE_OWNERSHIP | MNT_LOCAL)) | lowerflags | MNT_DONTBROWSE | MNT_MULTILABEL | MNT_NOSUID | MNT_RDONLY;
        // The files it shows: the lower directory's, as the file system
        // binds them.
        let files = match self.vfs.bound_subtree(&lower) {
            Ok(Some(fs)) => fs,
            Ok(None) => {
                self.darwin_unimplemented(format!("a bindfs mount of {lower} on {at}: the files of what it binds (its file system gives no bound tree of it)"));
                return Err(Errno::EIO);
            }
            Err(e) => return Err(e),
        };
        let (fsid0, _) = super::kern::getnewfsid(super::kern::BINDFS_TYPENUM);
        let (bsize, iosize, counts) = super::kern::getattr_counts(lower_mnt);
        let mnt = super::kern::Mount::new(
            Box::leak(at.to_string().into_boxed_str()),
            super::kern::From::Bind { from: Box::leak(given.into_boxed_str()), lower: Box::leak(lower.into_boxed_str()) },
            u64::from(fsid0),
            mnt_flag,
            super::kern::Fs::Bindfs { bsize, iosize },
            None,
            self.dtask.cred.uid,
            None,
        );
        mnt.state().stat = Some(counts);
        let mnt = super::kern::mount_list_add(mnt);
        self.vfs.system_mount(mnt.on, files);
        Ok(0)
    }

    /// What other processes of the page changed of the system's mount list
    /// ([`super::mountlist::follow`]), the mounts they made among it, taken
    /// up into this process's file system: as each Darwin call's entry
    /// takes them, and as a process's start takes them before it reads a
    /// file of the system (its shared region's cache, at load).
    pub fn darwin_follow_system_mounts(&mut self) {
        super::mountlist::follow();
        self.darwin_take_system_mounts();
    }

    /// The system's mounts this process's file system does not hold yet:
    /// those other processes made of volumes and grafts
    /// ([`crate::vfs::Vfs::take_system_mounts`]), then the bindfs mounts
    /// they made, each the directory it binds as this file system binds it.
    pub(crate) fn darwin_take_system_mounts(&mut self) {
        self.vfs.take_system_mounts();
        for (on, lower) in super::kern::binds_to_give() {
            match self.vfs.bound_subtree(lower) {
                Ok(Some(fs)) => self.vfs.system_mount(on, fs),
                Ok(None) => super::note_unimplemented(format!("the files of the bindfs mount of {lower} on {on}, which another process of the page made: its file system gives no bound tree of it")),
                Err(e) => super::note_unimplemented(format!("the files of the bindfs mount of {lower} on {on}, which another process of the page made: {lower}: {e:?}")),
            }
        }
    }

    /// mount_common's failure after the device's open: VNOP_CLOSE of the
    /// block device, its last close (no other open of it), dkclose.
    pub(super) fn darwin_mount_close(&mut self, minor: u32, given: &str) {
        match super::dkopen::dkclose(minor, true) {
            Ok(()) => {}
            Err(super::dkopen::Refused::Errno(_)) => {}
            Err(super::dkopen::Refused::Unmodelled(u)) => self.darwin_unimplemented(format!("dkclose of {given}: {u}")),
        }
    }

    /// `fsctl(path, cmd, data, options)`.
    pub(crate) fn darwin_fsctl(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        const MAXPATHLEN: usize = 1024;
        const FSOPT_NOFOLLOW: u64 = 1;
        // A file that is not open cannot be open only once.
        const FSIOC_FD_ONLY_OPEN_ONCE: u64 = 0xc004_4115;
        let (path, cmd, data, options) = (a[0], a[1], a[2], a[3]);
        if cmd == FSIOC_FD_ONLY_OPEN_ONCE {
            return Err(Errno::EINVAL);
        }
        self.darwin_sb_namei(m, super::bsd::AT_FDCWD as u64, path, options & FSOPT_NOFOLLOW == 0, false)?;
        let raw = m.read_cstr(path, MAXPATHLEN)?;
        let given = std::str::from_utf8(&raw).map_err(|_| Errno::EINVAL)?;
        let abs = self.path_io().at_path_str(dirfd(super::bsd::AT_FDCWD as u64) as i32, given)?;
        let md = if options & FSOPT_NOFOLLOW == 0 { self.vfs.metadata(&abs) } else { self.vfs.metadata_nofollow(&abs) }?;
        let at = self.vfs.canonical(&abs);
        self.darwin_fsctl_checked(m, &at, md.file_type, cmd, data)
    }

    /// `ffsctl(fd, cmd, data, options)`.
    pub(crate) fn darwin_ffsctl(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        let file = self.fds.get(a[0] as i32)?;
        // `file_vnode`'s refusal of what is not one.
        if self.darwin_vnode_of(&file).is_none() {
            return Err(Errno::EINVAL);
        }
        let md = file.handle.metadata()?;
        let at = file.path.clone();
        self.darwin_fsctl_checked(m, &at, md.file_type, a[1], a[2])
    }

    /// `mac_mount_check_fsctl`, then `fsctl_internal`, for the vnode at
    /// `at`.
    fn darwin_fsctl_checked(&mut self, m: &mut GuestMem<'_>, at: &str, kind: crate::vfs::FileType, cmd: u64, data: u64) -> Result<u64, Errno> {
        const IOCPARM_MASK: u64 = 0x1fff;
        const IOCPARM_MAX: u64 = IOCPARM_MASK + 1;
        const IOC_OUT: u64 = 0x4000_0000;
        const IOC_IN: u64 = 0x8000_0000;
        // What APFS answers itself: whether the volume's device reaches the
        // kernel through a "Virtual Interface", as a disk image's does. The
        // root's is the machine's own storage.
        const APFSIOC_VIRTUAL_INTERFACE: u64 = 0x4008_4a6a;
        let e = self.darwin_mac_check_fsctl(cmd);
        if e != 0 {
            return Err(super::errno::errno_of(e as i32));
        }
        if kind == crate::vfs::FileType::CharDevice {
            return Err(Errno::ENOTTY);
        }
        let size = (cmd >> 16) & IOCPARM_MASK;
        if size > IOCPARM_MAX {
            return Err(Errno::EINVAL);
        }
        // Copied in before anything looks at the command (zeroes for a
        // command that only copies out).
        let mut buf = vec![0u8; size as usize];
        if cmd & IOC_IN != 0 && size != 0 {
            buf = m.read(data, size as usize)?.to_vec();
        }
        // VNOP_IOCTL: APFS's own commands, of a vnode on one of the
        // container's volumes; what it fills in copied out on success.
        if let Some(volume) = super::kern::mount_volume(super::kern::mount_of(at)) {
            if let Some(r) = self.darwin_apfs_ioctl(volume, cmd, &mut buf) {
                r?;
                if cmd & IOC_OUT != 0 && size != 0 {
                    m.write(data, &buf)?;
                }
                return Ok(0);
            }
        }
        if cmd != APFSIOC_VIRTUAL_INTERFACE {
            self.darwin_unimplemented(format!("fsctl command {cmd:#x}"));
            return Err(Errno::ENOTTY);
        }
        if cmd & IOC_OUT != 0 {
            m.write(data, &0u64.to_le_bytes())?;
        }
        Ok(0)
    }

    /// `fsync_common`: a vnode's writes pushed to its file (ENOTSUP for what
    /// is not one, as `fp_getfvp` says it). VNOP_FSYNC pushes the file's
    /// dirty pages, mapped ones among them, so this process's shared
    /// mappings of it are written back; what it has written goes through
    /// to the file already.
    pub(crate) fn darwin_fsync(&mut self, m: &mut GuestMem<'_>, fd: i32) -> Result<u64, Errno> {
        let file = self.fds.get(fd)?;
        if self.darwin_vnode_of(&file).is_none() {
            return Err(Errno::EOPNOTSUPP);
        }
        super::pagecache::fsync(&file);
        let mapped: Vec<(u64, u64)> = self.mem.lock().log.shared_maps.iter().filter(|s| s.file.same_file(&file)).map(|s| (s.start, s.len)).collect();
        for (start, len) in mapped {
            self.map_io().flush_shared(m, start, len)?;
        }
        Ok(0)
    }

    /// The filesystem calls this file serves; `None` for any other.
    pub(crate) fn darwin_fs_call(&mut self, m: &mut GuestMem<'_>, raw: u64, a: &[u64; 6]) -> Option<Result<u64, Errno>> {
        let cwd = dirfd(super::bsd::AT_FDCWD as u64);
        let r = match raw {
            // mkdir: the mode's ACCESSPERMS under the umask.
            sys::MKDIR => self.canonical(m, nr::MKDIRAT, [cwd, a[0], a[1] & ACCESSPERMS, 0, 0, 0]),
            sys::MKDIRAT => self.canonical(m, nr::MKDIRAT, [dirfd(a[0]), a[1], a[2] & ACCESSPERMS, 0, 0, 0]),
            sys::SYMLINK => self.darwin_creating_ok(m, cwd, a[1]).and_then(|()| self.canonical(m, nr::SYMLINKAT, [a[0], cwd, a[1], 0, 0, 0])),
            sys::SYMLINKAT => self.darwin_creating_ok(m, a[1], a[2]).and_then(|()| self.canonical(m, nr::SYMLINKAT, [a[0], dirfd(a[1]), a[2], 0, 0, 0])),
            _ => return self.darwin_fs_call_more(m, raw, a),
        };
        // What the call made, its checks passed: its record.
        if let (Ok(_), Some(c)) = (&r, self.darwin_creation.take()) {
            self.darwin_created(&c, None);
        }
        Some(r)
    }

    /// The rest of [`Kernel::darwin_fs_call`]'s calls, which make nothing.
    fn darwin_fs_call_more(&mut self, m: &mut GuestMem<'_>, raw: u64, a: &[u64; 6]) -> Option<Result<u64, Errno>> {
        let cwd = dirfd(super::bsd::AT_FDCWD as u64);
        Some(match raw {
            sys::RMDIR => self.canonical(m, nr::UNLINKAT, [cwd, a[0], L_AT_REMOVEDIR, 0, 0, 0]),
            sys::CHDIR => self.canonical(m, nr::CHDIR, [a[0], 0, 0, 0, 0, 0]),
            sys::FCHDIR => self.canonical(m, nr::FCHDIR, [a[0], 0, 0, 0, 0, 0]),
            // umask1: ALLPERMS of it kept; the old one back.
            sys::UMASK => self.canonical(m, nr::UMASK, [a[0] & ALLPERMS, 0, 0, 0, 0, 0]),
            // link follows a symlink it names, as linkat with
            // AT_SYMLINK_FOLLOW does; linkat takes that flag alone.
            sys::LINK => self.darwin_creating_ok(m, cwd, a[1]).and_then(|()| self.canonical(m, nr::LINKAT, [cwd, a[0], cwd, a[1], L_AT_SYMLINK_FOLLOW, 0])),
            sys::LINKAT => {
                if a[4] & !AT_SYMLINK_FOLLOW != 0 {
                    Err(Errno::EINVAL)
                } else {
                    let f = if a[4] & AT_SYMLINK_FOLLOW != 0 { L_AT_SYMLINK_FOLLOW } else { 0 };
                    self.darwin_creating_ok(m, a[2], a[3]).and_then(|()| self.canonical(m, nr::LINKAT, [dirfd(a[0]), a[1], dirfd(a[2]), a[3], f, 0]))
                }
            }
            sys::RENAME => self.darwin_renaming(m, cwd, a[0], cwd, a[1]).and_then(|()| self.canonical(m, nr::RENAMEAT2, [cwd, a[0], cwd, a[1], 0, 0])),
            sys::RENAMEAT => self.darwin_renaming(m, a[0], a[1], a[2], a[3]).and_then(|()| self.canonical(m, nr::RENAMEAT2, [dirfd(a[0]), a[1], dirfd(a[2]), a[3], 0, 0])),
            // RENAME_EXCL is Linux's RENAME_NOREPLACE.
            sys::RENAMEATX_NP => {
                let flags = a[4] as u32 as u64;
                if flags & !(RENAME_SECLUDE | RENAME_EXCL | RENAME_SWAP | RENAME_NOFOLLOW_ANY) != 0 || flags & (RENAME_EXCL | RENAME_SWAP) == RENAME_EXCL | RENAME_SWAP {
                    Err(Errno::EINVAL)
                } else if flags & RENAME_SECLUDE != 0 {
                    self.darwin_unimplemented(format!("renameatx_np flags {flags:#x} (RENAME_SECLUDE)"));
                    Err(Errno::EINVAL)
                } else if flags & RENAME_SWAP != 0 {
                    self.darwin_rename_swap(m, a, flags & RENAME_NOFOLLOW_ANY != 0)
                } else {
                    // RENAME_NOFOLLOW_ANY: both lookups NAMEI_NOFOLLOW_ANY,
                    // neither following its last component.
                    let r = if flags & RENAME_NOFOLLOW_ANY != 0 { self.darwin_no_link_on_the_way(m, a[0], a[1]).and_then(|()| self.darwin_no_link_on_the_way(m, a[2], a[3])) } else { Ok(()) };
                    let l = if flags & RENAME_EXCL != 0 { 1 } else { 0 };
                    r.and_then(|()| self.darwin_renaming(m, a[0], a[1], a[2], a[3])).and_then(|()| self.canonical(m, nr::RENAMEAT2, [dirfd(a[0]), a[1], dirfd(a[2]), a[3], l, 0]))
                }
            }
            // chmod_vnode of the mode's ALLPERMS.
            sys::CHMOD => self.darwin_setattr(m, SetTarget::Path { dirfd: cwd as i32, path: a[0], follow: true }, mode_set(a[1]), Call::Chmod),
            sys::FCHMOD => self.darwin_setattr(m, SetTarget::Fd(a[0] as i32), mode_set(a[1]), Call::Chmod),
            sys::FCHMODAT => {
                let flag = a[3] as u32 as u64;
                if flag & !(AT_SYMLINK_NOFOLLOW | AT_SYMLINK_NOFOLLOW_ANY) != 0 {
                    Err(Errno::EINVAL)
                } else {
                    // chmodat: AT_SYMLINK_NOFOLLOW_ANY looks up without
                    // following the last component and with no link on the
                    // way; a link's own mode is the link's (lchmod).
                    let r = if flag & AT_SYMLINK_NOFOLLOW_ANY != 0 { self.darwin_no_link_on_the_way(m, a[0], a[1]) } else { Ok(()) };
                    let follow = flag & (AT_SYMLINK_NOFOLLOW | AT_SYMLINK_NOFOLLOW_ANY) == 0;
                    r.and_then(|()| self.darwin_setattr(m, SetTarget::Path { dirfd: dirfd(a[0]) as i32, path: a[1], follow }, mode_set(a[2]), Call::Chmod))
                }
            }
            // chflags1.
            sys::CHFLAGS => self.darwin_setattr(m, SetTarget::Path { dirfd: cwd as i32, path: a[0], follow: true }, super::vattr::SetAttr { flags: Some(a[1] as u32), ..Default::default() }, Call::Chflags),
            sys::FCHFLAGS => self.darwin_setattr(m, SetTarget::Fd(a[0] as i32), super::vattr::SetAttr { flags: Some(a[1] as u32), ..Default::default() }, Call::Chflags),
            sys::CHOWN | sys::LCHOWN | sys::FCHOWN | sys::FCHOWNAT => self.darwin_chown(m, raw, a),
            sys::TRUNCATE => self.darwin_truncate(m, a[0], a[1] as i64),
            sys::MKFIFO | sys::MKFIFOAT | sys::MKNOD | sys::MKNODAT => {
                self.darwin_unimplemented("mkfifo and mknod (no named FIFO or device nodes in the filesystems here)".into());
                Err(Errno::EOPNOTSUPP)
            }
            sys::UTIMES => self.darwin_utimes(m, cwd as i32, a[0], a[1]),
            sys::FUTIMES => self.darwin_utimes(m, a[0] as i32, 0, a[1]),
            sys::GETDIRENTRIES64 => self.darwin_getdirentries64(m, a[0] as i32, a[1], a[2], a[3]),
            sys::GETDIRENTRIES => self.darwin_getdirentries(m, a[0] as i32, a[1], a[2], a[3]),
            // A directory's offset is where its next entry is read from;
            // a vnode's lseek is its knotes' NOTE_NONE (what it may read
            // changed).
            sys::LSEEK => {
                let Ok(file) = self.fds.get(a[0] as i32) else { return None };
                let ty = file.handle.metadata().map(|md| md.file_type);
                let dir = ty == Ok(crate::vfs::FileType::Directory);
                if !dir && (ty != Ok(crate::vfs::FileType::Regular) || a[2] > 2) {
                    return None;
                }
                let r = file.seek(a[1] as i64, a[2] as u32);
                if let Ok(pos) = r {
                    if dir {
                        file.set_dir_cursor(pos as usize);
                    }
                    if crate::vnote::any() {
                        if let Some(key) = self.darwin_vnote_key(&file) {
                            crate::vnote::post(key, crate::vnote::note::NONE);
                        }
                    }
                }
                r
            }
            _ => return None,
        })
    }

    /// `truncate(path, length)`: `truncate_validate_common`, then the file's
    /// size set.
    /// NAMEI_NOFOLLOW_ANY's check of the path at `path` from directory
    /// `fd` (Darwin's numbering), its last component not followed.
    /// `lookup_validate_creation_path` for a name being made that is not to
    /// be a directory: with a trailing slash, where nothing is, ENOENT.
    fn darwin_creating_ok(&mut self, m: &GuestMem<'_>, fd: u64, path: u64) -> Result<(), Errno> {
        if self.darwin_slash_creation(m, fd, path) {
            return Err(Errno::ENOENT);
        }
        Ok(())
    }

    /// The same for a rename's new name, unless what moves is a directory
    /// (`WILLBEDIR`).
    fn darwin_renaming(&mut self, m: &GuestMem<'_>, from_fd: u64, from: u64, to_fd: u64, to: u64) -> Result<(), Errno> {
        if !self.darwin_is_dir(m, from_fd, from) && self.darwin_slash_creation(m, to_fd, to) {
            return Err(Errno::ENOENT);
        }
        Ok(())
    }

    /// `chown`, `lchown`, `fchown` and `fchownat` (`vn_chown_internal`):
    /// the file looked up as the call names it; an owner and group of -1
    /// (VNOVAL) each set nothing, which needs no authorization and changes
    /// nothing. Another owner or group is reported: the filesystems here
    /// keep none.
    fn darwin_chown(&mut self, m: &GuestMem<'_>, raw: u64, a: &[u64; 6]) -> Result<u64, Errno> {
        const VNOVAL: u32 = u32::MAX;
        let cwd = super::bsd::AT_FDCWD as u64;
        let (uid, gid) = match raw {
            sys::FCHOWNAT => (a[2] as u32, a[3] as u32),
            _ => (a[1] as u32, a[2] as u32),
        };
        // vn_chown_internal: the owner's MAC check, once the file is found.
        let found = match raw {
            sys::FCHOWN => {
                let file = self.fds.get(a[0] as i32)?;
                if self.darwin_vnode_of(&file).is_none() {
                    return Err(Errno::EINVAL);
                }
                self.darwin_sb_fd_vnode(a[0] as i32)
            }
            _ => {
                let (fd, path, follow, nofollow_any) = match raw {
                    sys::CHOWN => (cwd, a[0], true, false),
                    sys::LCHOWN => (cwd, a[0], false, false),
                    _ => {
                        let flag = a[4] as u32 as u64;
                        if flag & !(AT_SYMLINK_NOFOLLOW | AT_SYMLINK_NOFOLLOW_ANY) != 0 {
                            return Err(Errno::EINVAL);
                        }
                        (a[0], a[1], flag & (AT_SYMLINK_NOFOLLOW | AT_SYMLINK_NOFOLLOW_ANY) == 0, flag & AT_SYMLINK_NOFOLLOW_ANY != 0)
                    }
                };
                let found = self.darwin_sb_namei(m, fd, path, follow, nofollow_any)?.found();
                if nofollow_any {
                    self.darwin_no_link_on_the_way(m, a[0], a[1])?;
                }
                let abs = self.path_io().at_path(m, dirfd(fd) as i32, path)?;
                if follow {
                    self.vfs.metadata(&abs)?;
                } else {
                    self.vfs.metadata_nofollow(&abs)?;
                }
                found
            }
        };
        if let Some(f) = found {
            let e = self.darwin_mac_check_vnode_setowner(f.sb());
            if e != 0 {
                return Err(super::errno::errno_of(e as i32));
            }
        }
        let set = super::vattr::SetAttr { uid: (uid != VNOVAL).then_some(uid), gid: (gid != VNOVAL).then_some(gid), ..Default::default() };
        let target = match raw {
            sys::FCHOWN => SetTarget::Fd(a[0] as i32),
            sys::CHOWN => SetTarget::Path { dirfd: dirfd(cwd) as i32, path: a[0], follow: true },
            sys::LCHOWN => SetTarget::Path { dirfd: dirfd(cwd) as i32, path: a[0], follow: false },
            _ => SetTarget::Path { dirfd: dirfd(a[0]) as i32, path: a[1], follow: a[4] as u32 as u64 & (AT_SYMLINK_NOFOLLOW | AT_SYMLINK_NOFOLLOW_ANY) == 0 },
        };
        self.darwin_setattr(m, target, set, Call::Chown)
    }

    /// The file a call that changes attributes names, found: its canonical
    /// path (its last link not followed where the call does not follow
    /// it), its attributes and its open description.
    fn darwin_setattr_target(&mut self, m: &GuestMem<'_>, t: &SetTarget) -> Result<(String, crate::vfs::Metadata, Option<std::sync::Arc<crate::file::OpenFile>>), Errno> {
        match *t {
            SetTarget::Fd(fd) => {
                let file = self.fds.get(fd)?;
                if self.darwin_vnode_of(&file).is_none() {
                    return Err(Errno::EINVAL);
                }
                let md = file.handle.metadata()?;
                Ok((super::vattr::vnode_path(&self.vfs, &file.path, &md), md, Some(file)))
            }
            SetTarget::Path { dirfd, path, follow } => {
                let abs = self.path_io().at_path(m, dirfd, path)?;
                let md = if follow { self.vfs.metadata(&abs)? } else { self.vfs.metadata_nofollow(&abs)? };
                let canon = if !follow && md.file_type == crate::vfs::FileType::Symlink {
                    let dir = self.vfs.canonical(&crate::vfs::parent_of(&abs));
                    let name = crate::vfs::basename(&abs);
                    if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") }
                } else {
                    self.vfs.canonical(&abs)
                };
                Ok((canon, md, None))
            }
        }
    }

    /// A file's owner, group, mode or flags set as `call` sets them, its
    /// MAC check passed: `vnode_authattr` (its EACCES chmod's EPERM), then
    /// `vnode_authorize` of what the change needs (chmod's always, the
    /// others' when it needs anything; chflags' disregarding the flags it
    /// may change; chmod's and chown's EACCES their EPERM), then
    /// `vnode_setattr`: EROFS on a read-only volume, the flags but the
    /// superuser's unsupported ones, and APFS's UF_COMPRESSED, which goes
    /// with a file's compressed data: one that has none does not take it
    /// (measured on a Mac's APFS: the call succeeds, the flag is not set),
    /// and taking it from one that has is not modelled. What is set is
    /// recorded.
    pub(crate) fn darwin_setattr(&mut self, m: &GuestMem<'_>, target: SetTarget, mut set: super::vattr::SetAttr, call: Call) -> Result<u64, Errno> {
        let (canon, old, file) = self.darwin_setattr_auth(m, &target, &mut set, call, 0)?;
        self.darwin_setattr_apply(&canon, old, file.as_deref(), set, call)
    }

    /// [`Kernel::darwin_setattr`]'s checks, `extra` rights (setattrlist's
    /// Finder Info) added to what `vnode_authattr` asks: the file's
    /// canonical path, its attributes, and its open description.
    pub(crate) fn darwin_setattr_auth(&mut self, m: &GuestMem<'_>, target: &SetTarget, set: &mut super::vattr::SetAttr, call: Call, extra: u32) -> Result<(String, super::vattr::Owned, Option<std::sync::Arc<crate::file::OpenFile>>), Errno> {
        use super::vauth::kauth;
        let (canon, md, file) = self.darwin_setattr_target(m, target)?;
        if file.as_ref().is_some_and(|f| f.handle.is_host_stdio()) {
            self.darwin_unimplemented(format!("{} of the host's standard stream {canon}", call.name()));
            return Err(Errno::EOPNOTSUPP);
        }
        let handle = file.as_ref().map(|f| f.handle.as_ref());
        // (a descriptor's vnode on the mount it was opened on)
        let on = file.as_ref().map_or_else(|| super::kern::mount_of(&canon), |f| super::kern::mount_of_file(f));
        let old = match super::vattr::of_on(&self.vfs, on, &canon, &md, handle) {
            Ok(o) => o,
            Err(why) => {
                self.darwin_unimplemented(why);
                return Err(Errno::EIO);
            }
        };
        let cred = self.dtask.cred.clone();
        let eperm = |e: Errno| if e == Errno::EACCES { Errno::EPERM } else { e };
        let action = match super::vattr::authattr(&cred, &old, set) {
            Ok(a) => a | extra,
            Err(e) if matches!(call, Call::Chmod | Call::Utimes(false)) => return Err(eperm(e)),
            Err(e) => return Err(e),
        };
        if call == Call::Chmod || action != 0 {
            let node = super::vauth::Node { vtype: md.file_type, attrs: Ok(old), mnt_flags: super::vattr::device_mnt_flags_on(on, &canon) };
            let action = if call == Call::Chflags { action | kauth::NOIMMUTABLE } else { action };
            match self.darwin_authorize(&cred, &node, None, action) {
                Ok(()) => {}
                Err(e) if matches!(call, Call::Chmod | Call::Chown | Call::Utimes(false)) => return Err(eperm(e)),
                Err(e) => return Err(e),
            }
        }
        Ok((canon, old, file))
    }

    /// `vnode_setattr` of what `set` asks of the file at canonical `canon`
    /// with attributes `old` (open as `file`, whose vnode is on the mount
    /// it was opened on), its checks passed.
    pub(crate) fn darwin_setattr_apply(&mut self, canon: &str, old: super::vattr::Owned, file: Option<&crate::file::OpenFile>, set: super::vattr::SetAttr, call: Call) -> Result<u64, Errno> {
        self.darwin_setattr_apply_times(canon, old, file, set, call, None, None).map(|_| 0)
    }

    /// [`Kernel::darwin_setattr_apply`] with the access and modification
    /// times the call sets: a filesystem that writes attributes as a
    /// Darwin volume does (a volume of the disk0 image served live) is
    /// given them all in one `VNOP_SETATTR`, whatever they change, and
    /// `true` comes back; else the owner, group, mode and flags are
    /// recorded when they change, and the caller sets the times.
    pub(crate) fn darwin_setattr_apply_times(&mut self, canon: &str, old: super::vattr::Owned, file: Option<&crate::file::OpenFile>, set: super::vattr::SetAttr, call: Call, atime: Option<(i64, u32)>, mtime: Option<(i64, u32)>) -> Result<bool, Errno> {
        use super::vattr::flags as vf;
        let canon = canon.to_string();
        let handle = file.map(|f| f.handle.as_ref());
        let on = file.map_or_else(|| super::kern::mount_of(&canon), super::kern::mount_of_file);
        if super::vattr::device_mnt_flags_on(on, &canon) & super::vauth::mnt::RDONLY != 0 {
            return Err(Errno::EROFS);
        }
        let va = crate::vfs::VnodeAttrs { uid: set.uid, gid: set.gid, mode: set.mode.map(|m| m & super::vattr::ALLPERMS), flags: set.flags, atime, mtime };
        let written = match handle {
            Some(h) => h.vnode_setattr(&va),
            None => self.vfs.vnode_setattr(&canon, &va)?,
        };
        if let Some(r) = written {
            return r.map(|()| true);
        }
        let attrs = set.uid.is_some() || set.gid.is_some() || set.mode.is_some() || set.flags.is_some();
        if attrs && on.fs == super::kern::Fs::Devfs {
            self.darwin_unimplemented(format!("{} of devfs node {canon} (devfs_setattr)", call.name()));
            return Err(Errno::EOPNOTSUPP);
        }
        let mut new = old;
        if let Some(f) = set.flags {
            let f = f & (vf::SF_SUPPORTED | vf::UF_SETTABLE);
            if old.flags & vf::UF_COMPRESSED != 0 && f & vf::UF_COMPRESSED == 0 {
                self.darwin_unimplemented(format!("clearing UF_COMPRESSED of {canon} (APFS's decompression of its data)"));
                return Err(Errno::EOPNOTSUPP);
            }
            new.flags = (f & !vf::UF_COMPRESSED) | (old.flags & vf::UF_COMPRESSED);
        }
        if let Some(mode) = set.mode {
            new.mode = mode & super::vattr::ALLPERMS;
        }
        if let Some(uid) = set.uid {
            new.uid = uid;
        }
        if let Some(gid) = set.gid {
            new.gid = gid;
        }
        if new != old {
            if let Err(why) = super::vattr::record(&self.vfs, &canon, handle, &new) {
                self.darwin_unimplemented(why);
                return Err(Errno::EIO);
            }
        }
        Ok(false)
    }

    pub(crate) fn darwin_no_link_on_the_way(&mut self, m: &GuestMem<'_>, fd: u64, path: u64) -> Result<(), Errno> {
        const MAXPATHLEN: usize = 1024;
        let raw = m.read_cstr(path, MAXPATHLEN)?;
        let given = std::str::from_utf8(&raw).map_err(|_| Errno::EINVAL)?;
        let pio = self.path_io();
        let base = if given.starts_with('/') { "/".to_string() } else { pio.at_path_str(dirfd(fd) as i32, ".")? };
        super::attrcall::no_link_on_the_way(&pio, &base, given, false)
    }

    fn darwin_truncate(&mut self, m: &mut GuestMem<'_>, path: u64, len: i64) -> Result<u64, Errno> {
        if len < 0 {
            return Err(Errno::EINVAL);
        }
        let fd = self.canonical(m, nr::OPENAT, [dirfd(super::bsd::AT_FDCWD as u64), path, crate::fs::oflags::O_WRONLY | 0x8_0000, 0, 0, 0])?;
        let r = self.canonical(m, nr::FTRUNCATE, [fd, len as u64, 0, 0, 0, 0]);
        let _ = self.fds.close(fd as i32);
        r
    }

    /// `utimes(path, tptr)` and `futimes(fd, tptr)`: two timevals, or now
    /// (`getutimes`: `microtime`, so whole microseconds).
    fn darwin_utimes(&mut self, m: &mut GuestMem<'_>, dirfd: i32, path: u64, tptr: u64) -> Result<u64, Errno> {
        let (atime, mtime) = if tptr == 0 {
            let (s, ns) = (self.clock)();
            let us = ns as u32 / 1000 * 1000;
            (Some((s as i64, us)), Some((s as i64, us)))
        } else {
            let tv = |at: u64| -> Result<(i64, u32), Errno> {
                let (s, us) = (m.read_u64(at)? as i64, m.read_u32(at + 8)? as i32);
                // setutimes takes the microseconds as they are; a time
                // with more than a second of them has no nanoseconds here.
                if !(0..1_000_000).contains(&us) {
                    return Err(Errno::EINVAL);
                }
                Ok((s, us as u32 * 1000))
            };
            (Some(tv(tptr)?), Some(tv(tptr + 16)?))
        };
        // setutimes: the owner or root may set any times, anyone allowed to
        // write the file the time now.
        let target = if path == 0 { SetTarget::Fd(dirfd) } else { SetTarget::Path { dirfd, path, follow: true } };
        let mut set = super::vattr::SetAttr { times: true, utimes_null: tptr == 0, ..Default::default() };
        let (canon, old, file) = self.darwin_setattr_auth(m, &target, &mut set, Call::Utimes(tptr == 0), 0)?;
        if self.darwin_setattr_apply_times(&canon, old, file.as_deref(), set, Call::Utimes(tptr == 0), atime, mtime)? {
            return Ok(0);
        }
        self.path_io().set_times_at(m, dirfd, path, atime, mtime, true)
    }

    /// `getdirentries_common`'s checks: a readable descriptor of a
    /// directory, and the buffer's size at most GETDIRENTRIES_MAXBUFSIZE.
    fn darwin_readdir_file(&mut self, fd: i32, bufsize: u64) -> Result<(std::sync::Arc<crate::file::OpenFile>, u64), Errno> {
        let file = self.fds.get(fd)?;
        if !file.readable {
            return Err(Errno::EBADF);
        }
        let bufsize = bufsize.min(GETDIRENTRIES_MAXBUFSIZE);
        if file.handle.metadata()?.file_type != crate::vfs::FileType::Directory {
            return Err(Errno::EINVAL);
        }
        if let Some(what) = super::kern::unmodelled_files_on(super::kern::mount_of_file(&file), &file.path, true) {
            self.darwin_unimplemented(format!("reading the directory {}: {what}", file.path));
            return Err(Errno::EIO);
        }
        Ok((file, bufsize))
    }

    /// `VNOP_READDIR` without extended entries, as the filesystems here
    /// answer it: from the directory's offset, each entry whose 32-bit
    /// `struct dirent` still fits in `room` bytes, handed to `put`; EINVAL
    /// when not even the first fits. The offset it started at, the one past
    /// them (which [`Self::darwin_readdir_done`] moves to once they are
    /// copied out), and whether the end was reached, come back.
    fn darwin_readdir(file: &crate::file::OpenFile, room: usize, mut put: impl FnMut(&crate::vfs::DirEntry)) -> Result<(usize, usize, bool), Errno> {
        // bindfs_readdir, for its mount's root and the directories in it:
        // the lower directory read into 3/8 of the room (`3 * MIN(resid,
        // 87371) / 8`), its "." of the root and ".." of either made
        // BIND_ROOT_INO.
        let mnt = super::kern::mount_of_file(file);
        let bind = matches!(mnt.fs, super::kern::Fs::Bindfs { .. }).then(|| file.path == mnt.on).filter(|&root| root || crate::vfs::parent_of(&file.path) == mnt.on);
        let room = if bind.is_some() { 3 * room.min(87371) / 8 } else { room };
        let loff = file.dir_cursor();
        let mut used = 0;
        let mut at = loff;
        let eof = loop {
            let Some(e) = file.dir_entry(at)? else {
                break true;
            };
            let dl = dirent_len(e.name.len());
            if used + dl > room {
                break false;
            }
            used += dl;
            match bind {
                Some(root) if (root && e.name == ".") || e.name == ".." => put(&crate::vfs::DirEntry { ino: super::kern::BIND_ROOT_INO, ..e }),
                _ => put(&e),
            }
            at += 1;
        };
        // A buffer too small for the next entry (VNOP_READDIR's EINVAL).
        if at == loff && !eof {
            return Err(Errno::EINVAL);
        }
        Ok((loff, at, eof))
    }

    /// The directory's offset past what was read.
    fn darwin_readdir_done(file: &crate::file::OpenFile, at: usize) {
        file.set_dir_cursor(at);
        let _ = file.seek(at as i64, 0);
    }

    /// `getdirentries64(fd, buf, bufsize, position)`, as `vnode_readdir64`
    /// does for a filesystem without extended readdir: the 32-bit dirents
    /// that fit in 3/8 of the buffer, each made a `struct direntry`.
    fn darwin_getdirentries64(&mut self, m: &mut GuestMem<'_>, fd: i32, buf: u64, ubufsize: u64, position: u64) -> Result<u64, Errno> {
        let bufsize = if ubufsize >= GETDIRENTRIES64_EXTENDED_BUFSIZE { ubufsize - 4 } else { ubufsize };
        let (file, bufsize) = self.darwin_readdir_file(fd, bufsize)?;
        let room = 3 * (bufsize.min(87371) as usize) / 8;
        let mut out = Vec::new();
        let (loff, at, eof) = Self::darwin_readdir(&file, room, |e| {
            let name = e.name.as_bytes();
            let rec = dirent64_len(name.len());
            let mut r = vec![0u8; rec];
            r[0..8].copy_from_slice(&e.ino.to_le_bytes());
            r[16..18].copy_from_slice(&(rec as u16).to_le_bytes());
            r[18..20].copy_from_slice(&(name.len() as u16).to_le_bytes());
            r[20] = e.file_type.dirent_type();
            r[21..21 + name.len()].copy_from_slice(name);
            out.extend_from_slice(&r);
        })?;
        m.write(buf, &out)?;
        Self::darwin_readdir_done(&file, at);
        m.write_u64(position, loff as u64)?;
        if ubufsize >= GETDIRENTRIES64_EXTENDED_BUFSIZE {
            m.write_u32(buf + bufsize, if eof { GETDIRENTRIES64_EOF } else { 0 })?;
        }
        Ok(out.len() as u64)
    }

    /// `getdirentries(fd, buf, count, basep)`: `VNOP_READDIR`'s 32-bit
    /// dirents themselves, in the whole buffer, and the offset they were
    /// read from as a long.
    fn darwin_getdirentries(&mut self, m: &mut GuestMem<'_>, fd: i32, buf: u64, count: u64, basep: u64) -> Result<u64, Errno> {
        let (file, bufsize) = self.darwin_readdir_file(fd, count as u32 as u64)?;
        let mut out = Vec::new();
        let (loff, at, _) = Self::darwin_readdir(&file, bufsize as usize, |e| {
            let name = e.name.as_bytes();
            let rec = dirent_len(name.len());
            let mut r = vec![0u8; rec];
            r[0..4].copy_from_slice(&(e.ino as u32).to_le_bytes());
            r[4..6].copy_from_slice(&(rec as u16).to_le_bytes());
            r[6] = e.file_type.dirent_type();
            r[7] = name.len() as u8;
            r[8..8 + name.len()].copy_from_slice(name);
            out.extend_from_slice(&r);
        })?;
        m.write(buf, &out)?;
        Self::darwin_readdir_done(&file, at);
        m.write_u64(basep, loff as u64)?;
        Ok(out.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_xnus_sizes() {
        // A one-character name: 32 bytes as a direntry, 16 as a dirent.
        assert_eq!(dirent64_len(1), 32);
        assert_eq!(dirent_len(1), 12);
        assert_eq!(dirent64_len(11), 40);
    }
}

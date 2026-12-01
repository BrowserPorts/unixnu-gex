//! `unmount(2)` (xnu-10063.141.1 `bsd/vfs/vfs_syscalls.c` 2628-3050):
//! `unmount`, `safedounmount` and `dounmount`, with `vflush`'s check of the
//! vnodes in use (`bsd/vfs/vfs_subr.c`, [`super::vnuse`]) and each
//! filesystem's `VFS_UNMOUNT`: APFS's (`apfs_vfsop_unmount`,
//! [`super::disknode::unmount`]), devfs's `devfs_unmount` and bindfs's
//! `bindfs_unmount` (`bsd/miscfs/bindfs/bind_vfsops.c`).
//!
//! A shutdown's forced unmounts are [`super::reboot`]'s.

use super::bsd::dirfd;
use super::kern::{self, Fs, Mount};
use crate::errno::Errno;
use crate::syscalls::Kernel;
use crate::GuestMem;

/// `ROLE_ACCOUNT_UNMOUNT_ENTITLEMENT`: the lookup in the kernel's context,
/// and no check of who mounted it.
pub const ROLE_ACCOUNT_UNMOUNT_ENTITLEMENT: &str = "com.apple.private.vfs.role-account-unmount";

/// `BINDFS_ENTITLEMENT`.
const BINDFS_ENTITLEMENT: &str = "com.apple.private.bindfs-allow";

/// `unmount(2)`'s flags (`bsd/sys/mount.h`).
pub const MNT_NOBLOCK: u32 = 0x0002_0000;
pub const MNT_FORCE: u32 = 0x0008_0000;
const MNT_RDONLY: u32 = 0x1;
const MNT_ROOTFS: u32 = 0x4000;

/// `mnt_lflag`'s `MNT_LNOTRESP`, and `MNT_LNOSUB` as `dounmount`'s flags
/// carry it for a submount (`bsd/sys/mount_internal.h`).
const MNT_LNOTRESP: u32 = 0x1;
const MNT_LNOSUB: u32 = 0x200;

/// `mnt_kern_flag`'s `MNTK_PERMIT_UNMOUNT` and `MNTK_BACKS_ROOT`.
const MNTK_PERMIT_UNMOUNT: u32 = 0x400;
const MNTK_BACKS_ROOT: u32 = 0x4000;

/// `MNT_WAIT`.
const MNT_WAIT: u32 = 1;

impl Kernel {
    /// `unmount(path, flags)`: the path looked up, followed (in the
    /// kernel's context for a task with the role account's entitlement,
    /// without Sandbox's lookup checks); a vnode that is not a mount's root
    /// (`VROOT`) is EINVAL; `mac_mount_check_umount`; then
    /// [`Kernel::darwin_safedounmount`].
    pub(crate) fn darwin_unmount(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        // The mount list every process reads: in the page the system's,
        // held for the call.
        let _system = super::mountlist::hold();
        let flags = a[1] as u32;
        let entitled = self.darwin_entitled(ROLE_ACCOUNT_UNMOUNT_ENTITLEMENT);
        let cwd = super::bsd::AT_FDCWD as u64;
        if !entitled {
            self.darwin_sb_namei(m, cwd, a[0], true, false)?;
        }
        let abs = self.path_io().at_path(m, dirfd(cwd) as i32, a[0])?;
        self.vfs.metadata(&abs)?;
        let at = self.vfs.canonical(&abs);
        let mnt = kern::mount_of(&at);
        if mnt.on != at {
            return Err(Errno::EINVAL);
        }
        // mac_mount_check_umount: the kernel's context has no sandbox.
        if !entitled {
            if mnt.flags() & MNT_ROOTFS != 0 {
                self.darwin_unimplemented(format!("Sandbox's file-unmount check of the root's mount ({}), whose vfs_vnodecovered is none", mnt.on));
                return Err(Errno::EIO);
            }
            let v = self.darwin_covered_vnode(mnt)?;
            let e = self.darwin_mac_check_mount_umount(v, kern::fs_name(mnt));
            if e != 0 {
                return Err(super::errno::errno_of(e as i32));
            }
        }
        self.darwin_safedounmount(mnt, flags, entitled)
    }

    /// `safedounmount(mp, flags, ctx)`: EBUSY for a mount not responding
    /// with `MNT_NOBLOCK` and without `MNT_FORCE`; unless the task has the
    /// role account's entitlement, or the mount permits it
    /// (`MNTK_PERMIT_UNMOUNT`) and this is not forced, only the user who
    /// mounted it or root (EPERM); EBUSY for the root, a system mount
    /// (`MNTK_SYSTEM`) and a mount backing the root's image
    /// (`MNTK_BACKS_ROOT`); then [`Kernel::darwin_dounmount`].
    fn darwin_safedounmount(&mut self, mnt: &'static Mount, flags: u32, entitled: bool) -> Result<u64, Errno> {
        let (lflag, kern_flag, mnt_flag) = {
            let s = mnt.state();
            (s.lflag, s.kern_flag, s.flags)
        };
        if lflag & MNT_LNOTRESP != 0 && flags & MNT_NOBLOCK != 0 && flags & MNT_FORCE == 0 {
            return Err(Errno::EBUSY);
        }
        if !entitled && !(kern_flag & MNTK_PERMIT_UNMOUNT != 0 && flags & MNT_FORCE == 0) && mnt.owner != self.dtask.cred.uid {
            self.darwin_suser()?;
        }
        if mnt_flag & MNT_ROOTFS != 0 || kern_flag & kern::MNTK_SYSTEM != 0 {
            if mnt_flag & MNT_ROOTFS == 0 {
                self.darwin_unimplemented(format!("the kernel's printf \"attempt to unmount a system mount ({}), will return EBUSY\" (the kernel's message buffer)", mnt.on));
            }
            return Err(Errno::EBUSY);
        }
        if kern_flag & MNTK_BACKS_ROOT != 0 {
            return Err(Errno::EBUSY);
        }
        self.darwin_dounmount(mnt, flags, entitled)
    }

    /// `dounmount(mp, flags, 1, ctx)`: EBUSY for a mount being mounted or
    /// unmounted; then `MNT_LFORCE` for a forced one, `MNTK_UNMOUNT`,
    /// `MNT_LUNMOUNT`, `MNT_ASYNC` cleared; a forced one's submounts
    /// unmounted first (unless this is one); the mount generation moved.
    /// Not forced: `ubc_umount` pushes each file's dirty pages, and a
    /// writable mount's `VFS_SYNC(MNT_WAIT)`. `vflush` with `SKIPSWAP`,
    /// `SKIPSYSTEM` and `SKIPROOT`: a vnode in use (its open files, working
    /// directories, mappings and running programs, [`super::vnuse`], and the
    /// directory a submount covers) is EBUSY unless forced, the mount as it
    /// was; the others reclaimed. Then its filesystem's `VFS_UNMOUNT`
    /// (whose error leaves the mount as it was), the device's close
    /// (`VNOP_CLOSE` of an APFS volume's, `VFC_VFSLOCALARGS`),
    /// `mount_list_remove`, the covered directory uncovered (lookups reach
    /// it again, in every process), `MNT_LDEAD`, and `NOTE_WRITE` to the
    /// directory holding the mount point. (`fsevent_unmount` has no fsevents
    /// client to tell, `IOBSDMountChange` keeps a kernel core file a
    /// RELEASE kernel has none of, the `VQ_UNMOUNT` event has no EVFILT_FS
    /// knote to reach, and the name cache holds nothing to purge.)
    fn darwin_dounmount(&mut self, mnt: &'static Mount, flags: u32, entitled: bool) -> Result<u64, Errno> {
        let forced = flags & MNT_FORCE != 0;
        // Two mounts on one directory, the lower uncovered by the upper's
        // unmount: one mount per path here.
        if kern::mounts().iter().any(|o| !std::ptr::eq(*o, mnt) && o.on == mnt.on) {
            self.darwin_unimplemented(format!("unmounting the upper of two mounts on {} (the lower's files uncovered)", mnt.on));
            return Err(Errno::EIO);
        }
        // Its root vnode's inode, which vflush skips (SKIPROOT).
        let root = self.vfs.metadata(mnt.on)?.ino;
        {
            let mut st = mnt.state();
            if st.lflag & (kern::MNT_LUNMOUNT | kern::MNT_LMOUNT) != 0 {
                return Err(Errno::EBUSY);
            }
            if forced {
                st.lflag |= kern::MNT_LFORCE;
            }
            st.kern_flag |= kern::MNTK_UNMOUNT;
            st.lflag |= kern::MNT_LUNMOUNT;
            st.flags &= !kern::MNT_ASYNC;
        }
        let undo = |mnt: &Mount| {
            let mut st = mnt.state();
            st.kern_flag &= !kern::MNTK_UNMOUNT;
            st.lflag &= !(kern::MNT_LUNMOUNT | kern::MNT_LFORCE);
        };
        if forced && flags & MNT_LNOSUB == 0 {
            self.darwin_unmount_submounts(mnt, flags | MNT_LNOSUB, entitled);
        }
        kern::bump_mount_generation();
        if !forced {
            // ubc_umount: each file's dirty pages pushed (UBC_PUSHALL).
            super::pagecache::charge(super::pagecache::sync_mount(mnt, false));
            if mnt.flags() & MNT_RDONLY == 0 {
                self.darwin_vfs_sync(mnt, MNT_WAIT);
            }
        }
        // vflush(mp, NULLVP, SKIPSWAP | SKIPSYSTEM | SKIPROOT | lflags).
        let covering = kern::mounts().iter().filter(|s| !std::ptr::eq(**s, mnt) && s.flags() & MNT_ROOTFS == 0 && std::ptr::eq(kern::covered_mount(s), mnt)).count() as u64;
        let busy = super::vnuse::in_use(mnt.fsid, root) + covering;
        if busy > 0 {
            if !forced {
                undo(mnt);
                return Err(Errno::EBUSY);
            }
            self.darwin_unimplemented(format!("the forced unmount of the volume on {}: vflush's FORCECLOSE of its {busy} vnodes in use, which then answer as dead ones", mnt.on));
        }
        super::pagecache::charge(super::pagecache::vflush(mnt));
        // The root's own use, which its filesystem's unmount asks of it.
        let root_used = super::vnuse::in_use(mnt.fsid, u64::MAX) > super::vnuse::in_use(mnt.fsid, root);
        // VFS_UNMOUNT.
        match mnt.fs {
            Fs::Devfs => {
                self.darwin_unimplemented(format!("devfs_unmount of {}: its vflush of the device nodes in use, whose opens are not counted as their vnodes' uses", mnt.on));
                if !forced {
                    undo(mnt);
                    return Err(Errno::EBUSY);
                }
                mnt.state().flags &= !kern::MNT_LOCAL;
            }
            Fs::Bindfs { .. } => {
                // bindfs_unmount: the caller entitled, or root (in the
                // role account's kernel context, root).
                if !self.darwin_task_entitled(BINDFS_ENTITLEMENT) && !entitled && self.dtask.cred.uid != 0 {
                    undo(mnt);
                    return Err(Errno::EPERM);
                }
                // vflush(mp, rootvp, flags) found nothing else in use; the
                // root in use besides bindfs_mount's own reference.
                if root_used && !forced {
                    undo(mnt);
                    return Err(Errno::EBUSY);
                }
                mnt.state().flags &= !kern::MNT_LOCAL;
            }
            Fs::Apfs => {
                if root_used && !forced {
                    self.darwin_unimplemented(format!("apfs_vfsop_unmount of the volume on {} with its root directory in use (its vflush of the root, K 0x66c8214)", mnt.on));
                    undo(mnt);
                    return Err(Errno::EBUSY);
                }
                // A writable mount of a volume the kernel's container in the
                // disk0 image holds read-write: apfs_vfsop_unmount's writes.
                if let Some(i) = kern::mount_volume(mnt).filter(|_| mnt.state().apfs_ro == Some(false)) {
                    if super::disknode::holds_rw(i) {
                        let r = if forced { super::disknode::unmount_forced(i) } else { super::disknode::unmount(i) };
                        if let Err(why) = r {
                            self.darwin_unimplemented(format!("the unmount of the volume on {}: {why}", mnt.on));
                            undo(mnt);
                            return Err(Errno::EIO);
                        }
                    }
                }
                // The device mount_common opened, closed (VNOP_CLOSE).
                if let kern::From::Volume(i) = mnt.from {
                    let made_here = kern::every_mount_here().iter().position(|m| std::ptr::eq(*m, mnt)).is_some_and(|at| at >= kern::boot_mount_count());
                    match super::storage::minor_of(super::storage::Media::Volume(i)) {
                        Some(minor) if made_here => self.darwin_mount_close(minor, mnt.state().from_name.as_deref().unwrap_or(mnt.on)),
                        _ => self.darwin_unimplemented(format!("the close of the device the boot's mount of the volume on {} holds open", mnt.on)),
                    }
                }
            }
        }
        kern::mount_list_remove(mnt);
        // The covered directory's v_mountedhere cleared: its lookups reach
        // it again, in every process's file system.
        self.vfs.system_unmount(mnt.on);
        if crate::vnote::any() {
            let parent = crate::vfs::parent_of(mnt.on);
            if let Ok((Some(key), _)) = self.vfs.watch_target(&parent, true).and_then(|(fs, rel)| fs.watch_key(&rel)) {
                crate::vnote::post(key, crate::vnote::note::WRITE);
            }
        }
        Ok(0)
    }

    /// `dounmount_submounts(mp, flags, ctx)`: the mounts after it in the
    /// list whose covered vnode is on it or on one of those already found,
    /// unmounted from the last found (`dounmount` with `flags`), errors let
    /// be.
    fn darwin_unmount_submounts(&mut self, mnt: &'static Mount, flags: u32, entitled: bool) {
        let list = kern::mounts();
        let Some(at) = list.iter().position(|m| std::ptr::eq(*m, mnt)) else { return };
        let mut found: Vec<&'static Mount> = vec![mnt];
        for &smp in &list[at + 1..] {
            if smp.flags() & MNT_ROOTFS != 0 {
                continue;
            }
            let under = kern::covered_mount(smp);
            if found.iter().any(|m| std::ptr::eq(*m, under)) {
                found.push(smp);
            }
        }
        for &smp in found[1..].iter().rev() {
            let _ = self.darwin_dounmount(smp, flags, entitled);
        }
    }
}

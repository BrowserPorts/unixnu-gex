//! The calls of the `getattrlist` family: finding the vnode, building its
//! attributes from the namespace, and handing the reply to the caller.
//! The buffer layout is [`super::attrlist`]'s.

use super::attrlist::{self as al, dir, ext, file, fsopt, vol, AttrList, AttrSet, Reply, VolCaps, VolInfo, Vn};
use super::bsd::dirfd;
use super::kern::{mount_of, vfsstat, Mount};
use crate::errno::Errno;
use crate::syscalls::{Kernel, PathIo};
use crate::vfs::{FileType, Metadata};
use crate::GuestMem;

/// `VT_APFS`: `v_tag` of an APFS vnode.
const VT_APFS: u32 = 25;

/// `ATTR_CMN_SCRIPT` of a vnode whose filesystem names none
/// (`kTextEncodingMacUnicode`).
const ENCODING: u32 = 0x7e;

/// `va_write_gencount` of a file nobody has written to since the volume
/// was made. Measured on a Mac's APFS (macOS 27.0.1, 26A434) for files
/// and directories of a sealed system volume.
const GEN_COUNT: u32 = 1;

/// `va_dataprotect_class` of files on the system volume. Measured on the
/// same Mac's APFS (class C).
const DATAPROTECT: u32 = 3;

/// `va_iosize` APFS gives a file or directory. Measured.
const VNODE_IOSIZE: u32 = 4096;

/// `f_fssubtype`. Measured on the same volume.
pub const APFS_FSSUBTYPE: u32 = 1;

/// What of a volume's superblock `apfs_vfsop_getattr` makes its
/// capabilities of: its role, incompatible and read-only-compatible
/// features, `apfs_fs_flags`, and whether it has a volume group
/// (`apfs_volume_group_id` not null).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsFacts {
    pub role: u16,
    pub incompat: u64,
    pub ro_compat: u64,
    pub fs_flags: u64,
    pub grouped: bool,
}

/// The volume capabilities `apfs_vfsop_getattr` gives a mount
/// (`f_capabilities`, 0xfffffff0066c9b3c..0xfffffff0066c9be0), before
/// XNU adds its own: the format word 0x009b6fdf with, flipped in,
/// `VOL_CAP_FMT_VOL_GROUPS` for a System or Data volume in a volume group,
/// `VOL_CAP_FMT_CASE_SENSITIVE` for a case-insensitive one (so cleared),
/// `VOL_CAP_FMT_SEALED` for a sealed one (`APFS_INCOMPAT_SEALED_VOLUME`)
/// and `VOL_CAP_FMT_CLONE_MAPPING` for one with read-only-compatible
/// feature 0x4; the interfaces word 0x2d63c2, with
/// `VOL_CAP_INT_ATTRIBUTION_TAG` for `apfs_fs_flags` 0x800 and
/// `VOL_CAP_INT_SNAPSHOT` but on a snapshot's mount (whose APFS mount
/// names its live volume's at +0x138, `handle_snapshot_mount`
/// 0xfffffff0066ccb14); every format bit to 0x04000000 and every
/// interface bit to 0x00400000 valid.
pub fn apfs_caps(f: &CapsFacts, snapshot_mount: bool) -> VolCaps {
    let groups = u32::from(f.grouped && (f.role == 0x40 || f.role == 0x1)) << 24;
    let fmt = groups | (f.incompat as u32 & 1) << 8 | ((f.incompat as u32 >> 5) & 1) << 25 | ((f.ro_compat as u32 >> 2) & 1) << 26;
    let mut int = 0x002d_63c2;
    if f.fs_flags & 0x800 != 0 {
        int |= 0x0040_0000;
    }
    if !snapshot_mount {
        int |= 0x0002_0000;
    }
    VolCaps { capabilities: [fmt ^ 0x009b_6fdf, int, 0, 0], valid: [0x07ff_ffff, 0x007f_ffff, 0, 0] }
}

/// `f_attributes` of APFS, measured: what a volume can return
/// (`validattr`) and what it keeps itself (`nativeattr`), cut to this
/// kernel's masks, and without the attributes this kernel has no value
/// for.
pub fn apfs_attributes() -> [AttrSet; 2] {
    let cut = |a: AttrSet| AttrSet {
        common: a.common,
        vol: a.vol & vol::VALIDMASK & !VOL_UNSUPPORTED,
        dir: a.dir & dir::VALIDMASK,
        file: a.file & file::VALIDMASK,
        fork: a.fork & ext::VALIDMASK & !ext::PRIVATESIZE,
    };
    [
        cut(AttrSet { common: 0xffff_ffff, vol: 0x709f_ffff, dir: 0x7, file: 0x362f, fork: 0x1ffc }),
        cut(AttrSet { common: 0x3eff_feff, vol: 0x7086_fffd, dir: 0x7, file: 0x062f, fork: 0x1ffc }),
    ]
}

/// What the volume has no value for: the object counts (nothing here
/// counts the files of a root image) and its label (the image does not
/// carry one).
const VOL_UNSUPPORTED: u32 = vol::OBJCOUNT | vol::FILECOUNT | vol::DIRCOUNT | vol::NAME;

/// Darwin's `makedev` from Linux's encoding of a device number.
pub(crate) fn darwin_dev(linux: u64) -> u32 {
    let major = ((linux >> 8) & 0xfff) | ((linux >> 32) & !0xfff);
    let minor = (linux & 0xff) | ((linux >> 12) & !0xff);
    ((major as u32) << 24) | (minor as u32 & 0x00ff_ffff)
}

fn vtype_of(t: FileType) -> u32 {
    use al::vtype::*;
    match t {
        FileType::Regular => VREG,
        FileType::Directory => VDIR,
        FileType::CharDevice => VCHR,
        FileType::BlockDevice => VBLK,
        FileType::Symlink => VLNK,
        FileType::Socket => VSOCK,
        FileType::Fifo => VFIFO,
    }
}

fn roundup(n: u64, to: u64) -> u64 {
    n.div_ceil(to) * to
}

/// A path's last component.
fn last(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

/// The attributes that read a vnode's owner, group, mode or flags.
const OWNER_ATTRS: u32 = al::cmn::OWNERID | al::cmn::GRPID | al::cmn::ACCESSMASK | al::cmn::FLAGS | al::cmn::USERACCESS;

/// The vnode at `path` (absolute, with every link on it followed) as the
/// attribute code sees it; its owner, group, mode and flags read when
/// `want_owner` (`vnode_getattr` fetches only what is asked for), its
/// `user_access` left for the caller. Its mount is `on`, an open file's
/// (the one it was opened on), or the one `path` is on.
fn vnode(pio: &PathIo<'_>, path: &str, md: &Metadata, name: Option<&str>, want_children: bool, want_owner: bool, on: Option<&'static Mount>) -> Result<Vn, Errno> {
    let mnt: &Mount = on.unwrap_or_else(|| mount_of(path));
    if let Some(lower) = super::kern::bind_lower(mnt, path) {
        return bind_vnode(pio, mnt, path, &lower, md, name, want_children, want_owner);
    }
    if mnt.fs == super::kern::Fs::Devfs {
        // A listing of the directory devfs is mounted on finds the
        // directory it covers, not devfs's root.
        if name.is_some() && path == mnt.on {
            super::note_unimplemented(format!("getattrlistbulk's entry {path}: the directory devfs covers on the root volume"));
            return Err(Errno::EOPNOTSUPP);
        }
        return Ok(devfs_vnode(mnt, path, md, name));
    }
    let st = Kernel::stat_from(md);
    let is_dir = md.file_type == FileType::Directory;
    let is_root = path == mnt.on;
    let parentid = if path == "/" {
        md.ino
    } else {
        let parent = crate::vfs::parent_of(path);
        pio.ns.metadata(&parent).map(|p| p.ino).unwrap_or(md.ino)
    };
    let nchildren = if is_dir && want_children {
        let h = pio.ns.open(path, crate::fs::oflags::O_RDONLY, 0)?;
        h.read_dir()?.iter().filter(|e| e.name != "." && e.name != "..").count() as u32
    } else {
        0
    };
    let name = match name {
        Some(n) => n.to_string(),
        // A root is named for its mount point; the root of the root has no
        // name of its own to give but its path.
        None if is_root && mnt.on != "/" => last(mnt.on).to_string(),
        None if path == "/" => "/".to_string(),
        None => last(path).to_string(),
    };
    let relpath = if mnt.on == "/" {
        path.to_string()
    } else {
        match path.strip_prefix(mnt.on) {
            Some("") | None => "/".to_string(),
            Some(r) => r.to_string(),
        }
    };
    let t = |s: i64, ns: u32| (s, i64::from(ns));
    // ATTR_CMN_CRTIME: the creation time `vn_stat` gives too, 0 where
    // the filesystem keeps none.
    let birth = st.birth.map_or((0, 0), |(s, ns)| t(s, ns));
    let owned = if want_owner { super::vattr::get_on(pio.ns, mnt, path, md, None)? } else { super::vattr::Owned { uid: 0, gid: 0, mode: md.mode & 0o7777, flags: 0 } };
    let (data_alloc, rdev) = match md.file_type {
        FileType::Regular => (roundup(md.size, u64::from(vfsstat::BSIZE)), 0),
        FileType::CharDevice | FileType::BlockDevice => (0, darwin_dev(st.rdev)),
        _ => (0, 0),
    };
    Ok(Vn {
        vtype: vtype_of(md.file_type),
        tag: VT_APFS,
        name,
        path: path.to_string(),
        relpath,
        fsid: (mnt.fsid as u32, vfsstat::APFS_TYPENUM),
        is_mount_point: super::kern::is_mount_point(path),
        fileid: md.ino,
        parentid,
        mode: owned.mode,
        uid: owned.uid,
        gid: owned.gid,
        flags: owned.flags,
        nlink: md.nlink.max(1),
        nchildren,
        // Nothing here keeps a creation or added time: both are the
        // modification time, as `stat` has the birth time.
        crtime: birth,
        modtime: t(st.mtime, st.mtime_ns),
        chgtime: t(st.ctime, st.ctime_ns),
        acctime: t(st.atime, st.atime_ns),
        bkuptime: (0, 0),
        addedtime: birth,
        data_size: md.size,
        data_alloc,
        rdev,
        iosize: VNODE_IOSIZE,
        user_access: 0,
        finderinfo: None,
        encoding: ENCODING,
        gen_count: GEN_COUNT,
        document_id: 0,
        dataprotect: DATAPROTECT,
        unsupported: AttrSet { fork: ext::PRIVATESIZE, ..Default::default() },
        missing: Vec::new(),
        // APFS sets VA_64BITOBJIDS.
        obj32: false,
    })
}

/// `VT_DEVFS`.
const VT_DEVFS: u32 = 18;

/// `VT_BINDFS`.
const VT_BINDFS: u32 = 27;

/// A mount's filesystem's own `f_capabilities` (its `vfs_getattr`'s, before
/// `getvolattrlist` adds its own): APFS's, of the volume's superblock as
/// the kernel holds it (super::disknode::caps_facts); devfs's; bindfs's,
/// the lower mount's changed as `bindfs_vfs_getattr` changes them.
fn fs_caps(mnt: &Mount) -> Result<VolCaps, Errno> {
    const FMT_PERSISTENTOBJECTIDS: u32 = 0x1;
    const FMT_HIDDEN_FILES: u32 = 0x2000;
    const FMT_PATH_FROM_ID: u32 = 0x4000;
    // VOL_CAP_INT_SEARCHFS, _ATTRLIST, _READDIRATTR, _EXCHANGEDATA,
    // _COPYFILE, _ALLOCATE, _VOL_RENAME, _ADVLOCK, _FLOCK.
    const INT_NOT_BINDFS: u32 = 0x1 | 0x2 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200;
    match mnt.fs {
        super::kern::Fs::Devfs => Ok(DEVFS_CAPS),
        super::kern::Fs::Apfs => {
            let index = super::kern::mount_volume(mnt).ok_or(Errno::EIO)?;
            match super::disknode::caps_facts(index) {
                Ok(f) => Ok(apfs_caps(&f, matches!(mnt.from, super::kern::From::Snapshot(_)))),
                Err(why) => {
                    super::note_unimplemented(format!("the capabilities of the volume mounted on {} (apfs_vfsop_getattr's f_capabilities, of its superblock): {why}", mnt.on));
                    Err(Errno::EIO)
                }
            }
        }
        super::kern::Fs::Bindfs { .. } => {
            let lower = super::kern::bind_lower(mnt, mnt.on).ok_or(Errno::EIO)?;
            let mut c = fs_caps(mount_of(&lower))?;
            // No vget: no persistent ids, no path from an id; hidden files
            // always; none of the interfaces that need a writable volume
            // or vnode operations bindfs lacks.
            c.capabilities[0] = (c.capabilities[0] & !(FMT_PERSISTENTOBJECTIDS | FMT_PATH_FROM_ID)) | FMT_HIDDEN_FILES;
            c.valid[0] = (c.valid[0] & !(FMT_PERSISTENTOBJECTIDS | FMT_PATH_FROM_ID)) | FMT_HIDDEN_FILES;
            c.capabilities[1] = 0;
            c.valid[1] &= !INT_NOT_BINDFS;
            Ok(c)
        }
    }
}

/// A bindfs volume's attributes, `bindfs_vfs_getattr`'s: the sizes and
/// counts its mount copied from the lower mount; zero for its creation,
/// modification and access times, its owner and subtype; the
/// capabilities [`fs_caps`] gives; as its own attributes its name,
/// capabilities and attributes; its name the covered directory's. It
/// gives no UUID, object counts, object limit, quota, reserve or backup
/// time, and keeps no extended security.
fn bind_volume(pio: &PathIo<'_>, mnt: &'static Mount, want_owner: bool, want_caps: bool) -> Result<VolInfo, Errno> {
    use al::cmn;
    let caps = if want_caps { fs_caps(mnt)? } else { VolCaps::default() };
    let md = pio.ns.metadata(mnt.on)?;
    let root = vnode(pio, mnt.on, &md, None, false, want_owner, Some(mnt))?;
    let (bsize, iosize, [blocks, bfree, bavail, _, _]) = super::kern::getattr_counts(mnt);
    let own = AttrSet { vol: vol::NAME | vol::CAPABILITIES | vol::ATTRIBUTES, ..Default::default() };
    let zero = (0, 0);
    Ok(VolInfo {
        typenum: super::kern::BINDFS_TYPENUM,
        typename: "bindfs".into(),
        mntonname: mnt.on.into(),
        mntfromname: super::kern::mount_from(mnt),
        mnt_flag: mnt.flags(),
        bsize,
        iosize,
        blocks,
        bfree,
        bavail,
        fssubtype: 0,
        caps,
        attributes: [own, own],
        uuid: [0; 16],
        max_objcount: 0,
        quota: 0,
        reserved: 0,
        create_time: zero,
        modify_time: zero,
        access_time: zero,
        backup_time: zero,
        unsupported: AttrSet { common: cmn::BKUPTIME, vol: vol::UUID | vol::OBJCOUNT | vol::FILECOUNT | vol::DIRCOUNT | vol::MAXOBJCOUNT | vol::QUOTA_SIZE | vol::RESERVED_SIZE, ..Default::default() },
        objcount: 0,
        filecount: 0,
        dircount: 0,
        vol_name: last(mnt.on).to_string(),
        ext_security: false,
        root,
    })
}

/// A bindfs vnode's attributes: `bindfs_getattr`'s, the lower vnode's
/// (`lower`, on its own mount) with the mount's fsid, and the root's file
/// id, link id and parent id, and its children's parent id,
/// `BIND_ROOT_INO`; its tag `VT_BINDFS`, and its name and paths its own.
/// The mount keeps no extended security, so `vnode_getattr` asks for no
/// ACL, owner UUID or group UUID.
#[allow(clippy::too_many_arguments)]
fn bind_vnode(pio: &PathIo<'_>, mnt: &Mount, path: &str, lower: &str, md: &Metadata, name: Option<&str>, want_children: bool, want_owner: bool) -> Result<Vn, Errno> {
    use al::cmn;
    let mut vn = vnode(pio, lower, md, name, want_children, want_owner, Some(mount_of(lower)))?;
    let is_root = path == mnt.on;
    vn.tag = VT_BINDFS;
    vn.fsid = (mnt.fsid as u32, super::kern::BINDFS_TYPENUM);
    if is_root {
        vn.fileid = super::kern::BIND_ROOT_INO;
    }
    if is_root || crate::vfs::parent_of(path) == mnt.on {
        vn.parentid = super::kern::BIND_ROOT_INO;
    }
    vn.name = match name {
        Some(n) => n.to_string(),
        None if is_root => last(mnt.on).to_string(),
        None => last(path).to_string(),
    };
    vn.path = path.to_string();
    vn.relpath = match path.strip_prefix(mnt.on) {
        Some("") | None => "/".to_string(),
        Some(r) => r.to_string(),
    };
    vn.is_mount_point = super::kern::is_mount_point(path);
    vn.unsupported.common |= cmn::UUID | cmn::GRPUUID | cmn::EXTENDED_SECURITY;
    Ok(vn)
}

/// A devfs vnode's attributes (`devfs_getattr`, then `vnode_getattr`'s and
/// `vattr_get_alt_data`'s defaults): the node's owner, mode and times; 32-bit
/// ids; the sizes allotted in the mount's 512-byte blocks; `MAXPHYSIO` for a
/// device's I/O size; the root hidden, with no parent to name (a mount's
/// root vnode has none). devfs keeps no creation, backup or added time, no
/// encoding, generation, document id, protection class, child count,
/// clone or extended flags, and no extended security.
fn devfs_vnode(mnt: &Mount, path: &str, md: &Metadata, name: Option<&str>) -> Vn {
    use al::cmn;
    let is_root = path == mnt.on;
    let (uid, gid) = if is_root {
        (0, 0)
    } else if let Some(n) = super::devfs::node_of(md) {
        (n.uid, n.gid)
    } else {
        super::ttydev::node_owner(md).unwrap_or((0, 0))
    };
    let parentid = if is_root { 0 } else { super::devfs::root_ino() };
    let t = |s: i64, ns: u32| (s, i64::from(ns));
    let st = Kernel::stat_from(md);
    let mut unsupported = AttrSet {
        // (the UUIDs and ACL too: with no extended security they are not
        // asked of it, and the fixup goes by what it returned)
        common: cmn::CRTIME | cmn::BKUPTIME | cmn::SCRIPT | cmn::GEN_COUNT | cmn::DOCUMENT_ID | cmn::ADDEDTIME | cmn::DATA_PROTECT_FLAGS | cmn::UUID | cmn::GRPUUID | cmn::EXTENDED_SECURITY,
        dir: dir::ENTRYCOUNT,
        fork: ext::PRIVATESIZE | ext::CLONEID | ext::EXT_FLAGS | ext::RECURSIVE_GENCOUNT | ext::ATTRIBUTION_TAG | ext::CLONE_REFCNT,
        ..Default::default()
    };
    if is_root {
        unsupported.common |= cmn::PAROBJID | cmn::PARENTID;
    }
    let is_dev = matches!(md.file_type, FileType::CharDevice | FileType::BlockDevice);
    Vn {
        vtype: vtype_of(md.file_type),
        tag: VT_DEVFS,
        name: match name {
            Some(n) => n.to_string(),
            None => last(path).to_string(),
        },
        path: path.to_string(),
        relpath: path.strip_prefix(mnt.on).filter(|r| !r.is_empty()).unwrap_or("/").to_string(),
        fsid: (mnt.fsid as u32, super::kern::DEVFS_TYPENUM),
        is_mount_point: is_root,
        fileid: md.ino,
        parentid,
        mode: md.mode & 0o7777,
        uid,
        gid,
        flags: if is_root { super::devfs::UF_HIDDEN } else { 0 },
        nlink: md.nlink.max(1),
        modtime: t(st.mtime, st.mtime_ns),
        chgtime: t(st.ctime, st.ctime_ns),
        acctime: t(st.atime, st.atime_ns),
        data_size: md.size,
        data_alloc: roundup(md.size, 512),
        // The node's device, makedev(0, 0) (the console's) included.
        rdev: if is_dev { darwin_dev(md.rdev) } else { 0 },
        iosize: super::devfs::iosize(md.file_type),
        // `perms`, the attribute call's.
        user_access: 0,
        encoding: ENCODING,
        unsupported,
        obj32: true,
        ..Default::default()
    }
}

/// The volume's UUID: the container's volume's ([`super::storage::volume_uuid`]),
/// which every APFS mount is of (a cryptex graft's vnodes are on its host's
/// mount).
fn volume_uuid(mnt: &Mount) -> [u8; 16] {
    super::kern::mount_volume(mnt).map_or([0; 16], super::storage::volume_uuid)
}

/// The volume `mnt` as `getvolattrlist` has it, its root's owner read
/// when `want_owner`.
fn volume(pio: &PathIo<'_>, mnt: &'static Mount, want_owner: bool, want_caps: bool) -> Result<VolInfo, Errno> {
    if mnt.fs == super::kern::Fs::Devfs {
        return devfs_volume(pio, mnt);
    }
    if matches!(mnt.fs, super::kern::Fs::Bindfs { .. }) {
        return bind_volume(pio, mnt, want_owner, want_caps);
    }
    // The capabilities, of the volume's superblock as the kernel holds it
    // (super::disknode::caps_facts), when they are asked for.
    let caps = if want_caps { fs_caps(mnt)? } else { VolCaps::default() };
    let md = pio.ns.metadata(mnt.on)?;
    let root = vnode(pio, mnt.on, &md, None, false, want_owner, Some(mnt))?;
    let from = super::kern::mount_from(mnt);
    let counts = super::kern::apfs_counts(mnt);
    Ok(VolInfo {
        typenum: vfsstat::APFS_TYPENUM,
        typename: "apfs".into(),
        mntonname: mnt.on.into(),
        mntfromname: from,
        mnt_flag: mnt.flags(),
        bsize: vfsstat::BSIZE,
        iosize: vfsstat::IOSIZE,
        blocks: counts.blocks,
        bfree: counts.bfree,
        bavail: counts.bavail,
        fssubtype: APFS_FSSUBTYPE,
        caps,
        attributes: apfs_attributes(),
        uuid: volume_uuid(mnt),
        // `f_maxobjcount`, as APFS says it: no limit.
        max_objcount: u32::MAX,
        quota: 0,
        reserved: 0,
        // The volume's times are its root directory's.
        create_time: root.crtime,
        modify_time: root.modtime,
        access_time: root.acctime,
        backup_time: (0, 0),
        unsupported: AttrSet { vol: VOL_UNSUPPORTED, ..Default::default() },
        objcount: 0,
        filecount: 0,
        dircount: 0,
        vol_name: String::new(),
        ext_security: true,
        root,
    })
}

/// devfs's volume (`devfs_vfs_getattr`): its devnodes for the object
/// counts, `devfs_statfs`'s blocks, the capabilities and attributes it
/// names; no times, file or directory counts, name, UUID, quota or
/// reserve; no extended security.
/// devfs's `f_capabilities`: VOL_CAP_FMT_SYMBOLICLINKS, _HARDLINKS,
/// _NO_ROOT_TIMES, _CASE_SENSITIVE, _CASE_PRESERVING, _FAST_STATFS,
/// _2TB_FILESIZE, _HIDDEN_FILES; of the interfaces, VOL_CAP_INT_ATTRLIST.
/// Valid: the format bits through NO_VOLUME_SIZES, the interfaces through
/// EXTENDED_ATTR.
const DEVFS_CAPS: VolCaps = VolCaps { capabilities: [0x2f26, 0x2, 0, 0], valid: [0xffff, 0x7fff, 0, 0] };

fn devfs_volume(pio: &PathIo<'_>, mnt: &Mount) -> Result<VolInfo, Errno> {
    use al::cmn;
    let md = pio.ns.metadata(mnt.on)?;
    let root = devfs_vnode(mnt, mnt.on, &md, None);
    let nodes = super::devfs::stats().0 as u32;
    let caps = DEVFS_CAPS;
    let common = cmn::NAME
        | cmn::DEVID
        | cmn::FSID
        | cmn::OBJTYPE
        | cmn::OBJTAG
        | cmn::OBJID
        | cmn::PAROBJID
        | cmn::MODTIME
        | cmn::CHGTIME
        | cmn::ACCTIME
        | cmn::OWNERID
        | cmn::GRPID
        | cmn::ACCESSMASK
        | cmn::FLAGS
        | cmn::USERACCESS
        | cmn::FILEID;
    let vols = vol::FSTYPE
        | vol::SIZE
        | vol::SPACEFREE
        | vol::SPACEAVAIL
        | vol::MINALLOCATION
        | vol::OBJCOUNT
        | vol::MAXOBJCOUNT
        | vol::MOUNTPOINT
        | vol::MOUNTFLAGS
        | vol::MOUNTEDDEVICE
        | vol::CAPABILITIES
        | vol::ATTRIBUTES;
    let files = file::LINKCOUNT | file::TOTALSIZE | file::IOBLOCKSIZE | file::DEVTYPE | file::DATALENGTH;
    let attributes = [
        AttrSet { common, vol: vols, dir: dir::LINKCOUNT | dir::MOUNTSTATUS, file: files, fork: 0 },
        AttrSet { common, vol: vols, dir: dir::MOUNTSTATUS, file: files, fork: 0 },
    ];
    Ok(VolInfo {
        typenum: super::kern::DEVFS_TYPENUM,
        typename: "devfs".into(),
        mntonname: mnt.on.into(),
        mntfromname: "devfs".into(),
        mnt_flag: mnt.flags(),
        bsize: 512,
        iosize: 512,
        blocks: super::devfs::statfs_blocks(),
        bfree: 0,
        bavail: 0,
        fssubtype: 0,
        caps,
        attributes,
        uuid: [0; 16],
        max_objcount: nodes,
        quota: 0,
        reserved: 0,
        create_time: (0, 0),
        modify_time: (0, 0),
        access_time: (0, 0),
        backup_time: (0, 0),
        unsupported: AttrSet {
            common: cmn::CRTIME | cmn::MODTIME | cmn::CHGTIME | cmn::ACCTIME | cmn::BKUPTIME,
            vol: vol::FILECOUNT | vol::DIRCOUNT | vol::NAME | vol::UUID | vol::QUOTA_SIZE | vol::RESERVED_SIZE,
            ..Default::default()
        },
        objcount: nodes,
        filecount: 0,
        dircount: 0,
        vol_name: String::new(),
        ext_security: false,
        root,
    })
}

/// What was asked of a volume that this kernel has no value for.
fn volume_missing(alist: &AttrList) -> Vec<String> {
    const NAMES: [(u32, &str); 4] = [
        (vol::OBJCOUNT, "ATTR_VOL_OBJCOUNT: the files of the root image are not counted"),
        (vol::FILECOUNT, "ATTR_VOL_FILECOUNT: the files of the root image are not counted"),
        (vol::DIRCOUNT, "ATTR_VOL_DIRCOUNT: the directories of the root image are not counted"),
        (vol::NAME, "ATTR_VOL_NAME: the root volume's label is not recorded"),
    ];
    NAMES.iter().filter(|(b, _)| alist.set.vol & b != 0).map(|(_, n)| format!("getattrlist {n}")).collect()
}

/// `ATTR_CMNEXT_PRIVATESIZE` has no value here either.
fn vnode_missing(alist: &AttrList, options: u64) -> Vec<String> {
    if options & fsopt::ATTR_CMN_EXTENDED != 0 && alist.set.fork & ext::PRIVATESIZE != 0 {
        vec!["getattrlist ATTR_CMNEXT_PRIVATESIZE: the space a file alone holds is not known".into()]
    } else {
        Vec::new()
    }
}

/// `NAMEI_NOFOLLOW_ANY`: a link the lookup would traverse is `ELOOP` (its
/// loop count starts at MAXSYMLINKS): one in any component before the
/// last, and the last when it is followed (`follow_last`, or a trailing
/// slash).
pub(crate) fn no_link_on_the_way(pio: &PathIo<'_>, abs_of_base: &str, rel: &str, follow_last: bool) -> Result<(), Errno> {
    let mut cur = abs_of_base.to_string();
    let comps: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    let follow_last = follow_last || rel.ends_with('/');
    for (i, comp) in comps.iter().enumerate() {
        match *comp {
            "." => continue,
            ".." => cur = crate::vfs::parent_of(&cur),
            c => {
                cur = format!("{}/{}", cur.trim_end_matches('/'), c);
                if (i + 1 < comps.len() || follow_last) && pio.ns.metadata_nofollow(&cur)?.file_type == FileType::Symlink {
                    return Err(Errno::ELOOP);
                }
            }
        }
    }
    Ok(())
}

fn read_alist(m: &GuestMem<'_>, addr: u64) -> Result<AttrList, Errno> {
    Ok(AttrList::parse(m.read(addr, AttrList::SIZE)?))
}

/// The reply handed back through the caller's buffer.
fn deliver(m: &mut GuestMem<'_>, buf: u64, r: &Reply) -> Result<u64, Errno> {
    m.write(buf, &r.bytes[..r.copy])?;
    Ok(0)
}

/// `ATTR_CMN_SETMASK` and the other groups', `ATTR_MAX_BUFFER`.
const CMN_SETMASK: u32 = 0x51c7_ff00;
const CMN_VOLSETMASK: u32 = 0x0000_6700;
const VOL_SETMASK: u32 = 0x8000_2000;
const VOL_INFO: u32 = 0x8000_0000;
const FILE_SETMASK: u32 = 0x0000_0020;
const FILE_DEVTYPE: u32 = 0x0000_0020;
const MAX_BUFFER: u64 = 8192;
const S_IWUSR: u32 = 0o200;
const ALLPERMS: u32 = 0o7777;

/// What `setattrlist_internal` unpacks and this kernel applies.
#[derive(Default)]
struct SetAttrs {
    modtime: Option<(i64, u32)>,
    acctime: Option<(i64, u32)>,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    flags: Option<u32>,
    finderinfo: Option<[u8; 32]>,
    /// The attributes the filesystems here cannot keep, by name.
    missing: Vec<&'static str>,
}

/// `attrlist_unpack_fixed` over the caller's buffer.
struct Unpack<'a> {
    buf: &'a [u8],
    at: usize,
}

impl Unpack<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Errno> {
        if self.at + n > self.buf.len() {
            return Err(Errno::EINVAL);
        }
        let s = &self.buf[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }

    fn u32(&mut self) -> Result<u32, Errno> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    /// `ATTR_UNPACK_TIME` of a 64-bit process.
    fn time(&mut self) -> Result<(i64, u32), Errno> {
        let b = self.take(16)?;
        Ok((i64::from_le_bytes(b[..8].try_into().unwrap()), i64::from_le_bytes(b[8..].try_into().unwrap()) as u32))
    }
}

/// `setattrlist_internal`'s validation and unpacking.
fn unpack_setattrs(alist: &AttrList, buf: &[u8]) -> Result<SetAttrs, Errno> {
    use al::cmn;
    let set = &alist.set;
    let mut c = Unpack { buf, at: 0 };
    let mut out = SetAttrs::default();
    if set.common & cmn::SCRIPT != 0 {
        c.u32()?;
        out.missing.push("ATTR_CMN_SCRIPT");
    }
    if set.common & cmn::CRTIME != 0 {
        c.time()?;
        out.missing.push("ATTR_CMN_CRTIME");
    }
    if set.common & cmn::MODTIME != 0 {
        out.modtime = Some(c.time()?);
    }
    // Quietly ignored: the change time is advisory.
    if set.common & cmn::CHGTIME != 0 {
        c.time()?;
    }
    if set.common & cmn::ACCTIME != 0 {
        out.acctime = Some(c.time()?);
    }
    if set.common & cmn::BKUPTIME != 0 {
        c.time()?;
        out.missing.push("ATTR_CMN_BKUPTIME");
    }
    if set.common & cmn::FNDRINFO != 0 {
        out.finderinfo = Some(c.take(32)?.try_into().unwrap());
    }
    if set.common & cmn::OWNERID != 0 {
        out.uid = Some(c.u32()?);
    }
    if set.common & cmn::GRPID != 0 {
        out.gid = Some(c.u32()?);
    }
    if set.common & cmn::ACCESSMASK != 0 {
        out.mode = Some(c.u32()?);
    }
    if set.common & cmn::FLAGS != 0 {
        out.flags = Some(c.u32()?);
    }
    if set.common & cmn::EXTENDED_SECURITY != 0 {
        c.take(8)?;
        out.missing.push("ATTR_CMN_EXTENDED_SECURITY");
    }
    if set.common & cmn::UUID != 0 {
        c.take(16)?;
        out.missing.push("ATTR_CMN_UUID");
    }
    if set.common & cmn::GRPUUID != 0 {
        c.take(16)?;
        out.missing.push("ATTR_CMN_GRPUUID");
    }
    if set.common & cmn::ADDEDTIME != 0 {
        c.time()?;
        out.missing.push("ATTR_CMN_ADDEDTIME");
    }
    // The class is the key store's, as F_SETPROTECTIONCLASS's is.
    if set.common & cmn::DATA_PROTECT_FLAGS != 0 {
        c.u32()?;
        out.missing.push("ATTR_CMN_DATA_PROTECT_FLAGS");
    }
    if set.vol & vol::NAME != 0 {
        out.missing.push("ATTR_VOL_NAME");
    }
    if set.file & FILE_DEVTYPE != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(out)
}

impl Kernel {
    /// `ATTR_CMN_USERACCESS`'s `perms` (`getattrlist_internal`): `W_OK`,
    /// `R_OK` and `X_OK` for what `vnode_authorize` grants the caller of
    /// writing (adding to and deleting from a directory), reading (listing)
    /// and executing (searching) vnode `vn` at `path`.
    fn darwin_user_access(&self, path: &str, vn: &Vn) -> u32 {
        use super::vauth::kauth;
        let is_dir = vn.vtype == al::vtype::VDIR;
        let vtype = match vn.vtype {
            al::vtype::VDIR => FileType::Directory,
            al::vtype::VLNK => FileType::Symlink,
            al::vtype::VCHR => FileType::CharDevice,
            al::vtype::VBLK => FileType::BlockDevice,
            al::vtype::VSOCK => FileType::Socket,
            al::vtype::VFIFO => FileType::Fifo,
            _ => FileType::Regular,
        };
        let node = super::vauth::Node { vtype, attrs: Ok(super::vattr::Owned { uid: vn.uid, gid: vn.gid, mode: vn.mode, flags: vn.flags }), mnt_flags: super::vattr::device_mnt_flags(path) };
        let ok = |action: u32| self.darwin_authorize_check(&self.dtask.cred, &node, None, kauth::ACCESS | action).is_ok();
        let (w, r, x) = if is_dir {
            (kauth::ADD_FILE | kauth::ADD_SUBDIRECTORY | kauth::DELETE_CHILD, kauth::LIST_DIRECTORY, kauth::SEARCH)
        } else {
            (kauth::WRITE_DATA, kauth::READ_DATA, kauth::EXECUTE)
        };
        // W_OK 2, R_OK 4, X_OK 1.
        u32::from(ok(w)) * 2 | u32::from(ok(r)) * 4 | u32::from(ok(x))
    }

    /// `setattrlist(path, alist, attributeBuffer, bufferSize, options)`.
    pub(crate) fn darwin_setattrlist(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        self.darwin_setattrlist_at(m, (dirfd(super::bsd::AT_FDCWD as u64) as i32, super::bsd::AT_FDCWD as u64), a[0], a[1], a[2], a[3], a[4])
    }

    /// `setattrlistat(fd, path, alist, attributeBuffer, bufferSize, options)`.
    pub(crate) fn darwin_setattrlistat(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        self.darwin_setattrlist_at(m, (dirfd(a[0]) as i32, a[0]), a[1], a[2], a[3], a[4], a[5])
    }

    /// `fsetattrlist(fd, alist, attributeBuffer, bufferSize, options)`.
    pub(crate) fn darwin_fsetattrlist(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        let file = self.fds.get(a[0] as i32)?;
        if self.darwin_vnode_of(&file).is_none() {
            return Err(Errno::EINVAL);
        }
        self.darwin_setattrlist_at(m, (a[0] as i32, a[0]), 0, a[1], a[2], a[3], a[4])
    }

    /// `setattrlist_internal`. A `path` of zero means the open descriptor
    /// `dir`.
    #[allow(clippy::too_many_arguments)]
    fn darwin_setattrlist_at(&mut self, m: &mut GuestMem<'_>, (dir, darwin_dir): (i32, u64), path: u64, alist: u64, buf: u64, size: u64, options: u64) -> Result<u64, Errno> {
        let follow = options & (fsopt::NOFOLLOW | fsopt::NOFOLLOW_ANY) == 0;
        // The vnode first, as namei finds it before the attributes are read.
        let found = if path == 0 { self.darwin_sb_fd_vnode(dir) } else { self.darwin_sb_namei(m, darwin_dir, path, follow, options & fsopt::NOFOLLOW_ANY != 0)?.found() };
        let target = if path == 0 {
            None
        } else {
            let p = self.path_io().at_path(m, dir, path)?;
            let md = if follow { self.vfs.metadata(&p) } else { self.vfs.metadata_nofollow(&p) }?;
            Some((p, md))
        };
        let alist = read_alist(m, alist)?;
        if alist.bitmapcount != al::BIT_MAP_COUNT {
            return Err(Errno::EINVAL);
        }
        let set = alist.set;
        let bad = if set.vol != 0 {
            set.vol & !VOL_SETMASK != 0 || set.common & !CMN_VOLSETMASK != 0 || set.file != 0 || set.fork != 0
        } else {
            set.common & !CMN_SETMASK != 0 || set.file & !FILE_SETMASK != 0 || set.dir != 0 || set.fork != 0
        };
        if bad {
            return Err(Errno::EINVAL);
        }
        if set.common == 0 && set.vol & !VOL_INFO == 0 && set.dir == 0 && set.file == 0 && set.fork == 0 {
            return Ok(0);
        }
        if size > MAX_BUFFER {
            return Err(Errno::ENOMEM);
        }
        let bytes = m.read(buf, size as usize)?.to_vec();
        // Sandbox's check of the list, before it is unpacked.
        if let Some(f) = &found {
            let e = self.darwin_mac_check_vnode_setattrlist(f.sb(), alist.bitmapcount, [set.common, set.vol, set.dir, set.file, set.fork]);
            if e != 0 {
                return Err(super::errno::errno_of(e as i32));
            }
        }
        let attrs = unpack_setattrs(&alist, &bytes)?;
        if let Some(what) = attrs.missing.first() {
            self.darwin_unimplemented(format!("setattrlist of {what} (the filesystems here do not keep it)"));
            return Err(Errno::EINVAL);
        }
        // The flags' check, as they are unpacked.
        if let (Some(f), Some(flags)) = (&found, attrs.flags) {
            let e = self.darwin_mac_check_vnode_setflags(f.sb(), flags);
            if e != 0 {
                return Err(super::errno::errno_of(e as i32));
            }
        }
        // vnode_authattr of what is set, Finder Info's right with it, and
        // vnode_authorize of what they need.
        let mut va = super::vattr::SetAttr {
            uid: attrs.uid,
            gid: attrs.gid,
            mode: attrs.mode.map(|mode| mode & ALLPERMS as u32),
            flags: attrs.flags,
            times: attrs.modtime.is_some() || attrs.acctime.is_some(),
            utimes_null: options & fsopt::UTIMES_NULL != 0,
        };
        let any = va.uid.is_some() || va.gid.is_some() || va.mode.is_some() || va.flags.is_some() || va.times;
        let extra = if attrs.finderinfo.is_some() { super::vauth::kauth::WRITE_EXTATTRIBUTES } else { 0 };
        let what = if path == 0 { super::fsops::SetTarget::Fd(dir) } else { super::fsops::SetTarget::Path { dirfd: dir, path, follow } };
        let (canon, old, file) = self.darwin_setattr_auth(m, &what, &mut va, super::fsops::Call::Setattrlist, extra)?;
        // Finder Info goes first when the owner is losing write access, so
        // that the mode change does not stop it.
        let finder_first = attrs.mode.is_some_and(|mode| mode & S_IWUSR == 0);
        if finder_first {
            if let Some(info) = &attrs.finderinfo {
                self.darwin_set_finderinfo(dir, target.as_ref().map(|(p, _)| p.as_str()), follow, info)?;
            }
        }
        // One VNOP_SETATTR of everything set for a filesystem that writes
        // them itself; else the times after the rest.
        let written = any && self.darwin_setattr_apply_times(&canon, old, file.as_deref(), va, super::fsops::Call::Setattrlist, attrs.acctime, attrs.modtime)?;
        if !written && (attrs.modtime.is_some() || attrs.acctime.is_some()) {
            self.path_io().set_times_at(m, dir, path, attrs.acctime, attrs.modtime, follow)?;
        }
        if !finder_first {
            if let Some(info) = &attrs.finderinfo {
                self.darwin_set_finderinfo(dir, target.as_ref().map(|(p, _)| p.as_str()), follow, info)?;
            }
        }
        Ok(0)
    }

    /// `getattrlist(path, alist, attributeBuffer, bufferSize, options)`.
    pub(crate) fn darwin_getattrlist(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        self.attrlist_path(m, (-100, super::bsd::AT_FDCWD as u64), a[0], a[1], a[2], a[3], a[4])
    }

    /// `getattrlistat(fd, path, alist, attributeBuffer, bufferSize, options)`.
    pub(crate) fn darwin_getattrlistat(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        self.attrlist_path(m, (dirfd(a[0]) as i32 as i64, a[0]), a[1], a[2], a[3], a[4], a[5])
    }

    /// `getattrlist_internal`'s MAC checks of vnode `f`, once the size and
    /// the list's count are good: the getattrlist check; for a volume's
    /// attributes, the getattr check of its root's when the common ones
    /// need it (made once the list is known good, before it is answered:
    /// what is returned); for a file's, the getattr check of its
    /// attributes (a descriptor's, `file_cred` given, is let through),
    /// whether it takes the times out of them.
    fn darwin_attrlist_mac(&mut self, f: Option<&super::macvfs::Found>, alist: &AttrList, size: u64, by_fd: Option<&'static Mount>) -> Result<(bool, Option<super::mac::SbVnode>), Errno> {
        let mac = |e: u32| if e == 0 { Ok(()) } else { Err(super::errno::errno_of(e as i32)) };
        let Some(f) = f.filter(|_| size >= 4 && alist.bitmapcount == al::BIT_MAP_COUNT) else { return Ok((false, None)) };
        let v = f.sb();
        mac(self.darwin_mac_check_vnode_getattrlist(v.clone()))?;
        if alist.set.vol != 0 {
            if alist.set.common & (al::cmn::OWNERID | al::cmn::GRPID | al::cmn::ACCESSMASK | al::cmn::FLAGS | al::cmn::SCRIPT) == 0 {
                return Ok((false, None));
            }
            let on = by_fd.unwrap_or_else(|| mount_of(&f.path)).on;
            let md = self.vfs.metadata(on)?;
            return Ok((false, Some(super::macvfs::sb_vnode(on, &md))));
        }
        if by_fd.is_some() {
            return Ok((false, None));
        }
        let (e, scrub) = self.darwin_mac_check_vnode_getattr(v);
        mac(e)?;
        Ok((scrub, None))
    }

    /// A volume's root's getattr check ([`Kernel::darwin_attrlist_mac`]).
    fn darwin_attrlist_root(&mut self, root: Option<super::mac::SbVnode>) -> Result<(), Errno> {
        let Some(v) = root else { return Ok(()) };
        match self.darwin_mac_check_vnode_getattr(v).0 {
            0 => Ok(()),
            e => Err(super::errno::errno_of(e as i32)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn attrlist_path(&mut self, m: &mut GuestMem<'_>, (dir, darwin_dir): (i64, u64), path: u64, alist: u64, buf: u64, size: u64, options: u64) -> Result<u64, Errno> {
        // The attribute list is read before the path is looked up.
        let alist = read_alist(m, alist)?;
        let nofollow = options & (fsopt::NOFOLLOW | fsopt::NOFOLLOW_ANY) != 0;
        let found = self.darwin_sb_namei(m, darwin_dir, path, !nofollow, options & fsopt::NOFOLLOW_ANY != 0)?.found();
        let (md, resolved) = {
            let pio = self.path_io();
            let raw = m.read_cstr(path, 4096)?;
            if self.trace {
                crate::darwin_say!("[gex:{}] getattrlist {:?} {:x?} options {options:#x} size {size}", self.pid, String::from_utf8_lossy(&raw), alist.set);
            }
            if raw.len() >= al::MAXPATHLEN {
                return Err(Errno::ENAMETOOLONG);
            }
            let given = std::str::from_utf8(&raw).map_err(|_| Errno::EINVAL)?;
            let abs = pio.at_path_str(dir as i32, given)?;
            if options & fsopt::NOFOLLOW_ANY != 0 {
                let base = if given.starts_with('/') { "/".to_string() } else { pio.at_path_str(dir as i32, ".")? };
                no_link_on_the_way(&pio, &base, given, false)?;
            }
            let md = if nofollow { pio.ns.metadata_nofollow(&abs)? } else { pio.ns.metadata(&abs)? };
            let resolved = if nofollow {
                let parent = crate::vfs::parent_of(&abs);
                let name = crate::vfs::basename(&abs);
                if abs == "/" {
                    abs.clone()
                } else {
                    format!("{}/{}", pio.ns.canonical(&parent).trim_end_matches('/'), name)
                }
            } else {
                pio.ns.canonical(&abs)
            };
            (md, resolved)
        };
        let (scrub, root) = self.darwin_attrlist_mac(found.as_ref(), &alist, size, None)?;
        let (result, missing) = {
            let pio = self.path_io();
            self.attrlist_vnode(&pio, &resolved, &md, None, &alist, size as usize, options, scrub, None)
        };
        for what in missing {
            self.darwin_unimplemented(what);
        }
        let result = result?;
        self.darwin_attrlist_root(root)?;
        deliver(m, buf, &result)?;
        Ok(0)
    }

    /// `fgetattrlist(fd, alist, attributeBuffer, bufferSize, options)`.
    pub(crate) fn darwin_fgetattrlist(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        let fd = a[0] as i32;
        let (alist, md, path, mnt) = {
            let pio = self.path_io();
            let f = pio.map.fds.get(fd)?;
            // A descriptor that is not a vnode (a pipe, a socket, a kqueue)
            // is not one this works on.
            if !f.path.starts_with('/') {
                return Err(Errno::EINVAL);
            }
            let alist = read_alist(m, a[1])?;
            let md = f.metadata()?;
            let path = f.dir_path()?.unwrap_or_else(|| f.path.clone());
            // The vnode's mount: the one the descriptor was opened on.
            (alist, md, path, super::kern::mount_of_file(&f))
        };
        let found = self.darwin_sb_fd_vnode(fd);
        let (_, root) = self.darwin_attrlist_mac(found.as_ref(), &alist, a[3], Some(mnt))?;
        let (result, missing) = {
            let pio = self.path_io();
            self.attrlist_vnode(&pio, &path, &md, None, &alist, a[3] as usize, a[4], false, Some(mnt))
        };
        for what in missing {
            self.darwin_unimplemented(what);
        }
        let result = result?;
        self.darwin_attrlist_root(root)?;
        deliver(m, a[2], &result)?;
        Ok(0)
    }

    /// `getattrlist_internal` and the volume form it hands over to; a
    /// file's times taken out with `scrub` (Sandbox's getattr check).
    #[allow(clippy::too_many_arguments)]
    fn attrlist_vnode(&self, pio: &PathIo<'_>, path: &str, md: &Metadata, name: Option<&str>, alist: &AttrList, size: usize, options: u64, scrub: bool, on: Option<&'static Mount>) -> (Result<Reply, Errno>, Vec<String>) {
        let use_fork = options & fsopt::ATTR_CMN_EXTENDED != 0;
        let mut missing = Vec::new();
        let want_owner = alist.set.common & OWNER_ATTRS != 0;
        let want_access = alist.set.common & al::cmn::USERACCESS != 0;
        if alist.bitmapcount == al::BIT_MAP_COUNT && size >= 4 && alist.set.vol != 0 {
            // Volume attributes are for the volume alone.
            if alist.set.file != 0 || alist.set.dir != 0 || (alist.set.fork != 0 && !use_fork) {
                return (Err(Errno::EINVAL), missing);
            }
            let mnt = on.unwrap_or_else(|| mount_of(path));
            let r = volume(pio, mnt, want_owner, alist.set.vol & vol::CAPABILITIES != 0).and_then(|mut vi| {
                if want_access {
                    vi.root.user_access = self.darwin_user_access(mnt.on, &vi.root);
                }
                // (an APFS volume's: devfs and bindfs give none of these)
                if vi.root.tag == VT_APFS {
                    missing = volume_missing(alist);
                }
                al::getvolattrlist(alist, size, options, &vi)
            });
            return (r, missing);
        }
        let want_children = alist.set.dir & dir::ENTRYCOUNT != 0;
        let r = vnode(pio, path, md, name, want_children, want_owner, on).and_then(|mut vn| {
            if scrub {
                (vn.crtime, vn.acctime, vn.modtime, vn.chgtime, vn.bkuptime, vn.addedtime) = ((0, 0), (0, 0), (0, 0), (0, 0), (0, 0), (0, 0));
            }
            if want_access {
                vn.user_access = self.darwin_user_access(path, &vn);
            }
            if vn.tag != VT_DEVFS {
                missing = vnode_missing(alist, options);
            }
            al::getattrlist(alist, size, options, &vn)
        });
        (r, missing)
    }

    /// `getattrlistbulk(dirfd, alist, attributeBuffer, bufferSize, options)`:
    /// the entries of a directory with their attributes, one call's worth
    /// at a time, resuming where the last stopped. Each entry is looked up
    /// and answered as `getattrlist` would, which is how a filesystem with
    /// no listing of its own (`readdirattr`) is served.
    pub(crate) fn darwin_getattrlistbulk(&mut self, m: &mut GuestMem<'_>, a: &[u64; 6]) -> Result<u64, Errno> {
        let fd = a[0] as i32;
        let buf = a[2];
        let size = a[3] as usize;
        let mut options = a[4];
        let mut notes: Vec<String> = Vec::new();
        let mut run = || -> Result<(Vec<u8>, u64), Errno> {
            let pio = self.path_io();
            let f = pio.map.fds.get(fd)?;
            if !f.path.starts_with('/') {
                return Err(Errno::EOPNOTSUPP);
            }
            if !f.readable {
                return Err(Errno::EBADF);
            }
            let dpath = f.dir_path()?.unwrap_or_else(|| f.path.clone());
            if options & fsopt::LIST_SNAPSHOT != 0 {
                if dpath != mount_of(&dpath).on {
                    return Err(Errno::EINVAL);
                }
                notes.push("getattrlistbulk FSOPT_LIST_SNAPSHOT: APFS snapshots are not kept".into());
                return Err(Errno::EOPNOTSUPP);
            }
            if f.metadata()?.file_type != FileType::Directory {
                return Err(Errno::ENOTDIR);
            }
            // The directory's vnode is on the mount it was opened on, and
            // so are its entries (APFS's own VNOP_GETATTRLISTBULK lists its
            // directory, not what is mounted on an entry). The files here
            // are reached by path: a directory a later mount has covered is
            // not.
            let dmnt = super::kern::mount_of_file(&f);
            if !std::ptr::eq(mount_of(&dpath), dmnt) {
                notes.push(format!("getattrlistbulk of {dpath} from a descriptor opened before {} was mounted over it (its entries are reached by path)", mount_of(&dpath).on));
                return Err(Errno::EIO);
            }
            options |= fsopt::ATTR_CMN_EXTENDED;
            let alist = read_alist(m, a[1])?;
            if alist.set.vol != 0 || alist.set.common & al::BULK_REQUIRED != al::BULK_REQUIRED {
                return Err(Errno::EINVAL);
            }
            if size == 0 {
                // Nothing to put an entry in, and no end reached.
                return Err(Errno::ERANGE);
            }
            let mut out: Vec<u8> = Vec::new();
            let mut count = 0u64;
            let mut eof = false;
            let kern_size = size.min(al::ATTR_MAX_BUFFER);
            let mut resid = size;
            // `uio_resid` is not the room left in `out` once an entry has
            // been counted past what was copied: the two are kept apart.
            while resid > 32 {
                let Some(ent) = f.dir_entry(f.dir_cursor())? else {
                    eof = true;
                    break;
                };
                // ".", ".." and an entry with no inode or name.
                if ent.ino == 0 || ent.name.is_empty() || ent.name == "." || ent.name == ".." {
                    f.set_dir_cursor(f.dir_cursor() + 1);
                    continue;
                }
                let child = format!("{}/{}", dpath.trim_end_matches('/'), ent.name);
                // The entry may be gone by the time it is looked up: skipped.
                let Ok(cmd) = pio.ns.metadata_nofollow(&child) else {
                    f.set_dir_cursor(f.dir_cursor() + 1);
                    continue;
                };
                let isdir = cmd.file_type == FileType::Directory;
                // An entry another mount covers is the directory on this
                // volume, which the path does not reach (devfs's has its
                // own report).
                let top = mount_of(&child);
                let (r, missing) = if top.on == child && !std::ptr::eq(top, dmnt) && top.fs != super::kern::Fs::Devfs {
                    (Err(Errno::EOPNOTSUPP), vec![format!("getattrlistbulk's entry {child}: the directory the mount there covers on {}", dmnt.on)])
                } else {
                    self.attrlist_vnode(&pio, &child, &cmd, Some(&ent.name), &alist, kern_size, options | fsopt::REPORT_FULLSIZE, false, (top.fs != super::kern::Fs::Devfs).then_some(dmnt))
                };
                notes.extend(missing);
                let mut entry: Vec<u8> = match r {
                    Ok(r) => r.bytes[..r.copy].to_vec(),
                    Err(e) => al::error_entry(&alist.set, options, super::errno::to_darwin(e.0) as u32, &ent.name, isdir, kern_size),
                };
                entry.resize(kern_size.max(entry.len()), 0);
                let mut entlen = u32::from_le_bytes(entry[..4].try_into().unwrap()) as usize;
                let bytes_left = resid;
                if entlen == 0 || entlen > bytes_left {
                    break;
                }
                let pad = ((entlen + 7) & !7) - entlen;
                let mut new_resid = 0;
                if pad != 0 && entlen + pad <= bytes_left {
                    if entlen + pad <= kern_size {
                        entry[entlen..entlen + pad].fill(0);
                    } else {
                        entry[entlen..kern_size].fill(0);
                        new_resid = bytes_left - (entlen + pad);
                    }
                    entlen += pad;
                }
                entry[..4].copy_from_slice(&(entlen as u32).to_le_bytes());
                let moved = entlen.min(kern_size);
                out.extend_from_slice(&entry[..moved]);
                resid -= moved;
                if new_resid != 0 {
                    resid = new_resid;
                }
                count += 1;
                f.set_dir_cursor(f.dir_cursor() + 1);
            }
            if count == 0 && !eof {
                Err(Errno::ERANGE)
            } else {
                Ok((out, count))
            }
        };
        let result = run();
        for what in notes {
            self.darwin_unimplemented(what);
        }
        let (out, count) = result?;
        m.write(buf, &out)?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_numbers_become_darwins() {
        // Linux's /dev/null is 1:3
        assert_eq!(darwin_dev(0x103), 0x0100_0003);
        // major 136 minor 300: the minor's high bits sit above bit 8
        assert_eq!(darwin_dev((136 << 8) | (300 & 0xff) | ((300 >> 8) << 20)), (136 << 24) | 300);
    }

    #[test]
    fn the_volume_attributes_are_cut_to_what_the_kernel_names_and_has() {
        let [valid, native] = apfs_attributes();
        assert_eq!(valid.vol & !vol::VALIDMASK, 0);
        assert_eq!(valid.vol & VOL_UNSUPPORTED, 0);
        assert_eq!(valid.fork & ext::PRIVATESIZE, 0);
        assert_eq!(native.file, 0x62f);
    }

    /// The traced words: a Mac's sealed, grouped, case-insensitive System
    /// volume gives the format word measured there (0x039b6edf); this
    /// kernel's volumes, case-sensitive: the sealed System snapshot root,
    /// unsealed Preboot and xART mounted live, Data with clone mapping and
    /// attribution tags.
    #[test]
    fn apfs_gives_each_volume_its_capabilities() {
        let f = |role, incompat, ro_compat, fs_flags, grouped| CapsFacts { role, incompat, ro_compat, fs_flags, grouped };
        assert_eq!(apfs_caps(&f(0x1, 0x21, 0, 1, true), true).capabilities[0], 0x039b_6edf);
        let system = apfs_caps(&f(0x1, 0x28, 0, 1, false), true);
        assert_eq!(system.capabilities, [0x029b_6fdf, 0x002d_63c2, 0, 0]);
        assert_eq!(system.valid, [0x07ff_ffff, 0x007f_ffff, 0, 0]);
        let sealed = 0x0200_0000;
        for role in [0x10u16, 0x100] {
            let c = apfs_caps(&f(role, 0x8, 0, 1, false), false);
            assert_eq!(c.capabilities[0] & sealed, 0, "role {role:#x}");
            assert_eq!(c.capabilities[1], 0x002f_63c2);
        }
        let data = apfs_caps(&f(0x40, 0x248, 0xc, 0x800, false), false);
        assert_eq!(data.capabilities, [0x049b_6fdf, 0x006f_63c2, 0, 0]);
        assert_eq!(apfs_caps(&f(0x40, 0x248, 0xc, 0x800, true), false).capabilities[0], 0x059b_6fdf);
        assert_eq!(apfs_caps(&f(0x10, 0x8, 0, 1, true), false).capabilities[0] & 0x0100_0000, 0, "volume groups are System's and Data's");
    }

    #[test]
    fn a_volume_request_counts_what_has_no_value() {
        let a = AttrList { bitmapcount: 5, reserved: 0, set: AttrSet { vol: vol::NAME | vol::FSTYPE | vol::UUID, ..Default::default() } };
        assert_eq!(volume_missing(&a).len(), 1);
    }
}

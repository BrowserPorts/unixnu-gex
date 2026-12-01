//! The vnodes in use (`v_usecount`), as a non-forced unmount's `vflush`
//! asks of a mount (xnu-10063.141.1 `bsd/vfs/vfs_subr.c`): a vnode some
//! holder keeps a use of busies its mount, unless it is the mount's root.
//!
//! The holders XNU counts, and what holds each here ([`VnUse`]):
//! - an open file description of a file (`vn_open`'s `vnode_ref`, let go at
//!   its last close): `OpenFile`'s, from its first hold to its `vn_close`;
//! - a process's or thread's current directory (`fd_cdir`, `uu_cdir`):
//!   the `FsCwd`'s;
//! - a mapped file (`ubc_map`'s, while any mapping of it is left): its
//!   pager's vnode object's ([`super::ubc`]);
//! - the program a task runs (`p_textvp`): the task's.
//!
//! A vnode is named by its mount's `fsid` and its inode number, which every
//! process of the page names alike. Natively one table counts every
//! process's holds. In the page each process counts its own, and tells the
//! global kernel when it starts and stops holding a vnode ([`op::VNUSE`]),
//! which keeps which processes hold each and answers what a mount has in
//! use; a process that exits lets go of all of its.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

use super::share::{self, op, remote};

/// A vnode: its mount's `fsid` and its inode number.
pub type Key = (u64, u64);

/// This kernel's holds of each vnode.
static HOLDS: Mutex<BTreeMap<Key, u32>> = Mutex::new(BTreeMap::new());

fn holds() -> MutexGuard<'static, BTreeMap<Key, u32>> {
    HOLDS.lock().unwrap_or_else(|e| e.into_inner())
}

/// A use of a vnode (`vnode_ref`), let go when it goes (`vnode_rele`).
#[derive(Debug)]
pub struct VnUse(Key);

impl VnUse {
    pub fn new(key: Key) -> VnUse {
        let first = {
            let mut h = holds();
            let n = h.entry(key).or_insert(0);
            *n += 1;
            *n == 1
        };
        if first {
            tell(key, true);
        }
        VnUse(key)
    }

    pub fn key(&self) -> Key {
        self.0
    }
}

impl Drop for VnUse {
    fn drop(&mut self) {
        let last = {
            let mut h = holds();
            match h.get_mut(&self.0) {
                Some(n) if *n > 1 => {
                    *n -= 1;
                    false
                }
                Some(_) => {
                    h.remove(&self.0);
                    true
                }
                None => panic!("gex: a use of vnode {:?} let go that was not held", self.0),
            }
        };
        if last {
            tell(self.0, false);
        }
    }
}

/// In the page, this process now holds `key` (or no longer does).
fn tell(key: Key, held: bool) {
    let Some(r) = remote() else { return };
    let mut req = super::held::me().to_le_bytes().to_vec();
    req.extend_from_slice(&key.0.to_le_bytes());
    req.extend_from_slice(&key.1.to_le_bytes());
    req.push(u8::from(held));
    share::call(r, op::VNUSE, &req, &mut []);
}

/// How many vnodes of the mount `fsid` are in use, its root (inode `root`)
/// left out (`vflush`'s `SKIPROOT`): the system's.
pub fn in_use(fsid: u64, root: u64) -> u64 {
    if let Some(r) = remote() {
        let mut req = fsid.to_le_bytes().to_vec();
        req.extend_from_slice(&root.to_le_bytes());
        let mut o = [0u8; 8];
        share::call(r, op::VNUSE_BUSY, &req, &mut o);
        return u64::from_le_bytes(o);
    }
    holds().keys().filter(|k| k.0 == fsid && k.1 != root).count() as u64
}

/// The global kernel's: which processes of the page hold each vnode.
static SYSTEM: Mutex<BTreeMap<Key, BTreeSet<i32>>> = Mutex::new(BTreeMap::new());

fn system() -> MutexGuard<'static, BTreeMap<Key, BTreeSet<i32>>> {
    SYSTEM.lock().unwrap_or_else(|e| e.into_inner())
}

/// The global kernel's [`op::VNUSE`] and [`op::VNUSE_BUSY`].
pub(crate) fn serve(o: u32, req: &[u8], out: &mut [u8]) -> i64 {
    const EINVAL: i64 = 22;
    let u64_at = |at: usize| u64::from_le_bytes(req[at..at + 8].try_into().unwrap());
    match o {
        op::VNUSE => {
            if req.len() != 21 {
                return -EINVAL;
            }
            let pid = i32::from_le_bytes(req[..4].try_into().unwrap());
            let key = (u64_at(4), u64_at(12));
            let mut s = system();
            if req[20] != 0 {
                s.entry(key).or_default().insert(pid);
            } else if let Some(p) = s.get_mut(&key) {
                p.remove(&pid);
                if p.is_empty() {
                    s.remove(&key);
                }
            }
            0
        }
        op::VNUSE_BUSY => {
            if req.len() != 16 || out.len() < 8 {
                return -EINVAL;
            }
            let (fsid, root) = (u64_at(0), u64_at(8));
            let n = system().keys().filter(|k| k.0 == fsid && k.1 != root).count() as u64;
            out[..8].copy_from_slice(&n.to_le_bytes());
            0
        }
        _ => -EINVAL,
    }
}

/// Process `pid` of the page has exited: what it held, let go.
pub(crate) fn system_exited(pid: i32) {
    system().retain(|_, p| {
        p.remove(&pid);
        !p.is_empty()
    });
}


/// A forked child's Worker (the page), its memory a copy of its parent's:
/// its holds none yet (each told as it is made again).
pub(crate) fn fork_reset() {
    crate::fork_forget(&HOLDS, BTreeMap::new(), "its vnode uses");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vnode_is_in_use_while_a_hold_of_it_lasts_and_the_root_is_left_out() {
        let fsid = 0x7777_0001;
        assert_eq!(in_use(fsid, 2), 0);
        let a = VnUse::new((fsid, 40));
        let b = VnUse::new((fsid, 40));
        let root = VnUse::new((fsid, 2));
        assert_eq!(in_use(fsid, 2), 1);
        drop(a);
        assert_eq!(in_use(fsid, 2), 1);
        drop(b);
        assert_eq!(in_use(fsid, 2), 0);
        assert_eq!(in_use(fsid, 3), 1, "the root's use counts for another inode");
        drop(root);
    }

    #[test]
    fn the_system_keeps_who_holds_what_until_they_exit() {
        let fsid = 0x7777_0002u64;
        let req = |pid: i32, ino: u64, held: bool| {
            let mut r = pid.to_le_bytes().to_vec();
            r.extend_from_slice(&fsid.to_le_bytes());
            r.extend_from_slice(&ino.to_le_bytes());
            r.push(u8::from(held));
            r
        };
        let busy = || {
            let mut q = fsid.to_le_bytes().to_vec();
            q.extend_from_slice(&2u64.to_le_bytes());
            let mut o = [0u8; 8];
            assert_eq!(serve(op::VNUSE_BUSY, &q, &mut o), 0);
            u64::from_le_bytes(o)
        };
        assert_eq!(serve(op::VNUSE, &req(5, 9, true), &mut []), 0);
        assert_eq!(serve(op::VNUSE, &req(6, 9, true), &mut []), 0);
        assert_eq!(serve(op::VNUSE, &req(6, 2, true), &mut []), 0);
        assert_eq!(busy(), 1);
        assert_eq!(serve(op::VNUSE, &req(5, 9, false), &mut []), 0);
        assert_eq!(busy(), 1);
        system_exited(6);
        assert_eq!(busy(), 0);
        assert_eq!(serve(op::VNUSE, &req(5, 9, true)[..20], &mut []), -22);
    }
}

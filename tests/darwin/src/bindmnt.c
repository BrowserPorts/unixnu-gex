// mount(2) of bindfs: the covered path a directory (ENOTDIR); the platform
// profile's file-mount, which lets a bindfs mount cover only a few
// directories, firmware's among them (EPERM elsewhere); bindfs_mount's
// entitlement (EPERM), its argument copied in (MAXPATHLEN - 1 bytes with its
// NUL: ENAMETOOLONG), and the directory it binds looked up (ENOENT). Then a
// mount of /usr/standalone/update on /usr/standalone/firmware: its statfs
// (bindfs's type, flags and fsid, the lower mount's sizes and counts, the
// path as given), the lower files through it with the mount's device and
// its root's id 2 (in stat and in "." and ".." of a listing), pathconf
// answered by vn_pathconf alone, getattrlist's attributes (bindfs's tag,
// the mount's fsid, the root's ids 2, no ACL or UUIDs) and its volume's
// (bindfs's capabilities from the lower volume's), and nothing written
// (EROFS). Then unmount(2): a path in it that is not its root (EINVAL);
// busy (EBUSY) while a file of it is open, mapped or a working directory,
// or its root is one (bindfs_unmount's own check), and still mounted
// after each; unmounted once none is, the directory it covered found
// again, which is then no mount's root (EINVAL).
//
// With no argument the program runs as root; "noent" is the program
// without the entitlement.

#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <sys/attr.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *what;

static int expect(const char *step, int r, int want) {
    if (r != -1 || errno != want) {
        printf("bindmnt %s: %s: %d errno %d, want errno %d\n", what, step, r, r == -1 ? errno : 0, want);
        fflush(stdout);
        return 1;
    }
    return 0;
}

static int check(const char *step, int ok) {
    if (!ok) {
        printf("bindmnt %s: %s\n", what, step);
        fflush(stdout);
    }
    return !ok;
}

// The inode numbers of "." and ".." in a listing of dir, and whether it
// lists name.
static int dots(const char *dir, const char *name, ino_t *dot, ino_t *dotdot, int *has) {
    DIR *d = opendir(dir);
    if (!d) return -1;
    *dot = *dotdot = 0;
    *has = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strcmp(e->d_name, ".") == 0) *dot = e->d_ino;
        else if (strcmp(e->d_name, "..") == 0) *dotdot = e->d_ino;
        else if (name && strcmp(e->d_name, name) == 0) *has = 1;
    }
    closedir(d);
    return 0;
}

// getattrlist of path (what it cannot answer packed as its default, so
// the layout is fixed): what it returned, its tag, fsid, device, file and
// parent ids, and its name.
struct got {
    attribute_set_t returned;
    uint32_t tag;
    fsid_t fsid;
    dev_t dev;
    uint64_t fileid, parentid;
    char name[64];
};

static int attrs(const char *path, struct got *g) {
    struct attrlist al = { .bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_DEVID | ATTR_CMN_FSID | ATTR_CMN_OBJTAG | ATTR_CMN_EXTENDED_SECURITY | ATTR_CMN_UUID | ATTR_CMN_FILEID | ATTR_CMN_PARENTID };
    struct __attribute__((packed)) {
        uint32_t len;
        attribute_set_t returned;
        attrreference_t name;
        dev_t dev;
        fsid_t fsid;
        fsobj_tag_t tag;
        attrreference_t acl;
        unsigned char uuid[16];
        uint64_t fileid, parentid;
        char rest[512];
    } b;
    memset(&b, 0, sizeof b);
    if (getattrlist(path, &al, &b, sizeof b, FSOPT_PACK_INVAL_ATTRS) != 0) return -1;
    g->returned = b.returned;
    g->tag = b.tag;
    g->fsid = b.fsid;
    g->dev = b.dev;
    g->fileid = b.fileid;
    g->parentid = b.parentid;
    snprintf(g->name, sizeof g->name, "%s", (char *)&b.name + b.name.attr_dataoffset);
    return 0;
}

// getattrlist of the volume at path: its name, device, type name and
// capabilities, and whether a UUID came back.
static int volattrs(const char *path, char *name, char *dev, char *type, vol_capabilities_attr_t *caps, int *uuid) {
    struct attrlist al = { .bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_RETURNED_ATTRS, .volattr = ATTR_VOL_INFO | ATTR_VOL_NAME | ATTR_VOL_MOUNTEDDEVICE | ATTR_VOL_CAPABILITIES | ATTR_VOL_UUID | ATTR_VOL_FSTYPENAME };
    struct __attribute__((packed)) {
        uint32_t len;
        attribute_set_t returned;
        attrreference_t name, dev;
        vol_capabilities_attr_t caps;
        unsigned char uuid[16];
        attrreference_t type;
        char rest[2048];
    } b;
    memset(&b, 0, sizeof b);
    if (getattrlist(path, &al, &b, sizeof b, FSOPT_PACK_INVAL_ATTRS) != 0) return -1;
    snprintf(name, 64, "%s", (char *)&b.name + b.name.attr_dataoffset);
    snprintf(dev, 64, "%s", (char *)&b.dev + b.dev.attr_dataoffset);
    snprintf(type, 64, "%s", (char *)&b.type + b.type.attr_dataoffset);
    *caps = b.caps;
    *uuid = (b.returned.volattr & ATTR_VOL_UUID) != 0;
    return 0;
}

static int mounted(const char *firmware) {
    const char *lower = "/usr/standalone/update";
    char sub[256], lowsub[256], file[256], lowfile[256];
    snprintf(sub, sizeof sub, "%s/ramdisk", firmware);
    snprintf(lowsub, sizeof lowsub, "%s/ramdisk", lower);
    snprintf(file, sizeof file, "%s/vinyl_02_Mav16.Release.bbfw", firmware);
    snprintf(lowfile, sizeof lowfile, "%s/vinyl_02_Mav16.Release.bbfw", lower);
    struct statfs low, sf, under;
    struct stat lst, lsub, lfile, st, covered;
    if (statfs(lower, &low) || stat(lower, &lst) || stat(lowsub, &lsub) || stat(lowfile, &lfile) || stat(firmware, &covered) || statfs(firmware, &under)) {
        printf("bindmnt %s: the lower files: errno %d\n", what, errno);
        return 1;
    }
    if (mount("bindfs", firmware, 0, (void *)lower) != 0) {
        printf("bindmnt %s: mount: errno %d\n", what, errno);
        return 1;
    }
    int bad = 0;
    if (statfs(firmware, &sf)) {
        printf("bindmnt %s: statfs: errno %d\n", what, errno);
        return 1;
    }
    unsigned want = MNT_RDONLY | MNT_NOSUID | MNT_DONTBROWSE | MNT_MULTILABEL | (low.f_flags & (MNT_LOCAL | MNT_QUARANTINE | MNT_IGNORE_OWNERSHIP | MNT_NOEXEC));
    bad |= check("its type", strcmp(sf.f_fstypename, "bindfs") == 0 && sf.f_type == 23 && sf.f_fsid.val[1] == 23);
    bad |= check("its names", strcmp(sf.f_mntonname, firmware) == 0 && strcmp(sf.f_mntfromname, lower) == 0);
    bad |= check("its flags", sf.f_flags == want);
    bad |= check("its fsid's major", ((unsigned)sf.f_fsid.val[0] >> 24) == 24 + 23);
    bad |= check("its sizes", sf.f_bsize == low.f_bsize && sf.f_iosize == low.f_iosize && sf.f_blocks == low.f_blocks);
    bad |= check("its owner", sf.f_owner == 0);
    bad |= check("its root", stat(firmware, &st) == 0 && st.st_ino == 2 && st.st_dev == sf.f_fsid.val[0] && st.st_mode == lst.st_mode);
    bad |= check("a directory in it", stat(sub, &st) == 0 && st.st_ino == lsub.st_ino && st.st_dev == sf.f_fsid.val[0] && st.st_mode == lsub.st_mode && st.st_uid == lsub.st_uid);
    bad |= check("a file in it", stat(file, &st) == 0 && st.st_ino == lfile.st_ino && st.st_size == lfile.st_size && st.st_dev == sf.f_fsid.val[0]);
    char a[64], b[64];
    int fa = open(file, O_RDONLY), fb = open(lowfile, O_RDONLY);
    bad |= check("its data", fa >= 0 && fb >= 0 && read(fa, a, sizeof a) == sizeof a && read(fb, b, sizeof b) == sizeof b && memcmp(a, b, sizeof a) == 0);
    if (fa >= 0) close(fa);
    if (fb >= 0) close(fb);
    ino_t dot, dotdot;
    int has;
    bad |= check("its root's listing", dots(firmware, "ramdisk", &dot, &dotdot, &has) == 0 && dot == 2 && dotdot == 2 && has);
    bad |= check("a listing of a directory in it", dots(sub, NULL, &dot, &dotdot, &has) == 0 && dot == lsub.st_ino && dotdot == 2);
    errno = 0;
    bad |= check("pathconf's NAME_MAX", pathconf(firmware, _PC_NAME_MAX) == -1 && errno == EINVAL);
    bad |= check("pathconf's XATTR_SIZE_BITS", pathconf(firmware, _PC_XATTR_SIZE_BITS) == 31);
    bad |= check("pathconf's EXTENDED_SECURITY_NP", pathconf(firmware, _PC_EXTENDED_SECURITY_NP) == 0);
    bad |= check("the lower directory", stat(lower, &st) == 0 && st.st_ino == lst.st_ino && st.st_dev == lst.st_dev);
    struct got g;
    // A bindfs vnode's tag is VT_BINDFS (27); the mount keeps no extended
    // security, so neither an ACL nor a UUID comes back.
    bad |= check("getattrlist of its root", attrs(firmware, &g) == 0 && g.tag == 27 && g.fsid.val[0] == sf.f_fsid.val[0] && g.fsid.val[1] == 23 && g.dev == sf.f_fsid.val[0] && g.fileid == 2 && g.parentid == 2 && strcmp(g.name, "firmware") == 0);
    bad |= check("getattrlist's returned attributes", (g.returned.commonattr & (ATTR_CMN_EXTENDED_SECURITY | ATTR_CMN_UUID)) == 0 && (g.returned.commonattr & ATTR_CMN_FILEID) != 0);
    bad |= check("getattrlist of a directory in it", attrs(sub, &g) == 0 && g.tag == 27 && g.fileid == lsub.st_ino && g.parentid == 2 && strcmp(g.name, "ramdisk") == 0);
    // Its volume: named for the covered directory, the path as given, no
    // UUID; no persistent ids or path from an id, hidden files, and of the
    // interfaces only what getattrlist itself adds.
    char vname[64], vdev[64], vtype[64];
    vol_capabilities_attr_t caps;
    int uuid;
    bad |= check("getattrlist of its volume", volattrs(firmware, vname, vdev, vtype, &caps, &uuid) == 0 && strcmp(vname, "firmware") == 0 && strcmp(vdev, lower) == 0 && strcmp(vtype, "bindfs") == 0 && !uuid);
    vol_capabilities_set_t *c = &caps.capabilities, *v = &caps.valid;
    bad |= check("its volume's format", ((*c)[VOL_CAPABILITIES_FORMAT] & (VOL_CAP_FMT_PERSISTENTOBJECTIDS | VOL_CAP_FMT_PATH_FROM_ID)) == 0 && ((*c)[VOL_CAPABILITIES_FORMAT] & VOL_CAP_FMT_HIDDEN_FILES) && ((*v)[VOL_CAPABILITIES_FORMAT] & VOL_CAP_FMT_HIDDEN_FILES));
    bad |= check("its volume's interfaces", (*c)[VOL_CAPABILITIES_INTERFACES] == (VOL_CAP_INT_ATTRLIST | VOL_CAP_INT_USERACCESS) && ((*v)[VOL_CAPABILITIES_INTERFACES] & (VOL_CAP_INT_SEARCHFS | VOL_CAP_INT_FLOCK)) == 0);
    char made[256];
    snprintf(made, sizeof made, "%s/gex-bindmnt-new", firmware);
    bad |= expect("a file made in it", open(made, O_WRONLY | O_CREAT, 0644), EROFS);
    bad |= expect("a file unlinked in it", unlink(file), EROFS);
    bad |= expect("a file of it opened to write", open(file, O_WRONLY), EROFS);
    bad |= expect("unmount of a directory in it", unmount(sub, 0), EINVAL);
    int fd = open(file, O_RDONLY);
    bad |= check("a file of it open", fd >= 0);
    bad |= expect("unmount with a file of it open", unmount(firmware, 0), EBUSY);
    void *map = fd >= 0 ? mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0) : MAP_FAILED;
    if (fd >= 0) close(fd);
    bad |= check("a file of it mapped", map != MAP_FAILED);
    bad |= expect("unmount with a file of it mapped", unmount(firmware, 0), EBUSY);
    if (map != MAP_FAILED) munmap(map, 4096);
    bad |= check("a directory in it the working directory", chdir(sub) == 0);
    bad |= expect("unmount with a directory in it the working directory", unmount(firmware, 0), EBUSY);
    bad |= check("its root the working directory", chdir(firmware) == 0);
    bad |= expect("unmount with its root the working directory", unmount(firmware, 0), EBUSY);
    bad |= check("back to /", chdir("/") == 0);
    bad |= check("still mounted", statfs(firmware, &sf) == 0 && strcmp(sf.f_fstypename, "bindfs") == 0);
    if (unmount(firmware, 0) != 0) {
        printf("bindmnt %s: unmount: errno %d\n", what, errno);
        return 1;
    }
    bad |= check("the covered directory again", stat(firmware, &st) == 0 && st.st_ino == covered.st_ino && st.st_dev == covered.st_dev);
    bad |= check("its mount again", statfs(firmware, &sf) == 0 && strcmp(sf.f_fstypename, under.f_fstypename) == 0 && sf.f_fsid.val[0] == under.f_fsid.val[0]);
    bad |= expect("unmount once unmounted", unmount(firmware, 0), EINVAL);
    return bad;
}

int main(int argc, char **argv) {
    what = argc > 1 ? argv[1] : "root";
    const char *dir = "/private/var/tmp/gex-bindmnt-dir";
    const char *firmware = "/usr/standalone/firmware";
    const char *file = "/private/var/tmp/gex-bindmnt-file";
    mkdir(dir, 0755);
    int fd = open(file, O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
        printf("bindmnt %s: open %s: errno %d\n", what, file, errno);
        return 1;
    }
    close(fd);
    int bad = 0;
    if (strcmp(what, "noent") == 0) {
        bad |= expect("no entitlement", mount("bindfs", firmware, 0, (void *)"/usr"), EPERM);
    } else {
        bad |= expect("a file covered", mount("bindfs", file, 0, (void *)"/usr"), ENOTDIR);
        static char longpath[1100];
        memset(longpath, 'a', sizeof longpath - 1);
        longpath[0] = '/';
        bad |= expect("a directory the profile does not let it cover", mount("bindfs", dir, 0, (void *)"/usr"), EPERM);
        bad |= expect("a path of 1099 bytes", mount("bindfs", firmware, 0, longpath), ENAMETOOLONG);
        bad |= expect("no such directory", mount("bindfs", firmware, 0, (void *)"/private/var/tmp/gex-bindmnt-none"), ENOENT);
        if (!bad) bad |= mounted(firmware);
    }
    if (bad) return 1;
    printf("bindmnt %s ok\n", what);
    return 0;
}

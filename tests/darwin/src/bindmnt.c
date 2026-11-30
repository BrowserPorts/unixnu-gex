// mount(2) of bindfs, as far as it goes before the label of its root: the
// covered path a directory (ENOTDIR); the platform profile's file-mount,
// which lets a bindfs mount cover only a few directories, firmware's among
// them (EPERM elsewhere); bindfs_mount's entitlement (EPERM), its argument
// copied in (MAXPATHLEN - 1 bytes with its NUL: ENAMETOOLONG), and the
// directory it binds looked up (ENOENT).
//
// With no argument the program runs as root; "noent" is the program
// without the entitlement.

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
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
    }
    if (bad) return 1;
    printf("bindmnt %s ok\n", what);
    return 0;
}

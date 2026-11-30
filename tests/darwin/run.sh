#!/bin/sh
# Run the Darwin programs under gexc and check what each prints and how it
# exits. Builds them first when bin/ has none or a source of theirs is newer
# than the last build; GEXC picks the runner.
# With program names, only those run; without, all of them.
#
# A dynamic program needs a Darwin root (GEX_DARWIN_ROOT: dyld, as UniXNU's
# webroot lays it out) and runs from inside it, and the restore's disk0
# image (GEX_DARWIN_DISK0: gexc darwin-disk0's, with its .missing) whose
# Preboot volume holds the OS cryptex image, grafted on the booted system's
# Preboot volume, which holds the shared cache. Without them it is
# skipped, or fails when it was asked for by name.
#
# The system boots with the device's payload (GEX_DARWIN_BOOT: its trust
# cache bundle and the Sandbox's platform profile and profile collections)
# with these programs' cdhashes added to its static trust cache, as an
# owner adds their own code: AMFI runs only trusted code.
#
# The web device's GPU driver is WebMetal's plugin (GEX_DARWIN_WEBMETAL: the
# bundle UniXNU's scripts/build-web-metal-plugin.py builds, ios/*.bundle),
# installed in the system volume through an overlay. Without it the
# programs that load it are skipped, or fail when asked for by name.
set -u

HERE=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
ROOT=$(CDPATH='' cd -- "$HERE/../.." && pwd)
GEXC=${GEXC:-$ROOT/target/release/gexc}
# bin/.built marks the last build that succeeded (build.sh builds every
# program): a source, the build script or WebMetal's wire header
# (metalwire's) newer than it, as a merge or an edit leaves them, has them
# built again. It is made before the build, so that a source changed during
# one is newer than it.
STAMP=$HERE/bin/.built
if [ ! -f "$STAMP" ] || [ -n "$(find -H "$HERE/src" "$HERE/build.sh" "$ROOT/third_party/WebMetal/wire/generated" -newer "$STAMP" 2>/dev/null | head -n 1)" ]; then
    mkdir -p "$HERE/bin" && touch "$STAMP.new" || exit 1
    if ! "$HERE/build.sh" >/dev/null; then
        echo "FAIL build.sh: the programs did not build" >&2
        exit 1
    fi
    mv "$STAMP.new" "$STAMP"
fi

BOOT=$HERE/bin/boot
mkdir -p "$BOOT"
# (untrusted is the one left out, and the build's stamp is no program. bin
# may be a link to where the build keeps them, which find follows with -H.)
# launchcon's entry has launch constraint category 5.
progs=$(find -H "$HERE/bin" -maxdepth 1 -type f ! -name untrusted ! -name '.built*' | sort)
cats="--category 5:$HERE/bin/launchcon"

# opaque DIR: overlayfs's mark (in its user.overlay. form) of an overlay
# directory that hides the root's of its name entirely.
opaque() {
    if command -v xattr >/dev/null 2>&1; then
        xattr -w user.overlay.opaque y "$1"
    else
        setfattr -n user.overlay.opaque -v y "$1"
    fi
}

# machos DIR: the Mach-O files under DIR, thin or fat, by their magic.
machos() {
    find "$1" -type f | while read -r f; do
        case $(od -An -N4 -tx1 "$f" | tr -d ' \n') in
        cffaedfe | cefaedfe | cafebabe) echo "$f" ;;
        esac
    done
}

# The overlays (gexc run --overlay), host trees laid over the root as part
# of its system volume. Metal.framework loads the bundle the accelerator's
# MetalPluginName names (PLUGIN) from /System/Library/Extensions: WebMetal's
# is installed there over the root's AGXMetalA10.bundle, merged with it, as
# an update of the driver would be: the driver's resource files stay as
# they are; WebMetal's Info.plist and _CodeSignature/CodeResources take the
# place of the root's (the overlay holds them to their files' modes and
# extended attributes) and its executable, WebMetal, is added. The driver's
# own executable path, AGXMetalA10.bundle/AGXMetalA10, is the shared
# cache's, which dyld loads from the cache whatever is on disk; the bundle's
# Info.plist names WebMetal instead. overlay's check overlay
# (src/overlay.c) holds a bundle that shadows the root's
# AGXMetalA10.bundle, opaque, with the root's own Info.plist and a program
# as its executable, and a bundle the root has no bundle of that name
# beside.
PLUGIN=AGXMetalA10
METAL=$HERE/bin/overlay-metal
CHECK=$HERE/bin/overlay-check
rm -rf "$METAL" "$CHECK"
if [ -n "${GEX_DARWIN_WEBMETAL:-}" ] && [ -d "$GEX_DARWIN_WEBMETAL" ]; then
    mkdir -p "$METAL/System/Library/Extensions/$PLUGIN.bundle"
    cp -Rp "$GEX_DARWIN_WEBMETAL/." "$METAL/System/Library/Extensions/$PLUGIN.bundle/"
fi
EXT=${GEX_DARWIN_ROOT:-}/System/Library/Extensions
if [ -n "${GEX_DARWIN_ROOT:-}" ] && [ -f "$EXT/AGXMetalA10.bundle/Info.plist" ] && [ -f "$EXT/AGXGPURawCounterBundle.bundle/Info.plist" ]; then
    mkdir -p "$CHECK/System/Library/Extensions/AGXMetalA10.bundle" "$CHECK/System/Library/Extensions/GexOverlay.bundle"
    chmod 755 "$CHECK/System/Library/Extensions/AGXMetalA10.bundle" "$CHECK/System/Library/Extensions/GexOverlay.bundle"
    cp -p "$EXT/AGXMetalA10.bundle/Info.plist" "$CHECK/System/Library/Extensions/AGXMetalA10.bundle/"
    cp -p "$HERE/bin/overlayexe" "$CHECK/System/Library/Extensions/AGXMetalA10.bundle/AGXMetalA10"
    opaque "$CHECK/System/Library/Extensions/AGXMetalA10.bundle"
    cp -p "$EXT/AGXGPURawCounterBundle.bundle/Info.plist" "$CHECK/System/Library/Extensions/GexOverlay.bundle/"
fi
# The overlays' code is the system's, in the static trust cache with the
# rest of it, with the entry the device's trust cache gives its own plugin
# bundles on the system volume (SHA-256, flags 0, launch constraint
# category 2, as AppleUVDMLib.plugin's and IOUSBLib.bundle's).
for o in "$METAL" "$CHECK"; do
    [ -d "$o" ] || continue
    for f in $(machos "$o"); do
        progs="$progs $f"
        cats="$cats --category 2:$f"
    done
done
if [ -n "${GEX_DARWIN_BOOT:-}" ]; then
    # shellcheck disable=SC2086
    python3 -I "$ROOT/tools/darwin-trust-cache.py" -o "$BOOT/TrustCache" --bundle "$GEX_DARWIN_BOOT/TrustCache" $cats $progs || exit 1
else
    # shellcheck disable=SC2086
    python3 -I "$ROOT/tools/darwin-trust-cache.py" -o "$BOOT/TrustCache" $cats $progs || exit 1
fi
if [ -n "${GEX_DARWIN_BOOT:-}" ] && [ -f "$GEX_DARWIN_BOOT/DeviceTree" ]; then
    cp "$GEX_DARWIN_BOOT/DeviceTree" "$BOOT/"
fi
for f in sandbox_profile.bin sandbox_builtin.bin sandbox_protobox.bin img4_anchor.der SystemVolume.attrs; do
    if [ -n "${GEX_DARWIN_BOOT:-}" ] && [ -f "$GEX_DARWIN_BOOT/$f" ]; then
        cp "$GEX_DARWIN_BOOT/$f" "$BOOT/"
    fi
done
export GEX_DARWIN_BOOT="$BOOT"

# place SRC DST: a program copied into the root, as the device's owner
# installing it as root would leave it: root's, group wheel, mode 0755, no
# flags. gex reads a file's owner, group, mode and flags from its record
# (crates/gex-kernel/src/darwin/vattr.rs, RECORD) where the system's images
# do not describe the file, as for a program put in place from outside.
place() {
    cp "$1" "$2" && chmod 755 "$2" || return 1
    if command -v xattr >/dev/null 2>&1; then
        xattr -w user.gex.darwin.attrs "uid=0 gid=0 mode=0755 flags=0" "$2"
    else
        setfattr -n user.gex.darwin.attrs -v "uid=0 gid=0 mode=0755 flags=0" "$2"
    fi
}

# Each run has a root of its own. GEX_DARWIN_ROOT is shared by every run
# of these programs (other checkouts' too, at once), the programs are put
# in its /var/tmp under fixed names, and they make files there by fixed
# names or by pid (every guest's first process is pid 2): runs at once
# would meet each other's files, and a run killed part way would leave
# files a later one trips on. So the run clones the root (clonefile(2) on
# APFS, a reflink copy elsewhere: the clone shares the root's blocks) into
# a directory of its own beside it, on its volume (GEX_DARWIN_ROOT.runs),
# empties the clone's /private/var/tmp, and runs everything there. The
# guest sees the root as it is, at the device's paths; only the shared
# root is never written. The clone goes when the run ends; one a killed run
# left is removed by the next run once that run's runner (the pid its name
# starts with) is gone.
if [ -n "${GEX_DARWIN_ROOT:-}" ]; then
    SHARED=${GEX_DARWIN_ROOT%/}
    RUNS=$SHARED.runs
    mkdir -p "$RUNS" || exit 1
    for d in "$RUNS"/*; do
        [ -d "$d" ] || continue
        owner=${d##*/}
        kill -0 "${owner%%.*}" 2>/dev/null && continue
        chmod -R u+rwX "$d" 2>/dev/null
        rm -rf "$d"
    done
    RUN=$(mktemp -d "$RUNS/$$.XXXXXX") || exit 1
    # The clone's removal takes a while; the run does not wait for it.
    trap '(chmod -R u+rwX "$RUN" 2>/dev/null; rm -rf "$RUN") &' EXIT
    trap 'exit 1' HUP INT TERM
    if ! python3 -I -c 'import ctypes, sys; c = ctypes.CDLL(None, use_errno=True); sys.exit(ctypes.get_errno() if c.clonefile(sys.argv[1].encode(), sys.argv[2].encode(), 1) else 0)' "$SHARED" "$RUN/root" 2>/dev/null &&
        ! cp -a --reflink=always "$SHARED" "$RUN/root" 2>/dev/null; then
        echo "FAIL run.sh: $SHARED cannot be cloned into $RUNS (it needs APFS's clonefile or a reflink copy)" >&2
        exit 1
    fi
    chmod -R u+rwX "$RUN/root/private/var/tmp" 2>/dev/null
    find "$RUN/root/private/var/tmp" -mindepth 1 -maxdepth 1 -exec rm -rf {} + || exit 1
    GEX_DARWIN_ROOT=$RUN/root
fi

# Each run boots from a disk0 image of its own. The booted system's
# container is mounted read-write, as a booting device's is (the Preboot
# volume, for its grafts), which leaves the image not cleanly unmounted:
# a run after it would find the disk as a device does after losing power.
# So every gexc run gets a clone of GEX_DARWIN_DISK0 as the restore left
# it, with its .missing, made beside it (clonefile(2) on APFS, a reflink
# copy elsewhere) and removed when the run ends; one a killed run left is
# removed by the next run once that run's runner is gone.
DISK0=${GEX_DARWIN_DISK0:-}
unset GEX_DARWIN_DISK0
if [ -n "$DISK0" ]; then
    for d in "$(dirname "$DISK0")"/.gex-disk0-*; do
        [ -f "$d" ] || continue
        owner=${d##*/.gex-disk0-}
        kill -0 "${owner%%-*}" 2>/dev/null && continue
        rm -f "$d"
    done
fi

# with_disk0 CMD [ARGS...]: CMD, given a fresh clone of the disk0 image
# when there is one.
with_disk0() {
    if [ -z "$DISK0" ]; then
        "$@"
        return
    fi
    d=$(dirname "$DISK0")/.gex-disk0-$$-$(date +%s)$RANDOM
    if ! python3 -I -c 'import ctypes, sys; c = ctypes.CDLL(None, use_errno=True); sys.exit(ctypes.get_errno() if c.clonefile(sys.argv[1].encode(), sys.argv[2].encode(), 1) else 0)' "$DISK0" "$d" 2>/dev/null &&
        ! cp --reflink=always "$DISK0" "$d" 2>/dev/null; then
        echo "FAIL run.sh: $DISK0 cannot be cloned beside it (it needs APFS's clonefile or a reflink copy)" >&2
        return 1
    fi
    [ -f "$DISK0.missing" ] && cp "$DISK0.missing" "$d.missing"
    GEX_DARWIN_DISK0=$d "$@"
    ran=$?
    rm -f "$d" "$d.missing"
    return $ran
}

# with_web_device CMD [ARGS...]: CMD booting as a copy of the web device
# (GEX_TEST_WEB_DEVICE) made for it beside that directory, of the files a
# run reads (its root's certificate, identity, Cryptex1 ticket, AP ticket
# and NVRAM image, which holds its nonce magazine, and the cryptex1 boot slot
# file of a device not migrated, which the run refuses; not its keys), so that what the run writes to its NVRAM
# stays in the copy; WEBDEV names the copy while CMD runs, and the copy
# is removed after unless KEEP_WEBDEV is set (the caller removes it).
with_web_device() {
    WEBDEV=$(mktemp -d "$(dirname "$GEX_TEST_WEB_DEVICE")/.gex-webdev-$$.XXXXXX") || return 1
    for f in root.der device.plist nonce-cryptex1-boot.slot cryptex1.im4m apticket.der nvram.bin; do
        [ -f "$GEX_TEST_WEB_DEVICE/$f" ] && cp -p "$GEX_TEST_WEB_DEVICE/$f" "$WEBDEV/"
    done
    GEX_DARWIN_WEB_DEVICE=$WEBDEV GEX_DARWIN_CRYPTEX1_TICKET=web-device "$@"
    ran=$?
    [ -n "${KEEP_WEBDEV:-}" ] || rm -rf "$WEBDEV"
    return $ran
}
if [ -n "${GEX_TEST_WEB_DEVICE:-}" ]; then
    for d in "$(dirname "$GEX_TEST_WEB_DEVICE")"/.gex-webdev-*; do
        [ -d "$d" ] || continue
        owner=${d##*/.gex-webdev-}
        kill -0 "${owner%%.*}" 2>/dev/null && continue
        rm -rf "$d"
    done
fi

fail=0
as=
overlay=
# The status of a run GEX_DARWIN_STRICT stops at something reported: gexc's
# for a process killed by SIGSYS.
STRICT_STOP=159
# gexc's statuses for a run whose system halts, restarts or panics
# (crates/gexc/src/darwin_run.rs).
HALT=200
RESTART=201
PANIC=202
named=$#

report() {
    name=$1 out=$2 status=$3 want_out=$4 want_status=$5
    if [ "$out" = "$want_out" ] && [ "$status" -eq "$want_status" ]; then
        echo "PASS $name"
    else
        echo "FAIL $name: status $status (want $want_status), output: $out"
        fail=1
    fi
}

check() {
    name=$1 want_out=$2 want_status=$3
    out=$(with_disk0 "$GEXC" run ${as:+--uid "$as"} "$HERE/bin/$name" 2>/dev/null)
    report "$name" "$out" $? "$want_out" "$want_status"
}

# check_as UID:GID NAME WANT_OUT WANT_STATUS: a static program, as that
# user.
check_as() {
    as=$1
    shift
    check "$@"
    as=
}

# check_root NAME WANT_OUT WANT_STATUS [ARGS...]: a dynamic program, run
# from the root's /var/tmp.
check_root() {
    name=$1 want_out=$2 want_status=$3
    shift 3
    for v in GEX_DARWIN_ROOT DISK0; do
        eval "val=\${$v:-}"
        [ -n "$val" ] && continue
        [ "$v" = DISK0 ] && v=GEX_DARWIN_DISK0
        if [ "$named" -gt 0 ]; then
            echo "FAIL $name: no $v (set it)"
            fail=1
        else
            echo "SKIP $name (set $v)"
        fi
        return
    done
    mkdir -p "$GEX_DARWIN_ROOT/var/tmp"
    place "$HERE/bin/$name" "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-$name"
    # shellcheck disable=SC2086
    out=$(with_disk0 "$GEXC" run --sysroot "$GEX_DARWIN_ROOT" ${overlay:+--overlay "$overlay"} ${as:+--uid "$as"} "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-$name" "$@" 2>/dev/null)
    report "$name" "$out" $? "$want_out" "$want_status"
}

# check_machine NAME AS WANT_OUT WANT_STATUS WANT_CONSOLE [ARGS...]: a
# dynamic program (NAME's part before a '-'), run as AS (uid:gid, or empty
# for the default), whose run ends with its system's halt, restart or
# panic. Its output and gexc's status are checked as check_root checks
# them, and the system's end must be reported once on gexc's standard
# error; for a panic, WANT_CONSOLE is an extended regular expression the
# console's line before that report (the paniclog's first line) must match.
check_machine() {
    name=$1 as=$2 want_out=$3 want_status=$4 want_console=$5
    shift 5
    for v in GEX_DARWIN_ROOT DISK0; do
        eval "val=\${$v:-}"
        [ -n "$val" ] && continue
        [ "$v" = DISK0 ] && v=GEX_DARWIN_DISK0
        if [ "$named" -gt 0 ]; then
            echo "FAIL $name: no $v (set it)"
            fail=1
        else
            echo "SKIP $name (set $v)"
        fi
        as=
        return
    done
    prog=${name%%-*}
    mkdir -p "$GEX_DARWIN_ROOT/var/tmp"
    place "$HERE/bin/$prog" "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-$prog"
    err=$(mktemp "$GEX_DARWIN_ROOT/var/tmp/.gex-machine.XXXXXX")
    # shellcheck disable=SC2086
    out=$(with_disk0 "$GEXC" run --sysroot "$GEX_DARWIN_ROOT" ${as:+--uid "$as"} "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-$prog" "$@" 2>"$err")
    status=$?
    as=
    ended=$(grep -c '^\[gex\] the system ' "$err")
    console=$(awk '/^\[gex\] the system /{print prev; exit} {prev=$0}' "$err")
    if [ "$ended" -ne 1 ]; then
        echo "FAIL $name: the system's end reported $ended times (status $status), output: $out"
        tail -n 8 "$err" | sed 's/^/    /'
        fail=1
    elif [ -n "$want_console" ] && ! printf '%s\n' "$console" | grep -Eqx -- "$want_console"; then
        echo "FAIL $name: the console's paniclog line: $console"
        fail=1
    else
        report "$name" "$out" "$status" "$want_out" "$want_status"
    fi
    rm -f "$err"
}

# check_webmetal NAME WANT_OUT WANT_STATUS: a dynamic program that uses the
# accelerator's GPU, which a gexc built without WebMetal's executor does
# not have (`gexc webmetal-info` says so): skipped, or failed when it was
# asked for by name.
check_webmetal() {
    if ! "$GEXC" webmetal-info >/dev/null 2>&1; then
        if [ "$named" -gt 0 ]; then
            echo "FAIL $1: this gexc has no WebMetal executor (build it with --features webmetal)"
            fail=1
        else
            echo "SKIP $1 (gexc built without WebMetal's executor)"
        fi
        return
    fi
    check_root "$@"
}

# check_metal NAME WANT_OUT WANT_STATUS: a program that uses Metal through
# the root's Metal.framework, which needs WebMetal's executor in gexc and
# WebMetal's bundle in the system volume, through its overlay: skipped
# without them, or failed when it was asked for by name.
check_metal() {
    if [ -n "${GEX_DARWIN_ROOT:-}" ] && [ ! -d "$METAL" ]; then
        if [ "$named" -gt 0 ]; then
            echo "FAIL $1: no WebMetal bundle to install (set GEX_DARWIN_WEBMETAL to the built bundle)"
            fail=1
        else
            echo "SKIP $1 (set GEX_DARWIN_WEBMETAL to the built WebMetal bundle)"
        fi
        return
    fi
    overlay=$METAL
    check_webmetal "$@"
    overlay=
}

# check_root_as UID:GID NAME WANT_OUT WANT_STATUS [ARGS...]: check_root, the
# program run as that user and group.
check_root_as() {
    as=$1
    shift
    check_root "$@"
    as=
}

run() {
    case $1 in
    hello-static) check hello-static "hello from darwin" 0 ;;
    bsd-carry) check bsd-carry "carry ok" 0 ;;
    commpage) check commpage "" 0 ;;
    tcall) check tcall "tcall ok" 0 ;;
    bsdthr) check bsdthr "bsdthr ok" 0 ;;
    waits) check waits "waits ok" 0 ;;
    hold) check hold "hold ok" 0 ;;
    cpuclk) check cpuclk "cpuclk ok" 0 ;;
    pipewr) check pipewr "pipewr ok" 0 ;;
    pipeinfo) check pipeinfo "open r size 0 blocks 0 blksize 16384 status 0
open w size 0 blocks 0 blksize 16384 status 0
written r size 5 blocks 1 blksize 16384 status 0
written w size 5 blocks 1 blksize 16384 status 0
async r size 5 blocks 1 blksize 16384 status 4
async w size 5 blocks 1 blksize 16384 status 0
reader r size 0 blocks 0 blksize 16384 status 8
read r size 0 blocks 0 blksize 16384 status 0
writer r size 65536 blocks 1 blksize 65536 status 16
writer w size 65536 blocks 1 blksize 65536 status 0
drained r size 0 blocks 0 blksize 65536 status 0
closed r size 3 blocks 1 blksize 65536 status 128
select-w r size 0 blocks 0 blksize 16384 status 16384
select-w w size 0 blocks 0 blksize 16384 status 0
select-r w size 0 blocks 0 blksize 16384 status 16384
closed w size 0 blocks 0 blksize 16384 status 16512
pipeinfo ok" 0 ;;
    unixname) check unixname "unixname ok" 0 ;;
    sysids) check sysids "sysids ok" 0 ;;
    xproc) check xproc "xproc ok" 0 ;;
    xmach) check_as 0:0 xmach "xmach ok" 0 ;;
    xsys) check_as 0:0 xsys "xsys ok" 0 ;;
    ownrec) check ownrec "ownrec ok" 0 ;;
    # From the root, where the platform profile's process-exec rules know
    # the path's owner: a RELEASE kernel's EBADEXEC (85), then ECHILD (10).
    xspawn) check_root xspawn "xspawn 85 10" 0 ;;
    # The host's standard streams as XNU shows what each really is, as
    # root: standard input a regular file (the file's stat, the caller's),
    # standard output a pipe (pipe_stat, the host's buffer), standard error
    # the host's null device (the system's /dev/null); then each a pipe.
    stdstat)
        out=$(with_disk0 "$GEXC" run --uid 0:0 "$HERE/bin/stdstat" < "$HERE/src/stdstat-in.txt" 2>/dev/null)
        report stdstat-file "$out" $? "fd 0 mode 100644 nlink 1 uid 0 gid 0 size 8 blksize 4096 flags 0
fd 1 mode 10660 nlink 0 uid 0 gid 0 size 0 blksize 16384 flags 0
fd 2 mode 20666 nlink 1 uid 0 gid 0 size 0 blksize 65536 flags 0" 0
        out=$(printf 'abcdef' | with_disk0 "$GEXC" run --uid 0:0 "$HERE/bin/stdstat" wait 2>/dev/null)
        report stdstat-pipe "$out" $? "fd 0 mode 10660 nlink 0 uid 0 gid 0 size 6 blksize 16384 flags 0" 0
        # Each a pipe: their kinds (proc_pidfdlist), FIONREAD and a vnode's
        # fcntl refused, their owners (pipe_pgid), proc_pidfdinfo's
        # pipe_info.
        for mode in kinds owner fdinfo; do
            out=$(printf 'abcdef' | with_disk0 "$GEXC" run --uid 0:0 "$HERE/bin/stdstat" $mode 2>/dev/null)
            case $mode in
            kinds) want="fd 0 type 6 nread 6 nocache 9
fd 1 type 6 nread 0 nocache 9" ;;
            owner) want="fd 0 pgid 0 4242
fd 1 pgid 0 4242" ;;
            fdinfo) want="fd 0 info 0 size 184 mode 10660 uid 0 fsize 6
fd 1 info 0 size 184 mode 10660 uid 0 fsize 0" ;;
            esac
            report "stdstat-$mode" "$out" $? "$want" 0
        done
        # Each a socket (a socket pair's end, as a parent may hand one over):
        # the same, so_pgid, and socket_fdinfo (whose soi_stat
        # fill_socketinfo leaves zero).
        for mode in kinds owner fdinfo; do
            out=$(python3 -I -c '
import socket, subprocess, sys
a, b = socket.socketpair()
c, d = socket.socketpair()
a.sendall(b"abcdef")
p = subprocess.Popen(sys.argv[1:], stdin=b, stdout=d, stderr=subprocess.DEVNULL)
b.close()
d.close()
got = b""
while True:
    x = c.recv(4096)
    if not x:
        break
    got += x
sys.stdout.write(got.decode())
sys.exit(p.wait())
' "$GEXC" run --uid 0:0 "$HERE/bin/stdstat" $mode)
            case $mode in
            kinds) want="fd 0 type 2 nread 6 nocache 9
fd 1 type 2 nread 0 nocache 9" ;;
            owner) want="fd 0 pgid 0 4242
fd 1 pgid 0 4242" ;;
            fdinfo) want="fd 0 info 0 size 792 mode 0 uid 0 fsize 0
fd 1 info 0 size 792 mode 0 uid 0 fsize 0" ;;
            esac
            report "stdstat-socket-$mode" "$out" $? "$want" 0
        done ;;
    # disk0's character node as root, on the run's own clone of the image:
    # the GPT, its backup, the container's superblock as the boot's update
    # of the container to read-write wrote it (not cleanly unmounted), a
    # writer refused (EBUSY). An
    # image its build left incomplete is reported at the open, where a
    # strict run stops.
    diskrw)
        if [ -z "$DISK0" ]; then
            if [ "$named" -gt 0 ]; then echo "FAIL diskrw: no GEX_DARWIN_DISK0 (set it)"; fail=1; else echo "SKIP diskrw (set GEX_DARWIN_DISK0)"; fi
        else
            strict=${GEX_DARWIN_STRICT:-}
            GEX_DARWIN_STRICT=0
            check_as 0:0 diskrw "diskrw gpt 1 backup 1 nx 1
diskrw xid 44 clean 0
diskrw rw 16
diskrw ok" 0
            GEX_DARWIN_STRICT=$strict
            if [ "$strict" = 1 ] && [ -s "$DISK0.missing" ]; then
                check_as 0:0 diskrw "" $STRICT_STOP
            fi
        fi ;;
    exclusive-pair) check exclusive-pair "" 0 ;;
    aes) check aes "" 0 ;;
    hello) check_root hello "hello from /var/tmp/gex-darwin-hello with 2 arguments" 0 a b ;;
    pthread) check_root pthread "pthread 4000" 0 ;;
    dispatch) check_root dispatch "dispatch 55 140" 0 ;;
    dispatch-signal) check_root dispatch-signal "dispatch-signal 2" 0 ;;
    sighandler) check_root sighandler "sighandler 3" 0 ;;
    kq-pipe) check_root kq-pipe "kq-pipe 7" 0 ;;
    pipe) check_root pipe "pipe ok" 0 ;;
    ioctl) check_root ioctl "ioctl ok" 0 ;;
    lockf) check_root lockf "lockf ok" 0 ;;
    fsops) check_root fsops "fsops ok" 0 ;;
    sigthread) check_root sigthread "sigthread ok" 0 ;;
    sigio) check_root sigio "sigio ok" 0 ;;
    vnode) check_root vnode "vnode ok" 0 ;;
    codesig) check_root codesig "codesig ok" 0 ;;
    rlimit) check_root rlimit "rlimit ok" 0 ;;
    apple) check_root apple "apple ok" 0 ;;
    exec)
        if [ -n "${GEX_DARWIN_ROOT:-}" ]; then
            mkdir -p "$GEX_DARWIN_ROOT/var/tmp"
            place "$HERE/bin/hello-fat" "$GEX_DARWIN_ROOT/var/tmp/gex-exec-fat"
            place "$HERE/bin/hello-arm64e" "$GEX_DARWIN_ROOT/var/tmp/gex-exec-arm64e"
        fi
        check_root exec "exec ok
hello from /var/tmp/gex-exec-fat with 1 argument" 0
        ;;
    spawn)
        if [ -n "${GEX_DARWIN_ROOT:-}" ]; then
            mkdir -p "$GEX_DARWIN_ROOT/var/tmp"
            place "$HERE/bin/hello-fat" "$GEX_DARWIN_ROOT/var/tmp/gex-spawn-fat"
        fi
        check_root spawn "spawn ok" 0
        ;;
    wait) check_root wait "wait ok" 0 ;;
    # A dynamic child spawned in its own group, refused a setpgid after
    # its exec, waited for, its time among the reaped children's, its
    # shared cache the parent's.
    dynspawn) check_root dynspawn "dynspawn spawn 0 pgid 1 setpgid 13 wait 1 exit 7
dynspawn usage 1
dynspawn ok" 0 ;;
    # A pipe() pipe's ends inherited by a spawned dynamic child, which
    # reads the parent's message to the end of the file and answers it.
    pipespawn) check_root pipespawn "pipespawn spawn 0 answer 21:through a darwin pipe wait 1 exit 0
pipespawn ok" 0 ;;
    sigchld) check_root sigchld "sigchld ok" 0 ;;
    procknote) check_root procknote "procknote ok" 0 ;;
    fork) check_root fork "fork ok" 0 ;;
    jobctl) check_root jobctl "jobctl ok" 0 ;;
    setexec) check_root setexec "setexec ok" 0 ;;
    taskpolicy) check_root taskpolicy "taskpolicy ok" 0 ;;
    priority) check_root priority "priority ok" 0 ;;
    threadpolicy) check_root threadpolicy "threadpolicy ok" 0 ;;
    poll) check_root poll "poll ok" 0 ;;
    itimer) check_root itimer "itimer ok" 0 ;;
    threadsuspend) check_root threadsuspend "threadsuspend ok" 0 ;;
    threadstate) check_root threadstate "threadstate ok" 0 ;;
    thinfo) check_root thinfo "thinfo ok" 0 ;;
    tasksuspend) check_root tasksuspend "tasksuspend ok" 0 ;;
    portrefs) check_root portrefs "portrefs ok" 0 ;;
    crosstask) check_root crosstask "crosstask ok" 0 ;;
    spawnports) check_root spawnports "spawnports ok" 0 ;;
    taskname) check_root taskname "taskname ok" 0 ;;
    taskreg) check_root taskreg "taskreg ok" 0 ;;
    procfind) check_root procfind "procfind ok" 0 ;;
    debugport) check_root debugport "debugport ok" 0 ;;
    excports) check_root excports "excports ok" 0 ;;
    pages) check_root pages "pages ok" 0 ;;
    mmapflags) check_root mmapflags "mmapflags ok" 0 ;;
    madvise) check_root madvise "madvise ok" 0 ;;
    memlimit) check_root memlimit "memlimit ok" 0 ;;
    excdeliver) check_root excdeliver "excdeliver ok" 0 ;;
    corpse) check_root corpse "corpse ok" 0 ;;
    corpsefork) check_root corpsefork "corpsefork ok" 0 ;;
    startsusp) check_root startsusp "startsusp ok" 0 ;;
    readports) check_root readports "readports ok" 0 ;;
    taskthreads) check_root taskthreads "taskthreads ok" 0 ;;
    policy) check_root policy "policy ok" 0 ;;
    creds) check_root creds "creds ok" 0 ;;
    uniqueid) check_root uniqueid "uniqueid ok" 0 ;;
    procinfo) check_root procinfo "procinfo ok" 0 ;;
    persona) check_root persona "persona ok" 0 ;;
    killperm) check_root killperm "killperm ok" 0 ;;
    exitreason) check_root exitreason "exitreason ok" 0 ;;
    sigwait) check_root sigwait "sigwait ok" 0 ;;
    pagezero) check_root pagezero "pagezero ok" 0 ;;
    cputime) check_root cputime "cputime ok" 0 ;;
    vtimer) check_root vtimer "vtimer ok" 0 ;;
    protect) check_root protect "protect ok" 0 ;;
    efault) check_root efault "efault ok" 0 ;;
    procpolicy) check_root procpolicy "procpolicy ok" 0 ;;
    cpumon) check_root cpumon "cpumon ok" 0 ;;
    nocldwait) check_root nocldwait "nocldwait ok" 0 ;;
    bsdru) check_root bsdru "bsdru ok" 0 ;;
    boottime) check_root boottime "boottime ok" 0 ;;
    timebase) check_root timebase "timebase ok" 0 ;;
    sysctlnodes) check_root sysctlnodes "sysctlnodes ok" 0 ;;
    # The IPSW's /chosen, which iBoot fills in on the device: ECID and chip
    # zero (img4::CHOSEN_STAND_IN).
    ignition) check_root ignition 'ignition J120AP ecid 0 chip 0 level 0 version ""' 0 ;;
    # The web device (GEX_TEST_WEB_DEVICE, gexc darwin-web-device's): its
    # boot puts its identity in /chosen, which the blob takes, and its AP
    # ticket's love in /chosen/manifest-properties, the blob's version
    # (empty without an AP ticket).
    ignitionweb)
        if [ -z "${GEX_TEST_WEB_DEVICE:-}" ]; then
            if [ "$named" -gt 0 ]; then
                echo "FAIL ignitionweb: no GEX_TEST_WEB_DEVICE (set it)"
                fail=1
            else
                echo "SKIP ignitionweb (set GEX_TEST_WEB_DEVICE)"
            fi
        else
            shown=$("$GEXC" darwin-web-device show "$GEX_TEST_WEB_DEVICE")
            ecid=$(echo "$shown" | sed -n 's/^ECID //p')
            love=$(echo "$shown" | sed -n 's/^manifest-properties love //p')
            with_web_device check_root ignition "ignition J120AP ecid $ecid chip 8011 level 0 version \"$love\"" 0
        fi ;;
    # The NVRAM variables (IODTNVRAM), on a copy of the web device whose
    # NVRAM is its factory one: as root, then as a user. The root run's
    # forced sync leaves its variables in the copy's NVRAM image, a valid
    # version 2 bank.
    nvram)
        if [ -z "${GEX_TEST_WEB_DEVICE:-}" ]; then
            if [ "$named" -gt 0 ]; then
                echo "FAIL nvram: no GEX_TEST_WEB_DEVICE (set it)"
                fail=1
            else
                echo "SKIP nvram (set GEX_TEST_WEB_DEVICE)"
            fi
        else
            KEEP_WEBDEV=1 with_web_device check_root_as 0:0 nvram "nvram ok" 0 root
            if [ -d "${WEBDEV:-}" ]; then
                if ! python3 -I - "$WEBDEV/nvram.bin" <<'EOF2'
import struct, sys
b = open(sys.argv[1], 'rb').read()
def adler(d):
    a, c = 1, 0
    for x in d:
        a = (a + x) % 65521
        c = (c + a) % 65521
    return (c << 16) | a
ok = len(b) == 0x2000 and b[4:10] == b'2nvram' and struct.unpack_from('<I', b, 16)[0] == adler(b[20:])
for v in (b'boot-args=-v debug=0x14e\0', b'gex-synced=1\0', b'root-live-fs=1\0'):
    ok = ok and v in b[48:]
ok = ok and b'gex-data=' not in b and b'gex-tool=' not in b
sys.exit(0 if ok else 1)
EOF2
                then
                    echo "FAIL nvram: the web device's NVRAM image after the run lacks what the run synced"
                    fail=1
                fi
                rm -rf "$WEBDEV"
            fi
            with_web_device check_root_as 501:501 nvram "nvram user ok" 0 user
        fi ;;
    # gethostuuid and IOPlatformUUID on a copy of the web device: the UUID
    # its identity in /chosen gives (generatePlatformUUID's SHA-1 name-space
    # UUID of unique-chip-id and chip-id, little-endian as its boot puts
    # them), as root and as a user.
    hostuuid)
        if [ -z "${GEX_TEST_WEB_DEVICE:-}" ]; then
            if [ "$named" -gt 0 ]; then
                echo "FAIL hostuuid: no GEX_TEST_WEB_DEVICE (set it)"
                fail=1
            else
                echo "SKIP hostuuid (set GEX_TEST_WEB_DEVICE)"
            fi
        else
            want=$(python3 -I - "$GEX_TEST_WEB_DEVICE/device.plist" <<'EOF2'
import hashlib, plistlib, struct, sys
d = plistlib.load(open(sys.argv[1], 'rb'))
space = bytes.fromhex('A6DD4CCBB5E84AF5ACDDB6DC6A0542B8')
h = bytearray(hashlib.sha1(space + struct.pack('<Q', d['ApECID']) + struct.pack('<I', d['ApChipID'])).digest()[:16])
h[6] = (h[6] & 0x0f) | 0x50
h[8] = (h[8] & 0x3f) | 0x80
x = h.hex().upper()
print('-'.join((x[:8], x[8:12], x[12:16], x[16:20], x[20:])))
EOF2
)
            with_web_device check_root hostuuid "hostuuid ok" 0 "$want" root
            with_web_device check_root_as 501:501 hostuuid "hostuuid user ok" 0 "$want" user
        fi ;;
    kernproc) check_root kernproc "kernproc ok" 0 ;;
    vmregion) check_root vmregion "vmregion ok" 0 ;;
    msync) check_root msync "msync ok" 0 ;;
    rlimitctl) check_root rlimitctl "rlimitctl ok" 0 ;;
    iokit) check_root iokit "iokit ok" 0 ;;
    # AppleSEPManager's user client with no sepOS: the sepOS's load and the selectors that need
    # the SEP running answer not ready, and a strict run stops at the first of them, the kernel's
    # report naming the decrypted sepOS GEX_DARWIN_SEPOS would give.
    sepmgr)
        strict=${GEX_DARWIN_STRICT:-}
        GEX_DARWIN_STRICT=0
        check_root sepmgr "sepmgr ok" 0
        GEX_DARWIN_STRICT=$strict
        if [ "$strict" = 1 ]; then
            check_root sepmgr "sepmgr load" $STRICT_STOP load
            check_root sepmgr "sepmgr ping" $STRICT_STOP ping
        fi ;;
    sepmgrdeny) check_root sepmgrdeny "sepmgrdeny ok" 0 ;;
    storagereg) check_root storagereg "storagereg ok" 0 ;;
    machclock) check_root machclock "machclock ok" 0 ;;
    atmflag) check_root atmflag "atmflag ok" 0 entitled ;;
    timeouts) check_root timeouts "timeouts ok" 0 ;;
    wlqos) check_root wlqos "wlqos ok" 0 ;;
    halfclose) check_root halfclose "halfclose ok" 0 ;;
    pipedrain) check_root pipedrain "pipedrain ok" 0 ;;
    sodrain) check_root sodrain "sodrain ok" 0 ;;
    kqdrain) check_root kqdrain "kqdrain ok" 0 ;;
    closewait) check_root closewait "closewait ok" 0 ;;
    sotimeo) check_root sotimeo "sotimeo ok" 0 ;;
    alarmwake) check_root alarmwake "alarmwake ok" 0 ;;
    vnextend) check_root vnextend "vnextend ok" 0 ;;
    procmask) check_root procmask "procmask ok" 0 ;;
    guardesc) check_root guardesc "guardesc ok" 0 ;;
    rcvlarge) check_root rcvlarge "rcvlarge ok" 0 ;;
    extractright) check_root extractright "extractright ok" 0 ;;
    sonce) check_root sonce "sonce ok" 0 ;;
    vmwx) check_root vmwx "vmwx ok" 0 ;;
    sockopts) check_root sockopts "sockopts ok" 0 ;;
    pathrules) check_root pathrules "pathrules ok" 0 ;;
    pty) check_root pty "pty ok" 0 ;;
    ptyjob) check_root ptyjob "ptyjob ok" 0 ;;
    ptyclose) check_root ptyclose "ptyclose ok" 0 ;;
    bsdpty) check_root bsdpty "bsdpty ok" 0 ;;
    devfs) check_root devfs "devfs ok" 0 ;;
    disknodes) check_root disknodes "disknodes ok" 0 ;;
    # The disk nodes' I/O, on the restore's disk0 image (as root); an image
    # its build left incomplete is reported at the open, where a strict
    # run stops.
    diskio)
        if [ -z "$DISK0" ]; then
            if [ "$named" -gt 0 ]; then echo "FAIL diskio: no GEX_DARWIN_DISK0 (set it)"; fail=1; else echo "SKIP diskio (set GEX_DARWIN_DISK0)"; fi
        else
            strict=${GEX_DARWIN_STRICT:-}
            GEX_DARWIN_STRICT=0
            check_root_as 0:0 diskio "diskio ok" 0
            GEX_DARWIN_STRICT=$strict
            if [ "$strict" = 1 ] && [ -s "$DISK0.missing" ]; then
                check_root_as 0:0 diskio "" $STRICT_STOP
            fi
        fi ;;
    fsfreeze) check_root_as 0:0 fsfreeze "fsfreeze ok" 0 ;;
    fmount) check_root fmount "fmount ok" 0 ;;
    mntupdate) check_root_as 0:0 mntupdate "mntupdate ok" 0 ;;
    fsstatwait) check_root fsstatwait "fsstatwait ok" 0 ;;
    devattr) check_root devattr "devattr ok" 0 ;;
    loadavg) check_root loadavg "loadavg ok" 0 ;;
    ttyinfo) check_root ttyinfo "ttyinfo ok" 0 ;;
    hoststat) check_root hoststat "hoststat ok" 0 ;;
    ttydead) check_root ttydead "ttydead ok" 0 ;;
    fcntltty) check_root fcntltty "fcntltty ok" 0 ;;
    nosigpipe) check_root nosigpipe "nosigpipe ok" 0 ;;
    realdev) check_root realdev "realdev ok" 0 ;;
    ttydrain) check_root ttydrain "ttydrain ok" 0 ;;
    revoke) check_root revoke "revoke ok" 0 ;;
    dgrambuf) check_root dgrambuf "dgrambuf ok" 0 ;;
    streambuf) check_root streambuf "streambuf ok" 0 ;;
    ioreg) check_root ioreg "ioreg ok" 0 ;;
    accel) check_root accel "accel ok" 0 ;;
    accelr) check_root accelr "accel ok" 0 restricted ;;
    metalwire) check_webmetal metalwire "metalwire ok" 0 ;;
    # The digest WebMetal's macOS test shim prints for the same program
    # (and the Mac's own Metal device: every output is exact).
    metal) check_metal metal "metal AGXA10XDevice 8dd26b24238872f1" 0 ;;
    iosurface) check_root iosurface "iosurface ok" 0 container ;;
    iosurfacex) check_root iosurfacex "iosurfacex ok" 0 container ;;
    # splashboardd and PreBoard run as mobile.
    iosurfacesplash) check_root_as 501:501 iosurfacesplash "iosurface ok" 0 ;;
    iosurfacexpreboard) check_root_as 501:501 iosurfacexpreboard "iosurfacex ok" 0 ;;
    iogpudev) check_root iogpudev "iogpudev ok" 0 ;;
    iomfb)
        # The test embedder's panel records the frames, beside the boot
        # payload in bin; frame-check.py checks the one the program swapped.
        # The program is signed as splashboardd, which runs as mobile.
        frames=$HERE/bin/frames
        rm -rf "$frames"
        mkdir -p "$frames"
        export GEX_DARWIN_FRAMES="$frames"
        check_root_as 501:501 iomfb "iomfb ok" 0
        unset GEX_DARWIN_FRAMES
        if [ -n "${GEX_DARWIN_ROOT:-}" ] && ! python3 -I "$HERE/frame-check.py" "$frames"; then
            echo "FAIL iomfb: the recorded frame"
            fail=1
        fi
        rm -rf "$frames"
        ;;
    # As splashboardd, which runs as mobile.
    iomfbmain) check_root_as 501:501 iomfbmain "iomfbmain ok" 0 ;;
    xattr) check_root xattr "xattr ok" 0 ;;
    fileport) check_root fileport "fileport ok" 0 ;;
    guarded) check_root guarded "guarded ok" 0 ;;
    vectored) check_root vectored "vectored ok" 0 ;;
    pathconf) check_root pathconf "pathconf ok" 0 ;;
    mlock) check_root mlock "mlock ok" 0 ;;
    fdinfo) check_root fdinfo "fdinfo ok" 0 ;;
    setattr) check_root setattr "setattr ok" 0 ;;
    vmcopy) check_root vmcopy "vmcopy ok" 0 ;;
    vmshare) check_root vmshare "vmshare ok" 0 ;;
    remap) check_root remap "remap ok" 0 ;;
    vmwrite) check_root vmwrite "vmwrite ok" 0 ;;
    freezer) check_root freezer "freezer ok" 0 ;;
    ment) check_root ment "ment ok" 0 ;;
    ubcmap) check_root ubcmap "ubcmap ok" 0 ;;
    mapfirst) check_root mapfirst "mapfirst ok" 0 ;;
    # A mapping over a file's mapping: its pages past the file's end are
    # memory, an in-place remap keeps them absent.
    mapover) check_root mapover "mapover ok" 0 ;;
    # A store to a writable shared-cache page: the region's entry there
    # becomes the task's copy, the page its own.
    regioncow) check_root regioncow "regioncow before submap 1 prot 1 max 1 inherit 0 after submap 0 prot 3 max 3 inherit 1 grew 1
regioncow ok" 0 ;;
    purgeable) check_root purgeable "purgeable ok" 0 ;;
    mentreuse) check_root mentreuse "mentreuse ok" 0 ;;
    sockevent) check_root sockevent "sockevent ok" 0 ;;
    evsock) check_root evsock "evsock ok" 0 ;;
    thcwd) check_root thcwd "thcwd ok" 0 ;;
    clone) check_root clone "clone ok" 0 ;;
    renameswap) check_root renameswap "renameswap ok" 0 ;;
    pidhold) check_root pidhold "pidhold ok" 0 ;;
    fixedcalls) check_root fixedcalls "fixedcalls ok" 0 ;;
    sockerr) check_root sockerr "sockerr ok" 0 ;;
    select) check_root select "select ok" 0 ;;
    filesec) check_root filesec "filesec ok" 0 ;;
    psem) check_root psem "psem ok" 0 ;;
    aio) check_root aio "aio ok" 0 ;;
    statino) check_root statino "statino ok" 0 ;;
    statfsino) check_root statfsino "statfsino ok" 0 ;;
    dirino) check_root dirino "dirino ok" 0 ;;
    workinterval) check_root workinterval "workinterval ok" 0 ;;
    eventlink) check_root eventlink "eventlink ok" 0 ;;
    voucherx) check_root voucherx "voucherx ok" 0 ;;
    circular) check_root circular "circular ok" 0 ;;
    importance) check_root importance "importance ok" 0 ;;
    lockimp) check_root lockimp "lockimp ok" 0 ;;
    coalition) check_root coalition "coalition ok" 0 ;;
    spawnfa) check_root spawnfa "spawnfa ok" 0 ;;
    watchport) check_root watchport "watchport ok" 0 ;;
    ipcfd) check_root ipcfd "ipcfd ok" 0 ;;
    fpinfo) check_root fpinfo "fpinfo ok" 0 ;;
    openmode) check_root openmode "openmode ok" 0 ;;
    pshared) check_root pshared "pshared ok" 0 ;;
    lastclose) check_root lastclose "lastclose ok" 0 ;;
    setexecbad) check_root setexecbad "setexecbad ok" 0 ;;
    sockname) check_root sockname "sockname ok" 0 ;;
    jit) check_root jit "jit ok" 0 ;;
    amfi)
        if [ -n "${GEX_DARWIN_ROOT:-}" ]; then
            mkdir -p "$GEX_DARWIN_ROOT/var/tmp"
            place "$HERE/bin/untrusted" "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-untrusted"
            place "$HERE/bin/gta" "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-gta"
        fi
        check_root amfi "amfi ok" 0
        ;;
    sbxinit) check_root sbxinit "sbxinit ok" 0 ;;
    sbxexec) check_root sbxexec "sbxexec ok" 0 ;;
    launchcon)
        if [ -n "${GEX_DARWIN_ROOT:-}" ]; then
            mkdir -p "$GEX_DARWIN_ROOT/var/tmp"
            for c in lcself lcparent lcresp lcfact lcok; do
                place "$HERE/bin/$c" "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-$c"
            done
        fi
        check_root launchcon "launchcon ok" 0
        ;;
    sbxkill)
        if [ -n "${GEX_DARWIN_ROOT:-}" ]; then
            mkdir -p "$GEX_DARWIN_ROOT/var/tmp"
            for c in sbxstacked sbxnotstr sbxunknown sbxexec; do
                place "$HERE/bin/$c" "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-$c"
            done
        fi
        check_root sbxkill "sbxkill ok" 0
        ;;
    hostspecial) check_root_as 0:0 hostspecial "hostspecial ok" 0 ;;
    # graftdmg as root, as another user, and its copy without the
    # entitlement.
    graftdmg)
        check_root_as 0:0 graftdmg "graftdmg root ok" 0
        check_root graftdmg "graftdmg user ok" 0 user
        check_root graftnoent "graftdmg noent ok" 0 noent
        ;;
    # bindmnt as root, and its copy without the entitlement.
    bindmnt)
        check_root_as 0:0 bindmnt "bindmnt root ok" 0
        check_root_as 0:0 bindnoent "bindmnt noent ok" 0 noent
        ;;
    # tcload with its entitlement, and its copy without it.
    tcload)
        check_root tcload "tcload ok" 0
        check_root tcloadnoent "tcload noent ok" 0 noent
        ;;
    # inet6 as root, and as another user.
    inet6)
        check_root_as 0:0 inet6 "inet6 root ok" 0
        check_root inet6 "inet6 user ok" 0 user
        ;;
    # rusage's kept fields, with the reports of the others let pass; then
    # a strict run stops at the report, and reads a child posix_spawn has
    # just returned whole.
    rusage)
        strict=${GEX_DARWIN_STRICT:-}
        GEX_DARWIN_STRICT=0
        check_root_as 0:0 rusage "rusage ok" 0
        GEX_DARWIN_STRICT=$strict
        if [ "$strict" = 1 ]; then
            check_root rusage "rusage stop" $STRICT_STOP stop
        fi
        check_root rusage "rusage spawned ok" 0 spawned
        ;;
    sbxmask) check_root sbxmask "sbxmask ok" 0 ;;
    sbxnet) check_root sbxnet "sbxnet ok" 0 ;;
    sbxiokit) check_root sbxiokit "sbxiokit ok" 0 ;;
    sbxpriv) check_root_as 0:0 sbxpriv "sbxpriv ok" 0 ;;
    sbxfile) check_root sbxfile "sbxfile ok" 0 ;;
    sbxscrub) check_root sbxscrub "sbxscrub ok" 0 ;;
    cfrunloop) check_root cfrunloop "cfrunloop 3 1" 0 ;;
    xpc-anon) check_root xpc-anon "xpc-anon 42" 0 ;;
    layout) check_root layout "layout ok" 0 ;;
    overlay)
        # Without the root's bundles to shadow and stand beside, there is
        # no check overlay: the program then finds nothing laid over it.
        [ -d "$CHECK" ] && overlay=$CHECK
        check_root overlay "overlay ok" 0
        overlay=
        ;;
    shregion) check_root shregion "shregion ok" 0 ;;
    owners) check_root owners "owners ok" 0 ;;
    console) check_root console "console ok" 0 ;;
    stackfb) check_root stackfb "stackfb ok" 0 ;;
    # apfsroles' devices are disk1's while the storage's units are
    # unmeasured stand-ins.
    apfsroles) check_root apfsroles "apfsroles errors ok
preboot /dev/disk1s5
system /dev/disk1s1
/dev/disk1s3 /private/xarts apfs nosuid,nodev,nobrowse,rw 0x100
/dev/disk1s1 / apfs ro 0x1
/dev/disk1s5 /private/preboot apfs nosuid,nodev,nobrowse,ro 0x10
/dev/disk1s2 /private/var apfs nosuid,nodev,rw 0x40
/dev/disk1s6 /private/var/MobileSoftwareUpdate apfs nosuid,nodev,nobrowse,rw 0xc0
/dev/disk1s4 /private/var/hardware apfs nosuid,nodev,nobrowse,rw 0x140" 0 ;;
    # A process spawned with a crash behavior: the ends that do not panic,
    # the spawner without the entitlement, then each end that panics the
    # system (proc_handle_critical_exit's message, panic_with_options'
    # caller in proc_prepareexit).
    crashpanic)
        check_root crashpanic "crashpanic ok" 0
        if [ -n "${GEX_DARWIN_ROOT:-}" ]; then
            place "$HERE/bin/crashpanicnoent" "$GEX_DARWIN_ROOT/var/tmp/gex-darwin-crashpanicnoent"
        fi
        check_root crashpanicnoent "crashpanic noent ok" 0
        ;;
    crashpanic-exit | crashpanic-onexit | crashpanic-deadline | crashpanic-crash | crashpanic-abort | crashpanic-terminate)
        mode=${1#crashpanic-}
        # The child is the run's second process after the virtual init's
        # child (pid 2): pid 3.
        pre='panic\(cpu 0 caller 0xfffffff0076222a8\): '
        case $mode in
        exit | deadline) line="${pre}gex-darwin-crashpanic\[3\] exited -- no exit reason available -- \(signal 0, exit status 3 \)" ;;
        onexit) line="${pre}gex-darwin-crashpanic\[3\] exited -- no exit reason available -- \(signal 0, exit status 0 \)" ;;
        crash) line="${pre} gex-darwin-crashpanic\[3\] exited -- exit reason namespace 2 subcode 0xb description: none" ;;
        abort) line="${pre} gex-darwin-crashpanic\[3\] exited -- exit reason namespace 18 subcode 0x42 description: crashpanic abort" ;;
        terminate) line="${pre} gex-darwin-crashpanic\[3\] exited -- exit reason namespace 18 subcode 0x43 description: crashpanic terminate" ;;
        esac
        check_machine "$1" "" "spawned 3" $PANIC "$line" "$mode"
        ;;
    # A spawn that fails after its process is made: exit1(p, 1), its name
    # the spawner's.
    crashpanic-spawnfail)
        check_machine crashpanic-spawnfail "" "" $PANIC 'panic\(cpu 0 caller 0xfffffff0076222a8\): gex-darwin-crashpanic\[3\] exited -- no exit reason available -- \(signal 1, exit status 0 \)' spawnfail
        ;;
    # reboot(2) and host_reboot refused a user; as root, RB_PANIC refused
    # a process not initproc (the platform profile), and each end.
    rebootcall) check_root rebootcall "rebootcall ok" 0 ;;
    rebootcall-panic)
        as=0:0
        check_root rebootcall "rebootcall panic refused" 0 panic
        as=
        ;;
    rebootcall-halt) check_machine rebootcall-halt 0:0 "" $HALT "" halt ;;
    rebootcall-restart) check_machine rebootcall-restart 0:0 "" $RESTART "" restart ;;
    rebootcall-hostrestart) check_machine rebootcall-hostrestart 0:0 "" $RESTART "" hostrestart ;;
    # RB_UPSDELAY and HOST_REBOOT_UPSDELAY: the arm platform expert halts.
    rebootcall-upsdelay) check_machine rebootcall-upsdelay 0:0 "" $HALT "" upsdelay ;;
    rebootcall-hostupsdelay) check_machine rebootcall-hostupsdelay 0:0 "" $HALT "" hostupsdelay ;;
    # A full shutdown (reboot_kernel without RB_QUICK): proc_shutdown's
    # signals, waits and exit1, the second reboot's EBUSY, the shutdown log
    # and the files' data on the disk after (see rebootcall.c). With no
    # process to make exit, no log is written.
    rebootcall-full | rebootcall-fullhalt)
        log=${GEX_DARWIN_ROOT:-/nonexistent}/private/var/log/kernel-shutdown.log
        data=${GEX_DARWIN_ROOT:-/nonexistent}/private/var/tmp/gex-rebootcall-dirty
        rm -f "$log" "$data"
        if [ "$1" = rebootcall-fullhalt ]; then
            check_machine rebootcall-fullhalt 0:0 "" $HALT "" fullhalt
            if [ -n "${GEX_DARWIN_ROOT:-}" ] && [ -e "$log" ]; then
                echo "FAIL rebootcall-fullhalt: a shutdown log: $(cat "$log")"
                fail=1
            fi
        else
            check_machine rebootcall-full 0:0 "rebootcall full: shutting down
rebootcall W: a second reboot: -1 EBUSY
rebootcall W: T exit 3, SIGTERM from the rebooter; S signal 9, SIGTERM from the rebooter; I signal 9" $RESTART "" full
            if [ -n "${GEX_DARWIN_ROOT:-}" ] && [ -n "$DISK0" ]; then
                if ! grep -aq '^rebootcall dirty write$' "$data" 2>/dev/null || ! grep -aq 'rebootcall dirty map' "$data" 2>/dev/null; then
                    echo "FAIL rebootcall-full: the file's data did not reach the disk"
                    fail=1
                elif ! printf '%s\n' "$(cat "$log" 2>/dev/null)" | tr '\n' '|' | grep -Eqx 'Process shutdown log\.  Current time is [0-9]+ \(in seconds\)\.\|\|gex-darwin-reboo\[[0-9]+\] had to be forced closed with exit1\(\)\.\|'; then
                    echo "FAIL rebootcall-full: the shutdown log: $(cat "$log" 2>/dev/null)"
                    fail=1
                fi
            fi
        fi
        rm -f "$log" "$data"
        ;;
    *)
        echo "FAIL $1: no such program"
        fail=1
        ;;
    esac
}

if [ "$named" -gt 0 ]; then
    for p in "$@"; do
        run "$p"
    done
else
    for p in hello-static bsd-carry commpage exclusive-pair aes tcall bsdthr waits hold cpuclk pipewr pipeinfo unixname sysids xproc xmach xsys ownrec xspawn diskrw stdstat hello pthread dispatch dispatch-signal sighandler kq-pipe pipe ioctl lockf fsops sigthread sigio vnode codesig rlimit apple exec spawn wait sigchld procknote fork jobctl setexec taskpolicy priority threadpolicy poll itimer threadsuspend threadstate thinfo tasksuspend portrefs crosstask spawnports taskname taskreg procfind debugport excports pages mmapflags madvise memlimit excdeliver startsusp readports taskthreads amfi policy creds uniqueid procinfo persona killperm exitreason sigwait pagezero cputime vtimer protect efault procpolicy cpumon nocldwait bsdru boottime timebase sysctlnodes kernproc vmregion msync rlimitctl iokit storagereg ioreg accel accelr metalwire metal iosurface iosurfacex iosurfacesplash iosurfacexpreboard iogpudev iomfb iomfbmain xattr fileport guarded vectored pathconf mlock fdinfo setattr vmcopy sockevent thcwd clone renameswap pidhold fixedcalls sockerr select filesec psem aio statino statfsino dirino workinterval eventlink voucherx circular importance lockimp coalition spawnfa watchport ipcfd fpinfo openmode pshared lastclose setexecbad sockname machclock atmflag timeouts wlqos halfclose vnextend procmask guardesc rcvlarge extractright sonce vmwx sockopts evsock pathrules pty ptyjob ptyclose bsdpty devfs devattr loadavg ttyinfo hoststat ttydead fcntltty nosigpipe realdev ttydrain revoke dgrambuf streambuf jit sbxinit sbxexec sbxkill hostspecial sbxmask sbxnet sbxiokit sepmgr sepmgrdeny sbxpriv sbxfile sbxscrub cfrunloop xpc-anon layout overlay stackfb launchcon shregion console owners apfsroles disknodes diskio fsfreeze fmount mntupdate fsstatwait ignition graftdmg bindmnt tcload inet6 rusage vmshare remap vmwrite freezer ment ubcmap purgeable mentreuse mapfirst mapover regioncow ignitionweb nvram hostuuid crashpanic crashpanic-exit crashpanic-onexit crashpanic-deadline crashpanic-crash crashpanic-abort crashpanic-terminate crashpanic-spawnfail rebootcall rebootcall-panic rebootcall-halt rebootcall-restart rebootcall-hostrestart rebootcall-upsdelay rebootcall-hostupsdelay rebootcall-full rebootcall-fullhalt corpse corpsefork dynspawn pipespawn pipedrain sodrain kqdrain closewait sotimeo alarmwake; do
        run "$p"
    done
fi
exit $fail

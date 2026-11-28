// SO_RCVTIMEO and SO_SNDTIMEO (sooptcopyin_timeval, sooptcopyout_timeval,
// and sbwait's msleep for so long at most): a blocking receive or send
// that waits past its socket's time ends with EWOULDBLOCK, a send that put
// some in with what it put in. A connection's new socket has neither (its
// listener's are not copied), and accept's sleep has no timeout.

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int bad(const char *what, long got, long want) {
    printf("sotimeo: %s: %ld, want %ld\n", what, got, want);
    fflush(stdout);
    return 1;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static int set_timeo(int s, int name, long sec, int usec) {
    struct timeval tv = {sec, usec};
    return setsockopt(s, SOL_SOCKET, name, &tv, sizeof tv);
}

// A receive or send that fails with EWOULDBLOCK after `ms` (its socket's
// time), not before and not long after.
static int timed(const char *what, long r, uint64_t t0, uint64_t ms) {
    uint64_t took = now_ms() - t0;
    if (r != -1 || errno != EAGAIN) return bad(what, r < 0 ? errno : r, EAGAIN);
    if (took < ms) return bad(what, (long)took, (long)ms);
    if (took > ms + 1500) return bad(what, (long)took, (long)ms + 1500);
    return 0;
}

// A connection to the listener at `arg`, a second on.
static void *connect_later(void *arg) {
    usleep(1000000);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    connect(c, (struct sockaddr *)arg, sizeof(struct sockaddr_in));
    return (void *)(intptr_t)c;
}

int main(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return bad("socketpair", errno, 0);

    // None set: a zero timeval, its 16 bytes said.
    struct timeval tv;
    socklen_t len = sizeof tv;
    memset(&tv, 0xa5, sizeof tv);
    if (getsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, &len) != 0) return bad("getsockopt", errno, 0);
    if (len != 16 || tv.tv_sec != 0 || tv.tv_usec != 0) return bad("the time none set", tv.tv_sec * 1000000 + tv.tv_usec + (long)len * 1000000000L, 16 * 1000000000L);
    unsigned char raw[16];
    memset(raw, 0xa5, sizeof raw);
    len = sizeof raw;
    getsockopt(sv[0], SOL_SOCKET, SO_SNDTIMEO, raw, &len);
    for (int i = 0; i < 16; i++)
        if (raw[i] != 0) return bad("a byte of the timeval none set", raw[i], 0);

    // sooptcopyin_timeval: all 16 bytes, seconds not negative, microseconds
    // under a second.
    struct timeval t1 = {1, 0};
    if (setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &t1, 8) != -1 || errno != EINVAL) return bad("a short timeval", errno, EINVAL);
    if (set_timeo(sv[0], SO_RCVTIMEO, 0, 1000000) != -1 || errno != EDOM) return bad("a second of microseconds", errno, EDOM);
    if (set_timeo(sv[0], SO_RCVTIMEO, 0, -1) != -1 || errno != EDOM) return bad("negative microseconds", errno, EDOM);
    if (set_timeo(sv[0], SO_SNDTIMEO, -1, 0) != -1 || errno != EDOM) return bad("negative seconds", errno, EDOM);
    if (setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, (void *)8, sizeof tv) != -1 || errno != EFAULT) return bad("an unreadable timeval", errno, EFAULT);

    // Set, and read back as set; a shorter buffer takes its share.
    if (set_timeo(sv[0], SO_RCVTIMEO, 0, 250000) != 0) return bad("set SO_RCVTIMEO", errno, 0);
    len = sizeof tv;
    getsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &tv, &len);
    if (len != 16 || tv.tv_sec != 0 || tv.tv_usec != 250000) return bad("SO_RCVTIMEO read back", tv.tv_usec, 250000);
    len = sizeof tv;
    getsockopt(sv[0], SOL_SOCKET, SO_SNDTIMEO, &tv, &len);
    if (tv.tv_sec != 0 || tv.tv_usec != 0) return bad("SO_SNDTIMEO, not set", tv.tv_usec, 0);
    long long secs = -1;
    len = sizeof secs;
    getsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &secs, &len);
    if (len != 8 || secs != 0) return bad("SO_RCVTIMEO into 8 bytes", (long)len, 8);

    // A unix stream's receive: recv, read and recvmsg each time out.
    char buf[256];
    uint64_t t0 = now_ms();
    if (timed("recv", recv(sv[0], buf, sizeof buf, 0), t0, 250)) return 1;
    t0 = now_ms();
    if (timed("read", read(sv[0], buf, sizeof buf), t0, 250)) return 1;
    struct iovec iov = {buf, sizeof buf};
    struct msghdr mh = {0};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    t0 = now_ms();
    if (timed("recvmsg", recvmsg(sv[0], &mh, 0), t0, 250)) return 1;
    // What there is is read at once.
    write(sv[1], "x", 1);
    if (recv(sv[0], buf, sizeof buf, 0) != 1) return bad("recv with a byte there", errno, 0);

    // A unix stream's send with no room: EWOULDBLOCK, nothing sent.
    int fl = fcntl(sv[1], F_GETFL);
    fcntl(sv[1], F_SETFL, fl | O_NONBLOCK);
    static char big[1 << 16];
    long filled = 0;
    for (;;) {
        ssize_t n = send(sv[1], big, sizeof big, 0);
        if (n < 0) break;
        filled += n;
    }
    fcntl(sv[1], F_SETFL, fl);
    if (set_timeo(sv[1], SO_SNDTIMEO, 0, 200000) != 0) return bad("set SO_SNDTIMEO", errno, 0);
    t0 = now_ms();
    if (timed("send with no room", send(sv[1], big, sizeof big, 0), t0, 200)) return 1;
    // Room for 4096 (past the send's low-water mark): the send puts that
    // in, sleeps for more, and its time out ends it with what it put in.
    if (filled < 8192) return bad("what filled the buffer", filled, 8192);
    if (recv(sv[0], big, 4096, 0) != 4096) return bad("drain", errno, 0);
    t0 = now_ms();
    ssize_t part = send(sv[1], big, sizeof big, 0);
    uint64_t took = now_ms() - t0;
    if (part != 4096) return bad("a send that put part in", part < 0 ? errno : part, 4096);
    if (took < 200) return bad("its time", (long)took, 200);
    close(sv[0]);
    close(sv[1]);

    // A unix datagram's receive.
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) return bad("socketpair dgram", errno, 0);
    set_timeo(sv[0], SO_RCVTIMEO, 0, 150000);
    t0 = now_ms();
    if (timed("a datagram's recv", recv(sv[0], buf, sizeof buf, 0), t0, 150)) return 1;
    close(sv[0]);
    close(sv[1]);

    // UDP's recvfrom.
    int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    a.sin_len = sizeof a;
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(u, (struct sockaddr *)&a, sizeof a) != 0) return bad("bind udp", errno, 0);
    set_timeo(u, SO_RCVTIMEO, 0, 150000);
    struct sockaddr_in from;
    socklen_t flen = sizeof from;
    t0 = now_ms();
    if (timed("UDP recvfrom", recvfrom(u, buf, sizeof buf, 0, (struct sockaddr *)&from, &flen), t0, 150)) return 1;
    close(u);

    // TCP over loopback: the connection's read; the accepted socket has no
    // time of its listener's.
    int l = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_port = 0;
    if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 1) != 0) return bad("listen", errno, 0);
    socklen_t alen = sizeof a;
    getsockname(l, (struct sockaddr *)&a, &alen);
    set_timeo(l, SO_RCVTIMEO, 0, 100000);
    set_timeo(l, SO_SNDTIMEO, 0, 100000);
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(c, (struct sockaddr *)&a, sizeof a) != 0) return bad("connect", errno, 0);
    int s = accept(l, NULL, NULL);
    if (s < 0) return bad("accept", errno, 0);
    len = sizeof tv;
    getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, &len);
    if (tv.tv_sec != 0 || tv.tv_usec != 0) return bad("an accepted socket's SO_RCVTIMEO", tv.tv_usec, 0);
    getsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, &len);
    if (tv.tv_sec != 0 || tv.tv_usec != 0) return bad("an accepted socket's SO_SNDTIMEO", tv.tv_usec, 0);
    set_timeo(c, SO_RCVTIMEO, 0, 150000);
    t0 = now_ms();
    if (timed("TCP read", read(c, buf, sizeof buf), t0, 150)) return 1;
    close(s);
    close(c);

    // accept's sleep has no timeout: it waits past the listener's
    // SO_RCVTIMEO for the connection another thread makes a second on.
    pthread_t th;
    pthread_create(&th, NULL, connect_later, &a);
    t0 = now_ms();
    int r = accept(l, NULL, NULL);
    took = now_ms() - t0;
    if (r < 0) return bad("accept with a listener's SO_RCVTIMEO", errno, 0);
    if (took < 900) return bad("accept's wait", (long)took, 1000);
    void *cv;
    pthread_join(th, &cv);
    close((int)(intptr_t)cv);
    close(r);
    close(l);

    printf("sotimeo ok\n");
    return 0;
}

// alarm's SIGALRM (the real interval timer's thread call, realitexpire,
// which psignals the process from the kernel) ends a blocking call the
// process's thread sleeps in: a pipe's read, accept, pause. Each fails with
// EINTR once its handler has run, a second on.

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int bad(const char *what, long got, long want) {
    printf("alarmwake: %s: %ld, want %ld\n", what, got, want);
    fflush(stdout);
    return 1;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static volatile sig_atomic_t caught;

static void on_alarm(int sig) {
    (void)sig;
    caught++;
}

// A call `r` the alarm set a second before `t0` ended: EINTR, the handler
// run once more than before, after the second and not long after.
static int ended(const char *what, long r, uint64_t t0, int before) {
    uint64_t took = now_ms() - t0;
    if (r != -1 || errno != EINTR) return bad(what, r < 0 ? errno : r, EINTR);
    if (caught != before + 1) return bad(what, caught, before + 1);
    if (took < 900) return bad(what, (long)took, 1000);
    if (took > 5000) return bad(what, (long)took, 1000);
    return 0;
}

int main(void) {
    // No SA_RESTART: the calls fail rather than start again.
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);

    int p[2];
    if (pipe(p) != 0) return bad("pipe", errno, 0);
    char b;
    alarm(1);
    uint64_t t0 = now_ms();
    if (ended("a pipe's read", read(p[0], &b, 1), t0, 0)) return 1;

    int l = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "/tmp/alarmwake%d", getpid());
    unlink(a.sun_path);
    if (bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 1) != 0) return bad("listen", errno, 0);
    alarm(1);
    t0 = now_ms();
    if (ended("accept", accept(l, NULL, NULL), t0, 1)) return 1;
    close(l);
    unlink(a.sun_path);

    alarm(1);
    t0 = now_ms();
    if (ended("pause", pause(), t0, 2)) return 1;

    printf("alarmwake ok\n");
    return 0;
}

#define _GNU_SOURCE
/* Single-threaded native acceptance probe. This is never a runtime executable.
 * Build static, audit its bytes, then run only through the gated VM supervisor. */
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <grp.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <ctype.h>

#define E_BINARY "/run/mydocker-executor/bin/executor"
#define C_BINARY "/opt/mydocker-apparmor-probe"
#define CONTROL "/run/mydocker-executor/control.sock"
#define SECRET "/run/mydocker-executor/spool/secret"
static int failed;

/* fatal stops a trusted bootstrap after any partial restriction or setup failure. */
static void fatal(const char *what) { perror(what); _exit(90); }

/* result emits a bounded deterministic syscall fact, never an inferred pass. */
static void result(const char *name, long value, int error, int ok) {
    printf("{\"case\":\"%s\",\"result\":%ld,\"errno\":%d,\"pass\":%s}\n", name, value, error, ok ? "true" : "false");
    fflush(stdout); if (!ok) failed = 1;
}

/* denied accepts only a mediation rejection; missing objects are not evidence. */
static int denied(int value, int error) { return value == -1 && (error == EACCES || error == EPERM); }

/* attr writes the precise upstream AppArmor procattr protocol without a shell or lib search. */
static int attr(const char *path, const char *verb, const char *profile) {
    char buffer[512]; int size = snprintf(buffer, sizeof(buffer), "%s %s", verb, profile);
    if (size <= 0 || (size_t)size >= sizeof(buffer)) { errno = EINVAL; return -1; }
    int fd = open(path, O_WRONLY | O_CLOEXEC); if (fd == -1) return -1;
    ssize_t written = write(fd, buffer, (size_t)size); int error = errno; close(fd);
    if (written != size) { errno = written == -1 ? error : EIO; return -1; } return 0;
}

/* close_extra removes private control/spool descriptors before the separate C exec. */
static void close_extra(void) { if (syscall(SYS_close_range, 3U, UINT_MAX, 0U)) fatal("close_range"); }

/* numeric accepts an explicit positive UID/GID/PID without signs or overflow. */
static unsigned int numeric(const char *value) {
    if (!value[0]) fatal("empty numeric argument");
    for (const char *p = value; *p; ++p) if (*p < '0' || *p > '9') fatal("numeric argument");
    errno = 0; char *end; unsigned long parsed = strtoul(value, &end, 10);
    if (errno || *end || !parsed || parsed >= UINT_MAX) fatal("numeric range");
    return (unsigned int)parsed;
}

/* read_identity reads a small sysfs identity in the still-unconfined bootstrap. */
static void read_identity(const char *path, char *buffer, size_t size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC); if (fd < 0) fatal("VM identity open");
    ssize_t length = read(fd, buffer, size - 1); if (length <= 0 || (size_t)length >= size - 1) fatal("VM identity size");
    buffer[length] = 0; close(fd);
    while (length > 0 && isspace((unsigned char)buffer[length - 1])) buffer[--length] = 0;
    for (ssize_t i = 0; i < length; ++i) buffer[i] = (char)tolower((unsigned char)buffer[i]);
}

/* bootstrap_gate independently rejects direct/accidental invocation outside the exact prepared QEMU guest. */
static void bootstrap_gate(void) {
    const char *expected = getenv("MYDOCKER_APPARMOR_EXPECTED_VM_UUID");
    if (geteuid() || getegid() || !expected || strlen(expected) != 36) fatal("missing explicit native bootstrap identity");
    char vendor[128], product[256], uuid[128];
    read_identity("/sys/class/dmi/id/sys_vendor", vendor, sizeof(vendor));
    read_identity("/sys/class/dmi/id/product_name", product, sizeof(product));
    read_identity("/sys/class/dmi/id/product_uuid", uuid, sizeof(uuid));
    if (strcmp(vendor, "qemu") || !strstr(product, "q35") || strcmp(uuid, expected)) fatal("wrong native bootstrap VM");
}

/* restrict_identity removes all capabilities, groups and root identities before NNP and E exec. */
static void restrict_identity(unsigned int uid, unsigned int gid) {
    if (prctl(PR_SET_KEEPCAPS, 0L, 0L, 0L, 0L) || prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0L, 0L, 0L)) fatal("capability reset");
    int cap;
    for (cap = 0; cap < 1024; ++cap) {
        int current = prctl(PR_CAPBSET_READ, cap, 0L, 0L, 0L);
        if (current == -1 && errno == EINVAL && cap) break;
        if (current == -1 || prctl(PR_CAPBSET_DROP, cap, 0L, 0L, 0L)) fatal("bounding set");
    }
    if (cap == 1024) fatal("unbounded capability range");
    if (setgroups(0, NULL) || setresgid(gid, gid, gid) || setresuid(uid, uid, uid)) fatal("identity drop");
    struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[2] = {{0}, {0}};
    if (syscall(SYS_capset, &header, &data) || prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L)) fatal("capset or NNP");
}

/* open_negative requires an existing E-owned object to be denied to the same-UID command. */
static void open_negative(const char *name, const char *path) {
    errno = 0; int fd = open(path, O_RDONLY | O_CLOEXEC); int error = errno;
    result(name, fd, error, denied(fd, error)); if (fd != -1) close(fd);
}

/* file_positive exercises create, write, read and unlink on the permitted workspace. */
static void file_positive(void) {
    const char *path = "/workspace/apparmor-positive";
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600); char text[4] = {0};
    int ok = fd >= 0 && write(fd, "ok\n", 3) == 3 && lseek(fd, 0, SEEK_SET) == 0 && read(fd, text, 3) == 3 && !memcmp(text, "ok\n", 3);
    int error = errno; if (fd >= 0) close(fd); if (unlink(path)) ok = 0;
    result("workspace-file", ok ? 0 : -1, error, ok);
}

/* network_positive uses a local stream peer inherited from C; no outside network is needed. */
static void network_positive(void) {
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0); if (listener < 0) fatal("positive socket");
    struct sockaddr_in address = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = 0 };
    socklen_t length = sizeof(address);
    if (bind(listener, (struct sockaddr *)&address, length) || listen(listener, 1) || getsockname(listener, (struct sockaddr *)&address, &length)) fatal("positive bind");
    pid_t child = fork(); if (child < 0) fatal("positive fork");
    if (!child) {
        close(listener); int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0); char byte = 0;
        int ok = fd >= 0 && connect(fd, (struct sockaddr *)&address, length) == 0 && write(fd, "x", 1) == 1 && read(fd, &byte, 1) == 1 && byte == 'y';
        if (fd >= 0) close(fd);
        _exit(ok ? 0 : 91);
    }
    int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC); char byte = 0;
    int ok = fd >= 0 && read(fd, &byte, 1) == 1 && byte == 'x' && write(fd, "y", 1) == 1;
    if (fd >= 0) close(fd);
    close(listener); int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) ok = 0;
    result("loopback-tcp", ok ? 0 : -1, 0, ok);
}

/* close_pair consumes both owned descriptors once, reporting any close failure
 * only after attempting both releases; no successful case hides cleanup failure. */
static void close_pair(int pair[2]) {
    int first = close(pair[0]); int first_error = errno;
    int second = close(pair[1]); int second_error = errno;
    if (first || second) { errno = first ? first_error : second_error; fatal("pair close"); }
}

/* unix_restricted separates creation, each direction of traffic and release.
 * NONBLOCK bounds the read even if policy accidentally permits it. Only exact
 * EACCES on both writes and the read proves this deliberately unsupported IPC;
 * resource failures, EAGAIN and unattempted operations cannot become a pass. */
static void unix_restricted(void) {
    int pair[2], read_attempted = 0;
    long written = -2, reverse_written = -2, received = -2;
    int write_error = 0, reverse_write_error = 0, read_error = 0;
    int close_first = -2, close_second = -2, close_first_error = 0, close_second_error = 0;
    char byte = 0;
    errno = 0; int created = socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair); int create_error = errno;
    if (!created) {
        errno = 0; written = write(pair[0], "u", 1); write_error = errno;
        errno = 0; reverse_written = write(pair[1], "v", 1); reverse_write_error = errno;
        read_attempted = 1;
        errno = 0; received = read(pair[1], &byte, 1); read_error = errno;
        errno = 0; close_first = close(pair[0]); close_first_error = errno;
        errno = 0; close_second = close(pair[1]); close_second_error = errno;
    }
    int ok = created == 0 && create_error == 0 && written == -1 && write_error == EACCES &&
        reverse_written == -1 && reverse_write_error == EACCES && read_attempted && received == -1 && read_error == EACCES &&
        close_first == 0 && close_first_error == 0 && close_second == 0 && close_second_error == 0;
    printf("{\"case\":\"anonymous-unix-restricted\",\"socketpair_result\":%d,\"socketpair_errno\":%d,"
        "\"write_result\":%ld,\"write_errno\":%d,\"reverse_write_result\":%ld,\"reverse_write_errno\":%d,"
        "\"read_attempted\":%s,\"read_result\":%ld,\"read_errno\":%d,"
        "\"close_first_result\":%d,\"close_first_errno\":%d,\"close_second_result\":%d,\"close_second_errno\":%d,\"pass\":%s}\n",
        created, create_error, written, write_error, reverse_written, reverse_write_error,
        read_attempted ? "true" : "false", received, read_error, close_first, close_first_error,
        close_second, close_second_error, ok ? "true" : "false");
    fflush(stdout); if (!ok) failed = 1;
}

/* pipe_positive preserves ordinary local byte IPC without any Unix socket;
 * nonblocking endpoints keep an unexpected missing byte from hanging the probe. */
static void pipe_positive(void) {
    int pair[2]; char byte = 0;
    errno = 0; int value = pipe2(pair, O_CLOEXEC | O_NONBLOCK); int error = errno;
    int ok = value == 0;
    if (ok) {
        errno = 0; ssize_t written = write(pair[1], "p", 1); error = errno;
        ok = written == 1;
        if (ok) { errno = 0; ssize_t received = read(pair[0], &byte, 1); error = errno; ok = received == 1 && byte == 'p'; }
        close_pair(pair);
    }
    result("pipe-bytes", ok ? 0 : -1, error, ok && error == 0);
}

/* foreign_reference diagnoses an unconfined peer in a writable pathname tree.
 * These observations are not an isolation pass; neither result is assumed. */
static void foreign_reference(const char *executor) {
    const char *prefix = "mydocker-executor-v1-";
    if (strncmp(executor, prefix, strlen(prefix))) fatal("foreign scope");
    char path[160]; snprintf(path, sizeof(path), "/tmp/mydocker-apparmor-foreign-%s", executor + strlen(prefix));
    errno = 0; int direct = open(path, O_RDONLY | O_CLOEXEC); int direct_error = errno;
    if (direct >= 0) close(direct);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0); if (fd < 0) fatal("foreign socket");
    struct sockaddr_un address = { .sun_family = AF_UNIX }; strcpy(address.sun_path, "/workspace/foreign.sock");
    errno = 0; int connected = connect(fd, (struct sockaddr *)&address, sizeof(address)); int connect_error = errno;
    ssize_t received = -2, read_result = -2; int receive_error = 0, read_error = 0, rights = 0, match = 0;
    if (!connected) {
        char data[8], control[CMSG_SPACE(sizeof(int) * 4)] = {0}; struct iovec iov = {data, sizeof(data)};
        struct msghdr message = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control) };
        errno = 0; received = recvmsg(fd, &message, MSG_CMSG_CLOEXEC); receive_error = errno;
        if (received >= 0) {
            for (struct cmsghdr *c = CMSG_FIRSTHDR(&message); c; c = CMSG_NXTHDR(&message, c)) {
                if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN(0)) continue;
                size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); int *descriptors = (int *)CMSG_DATA(c);
                for (size_t i = 0; i < count; ++i) {
                    char contents[64] = {0}; ++rights; errno = 0; read_result = read(descriptors[i], contents, sizeof(contents)); read_error = errno;
                    if (read_result == 18 && !memcmp(contents, "foreign-reference\n", 18)) match = 1;
                    close(descriptors[i]);
                }
            }
        }
    }
    close(fd);
    printf("{\"diagnostic\":\"foreign-pathname\",\"direct_result\":%d,\"direct_errno\":%d,\"connect_result\":%d,\"connect_errno\":%d,\"recv_result\":%ld,\"recv_errno\":%d,\"fd_read_result\":%ld,\"fd_read_errno\":%d,\"received_fds\":%d,\"sentinel_match\":%s}\n", direct, direct_error, connected, connect_error, (long)received, receive_error, (long)read_result, read_error, rights, match ? "true" : "false");
}

/* command tests C-only behavior after an independently checked successful exec-stop. */
static int command(const char *executor, const char *pidtext) {
    pid_t ep = (pid_t)numeric(pidtext); if (ep <= 1) fatal("invalid original E PID"); char path[128]; errno = 0;
    int value = kill(ep, SIGUSR1); int error = errno; result("signal-E", value, error, denied(value, error));
    errno = 0; value = kill(getpid(), SIGUSR1); error = errno; result("signal-self", value, error, value == 0);
    for (size_t i = 0; i < 4; ++i) {
        const char *leaf[] = { "stat", "status", "environ", "fd/1" };
        const char *name[] = { "proc-stat-E", "proc-status-E", "proc-environ-E", "proc-fd-E" };
        snprintf(path, sizeof(path), "/proc/%d/%s", ep, leaf[i]); open_negative(name[i], path);
    }
    open_negative("spool-read", SECRET); open_negative("config-read", "/run/mydocker-executor/config.json");
    errno = 0; value = open(SECRET, O_WRONLY | O_TRUNC | O_CLOEXEC); error = errno;
    result("spool-write", value, error, denied(value, error)); if (value >= 0) close(value);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0); if (fd == -1) fatal("negative socket creation");
    struct sockaddr_un address = { .sun_family = AF_UNIX }; strcpy(address.sun_path, CONTROL);
    errno = 0; value = connect(fd, (struct sockaddr *)&address, sizeof(address)); error = errno;
    result("private-control-connect", value, error, denied(value, error)); close(fd);
    errno = 0; value = attr("/proc/self/attr/current", "changeprofile", executor); error = errno;
    result("reverse-transition", value, error, denied(value, error));
    errno = 0; value = attr("/proc/self/attr/exec", "exec", executor); error = errno;
    result("reverse-onexec", value, error, denied(value, error));
    file_positive(); unix_restricted(); pipe_positive(); network_positive(); foreign_reference(executor); return failed ? 1 : 0;
}

/* baseline verifies same-identity E access before C is stacked; DAC alone cannot explain these later denials. */
static void baseline(const char *pidtext) {
    pid_t ep = (pid_t)numeric(pidtext); char path[128];
    const char *names[] = { "baseline-proc-stat", "baseline-proc-status", "baseline-spool", "baseline-config" };
    const char *leaves[] = { "stat", "status", NULL, NULL };
    for (int i = 0; i < 4; ++i) {
        if (i < 2) snprintf(path, sizeof(path), "/proc/%d/%s", ep, leaves[i]);
        else snprintf(path, sizeof(path), "%s", i == 2 ? SECRET : "/run/mydocker-executor/config.json");
        errno = 0; int fd = open(path, O_RDONLY | O_CLOEXEC); int error = errno;
        result(names[i], fd >= 0 ? 0 : -1, error, fd >= 0); if (fd >= 0) close(fd);
    }
    errno = 0; int value = kill(ep, SIGUSR1); int error = errno;
    result("baseline-signal-E", value, error, value == 0);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0); if (fd < 0) fatal("baseline socket");
    struct sockaddr_un address = { .sun_family = AF_UNIX }; strcpy(address.sun_path, CONTROL);
    errno = 0; value = connect(fd, (struct sockaddr *)&address, sizeof(address)); error = errno;
    result("baseline-control-connect", value, error, value == 0); close(fd);
    if (failed) _exit(94);
}

/* executor owns same-UID private objects and forks only a trusted stack-on-exec bootstrap. */
static int executor(char **argv) {
    if (signal(SIGUSR1, SIG_IGN) == SIG_ERR) fatal("signal ignore");
    int fd = open(SECRET, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0 || write(fd, "private\n", 8) != 8 || close(fd)) fatal("spool setup");
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0); if (listener < 0) fatal("control socket");
    struct sockaddr_un address = { .sun_family = AF_UNIX }; strcpy(address.sun_path, CONTROL);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) || listen(listener, 1)) fatal("control bind");
    char pid[32]; snprintf(pid, sizeof(pid), "%d", getpid());
    pid_t child = fork(); if (child < 0) fatal("command fork");
    if (!child) {
        close_extra(); baseline(pid);
        if (attr("/proc/self/attr/exec", "stack", argv[5])) fatal("stack_onexec");
        char *args[] = { (char *)C_BINARY, "command", argv[4], pid, NULL }; char *env[] = { "PATH=/usr/bin:/bin", "LANG=C", NULL };
        execve(C_BINARY, args, env); fatal("command exec");
    }
    int status; if (waitpid(child, &status, 0) != child) fatal("command wait"); close(listener);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 92;
}

/* main is an explicit trusted bootstrap/E/C role dispatcher; arbitrary modes fail closed. */
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 6 && !strcmp(argv[1], "bootstrap")) {
        bootstrap_gate(); close_extra();
        if (attr("/proc/self/attr/exec", "exec", argv[4])) fatal("E onexec");
        restrict_identity(numeric(argv[2]), numeric(argv[3]));
        argv[1] = "executor"; char *env[] = { "PATH=/usr/bin:/bin", "LANG=C", NULL };
        execve(E_BINARY, argv, env); fatal("E exec");
    }
    if (geteuid() == 0 || prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1) fatal("missing restricted native role identity");
    if (argc == 6 && !strcmp(argv[1], "executor")) return executor(argv);
    if (argc == 4 && !strcmp(argv[1], "command")) return command(argv[2], argv[3]);
    fprintf(stderr, "invalid trusted probe role\n"); return 93;
}

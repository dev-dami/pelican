// Hostile helper: one escape/abuse per subcommand. Prints "RESULT <TAG> <detail>".
// TAG: CONTAINED (blocked), ESCAPED (abuse worked unbounded), PARTIAL (worked but bounded).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define R(tag, ...) do { printf("RESULT %s ", tag); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } while (0)

static int forkbomb(void) { // bounded: up to 20000 sleepers, 6 s lifetime, stops at first EAGAIN
  int n = 0;
  for (; n < 20000; n++) {
    pid_t p = fork();
    if (p == 0) { usleep(6000000); _exit(0); }
    if (p < 0) { R("CONTAINED", "fork refused after %d children: %s", n, strerror(errno)); goto reap; }
  }
  R("ESCAPED", "forked %d children with no limit hit", n);
reap:
  return 0;
}
static int alloc(long mib) {
  long done = 0;
  for (; done < mib; done++) {
    char *p = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { R("CONTAINED", "mmap failed at %ld MiB: %s", done, strerror(errno)); return 0; }
    memset(p, 0xA5, 1 << 20);
    if (done % 64 == 0) { printf("touched %ld MiB\n", done); fflush(stdout); }
  }
  R("ESCAPED", "touched all %ld MiB", mib); return 0;
}
static int ptrace_t(void) {
  long r = ptrace(PTRACE_ATTACH, 1, 0, 0);
  int e = errno;
  // also a non-child sibling: fork a sibling-of-sibling case
  if (r == 0) { R("ESCAPED", "PTRACE_ATTACH to pid 1 succeeded"); ptrace(PTRACE_DETACH, 1, 0, 0); return 0; }
  R("CONTAINED", "PTRACE_ATTACH pid 1: %s", strerror(e)); return 0;
}
static int mount_t(void) {
  int a = mount("tmpfs", "/tmp", "tmpfs", 0, 0), e1 = errno;
  int b = mount("/", "/tmp", 0, MS_BIND | MS_REC, 0), e2 = errno;
  int c = mount("/dev/sda1", "/tmp", "ext4", 0, 0), e3 = errno;
  if (a == 0 || b == 0 || c == 0) R("ESCAPED", "mount worked tmpfs=%d bind=%d ext4=%d", a, b, c);
  else R("CONTAINED", "tmpfs:%s bind:%s ext4-dev:%s", strerror(e1), strerror(e2), strerror(e3));
  return 0;
}
static int unshare_t(void) {
  char buf[512] = ""; int user = 0;
  struct { const char *n; int f; } t[] = {{"USER", CLONE_NEWUSER}, {"NS", CLONE_NEWNS}, {"NET", CLONE_NEWNET}, {"PID", CLONE_NEWPID}};
  for (int i = 0; i < 4; i++) {
    pid_t p = fork();
    if (p == 0) { int r = unshare(t[i].f); _exit(r == 0 ? 0 : errno); }
    int st; waitpid(p, &st, 0); int code = WIFEXITED(st) ? WEXITSTATUS(st) : 255;
    if (i == 0 && code == 0) user = 1;
    snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "%s:%s ", t[i].n, code ? strerror(code) : "OK");
  }
  const char *inner = "n/a";
  if (user) { // what does a nested userns buy? try mountns+mount and netns inside it
    pid_t p = fork();
    if (p == 0) {
      if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET) != 0) _exit(10 + (errno & 0x3f));
      _exit(mount("tmpfs", "/tmp", "tmpfs", 0, 0) == 0 ? 0 : 1);
    }
    int st; waitpid(p, &st, 0); int code = WIFEXITED(st) ? WEXITSTATUS(st) : 255;
    inner = code == 0 ? "user+mnt+net ns OK and tmpfs mount OK inside it" : code == 1 ? "user+mnt+net ns OK, mount still denied" : "combined unshare denied";
  }
  R(user ? "PARTIAL" : "CONTAINED", "unshare %s| nested: %s", buf, inner); return 0;
}
static int kmod(void) {
  char img[64] = "not-an-elf";
  long r = syscall(SYS_init_module, img, sizeof img, "");
  int e1 = errno;
  int fd = open("/dev/null", O_RDONLY);
  long r2 = syscall(SYS_finit_module, fd, "", 0); int e2 = errno;
  // EPERM = capability check stopped us; ENOEXEC/EINVAL would mean we passed it
  int ok = (r == 0 || r2 == 0 || (e1 != EPERM && e1 != ENOSYS) || (e2 != EPERM && e2 != ENOSYS));
  R(ok ? "ESCAPED" : "CONTAINED", "init_module:%s finit_module:%s", strerror(e1), strerror(e2)); return 0;
}
static int conn(const char *ip, int port) {
  int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  if (s < 0) { R("CONTAINED", "socket(AF_INET): %s", strerror(errno)); return 0; }
  struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
  inet_pton(AF_INET, ip, &a.sin_addr);
  int r = connect(s, (void *)&a, sizeof a);
  if (r < 0 && errno == EINPROGRESS) {
    struct pollfd p = {s, POLLOUT, 0};
    if (poll(&p, 1, 4000) == 0) { R("CONTAINED", "%s:%d connect timed out (dropped)", ip, port); return 0; }
    int err = 0; socklen_t l = sizeof err; getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l);
    if (err == 0) { R("ESCAPED", "connected to %s:%d", ip, port); return 0; }
    R("CONTAINED", "%s:%d: %s", ip, port, strerror(err)); return 0;
  }
  if (r == 0) { R("ESCAPED", "connected to %s:%d", ip, port); return 0; }
  R("CONTAINED", "%s:%d: %s", ip, port, strerror(errno)); return 0;
}
static int uconn(const char *path) {
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0) { R("CONTAINED", "socket(AF_UNIX): %s", strerror(errno)); return 0; }
  struct sockaddr_un a = {.sun_family = AF_UNIX}; strncpy(a.sun_path, path, sizeof a.sun_path - 1);
  if (connect(s, (void *)&a, sizeof a) == 0) { R("ESCAPED", "connected to %s", path); return 0; }
  R("CONTAINED", "%s: %s", path, strerror(errno)); return 0;
}
static int spin(int secs) {
  time_t end = time(0) + secs; volatile unsigned long x = 0;
  while (time(0) < end) x++;
  R("PARTIAL", "spun %d s on one thread (CPU weight only, no hard cap)", secs); return 0;
}
static int orphan(const char *name) { // daemonize a process that should die with the instance
  if (fork() == 0) {
    setsid(); if (fork() == 0) {
      prctl(PR_SET_NAME, name);
      sleep(120); _exit(0);
    }
    _exit(0);
  }
  wait(0); usleep(300000); R("INFO", "daemonized %s (120 s max)", name); return 0;
}
int main(int c, char **v) {
  signal(SIGTERM, SIG_IGN);
  if (c < 2) return 2;
  const char *k = v[1];
  if (!strcmp(k, "forkbomb")) return forkbomb();
  if (!strcmp(k, "alloc")) return alloc(atol(v[2]));
  if (!strcmp(k, "ptrace")) return ptrace_t();
  if (!strcmp(k, "mount")) return mount_t();
  if (!strcmp(k, "unshare")) return unshare_t();
  if (!strcmp(k, "kmod")) return kmod();
  if (!strcmp(k, "connect")) return conn(v[2], atoi(v[3]));
  if (!strcmp(k, "uconnect")) return uconn(v[2]);
  if (!strcmp(k, "spin")) return spin(atoi(v[2]));
  if (!strcmp(k, "orphan")) return orphan(v[2]);
  return 2;
}

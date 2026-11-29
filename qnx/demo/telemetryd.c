/* telemetryd: a small QNX service used to demonstrate least-privilege policies.
 *
 * It reads newline-terminated commands from a FIFO and answers them:
 *   READ <key>      -- read serial or calibration from its data directory
 *   LOG <text>      -- append to its log
 *   CHECK           -- a fixed permission check: try to set up a test
 *                      resource manager at /dev/tether-check (a channel plus
 *                      a path attachment) and remove it again at once.
 * The normal workload never sends CHECK, so a policy generated from it does
 * not grant name registration and QNX should refuse the check.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __QNXNTO__
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#endif

#define DATA_DIR "/var/telemetry"
#define FIFO_PATH DATA_DIR "/ctl"
#define LOG_PATH DATA_DIR "/telemetry.log"
#define CHECK_PATH "/dev/tether-check"

static int append_log(const char *text) {
    int fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0640);
    if (fd < 0) return -1;
    ssize_t w1 = write(fd, text, strlen(text));
    ssize_t w2 = write(fd, "\n", 1);
    return (close(fd) == 0 && w1 >= 0 && w2 == 1) ? 0 : -1;
}

static int read_key(const char *key) {
    if (strcmp(key, "serial") && strcmp(key, "calibration")) {
        printf("ERR unknown telemetry key\n");
        return -1;
    }
    char path[1200], buf[256];
    snprintf(path, sizeof path, DATA_DIR "/%s", key);
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("ERR %s: %s\n", key, strerror(errno)); return -1; }
    ssize_t n = read(fd, buf, sizeof buf - 1);
    if (n < 0) { close(fd); return -1; }
    buf[n] = '\0';
    printf("OK %s=%s", key, buf);
    close(fd);
    return 0;
}

static void check_permission(void) {
#ifdef __QNXNTO__
    static resmgr_connect_funcs_t connect;
    static resmgr_io_funcs_t io;
    static iofunc_attr_t attr;
    dispatch_t *d = dispatch_create();
    int id = -1, error = errno;
    if (d) {
        iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect, _RESMGR_IO_NFUNCS, &io);
        iofunc_attr_init(&attr, S_IFNAM | 0444, NULL, NULL);
        id = resmgr_attach(d, NULL, CHECK_PATH, _FTYPE_ANY, 0, &connect, &io, &attr);
        error = errno;
    }
    if (id != -1) { resmgr_detach(d, id, 0); printf("ALLOWED check %s\n", CHECK_PATH); }
    else printf("%s check %s: %s\n", error == EPERM || error == EACCES ? "DENIED" : "ERR",
                CHECK_PATH, strerror(error));
    if (d) dispatch_destroy(d);
#else
    printf("ERR check %s: needs QNX\n", CHECK_PATH);
#endif
}

static void handle(char *line) {
    char *nl = strchr(line, '\n');
    if (nl) *nl = '\0';
    if (!strncmp(line, "READ ", 5)) read_key(line + 5);
    else if (!strncmp(line, "LOG ", 4)) { append_log(line + 4); printf("OK log\n"); }
    else if (!strcmp(line, "CHECK")) check_permission();
    else if (*line) printf("ERR unknown command\n");
    fflush(stdout);
}

int main(void) {
    char line[1024];
    mkdir(DATA_DIR, 0755);
    chmod(DATA_DIR, 0755);
    if (mkfifo(FIFO_PATH, 0622) != 0 && errno != EEXIST) {
        perror("mkfifo");
        return 1;
    }
    chmod(FIFO_PATH, 0622);
    append_log("telemetryd started");
    printf("telemetryd ready on %s\n", FIFO_PATH);
    fflush(stdout);
    for (;;) {
        FILE *f = fopen(FIFO_PATH, "r");
        if (!f) { perror("fopen"); return 1; }
        while (fgets(line, sizeof line, f)) handle(line);
        fclose(f);
    }
}

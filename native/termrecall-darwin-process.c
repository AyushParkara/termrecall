// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * PRIVATE, not wired into application dispatch or packaging.
 *
 * Build ONLY with an actual macOS SDK, for example (from the project root):
 *   xcrun --sdk macosx clang -std=c11 -Wall -Wextra -Werror -O2 \
 *     native/termrecall-darwin-process.c -lproc -o <scratch>/darwin-process
 *
 * Uses SDK declarations, never a copied/guessed Darwin ABI. libproc documents
 * these interfaces as private and subject to change. Assumes macOS 10.12+ for
 * clock_gettime, and SDK proc_bsdinfo/PROC_PIDTBSDINFO, PROC_RUID_ONLY,
 * PROC_FLAG_CONTROLT, PROC_FLAG_INEXIT, NODEV, major/minor and getsid.
 * Source semantics checked against Apple XNU xnu-11215.81.4:
 *   bsd/sys/proc_info.h; bsd/kern/proc_info.c; bsd/kern/kern_prot.c;
 *   bsd/kern/kern_sysctl.c; libsyscall/wrappers/libproc/{libproc.h,libproc.c}.
 * The selected SDK/OS/architecture still require real macOS qualification.
 *
 * Reads ONLY same-real-UID process/TTY metadata; both real and effective UID
 * must match before emitting a row. No argv, environment, executable paths,
 * terminal I/O, file contents, task ports, or process modification APIs.
 *
 * Each successful invocation emits one complete LF-terminated JSON object.
 * Errors have nonzero exit and bounded, fixed diagnostics on stderr. Build the
 * whole response before writing any stdout. A write/flush failure can leave a
 * prefix: callers MUST enforce a deadline and byte caps while reading, and
 * accept output only after clean EOF AND zero exit. Work, allocations, retries
 * and scan elapsed time are bounded here; the caller's deadline also covers
 * potentially blocking OS calls and stdout. This is a sampled inventory, NOT
 * an atomic snapshot, proof of exit, foreground-membership confirmation, or a
 * recovery identity. Denied, vanished, and changing processes may be omitted.
 */

#if !defined(__APPLE__) || !defined(__MACH__)
#error "This private helper requires macOS and the actual Apple macOS SDK"
#else

#include <sys/types.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <libproc.h>
#include <unistd.h>

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define WIRE_MAX_PID UINT32_C(99999) /* Private v1 limit, not a Darwin ABI fact. */
#define MAX_ROWS ((size_t)65536)
#define MAX_SLOTS (MAX_ROWS + 1) /* Spare slot detects potentially full lists. */
#define MAX_SCAN_BYTES ((size_t)16 * 1024 * 1024)
#define MAX_BOOT_BYTES ((size_t)128)
#define MAX_LIST_ATTEMPTS 10
#define SCAN_SECONDS 5
#define NAME_BYTES ((size_t)31)

_Static_assert(sizeof(struct proc_bsdinfo) <= INT_MAX, "libproc size argument");
_Static_assert(MAX_SLOTS * sizeof(pid_t) <= INT_MAX, "libproc list size");

struct row {
    uint32_t pid, parent, pgid;
    pid_t sid;
    bool has_tty;
    unsigned int tty_major, tty_minor;
    uint32_t foreground; /* Zero is internal null, never serialized as zero. */
    uint64_t start_us;
    char name_hex[2 * NAME_BYTES + 1];
};

struct output {
    char *data;
    size_t used;
};

static const char *failure = "unspecified error";
static struct timespec scan_start;

enum sample_result { SAMPLE_ERROR = -1, SAMPLE_OMIT = 0, SAMPLE_OK = 1 };

static int
fail(const char *message)
{
    failure = message;
    return -1;
}

static int
within_deadline(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return fail("monotonic clock unavailable");
    if (now.tv_sec < scan_start.tv_sec ||
        now.tv_sec - scan_start.tv_sec > SCAN_SECONDS ||
        (now.tv_sec - scan_start.tv_sec == SCAN_SECONDS &&
         now.tv_nsec >= scan_start.tv_nsec))
        return fail("scan deadline exceeded");
    return 0;
}

static bool
expected_omission(int error)
{
    return error == EPERM || error == EACCES || error == ESRCH || error == ENOENT;
}

/* Do not interpret libproc's zero-on-error wrapper as an empty observation. */
static int
bsd_info(pid_t pid, struct proc_bsdinfo *info)
{
    int size, error;
    memset(info, 0, sizeof(*info));
    errno = 0;
    size = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, info, (int)sizeof(*info));
    error = errno;
    if (size <= 0) {
        if (expected_omission(error))
            return SAMPLE_OMIT;
        return fail("proc_pidinfo failed unexpectedly");
    }
    if (size != (int)sizeof(*info))
        return fail("proc_pidinfo returned an unexpected structure size");
    if (info->pbi_pid != (uint32_t)pid)
        return fail("proc_pidinfo returned the wrong PID");
    return SAMPLE_OK;
}

static bool
eligible(const struct proc_bsdinfo *info, uid_t uid)
{
    return info->pbi_uid == uid && info->pbi_ruid == uid &&
        info->pbi_status != SZOMB && info->pbi_status != SIDL &&
        (info->pbi_flags & PROC_FLAG_INEXIT) == 0;
}

static void
name_hex(const struct proc_bsdinfo *info, char *hex)
{
    static const char digits[] = "0123456789abcdef";
    const char *name = info->pbi_name;
    size_t size = sizeof(info->pbi_name), count = 0;
    if (name[0] == '\0') {
        name = info->pbi_comm;
        size = sizeof(info->pbi_comm);
    }
    while (count < size && count < NAME_BYTES && name[count] != '\0') {
        unsigned char byte = (unsigned char)name[count];
        hex[2 * count] = digits[byte >> 4];
        hex[2 * count + 1] = digits[byte & 15];
        ++count;
    }
    hex[2 * count] = '\0';
}

static int
make_row(const struct proc_bsdinfo *info, pid_t sid, struct row *row)
{
    uint64_t seconds = info->pbi_start_tvsec;
    uint64_t useconds = info->pbi_start_tvusec;
    dev_t device = (dev_t)info->e_tdev;
    memset(row, 0, sizeof(*row));
    if (info->pbi_pid == 0 || info->pbi_pid > WIRE_MAX_PID ||
        info->pbi_ppid > WIRE_MAX_PID || info->pbi_pgid == 0 ||
        info->pbi_pgid > WIRE_MAX_PID || sid <= 0 ||
        (uint64_t)sid > WIRE_MAX_PID)
        return fail("process IDs exceed the private v1 range");
    if (useconds >= UINT64_C(1000000) ||
        seconds > ((uint64_t)INT64_MAX - useconds) / UINT64_C(1000000))
        return fail("invalid process start time");
    row->start_us = seconds * UINT64_C(1000000) + useconds;
    if (row->start_us == 0)
        return fail("invalid zero process start time");
    row->pid = info->pbi_pid;
    row->parent = info->pbi_ppid;
    row->pgid = info->pbi_pgid;
    row->sid = sid;
    /* CONTROLT is the attachment bit; CTTY alone is insufficient. */
    row->has_tty = (info->pbi_flags & PROC_FLAG_CONTROLT) != 0 && device != NODEV;
    if (row->has_tty) {
        row->tty_major = (unsigned int)major(device);
        row->tty_minor = (unsigned int)minor(device);
        if (row->tty_major > 255 || row->tty_minor > 16777215 ||
            (row->tty_major == 255 && row->tty_minor == 16777215))
            return fail("terminal device exceeds the private v1 range");
        /* Includes NO_PID (100000 in the inspected XNU) and unsigned sentinels.
         * Do not import private kernel headers to recognize those values. */
        if (info->e_tpgid > 0 && info->e_tpgid <= WIRE_MAX_PID)
            row->foreground = info->e_tpgid;
    }
    name_hex(info, row->name_hex);
    return 0;
}

static int
sample(pid_t pid, uid_t uid, struct row *row)
{
    struct proc_bsdinfo before, after;
    struct row first, last;
    pid_t sid;
    int result, error;

    result = bsd_info(pid, &before);
    if (result != SAMPLE_OK)
        return result;
    if (!eligible(&before, uid))
        return SAMPLE_OMIT;
    errno = 0;
    sid = getsid(pid);
    error = errno;
    if (sid < 0) {
        if (expected_omission(error))
            return SAMPLE_OMIT;
        return fail("getsid failed unexpectedly");
    }
    result = bsd_info(pid, &after);
    if (result != SAMPLE_OK)
        return result;
    if (!eligible(&after, uid))
        return SAMPLE_OMIT;

    /* Bracket the SID lookup; reject reuse, reparenting, changed process group,
     * attachment, foreground report or display name. Do not memcmp SDK structs
     * (padding, scheduler state and unrelated counters are not an identity).
     * A transition away and back between calls remains inherently unobservable.
     */
    if (before.pbi_start_tvsec != after.pbi_start_tvsec ||
        before.pbi_start_tvusec != after.pbi_start_tvusec ||
        before.pbi_ppid != after.pbi_ppid || before.pbi_pgid != after.pbi_pgid ||
        ((before.pbi_flags ^ after.pbi_flags) & PROC_FLAG_CONTROLT) != 0 ||
        before.e_tdev != after.e_tdev || before.e_tpgid != after.e_tpgid)
        return SAMPLE_OMIT;
    if (make_row(&before, sid, &first) < 0 || make_row(&after, sid, &last) < 0)
        return SAMPLE_ERROR;
    if (strcmp(first.name_hex, last.name_hex) != 0)
        return SAMPLE_OMIT;
    *row = last;
    return SAMPLE_OK;
}

static int
compare_pids(const void *left, const void *right)
{
    pid_t a = *(const pid_t *)left, b = *(const pid_t *)right;
    return (a > b) - (a < b);
}

static int
list_pids(uid_t uid, pid_t **result, size_t *count)
{
    int hint, bytes, error;
    size_t capacity;
    pid_t *pids = NULL;

    errno = 0;
    hint = proc_listpids(PROC_RUID_ONLY, (uint32_t)uid, NULL, 0);
    error = errno;
    if (hint <= 0 || error != 0 || (size_t)hint % sizeof(pid_t) != 0)
        return fail("process list sizing failed");
    /* The inspected kernel's hint counts ALL users plus headroom even for
     * PROC_RUID_ONLY. Clamp that hint, not the actual eligible result: only a
     * filled read at MAX_SLOTS proves that our private bound is insufficient.
     */
    capacity = (size_t)hint / sizeof(pid_t);
    capacity = capacity > MAX_SLOTS - 64 ? MAX_SLOTS : capacity + 64;
    if (capacity < 256)
        capacity = 256;
    for (int attempt = 0; attempt < MAX_LIST_ATTEMPTS; ++attempt) {
        pid_t *grown;
        if (within_deadline() < 0)
            break;
        grown = realloc(pids, capacity * sizeof(*pids));
        if (grown == NULL) {
            fail("process list allocation failed");
            break;
        }
        pids = grown;
        errno = 0;
        bytes = proc_listpids(PROC_RUID_ONLY, (uint32_t)uid, pids,
            (int)(capacity * sizeof(*pids)));
        error = errno;
        if (bytes <= 0 || error != 0 ||
            (size_t)bytes > capacity * sizeof(*pids) ||
            (size_t)bytes % sizeof(*pids) != 0) {
            fail("process list read failed");
            break;
        }
        /* Decide truncation BEFORE dropping zero or duplicate entries. */
        if ((size_t)bytes < capacity * sizeof(*pids)) {
            *count = (size_t)bytes / sizeof(*pids);
            qsort(pids, *count, sizeof(*pids), compare_pids);
            *result = pids;
            return 0;
        }
        if (capacity == MAX_SLOTS) {
            fail("process list may be truncated at the private bound");
            break;
        }
        capacity = capacity > MAX_SLOTS / 2 ? MAX_SLOTS : capacity * 2;
        fail("process list remained full during bounded retries");
    }
    free(pids);
    return -1;
}

static int
append(struct output *output, const char *format, ...)
{
    va_list args;
    size_t available = MAX_SCAN_BYTES + 1 - output->used;
    int length;
    va_start(args, format);
    length = vsnprintf(output->data + output->used, available, format, args);
    va_end(args);
    if (length < 0 || (size_t)length >= available)
        return fail("scan response exceeds its byte bound");
    output->used += (size_t)length;
    return 0;
}

static int
append_row(struct output *output, const struct row *row, bool comma)
{
    char tty[48] = "null", foreground[16] = "null";
    if (row->has_tty)
        (void)snprintf(tty, sizeof(tty), "[%u,%u]", row->tty_major, row->tty_minor);
    if (row->foreground != 0)
        (void)snprintf(foreground, sizeof(foreground), "%" PRIu32, row->foreground);
    return append(output,
        "%s{\"pid\":%" PRIu32 ",\"parent\":%" PRIu32 ",\"pgid\":%" PRIu32
        ",\"sid\":%jd,\"tty\":%s,\"foreground_pgid\":%s,\"start_us\":%" PRIu64
        ",\"name_hex\":\"%s\"}",
        comma ? "," : "", row->pid, row->parent, row->pgid, (intmax_t)row->sid,
        tty, foreground, row->start_us, row->name_hex);
}

static int
write_response(const char *data, size_t size)
{
    if (fwrite(data, 1, size, stdout) != size || fflush(stdout) != 0)
        return fail("stdout write failed");
    return 0;
}

static int
scan(uid_t uid)
{
    pid_t *pids = NULL, previous = 0, own_pid = getpid();
    size_t count = 0, emitted = 0;
    bool own_seen = false;
    struct row row;
    struct output output = {NULL, 0};
    int result = -1;

    if (clock_gettime(CLOCK_MONOTONIC, &scan_start) != 0)
        return fail("monotonic clock unavailable");
    /* Positive controls make blanket libproc/SID denial an error, not []. */
    if (sample(own_pid, uid, &row) != SAMPLE_OK)
        return fail("initial own-process positive control failed");
    if (list_pids(uid, &pids, &count) < 0)
        return -1;
    output.data = malloc(MAX_SCAN_BYTES + 1);
    if (output.data == NULL) {
        fail("response allocation failed");
        goto done;
    }
    if (append(&output, "{\"version\":1,\"rows\":[") < 0)
        goto done;
    for (size_t index = 0; index < count; ++index) {
        pid_t pid = pids[index];
        int sampled;
        if (within_deadline() < 0)
            goto done;
        if (pid == 0 || pid == previous)
            continue;
        if (pid < 0 || (uint64_t)pid > WIRE_MAX_PID) {
            fail("enumerated PID exceeds the private v1 range");
            goto done;
        }
        previous = pid;
        sampled = sample(pid, uid, &row);
        if (sampled == SAMPLE_ERROR)
            goto done;
        if (sampled == SAMPLE_OMIT) {
            if (pid == own_pid) {
                fail("enumerated own-process positive control failed");
                goto done;
            }
            continue;
        }
        if (pid == own_pid)
            own_seen = true;
        if (emitted == MAX_ROWS) {
            fail("scan row bound exceeded");
            goto done;
        }
        if (append_row(&output, &row, emitted != 0) < 0)
            goto done;
        ++emitted;
    }
    if (!own_seen || sample(own_pid, uid, &row) != SAMPLE_OK) {
        fail("final own-process/enumeration positive control failed");
        goto done;
    }
    if (within_deadline() < 0 || append(&output, "]}\n") < 0)
        goto done;
    result = write_response(output.data, output.used);
done:
    free(output.data);
    free(pids);
    return result;
}

static int
boot_id(void)
{
    char native[64], canonical[37], response[MAX_BOOT_BYTES];
    size_t size = sizeof(native);
    int length;
    memset(native, 0, sizeof(native));
    if (sysctlbyname("kern.bootsessionuuid", native, &size, NULL, 0) != 0)
        return fail("boot-session UUID unavailable");
    if (size != sizeof(canonical) || native[36] != '\0')
        return fail("boot-session UUID has an unexpected length");
    for (size_t index = 0; index < 36; ++index) {
        unsigned char byte = (unsigned char)native[index];
        if (index == 8 || index == 13 || index == 18 || index == 23) {
            if (byte != '-')
                return fail("malformed boot-session UUID separators");
        } else if (byte >= 'A' && byte <= 'F') {
            byte = (unsigned char)(byte - 'A' + 'a');
        } else if (!((byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f'))) {
            return fail("malformed boot-session UUID digits");
        }
        canonical[index] = (char)byte;
    }
    canonical[36] = '\0';
    length = snprintf(response, sizeof(response),
        "{\"version\":1,\"boot_id\":\"%s\"}\n", canonical);
    if (length < 0 || (size_t)length >= sizeof(response))
        return fail("boot-session response exceeds its byte bound");
    return write_response(response, (size_t)length);
}

int
main(int argc, char **argv)
{
    uid_t uid = getuid();
    int result;
    /* No elevated/set-ID execution path, including changed group credentials. */
    if (geteuid() != uid || getegid() != getgid() || issetugid()) {
        fail("elevated or set-ID execution is unsupported");
        result = -1;
    } else if (argc != 2) {
        fail("usage: darwin-process scan | boot-id");
        result = -1;
    } else if (strcmp(argv[1], "scan") == 0) {
        result = scan(uid);
    } else if (strcmp(argv[1], "boot-id") == 0) {
        result = boot_id();
    } else {
        fail("usage: darwin-process scan | boot-id");
        result = -1;
    }
    if (result < 0) {
        (void)fprintf(stderr, "termrecall-darwin-process: %s\n", failure);
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

#endif /* actual macOS SDK only */

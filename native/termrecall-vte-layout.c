/* SPDX-License-Identifier: GPL-3.0-or-later */

/* Optional GTK 3 module for GNOME Terminal and XFCE Terminal. It publishes
 * PTY device numbers and GTK notebook positions, with no terminal content. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

enum { MAX_TABS = 256, MAX_WIDGET_DEPTH = 32 };

/* These ABI types and exported functions belong to GTK 3, GLib and VTE.
 * Resolving them only inside either terminal avoids build-time GTK dependencies. */
typedef struct List { void *data; struct List *next, *prev; } List;
typedef void (*Visit)(void *, void *);
static List *(*list_windows)(void);
static void (*free_list)(List *);
static int (*is_type)(void *, size_t);
static size_t (*container_type)(void), (*notebook_type)(void), (*terminal_type)(void);
static void (*foreach_child)(void *, Visit, void *);
static int (*page_count)(void *), (*pty_fd)(void *);
static void *(*page_at)(void *, int), *(*get_pty)(void *);
static const char *adapter;
static unsigned long long process_start;
static unsigned sample_count;

typedef struct {
    FILE *stream;
    unsigned *rows;
    unsigned window, tab, depth;
} Scan;

static int read_process_start(void) {
    FILE *stat_file = fopen("/proc/self/stat", "re");
    if (stat_file == NULL)
        return 0;
    char line[4096];
    int ok = fgets(line, sizeof line, stat_file) != NULL;
    fclose(stat_file);
    char *fields = ok ? strrchr(line, ')') : NULL;
    if (fields == NULL)
        return 0;
    /* The state after ')' is field 3. Start time is field 22. */
    char *cursor = fields + 1;
    for (int field = 3; field < 22; ++field) {
        cursor += strspn(cursor, " ");
        cursor += strcspn(cursor, " ");
    }
    char *end;
    errno = 0;
    process_start = strtoull(cursor, &end, 10);
    return end != cursor && errno == 0 && process_start > 0;
}

static void scan_widget(void *widget, void *data) {
    Scan scan = *(Scan *)data;
    if (scan.depth++ >= MAX_WIDGET_DEPTH || *scan.rows >= MAX_TABS)
        return;
    if (is_type(widget, terminal_type())) {
        void *pty = get_pty(widget);
        unsigned int number;
        if (pty == NULL || ioctl(pty_fd(pty), TIOCGPTN, &number) < 0)
            return;
        char slave[64];
        struct stat info;
        snprintf(slave, sizeof slave, "/dev/pts/%u", number);
        if (stat(slave, &info) == 0 && S_ISCHR(info.st_mode)) {
            fprintf(scan.stream, "%s[%lu,%u,%u]", *scan.rows ? "," : "",
                    (unsigned long)info.st_rdev, scan.window, scan.tab);
            ++*scan.rows;
        }
    } else if (is_type(widget, notebook_type())) {
        int count = page_count(widget);
        for (int i = 0; i < count && i < MAX_TABS; ++i) {
            void *page = page_at(widget, i);
            scan.tab = (unsigned)i;
            if (page != NULL)
                scan_widget(page, &scan);
        }
    } else if (is_type(widget, container_type())) {
        foreach_child(widget, scan_widget, &scan);
    }
}

static int publish_layout(void *unused) {
    (void)unused;
    const char *runtime = getenv("XDG_RUNTIME_DIR");
    char path[PATH_MAX], target[128], temporary[128];
    if (runtime == NULL || runtime[0] != '/' ||
        snprintf(path, sizeof path, "%s/termrecall", runtime) >= (int)sizeof path)
        return 1;
    int directory = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0)
        return 1;
    struct stat info;
    if (fstat(directory, &info) != 0 || info.st_uid != getuid() || (info.st_mode & 07777) != 0700) {
        close(directory);
        return 1;
    }
    snprintf(target, sizeof target, "%s-layout-%ld-%llu.json", adapter, (long)getpid(), process_start);
    snprintf(temporary, sizeof temporary, ".vte-layout-%ld-%llu-%u", (long)getpid(), process_start, ++sample_count);
    int fd = openat(directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        close(directory);
        return 1;
    }
    FILE *stream = fdopen(fd, "w");
    if (stream != NULL) {
        unsigned rows = 0;
        Scan scan = {.stream = stream, .rows = &rows};
        List *windows = list_windows();
        fputc('[', stream);
        for (List *item = windows; item != NULL && rows < MAX_TABS; item = item->next) {
            ++scan.window;
            scan_widget(item->data, &scan);
        }
        free_list(windows);
        int written = fputs("]\n", stream);
        if (fclose(stream) == 0 && written >= 0 && renameat(directory, temporary, directory, target) == 0) {
            close(directory);
            return 1;
        }
    } else {
        close(fd);
    }
    unlinkat(directory, temporary, 0);
    close(directory);
    return 1;
}

void gtk_module_init(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    char executable[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", executable, sizeof executable - 1);
    if (length < 1)
        return;
    executable[length] = '\0';
    char *base = strrchr(executable, '/');
    if (base == NULL)
        return;
    if (strcmp(base + 1, "gnome-terminal-server") == 0)
        adapter = "gnome-terminal";
    else if (strcmp(base + 1, "xfce4-terminal") == 0)
        adapter = "xfce4-terminal";
    else
        return;
    if (!read_process_start())
        return;

    unsigned (*add_timer)(unsigned, int (*)(void *), void *);
#define LOAD(variable, symbol) if (!(variable = dlsym(RTLD_DEFAULT, symbol))) return
    LOAD(add_timer, "g_timeout_add");
    LOAD(list_windows, "gtk_window_list_toplevels");
    LOAD(free_list, "g_list_free");
    LOAD(is_type, "g_type_check_instance_is_a");
    LOAD(container_type, "gtk_container_get_type");
    LOAD(notebook_type, "gtk_notebook_get_type");
    LOAD(terminal_type, "vte_terminal_get_type");
    LOAD(foreach_child, "gtk_container_foreach");
    LOAD(page_count, "gtk_notebook_get_n_pages");
    LOAD(page_at, "gtk_notebook_get_nth_page");
    LOAD(get_pty, "vte_terminal_get_pty");
    LOAD(pty_fd, "vte_pty_get_fd");
#undef LOAD
    add_timer(1000, publish_layout, NULL);
}

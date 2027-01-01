#define _GNU_SOURCE
#include "apps.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define APP_MAX 512
#define APP_NAME_MAX 128
#define APP_VERSION_MAX 64
#define APP_PATH_MAX 512
#define APP_LINE_MAX 2048

typedef enum {
    SRC_DPKG,
    SRC_RPM,
    SRC_SNAP,
    SRC_FLATPAK,
    SRC_PIP,
    SRC_DIR,
} AppSource;

typedef struct {
    char name[APP_NAME_MAX];
    char version[APP_VERSION_MAX];
    char path[APP_PATH_MAX]; /* For directory entries. */
    AppSource source;
    uint64_t size_bytes; /* 0 when unknown. */
} AppEntry;

typedef struct {
    AppEntry entries[APP_MAX];
    size_t count;
} AppList;

static const char *source_name(AppSource source) {
    switch (source) {
        case SRC_DPKG: return "dpkg";
        case SRC_RPM: return "rpm";
        case SRC_SNAP: return "snap";
        case SRC_FLATPAK: return "flatpak";
        case SRC_PIP: return "pip";
        default: return "directory";
    }
}

/* Runs a command with stdout and stderr captured; returns its exit code. */
static int run_capture(char *const argv[], char **out_text) {
    *out_text = NULL;
    char tmpl[] = "/tmp/partmgr-apps-XXXXXX";
    int tmp_fd = mkstemp(tmpl);
    if (tmp_fd < 0) {
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(tmp_fd);
        unlink(tmpl);
        return -1;
    }
    if (pid == 0) {
        dup2(tmp_fd, STDOUT_FILENO);
        dup2(tmp_fd, STDERR_FILENO);
        close(tmp_fd);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(tmp_fd);

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        unlink(tmpl);
        return -1;
    }
    int code = WIFEXITED(status) ? (int)WEXITSTATUS(status) : -1;

    FILE *fp = fopen(tmpl, "r");
    if (fp) {
        if (fseek(fp, 0, SEEK_END) == 0) {
            long size = ftell(fp);
            if (size >= 0 && size <= 4 * 1024 * 1024 && fseek(fp, 0, SEEK_SET) == 0) {
                char *text = malloc((size_t)size + 1);
                if (text) {
                    if (fread(text, 1, (size_t)size, fp) == (size_t)size) {
                        text[size] = '\0';
                        *out_text = text;
                    } else {
                        free(text);
                    }
                }
            }
        }
        fclose(fp);
    }
    unlink(tmpl);
    return code;
}

static void add_entry(AppList *list, const char *name, const char *version,
                      AppSource source, uint64_t size_bytes, const char *path) {
    if (list->count >= APP_MAX || !name[0]) {
        return;
    }
    AppEntry *e = &list->entries[list->count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->name, sizeof(e->name), "%s", name);
    if (version) {
        snprintf(e->version, sizeof(e->version), "%s", version);
    }
    e->source = source;
    e->size_bytes = size_bytes;
    if (path) {
        snprintf(e->path, sizeof(e->path), "%s", path);
    }
}

static char *trim_field(char *s) {
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ' ||
                       s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    return s;
}

static void collect_dpkg(AppList *list) {
    FILE *fp = fopen("/var/lib/dpkg/status", "r");
    if (!fp) {
        return;
    }
    char line[APP_LINE_MAX];
    char pkg[APP_NAME_MAX] = "";
    char version[APP_VERSION_MAX] = "";
    unsigned long long installed_kib = 0;
    bool want = false;

    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '\n' || line[0] == '\r') {
            if (want && pkg[0]) {
                add_entry(list, pkg, version, SRC_DPKG, installed_kib * 1024, NULL);
            }
            pkg[0] = '\0';
            version[0] = '\0';
            installed_kib = 0;
            want = false;
            continue;
        }
        char *colon = strchr(line, ':');
        if (!colon) {
            continue;
        }
        *colon = '\0';
        char *value = trim_field(colon + 1);
        if (strcmp(line, "Package") == 0) {
            snprintf(pkg, sizeof(pkg), "%s", value);
        } else if (strcmp(line, "Version") == 0) {
            snprintf(version, sizeof(version), "%s", value);
        } else if (strcmp(line, "Installed-Size") == 0) {
            installed_kib = strtoull(value, NULL, 10);
        } else if (strcmp(line, "Status") == 0) {
            char state[64] = "";
            sscanf(value, "%63s", state);
            want = strcmp(state, "install") == 0 || strcmp(state, "hold") == 0;
        }
    }
    if (want && pkg[0]) {
        add_entry(list, pkg, version, SRC_DPKG, installed_kib * 1024, NULL);
    }
    fclose(fp);
}

static void collect_rpm(AppList *list) {
    char *argv[] = {"rpm", "-qa", "--qf", "%{NAME}\\t%{VERSION}\\t%{SIZE}\\n", NULL};
    char *text = NULL;
    if (run_capture(argv, &text) != 0 || !text) {
        free(text);
        return;
    }
    char *line = text;
    while (line && *line) {
        char *end = strchr(line, '\n');
        if (end) {
            *end = '\0';
        }
        char name[APP_NAME_MAX] = "", version[APP_VERSION_MAX] = "";
        unsigned long long size = 0;
        if (sscanf(line, "%127[^\t]\t%63[^\t]\t%llu", name, version, &size) >= 1) {
            add_entry(list, name, version, SRC_RPM, size, NULL);
        }
        line = end ? end + 1 : NULL;
    }
    free(text);
}

static void collect_snap(AppList *list) {
    char *argv[] = {"snap", "list", NULL};
    char *text = NULL;
    if (run_capture(argv, &text) != 0 || !text) {
        free(text);
        return;
    }
    char *line = text;
    bool first = true;
    while (line && *line) {
        char *end = strchr(line, '\n');
        if (end) {
            *end = '\0';
        }
        if (!first) { /* Skip the header row. */
            char name[APP_NAME_MAX] = "", version[APP_VERSION_MAX] = "";
            if (sscanf(line, "%127s %63s", name, version) == 2) {
                add_entry(list, name, version, SRC_SNAP, 0, NULL);
            }
        }
        first = false;
        line = end ? end + 1 : NULL;
    }
    free(text);
}

static void collect_flatpak(AppList *list) {
    char *argv[] = {"flatpak", "list", "--app", "--columns=application", NULL};
    char *text = NULL;
    if (run_capture(argv, &text) != 0 || !text) {
        free(text);
        return;
    }
    char *line = text;
    while (line && *line) {
        char *end = strchr(line, '\n');
        if (end) {
            *end = '\0';
        }
        char name[APP_NAME_MAX] = "";
        if (sscanf(line, "%127s", name) == 1 && strchr(line, '/')) {
            add_entry(list, name, "", SRC_FLATPAK, 0, NULL);
        }
        line = end ? end + 1 : NULL;
    }
    free(text);
}

static void collect_pip(AppList *list) {
    char *argv[] = {"python3", "-m", "pip", "list", "--user", "--format=freeze", NULL};
    char *text = NULL;
    if (run_capture(argv, &text) != 0 || !text) {
        free(text);
        return;
    }
    char *line = text;
    while (line && *line) {
        char *end = strchr(line, '\n');
        if (end) {
            *end = '\0';
        }
        char *eq = strchr(line, '=');
        if (eq && eq[1] == '=') {
            *eq = '\0';
            add_entry(list, trim_field(line), eq + 2, SRC_PIP, 0, NULL);
        }
        line = end ? end + 1 : NULL;
    }
    free(text);
}

static bool is_standard_usr_local_dir(const char *name) {
    static const char *const standard[] = {"bin", "etc", "games", "include", "lib",
                                           "lib64", "man", "sbin", "share", "src"};
    for (size_t i = 0; i < sizeof(standard) / sizeof(standard[0]); i++) {
        if (strcmp(name, standard[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void collect_directories(AppList *list, const char *base) {
    DIR *dir = opendir(base);
    if (!dir) {
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') {
            continue;
        }
        if (strcmp(base, "/usr/local") == 0 && is_standard_usr_local_dir(entry->d_name)) {
            continue;
        }
        char path[APP_PATH_MAX];
        snprintf(path, sizeof(path), "%s/%s", base, entry->d_name);
        struct stat st;
        if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
            add_entry(list, entry->d_name, "", SRC_DIR, 0, path);
        }
    }
    closedir(dir);
}

static long count_files_tree(const char *path, int depth) {
    DIR *dir = opendir(path);
    if (!dir) {
        return 0;
    }
    long count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char sub[APP_PATH_MAX * 2];
        snprintf(sub, sizeof(sub), "%s/%s", path, entry->d_name);
        struct stat st;
        if (lstat(sub, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            if (depth < 20) {
                count += count_files_tree(sub, depth + 1);
            }
        } else {
            count++;
        }
    }
    closedir(dir);
    return count;
}

static int rmtree_callback(const char *fpath, const struct stat *sb, int typeflag,
                           struct FTW *ftwbuf) {
    (void)sb;
    (void)ftwbuf;
    if (typeflag == FTW_DP || typeflag == FTW_D) {
        return rmdir(fpath);
    }
    return unlink(fpath);
}

static int rmtree(const char *path) {
    return nftw(path, rmtree_callback, 16, FTW_DEPTH | FTW_PHYS);
}

static bool first_token_is(const char *text, const char *name, char terminator) {
    size_t len = strlen(name);
    return strncmp(text, name, len) == 0 && (text[len] == terminator || text[len] == '\0');
}

/* True when removing this entry would take the partition manager itself with it. */
static bool is_own_application(const AppEntry *app) {
    char exe[APP_PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n <= 0) {
        return false;
    }
    exe[n] = '\0';

    if (app->source == SRC_DIR) {
        return strncmp(exe, app->path, strlen(app->path)) == 0;
    }

    char *out = NULL;
    if (app->source == SRC_DPKG) {
        char *argv[] = {"dpkg", "-S", exe, NULL};
        if (run_capture(argv, &out) == 0 && out) {
            bool own = first_token_is(out, app->name, ':');
            free(out);
            return own;
        }
    } else if (app->source == SRC_RPM) {
        char *argv[] = {"rpm", "-qf", exe, NULL};
        if (run_capture(argv, &out) == 0 && out) {
            bool own = first_token_is(out, app->name, '-');
            free(out);
            return own;
        }
    }
    free(out);
    return false;
}

static void print_file_sample(char *list_text, size_t sample) {
    char *line = list_text;
    size_t shown = 0, total = 0;
    char *walk = list_text;
    while (walk && *walk) {
        char *end = strchr(walk, '\n');
        if (end) {
            *end = '\0';
        }
        if (walk[0]) {
            total++;
            if (shown < sample) {
                printf("    %s\n", walk);
                shown++;
            }
        }
        walk = end ? end + 1 : NULL;
    }
    if (total > shown) {
        printf("    ... and %zu more\n", total - shown);
    }
    printf("    (%zu tracked files)\n", total);
}

static int dpkg_reverse_dep_count(const char *name) {
    FILE *fp = fopen("/var/lib/dpkg/status", "r");
    if (!fp) {
        return 0;
    }
    char line[APP_LINE_MAX];
    char cur_pkg[APP_NAME_MAX] = "";
    char depends[8192] = "";
    int count = 0;

    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '\n' || line[0] == '\r') {
            if (cur_pkg[0] && depends[0] && strcmp(cur_pkg, name) != 0) {
                char *token = strtok(depends, ",");
                while (token) {
                    char *dep = trim_field(token);
                    size_t len = strlen(name);
                    if (strncmp(dep, name, len) == 0 &&
                        (dep[len] == ' ' || dep[len] == '(' || dep[len] == '\0')) {
                        count++;
                        break;
                    }
                    token = strtok(NULL, ",");
                }
            }
            cur_pkg[0] = '\0';
            depends[0] = '\0';
            continue;
        }
        if (line[0] == ' ' || line[0] == '\t') {
            if (depends[0] && strlen(depends) + strlen(line) < sizeof(depends)) {
                strncat(depends, " ", sizeof(depends) - strlen(depends) - 1);
                strncat(depends, trim_field(line), sizeof(depends) - strlen(depends) - 1);
            }
            continue;
        }
        char *colon = strchr(line, ':');
        if (!colon) {
            continue;
        }
        *colon = '\0';
        char *value = trim_field(colon + 1);
        if (strcmp(line, "Package") == 0) {
            snprintf(cur_pkg, sizeof(cur_pkg), "%s", value);
        } else if (strcmp(line, "Depends") == 0) {
            snprintf(depends, sizeof(depends), "%s", value);
        }
    }
    fclose(fp);
    return count;
}

static void print_app_details(const AppEntry *app) {
    printf("  Would remove: %s (%s)\n", app->name, source_name(app->source));
    if (app->version[0]) {
        printf("  Version: %s\n", app->version);
    }
    if (app->size_bytes > 0) {
        printf("  Installed size: %llu bytes\n", (unsigned long long)app->size_bytes);
    }

    if (app->source == SRC_DPKG) {
        char *argv[] = {"dpkg", "-L", app->name, NULL};
        char *files = NULL;
        if (run_capture(argv, &files) == 0 && files) {
            printf("  Tracked files:\n");
            print_file_sample(files, 5);
        }
        free(files);
        int rdeps = dpkg_reverse_dep_count(app->name);
        printf("  Installed packages depending on it: %d\n", rdeps);
    } else if (app->source == SRC_RPM) {
        char *argv[] = {"rpm", "-ql", app->name, NULL};
        char *files = NULL;
        if (run_capture(argv, &files) == 0 && files) {
            printf("  Tracked files:\n");
            print_file_sample(files, 5);
        }
        free(files);
        char *argv2[] = {"rpm", "-q", "--whatrequires", app->name, NULL};
        char *rdeps = NULL;
        if (run_capture(argv2, &rdeps) == 0 && rdeps &&
            strstr(rdeps, "no package requires") == NULL) {
            printf("  Packages depending on it:\n");
            print_file_sample(rdeps, 5);
        }
        free(rdeps);
    } else if (app->source == SRC_DIR) {
        printf("  Directory: %s\n", app->path);
        printf("  Contents: %ld files and subdirectories\n",
               count_files_tree(app->path, 0));
    } else {
        printf("  Managed by %s; its package manager removes the installed data\n",
               source_name(app->source));
    }
}

static bool remove_app(const AppEntry *app) {
    if (app->source == SRC_DIR) {
        return rmtree(app->path) == 0;
    }
    char *argv[8];
    int argc = 0;
    switch (app->source) {
        case SRC_DPKG:
            argv[argc++] = (char *)"dpkg";
            argv[argc++] = (char *)"--remove";
            argv[argc++] = (char *)app->name;
            break;
        case SRC_RPM:
            argv[argc++] = (char *)"rpm";
            argv[argc++] = (char *)"-e";
            argv[argc++] = (char *)app->name;
            break;
        case SRC_SNAP:
            argv[argc++] = (char *)"snap";
            argv[argc++] = (char *)"remove";
            argv[argc++] = (char *)app->name;
            break;
        case SRC_FLATPAK:
            argv[argc++] = (char *)"flatpak";
            argv[argc++] = (char *)"uninstall";
            argv[argc++] = (char *)"-y";
            argv[argc++] = (char *)app->name;
            break;
        case SRC_PIP:
            argv[argc++] = (char *)"python3";
            argv[argc++] = (char *)"-m";
            argv[argc++] = (char *)"pip";
            argv[argc++] = (char *)"uninstall";
            argv[argc++] = (char *)"-y";
            argv[argc++] = (char *)app->name;
            break;
        default:
            return false;
    }
    argv[argc] = NULL;

    char *out = NULL;
    int rc = run_capture(argv, &out);
    if (rc != 0) {
        fprintf(stderr, "  Uninstaller output:\n");
        if (out && out[0]) {
            fputs(out, stderr);
        } else {
            fprintf(stderr, "  (no output)\n");
        }
    }
    free(out);
    return rc == 0;
}

static bool read_line(char *buf, size_t size) {
    printf("> ");
    fflush(stdout);
    if (!fgets(buf, (int)size, stdin)) {
        return false;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    return true;
}

static bool confirmed(const char *prompt) {
    char answer[16];
    printf("%s [y/N]: ", prompt);
    fflush(stdout);
    if (!fgets(answer, sizeof(answer), stdin)) {
        return false;
    }
    return answer[0] == 'y' || answer[0] == 'Y';
}

int run_app_uninstall(void) {
    AppList list;
    memset(&list, 0, sizeof(list));
    collect_dpkg(&list);
    collect_rpm(&list);
    collect_snap(&list);
    collect_flatpak(&list);
    collect_pip(&list);
    collect_directories(&list, "/usr/local");
    collect_directories(&list, "/opt");

    if (list.count == 0) {
        printf("Drift by AArpotech 1: no installed applications found from supported sources\n");
        return 0;
    }

    printf("Drift by AArpotech 1: APP-UNINSTALL: %zu installed applications found\n", list.count);
    for (size_t i = 0; i < list.count; i++) {
        const AppEntry *e = &list.entries[i];
        if (e->version[0]) {
            printf("  [%zu] %-9s %s (%s)\n", i + 1, source_name(e->source), e->name, e->version);
        } else {
            printf("  [%zu] %-9s %s\n", i + 1, source_name(e->source), e->name);
        }
    }

    char selection[1024];
    printf("Enter the numbers to uninstall, separated by spaces or commas "
           "(an empty line aborts):\n");
    if (!read_line(selection, sizeof(selection)) || !selection[0]) {
        printf("Drift by AArpotech 1: nothing selected; nothing was removed\n");
        return 0;
    }

    bool selected[APP_MAX] = {false};
    size_t selected_count = 0;
    char *token = strtok(selection, " ,\t");
    while (token) {
        char *end = NULL;
        long value = strtol(token, &end, 10);
        if (end && end != token && value >= 1 && (size_t)value <= list.count) {
            if (!selected[value - 1]) {
                selected[value - 1] = true;
                selected_count++;
            }
        } else {
            printf("Ignoring invalid selection: %s\n", token);
        }
        token = strtok(NULL, " ,\t");
    }
    if (selected_count == 0) {
        printf("Drift by AArpotech 1: no valid selection; nothing was removed\n");
        return 0;
    }

    int failures = 0;
    for (size_t i = 0; i < list.count; i++) {
        if (!selected[i]) {
            continue;
        }
        const AppEntry *app = &list.entries[i];
        printf("\n[%zu] %s (%s)\n", i + 1, app->name, source_name(app->source));

        if (is_own_application(app)) {
            fprintf(stderr,
                    "  REFUSED: %s provides this partition manager; "
                    "removing it would break the system\n",
                    app->name);
            failures++;
            continue;
        }

        print_app_details(app);
        char prompt[256];
        snprintf(prompt, sizeof(prompt), "  Uninstall '%s'", app->name);
        if (!confirmed(prompt)) {
            printf("  Skipped.\n");
            continue;
        }
        if (remove_app(app)) {
            printf("Drift by AArpotech 1: UNINSTALL OK: removed %s (%s)\n",
                   app->name, source_name(app->source));
        } else {
            fprintf(stderr, "Drift by AArpotech 1: UNINSTALL FAILED: could not remove %s (%s)\n",
                    app->name, source_name(app->source));
            failures++;
        }
    }

    return failures ? 1 : 0;
}

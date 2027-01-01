#define _GNU_SOURCE
#include "find.h"

#include "progress.h"

#include <dirent.h>
#include <errno.h>
#include <fnmatch.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define FIND_DEPTH_MAX 64
#define FIND_PATH_MAX 4096
#define FIND_MAX_RESULTS 100000

typedef struct {
    const FindOptions *options;
    uint64_t visited_dirs;
    uint64_t visited_files;
    uint64_t matches;
    bool truncated;
} FindState;

static bool name_matches(const FindState *state, const char *name) {
    const char *pattern = state->options->pattern;
    if (strpbrk(pattern, "*?[") != NULL) {
        return fnmatch(pattern, name, 0) == 0;
    }
    return strcasestr(name, pattern) != NULL;
}

static bool passes_filters(const FindState *state, const struct stat *st) {
    if (state->options->have_min_size && st->st_size < (off_t)state->options->min_size) {
        return false;
    }
    if (state->options->have_max_size && st->st_size > (off_t)state->options->max_size) {
        return false;
    }
    time_t now = time(NULL);
    if (state->options->newer_than_days >= 0 &&
        st->st_mtime < now - state->options->newer_than_days * 86400) {
        return false;
    }
    if (state->options->older_than_days >= 0 &&
        st->st_mtime > now - state->options->older_than_days * 86400) {
        return false;
    }
    return true;
}

static void walk_tree(FindState *state, const char *path, int depth) {
    if (depth > FIND_DEPTH_MAX) {
        return;
    }
    DIR *dir = opendir(path);
    if (!dir) {
        return; /* Unreadable directories are skipped, not fatal. */
    }
    state->visited_dirs++;
    if (state->visited_dirs % 32 == 0) {
        progress_spinner("Searching");
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char sub[FIND_PATH_MAX];
        if (snprintf(sub, sizeof(sub), "%s/%s", path, entry->d_name) >= (int)sizeof(sub)) {
            continue;
        }
        struct stat st;
        if (lstat(sub, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            walk_tree(state, sub, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            state->visited_files++;
            if (name_matches(state, entry->d_name) && passes_filters(state, &st)) {
                if (state->matches >= FIND_MAX_RESULTS) {
                    state->truncated = true;
                    continue;
                }
                printf("  %s  size=%llu inode=%llu\n", sub,
                       (unsigned long long)st.st_size, (unsigned long long)st.st_ino);
                state->matches++;
            }
        }
    }
    closedir(dir);
}

/* Finds the mount point of a plan partition in /proc/mounts. */
static int resolve_mount_point(const PartitionPlan *plan, uint32_t number,
                               char *out, size_t out_size) {
    char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
    plan_partition_device(plan, number, part_device, sizeof(part_device));

    FILE *fp = fopen("/proc/mounts", "r");
    if (!fp) {
        fprintf(stderr, "Drift by AArpotech 1: cannot read /proc/mounts: %s\n", strerror(errno));
        return -1;
    }
    const char *base = strrchr(part_device, '/');
    base = base ? base + 1 : part_device;

    char line[1024];
    int found = 0;
    while (!found && fgets(line, sizeof(line), fp)) {
        char source[256], mountpoint[256];
        if (sscanf(line, "%255s %255s", source, mountpoint) != 2) {
            continue;
        }
        const char *source_base = strrchr(source, '/');
        source_base = source_base ? source_base + 1 : source;
        struct stat st;
        bool same = strcmp(source_base, base) == 0 ||
                    (stat(source, &st) == 0 && S_ISBLK(st.st_mode) &&
                     strcmp(source, part_device) == 0);
        if (same) {
            snprintf(out, out_size, "%s", mountpoint);
            found = 1;
        }
    }
    fclose(fp);
    if (!found) {
        fprintf(stderr,
                "Drift by AArpotech 1: partition %u (%s) is not mounted; "
                "pass a mount point with --find-root\n",
                number, part_device);
        return -1;
    }
    return 0;
}

int run_find_files(const FindOptions *options, const PartitionPlan *plan) {
    char root[PARTMGR_DEVICE_PATH_MAX];
    if (options->have_root) {
        snprintf(root, sizeof(root), "%s", options->root);
    } else if (plan && options->partition_number >= 1) {
        if (resolve_mount_point(plan, (uint32_t)options->partition_number,
                                root, sizeof(root)) != 0) {
            return 1;
        }
    } else {
        fprintf(stderr, "Drift by AArpotech 1: no search root given\n");
        return 1;
    }

    struct stat st;
    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "Drift by AArpotech 1: %s is not a readable directory\n", root);
        return 1;
    }

    printf("Drift by AArpotech 1: FIND-FILES in %s (pattern: %s)\n",
           root, options->have_pattern ? options->pattern : "(any name)");

    FindState state;
    memset(&state, 0, sizeof(state));
    state.options = options;
    walk_tree(&state, root, 0);
    if (state.visited_dirs / 32 > 0) {
        progress_end();
    }

    printf("Drift by AArpotech 1: FIND-FILES summary for %s: %llu director(ies), "
           "%llu file(s) checked, %llu match(es)%s\n",
           root, (unsigned long long)state.visited_dirs,
           (unsigned long long)state.visited_files, (unsigned long long)state.matches,
           state.truncated ? " (result list truncated)" : "");
    return 0;
}

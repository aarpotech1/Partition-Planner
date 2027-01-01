#define _GNU_SOURCE
#include "find.h"

#include "progress.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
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

/* Resolves the search root: a direct mount point, or a plan partition's mount. */
static int find_resolve_root(const FindOptions *options, const PartitionPlan *plan,
                             char *root, size_t root_size) {
    if (options->have_root) {
        snprintf(root, root_size, "%s", options->root);
        return 0;
    }
    if (plan && options->partition_number >= 1) {
        return resolve_mount_point(plan, (uint32_t)options->partition_number,
                                   root, root_size);
    }
    fprintf(stderr, "Drift by AArpotech 1: no search root given\n");
    return -1;
}

static int find_check_root(const char *root) {
    struct stat st;
    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "Drift by AArpotech 1: %s is not a readable directory\n", root);
        return -1;
    }
    return 0;
}

int run_find_files(const FindOptions *options, const PartitionPlan *plan) {
    char root[PARTMGR_DEVICE_PATH_MAX];
    if (find_resolve_root(options, plan, root, sizeof(root)) != 0) {
        return 1;
    }
    if (find_check_root(root) != 0) {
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

/* Duplicate detection: size groups, sample hashes, then full comparison. */

typedef struct {
    char path[FIND_PATH_MAX];
    dev_t dev;
    ino_t ino;
    off_t size;
} DupFile;

typedef struct {
    DupFile *items;
    size_t count;
    size_t capacity;
    bool truncated;
    uint64_t skipped;
} DupFileList;

static void list_add(DupFileList *list, const DupFile *file) {
    if (list->count == list->capacity) {
        size_t next = list->capacity ? list->capacity * 2 : 1024;
        DupFile *grown = realloc(list->items, next * sizeof(DupFile));
        if (!grown) {
            list->truncated = true;
            return;
        }
        list->items = grown;
        list->capacity = next;
    }
    list->items[list->count++] = *file;
}

static void collect_duplicate_tree(DupFileList *list, uint64_t *visited_dirs,
                                   const char *path, int depth) {
    if (depth > FIND_DEPTH_MAX) {
        return;
    }
    DIR *dir = opendir(path);
    if (!dir) {
        return;
    }
    (*visited_dirs)++;
    if (*visited_dirs % 32 == 0) {
        progress_spinner("Scanning");
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char sub[FIND_PATH_MAX];
        if (snprintf(sub, sizeof(sub), "%s/%s", path, entry->d_name) >= (int)sizeof(sub)) {
            list->skipped++;
            continue;
        }
        struct stat st;
        if (lstat(sub, &st) != 0) {
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            collect_duplicate_tree(list, visited_dirs, sub, depth + 1);
        } else if (S_ISREG(st.st_mode) && st.st_size > 0) {
            DupFile file;
            memset(&file, 0, sizeof(file));
            snprintf(file.path, sizeof(file.path), "%s", sub);
            file.dev = st.st_dev;
            file.ino = st.st_ino;
            file.size = st.st_size;
            list_add(list, &file);
        }
    }
    closedir(dir);
}

static int compare_dup_size(const void *left, const void *right) {
    const DupFile *a = left;
    const DupFile *b = right;
    if (a->size != b->size) {
        return a->size < b->size ? -1 : 1;
    }
    return 0;
}

static uint64_t fnv1a(uint64_t hash, const unsigned char *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        hash ^= data[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

/* Fast hash of the start, middle, and end 4 KiB of a file. */
static int sample_hash(const char *path, off_t size, uint64_t *out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    unsigned char buf[4096];
    uint64_t hash = UINT64_C(1469598103934665603) ^ (uint64_t)size;
    off_t starts[3];
    int windows = 1;
    starts[0] = 0;
    if (size > (off_t)sizeof(buf) * 2) {
        starts[windows++] = size / 2;
        starts[windows++] = size - (off_t)sizeof(buf);
    }
    for (int i = 0; i < windows; i++) {
        ssize_t n = pread(fd, buf, sizeof(buf), starts[i]);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                i--; /* Retry this window. */
                continue;
            }
            close(fd);
            return -1;
        }
        hash = fnv1a(hash, buf, (size_t)n);
    }
    close(fd);
    *out = hash;
    return 0;
}

/* Full streaming byte comparison; 1 equal, 0 different, -1 on read error. */
static int files_equal(const char *path_a, const char *path_b, off_t size,
                       uint64_t *compared_bytes) {
    int fa = open(path_a, O_RDONLY);
    int fb = open(path_b, O_RDONLY);
    if (fa < 0 || fb < 0) {
        if (fa >= 0) close(fa);
        if (fb >= 0) close(fb);
        return -1;
    }
    unsigned char *buf_a = malloc(65536);
    unsigned char *buf_b = malloc(65536);
    if (!buf_a || !buf_b) {
        free(buf_a);
        free(buf_b);
        close(fa);
        close(fb);
        return -1;
    }
    int result = 1;
    off_t remaining = size;
    while (remaining > 0) {
        size_t chunk = remaining < (off_t)65536 ? (size_t)remaining : 65536;
        ssize_t na = read(fa, buf_a, chunk);
        ssize_t nb = read(fb, buf_b, chunk);
        if (na <= 0 || nb <= 0 || na != nb) {
            if (na < 0 && errno == EINTR) continue;
            if (nb < 0 && errno == EINTR) continue;
            result = -1;
            break;
        }
        if (memcmp(buf_a, buf_b, (size_t)na) != 0) {
            result = 0;
            break;
        }
        *compared_bytes += (uint64_t)na;
        remaining -= na;
    }
    free(buf_a);
    free(buf_b);
    close(fa);
    close(fb);
    return result;
}

int run_find_duplicates(const FindOptions *options, const PartitionPlan *plan) {
    char root[PARTMGR_DEVICE_PATH_MAX];
    if (find_resolve_root(options, plan, root, sizeof(root)) != 0) {
        return 1;
    }
    if (find_check_root(root) != 0) {
        return 1;
    }

    printf("Drift by AArpotech 1: FIND-DUPLICATES in %s (read-only)\n", root);

    DupFileList list;
    memset(&list, 0, sizeof(list));
    uint64_t visited_dirs = 0;
    collect_duplicate_tree(&list, &visited_dirs, root, 0);

    qsort(list.items, list.count, sizeof(DupFile), compare_dup_size);

    bool *claimed = calloc(list.count ? list.count : 1, sizeof(bool));
    if (!claimed) {
        free(list.items);
        fprintf(stderr, "Drift by AArpotech 1: out of memory finding duplicates\n");
        return 1;
    }

    uint64_t compared_bytes = 0;
    uint64_t wasted_bytes = 0;
    size_t groups = 0;
    uint64_t compared_ops = 0;
    bool meter_drawn = visited_dirs / 32 > 0;
    size_t hashed_runs = 0;

    size_t i = 0;
    while (i < list.count) {
        size_t run_end = i;
        while (run_end < list.count && list.items[run_end].size == list.items[i].size) {
            run_end++;
        }
        size_t run_len = run_end - i;

        if (run_len > 1) {
            uint64_t *hashes = malloc(run_len * sizeof(uint64_t));
            if (hashes) {
                for (size_t k = 0; k < run_len; k++) {
                    if (sample_hash(list.items[i + k].path, list.items[i + k].size,
                                    &hashes[k]) != 0) {
                        hashes[k] = ~(uint64_t)0 - k; /* Force a mismatch on error. */
                    }
                    hashed_runs++;
                    if (hashed_runs % 32 == 0) {
                        progress_spinner("Comparing");
                        meter_drawn = true;
                    }
                }
                for (size_t k = 0; k < run_len; k++) {
                    if (claimed[i + k]) {
                        continue;
                    }
                    /* Candidate cluster: same sample hash, unclaimed. */
                    size_t cluster[4096];
                    size_t cluster_len = 0;
                    cluster[cluster_len++] = i + k;
                    for (size_t m = k + 1; m < run_len && cluster_len < 4096; m++) {
                        if (!claimed[i + m] && hashes[m] == hashes[k]) {
                            cluster[cluster_len++] = i + m;
                        }
                    }
                    if (cluster_len < 2) {
                        continue;
                    }

                    /* Full comparison against the first file in the cluster. */
                    DupFile group[4096];
                    size_t group_len = 1;
                    group[0] = list.items[cluster[0]];
                    for (size_t m = 1; m < cluster_len; m++) {
                        const DupFile *other = &list.items[cluster[m]];
                        bool hardlink = other->dev == group[0].dev && other->ino == group[0].ino;
                        if (hardlink) {
                            continue; /* Same inode: same content, no wasted space. */
                        }
                        int eq = files_equal(group[0].path, other->path, group[0].size,
                                             &compared_bytes);
                        if (eq == 1 && group_len < 4096) {
                            group[group_len++] = *other;
                        }
                        compared_ops++;
                        if (compared_ops % 16 == 0) {
                            progress_spinner("Comparing");
                            meter_drawn = true;
                        }
                    }
                    for (size_t m = 0; m < cluster_len; m++) {
                        claimed[cluster[m]] = true;
                    }
                    if (group_len >= 2) {
                        printf("Drift by AArpotech 1: duplicate group: %lld bytes, "
                               "%zu identical file(s), wasting %lld bytes\n",
                               (long long)group[0].size, group_len,
                               (long long)(group[0].size * (off_t)(group_len - 1)));
                        for (size_t g = 0; g < group_len; g++) {
                            printf("    %s (inode %llu)\n", group[g].path,
                                   (unsigned long long)group[g].ino);
                        }
                        groups++;
                        wasted_bytes +=
                            (uint64_t)group[0].size * (uint64_t)(group_len - 1);
                    }
                }
                free(hashes);
            } else {
                /* Without hash memory, fall back to pairwise comparison. */
                for (size_t k = 0; k < run_len; k++) {
                    if (claimed[i + k]) {
                        continue;
                    }
                    for (size_t m = k + 1; m < run_len; m++) {
                        if (claimed[i + m]) {
                            continue;
                        }
                        if (list.items[i + m].dev == list.items[i + k].dev &&
                            list.items[i + m].ino == list.items[i + k].ino) {
                            continue;
                        }
                        uint64_t before = compared_bytes;
                        if (files_equal(list.items[i + k].path, list.items[i + m].path,
                                        list.items[i + k].size, &compared_bytes) == 1) {
                            printf("Drift by AArpotech 1: duplicate pair: %lld bytes: %s and %s\n",
                                   (long long)list.items[i + k].size,
                                   list.items[i + k].path, list.items[i + m].path);
                            groups++;
                            wasted_bytes += (uint64_t)list.items[i + k].size;
                        }
                        if (compared_bytes / (4 * 1024 * 1024) !=
                            before / (4 * 1024 * 1024)) {
                            progress_spinner("Comparing");
                            meter_drawn = true;
                        }
                    }
                    claimed[i + k] = true;
                }
            }
        }
        i = run_end;
    }

    if (meter_drawn) {
        progress_end();
    }

    printf("Drift by AArpotech 1: FIND-DUPLICATES summary for %s: "
           "%llu director(ies), %llu file(s) scanned, %zu duplicate group(s), "
           "%llu byte(s) wasted, %llu byte(s) compared%s\n",
           root, (unsigned long long)visited_dirs, (unsigned long long)list.count,
           groups, (unsigned long long)wasted_bytes, (unsigned long long)compared_bytes,
           (list.truncated || list.skipped) ? " (some paths skipped)" : "");

    free(claimed);
    free(list.items);
    return 0;
}

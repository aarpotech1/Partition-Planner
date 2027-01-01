#define _GNU_SOURCE
#include "usage.h"

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define USAGE_MAX_DEVICES 128
#define USAGE_NAME_MAX 128

typedef struct {
    char name[USAGE_NAME_MAX];
    int is_partition;
    int have_rdev;
    dev_t rdev;
} UsageDevice;

typedef struct {
    char disk[USAGE_NAME_MAX];
    UsageDevice devices[USAGE_MAX_DEVICES];
    size_t count;
} UsageScan;

static void set_reason(char *reason, size_t reason_size, const char *format, ...) {
    if (!reason || reason_size == 0) {
        return;
    }
    va_list args;
    va_start(args, format);
    vsnprintf(reason, reason_size, format, args);
    va_end(args);
}

static const char *path_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static int read_dev_number(const char *sysfs_dir, dev_t *out) {
    char path[512];
    snprintf(path, sizeof(path), "%s/dev", sysfs_dir);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    unsigned int major = 0, minor = 0;
    int ok = fscanf(fp, "%u:%u", &major, &minor) == 2;
    fclose(fp);
    if (!ok) {
        return -1;
    }
    *out = makedev(major, minor);
    return 0;
}

static void add_device(UsageScan *scan, const char *name, int is_partition, const char *dev_dir) {
    if (scan->count >= USAGE_MAX_DEVICES) {
        return;
    }
    UsageDevice *d = &scan->devices[scan->count++];
    memset(d, 0, sizeof(*d));
    snprintf(d->name, sizeof(d->name), "%s", name);
    d->is_partition = is_partition;
    if (dev_dir && read_dev_number(dev_dir, &d->rdev) == 0) {
        d->have_rdev = 1;
    }
}

static void collect_devices(const char *device, UsageScan *scan, char *reason, size_t reason_size) {
    const char *base = path_basename(device);
    if (!base[0] || strlen(base) >= sizeof(scan->disk)) {
        set_reason(reason, reason_size, "device name is too long");
        return;
    }
    snprintf(scan->disk, sizeof(scan->disk), "%s", base);

    char dev_dir[512];
    snprintf(dev_dir, sizeof(dev_dir), "/sys/class/block/%s", base);
    add_device(scan, base, 0, dev_dir);

    char sysdir[512];
    snprintf(sysdir, sizeof(sysdir), "/sys/block/%s", base);
    DIR *dir = opendir(sysdir);
    if (!dir) {
        return; /* No sysfs entry: name-based matching still applies. */
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strncmp(entry->d_name, base, strlen(base)) != 0) {
            continue;
        }
        char sub[512];
        struct stat st;
        snprintf(sub, sizeof(sub), "%s/%s", sysdir, entry->d_name);
        if (stat(sub, &st) != 0 || !S_ISDIR(st.st_mode)) {
            continue;
        }
        snprintf(dev_dir, sizeof(dev_dir), "/sys/class/block/%s", entry->d_name);
        add_device(scan, entry->d_name, 1, dev_dir);
    }
    closedir(dir);
}

static const UsageDevice *match_device(const UsageScan *scan, const char *source_path) {
    const char *base = path_basename(source_path);
    if (!base[0]) {
        return NULL;
    }
    for (size_t i = 0; i < scan->count; i++) {
        if (strcmp(scan->devices[i].name, base) == 0) {
            return &scan->devices[i];
        }
    }
    /* Cover sources quoted through /dev/disk/by-* or another alias. */
    struct stat st;
    if (stat(source_path, &st) == 0 && S_ISBLK(st.st_mode)) {
        for (size_t i = 0; i < scan->count; i++) {
            if (scan->devices[i].have_rdev && scan->devices[i].rdev == st.st_rdev) {
                return &scan->devices[i];
            }
        }
    }
    return NULL;
}

static int check_mounts(const UsageScan *scan, char *reason, size_t reason_size) {
    FILE *fp = fopen("/proc/mounts", "r");
    if (!fp) {
        set_reason(reason, reason_size, "cannot read /proc/mounts: %s", strerror(errno));
        return -1;
    }
    char line[1024];
    int found = 0;
    while (!found && fgets(line, sizeof(line), fp)) {
        char source[256], mountpoint[256];
        if (sscanf(line, "%255s %255s", source, mountpoint) != 2) {
            continue;
        }
        const UsageDevice *d = match_device(scan, source);
        if (d) {
            set_reason(reason, reason_size, "%s is mounted at %s", d->name, mountpoint);
            found = 1;
        }
    }
    fclose(fp);
    return found;
}

static int check_swaps(const UsageScan *scan, char *reason, size_t reason_size) {
    FILE *fp = fopen("/proc/swaps", "r");
    if (!fp) {
        set_reason(reason, reason_size, "cannot read /proc/swaps: %s", strerror(errno));
        return -1;
    }
    char line[1024];
    int found = 0;
    while (!found && fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Filename", 8) == 0) {
            continue; /* Header row. */
        }
        char source[256];
        if (sscanf(line, "%255s", source) != 1) {
            continue;
        }
        const UsageDevice *d = match_device(scan, source);
        if (d) {
            set_reason(reason, reason_size, "%s is an active swap device", d->name);
            found = 1;
        }
    }
    fclose(fp);
    return found;
}

static int check_holders(const UsageScan *scan, char *reason, size_t reason_size) {
    for (size_t i = 0; i < scan->count; i++) {
        char holders_dir[512];
        snprintf(holders_dir, sizeof(holders_dir), "/sys/class/block/%s/holders",
                 scan->devices[i].name);
        DIR *dir = opendir(holders_dir);
        if (!dir) {
            continue;
        }
        struct dirent *entry;
        int found = 0;
        while (!found && (entry = readdir(dir)) != NULL) {
            if (entry->d_name[0] == '.') {
                continue;
            }
            set_reason(reason, reason_size, "%s is held by %s (device-mapper, RAID, or another holder)",
                       scan->devices[i].name, entry->d_name);
            found = 1;
        }
        closedir(dir);
        if (found) {
            return 1;
        }
    }
    return 0;
}

int usage_check(const char *device, char *reason, size_t reason_size) {
    if (reason && reason_size > 0) {
        reason[0] = '\0';
    }
    UsageScan scan;
    memset(&scan, 0, sizeof(scan));
    collect_devices(device, &scan, reason, reason_size);
    if (!scan.disk[0]) {
        return -1; /* collect_devices filled in the reason. */
    }

    int rc = check_mounts(&scan, reason, reason_size);
    if (rc != 0) {
        return rc;
    }
    rc = check_swaps(&scan, reason, reason_size);
    if (rc != 0) {
        return rc;
    }
    return check_holders(&scan, reason, reason_size);
}

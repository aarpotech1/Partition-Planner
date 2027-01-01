#define _GNU_SOURCE
#include "apps.h"
#include "find.h"
#include "plan.h"
#include "progress.h"
#include "usage.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/fs.h>
#include <openssl/evp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define REGION_BYTES (1024 * 1024)
#define SHA256_HEX_LEN 64
#define HEAD_FILE "gpt-head-1m.bin"
#define TAIL_FILE "gpt-tail-1m.bin"
#define MANIFEST_FILE "gpt-backup.sha256"
#define BOOT_CODE_BYTES 440
#define BOOT_BACKUP_FILE "mbr-boot-sector.bin"
#define BOOT_MANIFEST_FILE "boot-clean.sha256"

static int sha256_buffer(const unsigned char *buf, size_t len, char out_hex[SHA256_HEX_LEN + 1]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;

    if (EVP_Digest(buf, len, digest, &dlen, EVP_sha256(), NULL) != 1 || dlen != 32) {
        return -1;
    }

    static const char hex[] = "0123456789abcdef";
    for (unsigned int i = 0; i < dlen; i++) {
        out_hex[i * 2] = hex[(digest[i] >> 4) & 0x0f];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out_hex[SHA256_HEX_LEN] = '\0';
    return 0;
}

static bool hex_equal_const_time(const char *a, const char *b) {
    unsigned char diff = 0;
    for (size_t i = 0; i < SHA256_HEX_LEN; i++) {
        diff |= (unsigned char)(tolower((unsigned char)a[i]) ^ tolower((unsigned char)b[i]));
    }
    return diff == 0;
}

static int read_exact_file(const char *path,
                           unsigned char *buf,
                           size_t len,
                           const char *progress_label) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        perror(path);
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) < 0 || (uint64_t)st.st_size != (uint64_t)len) {
        fprintf(stderr, "%s: expected exact size %zu bytes\n", path, len);
        close(fd);
        return -1;
    }

    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 256 * 1024) {
            chunk = 256 * 1024;
        }
        ssize_t n = read(fd, buf + done, chunk);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            progress_end();
            fprintf(stderr, "Short read on %s\n", path);
            close(fd);
            return -1;
        }
        done += (size_t)n;
        if (progress_label) {
            progress_bar(progress_label, (uint64_t)done, (uint64_t)len);
        }
    }

    close(fd);
    return 0;
}

static int write_exact_at(int fd,
                          off_t offset,
                          const unsigned char *buf,
                          size_t len,
                          const char *progress_label) {
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 256 * 1024) {
            chunk = 256 * 1024;
        }
        ssize_t w = pwrite(fd, buf + done, chunk, offset + (off_t)done);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) {
                continue;
            }
            progress_end();
            perror("pwrite");
            return -1;
        }
        done += (size_t)w;
        if (progress_label) {
            progress_bar(progress_label, (uint64_t)done, (uint64_t)len);
        }
    }
    return 0;
}

static int backup_region(int src_fd,
                         off_t offset,
                         size_t len,
                         const char *out_path,
                         const char *progress_label,
                         char out_hex[SHA256_HEX_LEN + 1]) {
    unsigned char *buf = malloc(len);
    if (!buf) {
        return -1;
    }

    int out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out_fd < 0) {
        perror(out_path);
        free(buf);
        return -1;
    }

    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > 256 * 1024) {
            chunk = 256 * 1024;
        }
        ssize_t n = pread(src_fd, buf + done, chunk, offset + (off_t)done);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            progress_end();
            fprintf(stderr, "pread failed at offset %lld\n", (long long)offset);
            free(buf);
            close(out_fd);
            return -1;
        }
        if (write_exact_at(out_fd, (off_t)done, buf + done, (size_t)n, NULL) != 0) {
            progress_end();
            free(buf);
            close(out_fd);
            return -1;
        }
        done += (size_t)n;
        if (progress_label) {
            progress_bar(progress_label, (uint64_t)done, (uint64_t)len);
        }
    }

    if (sha256_buffer(buf, len, out_hex) != 0) {
        progress_end();
        free(buf);
        close(out_fd);
        return -1;
    }

    int rc = fsync(out_fd) == 0 ? 0 : -1;
    if (rc != 0) {
        perror("fsync backup");
    }
    progress_end();

    free(buf);
    close(out_fd);
    return rc;
}

static int write_manifest(const char *manifest_path,
                          uint64_t size_bytes,
                          const char *head_hex,
                          const char *tail_hex) {
    int fd = open(manifest_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        perror(manifest_path);
        return -1;
    }

    char body[512];
    int n = snprintf(body, sizeof(body),
                     "size_bytes=%llu\n%s  %s\n%s  %s\n",
                     (unsigned long long)size_bytes,
                     head_hex, HEAD_FILE,
                     tail_hex, TAIL_FILE);
    if (n <= 0 || (size_t)n >= sizeof(body)) {
        close(fd);
        return -1;
    }

    int rc = (write_exact_at(fd, 0, (const unsigned char *)body, (size_t)n, NULL) == 0 &&
              fsync(fd) == 0) ? 0 : -1;
    close(fd);
    return rc;
}

static int load_manifest(const char *manifest_path,
                         uint64_t *out_size,
                         char head_hex[SHA256_HEX_LEN + 1],
                         char tail_hex[SHA256_HEX_LEN + 1]) {
    FILE *fp = fopen(manifest_path, "r");
    if (!fp) {
        perror(manifest_path);
        return -1;
    }

    bool got_size = false, got_head = false, got_tail = false;
    char line[512];

    while (fgets(line, sizeof(line), fp)) {
        unsigned long long sz = 0;
        char digest[128], name[128];

        if (sscanf(line, "size_bytes=%llu", &sz) == 1) {
            *out_size = (uint64_t)sz;
            got_size = true;
        } else if (sscanf(line, "%64s  %127s", digest, name) == 2 &&
                   strlen(digest) == SHA256_HEX_LEN) {
            if (strcmp(name, HEAD_FILE) == 0) {
                memcpy(head_hex, digest, SHA256_HEX_LEN + 1);
                got_head = true;
            } else if (strcmp(name, TAIL_FILE) == 0) {
                memcpy(tail_hex, digest, SHA256_HEX_LEN + 1);
                got_tail = true;
            }
        }
    }

    fclose(fp);
    if (!got_size || !got_head || !got_tail) {
        fprintf(stderr, "Manifest %s is incomplete or malformed\n", manifest_path);
        return -1;
    }
    return 0;
}

static int reload_partitions(const char *device) {
    int fd = open(device, O_RDONLY);
    if (fd < 0) {
        perror(device);
        return -1;
    }
    int rc = ioctl(fd, BLKRRPART);
    if (rc < 0) {
        perror("BLKRRPART (run partprobe if partitions are still settling)");
    }
    close(fd);
    return rc;
}

static int run_restore(int fd, const char *device, uint64_t size_bytes, const char *backup_dir) {
    char head_path[512], tail_path[512], manifest_path[512];
    snprintf(head_path, sizeof(head_path), "%s/%s", backup_dir, HEAD_FILE);
    snprintf(tail_path, sizeof(tail_path), "%s/%s", backup_dir, TAIL_FILE);
    snprintf(manifest_path, sizeof(manifest_path), "%s/%s", backup_dir, MANIFEST_FILE);

    uint64_t recorded_size = 0;
    char want_head[SHA256_HEX_LEN + 1], want_tail[SHA256_HEX_LEN + 1];
    if (load_manifest(manifest_path, &recorded_size, want_head, want_tail) != 0) {
        return -1;
    }

    if (recorded_size != size_bytes) {
        fprintf(stderr,
                "Refusing restore: device size (%llu bytes) does not match backup (%llu bytes)\n",
                (unsigned long long)size_bytes, (unsigned long long)recorded_size);
        return -1;
    }

    unsigned char *head_buf = malloc(REGION_BYTES);
    unsigned char *tail_buf = malloc(REGION_BYTES);
    if (!head_buf || !tail_buf) {
        free(head_buf);
        free(tail_buf);
        return -1;
    }

    char got_head[SHA256_HEX_LEN + 1], got_tail[SHA256_HEX_LEN + 1];
    bool ok = read_exact_file(head_path, head_buf, REGION_BYTES, "Reading head backup") == 0 &&
              read_exact_file(tail_path, tail_buf, REGION_BYTES, "Reading tail backup") == 0 &&
              sha256_buffer(head_buf, REGION_BYTES, got_head) == 0 &&
              sha256_buffer(tail_buf, REGION_BYTES, got_tail) == 0;

    if (!ok) {
        free(head_buf);
        free(tail_buf);
        return -1;
    }

    if (!hex_equal_const_time(got_head, want_head) ||
        !hex_equal_const_time(got_tail, want_tail)) {
        fprintf(stderr, "SHA-256 verification failed; refusing to touch %s\n", device);
        free(head_buf);
        free(tail_buf);
        return -1;
    }

    int rc = (write_exact_at(fd, 0, head_buf, REGION_BYTES, "Restoring head region") == 0 &&
              write_exact_at(fd, (off_t)(size_bytes - REGION_BYTES), tail_buf, REGION_BYTES,
                             "Restoring tail region") == 0 &&
              fsync(fd) == 0) ? 0 : -1;

    progress_end();

    free(head_buf);
    free(tail_buf);
    if (rc != 0) {
        fprintf(stderr, "Restore write failed on %s\n", device);
        return -1;
    }

    close(fd);
    reload_partitions(device);
    printf("Drift by AArpotech 1: RESTORE OK: verified SHA-256 digests and restored %s from %s\n",
           device, backup_dir);
    return 0;
}

static int run_tool(char *const argv[], const char *progress_label, int *exit_code_out) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }

    if (pid == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }

    int status = 0;
    if (!progress_enabled()) {
        if (waitpid(pid, &status, 0) < 0) {
            perror("waitpid");
            return -1;
        }
    } else {
        for (;;) {
            pid_t running = waitpid(pid, &status, WNOHANG);
            if (running == pid) {
                break;
            }
            if (running < 0) {
                progress_end();
                perror("waitpid");
                return -1;
            }
            progress_spinner(progress_label);
            usleep(100 * 1000);
        }
        progress_end();
    }

    int code = WIFEXITED(status) ? (int)WEXITSTATUS(status) : -1;
    if (exit_code_out) {
        *exit_code_out = code;
    }
    return code == 0 ? 0 : -1;
}

/* Runs a tool with its stdout captured, animating a spinner while it works. */
static int run_tool_capture(char *const argv[], const char *progress_label,
                            int *exit_code_out, char **out_text) {
    if (out_text) {
        *out_text = NULL;
    }
    if (exit_code_out) {
        *exit_code_out = -1;
    }

    char tmpl[] = "/tmp/partmgr-tool-XXXXXX";
    int tmp_fd = mkstemp(tmpl);
    if (tmp_fd < 0) {
        perror("mkstemp");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(tmp_fd);
        unlink(tmpl);
        return -1;
    }
    if (pid == 0) {
        if (dup2(tmp_fd, STDOUT_FILENO) < 0) {
            _exit(127);
        }
        close(tmp_fd);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(tmp_fd);

    int status = 0;
    if (!progress_enabled()) {
        if (waitpid(pid, &status, 0) < 0) {
            perror("waitpid");
            unlink(tmpl);
            return -1;
        }
    } else {
        for (;;) {
            pid_t running = waitpid(pid, &status, WNOHANG);
            if (running == pid) {
                break;
            }
            if (running < 0) {
                progress_end();
                perror("waitpid");
                unlink(tmpl);
                return -1;
            }
            progress_spinner(progress_label);
            usleep(100 * 1000);
        }
        progress_end();
    }

    int code = WIFEXITED(status) ? (int)WEXITSTATUS(status) : -1;
    if (exit_code_out) {
        *exit_code_out = code;
    }

    if (out_text) {
        FILE *fp = fopen(tmpl, "r");
        if (fp) {
            if (fseek(fp, 0, SEEK_END) == 0) {
                long size = ftell(fp);
                if (size >= 0 && size <= 1024 * 1024 && fseek(fp, 0, SEEK_SET) == 0) {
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
    }
    unlink(tmpl);
    return code == 0 ? 0 : -1;
}

static int wait_for_device_node(const char *path, int attempts) {
    for (int i = 0; i < attempts; i++) {
        struct stat st;
        if (stat(path, &st) == 0 && S_ISBLK(st.st_mode)) {
            return 0;
        }
        usleep(100 * 1000);
    }
    return -1;
}

/* Creates the requested filesystems; only ever called after a successful commit. */
static int run_mkfs_phase(const PartitionPlan *plan) {
    int failures = 0;
    for (size_t i = 0; i < plan->partition_count; i++) {
        const PlanPartition *p = &plan->partitions[i];
        if (!p->fs_type[0]) {
            continue;
        }
        char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
        plan_partition_device(plan, p->number, part_device, sizeof(part_device));
        char progress_label[128];
        snprintf(progress_label, sizeof(progress_label), "Formatting %s", part_device);

        char tool[PARTMGR_FS_TYPE_MAX + 16];
        snprintf(tool, sizeof(tool), "mkfs.%s", p->fs_type);
        char label_option[] = "-L";
        char *argv[8];
        int argc = 0;
        argv[argc++] = tool;
        if (p->label[0]) {
            argv[argc++] = label_option;
            argv[argc++] = p->label;
        }
        argv[argc++] = part_device;
        argv[argc] = NULL;

        if (wait_for_device_node(part_device, 50) != 0) {
            fprintf(stderr, "Drift by AArpotech 1: FORMAT FAILED: %s did not appear after the commit\n",
                    part_device);
            failures++;
            continue;
        }

        printf("Drift by AArpotech 1: FORMAT: running %s on %s\n", tool, part_device);
        fflush(stdout);
        if (run_tool(argv, progress_label, NULL) == 0) {
            if (p->label[0]) {
                printf("Drift by AArpotech 1: FORMAT OK: %s filesystem on %s (label %s)\n",
                       p->fs_type, part_device, p->label);
            } else {
                printf("Drift by AArpotech 1: FORMAT OK: %s filesystem on %s\n",
                       p->fs_type, part_device);
            }
        } else {
            fprintf(stderr,
                    "Drift by AArpotech 1: FORMAT FAILED: %s could not create a %s filesystem on %s\n",
                    tool, p->fs_type, part_device);
            failures++;
        }
    }
    return failures ? -1 : 0;
}

static const char *fsck_result_note(int code) {
    if (code == 0) {
        return "no errors found";
    }
    if (code & 0x4) {
        return "errors left uncorrected";
    }
    if (code & 0x8) {
        return "operational error";
    }
    if (code & 0x10) {
        return "usage error";
    }
    if (code & 0x20) {
        return "canceled by the operator";
    }
    if (code & 0x2) {
        return "errors corrected; reboot recommended";
    }
    if (code & 0x1) {
        return "errors corrected";
    }
    return "unknown result";
}

/* Forced check with fsck.<fstype>, and a repair pass only on explicit request. */
static int run_fsck_phase(const PartitionPlan *plan, uint32_t number, bool repair) {
    const PlanPartition *target = NULL;
    for (size_t i = 0; i < plan->partition_count; i++) {
        if (plan->partitions[i].number == number) {
            target = &plan->partitions[i];
            break;
        }
    }
    if (!target) {
        fprintf(stderr, "Drift by AArpotech 1: partition %u is not in the plan\n", number);
        return 1;
    }
    if (!target->fs_type[0]) {
        fprintf(stderr,
                "Drift by AArpotech 1: partition %u has no filesystem type in the plan\n", number);
        return 1;
    }

    char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
    plan_partition_device(plan, number, part_device, sizeof(part_device));
    char tool[PARTMGR_FS_TYPE_MAX + 16];
    snprintf(tool, sizeof(tool), "fsck.%s", target->fs_type);

    if (wait_for_device_node(part_device, 30) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: FSCK FAILED: %s did not appear\n", part_device);
        return 1;
    }

    printf("Drift by AArpotech 1: FSCK: running %s -f on %s\n", tool, part_device);
    fflush(stdout);
    char *check_argv[4] = {tool, "-f", part_device, NULL};
    int check_code = -1;
    if (run_tool(check_argv, "Checking filesystem", &check_code) == 0) {
        printf("Drift by AArpotech 1: FSCK OK: %s on %s is clean\n", target->fs_type, part_device);
        return 0;
    }

    if (!repair) {
        fprintf(stderr,
                "Drift by AArpotech 1: FSCK: %s on %s found problems (%s); "
                "refusing to repair without --fsck-repair\n",
                target->fs_type, part_device, fsck_result_note(check_code));
        return 1;
    }

    printf("Drift by AArpotech 1: FSCK: repairing with %s -fy on %s\n", tool, part_device);
    fflush(stdout);
    char y_option[] = "-y";
    char *repair_argv[5] = {tool, "-f", y_option, part_device, NULL};
    int repair_code = -1;
    bool repaired = run_tool(repair_argv, "Repairing filesystem", &repair_code) == 0 ||
                    (repair_code >= 0 && (repair_code & 0x1) && !(repair_code & 0x4) &&
                     !(repair_code & 0x8) && !(repair_code & 0x10));
    if (repaired) {
        printf("Drift by AArpotech 1: FSCK OK: %s on %s repaired (%s)\n",
               target->fs_type, part_device, fsck_result_note(repair_code));
        return 0;
    }
    fprintf(stderr, "Drift by AArpotech 1: FSCK FAILED: %s on %s could not be repaired (%s)\n",
            target->fs_type, part_device, fsck_result_note(repair_code));
    return 1;
}

#define DEFRAG_THRESHOLD 50

static int parse_fragmentation_score(const char *text, int *score) {
    static const char needle[] = "Fragmentation score:";
    const char *p = text ? strstr(text, needle) : NULL;
    if (!p) {
        return -1;
    }
    p += sizeof(needle) - 1;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (!isdigit((unsigned char)*p)) {
        return -1;
    }
    int value = 0;
    while (isdigit((unsigned char)*p)) {
        value = value * 10 + (*p - '0');
        p++;
    }
    *score = value;
    return 0;
}

/* Measures ext4 fragmentation with e4defrag -c, and only on an explicit
 * request and above the threshold, defragments. Data never moves otherwise. */
static int run_defrag_phase(const PartitionPlan *plan, uint32_t number, bool run_flag) {
    const PlanPartition *target = NULL;
    for (size_t i = 0; i < plan->partition_count; i++) {
        if (plan->partitions[i].number == number) {
            target = &plan->partitions[i];
            break;
        }
    }
    if (!target) {
        fprintf(stderr, "Drift by AArpotech 1: partition %u is not in the plan\n", number);
        return 1;
    }
    if (strcmp(target->fs_type, "ext4") != 0) {
        fprintf(stderr,
                "Drift by AArpotech 1: DEFRAG supports ext4 partitions only; partition %u is %s\n",
                number, target->fs_type[0] ? target->fs_type : "untyped");
        return 1;
    }

    char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
    plan_partition_device(plan, number, part_device, sizeof(part_device));

    if (wait_for_device_node(part_device, 30) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: DEFRAG FAILED: %s did not appear\n", part_device);
        return 1;
    }

    /* Before measurement: e4defrag -c reads statistics and moves nothing. */
    char *check_argv[4] = {"e4defrag", "-c", part_device, NULL};
    char *before_text = NULL;
    int before_code = -1;
    printf("Drift by AArpotech 1: DEFRAG: measuring fragmentation on %s\n", part_device);
    fflush(stdout);
    if (run_tool_capture(check_argv, "Measuring fragmentation", &before_code, &before_text) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: DEFRAG FAILED: e4defrag -c on %s failed\n", part_device);
        if (before_text) {
            fputs(before_text, stderr);
        }
        free(before_text);
        return 1;
    }
    int before_score = 0;
    if (parse_fragmentation_score(before_text, &before_score) != 0) {
        fprintf(stderr,
                "Drift by AArpotech 1: DEFRAG: could not read a fragmentation score for %s\n",
                part_device);
        if (before_text) {
            fputs(before_text, stderr);
        }
        free(before_text);
        return 1;
    }
    free(before_text);

    printf("Drift by AArpotech 1: DEFRAG: %s fragmentation score before: %d (threshold %d)\n",
           part_device, before_score, DEFRAG_THRESHOLD);
    if (before_score <= DEFRAG_THRESHOLD) {
        printf("Drift by AArpotech 1: DEFRAG: %s is below the threshold; not defragmenting\n",
               part_device);
        return 0;
    }
    if (!run_flag) {
        printf("Drift by AArpotech 1: DEFRAG: %s is above the threshold; "
               "pass --defrag-run --commit to defragment it\n",
               part_device);
        return 0;
    }

    printf("Drift by AArpotech 1: DEFRAG: running e4defrag on %s\n", part_device);
    fflush(stdout);
    char *defrag_argv[3] = {"e4defrag", part_device, NULL};
    char defrag_label[128];
    snprintf(defrag_label, sizeof(defrag_label), "Defragmenting %s", part_device);
    if (run_tool(defrag_argv, defrag_label, NULL) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: DEFRAG FAILED: e4defrag on %s failed\n", part_device);
        return 1;
    }

    /* After measurement for the per-partition report. */
    char *after_text = NULL;
    int after_code = -1;
    if (run_tool_capture(check_argv, "Measuring fragmentation", &after_code, &after_text) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: DEFRAG: after-measurement on %s failed\n", part_device);
        free(after_text);
        return 1;
    }
    int after_score = before_score;
    bool after_known = parse_fragmentation_score(after_text, &after_score) == 0;
    free(after_text);

    if (after_known) {
        printf("Drift by AArpotech 1: DEFRAG OK: %s fragmentation score before %d, after %d\n",
               part_device, before_score, after_score);
    } else {
        printf("Drift by AArpotech 1: DEFRAG OK: %s defragmented; before score %d\n",
               part_device, before_score);
    }
    return 0;
}

static int run_sfdisk(const char *device, const char *script_path) {
    int in_fd = open(script_path, O_RDONLY);
    if (in_fd < 0) {
        perror(script_path);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        close(in_fd);
        return -1;
    }

    if (pid == 0) {
        if (dup2(in_fd, STDIN_FILENO) < 0) {
            _exit(127);
        }
        close(in_fd);
        char *const argv[] = {"sfdisk", "--wipe", "always", (char *)device, NULL};
        execvp("sfdisk", argv);
        _exit(127);
    }

    close(in_fd);
    int status = 0;
    if (!progress_enabled()) {
        if (waitpid(pid, &status, 0) < 0) {
            perror("waitpid");
            return -1;
        }
    } else {
        /* Animate a spinner while sfdisk works; poll instead of blocking. */
        for (;;) {
            pid_t running = waitpid(pid, &status, WNOHANG);
            if (running == pid) {
                break;
            }
            if (running < 0) {
                progress_end();
                perror("waitpid");
                return -1;
            }
            progress_spinner("Committing partition table");
            usleep(100 * 1000);
        }
        progress_end();
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static bool is_loop_device(const char *path) {
    return strncmp(path, "/dev/loop", 9) == 0;
}

static int write_temporary_script(const char *script, char path[64]) {
    strcpy(path, "/tmp/partmgr-plan-XXXXXX");
    int fd = mkstemp(path);
    if (fd < 0) {
        perror("mkstemp plan script");
        return -1;
    }
    size_t length = strlen(script);
    int rc = write_exact_at(fd, 0, (const unsigned char *)script, length, NULL);
    if (rc == 0 && fsync(fd) < 0) {
        perror("fsync plan script");
        rc = -1;
    }
    if (close(fd) < 0 && rc == 0) {
        perror("close plan script");
        rc = -1;
    }
    if (rc != 0) {
        unlink(path);
        return -1;
    }
    return 0;
}

/* Read-only inspection: parse the on-disk GPT into a current layout snapshot. */

typedef struct {
    uint32_t number;
    uint64_t start_lba;
    uint64_t end_lba;
    char label[128];
} DevicePartition;

static uint64_t le64_at(const unsigned char *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static uint32_t le32_at(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int pread_exact(int fd, unsigned char *buf, size_t len, off_t offset) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, buf + done, len - done, offset + (off_t)done);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return -1;
    }
    return 0;
}

static void utf16le_to_utf8(const unsigned char *src, size_t src_len, char *dst, size_t dst_size) {
    size_t written = 0;
    size_t i = 0;
    if (dst_size == 0) {
        return;
    }
    while (i + 1 < src_len) {
        uint32_t cp = (uint32_t)src[i] | ((uint32_t)src[i + 1] << 8);
        i += 2;
        if (cp == 0) {
            break;
        }
        if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < src_len) {
            uint32_t low = (uint32_t)src[i] | ((uint32_t)src[i + 1] << 8);
            if (low >= 0xdc00 && low <= 0xdfff) {
                cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                i += 2;
            } else {
                continue; /* Skip a lone high surrogate. */
            }
        } else if (cp >= 0xd800 && cp <= 0xdfff) {
            continue; /* Skip a lone low surrogate. */
        }
        unsigned char encoded[4];
        size_t encoded_len;
        if (cp <= 0x7f) {
            encoded[0] = (unsigned char)cp;
            encoded_len = 1;
        } else if (cp <= 0x7ff) {
            encoded[0] = (unsigned char)(0xc0 | (cp >> 6));
            encoded[1] = (unsigned char)(0x80 | (cp & 0x3f));
            encoded_len = 2;
        } else if (cp <= 0xffff) {
            encoded[0] = (unsigned char)(0xe0 | (cp >> 12));
            encoded[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3f));
            encoded[2] = (unsigned char)(0x80 | (cp & 0x3f));
            encoded_len = 3;
        } else {
            encoded[0] = (unsigned char)(0xf0 | (cp >> 18));
            encoded[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3f));
            encoded[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3f));
            encoded[3] = (unsigned char)(0x80 | (cp & 0x3f));
            encoded_len = 4;
        }
        if (written + encoded_len + 1 > dst_size) {
            break; /* Truncate the label rather than overrun the buffer. */
        }
        memcpy(dst + written, encoded, encoded_len);
        written += encoded_len;
    }
    dst[written] = '\0';
}

static int read_gpt_layout(int fd,
                           uint64_t size_bytes,
                           uint32_t sector_size,
                           DevicePartition *out,
                           size_t max,
                           size_t *count,
                           char *error,
                           size_t error_size) {
    *count = 0;
    if (sector_size < 512) {
        snprintf(error, error_size, "implausible sector size %u", sector_size);
        return -1;
    }
    unsigned char header[512];
    if (pread_exact(fd, header, sizeof(header), (off_t)sector_size) != 0) {
        snprintf(error, error_size, "could not read GPT header: %s", strerror(errno));
        return -1;
    }
    if (memcmp(header, "EFI PART", 8) != 0) {
        return 0; /* No GPT on disk: an empty layout. */
    }
    uint64_t entry_lba = le64_at(header + 72);
    uint32_t num_entries = le32_at(header + 80);
    uint32_t entry_size = le32_at(header + 84);
    if (num_entries == 0 || entry_size < 128 || entry_size > 1024 ||
        entry_lba == 0 || entry_lba > UINT64_MAX / sector_size) {
        snprintf(error, error_size, "GPT header has a malformed partition entry table");
        return -1;
    }
    if (num_entries > PARTMGR_MAX_PARTITIONS) {
        num_entries = PARTMGR_MAX_PARTITIONS;
    }
    size_t table_bytes = (size_t)num_entries * entry_size;
    uint64_t table_offset = entry_lba * sector_size;
    if (table_offset > size_bytes || table_bytes > size_bytes - table_offset) {
        snprintf(error, error_size, "GPT partition entry table lies outside the device");
        return -1;
    }
    unsigned char *table = malloc(table_bytes);
    if (!table) {
        snprintf(error, error_size, "out of memory reading the GPT entry table");
        return -1;
    }
    if (pread_exact(fd, table, table_bytes, (off_t)table_offset) != 0) {
        snprintf(error, error_size, "could not read GPT entries: %s", strerror(errno));
        free(table);
        return -1;
    }
    static const unsigned char zero_guid[16] = {0};
    for (uint32_t i = 0; i < num_entries && *count < max; i++) {
        const unsigned char *entry = table + (size_t)i * entry_size;
        if (memcmp(entry, zero_guid, sizeof(zero_guid)) == 0) {
            continue;
        }
        uint64_t first = le64_at(entry + 32);
        uint64_t last = le64_at(entry + 40);
        if (first > last) {
            continue;
        }
        DevicePartition *p = &out[(*count)++];
        p->number = i + 1;
        p->start_lba = first;
        p->end_lba = last;
        utf16le_to_utf8(entry + 56, 72, p->label, sizeof(p->label));
    }
    free(table);
    return 0;
}

static void format_size(uint64_t bytes, char *out, size_t out_size) {
    const uint64_t gib = UINT64_C(1024) * 1024 * 1024;
    const uint64_t mib = UINT64_C(1024) * 1024;
    if (bytes >= gib && bytes % gib == 0) {
        snprintf(out, out_size, "%llu GiB", (unsigned long long)(bytes / gib));
    } else if (bytes >= mib && bytes % mib == 0) {
        snprintf(out, out_size, "%llu MiB", (unsigned long long)(bytes / mib));
    } else {
        snprintf(out, out_size, "%llu bytes", (unsigned long long)bytes);
    }
}

static void print_partition_range(uint32_t number,
                                  uint64_t start_lba,
                                  uint64_t end_lba,
                                  const char *label,
                                  uint32_t sector_size) {
    char size_text[32];
    format_size((end_lba - start_lba + 1) * sector_size, size_text, sizeof(size_text));
    if (label && label[0]) {
        printf("  %u: start=%llu end=%llu size=%s label=\"%s\"\n", number,
               (unsigned long long)start_lba, (unsigned long long)end_lba, size_text, label);
    } else {
        printf("  %u: start=%llu end=%llu size=%s\n", number,
               (unsigned long long)start_lba, (unsigned long long)end_lba, size_text);
    }
}

static void print_device_layout(const DevicePartition *parts, size_t count, uint32_t sector_size) {
    if (count == 0) {
        printf("  (none)\n");
        return;
    }
    for (size_t i = 0; i < count; i++) {
        print_partition_range(parts[i].number, parts[i].start_lba, parts[i].end_lba,
                              parts[i].label, sector_size);
    }
}

static int compare_plan_numbers(const void *left, const void *right) {
    const PlanPartition *a = left;
    const PlanPartition *b = right;
    return (a->number > b->number) - (a->number < b->number);
}

static const DevicePartition *find_device_partition(const DevicePartition *parts,
                                                    size_t count,
                                                    uint32_t number) {
    for (size_t i = 0; i < count; i++) {
        if (parts[i].number == number) {
            return &parts[i];
        }
    }
    return NULL;
}

static bool plan_has_partition(const PlanPartition *parts, size_t count, uint32_t number) {
    for (size_t i = 0; i < count; i++) {
        if (parts[i].number == number) {
            return true;
        }
    }
    return false;
}

static void print_changes(const DevicePartition *current,
                          size_t current_count,
                          const PlanPartition *planned,
                          size_t planned_count) {
    bool any = false;
    printf("Changes:\n");
    for (size_t i = 0; i < planned_count; i++) {
        const PlanPartition *p = &planned[i];
        const DevicePartition *cur = find_device_partition(current, current_count, p->number);
        if (!cur) {
            any = true;
            printf("  + create partition %u: start=%llu end=%llu\n", p->number,
                   (unsigned long long)p->start_lba, (unsigned long long)p->end_lba);
        } else if (cur->start_lba != p->start_lba || cur->end_lba != p->end_lba) {
            any = true;
            printf("  ~ resize partition %u: %llu..%llu -> %llu..%llu\n", p->number,
                   (unsigned long long)cur->start_lba, (unsigned long long)cur->end_lba,
                   (unsigned long long)p->start_lba, (unsigned long long)p->end_lba);
        }
    }
    for (size_t i = 0; i < current_count; i++) {
        if (!plan_has_partition(planned, planned_count, current[i].number)) {
            any = true;
            printf("  - delete partition %u: start=%llu end=%llu\n", current[i].number,
                   (unsigned long long)current[i].start_lba,
                   (unsigned long long)current[i].end_lba);
        }
    }
    if (!any) {
        printf("  (no differences: the staged result matches the current layout)\n");
    }
}

/* Read-only whole-device scan: map sectors that cannot be read. */

typedef struct {
    uint64_t start_lba;
    uint64_t end_lba;
} BadRegion;

#define ANALYZE_MAX_REGIONS 1024

typedef struct {
    BadRegion regions[ANALYZE_MAX_REGIONS];
    size_t region_count;
    bool regions_truncated;
    uint64_t bad_sectors;
} AnalyzeReport;

static void record_bad_sector(AnalyzeReport *report, uint64_t lba) {
    report->bad_sectors++;
    if (report->region_count > 0) {
        BadRegion *last = &report->regions[report->region_count - 1];
        if (lba == last->end_lba + 1) {
            last->end_lba = lba;
            return;
        }
    }
    if (report->region_count >= ANALYZE_MAX_REGIONS) {
        report->regions_truncated = true;
        return;
    }
    BadRegion *r = &report->regions[report->region_count++];
    r->start_lba = lba;
    r->end_lba = lba;
}

/* Pinpoints which sectors of a failed chunk are unreadable. */
static int analyze_chunk_sectorwise(int fd,
                                    uint32_t sector_size,
                                    uint64_t chunk_start,
                                    uint64_t chunk_lbas,
                                    unsigned char *probe,
                                    AnalyzeReport *report) {
    for (uint64_t i = 0; i < chunk_lbas; i++) {
        uint64_t lba = chunk_start + i;
        ssize_t n = pread(fd, probe, sector_size, (off_t)(lba * sector_size));
        if (n == (ssize_t)sector_size) {
            continue;
        }
        if (n < 0 && errno == EINTR) {
            i--; /* Retry this sector. */
            continue;
        }
        record_bad_sector(report, lba);
    }
    return 0;
}

static int write_boot_manifest(const char *manifest_path,
                               uint64_t size_bytes,
                               const char *sector_hex) {
    int fd = open(manifest_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        perror(manifest_path);
        return -1;
    }

    char body[256];
    int n = snprintf(body, sizeof(body), "size_bytes=%llu\n%s  %s\n",
                     (unsigned long long)size_bytes, sector_hex, BOOT_BACKUP_FILE);
    if (n <= 0 || (size_t)n >= sizeof(body)) {
        close(fd);
        return -1;
    }

    int rc = (write_exact_at(fd, 0, (const unsigned char *)body, (size_t)n, NULL) == 0 &&
              fsync(fd) == 0) ? 0 : -1;
    if (rc != 0) {
        perror("write boot manifest");
    }
    close(fd);
    return rc;
}

/* Zeroes the MBR boot-code area (bytes 0..439 of sector 0) after a verified backup.
 * The partition table bytes (446..511) and the GPT header are never touched. */
static int run_boot_clean(int fd, const char *device, uint64_t size_bytes,
                          uint32_t sector_size, const char *backup_dir) {
    (void)size_bytes;
    if (sector_size < 512) {
        fprintf(stderr, "Sector size %u is too small to contain a boot-code area\n", sector_size);
        return 1;
    }

    if (mkdir(backup_dir, 0700) < 0 && errno != EEXIST) {
        perror(backup_dir);
        return 1;
    }
    char backup_path[512], manifest_path[512];
    snprintf(backup_path, sizeof(backup_path), "%s/%s", backup_dir, BOOT_BACKUP_FILE);
    snprintf(manifest_path, sizeof(manifest_path), "%s/%s", backup_dir, BOOT_MANIFEST_FILE);

    unsigned char *sector = malloc(sector_size);
    unsigned char *verify = malloc(sector_size);
    if (!sector || !verify) {
        fprintf(stderr, "Out of memory cleaning boot code\n");
        free(sector);
        free(verify);
        return 1;
    }

    /* Back up the whole first sector before touching anything. */
    if (pread_exact(fd, sector, sector_size, 0) != 0) {
        fprintf(stderr, "Cannot read sector 0 of %s: %s\n", device, strerror(errno));
        free(sector);
        free(verify);
        return 1;
    }
    char want_hex[SHA256_HEX_LEN + 1];
    if (sha256_buffer(sector, sector_size, want_hex) != 0) {
        fprintf(stderr, "Could not hash the sector 0 backup\n");
        free(sector);
        free(verify);
        return 1;
    }

    int out_fd = open(backup_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out_fd < 0) {
        perror(backup_path);
        free(sector);
        free(verify);
        return 1;
    }
    if (write_exact_at(out_fd, 0, sector, sector_size, NULL) != 0 || fsync(out_fd) != 0) {
        perror("write boot backup");
        close(out_fd);
        free(sector);
        free(verify);
        return 1;
    }
    close(out_fd);

    /* Re-read the backup from disk and verify its digest before wiping. */
    if (read_exact_file(backup_path, verify, sector_size, NULL) != 0) {
        free(sector);
        free(verify);
        return 1;
    }
    char got_hex[SHA256_HEX_LEN + 1];
    if (sha256_buffer(verify, sector_size, got_hex) != 0 ||
        !hex_equal_const_time(got_hex, want_hex)) {
        fprintf(stderr, "Boot backup verification failed; refusing to clean %s\n", device);
        free(sector);
        free(verify);
        return 1;
    }

    if (write_boot_manifest(manifest_path, size_bytes, want_hex) != 0) {
        fprintf(stderr, "Could not write %s\n", manifest_path);
        free(sector);
        free(verify);
        return 1;
    }

    memset(sector, 0, BOOT_CODE_BYTES);
    if (write_exact_at(fd, 0, sector, BOOT_CODE_BYTES, NULL) != 0 || fsync(fd) != 0) {
        fprintf(stderr, "Boot-code write failed on %s; the backup remains in %s\n",
                device, backup_dir);
        free(sector);
        free(verify);
        return 1;
    }

    free(sector);
    free(verify);
    printf("Drift by AArpotech 1: BOOT-CLEAN OK: zeroed %u bytes of boot code in sector 0 of %s; "
           "backup saved in %s\n", (unsigned int)BOOT_CODE_BYTES, device, backup_dir);
    return 0;
}

static int run_analyze(const char *device) {
    int fd = open(device, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "Cannot open %s for analysis: %s\n", device, strerror(errno));
        return 1;
    }

    uint64_t size_bytes = 0;
    int sector_size = 0;
    if (ioctl(fd, BLKGETSIZE64, &size_bytes) < 0 ||
        ioctl(fd, BLKSSZGET, &sector_size) < 0 || sector_size <= 0) {
        fprintf(stderr, "Invalid block device size or sector size on %s\n", device);
        close(fd);
        return 1;
    }
    if (size_bytes == 0) {
        fprintf(stderr, "%s reports zero size\n", device);
        close(fd);
        return 1;
    }

    uint64_t total_lbas = size_bytes / (uint32_t)sector_size;
    size_t chunk_bytes = 1024 * 1024;
    if ((size_t)sector_size > chunk_bytes) {
        chunk_bytes = (size_t)sector_size;
    }
    unsigned char *buf = malloc(chunk_bytes);
    unsigned char *probe = malloc((size_t)sector_size);
    if (!buf || !probe) {
        fprintf(stderr, "Out of memory analyzing %s\n", device);
        free(buf);
        free(probe);
        close(fd);
        return 1;
    }

    AnalyzeReport report;
    memset(&report, 0, sizeof(report));
    uint64_t scanned = 0;
    for (uint64_t lba = 0; lba < total_lbas;) {
        uint64_t chunk_lbas = chunk_bytes / (uint32_t)sector_size;
        if (lba + chunk_lbas > total_lbas) {
            chunk_lbas = total_lbas - lba;
        }
        size_t chunk_len = (size_t)(chunk_lbas * (uint32_t)sector_size);

        bool ok = true;
        size_t done = 0;
        while (ok && done < chunk_len) {
            ssize_t n = pread(fd, buf + done, chunk_len - done,
                              (off_t)((lba * sector_size) + (off_t)done));
            if (n > 0) {
                done += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            ok = false;
        }

        if (!ok) {
            analyze_chunk_sectorwise(fd, (uint32_t)sector_size, lba, chunk_lbas, probe, &report);
        }
        lba += chunk_lbas;
        scanned += chunk_len;
        progress_bar("Analyzing", scanned, size_bytes);
    }
    progress_end();

    char total_size[32], healthy_size[32], suspect_size[32];
    format_size(size_bytes, total_size, sizeof(total_size));
    uint64_t bad_bytes = report.bad_sectors * (uint32_t)sector_size;
    format_size(size_bytes - bad_bytes, healthy_size, sizeof(healthy_size));
    format_size(bad_bytes, suspect_size, sizeof(suspect_size));

    printf("Drift by AArpotech 1: ANALYZE %s\n", device);
    printf("size: %s (%llu bytes)\n", total_size, (unsigned long long)size_bytes);
    printf("sector size: %d bytes\n", sector_size);
    printf("sectors scanned: %llu of %llu\n", (unsigned long long)total_lbas,
           (unsigned long long)total_lbas);
    printf("unreadable regions: %llu sector(s) in %zu region(s)%s\n",
           (unsigned long long)report.bad_sectors, report.region_count,
           report.regions_truncated ? " (range list truncated)" : "");
    for (size_t i = 0; i < report.region_count; i++) {
        const BadRegion *r = &report.regions[i];
        printf("  lba %llu..%llu (offset %llu..%llu): %llu sector(s)\n",
               (unsigned long long)r->start_lba, (unsigned long long)r->end_lba,
               (unsigned long long)(r->start_lba * (uint32_t)sector_size),
               (unsigned long long)((r->end_lba + 1) * (uint32_t)sector_size - 1),
               (unsigned long long)(r->end_lba - r->start_lba + 1));
    }
    printf("healthy: %s (%.1f%%)\n", healthy_size,
           size_bytes ? 100.0 * (double)(size_bytes - bad_bytes) / (double)size_bytes : 0.0);
    printf("suspect: %s (%.1f%%)\n", suspect_size,
           size_bytes ? 100.0 * (double)bad_bytes / (double)size_bytes : 0.0);
    if (report.bad_sectors == 0) {
        printf("verdict: every sector was readable\n");
    } else {
        printf("verdict: %llu sector(s) could not be read; data in those ranges may be corrupt\n",
               (unsigned long long)report.bad_sectors);
    }

    free(buf);
    free(probe);
    close(fd);
    return report.bad_sectors == 0 ? 0 : 1;
}

static int run_inspect(const char *device) {
    int fd = open(device, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "Cannot open %s for inspection: %s\n", device, strerror(errno));
        return 1;
    }

    uint64_t size_bytes = 0;
    int sector_size = 0;
    if (ioctl(fd, BLKGETSIZE64, &size_bytes) < 0 || ioctl(fd, BLKSSZGET, &sector_size) < 0 ||
        sector_size <= 0) {
        fprintf(stderr, "Invalid block device size or sector size on %s\n", device);
        close(fd);
        return 1;
    }

    DevicePartition current[PARTMGR_MAX_PARTITIONS];
    size_t current_count = 0;
    char layout_error[256] = {0};
    if (read_gpt_layout(fd, size_bytes, (uint32_t)sector_size, current, PARTMGR_MAX_PARTITIONS,
                        &current_count, layout_error, sizeof(layout_error)) != 0) {
        fprintf(stderr, "Could not inspect %s: %s\n", device, layout_error);
        close(fd);
        return 1;
    }

    char size_text[32];
    format_size(size_bytes, size_text, sizeof(size_text));
    printf("Drift by AArpotech 1: INSPECT %s\n", device);
    printf("size: %s (%llu bytes)\n", size_text, (unsigned long long)size_bytes);
    printf("sector size: %d bytes\n", sector_size);
    printf("partitions: %zu%s\n", current_count,
           current_count == 0 ? " (no GPT partition table found)" : "");
    print_device_layout(current, current_count, (uint32_t)sector_size);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    const char *device = NULL;
    const char *plan_path = NULL;
    const char *backup_dir = "/tmp/partmgr-backup";
    bool commit = false;
    bool restore = false;
    bool inspect = false;
    bool analyze = false;
    bool boot_clean = false;
    bool mkfs = false;
    bool fsck_mode = false;
    bool fsck_repair = false;
    int fsck_partition = 0;
    bool defrag_mode = false;
    bool defrag_run = false;
    int defrag_partition = 0;
    bool app_uninstall = false;
    bool find_files = false;
    bool find_duplicates = false;
    FindOptions find_options;
    memset(&find_options, 0, sizeof(find_options));
    find_options.newer_than_days = -1;
    find_options.older_than_days = -1;
    bool allow_real_disk = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--device") == 0 && i + 1 < argc) {
            device = argv[++i];
        } else if (strcmp(argv[i], "--plan") == 0 && i + 1 < argc) {
            plan_path = argv[++i];
        } else if (strcmp(argv[i], "--backup-dir") == 0 && i + 1 < argc) {
            backup_dir = argv[++i];
        } else if (strcmp(argv[i], "--commit") == 0) {
            commit = true;
        } else if (strcmp(argv[i], "--restore") == 0) {
            restore = true;
        } else if (strcmp(argv[i], "--inspect") == 0) {
            inspect = true;
        } else if (strcmp(argv[i], "--analyze") == 0) {
            analyze = true;
        } else if (strcmp(argv[i], "--boot-clean") == 0) {
            boot_clean = true;
        } else if (strcmp(argv[i], "--mkfs") == 0) {
            mkfs = true;
        } else if (strcmp(argv[i], "--fsck") == 0 && i + 1 < argc) {
            fsck_mode = true;
            fsck_partition = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--fsck-repair") == 0) {
            fsck_repair = true;
        } else if (strcmp(argv[i], "--defrag") == 0 && i + 1 < argc) {
            defrag_mode = true;
            defrag_partition = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--defrag-run") == 0) {
            defrag_run = true;
        } else if (strcmp(argv[i], "--app-uninstall") == 0) {
            app_uninstall = true;
        } else if (strcmp(argv[i], "--find-files") == 0) {
            find_files = true;
        } else if (strcmp(argv[i], "--find-duplicates") == 0) {
            find_duplicates = true;
        } else if (strcmp(argv[i], "--find-root") == 0 && i + 1 < argc) {
            snprintf(find_options.root, sizeof(find_options.root), "%s", argv[++i]);
            find_options.have_root = true;
        } else if (strcmp(argv[i], "--find-partition") == 0 && i + 1 < argc) {
            find_options.partition_number = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            snprintf(find_options.pattern, sizeof(find_options.pattern), "%s", argv[++i]);
            find_options.have_pattern = true;
        } else if (strcmp(argv[i], "--min-size") == 0 && i + 1 < argc) {
            const char *value = argv[++i];
            char *end = NULL;
            find_options.min_size = strtoull(value, &end, 10);
            if (!end || end == value ||
                (*end != '\0' && end[1] != '\0') ||
                (*end != '\0' && *end != 'K' && *end != 'k' && *end != 'M' && *end != 'm' &&
                 *end != 'G' && *end != 'g')) {
                fprintf(stderr, "Invalid size in --min-size: %s\n", value);
                return 2;
            }
            if (*end == 'K' || *end == 'k') {
                find_options.min_size *= 1024ULL;
            } else if (*end == 'M' || *end == 'm') {
                find_options.min_size *= 1024ULL * 1024;
            } else if (*end == 'G' || *end == 'g') {
                find_options.min_size *= 1024ULL * 1024 * 1024;
            }
            find_options.have_min_size = true;
        } else if (strcmp(argv[i], "--max-size") == 0 && i + 1 < argc) {
            const char *value = argv[++i];
            char *end = NULL;
            find_options.max_size = strtoull(value, &end, 10);
            if (!end || end == value ||
                (*end != '\0' && end[1] != '\0') ||
                (*end != '\0' && *end != 'K' && *end != 'k' && *end != 'M' && *end != 'm' &&
                 *end != 'G' && *end != 'g')) {
                fprintf(stderr, "Invalid size in --max-size: %s\n", value);
                return 2;
            }
            if (*end == 'K' || *end == 'k') {
                find_options.max_size *= 1024ULL;
            } else if (*end == 'M' || *end == 'm') {
                find_options.max_size *= 1024ULL * 1024;
            } else if (*end == 'G' || *end == 'g') {
                find_options.max_size *= 1024ULL * 1024 * 1024;
            }
            find_options.have_max_size = true;
        } else if (strcmp(argv[i], "--newer-than-days") == 0 && i + 1 < argc) {
            find_options.newer_than_days = atol(argv[++i]);
        } else if (strcmp(argv[i], "--older-than-days") == 0 && i + 1 < argc) {
            find_options.older_than_days = atol(argv[++i]);
        } else if (strcmp(argv[i], "--allow-real-disk") == 0) {
            allow_real_disk = true;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (!device || (commit && restore) || (!restore && !plan_path && !inspect && !boot_clean)) {
        fprintf(stderr,
                "Drift by AArpotech 1\n"
                "Usage:\n"
                "  %s --device /dev/loopN --plan plan.json [--backup-dir DIR] [--commit] [--mkfs] [--allow-real-disk]\n"
                "  %s --device /dev/loopN --plan plan.json --fsck NUM [--fsck-repair] --commit [--allow-real-disk]\n"
                "  %s --device /dev/loopN --plan plan.json --defrag NUM [--defrag-run] [--commit]\n"
                "  %s --device /dev/loopN --backup-dir DIR --restore [--allow-real-disk]\n"
                "  %s --device /dev/loopN --boot-clean --backup-dir DIR --commit [--allow-real-disk]\n"
                "  %s --device /dev/loopN --inspect\n"
                "  %s --device /dev/loopN --analyze\n"
                "  %s --app-uninstall --commit\n"
                "  %s --find-files (--find-root DIR | --plan plan.json --find-partition NUM) [--name PATTERN] [--min-size B] [--max-size B] [--newer-than-days N] [--older-than-days N]\n"
                "  %s --find-duplicates (--find-root DIR | --plan plan.json --find-partition NUM)\n",
                argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0],
                argv[0], argv[0], argv[0]);
        return 2;
    }

    if (app_uninstall) {
        if (device || plan_path || restore || inspect || analyze || boot_clean || mkfs ||
            fsck_mode || defrag_mode) {
            fprintf(stderr, "--app-uninstall takes no --device and cannot be combined with other modes\n");
            return 2;
        }
        if (!commit) {
            fprintf(stderr, "Refusing app-uninstall in dry-run: removing applications requires --commit\n");
            return 1;
        }
        return run_app_uninstall();
    }

    if (find_files || find_duplicates) {
        if (find_files && find_duplicates) {
            fprintf(stderr, "Choose either --find-files or --find-duplicates, not both\n");
            return 2;
        }
        if (restore || inspect || analyze || boot_clean || mkfs || fsck_mode || defrag_mode ||
            app_uninstall || commit) {
            fprintf(stderr, "--find-files and --find-duplicates are read-only and cannot be combined with other modes\n");
            return 2;
        }
        if (find_duplicates && find_options.have_pattern) {
            fprintf(stderr, "--name does not apply to --find-duplicates\n");
            return 2;
        }
        if (find_options.have_root && find_options.partition_number != 0) {
            fprintf(stderr, "Choose either --find-root or --find-partition, not both\n");
            return 2;
        }
        if (!find_options.have_root && find_options.partition_number == 0) {
            fprintf(stderr, "--find-files and --find-duplicates need a search root: pass "
                            "--find-root DIR, or --plan with --find-partition NUM\n");
            return 2;
        }
        if (find_files && !find_options.have_pattern) {
            fprintf(stderr, "--find-files needs a name filter: pass --name PATTERN "
                            "(use --name '*' to match everything)\n");
            return 2;
        }
        if (find_options.have_root) {
            if (find_files) {
                return run_find_files(&find_options, NULL);
            }
            return run_find_duplicates(&find_options, NULL);
        }
        if (find_options.partition_number < 1) {
            fprintf(stderr, "--find-partition needs a partition number of at least 1\n");
            return 2;
        }
        if (!plan_path || !device) {
            fprintf(stderr, "--find-partition requires --plan and --device\n");
            return 2;
        }
    }

    if (boot_clean && (restore || inspect || analyze || mkfs || fsck_mode || plan_path)) {
        fprintf(stderr, "--boot-clean cannot be combined with --restore, --inspect, --analyze, --mkfs, --fsck, or --plan\n");
        return 2;
    }

    if (boot_clean && !commit) {
        fprintf(stderr,
                "Refusing boot-clean in dry-run: wiping the boot code requires --commit\n");
        return 1;
    }

    if (fsck_mode) {
        if (fsck_partition < 1) {
            fprintf(stderr, "--fsck needs a partition number of at least 1\n");
            return 2;
        }
        if (!commit) {
            fprintf(stderr, "Refusing fsck in dry-run: checking and repairing require --commit\n");
            return 1;
        }
        if (fsck_repair && (restore || inspect || analyze || boot_clean || mkfs || defrag_mode)) {
            fprintf(stderr, "--fsck-repair cannot be combined with --restore, --inspect, --analyze, --boot-clean, --mkfs, or --defrag\n");
            return 2;
        }
        if (restore || inspect || analyze || boot_clean || mkfs || defrag_mode) {
            fprintf(stderr, "--fsck cannot be combined with --restore, --inspect, --analyze, --boot-clean, --mkfs, or --defrag\n");
            return 2;
        }
    }

    if (defrag_mode) {
        if (defrag_partition < 1) {
            fprintf(stderr, "--defrag needs a partition number of at least 1\n");
            return 2;
        }
        if (defrag_run && !commit) {
            fprintf(stderr, "Refusing to move data in dry-run: defragmenting requires --defrag-run together with --commit\n");
            return 1;
        }
        if (restore || inspect || analyze || boot_clean || mkfs || fsck_mode) {
            fprintf(stderr, "--defrag cannot be combined with --restore, --inspect, --analyze, --boot-clean, --mkfs, or --fsck\n");
            return 2;
        }
    }

    if (mkfs && (!commit || restore || !plan_path)) {
        fprintf(stderr, "--mkfs creates filesystems only after a successful commit: "
                        "pass it together with --plan and --commit\n");
        return 2;
    }

    if (!is_loop_device(device) && !allow_real_disk) {
        fprintf(stderr, "Refusing non-loop device %s without --allow-real-disk\n", device);
        return 1;
    }

    if (inspect) {
        if (commit || restore || analyze || mkfs || plan_path) {
            fprintf(stderr, "--inspect cannot be combined with --commit, --restore, --analyze, --mkfs, or --plan\n");
            return 2;
        }
        return run_inspect(device);
    }

    if (analyze) {
        if (commit || restore || mkfs || plan_path) {
            fprintf(stderr, "--analyze cannot be combined with --commit, --restore, --mkfs, or --plan\n");
            return 2;
        }
        return run_analyze(device);
    }

    /* e4defrag requires a mounted filesystem, so the in-use guard (which refuses
     * mounted devices) does not apply to the defrag phase. */
    if ((commit || restore) && !defrag_mode) {
        char usage_reason[256];
        int usage_rc = usage_check(device, usage_reason, sizeof(usage_reason));
        if (usage_rc != 0) {
            if (usage_rc == 1) {
                fprintf(stderr, "Refusing to write %s: %s\n", device, usage_reason);
            } else {
                fprintf(stderr,
                        "Refusing to write %s: cannot verify the device is unused (%s)\n",
                        device, usage_reason[0] ? usage_reason : "unknown error");
            }
            return 1;
        }
    }

    PartitionPlan plan;
    char plan_error[256] = {0};
    if (!restore && !boot_clean && plan_load_json(plan_path, &plan, plan_error, sizeof(plan_error)) != 0) {
        fprintf(stderr, "%s\n", plan_error[0] ? plan_error : "Could not read transaction plan");
        return 1;
    }

    int fd = open(device, O_RDWR | O_EXCL);
    if (fd < 0) {
        fprintf(stderr, "Exclusive open failed on %s: %s\n", device, strerror(errno));
        return 1;
    }

    uint64_t size_bytes = 0;
    int sector_size = 0;
    if (ioctl(fd, BLKGETSIZE64, &size_bytes) < 0 ||
        ioctl(fd, BLKSSZGET, &sector_size) < 0 ||
        size_bytes < (uint64_t)(2 * REGION_BYTES) || sector_size <= 0) {
        fprintf(stderr, "Invalid block device size or sector size on %s\n", device);
        close(fd);
        return 1;
    }

    if (restore) {
        if (run_restore(fd, device, size_bytes, backup_dir) != 0) {
            close(fd);
            return 1;
        }
        return 0;
    }

    if (boot_clean) {
        int rc = run_boot_clean(fd, device, size_bytes, (uint32_t)sector_size, backup_dir);
        close(fd);
        return rc;
    }

    if (plan_validate(&plan, device, size_bytes, (uint32_t)sector_size,
                      plan_error, sizeof(plan_error)) != 0) {
        fprintf(stderr, "Refusing plan: %s\n", plan_error);
        close(fd);
        return 1;
    }

    if (fsck_mode) {
        int rc = run_fsck_phase(&plan, (uint32_t)fsck_partition, fsck_repair);
        close(fd);
        return rc;
    }

    if (defrag_mode) {
        int rc = run_defrag_phase(&plan, (uint32_t)defrag_partition, defrag_run);
        close(fd);
        return rc;
    }

    if (find_files) {
        int rc = run_find_files(&find_options, &plan);
        close(fd);
        return rc;
    }

    if (find_duplicates) {
        int rc = run_find_duplicates(&find_options, &plan);
        close(fd);
        return rc;
    }
    char *sfdisk_script = plan_to_sfdisk_script(&plan, plan_error, sizeof(plan_error));
    if (!sfdisk_script) {
        fprintf(stderr, "Could not prepare plan: %s\n", plan_error);
        close(fd);
        return 1;
    }

    if (!commit) {
        DevicePartition current[PARTMGR_MAX_PARTITIONS];
        size_t current_count = 0;
        char layout_error[256] = {0};
        if (read_gpt_layout(fd, size_bytes, (uint32_t)sector_size, current, PARTMGR_MAX_PARTITIONS,
                            &current_count, layout_error, sizeof(layout_error)) != 0) {
            fprintf(stderr, "Could not read the current layout of %s: %s\n", device, layout_error);
            free(sfdisk_script);
            close(fd);
            return 1;
        }

        PlanPartition sorted_parts[PARTMGR_MAX_PARTITIONS];
        memcpy(sorted_parts, plan.partitions, plan.partition_count * sizeof(PlanPartition));
        qsort(sorted_parts, plan.partition_count, sizeof(PlanPartition), compare_plan_numbers);

        printf("Drift by AArpotech 1: DRY-RUN OK: %s; %zu staged operations validated; no writes performed.\n",
               device, plan.operation_count);
        printf("Current layout of %s:\n", device);
        print_device_layout(current, current_count, (uint32_t)sector_size);
        printf("Staged result (%zu partition(s)):\n", plan.partition_count);
        for (size_t i = 0; i < plan.partition_count; i++) {
            print_partition_range(sorted_parts[i].number, sorted_parts[i].start_lba,
                                  sorted_parts[i].end_lba, sorted_parts[i].label,
                                  (uint32_t)sector_size);
        }
        print_changes(current, current_count, sorted_parts, plan.partition_count);
        if (mkfs) {
            printf("Would format after commit (only with --commit --mkfs):\n");
            bool any_fs = false;
            for (size_t i = 0; i < plan.partition_count; i++) {
                const PlanPartition *p = &sorted_parts[i];
                if (!p->fs_type[0]) {
                    continue;
                }
                char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
                plan_partition_device(&plan, p->number, part_device, sizeof(part_device));
                if (p->label[0]) {
                    printf("  mkfs.%s -L %s %s\n", p->fs_type, p->label, part_device);
                } else {
                    printf("  mkfs.%s %s\n", p->fs_type, part_device);
                }
                any_fs = true;
            }
            if (!any_fs) {
                printf("  (no partitions in the plan declare a filesystem type)\n");
            }
        }
        fputs(sfdisk_script, stdout);
        free(sfdisk_script);
        close(fd);
        return 0;
    }

    if (mkdir(backup_dir, 0700) < 0 && errno != EEXIST) {
        perror(backup_dir);
        free(sfdisk_script);
        close(fd);
        return 1;
    }

    char head_path[512], tail_path[512], manifest_path[512];
    snprintf(head_path, sizeof(head_path), "%s/%s", backup_dir, HEAD_FILE);
    snprintf(tail_path, sizeof(tail_path), "%s/%s", backup_dir, TAIL_FILE);
    snprintf(manifest_path, sizeof(manifest_path), "%s/%s", backup_dir, MANIFEST_FILE);

    char head_hex[SHA256_HEX_LEN + 1], tail_hex[SHA256_HEX_LEN + 1];
    if (backup_region(fd, 0, REGION_BYTES, head_path, "Backing up head region", head_hex) != 0 ||
        backup_region(fd, (off_t)(size_bytes - REGION_BYTES), REGION_BYTES, tail_path,
                      "Backing up tail region", tail_hex) != 0 ||
        write_manifest(manifest_path, size_bytes, head_hex, tail_hex) != 0) {
        free(sfdisk_script);
        close(fd);
        return 1;
    }

    /* Release O_EXCL fd after the verified backup, so sfdisk can open the device. */
    close(fd);

    char script_path[64];
    if (write_temporary_script(sfdisk_script, script_path) != 0) {
        fprintf(stderr, "Verified backups remain in %s\n", backup_dir);
        free(sfdisk_script);
        return 1;
    }
    free(sfdisk_script);

    int sfdisk_rc = run_sfdisk(device, script_path);
    unlink(script_path);
    if (sfdisk_rc != 0) {
        fprintf(stderr, "sfdisk failed; verified backups remain in %s\n", backup_dir);
        return 1;
    }

    reload_partitions(device);
    printf("Drift by AArpotech 1: COMMIT OK: %s updated; verified backups saved in %s\n",
           device, backup_dir);

    int mkfs_rc = 0;
    if (mkfs) {
        mkfs_rc = run_mkfs_phase(&plan);
        if (mkfs_rc != 0) {
            fprintf(stderr, "Drift by AArpotech 1: filesystem provisioning failed for %s; "
                            "the partition table was written successfully\n",
                    device);
        }
    }
    return mkfs_rc;
}

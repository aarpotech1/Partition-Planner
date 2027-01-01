#define _GNU_SOURCE
#include "apps.h"
#include "find.h"
#include "plan.h"
#include "progress.h"
#include "usage.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/fs.h>
#include <mntent.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define REGION_BYTES (1024 * 1024)
#define SHA256_HEX_LEN 64
#define HEAD_FILE "gpt-head-1m.bin"
#define TAIL_FILE "gpt-tail-1m.bin"
#define MANIFEST_FILE "gpt-backup.sha256"
#define BOOT_CODE_BYTES 440
#define BOOT_BACKUP_FILE "mbr-boot-sector.bin"
#define BOOT_MANIFEST_FILE "boot-clean.sha256"

static int pread_exact(int fd, unsigned char *buf, size_t len, off_t offset);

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

/* Backup encryption: AES-256-GCM with a run-time passphrase or 32-byte key file.
 * File layout: 8-byte magic, 16-byte PBKDF2 salt, 12-byte nonce, ciphertext, 16-byte tag.
 * The salt and nonce are authenticated as associated data. Keys never touch disk. */

#define ENC_MAGIC "PRTENC01"
#define ENC_HEADER_BYTES 36
#define ENC_TAG_BYTES 16
#define PBKDF2_ITERATIONS 200000

typedef struct {
    bool use_key_file;
    unsigned char key[32];
    char passphrase[512];
} BackupKey;

static int read_whole_file(const char *path, unsigned char **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        perror(path);
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 256 * 1024 * 1024) {
        fprintf(stderr, "%s: cannot determine a sane file size\n", path);
        close(fd);
        return -1;
    }
    unsigned char *buf = malloc((size_t)st.st_size);
    if (!buf) {
        fprintf(stderr, "Out of memory reading %s\n", path);
        close(fd);
        return -1;
    }
    if (pread_exact(fd, buf, (size_t)st.st_size, 0) != 0) {
        fprintf(stderr, "Short read on %s\n", path);
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    *out = buf;
    *out_len = (size_t)st.st_size;
    return 0;
}

static int load_backup_key(BackupKey *key, const char *key_file) {
    memset(key, 0, sizeof(*key));
    if (key_file) {
        key->use_key_file = true;
        if (read_exact_file(key_file, key->key, 32, NULL) != 0) {
            fprintf(stderr, "Key file must be exactly 32 bytes\n");
            return -1;
        }
        return 0;
    }

    fprintf(stderr, "Backup passphrase (no echo): ");
    fflush(stderr);
    struct termios old_term, no_echo;
    bool tty = isatty(fileno(stdin));
    if (tty) {
        tcgetattr(fileno(stdin), &old_term);
        no_echo = old_term;
        no_echo.c_lflag &= ~(ECHO);
        tcsetattr(fileno(stdin), TCSANOW, &no_echo);
    }
    if (!fgets(key->passphrase, sizeof(key->passphrase), stdin)) {
        if (tty) {
            tcsetattr(fileno(stdin), TCSANOW, &old_term);
        }
        fprintf(stderr, "\nNo passphrase supplied\n");
        return -1;
    }
    if (tty) {
        tcsetattr(fileno(stdin), TCSANOW, &old_term);
        fprintf(stderr, "\n");
    }
    size_t len = strlen(key->passphrase);
    while (len > 0 && (key->passphrase[len - 1] == '\n' || key->passphrase[len - 1] == '\r')) {
        key->passphrase[--len] = '\0';
    }
    if (len == 0) {
        fprintf(stderr, "Empty passphrase refused\n");
        return -1;
    }
    return 0;
}

static int derive_enc_key(const BackupKey *key, const unsigned char *salt,
                          unsigned char enc_key[32]) {
    if (key->use_key_file) {
        memcpy(enc_key, key->key, 32);
        return 0;
    }
    if (PKCS5_PBKDF2_HMAC(key->passphrase, strlen(key->passphrase), salt, 16,
                          PBKDF2_ITERATIONS, EVP_sha256(), 32, enc_key) != 1) {
        return -1;
    }
    return 0;
}

static int encrypt_file_gcm(const unsigned char *plaintext, size_t len,
                            const BackupKey *key, const char *out_path,
                            char out_hex[SHA256_HEX_LEN + 1]) {
    unsigned char header[ENC_HEADER_BYTES];
    memcpy(header, ENC_MAGIC, 8);
    if (RAND_bytes(header + 8, 16) != 1 || RAND_bytes(header + 24, 12) != 1) {
        fprintf(stderr, "Could not generate random encryption material\n");
        return -1;
    }

    unsigned char enc_key[32];
    if (derive_enc_key(key, header + 8, enc_key) != 0) {
        fprintf(stderr, "Key derivation failed\n");
        return -1;
    }

    int ok = 0;
    int len_i = 0;
    long ct_len = 0;
    unsigned char *ciphertext = malloc(len);
    unsigned char tag[ENC_TAG_BYTES];
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ciphertext && ctx &&
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, enc_key, header + 24) == 1 &&
        EVP_EncryptUpdate(ctx, NULL, &len_i, header, ENC_HEADER_BYTES) == 1 &&
        EVP_EncryptUpdate(ctx, ciphertext, &len_i, plaintext, (int)len) == 1) {
        ct_len = len_i;
        len_i = 0;
        if (EVP_EncryptFinal_ex(ctx, ciphertext + ct_len, &len_i) == 1 &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, ENC_TAG_BYTES, tag) == 1) {
            ok = 1;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(enc_key, sizeof(enc_key));
    if (!ok) {
        fprintf(stderr, "AES-256-GCM encryption failed for %s\n", out_path);
        free(ciphertext);
        return -1;
    }

    size_t total = ENC_HEADER_BYTES + (size_t)ct_len + ENC_TAG_BYTES;
    unsigned char *blob = malloc(total);
    if (!blob) {
        free(ciphertext);
        return -1;
    }
    memcpy(blob, header, ENC_HEADER_BYTES);
    memcpy(blob + ENC_HEADER_BYTES, ciphertext, (size_t)ct_len);
    memcpy(blob + ENC_HEADER_BYTES + (size_t)ct_len, tag, ENC_TAG_BYTES);
    free(ciphertext);

    int rc = -1;
    if (sha256_buffer(blob, total, out_hex) == 0) {
        int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) {
            perror(out_path);
        } else if (write_exact_at(fd, 0, blob, total, NULL) == 0 && fsync(fd) == 0) {
            rc = 0;
        } else {
            perror("write encrypted backup");
        }
        if (fd >= 0) {
            close(fd);
        }
    }
    OPENSSL_cleanse(blob, total);
    free(blob);
    return rc;
}

static int decrypt_file_gcm(const char *in_path, const BackupKey *key,
                            unsigned char **out_plaintext, size_t *out_len) {
    unsigned char *blob = NULL;
    size_t blob_len = 0;
    if (read_whole_file(in_path, &blob, &blob_len) != 0) {
        return -1;
    }
    if (blob_len < ENC_HEADER_BYTES + ENC_TAG_BYTES ||
        memcmp(blob, ENC_MAGIC, 8) != 0) {
        fprintf(stderr, "%s is not an encrypted Drift backup\n", in_path);
        free(blob);
        return -1;
    }

    unsigned char enc_key[32];
    if (derive_enc_key(key, blob + 8, enc_key) != 0) {
        fprintf(stderr, "Key derivation failed for %s\n", in_path);
        free(blob);
        return -1;
    }

    size_t ct_len = blob_len - ENC_HEADER_BYTES - ENC_TAG_BYTES;
    unsigned char *plaintext = malloc(ct_len ? ct_len : 1);
    int ok = 0;
    int len_i = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (plaintext && ctx &&
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, enc_key, blob + 24) == 1 &&
        EVP_DecryptUpdate(ctx, NULL, &len_i, blob, ENC_HEADER_BYTES) == 1 &&
        EVP_DecryptUpdate(ctx, plaintext, &len_i, blob + ENC_HEADER_BYTES, (int)ct_len) == 1) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, ENC_TAG_BYTES,
                                 blob + ENC_HEADER_BYTES + ct_len) == 1 &&
             EVP_DecryptFinal_ex(ctx, plaintext + len_i, &len_i) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(enc_key, sizeof(enc_key));
    if (!ok) {
        fprintf(stderr,
                "Authentication failed for %s: wrong key or corrupted ciphertext\n",
                in_path);
        OPENSSL_cleanse(plaintext, ct_len);
        free(plaintext);
        free(blob);
        return -1;
    }
    free(blob);
    *out_plaintext = plaintext;
    *out_len = ct_len;
    return 0;
}

/* Manifest with one or two named digest entries; the SHA-256 covers the
 * ciphertext when entries carry the .enc suffix. */
static int write_manifest_entries(const char *path, uint64_t size_bytes,
                                  const char *name_a, const char *hex_a,
                                  const char *name_b, const char *hex_b) {
    char body[512];
    int n;
    if (name_b) {
        n = snprintf(body, sizeof(body), "size_bytes=%llu\n%s  %s\n%s  %s\n",
                     (unsigned long long)size_bytes, hex_a, name_a, hex_b, name_b);
    } else {
        n = snprintf(body, sizeof(body), "size_bytes=%llu\n%s  %s\n",
                     (unsigned long long)size_bytes, hex_a, name_a);
    }
    if (n <= 0 || (size_t)n >= sizeof(body)) {
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        perror(path);
        return -1;
    }
    int rc = (write_exact_at(fd, 0, (const unsigned char *)body, (size_t)n, NULL) == 0 &&
              fsync(fd) == 0) ? 0 : -1;
    if (rc != 0) {
        perror("write manifest");
    }
    close(fd);
    return rc;
}

static bool manifest_digest_for(const char *manifest_path, const char *file_name,
                                char out_hex[SHA256_HEX_LEN + 1], uint64_t *out_size) {
    FILE *fp = fopen(manifest_path, "r");
    if (!fp) {
        return false;
    }
    char line[512];
    bool found = false;
    while (!found && fgets(line, sizeof(line), fp)) {
        unsigned long long size = 0;
        char digest[128], name[128];
        if (sscanf(line, "size_bytes=%llu", &size) == 1) {
            if (out_size) {
                *out_size = (uint64_t)size;
            }
        } else if (sscanf(line, "%64s  %127s", digest, name) == 2 &&
                   strlen(digest) == SHA256_HEX_LEN && strcmp(name, file_name) == 0) {
            memcpy(out_hex, digest, SHA256_HEX_LEN + 1);
            found = true;
        }
    }
    fclose(fp);
    return found;
}

/* Encrypts the plaintext backups in a directory; plaintext is removed only
 * after a verified round-trip, and the manifest is rewritten to cover ciphertext. */
static int encrypt_backup_dir(const char *backup_dir, const BackupKey *key) {
    char gpt_manifest[512], boot_manifest[512];
    snprintf(gpt_manifest, sizeof(gpt_manifest), "%s/%s", backup_dir, MANIFEST_FILE);
    snprintf(boot_manifest, sizeof(boot_manifest), "%s/%s", backup_dir, BOOT_MANIFEST_FILE);

    int failures = 0;

    /* The GPT head/tail pair travels together in one manifest. */
    char head_path[512], tail_path[512], head_enc[512], tail_enc[512];
    snprintf(head_path, sizeof(head_path), "%s/%s", backup_dir, HEAD_FILE);
    snprintf(tail_path, sizeof(tail_path), "%s/%s", backup_dir, TAIL_FILE);
    snprintf(head_enc, sizeof(head_enc), "%s/%s.enc", backup_dir, HEAD_FILE);
    snprintf(tail_enc, sizeof(tail_enc), "%s/%s.enc", backup_dir, TAIL_FILE);

    struct stat st;
    bool head_exists = stat(head_path, &st) == 0;
    bool tail_exists = stat(tail_path, &st) == 0;
    bool head_encrypted = stat(head_enc, &st) == 0;
    bool tail_encrypted = stat(tail_enc, &st) == 0;
    if ((head_exists || tail_exists) && !(head_exists && tail_exists)) {
        fprintf(stderr, "ENCRYPT: %s and %s must both be present; skipping the GPT pair\n",
                HEAD_FILE, TAIL_FILE);
        failures++;
    } else if (head_exists) {
        unsigned char *head_buf = NULL, *tail_buf = NULL, *check = NULL;
        size_t head_len = 0, tail_len = 0, check_len = 0;
        char head_hex[SHA256_HEX_LEN + 1], tail_hex[SHA256_HEX_LEN + 1];
        if (read_whole_file(head_path, &head_buf, &head_len) != 0 ||
            read_whole_file(tail_path, &tail_buf, &tail_len) != 0 ||
            head_len != REGION_BYTES || tail_len != REGION_BYTES ||
            encrypt_file_gcm(head_buf, head_len, key, head_enc, head_hex) != 0 ||
            encrypt_file_gcm(tail_buf, tail_len, key, tail_enc, tail_hex) != 0 ||
            decrypt_file_gcm(head_enc, key, &check, &check_len) != 0 ||
            check_len != head_len || memcmp(check, head_buf, head_len) != 0) {
            fprintf(stderr, "ENCRYPT FAILED: the GPT backup pair was not encrypted\n");
            failures++;
        } else {
            OPENSSL_cleanse(check, check_len);
            free(check);
            check = NULL;
            if (decrypt_file_gcm(tail_enc, key, &check, &check_len) != 0 ||
                check_len != tail_len || memcmp(check, tail_buf, tail_len) != 0) {
                fprintf(stderr, "ENCRYPT FAILED: the GPT backup pair was not encrypted\n");
                failures++;
            } else if (write_manifest_entries(gpt_manifest, 0, HEAD_FILE ".enc", head_hex,
                                              TAIL_FILE ".enc", tail_hex) != 0) {
                fprintf(stderr, "ENCRYPT FAILED: could not rewrite %s; plaintext kept\n",
                        gpt_manifest);
                failures++;
            } else {
                unlink(head_path);
                unlink(tail_path);
                printf("Drift by AArpotech 1: ENCRYPT OK: %s and %s encrypted; "
                       "plaintext removed\n", HEAD_FILE, TAIL_FILE);
            }
        }
        OPENSSL_cleanse(head_buf, head_len);
        OPENSSL_cleanse(tail_buf, tail_len);
        if (check) {
            OPENSSL_cleanse(check, check_len);
        }
        free(head_buf);
        free(tail_buf);
        free(check);
    } else if (head_encrypted && tail_encrypted) {
        printf("Drift by AArpotech 1: ENCRYPT: the GPT backup pair is already encrypted\n");
    } else {
        printf("Drift by AArpotech 1: ENCRYPT: no GPT backups in %s\n", backup_dir);
    }

    /* The boot-sector backup lives in its own manifest. */
    char boot_path[512], boot_enc[512];
    snprintf(boot_path, sizeof(boot_path), "%s/%s", backup_dir, BOOT_BACKUP_FILE);
    snprintf(boot_enc, sizeof(boot_enc), "%s/%s.enc", backup_dir, BOOT_BACKUP_FILE);
    bool boot_exists = stat(boot_path, &st) == 0;
    bool boot_encrypted = stat(boot_enc, &st) == 0;
    if (boot_exists) {
        unsigned char *boot_buf = NULL, *check = NULL;
        size_t boot_len = 0, check_len = 0;
        char boot_hex[SHA256_HEX_LEN + 1];
        if (read_whole_file(boot_path, &boot_buf, &boot_len) != 0 ||
            encrypt_file_gcm(boot_buf, boot_len, key, boot_enc, boot_hex) != 0 ||
            decrypt_file_gcm(boot_enc, key, &check, &check_len) != 0 ||
            check_len != boot_len || memcmp(check, boot_buf, boot_len) != 0) {
            fprintf(stderr, "ENCRYPT FAILED: the boot-sector backup was not encrypted\n");
            failures++;
        } else if (write_manifest_entries(boot_manifest, 0, BOOT_BACKUP_FILE ".enc",
                                          boot_hex, NULL, NULL) != 0) {
            fprintf(stderr, "ENCRYPT FAILED: could not rewrite %s; plaintext kept\n",
                    boot_manifest);
            failures++;
        } else {
            unlink(boot_path);
            printf("Drift by AArpotech 1: ENCRYPT OK: %s encrypted; plaintext removed\n",
                   BOOT_BACKUP_FILE);
        }
        OPENSSL_cleanse(boot_buf, boot_len);
        if (check) {
            OPENSSL_cleanse(check, check_len);
        }
        free(boot_buf);
        free(check);
    } else if (boot_encrypted) {
        printf("Drift by AArpotech 1: ENCRYPT: the boot-sector backup is already encrypted\n");
    } else {
        printf("Drift by AArpotech 1: ENCRYPT: no boot-sector backup in %s\n", backup_dir);
    }

    return failures ? 1 : 0;
}

/* Decrypts .enc backups back to plaintext after verifying each ciphertext
 * digest against the manifest and each GCM authentication tag. The GPT
 * head/tail pair is handled as one unit so its shared manifest keeps both
 * entries until both are restored. */
static int decrypt_backup_dir(const char *backup_dir, const BackupKey *key) {
    char gpt_manifest[512], boot_manifest[512];
    snprintf(gpt_manifest, sizeof(gpt_manifest), "%s/%s", backup_dir, MANIFEST_FILE);
    snprintf(boot_manifest, sizeof(boot_manifest), "%s/%s", backup_dir, BOOT_MANIFEST_FILE);

    int failures = 0;

    char head_plain[512], tail_plain[512], head_enc[512], tail_enc[512];
    snprintf(head_plain, sizeof(head_plain), "%s/%s", backup_dir, HEAD_FILE);
    snprintf(tail_plain, sizeof(tail_plain), "%s/%s", backup_dir, TAIL_FILE);
    snprintf(head_enc, sizeof(head_enc), "%s/%s.enc", backup_dir, HEAD_FILE);
    snprintf(tail_enc, sizeof(tail_enc), "%s/%s.enc", backup_dir, TAIL_FILE);

    struct stat st;
    bool head_plain_ok = stat(head_plain, &st) == 0;
    bool tail_plain_ok = stat(tail_plain, &st) == 0;
    bool head_encrypted = stat(head_enc, &st) == 0;
    bool tail_encrypted = stat(tail_enc, &st) == 0;
    if (!head_plain_ok && !tail_plain_ok && head_encrypted && tail_encrypted) {
        char want_head[SHA256_HEX_LEN + 1], want_tail[SHA256_HEX_LEN + 1];
        uint64_t size_bytes = 0;
        unsigned char *head_buf = NULL, *tail_buf = NULL, *plain = NULL;
        size_t head_len = 0, tail_len = 0, plain_len = 0;
        char got_head[SHA256_HEX_LEN + 1], got_tail[SHA256_HEX_LEN + 1];
        char plain_head_hex[SHA256_HEX_LEN + 1], plain_tail_hex[SHA256_HEX_LEN + 1];

        if (!manifest_digest_for(gpt_manifest, HEAD_FILE ".enc", want_head, &size_bytes) ||
            !manifest_digest_for(gpt_manifest, TAIL_FILE ".enc", want_tail, NULL)) {
            fprintf(stderr, "DECRYPT FAILED: %s does not cover the encrypted GPT pair\n",
                    gpt_manifest);
            failures++;
        } else if (read_whole_file(head_enc, &head_buf, &head_len) != 0 ||
                   read_whole_file(tail_enc, &tail_buf, &tail_len) != 0 ||
                   sha256_buffer(head_buf, head_len, got_head) != 0 ||
                   sha256_buffer(tail_buf, tail_len, got_tail) != 0 ||
                   !hex_equal_const_time(got_head, want_head) ||
                   !hex_equal_const_time(got_tail, want_tail)) {
            fprintf(stderr, "DECRYPT FAILED: ciphertext does not match %s\n", gpt_manifest);
            failures++;
        } else if (decrypt_file_gcm(head_enc, key, &plain, &plain_len) != 0 ||
                   plain_len != REGION_BYTES) {
            failures++; /* decrypt_file_gcm already explained the failure. */
        } else {
            OPENSSL_cleanse(head_buf, head_len);
            free(head_buf);
            head_buf = NULL;
            head_len = 0;
            if (sha256_buffer(plain, plain_len, plain_head_hex) != 0) {
                failures++;
            } else {
                unsigned char *head_out = malloc(REGION_BYTES);
                if (!head_out) {
                    failures++;
                } else {
                    memcpy(head_out, plain, REGION_BYTES);
                    OPENSSL_cleanse(plain, plain_len);
                    free(plain);
                    plain = NULL;
                    if (decrypt_file_gcm(tail_enc, key, &plain, &plain_len) != 0 ||
                        plain_len != REGION_BYTES ||
                        sha256_buffer(plain, plain_len, plain_tail_hex) != 0) {
                        failures++;
                    } else if (write_manifest_entries(gpt_manifest, size_bytes, HEAD_FILE,
                                                      plain_head_hex, TAIL_FILE,
                                                      plain_tail_hex) != 0) {
                        fprintf(stderr, "DECRYPT FAILED: could not rewrite %s\n",
                                gpt_manifest);
                        failures++;
                    } else {
                        int head_fd = open(head_plain, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                        int tail_fd = open(tail_plain, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                        if (head_fd < 0 || tail_fd < 0 ||
                            write_exact_at(head_fd, 0, head_out, REGION_BYTES, NULL) != 0 ||
                            fsync(head_fd) != 0 ||
                            write_exact_at(tail_fd, 0, plain, REGION_BYTES, NULL) != 0 ||
                            fsync(tail_fd) != 0) {
                            fprintf(stderr, "DECRYPT FAILED: could not write plaintext backups\n");
                            failures++;
                        } else {
                            close(head_fd);
                            close(tail_fd);
                            unlink(head_enc);
                            unlink(tail_enc);
                            printf("Drift by AArpotech 1: DECRYPT OK: %s and %s restored "
                                   "to plaintext\n", HEAD_FILE, TAIL_FILE);
                        }
                        if (head_fd >= 0) close(head_fd);
                        if (tail_fd >= 0) close(tail_fd);
                    }
                    OPENSSL_cleanse(head_out, REGION_BYTES);
                    free(head_out);
                }
            }
        }
        if (plain) {
            OPENSSL_cleanse(plain, plain_len);
            free(plain);
        }
        if (head_buf) {
            OPENSSL_cleanse(head_buf, head_len);
            free(head_buf);
        }
        if (tail_buf) {
            OPENSSL_cleanse(tail_buf, tail_len);
            free(tail_buf);
        }
    } else if (head_plain_ok && tail_plain_ok) {
        printf("Drift by AArpotech 1: DECRYPT: the GPT backup pair is already plaintext\n");
    } else {
        printf("Drift by AArpotech 1: DECRYPT: no encrypted GPT backups in %s\n", backup_dir);
    }

    /* The boot-sector backup lives in its own manifest. */
    char boot_plain[512], boot_enc[512];
    snprintf(boot_plain, sizeof(boot_plain), "%s/%s", backup_dir, BOOT_BACKUP_FILE);
    snprintf(boot_enc, sizeof(boot_enc), "%s/%s.enc", backup_dir, BOOT_BACKUP_FILE);
    if (stat(boot_plain, &st) != 0 && stat(boot_enc, &st) == 0) {
        char want_hex[SHA256_HEX_LEN + 1];
        uint64_t size_bytes = 0;
        unsigned char *blob = NULL, *plain = NULL;
        size_t blob_len = 0, plain_len = 0;
        char got_hex[SHA256_HEX_LEN + 1], plain_hex[SHA256_HEX_LEN + 1];
        if (!manifest_digest_for(boot_manifest, BOOT_BACKUP_FILE ".enc", want_hex,
                                 &size_bytes)) {
            fprintf(stderr, "DECRYPT FAILED: no manifest entry for %s in %s\n",
                    BOOT_BACKUP_FILE, boot_manifest);
            failures++;
        } else if (read_whole_file(boot_enc, &blob, &blob_len) != 0 ||
                   sha256_buffer(blob, blob_len, got_hex) != 0 ||
                   !hex_equal_const_time(got_hex, want_hex)) {
            fprintf(stderr, "DECRYPT FAILED: ciphertext of %s does not match %s\n",
                    BOOT_BACKUP_FILE, boot_manifest);
            failures++;
        } else if (decrypt_file_gcm(boot_enc, key, &plain, &plain_len) != 0 ||
                   sha256_buffer(plain, plain_len, plain_hex) != 0) {
            failures++; /* decrypt_file_gcm already explained the failure. */
        } else if (write_manifest_entries(boot_manifest, size_bytes, BOOT_BACKUP_FILE,
                                          plain_hex, NULL, NULL) != 0) {
            fprintf(stderr, "DECRYPT FAILED: could not rewrite %s\n", boot_manifest);
            failures++;
        } else {
            int fd = open(boot_plain, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd < 0) {
                perror(boot_plain);
                failures++;
            } else if (write_exact_at(fd, 0, plain, plain_len, NULL) == 0 && fsync(fd) == 0) {
                close(fd);
                unlink(boot_enc);
                printf("Drift by AArpotech 1: DECRYPT OK: %s restored to plaintext\n",
                       BOOT_BACKUP_FILE);
            } else {
                perror("write decrypted backup");
                close(fd);
                failures++;
            }
        }
        OPENSSL_cleanse(plain, plain_len);
        OPENSSL_cleanse(blob, blob_len);
        free(plain);
        free(blob);
    } else if (stat(boot_plain, &st) == 0) {
        printf("Drift by AArpotech 1: DECRYPT: the boot-sector backup is already plaintext\n");
    } else {
        printf("Drift by AArpotech 1: DECRYPT: no encrypted boot-sector backup in %s\n",
               backup_dir);
    }

    return failures ? 1 : 0;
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

/* LUKS support: guided cryptsetup operations on a plan partition. */

static bool valid_mapper_name(const char *name) {
    if (!name || !name[0] || strlen(name) >= 100) {
        return false;
    }
    for (const unsigned char *c = (const unsigned char *)name; *c; c++) {
        if (!isalnum(*c) && *c != '_' && *c != '.' && *c != '-') {
            return false;
        }
    }
    return true;
}

static int partition_has_luks_header(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    unsigned char magic[6];
    bool has = pread_exact(fd, magic, sizeof(magic), 0) == 0 &&
               memcmp(magic, "LUKS\xba\xbe", 6) == 0;
    close(fd);
    return has ? 1 : 0;
}

static const PlanPartition *luks_target(const PartitionPlan *plan, uint32_t number,
                                        char part_device[PARTMGR_DEVICE_PATH_MAX + 32]) {
    for (size_t i = 0; i < plan->partition_count; i++) {
        if (plan->partitions[i].number == number) {
            plan_partition_device(plan, number, part_device, PARTMGR_DEVICE_PATH_MAX + 32);
            return &plan->partitions[i];
        }
    }
    fprintf(stderr, "Drift by AArpotech 1: partition %u is not in the plan\n", number);
    return NULL;
}

static void default_mapper_name(const char *part_device, char *out, size_t out_size) {
    const char *base = strrchr(part_device, '/');
    base = base ? base + 1 : part_device;
    snprintf(out, out_size, "drift-%s", base);
}

static int run_luks_encrypt(const PartitionPlan *plan, uint32_t number,
                            const char *key_file, const char *mapper_name) {
    char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
    if (!luks_target(plan, number, part_device)) {
        return 1;
    }
    if (wait_for_device_node(part_device, 30) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: LUKS FAILED: %s did not appear\n", part_device);
        return 1;
    }
    int has_luks = partition_has_luks_header(part_device);
    if (has_luks < 0) {
        fprintf(stderr, "Drift by AArpotech 1: cannot read %s: %s\n", part_device,
                strerror(errno));
        return 1;
    }
    if (has_luks) {
        fprintf(stderr, "Drift by AArpotech 1: refusing to re-initialize %s: "
                        "it already carries a LUKS header\n",
                part_device);
        return 1;
    }

    char mapper[128];
    if (mapper_name) {
        snprintf(mapper, sizeof(mapper), "%s", mapper_name);
    } else {
        default_mapper_name(part_device, mapper, sizeof(mapper));
    }
    if (!valid_mapper_name(mapper)) {
        fprintf(stderr, "Invalid mapper name: %s\n", mapper);
        return 1;
    }

    printf("Drift by AArpotech 1: LUKS: initializing %s with cryptsetup luksFormat\n",
           part_device);
    fflush(stdout);
    char *argv[8];
    int argc = 0;
    argv[argc++] = (char *)"cryptsetup";
    argv[argc++] = (char *)"luksFormat";
    argv[argc++] = (char *)"-q";
    char key_option[] = "--key-file";
    if (key_file) {
        argv[argc++] = key_option;
        argv[argc++] = (char *)key_file;
    }
    argv[argc++] = part_device;
    argv[argc] = NULL;
    if (run_tool(argv, "Initializing LUKS", NULL) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: LUKS FAILED: cryptsetup could not "
                        "initialize %s\n", part_device);
        return 1;
    }
    printf("Drift by AArpotech 1: LUKS OK: %s initialized with LUKS; "
           "open it with --open-encrypted %u --mapper-name %s\n",
           part_device, number, mapper);
    return 0;
}

static int run_luks_open(const PartitionPlan *plan, uint32_t number,
                         const char *key_file, const char *mapper_name) {
    char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
    if (!luks_target(plan, number, part_device)) {
        return 1;
    }
    if (wait_for_device_node(part_device, 30) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: LUKS FAILED: %s did not appear\n", part_device);
        return 1;
    }

    char mapper[128];
    if (mapper_name) {
        snprintf(mapper, sizeof(mapper), "%s", mapper_name);
    } else {
        default_mapper_name(part_device, mapper, sizeof(mapper));
    }
    if (!valid_mapper_name(mapper)) {
        fprintf(stderr, "Invalid mapper name: %s\n", mapper);
        return 1;
    }
    char mapper_path[256];
    snprintf(mapper_path, sizeof(mapper_path), "/dev/mapper/%s", mapper);
    struct stat st;
    if (stat(mapper_path, &st) == 0) {
        fprintf(stderr, "Drift by AArpotech 1: refusing to open: %s is already mapped\n",
                mapper_path);
        return 1;
    }

    printf("Drift by AArpotech 1: LUKS: opening %s as %s\n", part_device, mapper);
    fflush(stdout);
    char *argv[8];
    int argc = 0;
    argv[argc++] = (char *)"cryptsetup";
    argv[argc++] = (char *)"open";
    char key_option[] = "--key-file";
    if (key_file) {
        argv[argc++] = key_option;
        argv[argc++] = (char *)key_file;
    }
    argv[argc++] = part_device;
    argv[argc++] = mapper;
    argv[argc] = NULL;
    if (run_tool(argv, "Opening encrypted partition", NULL) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: LUKS FAILED: cryptsetup could not open %s\n",
                part_device);
        return 1;
    }
    printf("Drift by AArpotech 1: LUKS OK: %s mapped at %s\n", part_device, mapper_path);
    return 0;
}

static int run_luks_close(const char *mapper_name) {
    if (!valid_mapper_name(mapper_name)) {
        fprintf(stderr, "Invalid mapper name: %s\n", mapper_name);
        return 1;
    }
    char mapper_path[256];
    snprintf(mapper_path, sizeof(mapper_path), "/dev/mapper/%s", mapper_name);
    struct stat st;
    if (stat(mapper_path, &st) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: LUKS FAILED: %s is not mapped\n", mapper_path);
        return 1;
    }
    char *argv[4] = {(char *)"cryptsetup", (char *)"close", (char *)mapper_name, NULL};
    if (run_tool(argv, "Closing encrypted partition", NULL) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: LUKS FAILED: could not close %s\n", mapper_name);
        return 1;
    }
    printf("Drift by AArpotech 1: LUKS OK: unmapped %s\n", mapper_path);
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

static int verify_wipe_backup(const char *path, const char *expected_hex) {
    unsigned char *buf = malloc(REGION_BYTES);
    if (!buf) {
        fprintf(stderr, "Out of memory verifying %s\n", path);
        return -1;
    }
    char got_hex[SHA256_HEX_LEN + 1];
    int rc = read_exact_file(path, buf, REGION_BYTES, NULL);
    if (rc == 0 && (sha256_buffer(buf, REGION_BYTES, got_hex) != 0 ||
                    !hex_equal_const_time(got_hex, expected_hex))) {
        fprintf(stderr, "SHA-256 verification failed for %s\n", path);
        rc = -1;
    }
    free(buf);
    return rc;
}

static int write_wipe_manifest(const char *path, const char *device,
                               uint32_t number, const PlanPartition *partition,
                               uint32_t sector_size, uint64_t partition_bytes,
                               const char *head_name, const char *head_hex,
                               const char *tail_name, const char *tail_hex) {
    char body[2048];
    int n = snprintf(body, sizeof(body),
                     "device=%s\npartition=%u\nstart_lba=%llu\nend_lba=%llu\n"
                     "sector_size=%u\npartition_bytes=%llu\n"
                     "%s  %s\n%s  %s\n",
                     device, number, (unsigned long long)partition->start_lba,
                     (unsigned long long)partition->end_lba, sector_size,
                     (unsigned long long)partition_bytes, head_hex, head_name,
                     tail_hex, tail_name);
    if (n <= 0 || (size_t)n >= sizeof(body)) {
        fprintf(stderr, "Could not prepare partition wipe manifest\n");
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        perror(path);
        return -1;
    }
    int rc = write_exact_at(fd, 0, (const unsigned char *)body, (size_t)n, NULL);
    if (rc == 0 && fsync(fd) != 0) {
        perror("fsync wipe manifest");
        rc = -1;
    }
    close(fd);
    return rc;
}

static int wipe_partition_pass(int fd, const char *device, uint64_t offset,
                               uint64_t size_bytes, bool random_pass,
                               unsigned int pass_number) {
    const size_t chunk_size = 1024 * 1024;
    unsigned char *buffer = malloc(chunk_size);
    if (!buffer) {
        fprintf(stderr, "Out of memory wiping %s\n", device);
        return -1;
    }
    if (!random_pass) {
        memset(buffer, 0, chunk_size);
    }
    uint64_t written = 0;
    char label[128];
    snprintf(label, sizeof(label), "Wiping %s (pass %u)", device, pass_number);

    while (written < size_bytes) {
        size_t chunk = (size_t)((size_bytes - written) < chunk_size
                                    ? (size_bytes - written) : chunk_size);
        if (random_pass && RAND_bytes(buffer, (int)chunk) != 1) {
            fprintf(stderr, "Could not generate random data for pass %u\n", pass_number);
            free(buffer);
            return -1;
        }
        size_t chunk_done = 0;
        while (chunk_done < chunk) {
            ssize_t n = pwrite(fd, buffer + chunk_done, chunk - chunk_done,
                               (off_t)(offset + written + chunk_done));
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                progress_end();
                fprintf(stderr, "Wipe pass %u failed after %llu bytes on %s: %s\n",
                        pass_number, (unsigned long long)written, device, strerror(errno));
                free(buffer);
                return -1;
            }
            chunk_done += (size_t)n;
            written += (uint64_t)n;
            progress_bar(label, written, size_bytes);
        }
    }
    progress_end();
    free(buffer);
    if (fsync(fd) != 0) {
        fprintf(stderr, "Wipe pass %u fsync failed on %s: %s\n",
                pass_number, device, strerror(errno));
        return -1;
    }
    printf("Drift by AArpotech 1: WIPE PASS %u OK: %s overwrite wrote %llu bytes\n",
           pass_number, random_pass ? "random" : "zero",
           (unsigned long long)written);
    return 0;
}

static int run_wipe_partition(int fd, const PartitionPlan *plan, const char *device,
                              uint64_t device_size, uint32_t sector_size,
                              uint32_t number, bool random_pass, const char *backup_dir) {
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

    DevicePartition current[PARTMGR_MAX_PARTITIONS];
    size_t current_count = 0;
    char layout_error[256] = {0};
    if (read_gpt_layout(fd, device_size, sector_size, current, PARTMGR_MAX_PARTITIONS,
                        &current_count, layout_error, sizeof(layout_error)) != 0) {
        fprintf(stderr, "Cannot verify partition %u on %s: %s\n", number, device, layout_error);
        return 1;
    }
    const DevicePartition *on_disk = find_device_partition(current, current_count, number);
    if (!on_disk || on_disk->start_lba != target->start_lba ||
        on_disk->end_lba != target->end_lba) {
        fprintf(stderr, "Refusing to wipe partition %u: its plan range does not match the on-disk partition\n",
                number);
        return 1;
    }

    uint64_t start_offset = target->start_lba * (uint64_t)sector_size;
    uint64_t partition_bytes = (target->end_lba - target->start_lba + 1) * (uint64_t)sector_size;
    if (partition_bytes < REGION_BYTES || start_offset > device_size ||
        partition_bytes > device_size - start_offset ||
        start_offset > (uint64_t)INT64_MAX ||
        partition_bytes > (uint64_t)INT64_MAX - start_offset) {
        fprintf(stderr, "Partition %u has an invalid or too-small byte range for secure wiping\n", number);
        return 1;
    }

    if (mkdir(backup_dir, 0700) < 0 && errno != EEXIST) {
        perror(backup_dir);
        return 1;
    }
    char head_name[128], tail_name[128], manifest_name[128];
    char head_path[640], tail_path[640], manifest_path[640];
    snprintf(head_name, sizeof(head_name), "partition-%u-head-1m.bin", number);
    snprintf(tail_name, sizeof(tail_name), "partition-%u-tail-1m.bin", number);
    snprintf(manifest_name, sizeof(manifest_name), "partition-%u-wipe.sha256", number);
    snprintf(head_path, sizeof(head_path), "%s/%s", backup_dir, head_name);
    snprintf(tail_path, sizeof(tail_path), "%s/%s", backup_dir, tail_name);
    snprintf(manifest_path, sizeof(manifest_path), "%s/%s", backup_dir, manifest_name);

    char head_hex[SHA256_HEX_LEN + 1], tail_hex[SHA256_HEX_LEN + 1];
    if (backup_region(fd, (off_t)start_offset, REGION_BYTES, head_path, NULL, head_hex) != 0 ||
        backup_region(fd, (off_t)(start_offset + partition_bytes - REGION_BYTES),
                      REGION_BYTES, tail_path, NULL, tail_hex) != 0 ||
        verify_wipe_backup(head_path, head_hex) != 0 ||
        verify_wipe_backup(tail_path, tail_hex) != 0 ||
        write_wipe_manifest(manifest_path, device, number, target, sector_size,
                            partition_bytes, head_name, head_hex, tail_name, tail_hex) != 0) {
        fprintf(stderr, "Wipe backups were not fully verified; refusing to wipe partition %u\n", number);
        return 1;
    }

    char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
    plan_partition_device(plan, number, part_device, sizeof(part_device));
    printf("Drift by AArpotech 1: WIPE: verified first/last 1 MiB SHA-256 backups for %s in %s\n",
           part_device, backup_dir);
    if (wipe_partition_pass(fd, part_device, start_offset, partition_bytes, false, 1) != 0) {
        return 1;
    }
    if (random_pass && wipe_partition_pass(fd, part_device, start_offset, partition_bytes,
                                           true, 2) != 0) {
        return 1;
    }
    printf("Drift by AArpotech 1: WIPE OK: partition %u securely overwritten; manifest %s\n",
           number, manifest_path);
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

#define REPORT_MOUNT_PATH_MAX 512
#define REPORT_FS_TYPE_MAX 64

typedef struct ReportFilesystem {
    char type[REPORT_FS_TYPE_MAX];
    char mountpoint[REPORT_MOUNT_PATH_MAX];
    bool have_usage;
    uint64_t size_bytes;
    uint64_t used_bytes;
    uint64_t available_bytes;
    struct ReportFilesystem *next;
} ReportFilesystem;

static int scan_report_device(int fd, uint64_t size_bytes, uint32_t sector_size,
                              AnalyzeReport *report, uint64_t *sectors_scanned) {
    memset(report, 0, sizeof(*report));
    *sectors_scanned = 0;
    if (sector_size < 512 || size_bytes == 0) {
        fprintf(stderr, "Invalid block device size or sector size\n");
        return -1;
    }

    uint64_t total_lbas = size_bytes / sector_size;
    size_t chunk_bytes = 1024 * 1024;
    if ((size_t)sector_size > chunk_bytes) {
        chunk_bytes = sector_size;
    }
    unsigned char *buf = malloc(chunk_bytes);
    unsigned char *probe = malloc(sector_size);
    if (!buf || !probe) {
        fprintf(stderr, "Out of memory scanning device for report\n");
        free(buf);
        free(probe);
        return -1;
    }

    uint64_t scanned = 0;
    for (uint64_t lba = 0; lba < total_lbas;) {
        uint64_t chunk_lbas = chunk_bytes / sector_size;
        if (lba + chunk_lbas > total_lbas) {
            chunk_lbas = total_lbas - lba;
        }
        size_t chunk_len = (size_t)(chunk_lbas * sector_size);
        bool readable = true;
        size_t done = 0;
        while (readable && done < chunk_len) {
            ssize_t n = pread(fd, buf + done, chunk_len - done,
                              (off_t)(lba * sector_size + done));
            if (n > 0) {
                done += (size_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                readable = false;
            }
        }
        if (!readable) {
            analyze_chunk_sectorwise(fd, sector_size, lba, chunk_lbas, probe, report);
        }
        lba += chunk_lbas;
        scanned += chunk_len;
        progress_bar("Analyzing for report", scanned, size_bytes);
    }
    progress_end();
    free(buf);
    free(probe);
    *sectors_scanned = total_lbas;
    return 0;
}

static void report_partition_path(const char *device, uint32_t number,
                                  char *out, size_t out_size) {
    const char *base = strrchr(device, '/');
    base = base ? base + 1 : device;
    char separator = *base && isdigit((unsigned char)base[strlen(base) - 1]) ? 'p' : '\0';
    if (separator) {
        snprintf(out, out_size, "%s%c%u", device, separator, number);
    } else {
        snprintf(out, out_size, "%s%u", device, number);
    }
}

static uint64_t report_blocks_to_bytes(uint64_t blocks, uint64_t block_size) {
    if (block_size != 0 && blocks > UINT64_MAX / block_size) {
        return UINT64_MAX;
    }
    return blocks * block_size;
}

static bool report_filesystem_label(const char *partition_path,
                                    char *label, size_t label_size) {
    char *argv[] = {(char *)"blkid", (char *)"-s", (char *)"LABEL", (char *)"-o",
                    (char *)"value", (char *)partition_path, NULL};
    char *output = NULL;
    int exit_code = -1;
    bool found = run_tool_capture(argv, "Reading filesystem label", &exit_code, &output) == 0 &&
                 output && output[0];
    if (found) {
        size_t length = strlen(output);
        while (length > 0 && (output[length - 1] == '\n' || output[length - 1] == '\r')) {
            output[--length] = '\0';
        }
        if (length == 0 || length >= label_size) {
            found = false;
        } else {
            memcpy(label, output, length + 1);
        }
    }
    free(output);
    return found;
}

static void free_report_filesystems(ReportFilesystem *filesystems[PARTMGR_MAX_PARTITIONS],
                                    size_t count) {
    for (size_t i = 0; i < count; i++) {
        ReportFilesystem *fs = filesystems[i];
        while (fs) {
            ReportFilesystem *next = fs->next;
            free(fs);
            fs = next;
        }
        filesystems[i] = NULL;
    }
}

static int collect_report_filesystems(const char *device,
                                      const DevicePartition *partitions,
                                      size_t partition_count,
                                      ReportFilesystem *filesystems[PARTMGR_MAX_PARTITIONS],
                                      char labels[PARTMGR_MAX_PARTITIONS][256],
                                      bool have_labels[PARTMGR_MAX_PARTITIONS]) {
    dev_t partition_devices[PARTMGR_MAX_PARTITIONS];
    bool have_partition_device[PARTMGR_MAX_PARTITIONS] = {false};
    char partition_paths[PARTMGR_MAX_PARTITIONS][PARTMGR_DEVICE_PATH_MAX + 32];
    for (size_t i = 0; i < partition_count; i++) {
        report_partition_path(device, partitions[i].number, partition_paths[i],
                              sizeof(partition_paths[i]));
        struct stat st;
        if (stat(partition_paths[i], &st) == 0 && S_ISBLK(st.st_mode)) {
            partition_devices[i] = st.st_rdev;
            have_partition_device[i] = true;
        }
    }

    FILE *mounts = setmntent("/proc/mounts", "r");
    if (!mounts) {
        fprintf(stderr, "Cannot read /proc/mounts: %s\n", strerror(errno));
        return -1;
    }
    struct mntent *entry;
    while ((entry = getmntent(mounts)) != NULL) {
        struct stat source_stat;
        if (stat(entry->mnt_fsname, &source_stat) != 0 || !S_ISBLK(source_stat.st_mode)) {
            continue;
        }
        for (size_t i = 0; i < partition_count; i++) {
            if (!have_partition_device[i] || partition_devices[i] != source_stat.st_rdev) {
                continue;
            }
            ReportFilesystem *fs = calloc(1, sizeof(*fs));
            if (!fs) {
                fprintf(stderr, "Out of memory collecting mounted filesystem details\n");
                endmntent(mounts);
                return -1;
            }
            snprintf(fs->type, sizeof(fs->type), "%s", entry->mnt_type);
            snprintf(fs->mountpoint, sizeof(fs->mountpoint), "%s", entry->mnt_dir);
            struct statvfs usage;
            if (statvfs(entry->mnt_dir, &usage) == 0) {
                fs->size_bytes = report_blocks_to_bytes(usage.f_blocks, usage.f_frsize);
                uint64_t free_bytes = report_blocks_to_bytes(usage.f_bfree, usage.f_frsize);
                fs->available_bytes = report_blocks_to_bytes(usage.f_bavail, usage.f_frsize);
                fs->used_bytes = free_bytes <= fs->size_bytes ? fs->size_bytes - free_bytes : 0;
                fs->have_usage = true;
            }
            ReportFilesystem **tail = &filesystems[i];
            while (*tail) {
                tail = &(*tail)->next;
            }
            *tail = fs;
            if (!have_labels[i]) {
                have_labels[i] = report_filesystem_label(partition_paths[i], labels[i], 256);
            }
            break;
        }
    }
    endmntent(mounts);
    return 0;
}

static void report_json_string(FILE *out, const char *value) {
    fputc('"', out);
    for (const unsigned char *c = (const unsigned char *)value; *c; c++) {
        switch (*c) {
            case '"': fputs("\\\"", out); break;
            case '\\': fputs("\\\\", out); break;
            case '\b': fputs("\\b", out); break;
            case '\f': fputs("\\f", out); break;
            case '\n': fputs("\\n", out); break;
            case '\r': fputs("\\r", out); break;
            case '\t': fputs("\\t", out); break;
            default:
                if (*c < 0x20) {
                    fprintf(out, "\\u%04x", *c);
                } else {
                    fputc(*c, out);
                }
        }
    }
    fputc('"', out);
}

static int write_disk_report(FILE *out, const char *device, uint64_t size_bytes,
                             uint32_t sector_size, const DevicePartition *partitions,
                             size_t partition_count,
                             ReportFilesystem *filesystems[PARTMGR_MAX_PARTITIONS],
                             char labels[PARTMGR_MAX_PARTITIONS][256],
                             bool have_labels[PARTMGR_MAX_PARTITIONS],
                             const AnalyzeReport *health, uint64_t sectors_scanned) {
    fputs("{\n  \"report_version\": 1,\n  \"device\": ", out);
    report_json_string(out, device);
    fprintf(out, ",\n  \"size_bytes\": %llu,\n  \"sector_size_bytes\": %u,\n  \"partitions\": [",
            (unsigned long long)size_bytes, sector_size);
    for (size_t i = 0; i < partition_count; i++) {
        const DevicePartition *part = &partitions[i];
        uint64_t partition_bytes = (part->end_lba - part->start_lba + 1) * sector_size;
        fprintf(out, "%s\n    {\"number\": %u, \"start_lba\": %llu, \"end_lba\": %llu, \"size_bytes\": %llu, \"partition_label\": ",
                i ? "," : "", part->number, (unsigned long long)part->start_lba,
                (unsigned long long)part->end_lba, (unsigned long long)partition_bytes);
        if (part->label[0]) report_json_string(out, part->label); else fputs("null", out);
        fputs(", \"filesystems\": [", out);
        ReportFilesystem *fs = filesystems[i];
        bool first_fs = true;
        while (fs) {
            fprintf(out, "%s{\"type\": ", first_fs ? "" : ",");
            report_json_string(out, fs->type);
            fputs(", \"label\": ", out);
            if (have_labels[i]) report_json_string(out, labels[i]); else fputs("null", out);
            fputs(", \"mountpoint\": ", out);
            report_json_string(out, fs->mountpoint);
            if (fs->have_usage) {
                fprintf(out, ", \"size_bytes\": %llu, \"used_bytes\": %llu, \"available_bytes\": %llu}",
                        (unsigned long long)fs->size_bytes,
                        (unsigned long long)fs->used_bytes,
                        (unsigned long long)fs->available_bytes);
            } else {
                fputs(", \"size_bytes\": null, \"used_bytes\": null, \"available_bytes\": null}", out);
            }
            first_fs = false;
            fs = fs->next;
        }
        fputs("]}", out);
    }
    uint64_t suspect_bytes = health->bad_sectors * (uint64_t)sector_size;
    fprintf(out,
            "\n  ],\n  \"health\": {\"sectors_scanned\": %llu, \"unreadable_sectors\": %llu, "
            "\"healthy_bytes\": %llu, \"suspect_bytes\": %llu, "
            "\"unreadable_regions_truncated\": %s, \"unreadable_regions\": [",
            (unsigned long long)sectors_scanned, (unsigned long long)health->bad_sectors,
            (unsigned long long)(size_bytes - suspect_bytes),
            (unsigned long long)suspect_bytes, health->regions_truncated ? "true" : "false");
    for (size_t i = 0; i < health->region_count; i++) {
        const BadRegion *region = &health->regions[i];
        fprintf(out, "%s{\"start_lba\": %llu, \"end_lba\": %llu, "
                     "\"start_byte\": %llu, \"end_byte\": %llu}",
                i ? "," : "", (unsigned long long)region->start_lba,
                (unsigned long long)region->end_lba,
                (unsigned long long)(region->start_lba * sector_size),
                (unsigned long long)((region->end_lba + 1) * sector_size - 1));
    }
    fputs("]}\n}\n", out);
    return ferror(out) ? -1 : 0;
}

static bool report_output_is_on_device(const char *report_path, const char *device,
                                       size_t partition_count,
                                       ReportFilesystem *filesystems[PARTMGR_MAX_PARTITIONS]) {
    struct stat target_stat;
    bool have_target_stat = stat(device, &target_stat) == 0 && S_ISBLK(target_stat.st_mode);
    struct stat output_stat;
    bool output_exists = stat(report_path, &output_stat) == 0;
    if (output_exists && S_ISBLK(output_stat.st_mode)) {
        return true;
    }
    if (have_target_stat && output_exists && output_stat.st_dev == target_stat.st_rdev) {
        return true;
    }
    dev_t output_fs = 0;
    if (output_exists) {
        output_fs = output_stat.st_dev;
    } else {
        char parent[PATH_MAX];
        if (strlen(report_path) >= sizeof(parent)) {
            return false;
        }
        snprintf(parent, sizeof(parent), "%s", report_path);
        char *slash = strrchr(parent, '/');
        if (!slash) {
            snprintf(parent, sizeof(parent), ".");
        } else if (slash == parent) {
            slash[1] = '\0';
        } else {
            *slash = '\0';
        }
        struct stat parent_stat;
        if (stat(parent, &parent_stat) != 0) {
            return false;
        }
        output_fs = parent_stat.st_dev;
    }

    for (size_t i = 0; i < partition_count; i++) {
        for (ReportFilesystem *fs = filesystems[i]; fs; fs = fs->next) {
            struct stat mount_stat;
            if (stat(fs->mountpoint, &mount_stat) == 0 && mount_stat.st_dev == output_fs) {
                return true;
            }
        }
    }
    return false;
}

static int run_report(const char *device, const char *report_path) {
    int fd = open(device, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "Cannot open %s for report: %s\n", device, strerror(errno));
        return 1;
    }
    uint64_t size_bytes = 0;
    int sector_size_value = 0;
    if (ioctl(fd, BLKGETSIZE64, &size_bytes) < 0 ||
        ioctl(fd, BLKSSZGET, &sector_size_value) < 0 || sector_size_value <= 0) {
        fprintf(stderr, "Invalid block device size or sector size on %s\n", device);
        close(fd);
        return 1;
    }
    uint32_t sector_size = (uint32_t)sector_size_value;
    DevicePartition partitions[PARTMGR_MAX_PARTITIONS];
    size_t partition_count = 0;
    char layout_error[256] = {0};
    if (read_gpt_layout(fd, size_bytes, sector_size, partitions, PARTMGR_MAX_PARTITIONS,
                        &partition_count, layout_error, sizeof(layout_error)) != 0) {
        fprintf(stderr, "Could not read partition layout for %s: %s\n", device, layout_error);
        close(fd);
        return 1;
    }
    AnalyzeReport health;
    uint64_t sectors_scanned = 0;
    if (scan_report_device(fd, size_bytes, sector_size, &health, &sectors_scanned) != 0) {
        close(fd);
        return 1;
    }
    close(fd);

    ReportFilesystem *filesystems[PARTMGR_MAX_PARTITIONS] = {0};
    char labels[PARTMGR_MAX_PARTITIONS][256] = {{0}};
    bool have_labels[PARTMGR_MAX_PARTITIONS] = {false};
    if (collect_report_filesystems(device, partitions, partition_count,
                                   filesystems, labels, have_labels) != 0) {
        free_report_filesystems(filesystems, partition_count);
        return 1;
    }
    if (report_path && report_output_is_on_device(report_path, device, partition_count,
                                                  filesystems)) {
        fprintf(stderr, "Refusing to write the report onto the device being reported\n");
        free_report_filesystems(filesystems, partition_count);
        return 1;
    }

    char *json = NULL;
    size_t json_size = 0;
    FILE *stream = open_memstream(&json, &json_size);
    if (!stream) {
        fprintf(stderr, "Could not allocate disk report: %s\n", strerror(errno));
        free_report_filesystems(filesystems, partition_count);
        return 1;
    }
    int rc = write_disk_report(stream, device, size_bytes, sector_size, partitions,
                               partition_count, filesystems, labels, have_labels,
                               &health, sectors_scanned);
    if (fclose(stream) != 0) {
        rc = -1;
    }
    free_report_filesystems(filesystems, partition_count);
    if (rc != 0) {
        fprintf(stderr, "Could not serialize disk report\n");
        free(json);
        return 1;
    }

    FILE *out = stdout;
    if (report_path) {
        out = fopen(report_path, "w");
        if (!out) {
            fprintf(stderr, "Cannot write report %s: %s\n", report_path, strerror(errno));
            free(json);
            return 1;
        }
    }
    bool write_ok = fwrite(json, 1, json_size, out) == json_size && fflush(out) == 0;
    if (report_path && fclose(out) != 0) {
        write_ok = false;
    }
    free(json);
    if (!write_ok) {
        fprintf(stderr, "Failed to write disk report%s%s\n", report_path ? " to " : "",
                report_path ? report_path : "");
        return 1;
    }
    return 0;
}

/* Table cloning: stage a plan from a source device's current GPT layout.
 * Only the layout is staged; partition contents are never copied. */

#define CLONE_MIB (1024ULL * 1024)

static int compare_device_start(const void *left, const void *right) {
    const DevicePartition *a = left;
    const DevicePartition *b = right;
    if (a->start_lba != b->start_lba) {
        return a->start_lba < b->start_lba ? -1 : 1;
    }
    return 0;
}

static int build_clone_plan(PartitionPlan *plan,
                            const char *target_device,
                            uint64_t target_size,
                            uint32_t target_sector,
                            const DevicePartition *source,
                            size_t source_count,
                            uint64_t source_size,
                            uint32_t source_sector,
                            bool scale,
                            char *error,
                            size_t error_size) {
    memset(plan, 0, sizeof(*plan));
    snprintf(plan->device, sizeof(plan->device), "%s", target_device);
    plan->size_bytes = target_size;
    plan->sector_size = target_sector;

    if (!scale && source_count > 0 && source_sector != target_sector) {
        snprintf(error, error_size,
                 "source and target sector sizes differ (%u vs %u); pass --scale",
                 source_sector, target_sector);
        return -1;
    }

    DevicePartition sorted[PARTMGR_MAX_PARTITIONS];
    if (source_count > 0) {
        memcpy(sorted, source, source_count * sizeof(DevicePartition));
        qsort(sorted, source_count, sizeof(DevicePartition), compare_device_start);
    }

    if (!scale) {
        for (size_t i = 0; i < source_count; i++) {
            plan->partitions[i].number = sorted[i].number;
            plan->partitions[i].start_lba = sorted[i].start_lba;
            plan->partitions[i].end_lba = sorted[i].end_lba;
            snprintf(plan->partitions[i].label, sizeof(plan->partitions[i].label),
                     "%s", sorted[i].label);
        }
        plan->partition_count = source_count;
        plan->operation_count = source_count > 0 ? source_count : 1;
        return 0;
    }

    if (source_size == 0 || source_count == 0) {
        snprintf(error, error_size, "the source device has no layout to scale");
        return -1;
    }
    uint64_t align = CLONE_MIB / target_sector;
    uint64_t first = ((CLONE_MIB / target_sector + align - 1) / align) * align;
    uint64_t cursor = first;
    for (size_t i = 0; i < source_count; i++) {
        uint64_t src_lbas = sorted[i].end_lba - sorted[i].start_lba + 1;
        uint64_t new_lbas = (src_lbas * target_size) / source_size;
        new_lbas -= new_lbas % align;
        if (new_lbas < align) {
            new_lbas = align;
        }
        uint64_t start = cursor;
        uint64_t end = start + new_lbas - 1;
        cursor = end + 1;
        plan->partitions[i].number = sorted[i].number;
        plan->partitions[i].start_lba = start;
        plan->partitions[i].end_lba = end;
        snprintf(plan->partitions[i].label, sizeof(plan->partitions[i].label),
                 "%s", sorted[i].label);
    }
    plan->partition_count = source_count;
    plan->operation_count = source_count;
    return 0;
}

/* Named plan storage: ~/.drift/plans/<NAME>.json, listed and reused by name. */

static bool valid_plan_name(const char *name) {
    if (!name || !name[0] || strlen(name) >= 100) {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    for (const unsigned char *c = (const unsigned char *)name; *c; c++) {
        if (!isalnum(*c) && *c != '_' && *c != '.' && *c != '-') {
            return false;
        }
    }
    return true;
}

static int plans_directory(char *out, size_t out_size) {
    const char *home = getenv("HOME");
    if (!home || !home[0]) {
        struct passwd *pw = getpwuid(getuid());
        if (!pw || !pw->pw_dir || !pw->pw_dir[0]) {
            return -1;
        }
        home = pw->pw_dir;
    }
    snprintf(out, out_size, "%s/.drift/plans", home);
    return 0;
}

typedef struct {
    char name[128];
} PlanName;

static int compare_plan_names(const void *left, const void *right) {
    return strcmp(((const PlanName *)left)->name, ((const PlanName *)right)->name);
}

static int run_list_plans(void) {
    char dir[512];
    if (plans_directory(dir, sizeof(dir)) != 0) {
        fprintf(stderr, "Drift by AArpotech 1: cannot determine the plans directory\n");
        return 1;
    }
    DIR *dirp = opendir(dir);
    if (!dirp) {
        printf("Drift by AArpotech 1: no saved plans (no plans directory at %s)\n", dir);
        return 0;
    }
    PlanName names[512];
    size_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(dirp)) != NULL && count < 512) {
        size_t len = strlen(entry->d_name);
        if (len < 6 || strcmp(entry->d_name + len - 5, ".json") != 0) {
            continue;
        }
        snprintf(names[count].name, sizeof(names[count].name), "%.*s",
                 (int)(len - 5), entry->d_name);
        count++;
    }
    closedir(dirp);
    qsort(names, count, sizeof(PlanName), compare_plan_names);

    printf("Drift by AArpotech 1: %zu saved plan(s) in %s\n", count, dir);
    for (size_t i = 0; i < count; i++) {
        char path[600];
        snprintf(path, sizeof(path), "%s/%s.json", dir, names[i].name);
        PartitionPlan plan;
        char error[256] = {0};
        if (plan_load_json(path, &plan, error, sizeof(error)) != 0) {
            printf("  %s  (unreadable: %s)\n", names[i].name, error);
            continue;
        }
        char size_text[32];
        format_size(plan.size_bytes, size_text, sizeof(size_text));
        if (plan.operation_count > 0) {
            printf("  %s  device=%s size=%s operations=%zu\n",
                   names[i].name, plan.device, size_text, plan.operation_count);
        } else {
            printf("  %s  device=%s size=%s\n", names[i].name, plan.device, size_text);
        }
    }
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
    bool report_mode = false;
    const char *report_file = NULL;
    bool boot_clean = false;
    bool wipe_partition = false;
    int wipe_partition_number = 0;
    bool wipe_random_pass = false;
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
    bool encrypt_backups = false;
    bool decrypt_backups = false;
    bool luks_encrypt = false;
    bool luks_open = false;
    const char *close_encrypted = NULL;
    const char *mapper_name = NULL;
    int luks_partition = 0;
    const char *key_file = NULL;
    bool clone_table = false;
    const char *source_device = NULL;
    bool scale_to_target = false;
    bool list_plans = false;
    const char *use_plan_name = NULL;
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
        } else if (strcmp(argv[i], "--report") == 0) {
            report_mode = true;
        } else if (strcmp(argv[i], "--report-file") == 0 && i + 1 < argc) {
            report_file = argv[++i];
        } else if (strcmp(argv[i], "--boot-clean") == 0) {
            boot_clean = true;
        } else if (strcmp(argv[i], "--wipe-partition") == 0 && i + 1 < argc) {
            wipe_partition = true;
            wipe_partition_number = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--random-pass") == 0) {
            wipe_random_pass = true;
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
        } else if (strcmp(argv[i], "--encrypt-backups") == 0) {
            encrypt_backups = true;
        } else if (strcmp(argv[i], "--decrypt-backups") == 0) {
            decrypt_backups = true;
        } else if (strcmp(argv[i], "--key-file") == 0 && i + 1 < argc) {
            key_file = argv[++i];
        } else if (strcmp(argv[i], "--encrypt-partition") == 0 && i + 1 < argc) {
            luks_encrypt = true;
            luks_partition = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--open-encrypted") == 0 && i + 1 < argc) {
            luks_open = true;
            luks_partition = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--close-encrypted") == 0 && i + 1 < argc) {
            close_encrypted = argv[++i];
        } else if (strcmp(argv[i], "--mapper-name") == 0 && i + 1 < argc) {
            mapper_name = argv[++i];
        } else if (strcmp(argv[i], "--clone-table") == 0) {
            clone_table = true;
        } else if (strcmp(argv[i], "--source-device") == 0 && i + 1 < argc) {
            source_device = argv[++i];
        } else if (strcmp(argv[i], "--scale") == 0) {
            scale_to_target = true;
        } else if (strcmp(argv[i], "--list-plans") == 0) {
            list_plans = true;
        } else if (strcmp(argv[i], "--use-plan") == 0 && i + 1 < argc) {
            use_plan_name = argv[++i];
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

    if (list_plans) {
        if (device || plan_path || use_plan_name || restore || inspect || analyze ||
            report_mode || report_file || boot_clean || wipe_partition || wipe_random_pass ||
            mkfs || fsck_mode ||
            defrag_mode || app_uninstall || encrypt_backups || decrypt_backups ||
            find_files || find_duplicates || luks_encrypt || luks_open ||
            close_encrypted || clone_table) {
            fprintf(stderr, "--list-plans takes no --device and cannot be combined with other modes\n");
            return 2;
        }
        return run_list_plans();
    }

    if (use_plan_name) {
        if (plan_path) {
            fprintf(stderr, "Choose either --plan or --use-plan, not both\n");
            return 2;
        }
        if (clone_table) {
            fprintf(stderr, "--clone-table does not take a plan; it stages its own\n");
            return 2;
        }
        if (!valid_plan_name(use_plan_name)) {
            fprintf(stderr, "Invalid plan name: %s\n", use_plan_name);
            return 2;
        }
        char plans_dir[512];
        if (plans_directory(plans_dir, sizeof(plans_dir)) != 0) {
            fprintf(stderr, "Cannot determine the plans directory\n");
            return 1;
        }
        static char resolved_plan[600];
        snprintf(resolved_plan, sizeof(resolved_plan), "%s/%s.json", plans_dir, use_plan_name);
        struct stat st;
        if (stat(resolved_plan, &st) != 0) {
            fprintf(stderr, "No saved plan named '%s' at %s\n", use_plan_name, resolved_plan);
            return 1;
        }
        plan_path = resolved_plan;
    }

    if (report_file && !report_mode) {
        fprintf(stderr, "--report-file requires --report\n");
        return 2;
    }
    if (report_mode) {
        if (!device) {
            fprintf(stderr, "--report requires --device\n");
            return 2;
        }
        if ((report_file && !report_file[0]) || commit || restore || inspect || analyze ||
            plan_path || boot_clean || wipe_partition || wipe_random_pass || mkfs ||
            fsck_mode || fsck_repair || defrag_mode || defrag_run || app_uninstall ||
            find_files || find_duplicates || encrypt_backups || decrypt_backups ||
            luks_encrypt || luks_open || close_encrypted || clone_table || source_device) {
            fprintf(stderr, "--report cannot be combined with other operation modes\n");
            return 2;
        }
    }

    if (wipe_random_pass && !wipe_partition) {
        fprintf(stderr, "--random-pass is valid only with --wipe-partition\n");
        return 2;
    }
    if (wipe_partition) {
        if (wipe_partition_number < 1) {
            fprintf(stderr, "--wipe-partition needs a partition number of at least 1\n");
            return 2;
        }
        if (!device || !plan_path) {
            fprintf(stderr, "--wipe-partition requires --device and --plan (or --use-plan)\n");
            return 2;
        }
        if (restore || inspect || analyze || boot_clean || mkfs || fsck_mode || fsck_repair ||
            defrag_mode || defrag_run || app_uninstall || find_files || find_duplicates ||
            encrypt_backups || decrypt_backups || luks_encrypt || luks_open || close_encrypted ||
            clone_table || source_device) {
            fprintf(stderr, "--wipe-partition cannot be combined with other operation modes\n");
            return 2;
        }
        if (!commit) {
            fprintf(stderr, "Refusing to wipe a partition in dry-run: --wipe-partition requires --commit\n");
            return 1;
        }
    }

    if ((commit && restore) ||
        (!restore && !plan_path && !inspect && !analyze && !report_mode && !boot_clean &&
         !clone_table && !wipe_partition && !app_uninstall && !find_files && !find_duplicates &&
         !encrypt_backups && !decrypt_backups && !luks_encrypt && !luks_open &&
         !close_encrypted) ||
        (!device && !app_uninstall && !find_files && !find_duplicates &&
         !encrypt_backups && !decrypt_backups && !close_encrypted)) {
        fprintf(stderr,
                "Drift by AArpotech 1\n"
                "Usage:\n"
                "  %s --device /dev/loopN --plan plan.json [--backup-dir DIR] [--commit] [--mkfs] [--allow-real-disk]\n"
                "  %s --device /dev/loopN --plan plan.json --fsck NUM [--fsck-repair] --commit [--allow-real-disk]\n"
                "  %s --device /dev/loopN --plan plan.json --defrag NUM [--defrag-run] [--commit]\n"
                "  %s --device /dev/loopN --backup-dir DIR --restore [--allow-real-disk]\n"
                "  %s --device /dev/loopN --boot-clean --backup-dir DIR --commit [--allow-real-disk]\n"
                "  %s --device /dev/loopN --plan plan.json --wipe-partition NUM --commit [--random-pass] [--backup-dir DIR]\n"
                "  %s --device /dev/loopN --inspect\n"
                "  %s --device /dev/loopN --analyze\n"
                "  %s --device /dev/loopN --report [--report-file PATH] [--allow-real-disk]\n"
                "  %s --app-uninstall --commit\n"
                "  %s (--encrypt-backups | --decrypt-backups) --backup-dir DIR [--key-file FILE]\n"
                "  %s --device /dev/loopN --plan plan.json --encrypt-partition NUM --commit [--key-file FILE] [--mapper-name NAME]\n"
                "  %s --device /dev/loopN --plan plan.json --open-encrypted NUM [--key-file FILE] [--mapper-name NAME]\n"
                "  %s --close-encrypted MAPPER-NAME\n"
                "  %s --device /dev/loopN --source-device /dev/loopM --clone-table [--scale] [--commit]\n"
                "  %s --list-plans\n"
                "  (--use-plan NAME can replace --plan plan.json in any plan-driven mode above)\n"
                "  %s --find-files (--find-root DIR | --plan plan.json --find-partition NUM) [--name PATTERN] [--min-size B] [--max-size B] [--newer-than-days N] [--older-than-days N]\n"
                "  %s --find-duplicates (--find-root DIR | --plan plan.json --find-partition NUM)\n",
                argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0],
                argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0],
                argv[0]);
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

    if (luks_encrypt || luks_open || close_encrypted) {
        if ((luks_encrypt ? 1 : 0) + (luks_open ? 1 : 0) + (close_encrypted ? 1 : 0) > 1) {
            fprintf(stderr, "Choose one of --encrypt-partition, --open-encrypted, or --close-encrypted\n");
            return 2;
        }
        if (mapper_name && !valid_mapper_name(mapper_name)) {
            fprintf(stderr, "Invalid mapper name: %s\n", mapper_name);
            return 2;
        }
        if (close_encrypted) {
            if (device || plan_path || restore || inspect || analyze || boot_clean || mkfs ||
                fsck_mode || defrag_mode || app_uninstall || encrypt_backups ||
                decrypt_backups || find_files || find_duplicates) {
                fprintf(stderr, "--close-encrypted takes no --device and cannot be combined with other modes\n");
                return 2;
            }
            return run_luks_close(close_encrypted);
        }
        if (restore || inspect || analyze || boot_clean || mkfs || fsck_mode || defrag_mode ||
            app_uninstall || encrypt_backups || decrypt_backups || find_files ||
            find_duplicates) {
            fprintf(stderr, "--encrypt-partition and --open-encrypted cannot be combined with other modes\n");
            return 2;
        }
        if (luks_partition < 1) {
            fprintf(stderr, "--encrypt-partition and --open-encrypted need a partition number of at least 1\n");
            return 2;
        }
        if (!plan_path || !device) {
            fprintf(stderr, "--encrypt-partition and --open-encrypted require --plan and --device\n");
            return 2;
        }
        if (luks_encrypt && !commit) {
            fprintf(stderr, "Refusing in dry-run: initializing LUKS requires --commit\n");
            return 1;
        }
    }

    if (encrypt_backups || decrypt_backups) {
        if (encrypt_backups && decrypt_backups) {
            fprintf(stderr, "Choose either --encrypt-backups or --decrypt-backups, not both\n");
            return 2;
        }
        if (device || plan_path || restore || inspect || analyze || boot_clean || mkfs ||
            fsck_mode || defrag_mode || app_uninstall || find_files || find_duplicates) {
            fprintf(stderr, "--encrypt-backups and --decrypt-backups take no --device and "
                            "cannot be combined with other modes\n");
            return 2;
        }
        BackupKey backup_key;
        if (load_backup_key(&backup_key, key_file) != 0) {
            return 1;
        }
        int rc = encrypt_backups ? encrypt_backup_dir(backup_dir, &backup_key)
                                 : decrypt_backup_dir(backup_dir, &backup_key);
        OPENSSL_cleanse(&backup_key, sizeof(backup_key));
        return rc;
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

    if (report_mode) {
        return run_report(device, report_file);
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

    if (clone_table) {
        if (!source_device) {
            fprintf(stderr, "--clone-table requires --source-device\n");
            return 2;
        }
        if (restore || inspect || analyze || boot_clean || mkfs || fsck_mode || defrag_mode ||
            app_uninstall || encrypt_backups || decrypt_backups || find_files ||
            find_duplicates || luks_encrypt || luks_open || close_encrypted) {
            fprintf(stderr, "--clone-table cannot be combined with other modes\n");
            return 2;
        }
        if (strcmp(source_device, device) == 0) {
            fprintf(stderr, "--clone-table needs different source and target devices\n");
            return 2;
        }
    }

    DevicePartition clone_source[PARTMGR_MAX_PARTITIONS];
    size_t clone_source_count = 0;
    uint64_t clone_source_size = 0;
    uint32_t clone_source_sector = 512;
    if (clone_table) {
        int source_fd = open(source_device, O_RDONLY);
        if (source_fd < 0) {
            fprintf(stderr, "Cannot open source %s for reading: %s\n", source_device,
                    strerror(errno));
            return 1;
        }
        uint64_t source_size = 0;
        int source_sector = 0;
        if (ioctl(source_fd, BLKGETSIZE64, &source_size) < 0 ||
            ioctl(source_fd, BLKSSZGET, &source_sector) < 0 ||
            source_size == 0 || source_sector <= 0) {
            fprintf(stderr, "Invalid block device size or sector size on %s\n", source_device);
            close(source_fd);
            return 1;
        }
        char layout_error[256] = {0};
        if (read_gpt_layout(source_fd, source_size, (uint32_t)source_sector, clone_source,
                            PARTMGR_MAX_PARTITIONS, &clone_source_count, layout_error,
                            sizeof(layout_error)) != 0) {
            fprintf(stderr, "Could not read the layout of %s: %s\n", source_device,
                    layout_error);
            close(source_fd);
            return 1;
        }
        clone_source_size = source_size;
        clone_source_sector = (uint32_t)source_sector;
        close(source_fd);
        printf("Drift by AArpotech 1: CLONE: read %zu partition(s) from %s\n",
               clone_source_count, source_device);
    }

    PartitionPlan plan;
    char plan_error[256] = {0};
    if (!restore && !boot_clean && !clone_table && plan_path &&
        plan_load_json(plan_path, &plan, plan_error, sizeof(plan_error)) != 0) {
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

    if (clone_table) {
        if (build_clone_plan(&plan, device, size_bytes, (uint32_t)sector_size,
                             clone_source, clone_source_count, clone_source_size,
                             clone_source_sector, scale_to_target,
                             plan_error, sizeof(plan_error)) != 0) {
            fprintf(stderr, "Cannot stage the cloned layout: %s\n", plan_error);
            close(fd);
            return 1;
        }
    }

    if (plan_validate(&plan, device, size_bytes, (uint32_t)sector_size,
                      plan_error, sizeof(plan_error)) != 0) {
        fprintf(stderr, "Refusing plan: %s\n", plan_error);
        close(fd);
        return 1;
    }

    if (wipe_partition) {
        int rc = run_wipe_partition(fd, &plan, device, size_bytes, (uint32_t)sector_size,
                                    (uint32_t)wipe_partition_number, wipe_random_pass, backup_dir);
        close(fd);
        return rc;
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

    if (luks_encrypt) {
        int rc = run_luks_encrypt(&plan, (uint32_t)luks_partition, key_file, mapper_name);
        close(fd);
        return rc;
    }

    if (luks_open) {
        int rc = run_luks_open(&plan, (uint32_t)luks_partition, key_file, mapper_name);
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

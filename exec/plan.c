#define _GNU_SOURCE
#include "plan.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MIB UINT64_C(1048576)
#define MAX_PLAN_BYTES (4 * 1024 * 1024)
#define JSON_MAX_DEPTH 32

typedef struct {
    const char *data;
    size_t length;
    size_t position;
    char *error;
    size_t error_size;
} JsonParser;

static void set_error(char *error, size_t error_size, const char *format, ...) {
    if (!error || error_size == 0) {
        return;
    }
    va_list args;
    va_start(args, format);
    vsnprintf(error, error_size, format, args);
    va_end(args);
}

static void parser_error(JsonParser *parser, const char *message) {
    if (parser->error && parser->error_size) {
        snprintf(parser->error, parser->error_size, "Invalid plan JSON at byte %zu: %s",
                 parser->position, message);
    }
}

static void skip_whitespace(JsonParser *parser) {
    while (parser->position < parser->length &&
           (parser->data[parser->position] == ' ' || parser->data[parser->position] == '\n' ||
            parser->data[parser->position] == '\r' || parser->data[parser->position] == '\t')) {
        parser->position++;
    }
}

static bool append_byte(char *output, size_t output_size, size_t *written, unsigned char value) {
    if (output) {
        if (*written + 1 >= output_size) {
            return false;
        }
        output[*written] = (char)value;
    }
    (*written)++;
    return true;
}

static bool append_codepoint(char *output, size_t output_size, size_t *written, uint32_t cp) {
    if (cp <= 0x7f) {
        return append_byte(output, output_size, written, (unsigned char)cp);
    }
    if (cp <= 0x7ff) {
        return append_byte(output, output_size, written, (unsigned char)(0xc0 | (cp >> 6))) &&
               append_byte(output, output_size, written, (unsigned char)(0x80 | (cp & 0x3f)));
    }
    if (cp <= 0xffff) {
        return append_byte(output, output_size, written, (unsigned char)(0xe0 | (cp >> 12))) &&
               append_byte(output, output_size, written, (unsigned char)(0x80 | ((cp >> 6) & 0x3f))) &&
               append_byte(output, output_size, written, (unsigned char)(0x80 | (cp & 0x3f)));
    }
    if (cp <= 0x10ffff) {
        return append_byte(output, output_size, written, (unsigned char)(0xf0 | (cp >> 18))) &&
               append_byte(output, output_size, written, (unsigned char)(0x80 | ((cp >> 12) & 0x3f))) &&
               append_byte(output, output_size, written, (unsigned char)(0x80 | ((cp >> 6) & 0x3f))) &&
               append_byte(output, output_size, written, (unsigned char)(0x80 | (cp & 0x3f)));
    }
    return false;
}

static bool parse_hex4(JsonParser *parser, uint32_t *value) {
    if (parser->length - parser->position < 4) {
        parser_error(parser, "incomplete Unicode escape");
        return false;
    }
    uint32_t result = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)parser->data[parser->position++];
        unsigned int digit;
        if (c >= '0' && c <= '9') {
            digit = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;
        } else if (c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;
        } else {
            parser_error(parser, "invalid Unicode escape");
            return false;
        }
        result = (result << 4) | digit;
    }
    *value = result;
    return true;
}

static bool parse_string(JsonParser *parser, char *output, size_t output_size) {
    skip_whitespace(parser);
    if (parser->position >= parser->length || parser->data[parser->position++] != '"') {
        parser_error(parser, "expected string");
        return false;
    }

    size_t written = 0;
    while (parser->position < parser->length) {
        unsigned char c = (unsigned char)parser->data[parser->position++];
        if (c == '"') {
            if (output) {
                if (written >= output_size) {
                    parser_error(parser, "string is too long");
                    return false;
                }
                output[written] = '\0';
            }
            return true;
        }
        if (c < 0x20) {
            parser_error(parser, "unescaped control character in string");
            return false;
        }
        if (c != '\\') {
            if (!append_byte(output, output_size, &written, c)) {
                parser_error(parser, "string is too long");
                return false;
            }
            continue;
        }
        if (parser->position >= parser->length) {
            parser_error(parser, "incomplete string escape");
            return false;
        }
        c = (unsigned char)parser->data[parser->position++];
        switch (c) {
            case '"': case '\\': case '/':
                if (!append_byte(output, output_size, &written, c)) goto too_long;
                break;
            case 'b':
                if (!append_byte(output, output_size, &written, '\b')) goto too_long;
                break;
            case 'f':
                if (!append_byte(output, output_size, &written, '\f')) goto too_long;
                break;
            case 'n':
                if (!append_byte(output, output_size, &written, '\n')) goto too_long;
                break;
            case 'r':
                if (!append_byte(output, output_size, &written, '\r')) goto too_long;
                break;
            case 't':
                if (!append_byte(output, output_size, &written, '\t')) goto too_long;
                break;
            case 'u': {
                uint32_t cp;
                if (!parse_hex4(parser, &cp)) return false;
                if (cp >= 0xd800 && cp <= 0xdbff) {
                    if (parser->length - parser->position < 6 ||
                        parser->data[parser->position] != '\\' ||
                        parser->data[parser->position + 1] != 'u') {
                        parser_error(parser, "missing low surrogate");
                        return false;
                    }
                    parser->position += 2;
                    uint32_t low;
                    if (!parse_hex4(parser, &low) || low < 0xdc00 || low > 0xdfff) {
                        parser_error(parser, "invalid low surrogate");
                        return false;
                    }
                    cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                } else if (cp >= 0xdc00 && cp <= 0xdfff) {
                    parser_error(parser, "unexpected low surrogate");
                    return false;
                }
                if (!append_codepoint(output, output_size, &written, cp)) goto too_long;
                break;
            }
            default:
                parser_error(parser, "invalid string escape");
                return false;
        }
    }
    parser_error(parser, "unterminated string");
    return false;

too_long:
    parser_error(parser, "string is too long");
    return false;
}

static bool parse_uint64(JsonParser *parser, uint64_t *value) {
    skip_whitespace(parser);
    size_t start = parser->position;
    if (start >= parser->length || !isdigit((unsigned char)parser->data[start])) {
        parser_error(parser, "expected non-negative integer");
        return false;
    }
    if (parser->data[start] == '0' && start + 1 < parser->length &&
        isdigit((unsigned char)parser->data[start + 1])) {
        parser_error(parser, "integer has a leading zero");
        return false;
    }
    uint64_t result = 0;
    while (parser->position < parser->length &&
           isdigit((unsigned char)parser->data[parser->position])) {
        unsigned int digit = (unsigned int)(parser->data[parser->position++] - '0');
        if (result > (UINT64_MAX - digit) / 10) {
            parser_error(parser, "integer is out of range");
            return false;
        }
        result = result * 10 + digit;
    }
    if (parser->position < parser->length) {
        char next = parser->data[parser->position];
        if (next == '.' || next == 'e' || next == 'E' || next == '+' || next == '-') {
            parser_error(parser, "expected integer, not decimal or signed number");
            return false;
        }
    }
    *value = result;
    return true;
}

static bool skip_value(JsonParser *parser, unsigned int depth);

static bool expect_char(JsonParser *parser, char expected) {
    skip_whitespace(parser);
    if (parser->position >= parser->length || parser->data[parser->position] != expected) {
        parser_error(parser, "unexpected JSON structure");
        return false;
    }
    parser->position++;
    return true;
}

static bool skip_object(JsonParser *parser, unsigned int depth) {
    if (depth > JSON_MAX_DEPTH || !expect_char(parser, '{')) return false;
    skip_whitespace(parser);
    if (parser->position < parser->length && parser->data[parser->position] == '}') {
        parser->position++;
        return true;
    }
    while (true) {
        skip_whitespace(parser);
        if (!parse_string(parser, NULL, 0) || !expect_char(parser, ':') ||
            !skip_value(parser, depth + 1)) return false;
        skip_whitespace(parser);
        if (parser->position < parser->length && parser->data[parser->position] == '}') {
            parser->position++;
            return true;
        }
        if (!expect_char(parser, ',')) return false;
    }
}

static bool skip_array(JsonParser *parser, unsigned int depth) {
    if (depth > JSON_MAX_DEPTH || !expect_char(parser, '[')) return false;
    skip_whitespace(parser);
    if (parser->position < parser->length && parser->data[parser->position] == ']') {
        parser->position++;
        return true;
    }
    while (true) {
        if (!skip_value(parser, depth + 1)) return false;
        skip_whitespace(parser);
        if (parser->position < parser->length && parser->data[parser->position] == ']') {
            parser->position++;
            return true;
        }
        if (!expect_char(parser, ',')) return false;
    }
}

static bool skip_value(JsonParser *parser, unsigned int depth) {
    if (depth > JSON_MAX_DEPTH) {
        parser_error(parser, "maximum nesting depth exceeded");
        return false;
    }
    skip_whitespace(parser);
    if (parser->position >= parser->length) {
        parser_error(parser, "expected value");
        return false;
    }
    char c = parser->data[parser->position];
    if (c == '"') return parse_string(parser, NULL, 0);
    if (c == '{') return skip_object(parser, depth + 1);
    if (c == '[') return skip_array(parser, depth + 1);
    if (c == 't' && parser->length - parser->position >= 4 &&
        memcmp(parser->data + parser->position, "true", 4) == 0) {
        parser->position += 4;
        return true;
    }
    if (c == 'f' && parser->length - parser->position >= 5 &&
        memcmp(parser->data + parser->position, "false", 5) == 0) {
        parser->position += 5;
        return true;
    }
    if (c == 'n' && parser->length - parser->position >= 4 &&
        memcmp(parser->data + parser->position, "null", 4) == 0) {
        parser->position += 4;
        return true;
    }
    if (c == '-' || isdigit((unsigned char)c)) {
        parser->position++;
        while (parser->position < parser->length &&
               (isdigit((unsigned char)parser->data[parser->position]) ||
                strchr(".eE+-", parser->data[parser->position]))) {
            parser->position++;
        }
        return true;
    }
    parser_error(parser, "invalid JSON value");
    return false;
}

static bool parse_partition(JsonParser *parser, PlanPartition *partition) {
    if (!expect_char(parser, '{')) return false;
    unsigned int seen = 0;
    skip_whitespace(parser);
    if (parser->position < parser->length && parser->data[parser->position] == '}') {
        parser_error(parser, "partition entry is empty");
        return false;
    }
    while (true) {
        char key[64];
        if (!parse_string(parser, key, sizeof(key)) || !expect_char(parser, ':')) return false;
        unsigned int bit = 0;
        if (strcmp(key, "number") == 0) bit = 1u;
        else if (strcmp(key, "start_lba") == 0) bit = 2u;
        else if (strcmp(key, "end_lba") == 0) bit = 4u;
        else if (strcmp(key, "label") == 0) bit = 8u;
        else if (strcmp(key, "fs_type") == 0) bit = 16u;
        if (bit && (seen & bit)) {
            parser_error(parser, "duplicate partition field");
            return false;
        }
        if (bit) seen |= bit;
        uint64_t number;
        if (bit == 1u) {
            if (!parse_uint64(parser, &number) || number > UINT32_MAX) return false;
            partition->number = (uint32_t)number;
        } else if (bit == 2u) {
            if (!parse_uint64(parser, &partition->start_lba)) return false;
        } else if (bit == 4u) {
            if (!parse_uint64(parser, &partition->end_lba)) return false;
        } else if (bit == 8u) {
            if (!parse_string(parser, partition->label, sizeof(partition->label))) return false;
        } else if (bit == 16u) {
            if (!parse_string(parser, partition->fs_type, sizeof(partition->fs_type))) return false;
        } else if (!skip_value(parser, 0)) {
            return false;
        }

        skip_whitespace(parser);
        if (parser->position < parser->length && parser->data[parser->position] == '}') {
            parser->position++;
            break;
        }
        if (!expect_char(parser, ',')) return false;
    }
    if ((seen & 15u) != 15u) {
        parser_error(parser, "partition entry is missing a required field");
        return false;
    }
    return true;
}

static bool parse_partitions(JsonParser *parser, PartitionPlan *plan) {
    if (!expect_char(parser, '[')) return false;
    skip_whitespace(parser);
    if (parser->position < parser->length && parser->data[parser->position] == ']') {
        parser->position++;
        return true;
    }
    while (true) {
        if (plan->partition_count >= PARTMGR_MAX_PARTITIONS) {
            parser_error(parser, "too many partitions in plan");
            return false;
        }
        if (!parse_partition(parser, &plan->partitions[plan->partition_count])) return false;
        plan->partition_count++;
        skip_whitespace(parser);
        if (parser->position < parser->length && parser->data[parser->position] == ']') {
            parser->position++;
            return true;
        }
        if (!expect_char(parser, ',')) return false;
    }
}

static bool parse_operations(JsonParser *parser, PartitionPlan *plan) {
    if (!expect_char(parser, '[')) return false;
    skip_whitespace(parser);
    if (parser->position < parser->length && parser->data[parser->position] == ']') {
        parser->position++;
        return true;
    }
    while (true) {
        if (!skip_value(parser, 0)) return false;
        plan->operation_count++;
        skip_whitespace(parser);
        if (parser->position < parser->length && parser->data[parser->position] == ']') {
            parser->position++;
            return true;
        }
        if (!expect_char(parser, ',')) return false;
    }
}

int plan_load_json(const char *path, PartitionPlan *plan, char *error, size_t error_size) {
    FILE *file = fopen(path, "rb");
    if (!file) {
        set_error(error, error_size, "Cannot open plan %s: %s", path, strerror(errno));
        return -1;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        set_error(error, error_size, "Cannot seek plan %s", path);
        fclose(file);
        return -1;
    }
    long file_size = ftell(file);
    if (file_size <= 0 || file_size > MAX_PLAN_BYTES || fseek(file, 0, SEEK_SET) != 0) {
        set_error(error, error_size, "Plan file must be between 1 byte and %d bytes", MAX_PLAN_BYTES);
        fclose(file);
        return -1;
    }
    char *data = malloc((size_t)file_size);
    if (!data) {
        set_error(error, error_size, "Out of memory reading plan");
        fclose(file);
        return -1;
    }
    if (fread(data, 1, (size_t)file_size, file) != (size_t)file_size) {
        set_error(error, error_size, "Could not read plan %s", path);
        free(data);
        fclose(file);
        return -1;
    }
    fclose(file);

    memset(plan, 0, sizeof(*plan));
    JsonParser parser = {data, (size_t)file_size, 0, error, error_size};
    bool got_version = false, got_device = false, got_size = false;
    bool got_sector = false, got_ops = false, got_partitions = false;
    bool ok = expect_char(&parser, '{');
    while (ok) {
        skip_whitespace(&parser);
        if (parser.position < parser.length && parser.data[parser.position] == '}') {
            parser.position++;
            break;
        }
        char key[64];
        if (!parse_string(&parser, key, sizeof(key)) || !expect_char(&parser, ':')) {
            ok = false;
            break;
        }
        bool *flag = NULL;
        if (strcmp(key, "plan_version") == 0) flag = &got_version;
        else if (strcmp(key, "device") == 0) flag = &got_device;
        else if (strcmp(key, "size_bytes") == 0) flag = &got_size;
        else if (strcmp(key, "sector_size") == 0) flag = &got_sector;
        else if (strcmp(key, "ops") == 0) flag = &got_ops;
        else if (strcmp(key, "partitions") == 0) flag = &got_partitions;
        if (flag && *flag) {
            parser_error(&parser, "duplicate plan field");
            ok = false;
            break;
        }
        if (flag) *flag = true;

        uint64_t value;
        if (strcmp(key, "plan_version") == 0) {
            if (!parse_uint64(&parser, &value) || value != 1) {
                if (!error || !error[0]) parser_error(&parser, "unsupported plan version");
                ok = false;
            }
        } else if (strcmp(key, "device") == 0) {
            ok = parse_string(&parser, plan->device, sizeof(plan->device));
        } else if (strcmp(key, "size_bytes") == 0) {
            ok = parse_uint64(&parser, &plan->size_bytes);
        } else if (strcmp(key, "sector_size") == 0) {
            ok = parse_uint64(&parser, &value) && value <= UINT32_MAX;
            if (ok) plan->sector_size = (uint32_t)value;
        } else if (strcmp(key, "ops") == 0) {
            ok = parse_operations(&parser, plan);
        } else if (strcmp(key, "partitions") == 0) {
            ok = parse_partitions(&parser, plan);
        } else {
            ok = skip_value(&parser, 0);
        }
        if (!ok) break;
        skip_whitespace(&parser);
        if (parser.position < parser.length && parser.data[parser.position] == '}') {
            parser.position++;
            break;
        }
        if (!expect_char(&parser, ',')) {
            ok = false;
            break;
        }
    }

    if (ok) {
        skip_whitespace(&parser);
        if (parser.position != parser.length) {
            parser_error(&parser, "trailing data after plan");
            ok = false;
        }
    }
    if (ok && (!got_version || !got_device || !got_size || !got_sector || !got_ops || !got_partitions)) {
        set_error(error, error_size, "Plan is missing a required field");
        ok = false;
    }
    free(data);
    return ok ? 0 : -1;
}

static int compare_partition_number(const void *left, const void *right) {
    const PlanPartition *a = left;
    const PlanPartition *b = right;
    return (a->number > b->number) - (a->number < b->number);
}

int plan_validate(const PartitionPlan *plan,
                  const char *device,
                  uint64_t actual_size_bytes,
                  uint32_t actual_sector_size,
                  char *error,
                  size_t error_size) {
    if (strcmp(plan->device, device) != 0) {
        set_error(error, error_size, "Plan target %s does not match requested device %s", plan->device, device);
        return -1;
    }
    if (plan->size_bytes != actual_size_bytes) {
        set_error(error, error_size, "Plan size (%" PRIu64 ") does not match device size (%" PRIu64 ")",
                  plan->size_bytes, actual_size_bytes);
        return -1;
    }
    if (plan->sector_size != actual_sector_size || !plan->sector_size || MIB % plan->sector_size != 0) {
        set_error(error, error_size, "Plan sector size does not match the block device");
        return -1;
    }
    if (plan->operation_count == 0) {
        set_error(error, error_size, "Plan contains no staged operations");
        return -1;
    }
    if (plan->size_bytes < 2 * MIB || plan->size_bytes % plan->sector_size != 0) {
        set_error(error, error_size, "Invalid plan disk size");
        return -1;
    }
    uint64_t total_lbas = plan->size_bytes / plan->sector_size;
    uint64_t align_lbas = MIB / plan->sector_size;
    uint64_t first = ((MIB / plan->sector_size + align_lbas - 1) / align_lbas) * align_lbas;
    uint64_t raw_last = total_lbas - (MIB / plan->sector_size) - 1;
    uint64_t last = ((raw_last + 1) / align_lbas) * align_lbas - 1;
    if (first > last) {
        set_error(error, error_size, "Plan disk has no usable partition space");
        return -1;
    }

    bool seen[PARTMGR_MAX_PARTITIONS + 1] = {false};
    for (size_t i = 0; i < plan->partition_count; i++) {
        const PlanPartition *p = &plan->partitions[i];
        if (p->number == 0 || p->number > PARTMGR_MAX_PARTITIONS || seen[p->number]) {
            set_error(error, error_size, "Invalid or duplicate partition number: %u", p->number);
            return -1;
        }
        seen[p->number] = true;
        if (p->start_lba < first || p->end_lba > last || p->start_lba > p->end_lba) {
            set_error(error, error_size, "Partition %u is outside usable disk bounds", p->number);
            return -1;
        }
        if (p->start_lba % align_lbas != 0 || (p->end_lba + 1) % align_lbas != 0) {
            set_error(error, error_size, "Partition %u is not aligned to 1 MiB", p->number);
            return -1;
        }
        for (size_t j = 0; j < i; j++) {
            const PlanPartition *other = &plan->partitions[j];
            if (p->start_lba <= other->end_lba && other->start_lba <= p->end_lba) {
                set_error(error, error_size, "Partitions %u and %u overlap", p->number, other->number);
                return -1;
            }
        }
        for (const unsigned char *c = (const unsigned char *)p->label; *c; c++) {
            if (*c < 32 || *c == 127) {
                set_error(error, error_size, "Partition %u label contains a control character", p->number);
                return -1;
            }
        }
        if (p->fs_type[0]) {
            if (strlen(p->fs_type) >= PARTMGR_FS_TYPE_MAX) {
                set_error(error, error_size, "Partition %u has an overly long filesystem type", p->number);
                return -1;
            }
            for (const unsigned char *c = (const unsigned char *)p->fs_type; *c; c++) {
                if (!isalnum(*c) && *c != '-' && *c != '.') {
                    set_error(error, error_size,
                              "Partition %u has an unsupported filesystem type: %s",
                              p->number, p->fs_type);
                    return -1;
                }
            }
        }
    }
    return 0;
}

void plan_partition_device(const PartitionPlan *plan, uint32_t number, char *out, size_t out_size) {
    const char *base = strrchr(plan->device, '/');
    base = base ? base + 1 : plan->device;
    char separator = *base && isdigit((unsigned char)base[strlen(base) - 1]) ? 'p' : '\0';
    if (separator) snprintf(out, out_size, "%s%c%u", plan->device, separator, number);
    else snprintf(out, out_size, "%s%u", plan->device, number);
}

char *plan_to_sfdisk_script(const PartitionPlan *plan, char *error, size_t error_size) {
    PlanPartition ordered[PARTMGR_MAX_PARTITIONS];
    memcpy(ordered, plan->partitions, plan->partition_count * sizeof(PlanPartition));
    qsort(ordered, plan->partition_count, sizeof(PlanPartition), compare_partition_number);

    char *script = NULL;
    size_t script_size = 0;
    FILE *stream = open_memstream(&script, &script_size);
    if (!stream) {
        set_error(error, error_size, "Could not allocate sfdisk plan: %s", strerror(errno));
        return NULL;
    }
    if (fprintf(stream, "label: gpt\nunit: sectors\nsector-size: %u\n\n", plan->sector_size) < 0) {
        fclose(stream);
        free(script);
        set_error(error, error_size, "Could not write sfdisk plan");
        return NULL;
    }
    for (size_t i = 0; i < plan->partition_count; i++) {
        const PlanPartition *p = &ordered[i];
        char part_device[PARTMGR_DEVICE_PATH_MAX + 32];
        plan_partition_device(plan, p->number, part_device, sizeof(part_device));
        uint64_t size = p->end_lba - p->start_lba + 1;
        if (fprintf(stream, "%s : start=%" PRIu64 ", size=%" PRIu64 ", type=L",
                    part_device, p->start_lba, size) < 0) {
            fclose(stream);
            free(script);
            set_error(error, error_size, "Could not write sfdisk plan");
            return NULL;
        }
        if (p->label[0]) {
            if (fputs(", name=\"", stream) == EOF) goto write_error;
            for (const char *c = p->label; *c; c++) {
                if (*c == '"' || *c == '\\') {
                    if (fputc('\\', stream) == EOF) goto write_error;
                }
                if (fputc((unsigned char)*c, stream) == EOF) goto write_error;
            }
            if (fputc('"', stream) == EOF) goto write_error;
        }
        if (fputc('\n', stream) == EOF) goto write_error;
    }
    if (fclose(stream) != 0) {
        free(script);
        set_error(error, error_size, "Could not finish sfdisk plan");
        return NULL;
    }
    return script;

write_error:
    fclose(stream);
    free(script);
    set_error(error, error_size, "Could not write sfdisk plan");
    return NULL;
}

#ifndef PARTMGR_USAGE_H
#define PARTMGR_USAGE_H

#include <stddef.h>

/*
 * Returns 0 when the device and all of its partitions are free for writing,
 * 1 when something uses them (reason filled in), and -1 when use cannot be
 * verified (reason filled in; the caller must refuse to write).
 */
int usage_check(const char *device, char *reason, size_t reason_size);

#endif

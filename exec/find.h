#ifndef PARTMGR_FIND_H
#define PARTMGR_FIND_H

#include <stdbool.h>
#include <stdint.h>

#include "plan.h"

typedef struct {
    char root[PARTMGR_DEVICE_PATH_MAX]; /* Mount point, when given directly. */
    bool have_root;
    char pattern[256];
    bool have_pattern; /* Glob (contains * ? [) or case-insensitive substring. */
    uint64_t min_size;
    bool have_min_size;
    uint64_t max_size;
    bool have_max_size;
    long newer_than_days; /* -1 when unset. */
    long older_than_days;
    int partition_number; /* 0 when unused; requires a plan. */
} FindOptions;

/*
 * Read-only search of a mounted filesystem. The plan may be NULL when a root
 * directory was given directly. Never modifies anything.
 */
int run_find_files(const FindOptions *options, const PartitionPlan *plan);

/*
 * Read-only scan of a mounted filesystem for groups of files with identical
 * content (size, then a sample hash, then full byte comparison). The plan may
 * be NULL when a root directory was given directly. Never modifies anything.
 */
int run_find_duplicates(const FindOptions *options, const PartitionPlan *plan);

#endif

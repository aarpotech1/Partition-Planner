#ifndef PARTMGR_PLAN_H
#define PARTMGR_PLAN_H

#include <stddef.h>
#include <stdint.h>

#define PARTMGR_MAX_PARTITIONS 128
#define PARTMGR_DEVICE_PATH_MAX 512
#define PARTMGR_PARTITION_LABEL_MAX 256
#define PARTMGR_FS_TYPE_MAX 32

typedef struct {
    uint32_t number;
    uint64_t start_lba;
    uint64_t end_lba;
    char label[PARTMGR_PARTITION_LABEL_MAX];
    char fs_type[PARTMGR_FS_TYPE_MAX];
} PlanPartition;

typedef struct {
    char device[PARTMGR_DEVICE_PATH_MAX];
    uint64_t size_bytes;
    uint32_t sector_size;
    size_t operation_count;
    size_t partition_count;
    PlanPartition partitions[PARTMGR_MAX_PARTITIONS];
} PartitionPlan;

/* Returns 0 on success and -1 with a human-readable error on failure. */
int plan_load_json(const char *path, PartitionPlan *plan, char *error, size_t error_size);
int plan_validate(const PartitionPlan *plan,
                  const char *device,
                  uint64_t actual_size_bytes,
                  uint32_t actual_sector_size,
                  char *error,
                  size_t error_size);

/* Returns a malloc-allocated sfdisk script, which the caller must free. */
char *plan_to_sfdisk_script(const PartitionPlan *plan, char *error, size_t error_size);

/* Fills out with the /dev path of partition `number` on the plan's device. */
void plan_partition_device(const PartitionPlan *plan, uint32_t number, char *out, size_t out_size);

#endif

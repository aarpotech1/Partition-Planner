#ifndef PARTMGR_PROGRESS_H
#define PARTMGR_PROGRESS_H

#include <stdint.h>

/* Returns nonzero when meters should be drawn (stderr is a terminal). */
int progress_enabled(void);

/* Redraw a determinate bar. done and total are in any monotonic unit. */
void progress_bar(const char *label, uint64_t done, uint64_t total);

/* Redraw an indeterminate spinner, advancing it one frame. */
void progress_spinner(const char *label);

/* Close the current meter line. Safe to call even if nothing was drawn. */
void progress_end(void);

#endif

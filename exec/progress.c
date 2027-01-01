#define _GNU_SOURCE
#include "progress.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define BAR_WIDTH 24

static int enabled_cache = -1;
static unsigned int animation_frame = 0;

int progress_enabled(void) {
    if (enabled_cache < 0) {
        enabled_cache = isatty(STDERR_FILENO) ? 1 : 0;
    }
    return enabled_cache;
}

static void draw_line(const char *label, const char *body, const char *suffix) {
    char line[192];
    int n = snprintf(line, sizeof(line), "\r  %s [%s] %s", label, body, suffix);
    if (n < 0) {
        return;
    }
    size_t length = (size_t)n;
    static const char pad[] = "          ";
    fwrite(line, 1, length, stderr);
    fwrite(pad, 1, sizeof(pad) - 1, stderr); /* Erase any previous, longer line. */
    fflush(stderr);
}

void progress_bar(const char *label, uint64_t done, uint64_t total) {
    if (!progress_enabled() || total == 0) {
        return;
    }
    if (done > total) {
        done = total;
    }
    animation_frame++;

    char body[BAR_WIDTH + 1];
    uint64_t filled = done * BAR_WIDTH / total;
    for (uint64_t i = 0; i < BAR_WIDTH; i++) {
        body[i] = i < filled ? '#' : '-';
    }
    body[BAR_WIDTH] = '\0';
    if (filled < BAR_WIDTH) {
        /* Animated tip: cycles through frames on every redraw. */
        static const char tips[] = "#=*~";
        body[filled] = tips[animation_frame % (sizeof(tips) - 1)];
    }

    char suffix[16];
    snprintf(suffix, sizeof(suffix), "%3u%%", (unsigned int)((done * 100) / total));
    draw_line(label, body, suffix);
}

void progress_spinner(const char *label) {
    if (!progress_enabled()) {
        return;
    }
    static const char frames[] = "|/-\\";
    char body[2] = {frames[animation_frame % (sizeof(frames) - 1)], '\0'};
    animation_frame++;
    draw_line(label, body, "");
}

void progress_end(void) {
    if (!progress_enabled()) {
        return;
    }
    fputc('\n', stderr);
    fflush(stderr);
}

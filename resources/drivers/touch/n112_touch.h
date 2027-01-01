#ifndef N112_TOUCH_H
#define N112_TOUCH_H
#include <stddef.h>
#include <stdint.h>

/* Project-side interface; not an Apple HID report or an IOKit ABI. */
struct N112TouchDevice {
    const char *board, *path, *compatible, *provider, *merge_key;
    const unsigned char *reg;
    size_t reg_size;
    unsigned irq, irq_flags;
};
struct N112TouchResource {
    const unsigned char *payload;
    size_t size;
    const char *version, *packet_type, *calibration_ref;
    const char *service, *plugin_type, *factory_id, *factory_symbol;
    unsigned reset_interval, width, height;
};
enum N112TouchResult { N112_TOUCH_OK, N112_TOUCH_ARGUMENT, N112_TOUCH_DEVICE,
                      N112_TOUCH_BUSY, N112_TOUCH_STALE, N112_TOUCH_DUPLICATE };
/* Normalized portrait coordinates, already calibrated by the input backend.
 * The limit is allocation policy, not a claim about the panel's capacity. */
#define N112_CONTACTS 16
struct N112Contact { uint32_t id, x_q16, y_q16; };
enum N112Phase { N112_DOWN, N112_MOVE, N112_UP, N112_CANCEL };
struct N112TouchEvent { uint32_t id, x, y; enum N112Phase phase; };
struct N112TouchBatch {
    uint64_t timestamp;
    unsigned count;
    struct N112TouchEvent events[2*N112_CONTACTS];
};
struct N112TouchStream {
    const struct N112TouchResource *resource;
    uint64_t last;
    unsigned count;
    struct N112Contact contacts[N112_CONTACTS];
};
/* Start with a zeroed stream. On success resource has static lifetime. No
 * firmware upload, calibration reads, kernel registration or SPI writes. */
int n112_touch_bind(struct N112TouchStream *, const struct N112TouchDevice *);
/* Submit a complete contact set, not a delta. Empty => release all. Prior
 * state and output remain unchanged on any error. Serialize per stream. */
int n112_touch_frame(struct N112TouchStream *, uint64_t timestamp,
                     const struct N112Contact *, size_t count, struct N112TouchBatch *);
/* End a session on disconnect. Rebind before processing any more input. */
int n112_touch_disconnect(struct N112TouchStream *, uint64_t timestamp, struct N112TouchBatch *);
#endif

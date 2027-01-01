#ifndef N112_THERMAL_H
#define N112_THERMAL_H
#include <stddef.h>

/* Raw telemetry only. No temperature estimation, thermal decisions or device I/O.
 * Names are NUL-terminated registry match names. Values stay in caller units.
 * A complete sample set must share one nonzero acquisition epoch. */
struct N112Reading {
    const char *name;
    int value;
    unsigned epoch;
    unsigned valid;
};
struct N112Channel {
    const char *code;
    int value;
    unsigned source_index;
    unsigned shadow;
    unsigned info_only;
};
enum N112ThermalStatus {
    N112_THERMAL_OK, N112_THERMAL_ARGUMENT, N112_THERMAL_BOARD,
    N112_THERMAL_MISSING, N112_THERMAL_DUPLICATE, N112_THERMAL_STALE
};
size_t n112_thermal_count(void);
/* Output count is in records. On failure no output is published. */
enum N112ThermalStatus n112_thermal_route(const char *board, unsigned epoch,
    const struct N112Reading *readings, size_t count,
    struct N112Channel *out, size_t capacity);
#endif

#include "n112_thermal.h"

struct Route { const char *name, *code; unsigned shadow, info_only; };
#include <n112_thermal_routes.inc>
#define CHANNELS (sizeof(routes)/sizeof(routes[0]))

static int equal(const char *a, const char *b) {
    while (*b && *a==*b) { ++a; ++b; }
    return *a==*b;
}

size_t n112_thermal_count(void) { return CHANNELS; }

enum N112ThermalStatus n112_thermal_route(const char *board, unsigned epoch,
    const struct N112Reading *readings, size_t count, struct N112Channel *out, size_t capacity) {
    if (!board || !epoch || !readings || !out || count>256 || capacity<CHANNELS)
        return N112_THERMAL_ARGUMENT;
    if (!equal(board, "N112AP")) return N112_THERMAL_BOARD;
    unsigned indices[CHANNELS];
    for (size_t i=0; i<CHANNELS; ++i) {
        unsigned found=(unsigned)count;
        for (unsigned j=0; j<count; ++j) {
            if (!readings[j].name) return N112_THERMAL_ARGUMENT;
            if (!equal(readings[j].name,routes[i].name)) continue;
            if (found!=count) return N112_THERMAL_DUPLICATE;
            if (readings[j].valid!=1 || readings[j].epoch!=epoch) return N112_THERMAL_STALE;
            found=j;
        }
        if (found==count) return N112_THERMAL_MISSING;
        indices[i]=found;
    }
    for (size_t i=0; i<CHANNELS; ++i) {
        const struct Route *r=&routes[i];
        out[i]=(struct N112Channel){r->code,readings[indices[i]].value,indices[i],r->shadow,r->info_only};
    }
    return N112_THERMAL_OK;
}

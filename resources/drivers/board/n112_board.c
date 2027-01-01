#include "n112_board.h"
struct SensorSpec { unsigned page, usage, channels; };
#include "n112_board_data.inc"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
static int same(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
const struct N112KeyLine *n112_key_line(unsigned key) {
    return key < COUNT(keys) ? keys + key : NULL;
}
int n112_keys_poll(const char *board, struct N112Keys *s, uint64_t now,
                   N112ReadPressed read, void *ctx, struct N112KeyChanges *out) {
    if (!same(board, "N112AP")) return N112_BOARD_MISMATCH;
    if (!s || !read || !out || s->initialized > 1 ||
        ((s->pending | s->stable) >> N112_KEY_COUNT)) return N112_BOARD_INVALID;
    if (s->initialized && now < s->last) return N112_BOARD_STALE;
    unsigned raw = 0;
    for (unsigned k = 0; k < COUNT(keys); ++k) {
        unsigned down = 2;
        if (s->initialized && s->since[k] > s->last) return N112_BOARD_INVALID;
        if (read(ctx, keys[k].pin, &down) || down > 1) return N112_BOARD_IO_ERROR;
        raw |= down << k;
    }
    unsigned before = s->initialized ? s->stable : raw;
    unsigned next = before;
    for (unsigned k = 0; k < COUNT(keys); ++k) {
        unsigned bit = 1u << k;
        if (!s->initialized || ((raw ^ s->pending) & bit)) s->since[k] = now;
        if (now - s->since[k] >= keys[k].delay) next = (next & ~bit) | (raw & bit);
    }
    s->pending = raw; s->stable = next; s->last = now; s->initialized = 1;
    out->pressed = next & ~before; out->released = before & ~next; out->down = next;
    return N112_BOARD_OK;
}
int n112_backlight_request(const char *board, unsigned enabled, unsigned level,
                           N112SetLuminance apply, void *ctx) {
    if (!same(board, "N112AP")) return N112_BOARD_MISMATCH;
    if (!apply || enabled > 1 || level > 65536 || (!enabled && level)) return N112_BOARD_INVALID;
    struct N112LightPoint request = { enabled, 0 };
    if (enabled) {
        unsigned bin = level >> 12, frac = level & 4095;
        request.luminance_q16 = curve[bin];
        if (frac) request.luminance_q16 += (unsigned)(((uint64_t)(curve[bin+1]-curve[bin])*frac + 2048) >> 12);
    }
    return apply(ctx, &request) ? N112_BOARD_IO_ERROR : N112_BOARD_OK;
}
int n112_bus_endpoint(const char *board, const char *path, const char *compatible,
                      const unsigned char *reg, size_t size, const struct N112BusEndpoint **out) {
    if (!same(board, "N112AP")) return N112_BOARD_MISMATCH;
    if (!out || !path || !compatible || !reg) return N112_BOARD_INVALID;
    for (size_t i = 0; i < COUNT(endpoints); ++i) {
        const struct N112BusEndpoint *e = endpoints + i;
        if (!same(e->path, path)) continue;
        if (!same(e->compatible, compatible) || size != e->length) return N112_BOARD_MISMATCH;
        for (size_t j = 0; j < size; ++j) if (reg[j] != e->descriptor[j]) return N112_BOARD_MISMATCH;
        *out = e;
        return N112_BOARD_OK;
    }
    return N112_BOARD_UNKNOWN;
}
int n112_driver_match(const char *board, const char *path, const char *compatible,
                      const char *provider, const char *io_class, const struct N112DriverMatch **out) {
    if (!same(board, "N112AP")) return N112_BOARD_MISMATCH;
    if (!path || !compatible || !provider || !out) return N112_BOARD_INVALID;
    const struct N112DriverMatch *found = NULL;
    for (size_t i = 0; i < COUNT(matches); ++i) {
        const struct N112DriverMatch *e = matches + i;
        if (!same(e->path,path) || !same(e->compatible,compatible) || !same(e->provider,provider) ||
            (io_class && !same(e->io_class,io_class))) continue;
        if (found) return N112_BOARD_AMBIGUOUS;
        found = e;
    }
    if (!found) return N112_BOARD_UNKNOWN;
    *out = found;
    return N112_BOARD_OK;
}

int n112_sensor_sample(const char *board, const char *transport, unsigned page, unsigned usage,
                       uint64_t timestamp, const int32_t *values, size_t count,
                       struct N112SensorStream *stream, struct N112SensorEvent *event) {
    if (!same(board,"N112AP") || !same(transport,"SPU")) return N112_BOARD_MISMATCH;
    if (!values || !stream || !event || !timestamp) return N112_BOARD_INVALID;
    for (unsigned i = 0; i < COUNT(sensors); ++i) {
        if (page != sensors[i].page || usage != sensors[i].usage) continue;
        if (count != sensors[i].channels || count > 3) return N112_BOARD_INVALID;
        if (timestamp <= stream->last[i]) return N112_BOARD_STALE;
        struct N112SensorEvent next = {timestamp, i, (unsigned)count, {0,0,0}};
        for (unsigned k = 0; k < count; ++k) next.raw[k] = values[k];
        *event = next; stream->last[i] = timestamp;
        return N112_BOARD_OK;
    }
    return N112_BOARD_UNKNOWN;
}

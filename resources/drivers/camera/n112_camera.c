#include "n112_camera.h"

struct Entry {
    unsigned position, sensor;
    const char *name, *format, *stream;
    unsigned width, height, sensor_width, sensor_height, crop_width, crop_height;
    unsigned min_fps, max_fps;
};
#include <n112_camera_modes.inc>

static int same(const char *a, const char *b) {
    while (*b && *a == *b) { ++a; ++b; }
    return *a == *b;
}

enum N112CameraStatus n112_camera_select(const struct N112CameraRequest *r,
                                         struct N112CameraMode *out, size_t out_size) {
    if (!r || !out || out_size < sizeof(*out) || !r->board || !r->isp_compatible ||
        !r->io_class || !r->name) return N112_CAM_ARGUMENT;
    if (!same(r->board, expected_board) || !same(r->isp_compatible, expected_isp) ||
        !same(r->io_class, expected_class) || r->sensor_type != expected_type)
        return N112_CAM_PLATFORM;
    int matched = 0;
    for (size_t i = 0; i < sizeof(entries)/sizeof(entries[0]); ++i) {
        const struct Entry *e = &entries[i];
        if (e->position != r->position || e->sensor != r->sensor_id) continue;
        matched = 1;
        if (!same(r->name, e->name)) continue;
        if (!r->fps || r->fps < e->min_fps || r->fps > e->max_fps) return N112_CAM_RATE;
        if (!e->width || !e->height || e->width > e->crop_width || e->height > e->crop_height ||
            e->crop_width > e->sensor_width || e->crop_height > e->sensor_height)
            return N112_CAM_GEOMETRY;
        *out = (struct N112CameraMode){e->format, e->stream, e->width, e->height,
            e->sensor_width, e->sensor_height, e->crop_width, e->crop_height, r->fps};
        return N112_CAM_OK;
    }
    return matched ? N112_CAM_FORMAT : N112_CAM_SENSOR;
}

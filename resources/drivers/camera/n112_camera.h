#ifndef N112_CAMERA_H
#define N112_CAMERA_H
#include <stddef.h>

/* Board-side format negotiation. No IORegistry, sensor I/O or ISP firmware loader.
 * All input strings must be NUL-terminated. Output strings have static lifetime. */
enum N112CameraPosition { N112_REAR = 1, N112_FRONT = 2 };
enum N112CameraStatus { N112_CAM_OK, N112_CAM_ARGUMENT, N112_CAM_PLATFORM,
                        N112_CAM_SENSOR, N112_CAM_FORMAT, N112_CAM_RATE, N112_CAM_GEOMETRY };
struct N112CameraRequest {
    const char *board, *isp_compatible, *io_class;
    unsigned sensor_type;  /* ISP node: not an individual sensor ID */
    unsigned position, sensor_id;
    const char *name;      /* AV preset name, or direct device format "720p120" */
    unsigned fps;
};
struct N112CameraMode {
    const char *device_format, *stream;
    unsigned width, height, sensor_width, sensor_height, crop_width, crop_height, fps;
};
/* On failure leave out untouched. out_size is the size of the structure in bytes,
 * not the size of a video frame. Success only describes a configuration. */
enum N112CameraStatus n112_camera_select(const struct N112CameraRequest *request,
                                         struct N112CameraMode *out, size_t out_size);
#endif

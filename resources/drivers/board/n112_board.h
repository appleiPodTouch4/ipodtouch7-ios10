#ifndef N112_BOARD_H
#define N112_BOARD_H
#include <stddef.h>
#include <stdint.h>

/* Freestanding N112 board glue. Backend calls must be serialized by the caller.
 * GPIO values are logical pressed/released after backend polarity conversion.
 * Time and delay fields use the same caller-defined ticks; no clock is assumed. */
enum N112Key { N112_HOME, N112_HOLD, N112_VOL_UP, N112_VOL_DOWN, N112_KEY_COUNT };
enum N112BoardResult { N112_BOARD_OK, N112_BOARD_INVALID, N112_BOARD_MISMATCH,
    N112_BOARD_IO_ERROR, N112_BOARD_STALE, N112_BOARD_UNKNOWN, N112_BOARD_AMBIGUOUS };
struct N112KeyLine { unsigned pin, irq_flags, delay, priority; };
struct N112Keys {
    uint64_t last, since[N112_KEY_COUNT];
    unsigned pending, stable, initialized;
};
struct N112KeyChanges { unsigned pressed, released, down; };
struct N112LightPoint { unsigned enabled, luminance_q16; };
struct N112BusEndpoint {
    const char *path, *compatible, *provider, *driver;
    const unsigned char *descriptor;
    unsigned length;
};
struct N112DriverMatch { const char *path, *compatible, *provider, *io_class, *bundle; };
typedef int (*N112ReadPressed)(void *context, unsigned pin, unsigned *pressed);
/* The backend applies panel-specific calibration and all thermal/power limits. */
typedef int (*N112SetLuminance)(void *context, const struct N112LightPoint *request);
const struct N112KeyLine *n112_key_line(unsigned key);
/* Initialize state to zero. First poll establishes baseline without fake presses. */
int n112_keys_poll(const char *board, struct N112Keys *state, uint64_t now,
                   N112ReadPressed read, void *context, struct N112KeyChanges *out);
/* enabled=0 requires level=0. Enabled level 0..65536 spans the 17-point product curve. */
int n112_backlight_request(const char *board, unsigned enabled, unsigned level,
                           N112SetLuminance apply, void *context);
/* The descriptor is the entire raw 'reg' property, not an inferred wire address. */
int n112_bus_endpoint(const char *board, const char *path, const char *compatible,
                       const unsigned char *reg, size_t size, const struct N112BusEndpoint **out);
/* Static candidates only. Never choose between several classes by dictionary order. */
int n112_driver_match(const char *board, const char *path, const char *compatible,
                       const char *provider, const char *io_class, const struct N112DriverMatch **out);
/* Raw HID samples are tagged, not scaled. Only the explicit SPU transport is accepted.
 * A zero-initialized stream records a separate monotonic timestamp per sensor. */
enum N112Sensor { N112_ACCEL, N112_GYRO, N112_COMPASS, N112_PRESSURE, N112_PROX, N112_SENSOR_COUNT };
struct N112SensorStream { uint64_t last[N112_SENSOR_COUNT]; };
struct N112SensorEvent { uint64_t timestamp; unsigned sensor, count; int32_t raw[3]; };
int n112_sensor_sample(const char *board, const char *transport, unsigned page, unsigned usage,
                       uint64_t timestamp, const int32_t *values, size_t count,
                       struct N112SensorStream *stream, struct N112SensorEvent *event);
#endif

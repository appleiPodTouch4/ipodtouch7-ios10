#ifndef N112_AUDIO_IO_H
#define N112_AUDIO_IO_H
#include "n112_audio.h"
#include <stddef.h>
#include <stdint.h>

/* Board/transport boundary. No register writes are inferred from Apple properties.
 * Callbacks execute synchronously, are serialized by the caller and must not reenter.
 * No power-up is requested until probe and prepare have succeeded for every endpoint. */
struct N112AudioPort {
    enum N112Role role;
    unsigned mca, irq, irq_flags;
    const unsigned char *route, *clock, *dma; /* 16, 8 and 128 opaque bytes */
    const unsigned char *speaker_config;     /* 20 bytes on CS35L19 only */
    const char *calibration, *rdc;           /* reference names, not default values */
};
struct N112AudioOps {
    int (*probe)(void *, const struct N112AudioBinding *, const struct N112AudioPort *);
    /* Backend must acquire hardware muted, validate per-device calibration and
     * thermal protection, and reject rates it does not support. No zero fallback. */
    int (*prepare)(void *, const struct N112AudioBinding *, const struct N112AudioPort *, unsigned rate);
    int (*start)(void *, enum N112Role);
    /* Return zero only when fully quiesced. Must tolerate partially prepared ports. */
    int (*release)(void *, enum N112Role);
};
enum N112IOResult { N112_IO_OK, N112_IO_ARG, N112_IO_BUSY, N112_IO_TOPOLOGY,
    N112_IO_RATE, N112_IO_PROBE, N112_IO_PREPARE, N112_IO_START, N112_IO_CLEANUP };
struct N112Stream {
    struct N112AudioOps ops;
    void *context;
    unsigned acquired, active, rate;
};
/* Zero initialize before first open. Codec always required. Secondary flags are
 * (1u << N112_SPEAKER) and (1u << N112_VOICE). Release failures must be retried. */
int n112_audio_open(struct N112Stream *, const char *board, const struct N112Node *, unsigned count,
                    unsigned secondary, unsigned rate, const struct N112AudioOps *, void *context);
int n112_audio_close(struct N112Stream *);

/* Optional mono processing on normalized PCM, not raw MCA/DMA bytes. Zero state
 * starts a new recording. Reinitialize on rate changes. Supports in-place I/O.
 * Coefficient order is a project convention, not verified against Apple's AU. */
struct N112MicFIR { unsigned rate; float history[3]; };
int n112_mic_filter(struct N112MicFIR *, unsigned rate, const float *input, float *output, size_t count);
#endif

#ifndef N112_AUDIO_H
#define N112_AUDIO_H

/* Hardware-independent board binding. All strings have static storage in the result.
 * The caller supplies the native N112 audio nodes, not prelinked memory addresses.
 * No kernel, bus or device I/O is performed here. */
struct N112Node {
    const char *path;
    const char *compatible;   /* first compatible string */
    unsigned virtual_bus;
    const unsigned char *descriptor;  /* raw reg for audio endpoints, not bus address ranges */
    unsigned descriptor_size;
};

enum N112Role { N112_CODEC, N112_SPEAKER, N112_VOICE, N112_ROLE_COUNT };
enum N112Status { N112_OK, N112_BAD_BOARD, N112_BAD_INPUT, N112_MISSING,
                  N112_CONFLICT, N112_WRONG_CHIP, N112_VIRTUAL, N112_BAD_DESCRIPTOR };

struct N112AudioBinding {
    const char *driver_id;
    const char *provider;
    const char *control;       /* null for the voice data service */
    const char *data;
    const char *data_bus;
    const unsigned char *control_descriptor;
    unsigned control_size;
    const unsigned char *data_descriptor;
    unsigned data_size;
};

/* On failure the output is left untouched, even when only the last route fails. */
enum N112Status n112_bind_audio(const char *board, const struct N112Node *nodes,
                                unsigned count, struct N112AudioBinding out[N112_ROLE_COUNT]);
#endif

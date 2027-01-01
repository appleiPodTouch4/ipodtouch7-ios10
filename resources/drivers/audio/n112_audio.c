#include "n112_audio.h"

struct ExpectedNode {
    const char *path, *compatible;
    const unsigned char *descriptor;
    unsigned descriptor_size;
};
/* Derived from two N112 native device trees and the 14G60 driver catalogs. */
#include "n112_routes.inc"

static int same(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

enum N112Status n112_bind_audio(const char *board, const struct N112Node *nodes,
                                unsigned count, struct N112AudioBinding out[N112_ROLE_COUNT]) {
    if (!same(board, "N112AP")) return N112_BAD_BOARD;
    if (!nodes || !out) return N112_BAD_INPUT;
    for (unsigned r = 0; r < sizeof(expected) / sizeof(expected[0]); ++r) {
        const struct N112Node *match = 0;
        for (unsigned n = 0; n < count; ++n) {
            const struct N112Node *node = &nodes[n];
            if (!node->path || !node->compatible) return N112_BAD_INPUT;
            if (!same(node->path, expected[r].path)) continue;
            if (match) return N112_CONFLICT;
            match = node;
        }
        if (!match) return N112_MISSING;
        if (match->virtual_bus) return N112_VIRTUAL;
        if (!same(match->compatible, expected[r].compatible)) return N112_WRONG_CHIP;
        /* N102 and N112 share endpoint names, but not the three audio-data layouts. */
        if (expected[r].descriptor_size) {
            if (!match->descriptor || match->descriptor_size != expected[r].descriptor_size)
                return N112_BAD_DESCRIPTOR;
            for (unsigned i = 0; i < expected[r].descriptor_size; ++i)
                if (match->descriptor[i] != expected[r].descriptor[i]) return N112_BAD_DESCRIPTOR;
        }
    }
    for (unsigned i = 0; i < N112_ROLE_COUNT; ++i) out[i] = bindings[i];
    return N112_OK;
}

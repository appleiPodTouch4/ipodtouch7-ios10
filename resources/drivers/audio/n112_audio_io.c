#include "n112_audio_io.h"
struct Filter { unsigned rate, length; float taps[4]; };
#include "n112_audio_ports.inc"
#define FLAG(r) (1u << (r))
#define ALL (FLAG(N112_ROLE_COUNT) - 1u)
static const struct Filter *filter_for(unsigned rate) {
    for (size_t i=0; i<sizeof(filters)/sizeof(*filters); ++i)
        if (rate==filters[i].rate) return &filters[i];
    return NULL;
}
int n112_mic_filter(struct N112MicFIR *s, unsigned rate, const float *in, float *out, size_t count) {
    if (!s || !in || !out || !count || count > SIZE_MAX / sizeof(float)) return N112_IO_ARG;
    const struct Filter *f=filter_for(rate);
    if (!f || (s->rate && s->rate!=rate)) return N112_IO_RATE;
    uintptr_t a=(uintptr_t)in, b=(uintptr_t)out;
    if (a!=b && (a>b?a-b:b-a)<count*sizeof(float)) return N112_IO_ARG;
    /* Validate the entire block before publishing even an in-place sample. */
    for (size_t i=0; i<count; ++i) if (!(in[i]>=-1 && in[i]<=1)) return N112_IO_ARG;
    for (unsigned i=0; i<3; ++i) if (!(s->history[i]>=-1 && s->history[i]<=1)) return N112_IO_ARG;
    s->rate=rate;
    for (size_t i=0; i<count; ++i) {
        float v=in[i], y=v*f->taps[0];
        for (unsigned j=1; j<f->length; ++j) y+=f->taps[j]*s->history[j-1];
        s->history[2]=s->history[1]; s->history[1]=s->history[0]; s->history[0]=v;
        out[i]=y>1?1:(y< -1?-1:y);
    }
    return N112_IO_OK;
}

/* Codec supplies the primary path. Bring up voice before the amplifier, and
 * release the amplifier first. Keep prerequisites alive if shutdown fails. */
static const enum N112Role order[]={N112_CODEC,N112_VOICE,N112_SPEAKER};
int n112_audio_close(struct N112Stream *s) {
    if (!s || (s->acquired & ~ALL) || (s->active & ~s->acquired) ||
        (s->acquired && !s->ops.release)) return N112_IO_ARG;
    for (unsigned i=N112_ROLE_COUNT; i>0; --i) {
        enum N112Role r=order[i-1];
        if (!(s->acquired & FLAG(r))) continue;
        if (s->ops.release(s->context,r)) return N112_IO_CLEANUP;
        s->acquired &= ~FLAG(r); s->active &= ~FLAG(r);
    }
    *s=(struct N112Stream){0};
    return N112_IO_OK;
}
int n112_audio_open(struct N112Stream *s, const char *board, const struct N112Node *nodes,
                    unsigned count, unsigned secondary, unsigned rate,
                    const struct N112AudioOps *ops, void *ctx) {
    if (!s || !ops || !ops->probe || !ops->prepare || !ops->start || !ops->release ||
        (secondary & ~(FLAG(N112_SPEAKER)|FLAG(N112_VOICE)))) return N112_IO_ARG;
    if (s->acquired || s->active) return N112_IO_BUSY;
    if (!filter_for(rate)) return N112_IO_RATE;
    struct N112AudioBinding bindings[N112_ROLE_COUNT];
    if (n112_bind_audio(board,nodes,count,bindings)!=N112_OK) return N112_IO_TOPOLOGY;
    const unsigned mask=secondary | FLAG(N112_CODEC);
    struct N112Stream next={*ops,ctx,0,0,rate};
    for (unsigned i=0; i<N112_ROLE_COUNT; ++i) {
        enum N112Role r=order[i];
        if ((mask & FLAG(r)) && next.ops.probe(ctx,&bindings[r],&ports[r])) return N112_IO_PROBE;
    }
    int failure=N112_IO_PREPARE;
    for (unsigned i=0; i<N112_ROLE_COUNT; ++i) {
        enum N112Role r=order[i];
        if (!(mask & FLAG(r))) continue;
        next.acquired |= FLAG(r);
        if (next.ops.prepare(ctx,&bindings[r],&ports[r],rate)) goto rollback;
    }
    failure=N112_IO_START;
    for (unsigned i=0; i<N112_ROLE_COUNT; ++i) {
        enum N112Role r=order[i];
        if (!(mask & FLAG(r))) continue;
        if (next.ops.start(ctx,r)) goto rollback;
        next.active |= FLAG(r);
    }
    *s=next;
    return N112_IO_OK;
rollback:
    if (n112_audio_close(&next)!=N112_IO_OK) { *s=next; return N112_IO_CLEANUP; }
    return failure;
}

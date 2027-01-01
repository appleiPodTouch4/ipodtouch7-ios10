#include "n112_touch.h"
#include "n112_board.h"
#include "n112_touch_data.inc"

static int same(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
int n112_touch_bind(struct N112TouchStream *s, const struct N112TouchDevice *d) {
    if (!s || !d) return N112_TOUCH_ARGUMENT;
    if (s->resource) return N112_TOUCH_BUSY;
    const struct N112BusEndpoint *e;
    const struct N112DriverMatch *m;
    if (!same(d->path,touch_path) || !same(d->merge_key,merge_key) ||
        d->irq != touch_irq || d->irq_flags != touch_flags ||
        n112_bus_endpoint(d->board,d->path,d->compatible,d->reg,d->reg_size,&e) ||
        !same(e->provider,d->provider) ||
        n112_driver_match(d->board,d->path,d->compatible,d->provider,resource.service,&m) ||
        !same(e->driver,m->bundle) || !same(m->bundle,owner)) return N112_TOUCH_DEVICE;
    *s=(struct N112TouchStream){.resource=&resource};
    return N112_TOUCH_OK;
}
static const struct N112Contact *lookup(const struct N112Contact *p, size_t n, uint32_t id) {
    for (size_t i=0; i<n; ++i) if (p[i].id==id) return p+i;
    return NULL;
}
static void append(struct N112TouchBatch *b, const struct N112Contact *p, enum N112Phase phase) {
    unsigned x=(p->x_q16*(resource.width-1u)+32768u)>>16;
    unsigned y=(p->y_q16*(resource.height-1u)+32768u)>>16;
    b->events[b->count++]=(struct N112TouchEvent){p->id,x,y,phase};
}
static int update(struct N112TouchStream *s, uint64_t now, const struct N112Contact *p,
                  size_t n, struct N112TouchBatch *out, int disconnect) {
    if (!s || !out || (n && !p) || n>N112_CONTACTS || s->count>N112_CONTACTS) return N112_TOUCH_ARGUMENT;
    if (s->resource!=&resource) return N112_TOUCH_DEVICE;
    if (now<=s->last) return N112_TOUCH_STALE;
    struct N112TouchStream next={.resource=&resource,.last=now,.count=(unsigned)n};
    for (size_t i=0; i<n; ++i) {
        if (p[i].x_q16>65536 || p[i].y_q16>65536) return N112_TOUCH_ARGUMENT;
        if (lookup(p,i,p[i].id)) return N112_TOUCH_DUPLICATE;
        next.contacts[i]=p[i];
    }
    struct N112TouchBatch b={.timestamp=now};
    /* Retire previous IDs before handing their slots to new contacts. */
    for (size_t i=0; i<s->count; ++i) {
        const struct N112Contact *old=s->contacts+i;
        if (!lookup(p,n,old->id)) append(&b,old,disconnect ? N112_CANCEL : N112_UP);
    }
    for (size_t i=0; i<n; ++i) {
        const struct N112Contact *old=lookup(s->contacts,s->count,p[i].id);
        if (!old) append(&b,p+i,N112_DOWN);
        else if (old->x_q16!=p[i].x_q16 || old->y_q16!=p[i].y_q16) append(&b,p+i,N112_MOVE);
    }
    if (disconnect) *s=(struct N112TouchStream){0};
    else *s=next;
    *out=b;
    return N112_TOUCH_OK;
}
int n112_touch_frame(struct N112TouchStream *s, uint64_t now, const struct N112Contact *p,
                     size_t n, struct N112TouchBatch *out) {
    return update(s,now,p,n,out,0);
}
int n112_touch_disconnect(struct N112TouchStream *s, uint64_t now, struct N112TouchBatch *out) {
    return update(s,now,NULL,0,out,1);
}

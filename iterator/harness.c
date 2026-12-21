#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <inttypes.h>

#include "samples.h"

/* SP-relative scratch belongs to the assembler; caller frames are private and disjoint. */
struct owner { uint64_t start,end; uint32_t slots[7]; };
struct option { uint32_t tag,payload; };
struct test_storage {
    uint64_t g1;
    struct owner window;
    uint64_t g2;
    struct option output;
    uint64_t g3;
};
_Static_assert(sizeof(void *)==8&&sizeof(size_t)==8&&sizeof(uint64_t)==8,"64-bit LP64");
_Static_assert(__BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"little endian");
_Static_assert(sizeof(struct owner)==48&&_Alignof(struct owner)==8,"owner layout");
_Static_assert(offsetof(struct owner,start)==0&&offsetof(struct owner,end)==8&&offsetof(struct owner,slots)==16,"owner geometry");
_Static_assert(sizeof(((struct owner *)0)->slots)==28,"slot geometry");
_Static_assert(sizeof(struct option)==8&&_Alignof(struct option)==4,"Option layout");
_Static_assert(offsetof(struct option,tag)==0&&offsetof(struct option,payload)==4,"Option geometry");

extern struct option *k9_next_u32(struct owner *, struct option *);

static unsigned calls,somes,nones;
static int compare_call(struct test_storage *p, unsigned should_some) {
    const unsigned char *bytes=(const unsigned char*)p;
    unsigned char before[sizeof *p];
    memcpy(before,p,sizeof before);
    const uint64_t start = p->window.start, end=p->window.end;
    const uint32_t expected = should_some ? p->window.slots[start] : 0;
    const struct option *a=k9_next_u32(&p->window,&p->output);
    calls++;
    if(a!=&p->output||p->output.tag!=should_some||p->window.end!=end||
       p->window.start!=start+should_some) return 2;
    if(should_some){
        somes++; if(p->output.payload!=expected) return 3;
    } else {
        nones++;
    }
    for(size_t i=0;i<sizeof before;i++){
        if(should_some&&i>=offsetof(struct test_storage,window)&&i<offsetof(struct test_storage,window)+8) continue;
        if(i>=offsetof(struct test_storage,output)&&i<offsetof(struct test_storage,output)+(should_some?8:4)) continue;
        if(bytes[i]!=before[i]) return 4;
    }
    return 0;
}
int main(void) {
    struct test_storage state;
    for(unsigned u=0;u<37;u++){
        for(unsigned skip=0;skip<=7;skip++){
            memset(&state,0xa5,sizeof state);
            state.window.start=0; state.window.end=7;
            memcpy(state.window.slots,samples[u],sizeof state.window.slots);
            for(unsigned k=0;k<=skip;k++){
                const uint64_t previous=state.window.start;
                const int rc=compare_call(&state,k<7);
                if(rc){fprintf(stderr,"differential failure code=%d case=%u skip=%u k=%u\n",rc,u,skip,k);return rc;}
                if(k==skip){
                    printf("%" PRIu64 "\n%" PRIu32 "\n%" PRIu32 "\n%" PRIu64 "\n",
                           7-previous,state.output.tag,state.output.tag?state.output.payload:0,7-state.window.start);
                }
            }
        }
    }
    if(calls!=1332||somes!=1295||nones!=37||ferror(stdout)) return 5;

    /* Four supplementary boundary cases, outside K6's 1,184 golden stream. */
    struct {uint64_t s,e; unsigned tag;} extra[]={
        {2,3,1},{2,2,0},{UINT64_C(0x100000001),7,0},{UINT64_MAX,7,0}
    };
    for(unsigned i=0;i<sizeof extra/sizeof extra[0];i++){
        memset(&state,0xa5,sizeof state);
        state.window.start=extra[i].s;state.window.end=extra[i].e;
        memcpy(state.window.slots,samples[0],sizeof state.window.slots);
        if(compare_call(&state,extra[i].tag)) return 6;
    }
    if(fflush(stdout)) return 7;
    return 0;
}

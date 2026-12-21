/* Real source-lowered functions come from k9/scalar.s and K10 lifecycle.s. */
#define main k9_archive_driver
#include "harness.c"
#undef main
#include "edges.h"

extern struct owner *k10_into_iter(const uint32_t *, struct owner *);
extern uint64_t k10_drop_iter(struct owner *);
extern uint32_t l2_scalar(uint32_t, uint32_t);

static int make_owner(struct test_storage *p,const uint32_t data[7]){
    uint32_t source[7];
    memcpy(source,data,sizeof source);
    memset(p,0xa5,sizeof *p);
    unsigned char expected[sizeof *p];
    memcpy(expected,p,sizeof expected);
    uint64_t start=0,end=7;
    memcpy(expected+offsetof(struct test_storage,window),&start,sizeof start);
    memcpy(expected+offsetof(struct test_storage,window)+8,&end,sizeof end);
    memcpy(expected+offsetof(struct test_storage,window)+16,data,sizeof source);
    if(k10_into_iter(source,&p->window)!=&p->window) return 11;
    if(memcmp(p,expected,sizeof expected)||memcmp(source,data,sizeof source)) return 12;
    for(size_t i=0;i<7;i++) source[i]=~data[i];
    /* Preserve the mutation in the caller so later reads test actual ownership transfer. */
    __asm__ volatile("" : : "m"(source) : "memory");
    if(memcmp(p->window.slots,data,sizeof source))return 13;
    return 0;
}
static int destroy_owner(struct test_storage *p){
    unsigned char expected[sizeof *p];
    memcpy(expected,p,sizeof expected);
    const uint64_t end=p->window.end;
    memcpy(expected+offsetof(struct test_storage,window),&end,sizeof end);
    if(k10_drop_iter(&p->window)!=0) return 14;
    if(memcmp(p,expected,sizeof expected)) return 15;
    return 0;
}
static int nested(int alias){
    struct test_storage outer,inner_storage;
    struct test_storage *inner=alias?&outer:&inner_storage;
    if(make_owner(&outer,edges))return 16;
    for(unsigned row=0;row<=7;row++){
        if(compare_call(&outer,row<7))return 17;
        if(row==7)break;
        uint32_t a=outer.output.payload;
        unsigned char saved[sizeof outer];
        memcpy(saved,&outer,sizeof saved);
        if(make_owner(inner,edges))return 18;
        for(unsigned col=0;col<=7;col++){
            if(compare_call(inner,col<7))return 19;
            if(col<7)printf("%" PRIu32 "\n",l2_scalar(a,inner->output.payload));
        }
        if(destroy_owner(inner))return 20;
        if(memcmp(&outer,saved,sizeof saved)){fprintf(stderr,"nested owner alias/write was detected\n");return 21;}
    }
    return destroy_owner(&outer);
}
int main(int argc,char **argv){
    if(argc==2 && !strcmp(argv[1],"alias"))return nested(1);
    if(argc!=1)return 2;
    unsigned early=0,empty=0;
    for(unsigned u=0;u<37;u++){
        for(unsigned skip=0;skip<=7;skip++){
            struct test_storage owner;
            int result=make_owner(&owner,samples[u]); if(result)return result;
            for(unsigned k=0;k<=skip;k++){
                const uint64_t previous=owner.window.start;
                result=compare_call(&owner,k<7); if(result)return result;
                if(k==skip) printf("%" PRIu64 "\n%" PRIu32 "\n%" PRIu32 "\n%" PRIu64 "\n",
                   7-previous,owner.output.tag,owner.output.tag?owner.output.payload:0,7-owner.window.start);
            }
            if(owner.window.start<owner.window.end)early++;else empty++;
            result=destroy_owner(&owner);if(result)return result;
        }
    }
    if(calls!=1332||somes!=1295||nones!=37||early!=222||empty!=74)return 22;
    int result=nested(0);if(result)return result;
    if(fflush(stdout))return 23;
    return 0;
}

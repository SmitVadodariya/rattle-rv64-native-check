#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "edges.h"
#include "stream.h"

struct owner {uint64_t start,end;uint32_t slots[7];};
struct option {uint32_t tag,value;};
_Static_assert(sizeof(struct owner)==48&&offsetof(struct owner,slots)==16,"private iterator LP64 adapter");
_Static_assert(sizeof(struct option)==8,"private Option");
extern struct owner *k10_into_iter(const uint32_t *,struct owner *);
extern struct option *k9_next_u32(struct owner *,struct option *);
extern uint64_t k10_drop_iter(struct owner *);
extern uint32_t l2_scalar(uint32_t,uint32_t);
extern void rv64_k18_display_u32(uint32_t);
extern void rv64_k18_invalid_room(void);
extern void rv64_k18_invalid_radix(void);
static void check(int ok,const char *at){if(!ok){fprintf(stderr,"K18 fixture failed: %s\n",at);exit(1);}}
static unsigned spelled;
/* Harness owns input values only. It cannot feed digit bytes, sign, prefix,
 * newline, formatting, buffering, or loop termination data to this API. */
static void print_real(uint32_t n){rv64_k18_display_u32(n);++spelled;}
static uint32_t next_num(uint32_t *s){*s=*s*UINT32_C(1664525)+UINT32_C(1013904223);return *s;}
static void edges_real(void){
    struct owner a,b;
    struct option av,bv;
    unsigned outer=0,result=0;
    check(k10_into_iter(edges,&a)==&a,"original outer owner");
    for(;;){
        check(k9_next_u32(&a,&av)==&av&&av.tag<=1,"outer result");
        if(!av.tag)break;
        check(++outer<=7,"outer bound");
        const struct owner old=a;
        check(k10_into_iter(edges,&b)==&b,"independent original inner owner");
        unsigned inner=0;
        for(;;){
            check(k9_next_u32(&b,&bv)==&bv&&bv.tag<=1,"inner result");
            if(!bv.tag)break;
            check(++inner<=7,"inner bound");
            print_real(l2_scalar(av.value,bv.value)); result++;
        }
        check(inner==7&&k10_drop_iter(&b)==0,"original inner release");
        check(a.start==old.start&&a.end==old.end&&!memcmp(a.slots,old.slots,sizeof a.slots),"nested owner unchanged");
    }
    check(outer==7&&result==49&&k10_drop_iter(&a)==0,"original outer release");
}

static void boundary_cases(void) {
    const uint32_t explicit[]={0,INT32_MAX,UINT32_MAX,UINT32_MAX-1u,UINT32_C(2147483648),1};
    for(unsigned i=0;i<sizeof explicit/sizeof explicit[0];i++)print_real(explicit[i]);
    for(uint64_t p=10;p<=UINT32_MAX;p*=10){
        print_real((uint32_t)p-1);
        print_real((uint32_t)p);
        print_real((uint32_t)p+1);
    }
    uint32_t seed=64u;
    for(unsigned i=0;i<4096;i++)print_real(next_num(&seed));
}
int main(int argc,char **argv){
    if(argc==2 && strcmp(argv[1],"boundary")){
        if(!strcmp(argv[1],"before"))rv64_k18_display_u32(0);
        rv64_stream_start();
        if(!strcmp(argv[1],"after")){(void)rv64_stream_leave(0);rv64_k18_display_u32(UINT32_MAX);}
        else if(!strcmp(argv[1],"full"))rv64_k18_display_u32(1);
        else if(!strcmp(argv[1],"room"))rv64_k18_invalid_room();
        else if(!strcmp(argv[1],"radix"))rv64_k18_invalid_radix();
        else return 5;
        return 6;
    }
    rv64_stream_start();
    if(argc==2){
        boundary_cases();
        check(spelled==4129,"boundary exhaustiveness");
    }else{
        edges_real();
        uint32_t seed=39;
        for(unsigned i=0;i<65536;i++){uint32_t a=next_num(&seed),b=next_num(&seed);print_real(l2_scalar(a,b));}
        check(spelled==65585,"original numeric input count");
    }
    check(rv64_stream_leave(0)==0&&rv64_stream_state()==0,"actual stream teardown");
    fprintf(stderr,"original_display_print_values=%u\n",spelled);
    return 0;
}

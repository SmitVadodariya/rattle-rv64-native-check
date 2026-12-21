#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "edges.h"
#include "stream.h"

struct owner {uint64_t start,end;uint32_t slots[7];};
struct option {uint32_t tag,value;};
struct chars {unsigned char before,window[48],newline;};
_Static_assert(sizeof(struct owner)==48&&offsetof(struct owner,slots)==16,"private iterator LP64 adapter");
_Static_assert(sizeof(struct option)==8,"private Option");
_Static_assert(sizeof(struct chars)==50&&offsetof(struct chars,newline)==49,"contiguous digit/newline buffer");

extern struct owner *k10_into_iter(const uint32_t *,struct owner *);
extern struct option *k9_next_u32(struct owner *,struct option *);
extern uint64_t k10_drop_iter(struct owner *);
extern uint32_t l2_scalar(uint32_t,uint32_t);
extern uint32_t rattle_spell_lp64(unsigned char *,uint32_t,uint64_t);

static void check(int ok,const char *at){if(!ok){fprintf(stderr,"composition failed: %s\n",at);exit(1);}}
static unsigned spelled;

static unsigned span(struct chars *r,uint64_t n,uint32_t end){
    memset(r,0xd3,sizeof *r);
    check((uintptr_t)(r->window)>UINT32_MAX,"real pointer above 32-bit boundary");
    const uint32_t start=rattle_spell_lp64(r->window,end,n);
    check(start<end&&end<=48&&r->before==0xd3&&r->newline==0xd3,"decimal guards/extent");
    for(uint32_t i=0;i<start;i++)check(r->window[i]==0xd3,"prefix guard");
    for(uint32_t i=end;i<48;i++)check(r->window[i]==0xd3,"suffix guard");
    check(end-start==1||r->window[start]!='0',"minimal spelling");
    uint64_t recovered=0;
    for(uint32_t i=start;i<end;i++){
        const uint64_t digit=(unsigned char)(r->window[i]-'0');
        check(digit<=9&&recovered<=(UINT64_MAX-digit)/10u,"digit and numerical bounds");
        recovered=recovered*10u+digit;
    }
    check(recovered==n,"independent numeric parse");
    return start;
}
static void print_real(uint64_t n){
    struct chars f;unsigned i=span(&f,n,48);
    const unsigned char newline='\n'; /* The literal source pool/whole entry is not yet used. */
    check(rv64_stream_hole(f.window+i,48-i,&newline,1)==0,"authentic Printer finish and Stream");
    spelled++;
}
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
int main(int argc,char **argv){
    if(argc==2){
        struct chars f;
        if(!strcmp(argv[1],"short"))(void)rattle_spell_lp64(f.window,19,0);
        else if(!strcmp(argv[1],"long"))(void)rattle_spell_lp64(f.window,49,0);
        else if(!strcmp(argv[1],"null"))(void)rattle_spell_lp64(NULL,48,0);
        else return 5;
        return 6; /* an invalid window should never have returned */
    }
    struct chars f;
    const uint32_t ends[]={20,21,33,47,48};
    uint64_t values[577]={0,1,UINT64_MAX,UINT64_MAX-1u,10000,9999,2147483647,4294967295};
    unsigned count=8;
    for(uint64_t p=10;;p*=10){
        values[count++]=p-1;values[count++]=p;values[count++]=p+1;
        if(p>UINT64_MAX/10)break;
    }
    uint64_t r=13243546;
    for(unsigned i=0;i<512;i++){r=r*UINT64_C(6364136223846793005)+UINT64_C(1442695040888963407);values[count++]=r;}
    for(unsigned i=0;i<count;i++)for(unsigned p=0;p<sizeof ends/sizeof ends[0];p++)(void)span(&f,values[i],ends[p]);
    rv64_stream_start();
    edges_real();
    uint32_t seed=39;
    for(unsigned i=0;i<65536;i++){uint32_t a=next_num(&seed),b=next_num(&seed);print_real(l2_scalar(a,b));}
    check(rv64_stream_leave(0)==0&&rv64_stream_state()==0,"actual Stream leave/flush");
    check(spelled==65585,"numeric output count");
    fprintf(stderr,"original_decimal_store_bounds_and_numeric_checks=%u scoped_output_lines=%u edge_pairs_using_original_lifecycle=49\n",count*5,spelled);
    return 0;
}

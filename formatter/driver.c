#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "edges.h"
#include "rv64-formatter.h"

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
extern uint64_t rattle_write_direct_lp64(uint32_t,const unsigned char *,uint32_t);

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

static void set_fmt_frame(struct rv64_fmt_frame *f) {memset(f,0xd3,sizeof *f);}
static void fmt_witness(uint64_t start,uint64_t off,uint64_t n,uint64_t soff,uint64_t m,unsigned error) {
    struct rv64_fmt_frame f,original;
    set_fmt_frame(&f);
    /* Includes NUL and high ASCII DEL; do not use C strlen semantics. */
    for(unsigned j=0;j<128;j++){f.text[j]=(unsigned char)(j%128);f.tail[j]=(unsigned char)((j*17)%128);}
    original=f;
    check(rv64_fmt_fit(&f,off,n,soff,m,start,error?4:0)==start+(error?0:n+m),"actual batch length and error suffix");
    for(unsigned j=0;j<128;j++){
        unsigned char want=0;
        if(j<start)want=(unsigned char)('A'+j%26);
        else if(!error&&j-start<n)want=original.text[off+j-start];
        else if(!error&&j-start-n<m)want=original.tail[soff+j-start-n];
        check(f.batch[j]==want,"full batch byte oracle");
    }
    check(f.before==0xd3&&f.separator==0xd3&&f.separator2==0xd3&&f.after==0xd3,"outside-frame guards");
    check(!memcmp(f.text,original.text,128)&&!memcmp(f.tail,original.tail,128),"source spans unchanged");
}
static void fmt_invalid(const char *name) {
    struct rv64_fmt_frame f;memset(&f,0,sizeof f);
    if(!strcmp(name,"text-overflow"))rv64_fmt_fit(&f,0,128,128,0,1,0);
    else if(!strcmp(name,"suffix-overflow"))rv64_fmt_fit(&f,0,126,0,3,0,0);
    else if(!strcmp(name,"bounds"))rv64_fmt_fit(&f,127,2,128,0,0,0);
    else if(!strcmp(name,"wide-tail"))rv64_fmt_fit(&f,128,0,UINT64_C(0x100000001),1,0,0);
    else if(!strcmp(name,"wide-start"))rv64_fmt_fit(&f,0,0,0,0,UINT64_C(0x100000000),0);
    else if(!strcmp(name,"wide-length"))rv64_fmt_fit(&f,0,UINT64_MAX,0,0,0,0);
    else if(!strcmp(name,"invalid-ascii")){f.text[0]=254;rv64_fmt_fit(&f,0,1,0,0,0,0);}
    else if(!strcmp(name,"nonplain"))rv64_fmt_fit(&f,0,1,0,0,0,1);
    else if(!strcmp(name,"depth"))rv64_fmt_fit(&f,0,1,0,0,0,2);
    else if(!strcmp(name,"negative"))rv64_fmt_fit(&f,0,1,0,0,0,3);
    else if(!strcmp(name,"null-frame"))rv64_fmt_fit(NULL,0,0,0,0,0,0);
    else exit(5);
}
static void validate_plain_formatter(void){
    const uint64_t counts[]={0,1,2,UINT32_MAX,UINT64_C(0x100000000),UINT64_MAX};
    unsigned option_checks=0;
    for(unsigned d=0;d<6;d++){
        uint64_t got;
        check(rv64_fmt_count(counts[d],&got)==(counts[d]!=0)&&got==(counts[d]?counts[d]-1:0),
              "original Count::get u64 payload and tag");
        for(unsigned w=0;w<6;w++)for(unsigned p=0;p<6;p++)for(unsigned flags=0;flags<8;flags++)for(unsigned place=0;place<8;place++){
            const int want=counts[d]==0&&counts[w]==0&&counts[p]==0&&flags==0;
            check(rv64_fmt_plain(counts[d],flags&1,(flags>>1)&1,counts[w],counts[p],flags>>2,place)==want,
                  "original Formatter::is_plain u64 depth/options");
            option_checks++;
        }
    }
    check(rv64_fmt_saturating_add(UINT32_MAX,1)==UINT64_C(0x100000000),"LP64 addition above u32");
    check(rv64_fmt_saturating_add(UINT64_MAX-9,8)==UINT64_MAX-1,"near-u64 addition");
    check(rv64_fmt_saturating_add(UINT64_MAX-9,10)==UINT64_MAX,"u64 saturation");
    check(rv64_fmt_saturating_add(UINT64_MAX,UINT64_MAX)==UINT64_MAX,"u64 saturation wraps never");
    unsigned frame_checks=0;
    for(unsigned start=0;start<=128;start++)
        for(unsigned pass=0;pass<6;pass++){
            unsigned room=128-start;
            unsigned n=(pass==0)?0:(pass==1?room:(13u*start+31u*pass)%(room+1));
            unsigned m=(pass==0)?0:(pass==2?room-n:(17u*start+7u*pass)%(room-n+1));
            fmt_witness(start,128-n,n,128-m,m,0);
            fmt_witness(start,128-n,n,128-m,m,1);
            frame_checks+=2;
        }
    fprintf(stderr,"original_formatter_option_cases=%u actual_batch_cases=%u lp64_arithmetic_cases=4\n",option_checks,frame_checks);
}

static void print_real(uint64_t n){
    struct chars f;unsigned i=span(&f,n,48);
    struct rv64_fmt_frame b;set_fmt_frame(&b);
    const unsigned off=87u, nbytes=48u-i;
    for(unsigned j=0;j<nbytes;j++)b.text[off+j]=f.window[i+j];
    b.tail[127]='\n'; /* Fixture's literal pool / outer entry is still open. */
    check((uintptr_t)&b>UINT32_MAX,"actual LP64 caller-owned formatter frame");
    check(rv64_fmt_fit(&b,off,nbytes,127u,1u,0,0)==nbytes+1u,"original plain formatter batch");
    check(b.before==0xd3&&b.separator==0xd3&&b.separator2==0xd3&&b.after==0xd3,"all guard bytes intact");
    check(rattle_write_direct_lp64(1,b.batch,nbytes+1u)==0,"original byte writer");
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
        else fmt_invalid(argv[1]);
        return 6; /* an invalid window should never have returned */
    }
    validate_plain_formatter();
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
    edges_real();
    uint32_t seed=39;
    for(unsigned i=0;i<65536;i++){uint32_t a=next_num(&seed),b=next_num(&seed);print_real(l2_scalar(a,b));}
    check(spelled==65585,"numeric output count");
    fprintf(stderr,"original_decimal_store_bounds_and_numeric_checks=%u scoped_output_lines=%u edge_pairs_using_original_lifecycle=49\n",count*5,spelled);
    return 0;
}

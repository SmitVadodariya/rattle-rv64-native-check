#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>
#include "stream.h"

extern uint64_t rv64_k17_raw_write_receipt(unsigned);

static void check(int b,const char *what){
    if(!b){fprintf(stderr,"FAIL: %s (state=%llu)\n",what,(unsigned long long)rv64_stream_state());_Exit(101);}
}
static uint64_t state(unsigned filled, unsigned lo, unsigned hi, unsigned buffering){
    return (uint64_t)filled|(uint64_t)lo<<8|(uint64_t)hi<<24|(uint64_t)buffering<<48;
}
static void mark(unsigned n){
    unsigned char signal_byte;
    fprintf(stderr,"step %u\n",n);
    check(fflush(stderr)==0,"stderr fixture marker");
    check(read(0,&signal_byte,1)==1&&signal_byte=='!',"stdin acknowledgement");
}
static uint32_t hole(const char *s,size_t n,const char *tail,size_t m) {
    return rv64_stream_hole((const unsigned char *)s,n,(const unsigned char *)tail,m);
}
static int phase(void){
    unsigned char p[1000],q[29];
    memset(p,'P',sizeof p);memset(q,'Q',sizeof q);
    check((uintptr_t)p>UINT32_MAX,"actual wide incoming user buffer");
    rv64_stream_start();
    check(rv64_stream_write(NULL,0)==0,"empty write before phase");
    check(hole("alpha",5,NULL,0)==0&&rv64_stream_state()==state(1,0,5,1),"buffer alpha");
    mark(1);
    check(hole("+beta",5,"\n",1)==0&&rv64_stream_state()==state(0,0,0,1),"newline flush");
    mark(2);
    check(hole("gamma",5,NULL,0)==0&&rv64_stream_state()==state(1,0,5,1),"buffer gamma");
    mark(3);
    check(rv64_stream_flush()==0&&rv64_stream_state()==state(0,0,0,1),"explicit flush");
    mark(4);
    check(rv64_stream_write(p,sizeof p)==0&&rv64_stream_state()==state(1,0,1000,1),"fill 1000");
    mark(5);
    check(rv64_stream_write(q,sizeof q)==0&&rv64_stream_state()==state(1,0,29,1),"1024-byte rollover");
    mark(6);
    check(hole("tail",4,NULL,0)==0&&rv64_stream_state()==state(1,0,33,1),"add tail");
    mark(7);
    const unsigned status=rv64_stream_leave(0);
    check(status==0&&rv64_stream_state()==state(0,0,0,0),"EOF flush and stop");
    return (int)status;
}
static void prepare_pending(void){
    rv64_stream_start();
    check(hole("pending",7,NULL,0)==0&&rv64_stream_state()==state(1,0,7,1),"store pending");
}
static int full(void){
    prepare_pending();
    check(rv64_stream_flush()==ENOSPC&&rv64_stream_state()==state(1,0,7,1),"real ENOSPC keeps bytes pending");
    const int r=(int)rv64_stream_leave(37);
    if(r!=37)return 102;
    static const char msg[]="ENOSPC-preserved-status-and-pending\n";
    if(write(2,msg,sizeof msg-1u)!=(ssize_t)(sizeof msg-1u))return 103;
    return r;
}
static int eagain(void){
    prepare_pending();
    check(rv64_stream_flush()==EAGAIN&&rv64_stream_state()==state(1,0,7,1),"real EAGAIN keeps bytes pending");
    mark(1);
    check(rv64_stream_flush()==0&&rv64_stream_state()==state(0,0,0,1),"retry drains pending exactly once");
    mark(2);
    return (int)rv64_stream_leave(0);
}
static volatile sig_atomic_t signaled;
static void saw_alarm(int signo){
    (void)signo;
    const int saved=errno;
    signaled=1;
    if(write(2,"INTERRUPTED\n",12)!=12)_exit(104);
    errno=saved;
}
static int eintr(void){
    prepare_pending();
    struct sigaction sa;
    memset(&sa,0,sizeof sa);
    sa.sa_handler=saw_alarm;
    check(sigemptyset(&sa.sa_mask)==0&&sigaction(SIGALRM,&sa,NULL)==0,"nonrestart alarm handler");
    mark(1);
    const struct itimerval timer={{0,0},{0,250000}};
    check(setitimer(ITIMER_REAL,&timer,NULL)==0,"arm interrupt");
    check(rv64_stream_flush()==0&&signaled&&rv64_stream_state()==state(0,0,0,1),"retry after delivery");
    check(rv64_k17_raw_write_receipt(0)==2&&rv64_k17_raw_write_receipt(1)==1&&
          rv64_k17_raw_write_receipt(2)==7&&rv64_k17_raw_write_receipt(3)==7&&
          rv64_k17_raw_write_receipt(4)==1,
          "two real writes, one raw -EINTR, exact retry slice");
    mark(2);
    return (int)rv64_stream_leave(0);
}
static int reject(const char *name) {
    static const unsigned char bad[]={128};
    if(strcmp(name,"before")==0)(void)rv64_stream_flush();
    rv64_stream_start();
    if(!strcmp(name,"after")){(void)rv64_stream_leave(0);(void)rv64_stream_flush();}
    else if(!strcmp(name,"double"))rv64_stream_start();
    else if(!strcmp(name,"oversize"))(void)rv64_stream_write(bad,UINT64_MAX);
    else if(!strcmp(name,"hole-overflow"))(void)rv64_stream_hole(bad,128,bad,1);
    else if(!strcmp(name,"nonascii"))(void)rv64_stream_hole(bad,1,NULL,0);
    else if(!strcmp(name,"exit-code"))(void)rv64_stream_leave(256);
    else if(!strcmp(name,"null-span"))(void)rv64_stream_write(NULL,1);
    else return 5;
    return 6;
}
int main(int argc,char **argv){
    if(argc!=2)return 4;
    if(!strcmp(argv[1],"phase"))return phase();
    if(!strcmp(argv[1],"full"))return full();
    if(!strcmp(argv[1],"eagain"))return eagain();
    if(!strcmp(argv[1],"eintr"))return eintr();
    return reject(argv[1]);
}

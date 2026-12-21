#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__riscv) || __riscv_xlen != 64
#error "This gate requires a Linux RV64 ELF"
#endif
_Static_assert(SYS_write == 64 && sizeof(uintptr_t)==8, "unexpected target syscall/LP64 ABI");

extern uint64_t rattle_write_direct_lp64(uint32_t,const unsigned char *,uint32_t);

static unsigned calls, intr_count;
static uint64_t prev_count, last_count;
static uintptr_t prev_ptr, last_ptr;

/* The only output primitive used by the source-derived guest; return raw
 * Linux register contents without libc errno conversion or a retry loop. */
int64_t write_linux_stdout_boundary(uint64_t fd,uint64_t addr,uint64_t len){
    register uint64_t a0 __asm__("a0")=fd;
    register uint64_t a1 __asm__("a1")=addr;
    register uint64_t a2 __asm__("a2")=len;
    register uint64_t a7 __asm__("a7")=SYS_write;
    __asm__ volatile("ecall":"+r"(a0):"r"(a1),"r"(a2),"r"(a7):"memory");
    const int64_t rc=(int64_t)a0;
    calls++;if(rc==-EINTR)intr_count++;
    prev_count=last_count; prev_ptr=last_ptr; last_count=len; last_ptr=(uintptr_t)addr;
    return rc;
}
static void die(const char *at){
    fprintf(stderr,"sink test failed: %s (errno=%d)\n",at,errno);
    exit(1);
}
static void require(int ok,const char *at){if(!ok)die(at);}
static uint64_t result(uint32_t status,uint32_t left){return ((uint64_t)status<<32)|left;}
static void reset(void){calls=intr_count=0;prev_count=last_count=0;prev_ptr=last_ptr=0;}
static uint64_t emit(int fd,const unsigned char *b,uint32_t n){return rattle_write_direct_lp64((uint32_t)fd,b,n);}
static void exact_read(int fd,unsigned char *b,size_t len){
    size_t n=0;
    while(n<len){
        const ssize_t got=read(fd,b+n,len-n);
        require(got>0,"fixture read");
        n+=(size_t)got;
    }
}
static int fixture(const char *path){
    unsigned char b[4096];
    const int fd=open(path,O_RDONLY);require(fd>=0,"open captured public stdout");
    const ssize_t n=read(fd,b,sizeof b); require(n==2821,"golden byte size");
    close(fd);
    require((uintptr_t)b>UINT32_MAX,"real native pointer truncated to 32 bits");
    reset();
    require(emit(STDOUT_FILENO,b,1)==0&&emit(STDOUT_FILENO,b+1,7)==0,"stdout prefix");
    require(emit(STDOUT_FILENO,NULL,0)==0&&calls==2,"empty source avoids leaf");
    require(emit(STDOUT_FILENO,b+8,(uint32_t)n-8)==0&&calls==3,"stdout full stdout bytes");
    return 0;
}
static volatile sig_atomic_t handler_seen;
static int sig_report_fd=-1;
static void note(int s){
    (void)s;
    int saved=errno;
    handler_seen=1;
    if(write(sig_report_fd,"S",1)!=1)_exit(65); /* sync byte, separate control fd */
    errno=saved;
}
static void actual_eintr(void){
    int payload[2],signal_ready[2],started[2]; unsigned char f[4096],tmp[4096];
    memset(f,0x67,sizeof f);
    require(pipe(payload)==0&&pipe(signal_ready)==0&&pipe(started)==0,"EINTR pipes");
    require(fcntl(payload[1],F_SETPIPE_SZ,4096)==4096,"EINTR fixed capacity");
    require(write(payload[1],f,sizeof f)==(ssize_t)sizeof f,"fill EINTR pipe"); /* fixture setup */
    pid_t child=fork(); require(child>=0,"fork EINTR fixture");
    if(child==0){
        close(payload[0]);close(signal_ready[0]);close(started[0]);
        sig_report_fd=signal_ready[1];
        struct sigaction sa;memset(&sa,0,sizeof sa);
        sa.sa_handler=note;sigemptyset(&sa.sa_mask);
        if(sigaction(SIGUSR1,&sa,NULL)!=0)_exit(61); /* no SA_RESTART */
        reset();
        if(write(started[1],"R",1)!=1)_exit(62);
        if(emit(payload[1],(const unsigned char*)"!",1)!=0)_exit(63);
        _exit(handler_seen&&intr_count==1&&calls==2?0:64);
    }
    close(payload[1]);close(signal_ready[1]);close(started[1]);
    unsigned char v;exact_read(started[0],&v,1);require(v=='R',"child ready");
    usleep(90000);
    require(kill(child,SIGUSR1)==0,"deliver actual signal to blocked write");
    exact_read(signal_ready[0],&v,1);require(v=='S',"actual signal handler");
    exact_read(payload[0],tmp,sizeof tmp);require(!memcmp(tmp,f,sizeof f),"EINTR filler unchanged");
    exact_read(payload[0],&v,1);require(v=='!',"EINTR retried exact suffix");
    int s;require(waitpid(child,&s,0)==child&&WIFEXITED(s)&&WEXITSTATUS(s)==0,"two real write syscalls with one -EINTR");
    close(payload[0]);close(signal_ready[0]);close(started[0]);
}
static int real_sinks(void){
    alarm(10);
    unsigned char x[8192],out[4096];
    for(size_t i=0;i<sizeof x;i++)x[i]=(unsigned char)(i*19u+i/256u);
    const int full=open("/dev/full",O_WRONLY);require(full>=0,"open /dev/full");
    reset();require(emit(full,x,8192)==result(ENOSPC,8192)&&calls==1,"real ENOSPC residue");close(full);
    const int rd=open("/dev/null",O_RDONLY);require(rd>=0,"read-only real descriptor");
    reset();require(emit(rd,x,8192)==0&&calls==1,"original EBADF consumption");close(rd);
    reset();require(emit(rd,NULL,0)==0&&calls==0,"zero length returns directly");
    int p[2];require(pipe(p)==0&&fcntl(p[1],F_SETPIPE_SZ,4096)==4096,"scratch short-write pipe");
    require(fcntl(p[1],F_SETFL,fcntl(p[1],F_GETFL)|O_NONBLOCK)==0,"nonblocking sink");
    reset();require(emit(p[1],x,8192)==result(EAGAIN,4096),"actual partial then EAGAIN");
    require(calls==2&&prev_count==8192&&last_count==4096&&prev_ptr==(uintptr_t)x&&last_ptr==(uintptr_t)(x+4096),"original writer advances pointer/length to suffix");
    exact_read(p[0],out,4096);require(!memcmp(out,x,4096),"partial kernel bytes");
    reset();require(emit(p[1],x+4096,4096)==0&&calls==1,"caller retries responsibly");
    exact_read(p[0],out,4096);require(!memcmp(out,x+4096,4096),"exact later suffix");
    close(p[0]);require(signal(SIGPIPE,SIG_IGN)!=SIG_ERR,"SIGPIPE fixture");
    reset();require(emit(p[1],x,8192)==result(EPIPE,8192)&&calls==1,"actual EPIPE unchanged");close(p[1]);
    actual_eintr();
    alarm(0);
    fputs("native_syscall_gates=6 ENOSPC=28 EBADF=source_consumed empty=0_calls partial=4096/EAGAIN EPIPE=32 EINTR=one_retry\n",stderr);
    return 0;
}
int main(int argc,char **argv){
    if(argc==2&&!strcmp(argv[1],"sinks"))return real_sinks();
    if(argc==3&&!strcmp(argv[1],"stdout"))return fixture(argv[2]);
    return 2;
}

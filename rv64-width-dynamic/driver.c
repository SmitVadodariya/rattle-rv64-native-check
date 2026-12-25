/* A test ABI driver, not Rattle std. Narrow fields are range-checked before conversion. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/uio.h>

extern uint64_t compiled_leaf(uint64_t,uint8_t,uint64_t,uint32_t,uint64_t,uint8_t,uint64_t,uint32_t,uint64_t);
#if !defined(__riscv)
long rv64_linux_report(const uint8_t *p,size_t n) {
  struct iovec iov={.iov_base=(void*)p,.iov_len=n};
  return pwritev2(STDERR_FILENO,&iov,1,-1,0);
}
__attribute__((noreturn)) void rv64_linux_panic_abort(void){__builtin_trap();}
__attribute__((noreturn)) void rv64_panic_refuse(void){_exit(125);}
#endif
int main(int argc,char **argv){
  uint64_t v[9];
  const uint64_t max[9]={UINT64_MAX,UINT8_MAX,UINT64_MAX,UINT32_MAX,UINT64_MAX,UINT8_MAX,UINT64_MAX,UINT32_MAX,UINT64_MAX};
  if(argc!=10)return 126;
  for(unsigned i=0;i<9;i++){
    if(!*argv[i+1]||strspn(argv[i+1],"0123456789abcdef")!=strlen(argv[i+1]))return 126;
    char *end=NULL;errno=0;v[i]=strtoull(argv[i+1],&end,16);
    if(errno||*end||v[i]>max[i])return 126;
  }
  uint64_t res=compiled_leaf(v[0],(uint8_t)v[1],v[2],(uint32_t)v[3],v[4],(uint8_t)v[5],v[6],(uint32_t)v[7],v[8]);
  printf("%016" PRIx64 "\n",res);
  return 0;
}

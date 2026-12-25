#include <stdint.h>
#include <stddef.h>
extern long rv64_linux_report(const uint8_t *,size_t);
extern __attribute__((noreturn)) void rv64_panic_refuse(void);
void trace_row(char name,uint64_t a,uint64_t b,uint64_t c){
  uint64_t args[3]={a,b,c};
  uint8_t line[53];size_t n=0;
  line[n++]=(uint8_t)name;
  for(unsigned k=0;k<3;++k){
     line[n++]=' ';
     for(int shift=60;shift>=0;shift-=4)line[n++]=(uint8_t)"0123456789abcdef"[(args[k]>>shift)&15u];
  }
  line[n++]='\n';
  if(rv64_linux_report(line,n)!=(long)n)rv64_panic_refuse();
}

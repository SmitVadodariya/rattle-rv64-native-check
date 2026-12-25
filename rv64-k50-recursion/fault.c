#include <stdint.h>
#include <stddef.h>
/* Both categories are new target-side guards for actual signed MIR faults.
 * Preserve original interpreter class and statement path; do not equate
 * this diagnostic to original unproved x64 native output. */
extern long rv64_linux_report(const uint8_t*,size_t);
extern __attribute__((noreturn)) void rv64_linux_panic_abort(void);
extern __attribute__((noreturn)) void rv64_panic_refuse(void);
extern void trace_row(char,uint64_t,uint64_t,uint64_t);
static void put(const char *s){size_t n=0;while(s[n])++n;if(rv64_linux_report((const uint8_t*)s,n)!=(long)n)rv64_panic_refuse();}
__attribute__((noreturn,noinline,noclone)) void typed_fault(uint8_t kind,const char*site,const char*op,int64_t computed){
  if(kind!=1&&kind!=2)rv64_panic_refuse();
  put("typed-fault ");put(kind==1?"LossyCast":"Overflow");put(" ");put(site);put(" ");put(op);put("\n");
  trace_row('F',kind,(uint64_t)computed,0);
  extern void frame_fault(void);frame_fault();
  rv64_linux_panic_abort();
}

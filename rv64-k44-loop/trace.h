#include <stdint.h>
#ifdef RATTLE_TRACE
extern void trace_row(char,uint64_t,uint64_t,uint64_t);
#define TRACE(k,a,b,c) trace_row(k,a,b,c)
#else
#define TRACE(k,a,b,c) ((void)0)
#endif

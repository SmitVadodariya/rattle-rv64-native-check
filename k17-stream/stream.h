#ifndef RATTLE_RV64_STREAM_H
#define RATTLE_RV64_STREAM_H
#include <stdint.h>
void rv64_stream_start(void);
uint32_t rv64_stream_write(const unsigned char*,uint64_t);
uint32_t rv64_stream_flush(void);
uint32_t rv64_stream_leave(uint32_t);
uint64_t rv64_stream_state(void);
uint32_t rv64_stream_hole(const unsigned char*,uint64_t,const unsigned char*,uint64_t);
#endif

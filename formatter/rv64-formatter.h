#ifndef RATTLE_RV64_FORMATTER_H
#define RATTLE_RV64_FORMATTER_H
#include <stdint.h>
struct rv64_fmt_frame {
    unsigned char before, batch[128], separator, text[128], separator2, tail[128], after;
};
int rv64_fmt_plain(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
uint64_t rv64_fmt_count(uint64_t,uint64_t*);
uint64_t rv64_fmt_saturating_add(uint64_t,uint64_t);
uint64_t rv64_fmt_fit(struct rv64_fmt_frame*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,unsigned);
#endif

/* This fixture owns exactly one stdout lifecycle. It is not a portable Rattle
 * object ABI or a TLS/contended-stream implementation. */
_Static_assert(sizeof(uptr)==8,"LP64 only");
static V ptr(void){return scalar((uptr)output.w);}
static void before(u32 require_started){
 if(busy||ended||initialized!=require_started)__builtin_trap();
 busy=1;
}
static u32 result_status(V r){
 if(r.w[0]==0)return 0;
 if(r.w[0]!=1||r.w[1]>1)__builtin_trap();
 if(r.w[1]&&(r.w[2]==0||r.w[2]>65535))__builtin_trap();
 return r.w[1]?(u32)r.w[2]:65536u;
}
static u32 done(V r){
 if(output.w[1]!=0||output.w[2]!=0||output.w[8]==2)__builtin_trap();
 busy=0;return result_status(r);
}
static void contained_input(u8 *d,const u8 *s,u64 n){
 if(n&&!s)__builtin_trap();
 for(u64 i=0;i<n;i++)d[i]=s[i];
}
void rv64_stream_start(void){
 before(0);output=stream_new(scalar(1),stream_buffer);
 enter_main(scalar(0));initialized=1;done(scalar(0));
}
u32 rv64_stream_write(const u8 *src,u64 len){
 before(1);
 if(len>sizeof input_scratch)__builtin_trap();
 contained_input(input_scratch,src,len);
 return done(stream_write_all(ptr(),(V){{(uptr)input_scratch,len}}));
}
u32 rv64_stream_flush(void){before(1);return done(stream_flush(ptr()));}
u32 rv64_stream_leave(u32 status){
 if(status>255u)__builtin_trap();
 before(1);V r=leave_main(scalar(status));ended=1;done(scalar(0));return (u32)r.w[0];
}
u64 rv64_stream_state(void){
 if(busy||!initialized)__builtin_trap();
 return output.w[8]|(output.w[4]<<8)|(output.w[5]<<24)|(output.w[7]<<48);
}
u32 rv64_stream_hole(const u8 *digits,u64 digits_len,const u8 *suffix,u64 suffix_len){
 before(1);
 if(digits_len>128u||suffix_len>128u-digits_len)__builtin_trap();
 u8 *d=input_scratch,*s=input_scratch+128u;
 contained_input(d,digits,digits_len);contained_input(s,suffix,suffix_len);
 for(u64 i=0;i<digits_len;i++)if(d[i]>127u)__builtin_trap();
 for(u64 i=0;i<suffix_len;i++)if(s[i]>127u)__builtin_trap();
 V p=printer_new(ptr(),printer_buffer);
 V f=fmt_new(scalar((uptr)p.w),field(p,7,8));
 V status=fmt_pad_integral(scalar((uptr)f.w),scalar(1),scalar(0),(V){{(uptr)d,digits_len}});
 printer_close_hole(scalar((uptr)p.w),status,(V){{(uptr)s,suffix_len}});
 return done(printer_finish(scalar((uptr)p.w)));
}

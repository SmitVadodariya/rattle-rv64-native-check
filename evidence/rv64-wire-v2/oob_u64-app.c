/* No machine address enters/leaves this backend. Handles are owned, bounded views
 * of closed lexical frame regions. Every real load/store uses an initialized byte
 * region and an extent checked before accessing its physical RV64 frame bytes.
 */
typedef __UINT8_TYPE__ u8;
typedef __UINT32_TYPE__ u32;
typedef __UINT64_TYPE__ uword;
_Static_assert(sizeof(void*)==8 && _Alignof(void*)==8 && sizeof(u8)==1 && sizeof(u32)==4 &&
               sizeof(uword)==8 && _Alignof(uword)==8 && __BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,
               "rv64-linux-lp64d geometry");
#if !defined(__riscv) || __riscv_xlen != 64 || !defined(__riscv_float_abi_double)
#error "the build compiler has not selected RV64 LP64D"
#endif

#define CAP 16u
typedef struct {uword val;u32 defined,id,off,n,kind;u8 bytes[CAP];} V;
typedef struct {u32 live,len,layout,init;volatile u8 data[CAP];} Region;

static __attribute__((unused)) __attribute__((noreturn)) void die(void){__builtin_trap();}
static __attribute__((unused)) V num(uword x){return (V){.val=x,.defined=1u};}
static __attribute__((unused)) V ptr(u32 i,u32 o,u32 n,u32 k){return (V){.defined=1u,.id=i,.off=o,.n=n,.kind=k};}
static __attribute__((unused)) V require(V v){if(!v.defined)die();return v;}
static __attribute__((unused)) u32 ai(uword i,u32 n){if(i>=n)die();return (u32)i;}
static __attribute__((unused)) u8 strict8(uword a,uword b){if(a>255u||b>255u||a+b>255u)die();return (u8)(a+b);}
static __attribute__((unused)) Region* active(Region* r,V p){
  if(p.kind==0u||p.id>=8u||!r[p.id].live||p.n==0u||p.off>r[p.id].len||p.n>r[p.id].len-p.off)die();
  return r+p.id;
}
static __attribute__((unused)) V place(Region* r,V p,u32 offset,u32 n,u32 kind,u32 field,u32 raw){
  Region* a=active(r,p);
  if(p.n!=n || offset>=n)die();
  if(p.kind!=kind&&!(raw&&kind==3u&&p.kind==2u&&a->layout==2u&&p.off==0u&&n==a->len))die();
  return ptr(p.id,p.off+offset,field?1u:n,field?1u:kind);
}
static __attribute__((unused)) V rd(Region* r,V p,u32 n,u32 aggregate){
  Region* a=active(r,p);
  if(n!=p.n || n>CAP || (aggregate ? p.kind==1u : p.kind!=1u))die();
  V v={.defined=1u};
  for(u32 j=0;j<n;j++){
    if(!(a->init & (1u<<(p.off+j))))die();
    u8 x=a->data[p.off+j];
    if(aggregate)v.bytes[j]=x;else v.val=x;
  }
  return v;
}
static __attribute__((unused)) void wr(Region* r,V p,V v,u32 n,u32 aggregate){
  Region* a=active(r,p);
  if(n!=p.n || n>CAP || (aggregate ? p.kind==1u : p.kind!=1u) || !v.defined || v.kind!=0u)die();
  for(u32 j=0;j<n;j++){
    a->data[p.off+j]=aggregate ? v.bytes[j] : (u8)v.val;
    a->init|=1u<<(p.off+j);
  }
}
typedef struct { u8 field_0; u8 field_1; u8 field_2; u8 field_3; u8 field_4; } private_record;
_Static_assert(sizeof(private_record)==5 && _Alignof(private_record)==1,"explicit byte-record C layout");
_Static_assert(__builtin_offsetof(private_record,field_0)==0,"RV64 field offset");
_Static_assert(__builtin_offsetof(private_record,field_1)==1,"RV64 field offset");
_Static_assert(__builtin_offsetof(private_record,field_2)==2,"RV64 field offset");
_Static_assert(__builtin_offsetof(private_record,field_3)==3,"RV64 field offset");
_Static_assert(__builtin_offsetof(private_record,field_4)==4,"RV64 field offset");

extern private_record rooted_record_producer(void);
static V receive_record(void){private_record p=rooted_record_producer();return (V){.defined=1u,.bytes={p.field_0, p.field_1, p.field_2, p.field_3, p.field_4}};}
static V typed_app_body(void){
 V v[33]={0}; Region regions[8]={0}; unsigned budget __attribute__((unused))=1024u;
 (void)regions;
regions[0]=(Region){.len=5u,.layout=2u,.live=1u};
v[1] = ptr(0u,0u,5u,2u);
regions[1]=(Region){.len=5u,.layout=3u,.live=1u};
v[2] = ptr(1u,0u,5u,3u);
v[5] = receive_record();
wr(regions, place(regions, require(v[1]), 0u, 5u, 2u, 0u, 0u), require(v[5]), 5u, 1u);
v[7] = rd(regions, place(regions, require(v[1]), 1u, 5u, 2u, 1u, 0u), 1u, 0u);
v[6] = num(strict8(require(v[7]).val, num(2ull).val));
wr(regions, place(regions, require(v[1]), 3u, 5u, 2u, 1u, 0u), require(v[6]), 1u, 0u);
v[9] = place(regions, require(v[1]), 0u, 5u, 2u, 0u, 0u);
v[8] = require(v[9]);
v[10] = rd(regions, place(regions, require(v[8]), 0u, 5u, 3u, 0u, 1u), 5u, 1u);
wr(regions, place(regions, require(v[2]), 0u, 5u, 3u, 0u, 0u), require(v[10]), 5u, 1u);
v[11] = num(0ull);
v[12] = require(v[11]);
v[13] = num(5ull);
v[14] = require(v[13]);
top5: if (budget--==0u) die();
v[15] = num(require(v[12]).val < require(v[14]).val);
if (require(v[15]).val) {
v[16] = require(v[12]);
v[17] = num(require(v[12]).val + num(1ull).val);
v[12] = require(v[17]);
v[20] = num(4294967296ull);
v[31] = place(regions, require(v[2]), ai(require(v[20]).val, 5u), 5u, 3u, 1u, 0u);
v[19] = rd(regions, place(regions, require(v[31]), 0u, 1u, 1u, 0u, 0u), 1u, 0u);
v[21] = num((u8)require(v[16]).val);
v[18] = num(require(v[19]).val != require(v[21]).val);
if (require(v[18]).val) {
return num(1ull);
} else {
}
} else {
goto end4;
}
goto top5;
end4: ;
goto end2;
end2: ;
goto end0;
end0: ;
v[3] = rd(regions, place(regions, require(v[1]), 1u, 5u, 2u, 1u, 0u), 1u, 0u);
v[4] = rd(regions, place(regions, require(v[1]), 3u, 5u, 2u, 1u, 0u), 1u, 0u);
v[23] = num(require(v[3]).val != num(1ull).val);
if (require(v[23]).val) {
} else {
goto end9;
}
goto end8;
end9: ;
v[24] = num(require(v[4]).val != num(3ull).val);
if (require(v[24]).val) {
} else {
goto end7;
}
end8: ;
v[22] = num(1ull);
goto end6;
end7: ;
v[22] = num(0ull);
end6: ;
v[0] = num((u8)require(v[22]).val);
regions[1].live=0u;
regions[0].live=0u;
return require(v[0]);
 die();
}
u8 rattle_lowered_main(void){return (u8)typed_app_body().val;}

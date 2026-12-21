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
static V typed_record_body(void){
 V v[9]={0}; Region regions[8]={0}; unsigned budget __attribute__((unused))=1024u;
 (void)regions;
v[0] = (V){ .defined=1u, .bytes={(u8)num(0ull).val, (u8)num(1ull).val, (u8)num(2ull).val, (u8)num(9ull).val, (u8)num(5ull).val} };
return require(v[0]);
 die();
}

private_record rooted_record_producer(void){V x=typed_record_body(); return (private_record){.field_0=x.bytes[0], .field_1=x.bytes[1], .field_2=x.bytes[2], .field_3=x.bytes[3], .field_4=x.bytes[4]};}

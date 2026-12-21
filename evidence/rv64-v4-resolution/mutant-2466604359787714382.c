typedef __UINT8_TYPE__ u8;
typedef __UINT32_TYPE__ u32;
typedef __UINT64_TYPE__ u64;
_Static_assert(sizeof(void*)==8 && _Alignof(void*)==8 && sizeof(u8)==1 && sizeof(u32)==4 && sizeof(u64)==8 &&
 __BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"RV64 LP64D only");
#if !defined(__riscv) || __riscv_xlen != 64 || !defined(__riscv_float_abi_double)
#error "RV64GC/LP64D compiler required"
#endif
static __attribute__((noreturn,unused)) void trap(void){__builtin_trap();}
u64 rattle_fn_2483081117579014608(u64, u8, u64, u32, u64, u8, u64, u32, u64);
u8 rattle_fn_2466604359787714382(void);
__attribute__((noinline,noclone)) u8 rattle_fn_2466604359787714382(void) {
u8 v0 __attribute__((unused))=0u;
u64 v1 __attribute__((unused))=0u;
u8 v2 __attribute__((unused))=0u;
u32 v6 __attribute__((unused))=0u;
u8 v7 __attribute__((unused))=0u;
v1=rattle_fn_2483081117579014608(((u64)0x8000000000000001ull), ((u8)0x81ull), ((u64)0x100000000000053ull), ((u32)0x80000001ull), ((u64)0x200000000000077ull), ((u8)0xffull), ((u64)0x300000000000079ull), ((u32)0xffffffffull), ((u64)0x400000000000056ull));
v2=(v1==((u64)0x400000000000055ull));
if (v2) {
v0=((u8)0x49ull);
} else {
v0=((u8)0x5bull);
}
return v0;
}
u8 rattle_lowered_main(void){return rattle_fn_2466604359787714382();}

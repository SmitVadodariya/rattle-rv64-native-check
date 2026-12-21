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
__attribute__((noinline,noclone)) u64 rattle_fn_2483081117579014608(u64 v0 __attribute__((unused)), u8 v1 __attribute__((unused)), u64 v2 __attribute__((unused)), u32 v3 __attribute__((unused)), u64 v4 __attribute__((unused)), u8 v5 __attribute__((unused)), u64 v6 __attribute__((unused)), u32 v7 __attribute__((unused)), u64 v8 __attribute__((unused))) {
u64 v9 __attribute__((unused))=0u;
u8 v10 __attribute__((unused))=0u;
u8 v11 __attribute__((unused))=0u;
u8 v12 __attribute__((unused))=0u;
u8 v13 __attribute__((unused))=0u;
u8 v14 __attribute__((unused))=0u;
u8 v15 __attribute__((unused))=0u;
u8 v16 __attribute__((unused))=0u;
u8 v17 __attribute__((unused))=0u;
u32 v21 __attribute__((unused))=0u;
u8 v22 __attribute__((unused))=0u;
v10=(v0!=((u64)0x8000000000000001ull));
if (v10) {
return ((u64)0x0ull);
} else {
}
v11=(v1!=((u8)0x81ull));
if (v11) {
return ((u64)0x0ull);
} else {
}
v12=(v2!=((u64)0x100000000000053ull));
if (v12) {
return ((u64)0x0ull);
} else {
}
v13=(v3!=((u32)0x80000001ull));
if (v13) {
return ((u64)0x0ull);
} else {
}
v14=(v4!=((u64)0x200000000000077ull));
if (v14) {
return ((u64)0x0ull);
} else {
}
v15=(v5!=((u8)0xffull));
if (v15) {
return ((u64)0x0ull);
} else {
}
v16=(v6!=((u64)0x300000000000079ull));
if (v16) {
return ((u64)0x0ull);
} else {
}
v17=(v7!=((u32)0xffffffffull));
if (v17) {
return ((u64)0x0ull);
} else {
}
v9=v8;
return v9;
}

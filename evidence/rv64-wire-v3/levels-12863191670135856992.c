typedef __UINT8_TYPE__ u8;
typedef __UINT32_TYPE__ u32;
typedef __UINT64_TYPE__ u64;
_Static_assert(sizeof(void*)==8 && _Alignof(void*)==8 && sizeof(u8)==1 && sizeof(u32)==4 && sizeof(u64)==8 &&
 __BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__,"RV64 LP64D only");
#if !defined(__riscv) || __riscv_xlen != 64 || !defined(__riscv_float_abi_double)
#error "RV64GC/LP64D compiler required"
#endif
static __attribute__((noreturn,unused)) void trap(void){__builtin_trap();}
u8 rattle_fn_7466228658086595584(void);
u8 rattle_fn_4886855817118531417(u8);
u8 rattle_fn_12784851134992457848(u8);
u8 rattle_fn_12863191670135856992(void);
__attribute__((noinline,noclone)) u8 rattle_fn_12863191670135856992(void) {
u8 v0 __attribute__((unused))=0u;
u8 v1 __attribute__((unused))=0u;
u8 v2 __attribute__((unused))=0u;
u32 v6 __attribute__((unused))=0u;
u8 v7 __attribute__((unused))=0u;
v2=rattle_fn_7466228658086595584();
v1=rattle_fn_4886855817118531417(v2);
v0=rattle_fn_12784851134992457848(v1);
return v0;
}
u8 rattle_lowered_main(void){return rattle_fn_12863191670135856992();}

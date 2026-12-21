typedef __UINT8_TYPE__ u8;
typedef __UINT32_TYPE__ u32;
typedef __UINTPTR_TYPE__ up;
_Static_assert(sizeof(up)==8 && sizeof(u8)==1 && sizeof(u32)==4 && sizeof(unsigned long)==8, "verified Linux RV64 LP64D wire v1");
u8 rattle_lowered_main(void){
u8 v0 __attribute__((unused));
up v1 __attribute__((unused));
up v2 __attribute__((unused));
up v3 __attribute__((unused));
up v4 __attribute__((unused));
up v5 __attribute__((unused));
up v6 __attribute__((unused));
u32 v7 __attribute__((unused));
up v8 __attribute__((unused));
{
volatile u8 slot0;
v1=(up)((up)&slot0);
*(volatile u8 *)v1=0u;
v2=(up)(v1);
v4=(up)(v2);
v3=(up)(v4);
v6=(up)(v2);
v5=(up)(v3);
*(volatile u8 *)v5=221u;
v7=(u32)(0u);
v8=(up)(v2);
v0=(u8)(*(volatile u8 *)v8);
}
return v0;
}

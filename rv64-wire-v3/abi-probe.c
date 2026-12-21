/* Independent C ABI client. It does not supply values to the three source programs. */
typedef __UINT8_TYPE__ u8;
typedef __UINT64_TYPE__ u64;
_Static_assert(sizeof(void*)==8 && sizeof(u8)==1 && sizeof(u64)==8,"RV64 scalar probe");
extern u8 test_unsigned_a0(u8 value,u64 second);
extern u8 test_authentic_half(void);
u8 rattle_lowered_main(void){
    volatile u8 edge[4]={0,127,128,255};
    for(unsigned i=0;i<4;++i){
        u8 x=edge[i];
        if(test_unsigned_a0(x,0x12345678ffffffffull)!=x)return 91;
    }
    if(test_authentic_half()!=0)return 92;
    return 0;
}

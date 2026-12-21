/* Independent observing callee. Link only in separate instrumented ELF.
 * Verify RV64 psABI registers and stack before tailcalling the unchanged actual callee.
 * No argument is modified or manufactured; an inaccurate ABI traps before return. */
#ifndef LEAF
#error Need authenticated target symbol from the independently pinned typed graph
#endif
#define CAT1(a,b) a ## b
#define CAT(a,b) CAT1(a,b)
#define WRAP CAT(__wrap_,LEAF)
#define REAL CAT(__real_,LEAF)
.text
.p2align 2
.globl WRAP
.type WRAP,@function
WRAP:
    andi t0,sp,15
    bnez t0,1f
    li t0,0x8000000000000001
    bne a0,t0,1f
    li t0,0x81
    bne a1,t0,1f
    li t0,0x100000000000053
    bne a2,t0,1f
    li t0,0xffffffff80000001
    bne a3,t0,1f
    li t0,0x200000000000077
    bne a4,t0,1f
    li t0,0xff
    bne a5,t0,1f
    li t0,0x300000000000079
    bne a6,t0,1f
    li t0,-1
    bne a7,t0,1f
    ld t1,0(sp)
    li t0,0x400000000000055
#ifdef MUT
    addi t0,t0,1
#endif
    bne t1,t0,1f
    tail REAL
1:  ebreak
.size WRAP,.-WRAP
.section .note.GNU-stack,"",@progbits

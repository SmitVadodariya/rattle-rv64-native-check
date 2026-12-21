/* Freestanding Linux RV64 process entry; the admitted source returns in a0. */
.text
.p2align 2
.globl _start
.type _start,@function
_start:
    .option push
    .option norelax
    la gp,__global_pointer$
    .option pop
    call rattle_lowered_main
    andi a0,a0,255
    li a7,93
    ecall
    ebreak
.size _start,.-_start
.section .note.GNU-stack,"",@progbits

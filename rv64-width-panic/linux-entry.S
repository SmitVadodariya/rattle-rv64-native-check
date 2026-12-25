/* Narrow RV64 Linux platform ABI for the pinned x86 reference's report/abort.
 * Keep Linux pwritev2(fd=2, offset=-1, flags=0) separate from buffered stdout.
 * Do not retry a short/error report, and do not return normally from a panic. */
#include <asm/unistd.h>
.text
.p2align 2
.globl _start
.type _start,@function
_start:
    /* This static ELF has no CRT. GNU ld may introduce gp-relative
     * accesses even with -msmall-data-limit=0; establish the psABI gp
     * before any C code. norelax prevents a self-referential relaxation. */
    .option push
    .option norelax
    lla gp,__global_pointer$
    .option pop
    li a0,13
    lla a1,.Lignore_pipe
    li a2,0
    li a3,8
    li a7,__NR_rt_sigaction
    ecall
    bnez a0,rv64_panic_refuse
    call rattle_lowered_main
    li a7,__NR_exit_group
    ecall
    j rv64_panic_refuse
.size _start,.-_start

.p2align 2
.globl rv64_linux_report
.type rv64_linux_report,@function
rv64_linux_report:
    addi sp,sp,-16
    sd a0,0(sp)    /* struct iovec { void *base; size_t len; } */
    sd a1,8(sp)
    li a0,2
    mv a1,sp
    li a2,1
    li a3,-1
    li a4,-1
    li a5,0
    li a7,__NR_pwritev2
    ecall
    addi sp,sp,16
    ret
.size rv64_linux_report,.-rv64_linux_report

.p2align 2
.globl rv64_linux_panic_abort
.type rv64_linux_panic_abort,@function
rv64_linux_panic_abort:
    .4byte 0       /* Reserved illegal encoding, delivered by Linux as SIGILL. */
.size rv64_linux_panic_abort,.-rv64_linux_panic_abort

.p2align 2
.globl rv64_panic_refuse
.type rv64_panic_refuse,@function
rv64_panic_refuse:
    ebreak         /* Distinguish unsupported port behavior from source panic. */
    j rv64_panic_refuse
.size rv64_panic_refuse,.-rv64_panic_refuse

.section .rodata
.p2align 3
.Lignore_pipe:
    .quad 1,0,0,0 /* Kernel sigaction: SIG_IGN and zero flags/mask/restorer. */
.section .note.GNU-stack,"",@progbits

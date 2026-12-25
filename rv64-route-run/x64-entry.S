#include <asm/unistd.h>
.text
.globl _start
.type _start,@function
_start:
    andq $-16,%rsp
    mov $13,%edi
    lea ignore_sigpipe(%rip),%rsi
    xor %edx,%edx
    mov $8,%r10d
    mov $__NR_rt_sigaction,%eax
    syscall
    test %rax,%rax
    jnz rv64_panic_refuse
    call rattle_lowered_main
    movzbl %al,%edi
    mov $__NR_exit_group,%eax
    syscall
    jmp rv64_panic_refuse
.globl write_linux_stdout_boundary
.type write_linux_stdout_boundary,@function
write_linux_stdout_boundary:
    mov $__NR_write,%eax
    syscall
    ret
.globl rv64_linux_report
.type rv64_linux_report,@function
rv64_linux_report:
    subq $16,%rsp
    mov %rdi,(%rsp)
    mov %rsi,8(%rsp)
    mov $2,%edi
    mov %rsp,%rsi
    mov $1,%edx
    mov $-1,%r10
    mov $-1,%r8
    xor %r9d,%r9d
    mov $__NR_pwritev2,%eax
    syscall
    add $16,%rsp
    ret
.globl rv64_linux_panic_abort
.type rv64_linux_panic_abort,@function
rv64_linux_panic_abort:
    ud2
.globl rv64_panic_refuse
.type rv64_panic_refuse,@function
rv64_panic_refuse:
    int3
    jmp rv64_panic_refuse
.section .rodata
.p2align 3
ignore_sigpipe:
    .quad 1,0,0,0
.section .note.GNU-stack,"",@progbits

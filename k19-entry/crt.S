/* Minimal Linux RV64 ELF boundary. No portable runtime or bootstrap theorem. */
.text
.p2align 2
.globl _start
.type _start,@function
_start:
    .option push
    .option norelax
    la gp,__global_pointer$
    .option pop
    call rv64_040_entry
    li a7,93
    ecall
    ebreak
.size _start,.-_start

/* Exact RV64 ABI for the earlier verified Linux write boundary. All
 * short-write and EINTR logic lives in original Rattle MIR, not here. */
.p2align 2
.globl write_linux_stdout_boundary
.type write_linux_stdout_boundary,@function
write_linux_stdout_boundary:
    li a7,64
    ecall
    ret
.size write_linux_stdout_boundary,.-write_linux_stdout_boundary
.section .note.GNU-stack,"",@progbits

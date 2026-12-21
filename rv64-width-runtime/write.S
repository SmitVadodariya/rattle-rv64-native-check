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

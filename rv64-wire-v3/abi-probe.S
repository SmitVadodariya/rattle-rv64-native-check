/* Read full psABI argument registers and call the exact authentic RV64 leaf.
 * No handwritten replacement is linked into an admitted source program. */
.text
.p2align 2
.globl test_unsigned_a0
.type test_unsigned_a0,@function
test_unsigned_a0:
    andi t0,sp,15
    bnez t0,1f
    li t0,255
    bgtu a0,t0,1f
    li t0,0x12345678ffffffff
    bne a1,t0,1f
    ret
1:  li a0,254
    ret
.size test_unsigned_a0,.-test_unsigned_a0
.p2align 2
.globl test_authentic_half
.type test_authentic_half,@function
test_authentic_half:
    addi sp,sp,-16
    sd ra,8(sp)
    li a0,255
    call rattle_fn_2995422880066207725
    ld ra,8(sp)
    addi sp,sp,16
    li t0,127
    xor a0,a0,t0
    snez a0,a0
    ret
.size test_authentic_half,.-test_authentic_half
.section .note.GNU-stack,"",@progbits

.text
.p2align 2
.global l2_scalar
.type l2_scalar,%function
l2_scalar:
    mv t2, ra
    jal ra, l2_add_leaf
    jal ra, l2_mul_leaf
    mv ra, t2
    ret
.size l2_scalar, .-l2_scalar
.p2align 2
.type l2_add_leaf,%function
l2_add_leaf:
    addw a0, a0, a1
    ret
.size l2_add_leaf, .-l2_add_leaf
.p2align 2
.type l2_mul_leaf,%function
l2_mul_leaf:
    mulw a0, a0, a1
    ret
.size l2_mul_leaf, .-l2_mul_leaf
.section .note.GNU-stack,"",%progbits

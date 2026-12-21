/* Test-only observations; the previous byte writer ecall stays unchanged. */
uint64_t rv64_k17_raw_write_receipt(unsigned i){
    switch(i){
    case 0: return calls;
    case 1: return intr_count;
    case 2: return prev_count;
    case 3: return last_count;
    case 4: return prev_ptr==last_ptr;
    default: __builtin_trap();
    }
}

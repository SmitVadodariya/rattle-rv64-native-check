phase=compile-checked-subtract-sources
native_args=(--interface build/capsule/core.interface --codegen-interface build/capsule/core.codegen-interface --interface build/capsule/std.interface --codegen-interface build/capsule/std.codegen-interface)
native_objects=(); mir_args=()
for n in core os access global alloc heap std; do native_objects+=("build/capsule/$n.object"); mir_args+=("$stage/$n.mir"); done
for k in ok under; do
    # Both programs are compiled, not mutations to a typed dump. Only the root call's second operand differs.
    path=build/capsule/subtract-$k.rt
    cp "$RV64_P4"/subtract-"$k".rt "$path"
    step "$compiler" "$stage" sub_fixture mir "${native_args[@]}" "$path"
    step "$compiler" "$stage" sub_fixture object --baseline "${native_args[@]}" "$path"
    step "$compiler" "$stage" sub_fixture link --unproved "${native_objects[@]}" "$stage/sub_fixture.object"
    install -m 0444 "$stage/sub_fixture.mir" "$receipt/$k.mir"
    install -m 0555 "$stage/sub_fixture.link" "$stage/$k-native"
    install -m 0444 "$stage/$k-native" "$receipt/$k-native.elf"
    cp "$path" "$receipt/$k.rt"
    ulimit -c 0
    ret=0
    $RUN_UNDER "$stage/$k-native" >"$receipt/$k-native.stdout" 2>"$receipt/$k-native.stderr" || ret=$?
    printf '%s\n' "$ret" >"$receipt/$k-native.status"
    iret=0
    timeout --kill-after=10s 90s $RUN_UNDER "$compiler" interpret --crate-name sub_fixture --output "$stage/$k-result.txt" "${mir_args[@]}" "$stage/sub_fixture.mir" >"$receipt/$k-interpreter.stdout" 2>"$receipt/$k-interpreter.stderr" || iret=$?
    printf '%s\n' "$iret" >"$receipt/$k-interpreter.status"
    cp "$stage/$k-result.txt" "$receipt/$k-interpreter-result.txt"
    $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/sub_fixture.mir" sub_fixture::subtract >"$receipt/$k-subtract.jsonl"
    $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/sub_fixture.mir" sub_fixture::main >"$receipt/$k-main.jsonl"
    grep -F '"op":"sub_strict"' "$receipt/$k-subtract.jsonl"
    if [[ $k == ok ]]; then
      test "$ret" = 67
      grep -Fx 'returned 67' "$receipt/$k-interpreter-result.txt"
      test ! -s "$receipt/$k-native.stderr" && test ! -s "$receipt/$k-native.stdout"
    else
      test "$ret" = 132
      test ! -s "$receipt/$k-native.stdout"
      grep -F 'attempt to subtract with overflow' "$receipt/$k-native.stderr"
      grep -F 'build/capsule/subtract-under.rt:' "$receipt/$k-native.stderr"
      grep -F 'aborted: UserAbort' "$receipt/$k-interpreter-result.txt"
      grep -F 'sub_fixture::subtract' "$receipt/$k-interpreter-result.txt"
    fi
done
phase=complete

phase=compile-original-caller-callee
native_args=(--interface build/capsule/core.interface --codegen-interface build/capsule/core.codegen-interface --interface build/capsule/std.interface --codegen-interface build/capsule/std.codegen-interface)
native_objects=(); mir_args=()
for n in core os access global alloc heap std; do native_objects+=("build/capsule/$n.object"); mir_args+=("$stage/$n.mir"); done
for k in normal edge first second; do
    path=build/capsule/compose-$k.rt
    cp "$RV64_P4"/compose-"$k".rt "$path"
    step "$compiler" "$stage" composition mir "${native_args[@]}" "$path"
    step "$compiler" "$stage" composition object --baseline "${native_args[@]}" "$path"
    step "$compiler" "$stage" composition link --unproved "${native_objects[@]}" "$stage/composition.object"
    install -m 0444 "$stage/composition.mir" "$receipt/$k.mir"
    install -m 0555 "$stage/composition.link" "$stage/$k-native"
    install -m 0444 "$stage/$k-native" "$receipt/$k-native.elf"
    cp "$path" "$receipt/$k.rt"
    ulimit -c 0
    ret=0
    $RUN_UNDER "$stage/$k-native" >"$receipt/$k-native.stdout" 2>"$receipt/$k-native.stderr" || ret=$?
    printf '%s\n' "$ret" >"$receipt/$k-native.status"
    iret=0
    timeout --kill-after=10s 90s $RUN_UNDER "$compiler" interpret --crate-name composition --output "$stage/$k-result.txt" "${mir_args[@]}" "$stage/composition.mir" >"$receipt/$k-interpreter.stdout" 2>"$receipt/$k-interpreter.stderr" || iret=$?
    printf '%s\n' "$iret" >"$receipt/$k-interpreter.status"
    cp "$stage/$k-result.txt" "$receipt/$k-interpreter-result.txt"
    for f in difference compose main; do
        $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/composition.mir" composition::$f >"$receipt/$k-$f.jsonl"
    done
    grep -F '"op":"sub_strict"' "$receipt/$k-difference.jsonl"
    grep -F '"op":"direct_call"' "$receipt/$k-compose.jsonl"
    test ! -s "$receipt/$k-native.stdout"
    if [[ $k == normal || $k == edge ]]; then
      expected=71
      [[ $k != edge ]] || expected=73
      test "$ret" = "$expected"
      grep -Fx "returned $expected" "$receipt/$k-interpreter-result.txt"
      test ! -s "$receipt/$k-native.stderr"
    else
      test "$ret" = 132
      grep -F 'attempt to subtract with overflow' "$receipt/$k-native.stderr"
      grep -F "build/capsule/compose-$k.rt:" "$receipt/$k-native.stderr"
      grep -F 'aborted: UserAbort' "$receipt/$k-interpreter-result.txt"
      grep -F 'composition::compose' "$receipt/$k-interpreter-result.txt"
    fi
done
phase=complete

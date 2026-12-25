phase=compile-original-mixed-width-nested-branch
native_args=(--interface build/capsule/core.interface --codegen-interface build/capsule/core.codegen-interface --interface build/capsule/std.interface --codegen-interface build/capsule/std.codegen-interface)
native_objects=(); mir_args=()
for n in core os access global alloc heap std; do native_objects+=("build/capsule/$n.object"); mir_args+=("$stage/$n.mir"); done
for k in addok addfail subok subfail tag2 tag255; do
    path=build/capsule/route-$k.rt
    cp "$RV64_P4"/route-"$k".rt "$path"
    step "$compiler" "$stage" route_fixture mir "${native_args[@]}" "$path"
    step "$compiler" "$stage" route_fixture object --baseline "${native_args[@]}" "$path"
    step "$compiler" "$stage" route_fixture link --unproved "${native_objects[@]}" "$stage/route_fixture.object"
    install -m 0444 "$stage/route_fixture.mir" "$receipt/$k.mir"
    install -m 0555 "$stage/route_fixture.link" "$stage/$k-native"
    install -m 0444 "$stage/$k-native" "$receipt/$k-native.elf"
    cp "$path" "$receipt/$k.rt"
    ulimit -c 0
    ret=0
    $RUN_UNDER "$stage/$k-native" >"$receipt/$k-native.stdout" 2>"$receipt/$k-native.stderr" || ret=$?
    printf '%s\n' "$ret" >"$receipt/$k-native.status"
    iret=0
    timeout --kill-after=10s 90s $RUN_UNDER "$compiler" interpret --crate-name route_fixture --output "$stage/$k-result.txt" "${mir_args[@]}" "$stage/route_fixture.mir" >"$receipt/$k-interpreter.stdout" 2>"$receipt/$k-interpreter.stderr" || iret=$?
    printf '%s\n' "$iret" >"$receipt/$k-interpreter.status"
    cp "$stage/$k-result.txt" "$receipt/$k-interpreter-result.txt"
    for f in checked_add checked_sub route main; do
        $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/route_fixture.mir" route_fixture::$f >"$receipt/$k-$f.jsonl"
    done
    grep -F '"op":"add_strict"' "$receipt/$k-checked_add.jsonl"
    grep -F '"op":"sub_strict"' "$receipt/$k-checked_sub.jsonl"
    grep -F '"op":"cond"' "$receipt/$k-route.jsonl"
    test ! -s "$receipt/$k-native.stdout"
    case "$k" in
      addok) expected=81;;
      subok) expected=83;;
      tag2) expected=85;;
      tag255) expected=86;;
      addfail|subfail) expected=132;;
      *) exit 125;;
    esac
    test "$ret" = "$expected"
    if [[ $expected != 132 ]]; then
      grep -Fx "returned $expected" "$receipt/$k-interpreter-result.txt"
      test ! -s "$receipt/$k-native.stderr"
    else
      reason=subtract; symbol=checked_sub
      [[ "$k" != addfail ]] || { reason=add; symbol=checked_add; }
      grep -F "attempt to $reason with overflow" "$receipt/$k-native.stderr"
      grep -F "build/capsule/route-$k.rt:" "$receipt/$k-native.stderr"
      grep -F 'aborted: UserAbort' "$receipt/$k-interpreter-result.txt"
      grep -F "route_fixture::$symbol" "$receipt/$k-interpreter-result.txt"
      grep -F 'route_fixture::route' "$receipt/$k-interpreter-result.txt"
    fi
done
phase=complete

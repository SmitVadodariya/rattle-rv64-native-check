phase=verify-actual-original-and-mutated-source
python3 - "$RUNNER_TEMP/original-v4-diagnostics.zip" "$stage" "$receipt" <<'PY'
from pathlib import Path
from zipfile import ZipFile
from hashlib import sha256
import sys
b,s,r=map(Path,sys.argv[1:])
assert sha256(b.read_bytes()).hexdigest()=='1d1443f4e577e19fa6f122e0368365864cc38d35b664a3af0e6e725df0782641'
with ZipFile(b) as z:
 for k,want in (('original',73),('mutant',91)):
  for suffix in ('.rt','.mir','-native.status','-interpreter.status','-native-x64.elf'):
   n=k+suffix
   item=z.getinfo(n);assert 0<item.file_size<250000 and z.namelist().count(n)==1
   v=z.read(n);(r/n).write_bytes(v)
   if suffix=='.mir':(s/f'width-{k}.mir').write_bytes(v)
  assert z.read(f'{k}-native.status')==f'{want}\n'.encode()
  assert z.read(f'{k}-interpreter.status')==f'returned {want}\n'.encode()
  for g in ('native','interpreter'):
   for p in ('stdout','stderr'):
    assert z.read(f'{k}-{g}.{p}')==b''
 orig=z.read('original.rt')
 assert orig.count(b'0x400000000000055')==1 and orig.replace(b'0x400000000000055',b'0x400000000000056')==z.read('mutant.rt')
 # Different source is for the reachable-panic reference only, never the positive target.
 # Do not change the comparison or any result other than the ninth operand.
 (Path('build/capsule')/'width-overflow.rt').write_bytes(orig.replace(b'0x400000000000055',b'0x8000000000000055'))
PY
phase=build-reachable-overflow-native-and-interpreter-control
native_args=(--interface build/capsule/core.interface --codegen-interface build/capsule/core.codegen-interface --interface build/capsule/std.interface --codegen-interface build/capsule/std.codegen-interface)
native_objects=(); mir_args=()
for n in core os access global alloc heap std; do native_objects+=("build/capsule/$n.object"); mir_args+=("$stage/$n.mir"); done
step "$compiler" "$stage" width_mixed mir "${native_args[@]}" build/capsule/width-overflow.rt
step "$compiler" "$stage" width_mixed object --baseline "${native_args[@]}" build/capsule/width-overflow.rt
step "$compiler" "$stage" width_mixed link --unproved "${native_objects[@]}" "$stage/width_mixed.object"
install -m 0444 "$stage/width_mixed.mir" "$stage/width-overflow.mir"
install -m 0444 "$stage/width_mixed.mir" "$receipt/overflow.mir"
install -m 0444 build/capsule/width-overflow.rt "$receipt/overflow.rt"
install -m 0555 "$stage/width_mixed.link" "$stage/overflow-native"
ulimit -c 0
rc=0
$RUN_UNDER "$stage/overflow-native" >"$receipt/overflow-native.stdout" 2>"$receipt/overflow-native.stderr" || rc=$?
printf '%s\n' "$rc" >"$receipt/overflow-native.status"
test "$rc" != 0 && test ! -s "$receipt/overflow-native.stdout"
grep -F 'attempt to add with overflow' "$receipt/overflow-native.stderr"
rc=0
timeout --kill-after=10s 90s $RUN_UNDER "$compiler" interpret --crate-name width_mixed --output "$stage/runtime-overflow.txt" "${mir_args[@]}" "$stage/width-overflow.mir" >"$receipt/overflow-interpreter.stdout" 2>"$receipt/overflow-interpreter.stderr" || rc=$?
printf '%s\n' "$rc" >"$receipt/overflow-interpreter.status"
if [[ -f "$stage/runtime-overflow.txt" ]]; then cp "$stage/runtime-overflow.txt" "$receipt/overflow-interpreter-result.txt";fi
phase=export-authentic-runtime-width-closure
cp "$RV64_P4/export-width.rt" "$receipt/export-width.rt"
install -m 0555 "$stage/wasmreader" "$receipt/typed-reader-x64.elf"
for k in original mutant overflow; do
 for f in main add_lanes; do
  $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/width-$k.mir" "width_mixed::$f" >"$receipt/$k-$f.part" 2>"$receipt/$k-$f.stderr" ||
    { cat "$receipt/$k-$f.stderr" >&2; exit 1; }
  test ! -s "$receipt/$k-$f.stderr"
  mv "$receipt/$k-$f.part" "$receipt/$k-$f.jsonl"
 done
 $RUN_UNDER "$stage/wasmreader" file-words "$stage/width-$k.mir" file >"$receipt/$k-file.jsonl"
done
phase=compile-independently-relocated-checked-overflow
python3 - <<'PY'
from pathlib import Path
old = Path('build/capsule/width-overflow.rt').read_bytes()
assert old.count(b'#![dialect(Rust)]\n') == 1
Path('build/capsule/width-relocated.rt').write_bytes(old.replace(b'#![dialect(Rust)]\n', b'#![dialect(Rust)]\n\n\n\n\n\n\n\n\n\n\n\n', 1))
PY
step "$compiler" "$stage" width_mixed mir "${native_args[@]}" build/capsule/width-relocated.rt
step "$compiler" "$stage" width_mixed object --baseline "${native_args[@]}" build/capsule/width-relocated.rt
step "$compiler" "$stage" width_mixed link --unproved "${native_objects[@]}" "$stage/width_mixed.object"
install -m 0444 "$stage/width_mixed.mir" "$stage/width-relocated.mir"
install -m 0444 "$stage/width_mixed.mir" "$receipt/relocated.mir"
install -m 0444 build/capsule/width-relocated.rt "$receipt/relocated.rt"
install -m 0555 "$stage/width_mixed.link" "$stage/relocated-native"
install -m 0555 "$stage/relocated-native" "$receipt/relocated-native-x64.elf"
install -m 0555 "$stage/overflow-native" "$receipt/overflow-native-x64.elf"
rc=0
$RUN_UNDER "$stage/relocated-native" >"$receipt/relocated-native.stdout" 2>"$receipt/relocated-native.stderr" || rc=$?
printf '%s\n' "$rc" >"$receipt/relocated-native.status"
test "$rc" = 132 && test ! -s "$receipt/relocated-native.stdout"
rc=0
timeout --kill-after=10s 90s $RUN_UNDER "$compiler" interpret --crate-name width_mixed --output "$stage/runtime-relocated.txt" "${mir_args[@]}" "$stage/width-relocated.mir" >"$receipt/relocated-interpreter.stdout" 2>"$receipt/relocated-interpreter.stderr" || rc=$?
printf '%s\n' "$rc" >"$receipt/relocated-interpreter.status"
test -s "$stage/runtime-relocated.txt"
cp "$stage/runtime-relocated.txt" "$receipt/relocated-interpreter-result.txt"
grep -Fx 'aborted: UserAbort' "$receipt/relocated-interpreter-result.txt"
for f in main add_lanes; do
  $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/width-relocated.mir" "width_mixed::$f" >"$receipt/relocated-$f.jsonl" 2>"$receipt/relocated-$f.stderr"
  test ! -s "$receipt/relocated-$f.stderr"
done
$RUN_UNDER "$stage/wasmreader" file-words "$stage/width-relocated.mir" file >"$receipt/relocated-file.jsonl"
phase=inspect-pinned-official-typed-panic-closure
$RUN_UNDER "$stage/wasmreader" resolve-v4 "$stage/core.mir" core >"$receipt/core-panic-typed.txt" 2>"$receipt/core-panic-typed.stderr"
test ! -s "$receipt/core-panic-typed.stderr"
test "$(grep -c '^resolved-function' "$receipt/core-panic-typed.txt")" = 10
test "$(grep -c '^resolved-end' "$receipt/core-panic-typed.txt")" = 10
test "$(grep -c '^call-depth=' "$receipt/core-panic-typed.txt")" -ge 10
sha256sum "$stage/core.mir" | awk '{ print $1 "  packed-official-core.mir" }' >"$receipt/core-mir.sha256"
phase=complete

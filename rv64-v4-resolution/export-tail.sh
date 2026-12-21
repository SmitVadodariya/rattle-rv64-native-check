phase=resolve-original-v4-blocker
python3 - "$RUNNER_TEMP/original-v4-diagnostics.zip" "$stage/v4-blocker-original.mir" <<'PY'
from pathlib import Path
from zipfile import ZipFile
from hashlib import sha256
import sys
a,b=map(Path,sys.argv[1:])
assert sha256(a.read_bytes()).hexdigest()=='1d1443f4e577e19fa6f122e0368365864cc38d35b664a3af0e6e725df0782641'
with ZipFile(a) as z:
  d=z.read('original.mir')
  assert sha256(d).hexdigest()=='228b7e6c613b44194c70500a5f0748138e1feb6575454aafd6737cf4ec4df8f2'
  b.write_bytes(d)
PY
mkdir -p "$receipt/resolve"
$RUN_UNDER "$stage/wasmreader" resolve-v4 "$stage/v4-blocker-original.mir" tagged-original > "$receipt/resolve/original.txt"
for n in core os access global alloc heap std; do
  $RUN_UNDER "$stage/wasmreader" resolve-v4 "$stage/$n.mir" "$n" >"$receipt/resolve/$n.txt"
done
cat "$receipt"/resolve/*.txt
grep -q 'resolved-static id=17347336592707379144' "$receipt/resolve/original.txt"
grep -q 'resolved-function id=18098866507862808553' "$receipt"/resolve/*.txt
grep -q 'resolved-function id=7110896757933255108' "$receipt"/resolve/*.txt
phase=new-real-fixed-width-source-witness
native_args=(--interface build/capsule/core.interface --codegen-interface build/capsule/core.codegen-interface --interface build/capsule/std.interface --codegen-interface build/capsule/std.codegen-interface)
native_objects=(); mir_args=()
for n in core os access global alloc heap std; do native_objects+=("build/capsule/$n.object"); mir_args+=("$stage/$n.mir"); done
install -m 0444 "$RV64_P4/mixed-width.rt" build/capsule/rv64-abi-orig.rt
python3 - build/capsule/rv64-abi-orig.rt build/capsule/rv64-abi-mut.rt <<'PY'
from pathlib import Path
import sys, json
o,m=map(Path,sys.argv[1:])
a=o.read_bytes()
change=b'0x400000000000055'
assert a.count(change)==1
m.write_bytes(a.replace(change,b'0x400000000000056'))
args=(0x8000000000000001,0x81,0x100000000000053,0x80000001,0x200000000000077,0xff,0x300000000000079,0xffffffff,0x400000000000055)
assert all(args[i]==b for i,b in ((1,0x81),(3,0x80000001),(5,0xff),(7,0xffffffff)))
assert args[-1]==0x0400000000000055 and args[-1]+1==0x0400000000000056
PY
install -m 0444 "$RV64_P4/export-width.rt" "$receipt/export-width.rt"
install -m 0555 "$stage/wasmreader" "$receipt/typed-reader-x64.elf"
log(){ local n="$1"; shift; step "$@" >"$receipt/$n.log" 2>&1 || { cat "$receipt/$n.log" >&2; return 1; }; }
for k in original mutant; do
    phase="actual-compiler-and-interpreter-$k"
    case "$k" in original) a=orig; expect=73;; mutant) a=mut; expect=91;; esac
    source="build/capsule/rv64-abi-$a.rt"
    install -m 0444 "$source" "$receipt/$k.rt"
    log "$k-mir" "$compiler" "$stage" width_mixed mir "${native_args[@]}" "$source"
    log "$k-object" "$compiler" "$stage" width_mixed object --baseline "${native_args[@]}" "$source"
    log "$k-link" "$compiler" "$stage" width_mixed link --unproved "${native_objects[@]}" "$stage/width_mixed.object"
    install -m 0444 "$stage/width_mixed.mir" "$receipt/$k.mir"
    install -m 0444 "$stage/width_mixed.mir" "$stage/width-$k.mir"
    install -m 0555 "$stage/width_mixed.link" "$stage/native-width-$k"
    install -m 0555 "$stage/width_mixed.link" "$receipt/$k-native-x64.elf"
    rc=0
    $RUN_UNDER "$stage/native-width-$k" >"$receipt/$k-native.stdout" 2>"$receipt/$k-native.stderr" || rc=$?
    printf '%s\n' "$rc" >"$receipt/$k-native.status"
    test "$rc" = "$expect" && test ! -s "$receipt/$k-native.stdout" && test ! -s "$receipt/$k-native.stderr"
    timeout --kill-after=10s 90s $RUN_UNDER "$compiler" interpret --crate-name width_mixed --output "$stage/width-result-$k.txt" "${mir_args[@]}" "$stage/width_mixed.mir" >"$receipt/$k-interpreter.stdout" 2>"$receipt/$k-interpreter.stderr"
    install -m 0444 "$stage/width-result-$k.txt" "$receipt/$k-interpreter.status"
    grep -Fx "returned $expect" "$receipt/$k-interpreter.status"
    test ! -s "$receipt/$k-interpreter.stdout" && test ! -s "$receipt/$k-interpreter.stderr"
done
for k in original mutant; do
    for f in main add_lanes; do
        phase="typed-export-$k-$f"
        $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/width-$k.mir" "width_mixed::$f" >"$receipt/$k-$f.part" 2>"$receipt/$k-$f.stderr" ||
            { cat "$receipt/$k-$f.stderr" >&2; exit 1; }
        test ! -s "$receipt/$k-$f.stderr"
        mv "$receipt/$k-$f.part" "$receipt/$k-$f.jsonl"
    done
done
phase=wrong-target-producer-control
for target in wasm32-wasi-preview1 x86_64-linux rv64-linux-lp64; do
    if $RUN_UNDER "$stage/wasmreader" "$target" "$stage/width_mixed.mir" width_mixed::add_lanes >"$receipt/$target.part" 2>"$receipt/$target.rejection"; then exit 1; fi
    test ! -s "$receipt/$target.part"
    grep -Fx 'unrecognized RV64 v4 target' "$receipt/$target.rejection"
done
phase=describe-candidate-provenance
python3 - "$receipt" "$compiler" "$RUNNER_TEMP/stage5-accepted.zip" <<'PY'
from pathlib import Path
from hashlib import sha256
import json,sys
d,cc,ar=map(Path,sys.argv[1:])
def sha(p):return sha256(p.read_bytes()).hexdigest()
p={'schema':'rattle.rv64.mixed-width-candidate','version':4,'target':'rv64-linux-lp64d','pointer_bits':64,'byte_order':'little',
   'upstream':'3237c1496bb7566637d2bacf51c67d8c984d4e56','compiler_sha256':sha(cc),'compiler_archive_sha256':sha(ar),
   'typed_exporter_elf_sha256':sha(d/'typed-reader-x64.elf'),'typed_exporter_source_sha256':sha(d/'export-width.rt')}
ext={'.jsonl','.rt','.mir','.status','.rejection'}
f=[x for x in d.iterdir() if x.suffix in ext or x.name.endswith('-native-x64.elf')]
assert len(f)==18,[x.name for x in f]
p['files']={x.name:sha(x) for x in f}
(d/'candidate.json').write_text(json.dumps(p,sort_keys=True,indent=2)+'\n')
print(json.dumps(p,sort_keys=True,indent=2))
PY
phase=complete

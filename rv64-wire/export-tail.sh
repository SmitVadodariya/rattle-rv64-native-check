phase=verify-independent-upstream-packed-mir
python3 - "$RUNNER_TEMP" "$stage" "$receipt" <<'PY'
import hashlib,sys
from pathlib import Path
from zipfile import ZipFile
root,stage,dest=map(Path,sys.argv[1:])
for fn,pin,names in (
 ("operations-native.zip","20d6811f7c1b2724922c79964a3b1431d4371f76480f14e9542c40db07dffdb4",
    ("original.mir","mutant.mir","operations.rt","operations-mutant.rt","native-original.status","native-mutant.status","interpreter-original-result.txt","interpreter-mutant-result.txt")),
 ("wide-native.zip","8f02e54284984c353ce13879476b4f19cb37b199fa7e8a95a4b41027e0f32364",("original.mir",)),
):
 f=root/fn
 assert hashlib.sha256(f.read_bytes()).hexdigest()==pin
 with ZipFile(f) as z:
  for n in names:
   info=z.getinfo(n);assert 0<info.file_size<262144 and not info.is_dir()
   data=z.read(n)
   if n.endswith(".mir"):
    path="outside-subset.mir" if fn=="wide-native.zip" else "packed-"+n
    (stage/path).write_bytes(data)
   else:(dest/n).write_bytes(data)
original=(dest/"operations.rt").read_bytes();mutant=(dest/"operations-mutant.rt").read_bytes()
assert original.count(b"result \xe2\x89\xa1 7")==1 and original.count(b"store(with_addr(start, address), 7);")==1
assert original.replace(b"result \xe2\x89\xa1 7",b"result \xe2\x89\xa1 221").replace(b"store(with_addr(start, address), 7);",b"store(with_addr(start, address), 221);")==mutant
assert (dest/"native-original.status").read_text().strip()=="7" and (dest/"native-mutant.status").read_text().strip()=="221"
PY
phase=build-typed-rv64-evidence
install -m 0444 "$RV64_P0/export-operations.rt" "$receipt/export-operations.rt"
install -m 0555 "$stage/wasmreader" "$receipt/typed-reader-x64.elf"
for v in original mutant; do
  $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/packed-$v.mir" operations::main >"$receipt/$v.jsonl.part" 2>"$receipt/$v-export.stderr"
  test ! -s "$receipt/$v-export.stderr"
  mv "$receipt/$v.jsonl.part" "$receipt/$v.jsonl"
  install -m 0444 "$stage/packed-$v.mir" "$receipt/$v.mir"
done
for t in wasm32-wasi-preview1 x86_64-linux rv64-linux-lp64; do
  if $RUN_UNDER "$stage/wasmreader" "$t" "$stage/packed-original.mir" operations::main >"$receipt/$t.part" 2>"$receipt/$t.rejection"; then
    echo 'Unrecognized producer target unexpectedly accepted'; exit 1
  fi
  test ! -s "$receipt/$t.part"
  grep -Fx 'unrecognized v1 target' "$receipt/$t.rejection"
done
if $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/outside-subset.mir" wide::main >"$receipt/outside-subset.part" 2>"$receipt/outside-subset.rejection"; then
  echo 'Out-of-subset producer unexpectedly accepted'; exit 1
fi
grep -F 'v1 rejects' "$receipt/outside-subset.rejection"
if grep -q '"complete":' "$receipt/outside-subset.part"; then
  echo 'Unsuccessful producer emitted completion'; exit 1
fi
phase=describe-candidate-provenance
python3 - "$receipt" "$compiler" "$RUNNER_TEMP/stage5-accepted.zip" <<'PY'
import json,hashlib,sys
from pathlib import Path
d,cc,arc=map(Path,sys.argv[1:])
def sha(x):
 with x.open("rb") as o:return hashlib.file_digest(o,"sha256").hexdigest()
cases={}
for v,name,expected_exit in [("original","operations",7),("mutant","operations-mutant",221)]:
 packet=(d/(v+".jsonl")).read_bytes()
 rows=[json.loads(line) for line in packet.splitlines()]
 assert rows[0]=={"wire":"rattle.typed-mir","version":1,"target":"rv64-linux-lp64d",
                  "pointer_bits":64,"byte_order":"little","function":"operations::main",
                  "item_id":"17422456465260797478","result":"u8","locals":17,"terms":1}
 assert rows[-1]=={"complete":12}
 expected_text="returned "+str(expected_exit)
 assert (d/f"interpreter-{v}-result.txt").read_text().strip()==expected_text
 cases[v]={
  "packet_sha256":sha(d/f"{v}.jsonl"),"packed_mir_sha256":sha(d/f"{v}.mir"),
  "rattle_source_sha256":sha(d/(name+".rt")),"native_status_digest":sha(d/f"native-{v}.status"),
  "interpreter_status_digest":sha(d/f"interpreter-{v}-result.txt")}
p={"schema":"rattle.typed-mir.provenance","version":1,"target":"rv64-linux-lp64d",
   "upstream":"3237c1496bb7566637d2bacf51c67d8c984d4e56",
   "compiler_sha256":sha(cc),"compiler_archive_sha256":sha(arc),
   "typed_exporter_elf_sha256":sha(d/"typed-reader-x64.elf"),
   "typed_exporter_source_sha256":sha(d/"export-operations.rt"),"cases":cases}
(d/"candidate-provenance.json").write_text(json.dumps(p,indent=2)+"\n")
print(json.dumps(p,indent=2))
PY
phase=complete

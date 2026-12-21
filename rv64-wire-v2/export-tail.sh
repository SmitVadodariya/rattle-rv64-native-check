phase=verify-pinned-two-crate-source-and-typed-MIR
python3 - "$RUNNER_TEMP" "$stage" "$receipt" "$repo" <<'PY'
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import sys
root,stage,dest,repo=map(Path,sys.argv[1:])
native=root/'padded-native.zip'
assert sha256(native.read_bytes()).hexdigest()=='0441c3f71bd5cd756c315919d055c53afa5557965137533730cb00172220acfe'
with ZipFile(native) as z:
    names=('app.rt','records.rt','records-mutant.rt','original-app.mir','mutant-app.mir',
           'original-records.mir','mutant-records.mir','native-original.status','native-mutant.status',
           'interpreter-original-result.txt','interpreter-mutant-result.txt')
    for n in names:
        assert 0<z.getinfo(n).file_size<32768 and z.namelist().count(n)==1
        (dest/n).write_bytes(z.read(n))
        if n.endswith('.mir'):(stage/n).write_bytes(z.read(n))
    for case in ('original','mutant'):
        for tool in ('native','interpreter'):
            for io in ('stdout','stderr'):
                assert z.read(f'{tool}-{case}.{io}')==b''
p=repo/'rattle/tests/language/padded'
app=(dest/'app.rt').read_bytes(); records=(dest/'records.rt').read_bytes()
assert app==(p/'app/src/main.rt').read_bytes()
assert records==(p/'records/src/lib.rt').read_bytes()
assert records.count(b'after: 4,')==1
assert records.replace(b'after: 4,',b'after: 5,')==(dest/'records-mutant.rt').read_bytes()
assert (dest/'original-app.mir').read_bytes()==(dest/'mutant-app.mir').read_bytes()
assert (dest/'original-records.mir').read_bytes()!=(dest/'mutant-records.mir').read_bytes()
for v,n in (('original',0),('mutant',1)):
    assert (dest/f'native-{v}.status').read_text()==f'{n}\n'
    assert (dest/f'interpreter-{v}-result.txt').read_text()==f'returned {n}\n'
wide=root/'wide-native.zip'
assert sha256(wide.read_bytes()).hexdigest()=='8f02e54284984c353ce13879476b4f19cb37b199fa7e8a95a4b41027e0f32364'
with ZipFile(wide) as z:
    assert 0<z.getinfo('original.mir').file_size<262144
    (stage/'outside-subset.mir').write_bytes(z.read('original.mir'))
PY
phase=emit-fresh-rv64-v2-wire
install -m 0444 "$RV64_P2/export-records.rt" "$receipt/export-records.rt"
install -m 0555 "$stage/wasmreader" "$receipt/typed-reader-x64.elf"
for v in original mutant; do
  $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/$v-app.mir" app::main function >"$receipt/$v-app.part" 2>"$receipt/$v-app.stderr"
  $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/$v-records.mir" records::record function >"$receipt/$v-producer.part" 2>"$receipt/$v-producer.stderr"
  $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/$v-records.mir" records::Record layout >"$receipt/$v-layout.part" 2>"$receipt/$v-layout.stderr"
  for k in app producer layout; do
    test ! -s "$receipt/$v-$k.stderr"
    mv "$receipt/$v-$k.part" "$receipt/$v-$k.jsonl"
  done
done
for t in wasm32-wasi-preview1 x86_64-linux rv64-linux-lp64; do
  if $RUN_UNDER "$stage/wasmreader" "$t" "$stage/original-app.mir" app::main function >"$receipt/$t.part" 2>"$receipt/$t.rejection"; then
    echo 'Unrecognized producer target unexpectedly accepted'; exit 1
  fi
  test ! -s "$receipt/$t.part"
  grep -Fx 'unrecognized RV64 v2 target' "$receipt/$t.rejection"
done
if $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/original-records.mir" records::wide layout >"$receipt/wrong-layout.part" 2>"$receipt/wrong-layout.rejection"; then
  echo 'Out-of-subset producer unexpectedly accepted'; exit 1
fi
grep -Fx 'v2 layout selector not found' "$receipt/wrong-layout.rejection"
test ! -s "$receipt/wrong-layout.part"
if $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/outside-subset.mir" wide::main function >"$receipt/wide.part" 2>"$receipt/wide.rejection"; then
  echo 'Wide typed producer unexpectedly accepted'; exit 1
fi
grep -F 'v2 excludes' "$receipt/wide.rejection"
if grep -q '"complete":' "$receipt/wide.part"; then exit 1; fi
phase=describe-candidate-provenance
python3 - "$receipt" "$compiler" "$RUNNER_TEMP/stage5-accepted.zip" <<'PY'
from hashlib import sha256
from pathlib import Path
import sys,json
d,cc,arc=map(Path,sys.argv[1:])
def sha(p): return sha256(p.read_bytes()).hexdigest()
cases={}
for v,s in (('original','records.rt'),('mutant','records-mutant.rt')):
    parts={'app_packet':f'{v}-app.jsonl','producer_packet':f'{v}-producer.jsonl',
           'layout_packet':f'{v}-layout.jsonl','app_packed_mir':f'{v}-app.mir',
           'records_packed_mir':f'{v}-records.mir','app_source':'app.rt','records_source':s,
           'native_status':f'native-{v}.status','interpreter_status':f'interpreter-{v}-result.txt'}
    ids={}
    for k,name,id,kind in [('app','app::main','12930405624297993497','function'),
                           ('producer','records::record','9050541498867708228','function'),
                           ('layout','records::Record','16799952813525644004','layout')]:
        rows=[json.loads(row) for row in (d/f'{v}-{k}.jsonl').read_text().splitlines()]
        h=rows[0]
        assert (h['wire'],h['version'],h['target'],h['pointer_bits'],h['byte_order'])==('rattle.typed-mir',2,'rv64-linux-lp64d',64,'little')
        assert (h['name'],h['item_id'],h['kind'])==(name,id,kind)
        assert list(rows[-1])==['complete'] and rows[-1]['complete']>0
        ids[k]=id
    cases[v]={'files':{k:sha(d/n) for k,n in parts.items()},'items':ids}
p={'schema':'rattle.rv64.typed-mir.provenance','version':2,'target':'rv64-linux-lp64d','pointer_bits':64,'byte_order':'little',
   'upstream':'3237c1496bb7566637d2bacf51c67d8c984d4e56',
   'compiler_sha256':sha(cc),'compiler_archive_sha256':sha(arc),'typed_exporter_elf_sha256':sha(d/'typed-reader-x64.elf'),
   'typed_exporter_source_sha256':sha(d/'export-records.rt'),
   'x64_oracle_artifact':17412503247,'x64_oracle_sha256':'0441c3f71bd5cd756c315919d055c53afa5557965137533730cb00172220acfe','cases':cases}
(d/'candidate-provenance.json').write_text(json.dumps(p,indent=2,sort_keys=True)+'\n')
print(json.dumps(p,indent=2))
PY
phase=complete

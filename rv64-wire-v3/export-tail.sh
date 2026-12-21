phase=review-real-native-and-interpreter-MIR
python3 - "$RUNNER_TEMP" "$stage" "$receipt" "$repo" <<'PY'
from pathlib import Path
from zipfile import ZipFile
import hashlib,sys
r,s,d,repo=map(Path,sys.argv[1:])
def sha(data):return hashlib.sha256(data).hexdigest()
p=r/'original-native.zip'
assert sha(p.read_bytes())=='44ecbf1236b8fc8f7cbb27f1bcca62ef64ecab84ccc2f9ba65bf2ada6610bfed'
cases={'frugal-original':42,'frugal-mutant':40,'levels':7}
src={'frugal-original.rt':'allowing/frugal/src/main.rt','levels-app.rt':'levels/app/src/main.rt','levels-inherits.rt':'levels/inherits/src/lib.rt'}
mir={'frugal-mutant.mir':'eea7800e7fc71e9dfe0f51fb344da63d3176b339ad2699cd89ecbf152a9f7a13',
     'frugal-original.mir':'cca6b37b40ec2a5e76db248636158753b5bf0a8dd63d5e23e6aeba8055b88638',
     'levels-app.mir':'5df8ec0fac8984943ac488e6424f669f61ac8cc294baa4542c5c59f653812187',
     'levels-inherits.mir':'84de33c33ce83831ffaddd798e69c00ec177825a5396d172eef0e13e05b9ff51'}
with ZipFile(p) as a:
    for n,v in {**src,'frugal-mutant.rt':None}.items():
        assert 0<a.getinfo(n).file_size<32768 and a.namelist().count(n)==1
        b=a.read(n);(d/n).write_bytes(b)
        if v: assert (repo/'rattle/tests/programs'/v).read_bytes()==b
    u=a.read('frugal-original.rt')
    assert u.count(b'half(84)')==1 and u.count(b'result \xe2\x89\xa1 42')==1
    assert u.replace(b'half(84)',b'half(80)').replace(b'result \xe2\x89\xa1 42',b'result \xe2\x89\xa1 40')==a.read('frugal-mutant.rt')
    for n,h in mir.items():
        assert 0<a.getinfo(n).file_size<32768 and a.namelist().count(n)==1
        b=a.read(n);assert sha(b)==h
        (s/n).write_bytes(b);(d/n).write_bytes(b)
    for k,n in cases.items():
        expect={'native':f'{n}\n','interpreter':f'returned {n}\n'}
        for run,e in expect.items():
            v=f'{k}-{run}.status'
            assert a.read(v).decode()==e
            (d/v).write_bytes(a.read(v))
            for io in ('stdout','stderr'):
                assert a.read(f'{k}-{run}.{io}')==b''
b=r/'borrowed-native.zip'
assert sha(b.read_bytes())=='e554cbb425666147a6a21ff2769506385a2c82e763d966e1cd84e3f3df5d362c'
with ZipFile(b) as z:
    assert 0<z.getinfo('proved.mir').file_size<262144 and z.namelist().count('proved.mir')==1
    m=z.read('proved.mir')
    (s/'borrowed.mir').write_bytes(m)
    (d/'borrowed.mir').write_bytes(m)
PY
phase=fresh-rv64-copy-scalar-export
install -m 0444 "$RV64_P3/export-call-closure.rt" "$receipt/export-call-closure.rt"
install -m 0555 "$stage/wasmreader" "$receipt/typed-reader-x64.elf"
out(){
  local name="$1" mir="$2" selector="$3"
  $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/$mir.mir" "$selector" >"$receipt/$name.part" 2>"$receipt/$name.stderr"
  test ! -s "$receipt/$name.stderr"
  mv "$receipt/$name.part" "$receipt/$name.jsonl"
}
for k in frugal-original frugal-mutant; do
  out "$k-main" "$k" frugal::main
  out "$k-half" "$k" frugal::half
done
out levels-main levels-app level_app::main
for k in seven same keep; do out "levels-$k" levels-inherits "inherits::$k"; done
for target in wasm32-wasi-preview1 x86_64-linux rv64-linux-lp64; do
  if $RUN_UNDER "$stage/wasmreader" "$target" "$stage/frugal-original.mir" frugal::half >"$receipt/$target.part" 2>"$receipt/$target.rejection"; then exit 1; fi
  test ! -s "$receipt/$target.part"
  grep -Fx 'unrecognized RV64 v3 target' "$receipt/$target.rejection"
done
if $RUN_UNDER "$stage/wasmreader" rv64-linux-lp64d "$stage/borrowed.mir" proved::reset >"$receipt/borrowed.part" 2>"$receipt/borrowed.rejection"; then exit 1; fi
test ! -s "$receipt/borrowed.part"
grep -Fx 'v3 cannot infer borrow ownership' "$receipt/borrowed.rejection"
phase=seal-rv64-candidate
python3 - "$receipt" "$compiler" "$RUNNER_TEMP/stage5-accepted.zip" <<'PY'
from pathlib import Path
from hashlib import sha256
import json,sys
d,cc,ar=map(Path,sys.argv[1:])
def sha(x):return sha256(x.read_bytes()).hexdigest()
p={'schema':'rattle.rv64.copy-scalar-candidate','version':3,'target':'rv64-linux-lp64d','pointer_bits':64,'byte_order':'little',
   'upstream':'3237c1496bb7566637d2bacf51c67d8c984d4e56','compiler_sha256':sha(cc),'compiler_archive_sha256':sha(ar),
   'typed_exporter_elf_sha256':sha(d/'typed-reader-x64.elf'),'typed_exporter_source_sha256':sha(d/'export-call-closure.rt'),
   'native_oracle_artifact':17414973965,'native_oracle_sha256':'44ecbf1236b8fc8f7cbb27f1bcca62ef64ecab84ccc2f9ba65bf2ada6610bfed',
   'borrow_control_artifact':17412934715,'borrow_control_sha256':'e554cbb425666147a6a21ff2769506385a2c82e763d966e1cd84e3f3df5d362c'}
files=[f for f in d.iterdir() if f.suffix in ('.jsonl','.mir','.rt','.status','.rejection')]
packet={f'{k}-{fn}.jsonl' for k in ('frugal-original','frugal-mutant') for fn in ('main','half')}
packet|={f'levels-{fn}.jsonl' for fn in ('main','keep','same','seven')}
sources={'frugal-original.rt','frugal-mutant.rt','levels-app.rt','levels-inherits.rt','export-call-closure.rt'}
binaries={'frugal-original.mir','frugal-mutant.mir','levels-app.mir','levels-inherits.mir','borrowed.mir'}
statuses={f'{k}-{run}.status' for k in ('frugal-original','frugal-mutant','levels') for run in ('native','interpreter')}
proofs={f'{k}.rejection' for k in ('borrowed','wasm32-wasi-preview1','x86_64-linux','rv64-linux-lp64')}
assert {f.name for f in files}==packet|sources|binaries|statuses|proofs,[f.name for f in files]
p['files']={f.name:sha(f) for f in files}
(d/'candidate.json').write_text(json.dumps(p,indent=2,sort_keys=True)+'\n')
print(json.dumps(p,indent=2,sort_keys=True))
PY
phase=complete

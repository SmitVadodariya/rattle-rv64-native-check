#!/usr/bin/env python3
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import json,sys
a,out=map(Path,sys.argv[1:])
p=json.loads(Path(__file__).with_name('typed-manifest.json').read_bytes())
if sha256(a.read_bytes()).hexdigest()!='d6051f2f16fee80dd2850e6bf3c67b45aca747ae96199f259fff0363c40d9cc9':raise RuntimeError('not exact official producer archive')
out.mkdir()
with ZipFile(a) as z:
    if len(z.namelist())!=len(set(z.namelist())):raise RuntimeError('duplicate evidence')
    for n,h in p.items():
        assert '/' not in n and '\\' not in n
        i=z.getinfo(n)
        assert not i.is_dir() and i.file_size<250000
        b=z.read(i)
        if sha256(b).hexdigest()!=h:raise RuntimeError(n+' evidence mismatch')
        (out/n).write_bytes(b)
assert (out/'terminal.tsv').read_bytes()==b'complete\t0\n'

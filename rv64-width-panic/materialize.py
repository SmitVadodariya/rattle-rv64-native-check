"""Unpack only the pinned public original-source/compiler artifact."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import sys
PRODUCER='0d309d021dc84f7fa6957db1235e64cc2e28837c'
ARTIFACT=17859622500
ARCHIVE='e76d32e4d1253ea90f1d2b0bfe6e24fa39c6357c337ac82d31f70355e29a3781'

def restore(zfile,root):
    zfile,root=Path(zfile),Path(root)
    if sha256(zfile.read_bytes()).hexdigest()!=ARCHIVE:raise ValueError('unsealed compiler producer archive')
    root.mkdir(exist_ok=True)
    names=['core-panic-typed.txt','core-mir.sha256','export-width.rt','terminal.tsv']
    for mode in ('original','mutant','overflow','relocated'):
        names.extend(mode+sfx for sfx in ('-add_lanes.jsonl','-main.jsonl','-file.jsonl','.mir','.rt',
                                           '-native.status','-interpreter.status','-native-x64.elf'))
        if mode in ('overflow','relocated'):
            names.extend(mode+sfx for sfx in ('-native.stderr','-native.stdout','-interpreter-result.txt'))
    with ZipFile(zfile) as z:
        for n in names:
            if z.namelist().count(n)!=1 or z.getinfo(n).file_size>2_000_000:raise ValueError('unsafe member '+n)
            (root/n).write_bytes(z.read(n))
if __name__=='__main__':restore(*sys.argv[1:])

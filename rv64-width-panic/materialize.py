"""Unpack only the pinned public original-source/compiler artifact."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import sys
PRODUCER='a32d70a97902219af40aa7a6812e0922e74a553d'
ARTIFACT=17434405495
ARCHIVE='5c4376980c7a0c1448ccfb1b2f55a2ee345bf826a35d46757b60b99c248878c1'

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

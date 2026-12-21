#!/usr/bin/env python3
"""Static ELF and exact original/native-mutant runnable paired controls."""
import hashlib,json,resource,struct,subprocess,sys
from pathlib import Path
ENV={"LC_ALL":"C","PATH":"/usr/bin:/bin"}
BASE="9c0502312a633b6ea83298b8ae6c758a53929b46e190875bc587f10abbdae1da"
MUTANT="2635865846b1b35eb18e23cff634087dbe744025dbc2c4dca8e71dbb09ec88ec"
def need(ok,r):
    if not ok:raise ValueError(r)
def s(b):
    return hashlib.sha256(b).hexdigest()
def elf(p):
    raw=Path(p).read_bytes()
    need(raw[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<HH",raw,16)==(2,243),("not RV64 little-endian ET_EXEC",p))
    entry,off=struct.unpack_from("<QQ",raw,24)
    entsize,count=struct.unpack_from("<HH",raw,54)
    need(entry>0 and entsize>=56 and off+entsize*count<=len(raw),"missing valid program header")
    types=[struct.unpack_from("<I",raw,off+i*entsize)[0] for i in range(count)]
    need(1 in types and 2 not in types and 3 not in types,"dynamic environment required")
    return {"sha256":s(raw),"entry":entry,"program_headers":count,"elf_requires_loader":False}
def run(prefix, p, golden, size):
    r=subprocess.run([*prefix,p],input=b"",capture_output=True,timeout=35,env=ENV)
    need(r.returncode==0 and r.stderr==b"",("program return/stderr",r.returncode,r.stderr))
    need(len(r.stdout)==size and r.stdout.count(b"\n")==65585 and s(r.stdout)==golden,
         ("wrong original native-x64 oracle witness",len(r.stdout),s(r.stdout)))
    return r.stdout
def main(output, original, mutant, *prefix):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    a,b=elf(original),elf(mutant)
    need(a["sha256"]!=b["sha256"],"source mutation compiled to same ELF")
    x=run(prefix,original,BASE,704099)
    y=run(prefix,mutant,MUTANT,704159)
    a.update({"stdout_sha256":s(x),"stdout_bytes":len(x),"lines":65585})
    b.update({"stdout_sha256":s(y),"stdout_bytes":len(y),"lines":65585})
    xlines=x.splitlines();ylines=y.splitlines()
    changed=[i+1 for i,(p,q) in enumerate(zip(xlines,ylines,strict=True)) if p!=q]
    need(len(changed)==65536 and changed[0]==50 and changed[-1]==65585,
         "seed control failed to preserve precisely the 49 iterator lines")
    out=Path(output)
    (out/"original.stdout").write_bytes(x)
    (out/"mutant.stdout").write_bytes(y)
    rec={"original":a,"seed_mutant":b,"first_changed_line":changed[0],"changed_lines":len(changed),
         "entry_abi":"Linux RV64 freestanding _start; direct write/exit syscalls",
         "source_lifetime_assertions":{"iterator_construct":8,"iterator_next":64,
                                      "iterator_drop":8,"scalar_calls":65585}}
    (out/"paired.json").write_text(json.dumps(rec,sort_keys=True,indent=2)+"\n")
    print((out/"paired.json").read_text(),end="")
if __name__=="__main__":main(*sys.argv[1:])

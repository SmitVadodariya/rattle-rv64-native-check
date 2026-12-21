#!/usr/bin/env python3
"""Compare exact standalone RV64 process exits with frozen independent oracles."""
import hashlib,json,struct,subprocess,sys
from pathlib import Path

def need(x,what):
    if not x:raise RuntimeError(what)
def digest(b):
    return hashlib.sha256(b).hexdigest()
def elf(path):
    b=path.read_bytes()
    need(b[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<HH",b,16)==(2,243),"not little-endian RV64 ET_EXEC")
    entry,offset=struct.unpack_from("<QQ",b,24)
    flags,=struct.unpack_from("<I",b,48)
    size,count=struct.unpack_from("<HH",b,54)
    need(entry>0 and flags&6==4 and size>=56 and offset+count*size<=len(b),"wrong LP64D ELF data contract")
    hdr=[struct.unpack_from("<II",b,offset+i*size) for i in range(count)]
    need(any(t==1 for t,f in hdr) and not any(t in (2,3) for t,f in hdr) and
         not any(t==0x6474e551 and f&1 for t,f in hdr),"unexpected dynamic loader or executable stack")
    return {"elf_sha256":digest(b),"entry":entry,"elf_flags":flags,"elf_class":64,"elf_runtime_loader":False}
def main(stage,out,*prefix):
    root=Path(stage).resolve();evidence={}
    for case in ("original","mutant"):
        path=root/(case+".elf");r=elf(path)
        native=(root/f"native-{case}.status").read_text(encoding="ascii").strip()
        inter=(root/f"interpreter-{case}-result.txt").read_text(encoding="ascii").strip()
        need(native.isascii() and native.isdecimal() and inter=="returned "+native,"invalid independent reference receipt")
        value=int(native)
        need(0<=value<256,"non-u8 reference result")
        p=subprocess.run([*prefix,str(path)],input=b"",capture_output=True,timeout=10,
                         env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        need(p.returncode==value and p.stdout==b"" and p.stderr==b"",
             (case,"expected exact exit and empty output",value,p.returncode,p.stdout,p.stderr))
        r.update({"exit_status":p.returncode,"stdout_bytes":0,"stderr_bytes":0})
        evidence[case]=r
    need(evidence["original"]["elf_sha256"]!=evidence["mutant"]["elf_sha256"] and
         evidence["original"]["exit_status"]!=evidence["mutant"]["exit_status"],
         "compiled original and real source mutation do not distinguish")
    Path(out).write_text(json.dumps(evidence,indent=2,sort_keys=True)+"\n",encoding="ascii")
    print(Path(out).read_text(),end="")
if __name__=="__main__":main(*sys.argv[1:])

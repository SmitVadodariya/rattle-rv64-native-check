#!/usr/bin/env python3
"""Use simple process exit as oracle; same exact input bytes for QEMU and native."""
import hashlib,json,signal,struct,subprocess,sys
from pathlib import Path

CASES=('original','mutant','geometry','oob_u64','bad_root_before_init','strict_u8_overflow')
NEG=set(CASES[3:])

def need(x,msg):
    if not x:raise RuntimeError(msg)

def elf(path):
    b=path.read_bytes()
    need(len(b)>=64 and b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(2,243),'not RV64 ET_EXEC')
    entry,offset=struct.unpack_from('<QQ',b,24)
    flags,=struct.unpack_from('<I',b,48)
    size,count=struct.unpack_from('<HH',b,54)
    need(entry>0 and flags&6==4 and size>=56 and offset+count*size<=len(b),'not LP64D static ELF')
    hdr=[struct.unpack_from('<II',b,offset+i*size) for i in range(count)]
    need(any(t==1 for t,f in hdr) and not any(t in (2,3) for t,f in hdr) and
         not any(t==0x6474e551 and f&1 for t,f in hdr),'dynamic loader or executable stack')
    return {'elf_sha256':hashlib.sha256(b).hexdigest(),'entry':entry,'elf_flags':flags,'width':64,'dynamic_loader':False}

def main(root,out,*emulator):
    r=Path(root).resolve()
    q={}
    diag={}
    for val in CASES:
        p=r/(val+'.elf'); row=elf(p)
        expected=0
        if val in ('original','mutant'):
            v=(r/f'native-{val}.status').read_text().strip()
            want='0' if val=='original' else '1'
            need(v==want and (r/f'interpreter-{val}-result.txt').read_text().strip()=='returned '+v,'reference disagreement')
            expected=int(v)
        if val in NEG: expected=-signal.SIGTRAP
        t=subprocess.run([*emulator,str(p)],input=b'',capture_output=True,timeout=10,
                         env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        need(t.returncode==expected and t.stdout==b'' and (val in NEG or t.stderr==b''),
             (val,'wrong result',expected,t.returncode,t.stdout,t.stderr))
        row.update(exit=t.returncode,stdout_bytes=len(t.stdout),negative_only=val in NEG)
        diag[val]={'stderr_bytes':len(t.stderr),'stderr':t.stderr.decode('ascii',errors='backslashreplace')}
        q[val]=row
    need(len({row['elf_sha256'] for row in q.values()})==len(q),'independent ELFs failed to distinguish')
    Path(out).write_text(json.dumps(q,indent=2,sort_keys=True)+'\n')
    Path(out+'.diag').write_text(json.dumps(diag,indent=2,sort_keys=True)+'\n')
    print(Path(out).read_text(),end='')
if __name__=='__main__':main(*sys.argv[1:])

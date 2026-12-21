#!/usr/bin/env python3
import json,struct,hashlib,subprocess,sys
from pathlib import Path
CASES={'frugal-original':42,'frugal-mutant':40,'levels':7,'abi-probe':0}
def need(v,msg):
    if not v:raise RuntimeError(msg)
def main(stage,out,*prefix):
    r=Path(stage).resolve()
    ret={}
    for v,expected in CASES.items():
        f=r/f'{v}.elf'; b=f.read_bytes()
        need(len(b)>=64 and b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(2,243),'bad ELF class, endianness or ISA')
        entry,o=struct.unpack_from('<QQ',b,24)
        flags,=struct.unpack_from('<I',b,48)
        size,count=struct.unpack_from('<HH',b,54)
        need(entry>0 and flags&6==4 and size>=56 and o+count*size<=len(b),'bad LP64D ABI')
        h=[struct.unpack_from('<II',b,o+i*size) for i in range(count)]
        need(any(x==1 for x,f in h) and not any(x in (2,3) or (x==0x6474e551 and f&1) for x,f in h),'ELF has runtime loader or executable stack')
        if v!='abi-probe':
            need((r/f'{v}-native.status').read_text()==f'{expected}\n' and
                 (r/f'{v}-interpreter.status').read_text()==f'returned {expected}\n','oracle mismatch')
        u=subprocess.run([*prefix,str(r/f'{v}.elf')],input=b'',capture_output=True,timeout=10,
                         env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        need((u.returncode,u.stdout,u.stderr)==(expected,b'',b''),(v,u.returncode,u.stdout,u.stderr))
        ret[v]={'elf_sha256':hashlib.sha256(b).hexdigest(),'entry':entry,'elf_flags':flags,
                'status':u.returncode,'stdout':len(u.stdout),'stderr':len(u.stderr)}
    need(len({v['elf_sha256'] for v in ret.values()})==len(ret),'two verdicts shared an ELF')
    Path(out).write_text(json.dumps(ret,indent=2,sort_keys=True)+'\n')
    print(Path(out).read_text(),end='')
if __name__=='__main__':main(*sys.argv[1:])

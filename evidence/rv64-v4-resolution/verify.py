#!/usr/bin/env python3
from pathlib import Path
import json,struct,hashlib,signal,subprocess,sys
CASES={'original':73,'mutant':91,'observe-original':73,'observe-mutant':91,'wrong-stack':-signal.SIGTRAP}
def need(x,msg):
    if not x:raise RuntimeError(msg)
def main(stage,out,*emulator):
    r=Path(stage).resolve();ret={};diag={}
    for v,expect in CASES.items():
        b=(r/f'{v}.elf').read_bytes()
        need(len(b)>=64 and b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(2,243),'bad ELF machine/class/endian')
        entry,o=struct.unpack_from('<QQ',b,24)
        flags,=struct.unpack_from('<I',b,48)
        size,count=struct.unpack_from('<HH',b,54)
        need(entry>0 and flags&6==4 and size>=56 and o+count*size<=len(b),'bad LP64D ABI')
        h=[struct.unpack_from('<II',b,o+i*size) for i in range(count)]
        need(any(x==1 for x,f in h) and not any(x in (2,3) or (x==0x6474e551 and f&1) for x,f in h),'ELF has runtime loader/executable stack')
        if v in ('original','mutant'):
            need((r/f'{v}-native.status').read_text()==f'{expect}\n' and
                 (r/f'{v}-interpreter.status').read_text()==f'returned {expect}\n','independent oracle mismatch')
        u=subprocess.run([*emulator,str(r/f'{v}.elf')],input=b'',capture_output=True,timeout=10,
                         env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        need((u.returncode,u.stdout)==(expect,b'') and (v=='wrong-stack' or u.stderr==b''),(v,u.returncode,u.stdout,u.stderr))
        ret[v]={'elf_sha256':hashlib.sha256(b).hexdigest(),'entry':entry,'elf_flags':flags,'status':u.returncode,'stdout':len(u.stdout)}
        diag[v]={'stderr_bytes':len(u.stderr),'stderr':u.stderr.decode('ascii',errors='backslashreplace')}
    need(len({v['elf_sha256'] for v in ret.values()})==len(ret),'separate witnesses share ELF')
    Path(out).write_text(json.dumps(ret,indent=2,sort_keys=True)+'\n')
    Path(out+'.diag').write_text(json.dumps(diag,indent=2,sort_keys=True)+'\n')
    print(Path(out).read_text(),end='')
if __name__=='__main__':main(*sys.argv[1:])

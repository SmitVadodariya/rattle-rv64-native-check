#!/usr/bin/env python3
from hashlib import sha256
from pathlib import Path
import json,sys,subprocess,struct
ROOT=Path(sys.argv[1]).resolve(); OUT=Path(sys.argv[2]);prefix=sys.argv[3:]
need=lambda x,y:None if x else fail(y)
def fail(y):raise RuntimeError(y)
o={}
for name,want in (('original',73),('mutant',91),('observe-original',73),('observe-mutant',91)):
 f=ROOT/(name+'.elf'); b=f.read_bytes()
 need(b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(2,243),'wrong RV64 static ELF')
 flags,=struct.unpack_from('<I',b,48)
 off,=struct.unpack_from('<Q',b,32);span,num=struct.unpack_from('<HH',b,54)
 need(flags&6==4 and span>=56 and off+span*num<=len(b),'wrong RV64 LP64D ABI')
 hs=[struct.unpack_from('<II',b,off+i*span) for i in range(num)]
 need(not any(t in (2,3) or (t==0x6474e551 and f&1) for t,f in hs),'non-freestanding ELF')
 q=subprocess.run([*prefix,str(f)],input=b'',capture_output=True,timeout=10,env={'LC_ALL':'C','PATH':'/usr/bin:/bin'})
 need((q.returncode,q.stdout,q.stderr)==(want,b'',b''),(name,q.returncode,q.stdout,q.stderr))
 o[name]={'status':want,'stdout_bytes':0,'stderr_bytes':0,'sha256':sha256(b).hexdigest()}
need(not (ROOT/'overflow.elf').exists(),'admission produced an ELF for a reachable native panic')
OUT.write_text(json.dumps(o,sort_keys=True,indent=2)+'\n')
print(OUT.read_text(),end='')

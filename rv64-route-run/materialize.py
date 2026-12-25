"""Authenticated original compiler packet/ELF closure; no hand-authored wire input."""
import hashlib,json,re,struct,subprocess,zipfile
from pathlib import Path
KS=('addok','addfail','subok','subfail','tag2','tag255')
ARCH='eb4be1f933bfb91ce29f82f4fd3675a34c57288d205de89c65cb34d74475a758'
CORE='42c719b7b3aadad63e4be3459800770c23af4edd1088a6942f11fdcb7611594a'
def need(x,msg):
    if not x:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def decode(elf,k):
    data=elf.read_bytes();p=f'build/capsule/route-{k}.rt'.encode()
    blob=bytes([len(p)])+p+bytes(255-len(p));off=data.find(blob);need(off>=0 and data.find(blob,off+1)<0,'nonunique source File')
    need(data[:6]==b'\x7fELF\x02\x01' and int.from_bytes(data[18:20],'little')==62,'not native original x86')
    phoff=struct.unpack_from('<Q',data,32)[0];ents,count=struct.unpack_from('<HH',data,54);va=[]
    for j in range(count):
        typ,flags,po,pv,_,sz,_,_=struct.unpack_from('<IIQQQQQQ',data,phoff+j*ents)
        if typ==1 and flags&2==0 and po<=off and off+256<=po+sz:va.append(pv+off-po)
    need(len(va)==1,'original source static not in readonly LOAD')
    texts={f:subprocess.check_output(['objdump','-d','--disassemble=route_fixture::'+f,str(elf)],text=True) for f in ('checked_add','checked_sub','route','main')}
    for f in ('checked_add','checked_sub'):
        need(bool(re.search(r'\blea\w*\s+[^\n]*\(%rip\)[^\n]*#\s*'+format(va[0],'x')+r'\b',texts[f])),'original arithmetic does not reference source static')
    for f,want in {'checked_add':['core::panicking::failed_operator_at'],'checked_sub':['core::panicking::failed_operator_at'],'route':['route_fixture::checked_add','route_fixture::checked_sub'],'main':['std::rt::enter_main','route_fixture::route','std::rt::leave_main']}.items():
        calls=re.findall(r'\bcall\w*\s+[^\n]*<([^>]+)>',texts[f]);need(calls==want,'reference x64 direct-call graph '+str((f,calls)))
    return list(struct.unpack('<32Q',blob)),texts
def copyzip(path,out,names,expected):
    need(sha(Path(path).read_bytes())==expected,'unsealed zip')
    with zipfile.ZipFile(path) as z:
        ns=z.namelist();need(len(ns)==len(set(ns)) and z.testzip() is None,'zip CRC/duplicates')
        for n in names:
            v=z.read(n);need(len(v)<2_000_000,'member size');(out/n).write_bytes(v)
def extract(typed,core,out):
    out.mkdir(exist_ok=True)
    copyzip(typed,out,[k+s for k in KS for s in ('.rt','.mir','-native.elf','-native.stdout','-native.stderr','-native.status','-interpreter-result.txt','-checked_add.jsonl','-checked_sub.jsonl','-route.jsonl','-main.jsonl')],ARCH)
    copyzip(core,out,['panicking-link.rt','panicking.rt','core-panic-typed.txt','core-mir.sha256','process.rt','authentic-enter.txt','authentic-leave.txt','generated-lp64-stream.c','generated-writer.c'],CORE)
    for k in KS:
        w,texts=decode(out/(k+'-native.elf'),k)
        (out/(k+'-static.json')).write_text(json.dumps(w)+'\n')
        for f,t in texts.items():(out/(k+'-original-'+f+'.s')).write_text(t)

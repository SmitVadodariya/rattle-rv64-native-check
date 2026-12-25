"""Extract the exact producer's narrow inputs and independently inspect the original x64 binary's source static."""
import hashlib,json,re,struct,subprocess,sys,zipfile
from pathlib import Path
def need(x,msg):
    if not x:raise ValueError(msg)
def sha(d):return hashlib.sha256(d).hexdigest()
def static_from_elf(elf,k):
    data=elf.read_bytes();p=f'build/capsule/subtract-{k}.rt'.encode()
    # Rattle original File is [u64;32]: length, up to 255 bytes, zero pad.
    blob=bytes([len(p)])+p+bytes(255-len(p));off=data.find(blob);need(off>=0 and data.find(blob,off+1)<0,'non-unique source static')
    # Check those exact bytes belong to a read-only mapped LOAD segment. Use its VA, not file offset.
    need(data[:6]==b'\x7fELF\x02\x01' and int.from_bytes(data[18:20],'little')==62,'not original x86 ELF')
    phoff=struct.unpack_from('<Q',data,32)[0];ents,count=struct.unpack_from('<HH',data,54)
    va=[]
    for j in range(count):
        typ,flags,po,pv,_,size,_,_=struct.unpack_from('<IIQQQQQQ',data,phoff+j*ents)
        if typ==1 and (flags & 2)==0 and po<=off and off+256<=po+size:va.append(pv+off-po)
    need(len(va)==1,'unbound source mapping')
    dis=subprocess.check_output(['objdump','-d','--disassemble=sub_fixture::subtract',str(elf)],text=True)
    need(bool(re.search(r'\blea\w*\s+[^\n]*\(%rip\)[^\n]*#\s*'+format(va[0],'x')+r'\b',dis)),'original x64 routine does not reference this File')
    need('core::panicking::failed_operator_at>' in dis,'original x64 routine lacks typed panic call')
    return list(struct.unpack('<32Q',blob)),dis
def extract(archive,out,pins):
    out=Path(out);out.mkdir(parents=True,exist_ok=True);data=Path(archive).read_bytes()
    pins=json.loads(Path(pins).read_text());need(sha(data)==pins['archive_sha256'],'unsealed genuine producer zip')
    with zipfile.ZipFile(archive) as z:
        ns=z.namelist();need(len(ns)==len(set(ns)) and z.testzip() is None,'bad original ZIP')
        for k in ('ok','under'):
            for suffix in ('.rt','.mir','-native.elf','-native.stdout','-native.stderr','-native.status','-interpreter-result.txt','-subtract.jsonl','-main.jsonl'):
                n=k+suffix;v=z.read(n);need(len(v)<2_000_000,'unexpected input member length');(out/n).write_bytes(v)
            words,dis=static_from_elf(out/(k+'-native.elf'),k)
            (out/(k+'-static.json')).write_text(json.dumps(words)+'\n');(out/(k+'-x64-disassembly.txt')).write_text(dis)
if __name__=='__main__':extract(*sys.argv[1:])

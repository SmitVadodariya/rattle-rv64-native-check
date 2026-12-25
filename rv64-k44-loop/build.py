from pathlib import Path,PurePosixPath
from hashlib import sha256
import subprocess,sys,json,re,zipfile
from lower import records,Lower,negative,need
ROOT=Path(__file__).resolve().parent
ARCH='516a2e5f5837041d76648ebe677fff86efc0e5a6d0b347cf97a0782a23c4c889'
CASES=('exact','swapped','wrong_high')
EXPECT={'exact':33,'swapped':4,'wrong_high':5}
def sha(b):return sha256(b).hexdigest()
def extract(archive,out):
    need(sha(Path(archive).read_bytes())==ARCH,'wrong original K44 artifact')
    out.mkdir(exist_ok=True)
    with zipfile.ZipFile(archive) as z:
        ns=z.namelist();need(len(ns)==96 and len(set(ns))==96 and z.testzip() is None,'K44 artifact integrity')
        need(all(not n.startswith('/') and '..' not in PurePosixPath(n).parts and z.getinfo(n).file_size<2<<20 for n in ns),'unsafe member')
        man={l[66:]:l[:64] for l in z.read('SHA256SUMS').decode().splitlines()}
        need(set(man)==set(ns)-{'SHA256SUMS','terminal.tsv'} and len(man)==94 and all(sha(z.read(n))==v for n,v in man.items()),'K44 original manifest integrity')
        need(z.read('terminal.tsv')==b'complete\t0\n','original producer not complete')
        gate=json.loads(z.read('gate.json'))
        for k in ('helper',*CASES):
            g=gate['helper'] if k=='helper' else gate['cases'][k]
            for s,f in [('source','.rt'),('mir','.mir'),('typed','.jsonl')]:need(sha(z.read(k+f))==g[s],'K44 gate seal')
            names=[k+s for s in ('.rt','.mir','.jsonl','.status','.stderr')]
            if k!='helper':
                need(g['call_sites']==4 and g['result']==EXPECT[k] and sha(z.read(k+'.native.elf'))==g['native'],'actual native witness')
                need(z.read(k+'.native.status')==f'{EXPECT[k]}\n'.encode() and z.read(k+'.interp.status')==f'returned {EXPECT[k]}\n'.encode(),'original interpreter/native verdict')
                need(all(z.read(k+s)==b'' for s in ('.native.out','.native.err','.interp.err','.interp.out')),'original nonempty output')
                names +=[k+s for s in ('.native.elf','.native.status','.native.out','.native.err','.interp.status','.interp.out','.interp.err')]
            for n in names:(out/n).write_bytes(z.read(n))
        (out/'original-gate.json').write_bytes(z.read('gate.json'))
        (out/'source-reader.rt').write_bytes(z.read('reader.rt'))
        (out/'original-manifest.txt').write_bytes(z.read('SHA256SUMS'))
        (out/'original-terminal.tsv').write_bytes(z.read('terminal.tsv'))
    for k in CASES:
        for sym in ('listall::main','mixlib::mix'):
            txt=subprocess.check_output(['objdump','-d','--disassemble='+sym,str(out/(k+'.native.elf'))],text=True)
            need('<'+sym+'>' in txt,'x64 symbol missing')
            calls=re.findall(r'\bcall\w*\s+[^\n]*<([^>]+)>',txt)
            need(calls==(['mixlib::mix']*4 if sym=='listall::main' else []),'original x64 direct-call shape')
            (out/(k+'-original-'+('root' if sym.startswith('listall') else 'helper')+'.s')).write_text(txt)
def build(archive,out,cc,target):
    out=Path(out).resolve();extract(archive,out)
    common=[str(ROOT.parent/'k19-entry/memory.c')]
    if target=='rv64':flags=['-march=rv64gc','-mabi=lp64d','-msmall-data-limit=0'];entry=[str(ROOT.parent/'rv64-width-panic/linux-entry.S')]
    elif target=='host':flags=[];entry=[str(ROOT/'x64-entry.S')]
    else:raise ValueError('unrecognized target')
    flags+=['-O2','-ffreestanding','-fno-builtin','-fno-tree-loop-distribute-patterns','-fno-stack-protector','-fno-pic','-fno-pie','-fno-lto','-fno-optimize-sibling-calls','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-nostdlib','-nostartfiles','-nodefaultlibs','-static','-no-pie','-Wl,--gc-sections,--build-id=none,-z,noexecstack,-e,_start','-I'+str(ROOT)]
    p=records((out/'helper.jsonl').read_bytes());helper=out/'helper.c';helper.write_text(Lower(p,True).compile());print('helper',negative(p,True),'malformed typed controls refused')
    for k in CASES:
        p=records((out/(k+'.jsonl')).read_bytes());main=out/(k+'.c');main.write_text(Lower(p,False).compile());print(k,negative(p,False),'malformed typed controls refused')
        for observed in (False,True):
            name=out/(k+'-'+target+('-observe' if observed else '')+'.elf');extra=['-DRATTLE_TRACE=1',str(ROOT/'trace.c')] if observed else []
            subprocess.run([cc,*flags,*entry,*common,str(helper),str(main),*extra,'-o',str(name)],check=True)
            nm='riscv64-linux-gnu-nm' if target=='rv64' else 'nm';need(not subprocess.check_output([nm,'--undefined-only',str(name)]),'undefined native symbol')
if __name__=='__main__':build(*sys.argv[1:])

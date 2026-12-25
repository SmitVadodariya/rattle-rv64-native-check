from pathlib import Path
import sys,hashlib,zipfile,json,re,subprocess
from materialize import extract,need,sha
from emit import emit,rows,negatives
h=Path(__file__).resolve().parent
sys.path.insert(0,str(h.parent/'rv64-width-panic'))
from verify_oracles import valid_typed_panic_core,literals
from lower_core import template
def build(sub,previous,out,cc,target):
    out=Path(out).resolve();extract(sub,out,h/'pins.json')
    need(sha(Path(previous).read_bytes())=='42c719b7b3aadad63e4be3459800770c23af4edd1088a6942f11fdcb7611594a','wrong upstream core archive')
    with zipfile.ZipFile(previous) as z:
        for n in ('panicking-link.rt','panicking.rt','core-panic-typed.txt','core-mir.sha256','process.rt'):
            (out/n).write_bytes(z.read(n))
    valid_typed_panic_core(out); first,_,marker,close,tail,_=literals(out)
    text=(out/'panicking.rt').read_text();fn=re.search(r'const fn failure\(reason: u8\).*?^\}',text,re.M|re.S)[0]
    found=re.findall(r'^        1 => "([^"]+)",',fn,re.M);need(len(found)==1,'original checked-sub failure reason')
    need(template.count('if(reason!=0')==1,'unrecognized reporter')
    data={'first':first,'marker':marker,'close_text':close,'tail_text':tail,'sub_overflow':found[0].encode('ascii')}
    lits='\n'.join('static const uint8_t '+k+'[]={'+','.join(map(str,v))+'};' for k,v in data.items())
    (out/'core.c').write_text(template.replace('if(reason!=0','if(reason!=1').replace('add_overflow','sub_overflow').replace('failure(0)','failure(1)').replace('@@LITERALS@@',lits))
    if target=='rv64':
        asm=(h.parent/'rv64-width-panic/linux-entry.S').read_text()
        need(asm.count('.globl rv64_linux_report')==1 and asm.count('.section .rodata')==1,'assembly seam')
        (out/'report.S').write_text('#include <asm/unistd.h>\n.text\n.p2align 2\n.globl rv64_linux_report'+asm.split('.globl rv64_linux_report',1)[1].split('.section .rodata',1)[0]+'\n.section .note.GNU-stack,"",@progbits\n')
        extra=['-march=rv64gc','-mabi=lp64d','-static',str(out/'report.S')]
    elif target=='host':extra=[]
    else:raise ValueError('unknown target')
    for k in ('ok','under'):
        p=rows((out/(k+'-subtract.jsonl')).read_bytes());w=json.loads((out/(k+'-static.json')).read_bytes());s=(out/(k+'.rt')).read_bytes()
        main=rows((out/(k+'-main.jsonl')).read_bytes())
        calls=[r for r in main if r.get('op')=='direct_call' and r.get('callee')==p[0]['item_id']]
        need(len(calls)==1 and [a['const']['bits'] for a in calls[0]['args']]==[str(0x8000000000000012),str(0x8000000000000011 if k=='ok' else 0x8000000000000013)],'original main anchor')
        dst=out/(k+'-sub.c');dst.write_text(emit(p,w,s));print(k,negatives(p,w,s),'malformed typed packets refused')
        subprocess.run([cc,'-O2','-Wall','-Wextra','-Werror','-fno-lto','-fno-optimize-sibling-calls',str(h/'entry.c'),str(dst),str(out/'core.c'),*extra,'-o',str(out/(k+'-'+target+'.elf'))],check=True)
if __name__=='__main__':build(*sys.argv[1:])

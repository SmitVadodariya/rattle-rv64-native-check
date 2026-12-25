from pathlib import Path
import sys,hashlib,zipfile,subprocess
from emit import lower,HERE,digest
sys.path.insert(0,str(HERE.parent/'rv64-width-panic'))
from lower_core import make
from verify_oracles import valid_typed_panic_core
ARCH='42c719b7b3aadad63e4be3459800770c23af4edd1088a6942f11fdcb7611594a'
def build(zpath,stage,cc,platform):
    zpath,stage=Path(zpath),Path(stage);stage.mkdir(exist_ok=True)
    if digest(zpath.read_bytes())!=ARCH:raise ValueError('wrong cross archive')
    with zipfile.ZipFile(zpath) as z:
        if len(z.namelist())!=146 or len(set(z.namelist()))!=146 or z.testzip(): raise ValueError('invalid sealed archive')
        hashes=dict((x[66:],x[:64]) for x in z.read('input.sha256').decode().splitlines())
        if len(hashes)!=145:raise ValueError('wrong manifest')
        ds=['original-add_lanes.jsonl','original-file.jsonl','original.rt','original.mir','panicking-link.rt','process.rt','panicking.rt','core-panic-typed.txt','core-mir.sha256']
        for k in ('original','mutant','overflow','relocated'):
            ds+=[k+'-native.status',k+'-native-x64.elf','checks/x64/'+k+'.stderr','checks/x64/'+k+'.stdout']
            ds+=[k+('-interpreter.status' if k in ('original','mutant') else '-interpreter-result.txt')]
        for n in ds:
            d=z.read(n)
            if digest(d)!=hashes[n]:raise ValueError('bad member '+n)
            p=stage/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(d)
    valid_typed_panic_core(stage)
    (stage/'leaf.c').write_text(lower((stage/'original-add_lanes.jsonl').read_bytes(),(stage/'original-file.jsonl').read_bytes()))
    make(stage,stage/'core.c')
    files=[str(HERE/'driver.c'),str(stage/'leaf.c'),str(stage/'core.c')]
    if platform=='rv64':
        asm=(HERE.parent/'rv64-width-panic'/'linux-entry.S').read_text()
        if asm.count('.globl rv64_linux_report')!=1 or asm.count('.section .rodata')!=1:raise ValueError('prior report assembly differs')
        (stage/'report.S').write_text('#include <asm/unistd.h>\n.text\n.p2align 2\n.globl rv64_linux_report'+asm.split('.globl rv64_linux_report',1)[1].split('.section .rodata',1)[0]+'\n.section .note.GNU-stack,"",@progbits\n')
        files+= [str(stage/'report.S')];extra=['-march=rv64gc','-mabi=lp64d','-static']
    elif platform=='host':extra=[]
    else:raise ValueError('unknown target')
    subprocess.run([cc,'-O2','-fno-lto','-fno-optimize-sibling-calls','-Wall','-Wextra','-Werror',*extra,*files,'-o',str(stage/('dynamic-'+platform+'.elf'))],check=True)
if __name__=='__main__':build(*sys.argv[1:])

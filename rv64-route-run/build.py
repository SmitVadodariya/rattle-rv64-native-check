import sys,re,subprocess,json
from pathlib import Path
from materialize import extract,KS,need
from emit import rows,lower,negative
h=Path(__file__).resolve().parent
sys.path.insert(0,str(h.parent/'rv64-width-panic'))
from verify_oracles import valid_typed_panic_core,literals
from lower_core import template
def build(typed,core,stage,cc,target):
    stage=Path(stage).resolve();extract(typed,core,stage)
    valid_typed_panic_core(stage)
    need('entry=std::rt::enter_main\titem=18098866507862808553' in (stage/'authentic-enter.txt').read_text(),'start receipt')
    need('entry=std::rt::leave_main\titem=7110896757933255108' in (stage/'authentic-leave.txt').read_text(),'leave receipt')
    first,_,marker,close,tail,_=literals(stage)
    src=(stage/'panicking.rt').read_text();fn=re.search(r'const fn failure\(reason: u8\).*?^\}',src,re.M|re.S)[0]
    found=dict(re.findall(r'^        ([01]) => "([^"]+)",',fn,re.M));need(set(found)=={'0','1'},'missing actual arithmetic diagnostics')
    data={'first':first,'marker':marker,'close_text':close,'tail_text':tail,'sub_overflow':found['1'].encode('ascii'),'add_overflow':found['0'].encode('ascii')}
    lits='\n'.join('static const uint8_t '+k+'[]={'+','.join(map(str,v))+'};' for k,v in data.items())
    (stage/'core.c').write_text(template.replace('if(reason!=0','if(reason>1').replace('end=append(msg,sizeof msg,end,add_overflow,sizeof add_overflow);','if(reason==0)end=append(msg,sizeof msg,end,add_overflow,sizeof add_overflow);else end=append(msg,sizeof msg,end,sub_overflow,sizeof sub_overflow);').replace('failure(0)','failure(0/1)').replace('@@LITERALS@@',lits))
    common=[str(h.parent/'k19-entry/memory.c'),str(stage/'generated-writer.c'),str(stage/'generated-lp64-stream.c'),str(stage/'core.c')]
    if target=='rv64':flags=['-march=rv64gc','-mabi=lp64d','-msmall-data-limit=0'];entry=[str(h.parent/'rv64-width-panic/linux-entry.S'),str(h.parent/'rv64-width-runtime/write.S')]
    elif target=='host':flags=[];entry=[str(h/'x64-entry.S')]
    else:raise ValueError('unrecognized target')
    flags += ['-O2','-ffreestanding','-fno-builtin','-fno-tree-loop-distribute-patterns','-fno-stack-protector','-fno-pic','-fno-pie','-fno-lto','-fno-optimize-sibling-calls','-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-nostdlib','-nostartfiles','-nodefaultlibs','-static','-no-pie','-Wl,--gc-sections,--build-id=none,-z,noexecstack,-e,_start','-I'+str(h)]
    for k in KS:
        p={f:rows((stage/(k+'-'+f+'.jsonl')).read_bytes()) for f in ('checked_add','checked_sub','route','main')};w=json.loads((stage/(k+'-static.json')).read_bytes());s=(stage/(k+'.rt')).read_bytes()
        code=lower(p,w,s);n=negative(p,w,s);print(k,n,'negative packet mutations refused')
        user=[]
        for f,t in code.items():
            dst=stage/(k+'-'+f+'.c');dst.write_text(t);user.append(str(dst))
        for observed in (False,True):
            name=stage/(k+'-'+target+('-observe' if observed else '')+'.elf')
            extra=['-DRATTLE_TRACE=1',str(h/'trace.c')] if observed else []
            subprocess.run([cc,*flags,*entry,*common,*user,*extra,'-o',str(name)],check=True)
            nm='riscv64-linux-gnu-nm' if target=='rv64' else 'nm'
            need(not subprocess.check_output([nm,'--undefined-only',str(name)]),'undefined CRT or helper')
if __name__=='__main__':build(*sys.argv[1:])

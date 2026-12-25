"""Independent signed root mathematics, original x64/interpreter fault discrepancy,
and observed trace comparison. Never claim original native fault equivalence.
"""
from pathlib import Path
import hashlib,json,resource,signal,subprocess,sys
CASES=('exact','swapped','wrong_high','narrow_neg','narrow_pos','overflow_neg','overflow_pos')
VALID={'exact':42,'swapped':4,'wrong_high':5}
FAULTS={'narrow_neg':(0,-129,'LossyCast',1,'signedlib::mix@3.1','cast_i16_to_i8',-129),
        'narrow_pos':(0,128,'LossyCast',1,'signedlib::mix@3.1','cast_i16_to_i8',128),
        'overflow_neg':(1,-10923,'Overflow',2,'signedlib::mix@5.2','mul_strict_i16',-32769),
        'overflow_pos':(1,16384,'Overflow',2,'signedlib::mix@5.2','mul_strict_i16',32768)}
def tr(k,a,b,c):return (k+' '+ ' '.join(f'{v%(2**64):016x}' for v in (a,b,c))+'\n').encode()
def mix(a,b):
    assert -128<=a<=127 and -32768<=b<=32767
    assert a!=0 or -128<=b<=127
    if a<b:parts=(3*a,2*b);v=parts[0]-parts[1]
    else:parts=(5*a,3*b);v=parts[0]+parts[1]
    assert all(-32768<=z<=32767 for z in (*parts,v))
    return v
def source_oracle(k):
    log=[tr('S',0,0,0)];n=t=x=0
    if k in FAULTS:
        a,b,kind,reason,site,op,computed=FAULTS[k]
        diag=(f'typed-fault {kind} {site} {op}\n'.encode()+tr('F',reason,computed,0))
        return -signal.SIGILL,diag,log[0]+tr('I',a,b,0)+diag,dict(helper_entries=1,helper_returns=0,loop_headers=0,structured_exits=0)
    def call(a,b):
        nonlocal n
        v=mix(a,b);n+=1;log.extend((tr('I',a,b,0),tr('H',a,b,v)));return v
    def loop(i):
        nonlocal t
        t+=1;log.append(tr('T',i,0,0))
    def exit_(i):
        nonlocal x
        x+=1;log.append(tr('X',i,1,0))
    def finish(code):
        log.append(tr('R',code,0,0));return code,b'',b''.join(log),dict(helper_entries=n,helper_returns=n,loop_headers=t,structured_exits=x)
    a=-128
    while True:
        loop(1)
        if a>=128:exit_(0);break
        b=-8
        while True:
            loop(3)
            if b>=9:exit_(2);break
            got=call(b,a) if k=='swapped' else call(a,b)
            if got!=mix(a,b):return finish(4)
            b+=1
        if call(a,-128)!=5*a-384:return finish(7)
        if call(a,127)!=(3*a-254 if a<127 else 1016):return finish(8)
        a+=1
    if call(1,1000)!=(-1996 if k=='wrong_high' else -1997):return finish(5)
    if call(-1,-1000)!=-3005:return finish(6)
    return finish(42)
def run(root,target):
    root=Path(root).resolve();resource.setrlimit(resource.RLIMIT_CORE,(0,0));out={}
    for k in CASES:
        code,diag,trace,counts=source_oracle(k)
        if k in VALID:
            assert code==VALID[k] and (root/(k+'.native.status')).read_text()==f'{code}\n' and (root/(k+'.interp.status')).read_text()==f'returned {code}\n'
            assert counts['helper_entries']=={'exact':4866,'swapped':1,'wrong_high':4865}[k]
            official='returned '+str(code);equivalence='valid_native_and_interpreter_parity'
        else:
            _,_,kind,_,site,_,_=FAULTS[k]
            assert code==-signal.SIGILL and (root/(k+'.native.status')).read_text()=='43\n'
            interp=(root/(k+'.interp.status')).read_text();assert interp.startswith(f'faulted: {kind}\n')
            coords=', '.join(site.split('@')[1].split('.'));assert f'in signedlib::mix at [{coords}]: an assignment' in interp
            official='faulted: '+kind;equivalence='native_x64_mismatch_preserved_checked_target_matches_interpreter_fault_boundary'
        rows=[]
        for obs in (False,True):
            f=root/(k+'-'+target+('-observe' if obs else '')+'.elf');raw=f.read_bytes();machine=int.from_bytes(raw[18:20],'little')
            assert raw[:6]==b'\x7fELF\x02\x01' and machine=={'host':62,'rv64':243}[target]
            z=subprocess.run([str(f)],capture_output=True,timeout=25);expected=trace if obs else diag
            assert (z.returncode,z.stdout,z.stderr)==(code,b'',expected),(k,obs,z.returncode,len(z.stderr),len(expected),z.stderr[:256],expected[:256])
            tracefile=f'{k}-{target}'+('-observe' if obs else '')+'.stderr';(root/tracefile).write_bytes(z.stderr)
            rows.append(dict(observed=obs,argv=[],sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),machine=machine,rc=z.returncode,stdout=z.stdout.hex(),stderr_file=tracefile,stderr_sha256=hashlib.sha256(z.stderr).hexdigest(),stderr_length=len(z.stderr)))
        out[k]=dict(counters=counts,official_interpreter=official,original_native_x64_exit=int((root/(k+'.native.status')).read_text()),evidence_boundary=equivalence,results=rows)
        print(k,code,counts,official,equivalence)
    (root/f'{target}-results.json').write_text(json.dumps(out,indent=2)+'\n')
if __name__=='__main__':run(*sys.argv[1:])

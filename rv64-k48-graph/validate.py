"""Independent original-source arithmetic, acyclic edge ordering and fault witnesses."""
from pathlib import Path
import hashlib,json,resource,signal,subprocess,sys
CASES=('exact','wrong_route','wrong_tail','cast_fault','leaf_overflow','bridge_overflow')
VALID={'exact':51,'wrong_route':4,'wrong_tail':5}
FAULTS={'cast_fault':(1,7000,'LossyCast',1,'route::adjust@5','cast_u16_to_i16',35003),
        'leaf_overflow':(1,14000,'Overflow',2,'mixlib::mix@3.2','mul_strict_u16',70000),
        'bridge_overflow':(127,6477,'Overflow',2,'route::adjust@7.2','add_strict_i16',33147)}
def tr(k,a,b,c):return (k+' '+' '.join(f'{v%(2**64):016x}' for v in (a,b,c))+'\n').encode()
def mix(a,b):
    assert 0<=a<=255 and 0<=b<=65535
    parts=(3*a,5*b) if a<b else (7*a,11*b);v=sum(parts)
    assert all(0<=z<=65535 for z in (*parts,v));return v
def route(a,b):v=mix(abs(a),b);return 2*a-v if a<0 else v+3*a
def source_oracle(k):
    log=[tr('S',0,0,0)];en_b=en_l=ret_l=ret_b=t=x=0
    def leaf(a,b,ok=True):
        nonlocal en_l,ret_l
        en_l+=1;log.append(tr('l',a,b,0))
        if ok:
            v=mix(a,b);ret_l+=1;log.append(tr('L',a,b,v));return v
    def bridge(a,b):
        nonlocal en_b,ret_b
        assert -128<=a<=127 and 0<=b<=65535
        en_b+=1;log.append(tr('b',a,b,0))
        part=leaf(abs(a),b);assert part<=32767
        v=2*a-part if a<0 else part+3*a;assert -32768<=v<=32767
        ret_b+=1;log.append(tr('B',a,b,v));return v
    def counters():return dict(leaf_entries=en_l,leaf_returns=ret_l,bridge_entries=en_b,bridge_returns=ret_b,complete_edges=ret_l+ret_b,loop_headers=t,structured_exits=x)
    if k in FAULTS:
        a,b,kind,reason,site,op,v=FAULTS[k]
        en_b+=1;log.append(tr('b',a,b,0))
        leaf(abs(a),b,k!='leaf_overflow')
        diag=f'typed-fault {kind} {site} {op}\n'.encode()+tr('F',reason,v,0)
        return -signal.SIGILL,diag,b''.join(log)+diag,counters()
    def loop(i):
        nonlocal t
        t+=1;log.append(tr('T',i,0,0))
    def exit_(i):
        nonlocal x
        x+=1;log.append(tr('X',i,1,0))
    def finish(code):
        log.append(tr('R',code,0,0));return code,b'',b''.join(log),counters()
    a=-128
    while True:
        loop(1)
        if a>=128:exit_(0);break
        b=0
        while True:
            loop(3)
            if b>=17:exit_(2);break
            if bridge(0 if k=='wrong_route' else a,b)!=route(a,b):return finish(4)
            b+=1
        high=abs(a)*3+2565
        if bridge(a,513)!=(2*a-high if a<0 else high+3*a):return finish(8)
        a+=1
    if bridge(-2,513)!=(-2574 if k=='wrong_tail' else -2575):return finish(5)
    if leaf(2,513)!=2571:return finish(6)
    return finish(51)
def run(root,target):
    root=Path(root).resolve();resource.setrlimit(resource.RLIMIT_CORE,(0,0));out={}
    for k in CASES:
        code,diag,trace,counts=source_oracle(k)
        if k in VALID:
            assert code==VALID[k] and (root/(k+'.native.status')).read_text()==f'{code}\n' and (root/(k+'.interp.status')).read_text()==f'returned {code}\n'
            assert counts['complete_edges']=={'exact':9219,'wrong_route':2,'wrong_tail':9218}[k];official='returned '+str(code);equivalence='valid_native_and_interpreter_parity'
        else:
            _,_,kind,_,site,_,_=FAULTS[k]
            assert code==-signal.SIGILL and (root/(k+'.native.status')).read_text()=='43\n'
            interp=(root/(k+'.interp.status')).read_text();f,q=site.split('@');coords=', '.join(q.split('.'))
            assert interp.startswith(f'faulted: {kind}\n') and f'in {f} at [{coords}]: an assignment' in interp
            assert counts['complete_edges']=={'cast_fault':1,'leaf_overflow':0,'bridge_overflow':1}[k]
            if k=='leaf_overflow':assert 'in route::adjust at [4]: a call' in interp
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

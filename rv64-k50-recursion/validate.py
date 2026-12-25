"""Independent rank descent/unwind and official interpreter fault-boundary oracle."""
from pathlib import Path
import hashlib,json,resource,signal,subprocess,sys
CASES=('exact','wrong_first','wrong_tail','overflow_max','overflow_inner')
VALID={'exact':61,'wrong_first':4,'wrong_tail':8};FAULT_NATIVE={'overflow_max':41,'overflow_inner':43}
def tr(k,a,b,c):return (k+f' {a:016x} {b:016x} {c:016x}\n').encode()
def source_oracle(k):
    log=[tr('S',0,0,0)];en=self_ends=root_ends=t=x=maxdepth=0;fault_depth=0
    def run_sum(n,bias):
        nonlocal en,self_ends,root_ends,maxdepth,fault_depth
        assert 0<=n<=255 and 0<=bias<=65535
        for depth,rank in enumerate(range(n,-1,-1),1):
            en+=1;maxdepth=max(maxdepth,depth);log.append(tr('I',rank,bias,depth))
        for rank in range(n+1):
            depth=n-rank+1;v=bias+rank*(rank+1)//2
            if v>65535:
                fault_depth=depth
                diag=b'typed-fault Overflow recfold::sum@2.4 add_strict_u16\n'+tr('F',2,v,0)+tr('D',depth,rank,bias)
                return None,diag
            if rank==n:root_ends+=1;log.append(tr('H',rank,bias,v))
            else:self_ends+=1;log.append(tr('h',rank,bias,v))
        return v,b''
    def metrics():return dict(entries=en,completed_self_edges=self_ends,completed_root_edges=root_ends,completed_edges=self_ends+root_ends,max_frames=maxdepth,fault_depth=fault_depth,loop_headers=t,structured_exits=x)
    if k in FAULT_NATIVE:
        n,bias=(255,32896) if k=='overflow_max' else (2,65535);v,d=run_sum(n,bias);assert v is None and d
        return -signal.SIGILL,d,b''.join(log)+d,metrics()
    def check(n,b,expect):
        v,d=run_sum(n,b);assert not d;return v==expect
    def finish(code):log.append(tr('R',code,0,0));return code,b'',b''.join(log),metrics()
    n=0
    while True:
        t+=1;log.append(tr('T',1,0,0))
        if n>=64:x+=1;log.append(tr('X',0,1,0));break
        tri=n*(n+1)//2
        if not check(n,1 if k=='wrong_first' else 0,tri):return finish(4)
        if not check(n,7,tri+7):return finish(5)
        if not check(n,65535-tri,65535):return finish(6)
        n+=1
    if not check(255,32895,65535):return finish(7)
    if not check(13,19,111 if k=='wrong_tail' else 110):return finish(8)
    return finish(61)
def run(root,target):
    root=Path(root).resolve();resource.setrlimit(resource.RLIMIT_CORE,(0,0));out={}
    for k in CASES:
        code,diag,trace,counts=source_oracle(k)
        if k in VALID:
            assert code==VALID[k] and (root/(k+'.native.status')).read_text()==f'{code}\n' and (root/(k+'.interp.status')).read_text()==f'returned {code}\n'
            assert counts['completed_edges']=={'exact':6510,'wrong_first':1,'wrong_tail':6510}[k]
            assert counts['max_frames']==(1 if k=='wrong_first' else 256)
            official='returned '+str(code);eq='valid_native_and_interpreter_parity'
        else:
            assert code==-signal.SIGILL and (root/(k+'.native.status')).read_text()==f'{FAULT_NATIVE[k]}\n'
            i=(root/(k+'.interp.status')).read_text();assert i.startswith('faulted: Overflow\n') and 'recfold::sum at [2, 4]: an assignment' in i
            assert i.count('in recfold::sum')==counts['fault_depth'] and counts['completed_self_edges']==(255 if k=='overflow_max' else 1) and counts['completed_root_edges']==0
            official='faulted: Overflow';eq='native_x64_mismatch_preserved_target_checked_interpreter_fault_boundary'
        rows=[]
        for obs in (False,True):
            f=root/(k+'-'+target+('-observe' if obs else '')+'.elf');raw=f.read_bytes();machine=int.from_bytes(raw[18:20],'little')
            assert raw[:6]==b'\x7fELF\x02\x01' and machine=={'host':62,'rv64':243}[target]
            z=subprocess.run([str(f)],capture_output=True,timeout=25);expected=trace if obs else diag
            assert (z.returncode,z.stdout,z.stderr)==(code,b'',expected),(k,obs,z.returncode,len(z.stderr),len(expected),z.stderr[:256],expected[:256])
            tracefile=f'{k}-{target}'+('-observe' if obs else '')+'.stderr';(root/tracefile).write_bytes(z.stderr)
            rows.append(dict(observed=obs,argv=[],sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),machine=machine,rc=z.returncode,stdout=z.stdout.hex(),stderr_file=tracefile,stderr_sha256=hashlib.sha256(z.stderr).hexdigest(),stderr_length=len(z.stderr)))
        out[k]=dict(counters=counts,official_interpreter=official,original_native_x64_exit=int((root/(k+'.native.status')).read_text()),evidence_boundary=eq,results=rows)
        print(k,code,counts,official,eq)
    (root/f'{target}-results.json').write_text(json.dumps(out,indent=2)+'\n')
if __name__=='__main__':run(*sys.argv[1:])

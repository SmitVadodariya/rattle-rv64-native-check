"""Independent source-level expected trace; actual observation from compiled MIR only."""
from pathlib import Path
import hashlib,json,re,resource,subprocess,sys
CASES=('exact','swapped','wrong_high')
def tr(k,a,b,c):return (k+f' {a:016x} {b:016x} {c:016x}\n').encode()
def mix(a,b):return 3*a+5*b if a<b else 7*a+11*b
def source_oracle(k):
    # Independent mathematical interpretation of the exact genuine K44 source.
    log=[tr('S',0,0,0)];n=t=x=0
    def call(a,b):
        nonlocal n
        v=mix(a,b);assert 0<=a<=255 and 0<=b<=65535 and 0<=v<=65535
        n+=1;log.append(tr('H',a,b,v));return v
    def loop(i):
        nonlocal t
        t+=1;log.append(tr('T',i,0,0))
    def exit_(i):
        nonlocal x
        x+=1;log.append(tr('X',i,1,0))
    def finish(code):
        log.append(tr('R',code,0,0));return code,b''.join(log),dict(helper_calls=n,loop_headers=t,structured_exits=x)
    a=0
    while True:
        loop(1)
        if a>=256:exit_(0);break
        b=0
        while True:
            loop(3)
            if b>=17:exit_(2);break
            got=call(b,a) if k=='swapped' else call(a,b)
            if got!=mix(a,b):return finish(4)
            b+=1
        if call(a,513)!=3*a+2565:return finish(8)
        a+=1
    if call(2,513)!=(2572 if k=='wrong_high' else 2571):return finish(5)
    if call(255,3)!=1818:return finish(6)
    return finish(33)
def run(root,target):
    root=Path(root).resolve();resource.setrlimit(resource.RLIMIT_CORE,(0,0));out={}
    for k in CASES:
        code,trace,counts=source_oracle(k)
        assert code=={'exact':33,'swapped':4,'wrong_high':5}[k]
        assert counts['helper_calls']=={'exact':4610,'swapped':2,'wrong_high':4609}[k]
        assert (root/(k+'.native.status')).read_text()==f'{code}\n' and (root/(k+'.interp.status')).read_text()==f'returned {code}\n'
        rows=[]
        for obs in (False,True):
            f=root/(k+'-'+target+('-observe' if obs else '')+'.elf');raw=f.read_bytes();machine=int.from_bytes(raw[18:20],'little')
            assert raw[:6]==b'\x7fELF\x02\x01' and machine=={'host':62,'rv64':243}[target]
            z=subprocess.run([str(f)],capture_output=True,timeout=20);expected=trace if obs else b''
            assert (z.returncode,z.stdout,z.stderr)==(code,b'',expected),(k,obs,z.returncode,len(z.stderr),len(expected),z.stderr[:256])
            tracefile=f'{k}-{target}'+('-observe' if obs else '')+'.stderr'
            (root/tracefile).write_bytes(z.stderr)
            rows.append(dict(observed=obs,argv=[],sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),machine=machine,rc=z.returncode,stdout=z.stdout.hex(),stderr_file=tracefile,stderr_sha256=hashlib.sha256(z.stderr).hexdigest(),stderr_length=len(z.stderr)))
        out[k]=dict(counters=counts,results=rows)
        print(k,code,counts)
    (root/f'{target}-results.json').write_text(json.dumps(out,indent=2)+'\n')
if __name__=='__main__':run(*sys.argv[1:])

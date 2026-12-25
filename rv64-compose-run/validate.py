"""Independent original-root behavioral verifier and raw call trace capture."""
from pathlib import Path
import json,hashlib,re,resource,signal,subprocess,sys
KS=('normal','edge','first','second')
def trace(k,*args):return (k+' '+' '.join(f'{a:016x}' for a in args)+'\n').encode()
def run(root,target):
    root=Path(root).resolve();resource.setrlimit(resource.RLIMIT_CORE,(0,0));out={}
    for k in KS:
        src=(root/(k+'.rt')).read_text()
        m=re.search(r'if compose\((\w+), (\w+), (\w+)\) == (\d+) \{ (\d+) \} else \{ (\d+) \}',src)
        a,b,c,compare,yes,no=(int(v,0) for v in m.groups())
        diag=(root/(k+'-native.stderr')).read_bytes();orig=(root/(k+'-native.status')).read_text()
        interp=(root/(k+'-interpreter-result.txt')).read_text()
        tr=trace('S',0,0,0)+trace('C',a,b,c)+trace('D',a,b,0)
        if a<b:edge=1
        else:
            d=a-b;tr+=trace('D',d,c,0);edge=2 if d<c else 0
        if edge:
            ret=-signal.SIGILL
            assert diag==f'panicked at build/capsule/compose-{k}.rt:3:5:\nattempt to subtract with overflow\n'.encode()
            assert orig=='132\n' and interp.startswith('aborted: UserAbort\n')
            assert f'composition::compose at [{edge}]: a call' in interp
        else:
            ret=yes if a-b-c==compare else no
            assert orig==f'{ret}\n' and interp==f'returned {ret}\n' and diag==b''
            tr+=trace('L',ret,0,0)
        assert (root/(k+'-native.stdout')).read_bytes()==b''
        results=[]
        for observer in (False,True):
            name=root/(k+'-'+target+('-observe' if observer else '')+'.elf')
            raw=name.read_bytes();machine=int.from_bytes(raw[18:20],'little')
            assert raw[:6]==b'\x7fELF\x02\x01' and machine=={'host':62,'rv64':243}[target]
            p=subprocess.run([str(name)],capture_output=True,timeout=10)
            expected=diag if not observer else tr+diag
            assert (p.returncode,p.stdout,p.stderr)==(ret,b'',expected),(name,p.returncode,p.stdout,p.stderr,ret,expected)
            results.append(dict(observed=observer,argv=[],sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),machine=machine,rc=p.returncode,stdout=p.stdout.hex(),stderr=p.stderr.hex()))
        out[k]=dict(source_arguments=[a,b,c],first_failing_call=edge,results=results)
        print(k,'actual primary plus observed call path matched:',ret, 'failing call',edge)
    (root/f'{target}-results.json').write_text(json.dumps(out,indent=2)+'\n')
if __name__=='__main__':run(*sys.argv[1:])

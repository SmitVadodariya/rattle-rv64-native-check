from pathlib import Path
import json,hashlib,re,resource,signal,subprocess,sys
KS=('addok','addfail','subok','subfail','tag2','tag255')
def trace(k,*args):return (k+' '+' '.join(f'{a:016x}' for a in args)+'\n').encode()
def run(root,target):
    root=Path(root).resolve();resource.setrlimit(resource.RLIMIT_CORE,(0,0));out={}
    for k in KS:
        src=(root/(k+'.rt')).read_text()
        m=re.search(r'if route\((\w+), (\w+), (\w+)\) == (\w+) \{ (\d+) \} else \{ (\d+) \}',src)
        a,b,t,c,yes,no=(int(v,0) for v in m.groups());assert 0<=a<2**64 and 0<=b<2**32 and 0<=t<256
        diag=(root/(k+'-native.stderr')).read_bytes();orig=(root/(k+'-native.status')).read_text();interp=(root/(k+'-interpreter-result.txt')).read_text()
        tr=trace('S',0,0,0)+trace('R',a,b,t);failure=None
        if t==0:
            tr+=trace('A',a,b,0);v=a+b
            if v>=2**64:failure=('add','checked_add',3)
        elif t==1:
            tr+=trace('B',a,b,0);v=a-b
            if v<0:failure=('subtract','checked_sub',6)
        else:v=b
        if failure:
            reason,symbol,line=failure;ret=-signal.SIGILL
            assert diag==f'panicked at build/capsule/route-{k}.rt:{line}:5:\nattempt to {reason} with overflow\n'.encode(),diag
            assert orig=='132\n' and interp.startswith('aborted: UserAbort\n')
            assert f'route_fixture::{symbol}' in interp and 'route_fixture::route' in interp
        else:
            ret=yes if v==c else no
            assert orig==f'{ret}\n' and interp==f'returned {ret}\n' and diag==b''
            tr+=trace('L',ret,0,0)
        assert (root/(k+'-native.stdout')).read_bytes()==b'';results=[]
        for observer in (False,True):
            name=root/(k+'-'+target+('-observe' if observer else '')+'.elf')
            raw=name.read_bytes();machine=int.from_bytes(raw[18:20],'little');assert raw[:6]==b'\x7fELF\x02\x01' and machine=={'host':62,'rv64':243}[target]
            z=subprocess.run([str(name)],capture_output=True,timeout=10)
            assert (z.returncode,z.stdout,z.stderr)==(ret,b'',(tr+diag if observer else diag)),(name,z.returncode,z.stdout,z.stderr,ret,diag,tr)
            results.append(dict(observed=observer,argv=[],sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),machine=machine,rc=z.returncode,stdout=z.stdout.hex(),stderr=z.stderr.hex()))
        out[k]=dict(source_arguments=[a,b,t],checked_failure=failure[0] if failure else None,results=results)
        print(k,'actual root, branch and mixed-width trace matched:',ret)
    (root/f'{target}-results.json').write_text(json.dumps(out,indent=2)+'\n')
if __name__=='__main__':run(*sys.argv[1:])

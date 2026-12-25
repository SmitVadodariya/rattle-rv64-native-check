"""Exact cross/native comparisons: reference-oracle pairs and additional source-semantic boundaries."""
import hashlib,json,resource,signal,subprocess,sys
from pathlib import Path
from random import Random
def run(root,target):
    root=Path(root);resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    output={}
    for k in ('ok','under'):
        binary=root/f'{k}-{target}.elf';raw=binary.read_bytes();machine=int.from_bytes(raw[18:20],'little')
        assert raw[:6]==b'\x7fELF\x02\x01' and machine=={'host':62,'rv64':243}[target]
        seq=[0,1,2,2**32-1,2**32,2**63-1,2**63,2**64-2,2**64-1]
        vectors=[(x,y) for x in seq for y in seq]+[(0x8000000000000012,0x8000000000000011),(0x8000000000000012,0x8000000000000013)]
        rng=Random(20261226);vectors += [(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(64)]
        assert len(vectors)==len(set(vectors))==147
        report=(root/'under-native.stderr').read_bytes().replace(b'build/capsule/subtract-under.rt',f'build/capsule/subtract-{k}.rt'.encode())
        assert b'attempt to subtract with overflow' in report
        cases=[]
        for a,b in vectors:
            args=[f'{a:x}',f'{b:x}'];p=subprocess.run([str(binary),*args],capture_output=True,timeout=5)
            expected=(0,f'{a-b:016x}\n'.encode(),b'') if a>=b else (-signal.SIGILL,b'',report)
            row=dict(argv=args,rc=p.returncode,stdout=p.stdout.hex(),stderr=p.stderr.hex())
            cases.append(row)
            if (p.returncode,p.stdout,p.stderr)!=expected:raise AssertionError((k,args,row,expected))
        output[k]=dict(sha256=hashlib.sha256(raw).hexdigest(),machine=machine,cases=cases)
    assert (root/'ok-native.status').read_text()=='67\n' and (root/'ok-interpreter-result.txt').read_text()=='returned 67\n'
    assert (root/'under-native.status').read_text()=='132\n' and 'aborted: UserAbort' in (root/'under-interpreter-result.txt').read_text()
    # Both inputs are actually present; compare outcome at the real corresponding root invocation.
    for k,i in (('ok',81),('under',82)):
        row=output[k]['cases'][i]
        if k=='ok':assert row['rc']==0 and bytes.fromhex(row['stdout'])==b'0000000000000001\n' and row['stderr']==''
        else:assert row['rc']==-signal.SIGILL and row['stdout']=='' and bytes.fromhex(row['stderr'])==(root/'under-native.stderr').read_bytes()
    (root/f'sub-{target}.json').write_text(json.dumps(output,indent=1)+'\n')
    print('147 runtime pairs per program, two authentic source variants; independently verified Rattle x86/interpreter anchors.')
if __name__=='__main__':run(*sys.argv[1:])

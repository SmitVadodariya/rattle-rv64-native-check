"""One invariant ELF per target; exact argv/stdout/stderr/exit for every observed invocation."""
import hashlib,json,subprocess,sys,signal,resource
from pathlib import Path
from random import Random
from emit import lower, Refused
MAX=2**64-1
BASE=[0x8000000000000001,129,0x100000000000053,0x80000001,0x200000000000077,255,0x300000000000079,0xffffffff,0x400000000000055]
WIDE=[0,2,4,6,8];NARROW=[1,3,5,7]
def cases():
    data=[]
    def add(label,vec):data.append((label,vec.copy()))
    add('official-original-arguments',BASE)
    v=BASE.copy();v[-1]+=1;add('official-mutant-arguments',v)
    v=BASE.copy();v[-1]=0x8000000000000055;add('official-overflow-arguments',v)
    for a in (0,1,2,2**31,2**32,2**63,MAX-1,MAX):
        for p in WIDE:
            v=BASE.copy()
            for j in WIDE:v[j]=0
            v[p]=a;add(f'lane-{p}-value-{a:x}',v)
    for k in range(1,5):
        for delta in (-1,0,1):
            v=BASE.copy()
            for j in WIDE:v[j]=0
            v[0]=MAX-3;v[WIDE[k]]=3+delta;add(f'boundary-checked-add-{k}-{delta}',v)
    for bits in range(1,16):
        v=BASE.copy()
        for i,p in enumerate(NARROW):
            if bits>>i&1:v[p]^=1
        v[0]=MAX;v[-1]=MAX
        add(f'early-return-mask-{bits}',v)
    rng=Random(12062026)
    for s in range(128):
        v=BASE.copy()
        for j in WIDE:v[j]=rng.getrandbits(61 if s%2 else 64)
        if s%7==0:v[NARROW[s%4]]^=1
        add(f'generated-{s}',v)
    return data
def checked(vec):
    if any(vec[i]!=BASE[i] for i in NARROW):return 0
    result=sum(vec[i] for i in WIDE)
    return result if result<=MAX else None
def run(stage,platform):
    stage=Path(stage)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    binary=stage/('dynamic-'+platform+'.elf');raw=binary.read_bytes()
    machine=int.from_bytes(raw[18:20],'little')
    if raw[:6]!=b'\x7fELF\x02\x01' or (platform=='rv64' and machine!=243) or (platform=='host' and machine not in (62,183)):raise ValueError('incorrect ELF')
    sh=hashlib.sha256(raw).hexdigest(); rec=[]
    official_panic=(stage/'checks/x64/overflow.stderr').read_bytes()
    if not official_panic.startswith(b'panicked at build/capsule/width-overflow.rt:10:5:\n') or official_panic.count(b'width-overflow.rt')!=1:raise ValueError('unrecognized independent native report')
    # Deliberately use original.rt's archived source location, not pretend extra vectors were compiled as separate input programs.
    expected_panic=official_panic.replace(b'width-overflow.rt',b'rv64-abi-orig.rt')
    for label,v in cases():
        args=[f'{x:x}' for x in v]
        r=subprocess.run([str(binary),*args],capture_output=True,timeout=5)
        want=checked(v)
        expected=(-signal.SIGILL,b'',expected_panic) if want is None else (0,f'{want:016x}\n'.encode(),b'')
        actual=(r.returncode,r.stdout,r.stderr)
        rec.append(dict(case=label,argv=args,returncode=r.returncode,stdout=r.stdout.hex(),stderr=r.stderr.hex(),pass_check=actual==expected))
        if actual!=expected:
            (stage/f'results-{platform}.json').write_text(json.dumps(dict(sha256=sh,machine=machine,cases=rec),indent=1)+'\n')
            raise AssertionError((label,actual,expected))
    for k,rc in [('original',73),('mutant',91),('overflow',132),('relocated',132)]:
        if (stage/(k+'-native.status')).read_bytes()!=f'{rc}\n'.encode():raise ValueError('archived original oracle mismatch')
    # The current C ABI harness returns the u64 leaf. Recreate the two real root decisions and
    # check both the upstream interpreted statuses and native compiler results; do not apply this claim to generated vectors.
    for row,k in zip(rec[:2],('original','mutant')):
        leaf=int(bytes.fromhex(row['stdout']),16);rc=73 if leaf==0x8a00000000000199 else 91
        if (stage/(k+'-interpreter.status')).read_text()!=f'returned {rc}\n' or (stage/(k+'-native.status')).read_text()!=f'{rc}\n':raise AssertionError(k)
    reject=[]
    for argv in ([],['0']*8,['0']*10,['-1']*9,['g']*9,['f'*17]+['0']*8,['0','100']+['0']*7,['0']*3+['100000000']+['0']*5):
        r=subprocess.run([str(binary),*argv],capture_output=True,timeout=5)
        if (r.returncode,r.stdout,r.stderr)!=(126,b'',b''):raise AssertionError(argv)
        reject.append(dict(argv=argv,returncode=r.returncode,stdout='',stderr=''))
    (stage/f'results-{platform}.json').write_text(json.dumps(dict(sha256=sh,machine=machine,cases=rec,rejected=reject),indent=1)+'\n')
    print('cases',len(rec),'normal',sum(r['returncode']==0 for r in rec),'panic',sum(r['returncode']==-signal.SIGILL for r in rec),'bad-input',len(reject),'sha256',sh)
def negatives(stage):
    p=(stage/'original-add_lanes.jsonl').read_bytes();f=(stage/'original-file.jsonl').read_bytes()
    muts=[(b'"op":"gt"',b'"op":"lt"'),(b'"op":"add_strict"',b'"op":"add_wrap"'),(b'"dst":19,',b'"dst":18,'),(b'"bits":"38654705668"',b'"bits":"38654705669"'),(b'"complete":38',b'"complete":37'),(b'"callee":"4175302284485605729"',b'"callee":"7110896757933255108"'),(b'"lhs":{"copy":17}',b'"lhs":{"copy":32}')]
    for a,b in muts:
        if p.count(a)<1:raise AssertionError(a)
        try:lower(p.replace(a,b,1),f)
        except Refused:continue
        raise AssertionError(('accepted',a))
    print('rejected',len(muts),'typed mutations')
if __name__=='__main__':negatives(Path(sys.argv[1]));run(*sys.argv[1:])

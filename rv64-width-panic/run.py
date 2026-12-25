"""Compare exact x86-64, QEMU and direct physical signal/data observations."""
from pathlib import Path
from hashlib import sha256
import argparse,json,os,re,resource,signal,subprocess

NORM={'original':73,'mutant':91}
PANIC=('overflow','relocated')
TRIALS=tuple(NORM)+PANIC
QM=re.compile(rb'qemu: uncaught target signal 4 \(Illegal instruction\) - core dumped\n$')
Q_UNSUPPORTED=re.compile(rb'^\d+ Unknown syscall 287$',re.M)
Q_SIGILL=re.compile(rb'^--- SIGILL \{si_signo=SIGILL, si_code=1, si_addr=0x[0-9a-fA-F]+\} ---$',re.M)
Q_UNKNOWN=re.compile(rb'^\d+ Unknown syscall \d+$',re.M)

def check(x,msg):
    if not x: raise RuntimeError(msg)

def run(cmd,stderr=subprocess.PIPE):
    return subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=stderr,
                          timeout=15,env={'LC_ALL':'C','PATH':os.environ.get('PATH','/usr/bin:/bin')})

def choose(data,key):
    if key in NORM:return NORM[key],b''
    return -signal.SIGILL,(data/f'{key}-native.stderr').read_bytes()

def check_qemu_report_absent(logs,label,cmd):
    # Only the observed emulator capability gap can qualify. The native report
    # is still compulsory, and this trace reruns the exact same ELF.
    t=run([cmd[0],'-strace',*cmd[1:]])
    (logs/f'{label}.strace').write_bytes(t.stderr)
    (logs/f'{label}.strace.stdout').write_bytes(t.stdout)
    check(t.returncode==-signal.SIGILL and t.stdout==b''
          and len(Q_UNSUPPORTED.findall(t.stderr))==1
          and len(Q_UNKNOWN.findall(t.stderr))==1
          and len(Q_SIGILL.findall(t.stderr))==1
          and Q_UNSUPPORTED.search(t.stderr).start() < Q_SIGILL.search(t.stderr).start(),
          f'{label}: missing report not explained by exact QEMU syscall-287 trace')

def check_one(data,logs,label,key,cmd,qemu):
    expected_return,report=choose(data,key)
    n=run(cmd)
    stderr=n.stderr
    m=QM.search(stderr) if qemu and key in PANIC else None
    if m:
        (logs/f'{label}.emulator-diagnostic').write_bytes(m[0]);stderr=stderr[:m.start()]
    (logs/f'{label}.stdout').write_bytes(n.stdout)
    (logs/f'{label}.stderr').write_bytes(stderr)
    report_status='exact-oracle'
    check((n.returncode,n.stdout)==(expected_return,b''),
          f'{label}: actual signal/stdout differ: {n.returncode} {n.stdout!r} {n.stderr!r}')
    if stderr!=report:
        check(qemu and key in PANIC and report and stderr==b'',
              f'{label}: stderr differs: {stderr!r} expected {report!r}')
        check_qemu_report_absent(logs,label,cmd)
        report_status='emulator-unsupported-pwritev2'
    return {'returncode':n.returncode,'signal':('SIGILL' if n.returncode==-signal.SIGILL else None),
            'stdout_bytes':len(n.stdout),'stderr_bytes':len(stderr),'stderr_sha256':sha256(stderr).hexdigest(),
            'report_status':report_status}

def main(opts):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    data=Path(opts.directory).resolve()
    logs=data/'checks'/opts.mode
    logs.mkdir(parents=True,exist_ok=True)
    cases={}
    if opts.mode=='x64':
        for key in TRIALS:
            cmd=[str(data/f'{key}-native-x64.elf')]
            cases[key]=check_one(data,logs,key,key,cmd,False)
    else:
        qemu=opts.mode=='qemu'
        prefix=[opts.qemu] if qemu else []
        check(not qemu or opts.qemu,'missing emulator')
        for obs in ('','observe-'):
            for key in TRIALS:
                label=obs+key
                elf=data/f'{label}.elf'
                cmd=prefix+[str(elf)]
                cases[label]=check_one(data,logs,label,key,cmd,qemu)
                cases[label]['elf_sha256']=sha256(elf.read_bytes()).hexdigest()
    (data/f'{opts.mode}.json').write_text(json.dumps(cases,sort_keys=True,indent=2)+'\n')

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('directory')
    p.add_argument('mode',choices=('x64','qemu','native'))
    p.add_argument('--qemu')
    main(p.parse_args())

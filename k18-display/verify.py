#!/usr/bin/env python3
"""Independent u32 boundaries and detectable empty-stdout fault controls."""
import hashlib,json,resource,signal,subprocess,sys
from pathlib import Path
ENV={"LC_ALL":"C","PATH":"/usr/bin:/bin"}
def need(ok,r):
    if not ok:raise ValueError(r)
def main(out, *prefix):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    a=[0,2**31-1,2**32-1,2**32-2,2**31,1]
    for t in (10**n for n in range(1,10)):
        a.extend((t-1,t,t+1))
    s=64
    for _ in range(4096):
        s=(s*1664525+1013904223)&0xffffffff
        a.append(s)
    expected="".join(str(v)+"\n" for v in a).encode()
    p=subprocess.run([*prefix,"boundary"],stdin=subprocess.DEVNULL,capture_output=True,timeout=20,env=ENV)
    need(p.returncode==0 and p.stdout==expected and p.stderr==b"original_display_print_values=4129\n",("boundary",p.returncode,p.stderr))
    rejected=[]
    for n in ("before","after","room","radix","full"):
        if n=="full":
            with open("/dev/full","wb",buffering=0) as f:
                r=subprocess.run([*prefix,n],stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.PIPE,timeout=8,env=ENV)
        else:
            r=subprocess.run([*prefix,n],stdin=subprocess.DEVNULL,capture_output=True,timeout=8,env=ENV)
            need(not r.stdout,(n,"unwanted output"))
        need(r.returncode==-signal.SIGTRAP,(n,r.returncode,r.stderr))
        rejected.append(n)
    record={"independent_boundary_values":len(a),"boundary_output_sha256":hashlib.sha256(expected).hexdigest(),"rejected_exact_sigtrap":rejected}
    Path(out).write_text(json.dumps(record,sort_keys=True,indent=2)+"\n")
    print(Path(out).read_text(),end="")
if __name__=="__main__":main(*sys.argv[1:])

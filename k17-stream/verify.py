#!/usr/bin/env python3
"""Process-visible barriers and real kernel faults in one gated public fixture."""
import fcntl
import hashlib
import json
import os
import resource
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

ENV={"LC_ALL":"C","PATH":"/usr/bin:/bin"}
DRAIN_TIMEOUT=6

def need(cond, reason):
    if not cond: raise ValueError(reason)

def marker(p, expected):
    end=time.monotonic()+DRAIN_TIMEOUT
    got=bytearray()
    while not got.endswith(b"\n"):
        remain=end-time.monotonic()
        need(remain>0 and select.select([p.stderr],[],[],remain)[0],
             ("missing marker",expected,bytes(got),p.poll()))
        x=os.read(p.stderr.fileno(),1)
        need(x and len(got)<512,("bad marker",expected,bytes(got),p.poll()))
        got+=x
    need(bytes(got)==expected,("unexpected marker",expected,bytes(got)))

def drain(fd):
    got=bytearray()
    while True:
        try: p=os.read(fd,65536)
        except BlockingIOError: break
        if not p: break
        got+=p
        need(len(got)<=1_048_576,"unbounded fixture output")
    return bytes(got)

def ack(p):
    need(os.write(p.stdin.fileno(),b"!")==1,"missing ack")

def ended(p, code=0):
    got=p.wait(timeout=DRAIN_TIMEOUT)
    tail=p.stderr.read()
    need(got==code and tail==b"",("process bad exit",code,got,tail))

def dispose(p):
    if p.poll() is None:
        p.kill();p.wait(timeout=DRAIN_TIMEOUT)

def capture_phases(prefix, oracle):
    phases=[b"",b"alpha+beta\n",b"",b"gamma",b"",b"P"*1000,b"",b"Q"*29+b"tail"]
    expected=json.loads(Path(oracle).read_text(encoding="utf-8"))
    need(expected["native_stdout_bytes_per_barrier"]==[len(x) for x in phases] and expected["marks"]==7 and
         expected["eof_tail_bytes"]==33 and expected["window_baseline"]==1024,
         "wrong pinned native phase oracle")
    p=subprocess.Popen([*prefix,"phase"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE,bufsize=0,env=ENV)
    try:
        fd=p.stdout.fileno();os.set_blocking(fd,False)
        observed=[]
        for n in range(1,8):
            marker(p,("step %d\n"%n).encode())
            observed.append(drain(fd))
            need(observed[-1]==phases[n-1],("phase mismatch",n,observed[-1]))
            ack(p)
        ended(p)
        observed.append(drain(fd))
        need(observed==phases,("EOF phase mismatch",observed[-1]))
        return {"native_barrier_deltas":[len(x) for x in observed],
                "native_barrier_sha256":hashlib.sha256(b"".join(observed)).hexdigest()}
    finally:dispose(p)

def real_full(prefix):
    with open("/dev/full","wb",buffering=0) as sink:
        p=subprocess.run([*prefix,"full"],stdin=subprocess.DEVNULL,stdout=sink,
                         stderr=subprocess.PIPE,timeout=DRAIN_TIMEOUT,env=ENV)
    need(p.returncode==37 and p.stderr==b"ENOSPC-preserved-status-and-pending\n",
         ("ENOSPC/error-exit mismatch",p.returncode,p.stderr))
    return "ENOSPC preserves seven pending bytes; leave preserves status 37"

def real_pipe(prefix, mode):
    readfd,writefd=os.pipe()
    p=None
    try:
        need(fcntl.fcntl(writefd,fcntl.F_SETPIPE_SZ,4096)==4096,"cannot set fixed test pipe")
        original=b"Z"*4096
        need(os.write(writefd,original)==len(original),"cannot fill fixed test pipe")
        os.set_blocking(readfd,False)
        os.set_blocking(writefd,mode=="eintr")
        p=subprocess.Popen([*prefix,mode],stdin=subprocess.PIPE,stdout=writefd,
                           stderr=subprocess.PIPE,bufsize=0,env=ENV)
        os.close(writefd);writefd=None
        marker(p,b"step 1\n")
        if mode=="eintr":
            ack(p)
            marker(p,b"INTERRUPTED\n")
        need(os.read(readfd,len(original))==original,"mutated full pipe before retry")
        if mode=="eagain":ack(p)
        marker(p,b"step 2\n")
        need(drain(readfd)==b"pending","expected retained pending exactly once")
        ack(p);ended(p)
        need(drain(readfd)==b"","duplicate pending bytes after teardown")
        if mode=="eintr":
            return "real raw -EINTR followed by exactly one retry of the same address/count"
        return "real EAGAIN leaves bytes pending; drained capacity allows one retry without duplication"
    finally:
        if p is not None: dispose(p)
        if writefd is not None:os.close(writefd)
        os.close(readfd)

def rejected(prefix):
    names=("before","after","double","oversize","hole-overflow","nonascii","exit-code","null-span")
    for n in names:
        p=subprocess.run([*prefix,n],stdin=subprocess.DEVNULL,capture_output=True,
                         timeout=DRAIN_TIMEOUT,env=ENV)
        need(p.returncode==-signal.SIGTRAP and p.stdout==b"",("should trap",n,p.returncode,p.stderr))
    return list(names)

def main(out, oracle, *prefix):
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    result=capture_phases(prefix,oracle)
    result["full"]=real_full(prefix)
    result["eagain"]=real_pipe(prefix,"eagain")
    result["eintr"]=real_pipe(prefix,"eintr")
    result["rejected_exact_sigtrap"]=rejected(prefix)
    Path(out).write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(Path(out).read_text(),end="")
if __name__=="__main__":main(*sys.argv[1:])

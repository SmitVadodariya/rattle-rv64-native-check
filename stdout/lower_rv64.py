#!/usr/bin/env python3
"""Adapt the pinned nine-body K14 typed-MIR lowerer to a private LP64 RV64 ABI."""
import hashlib,json,re,sys
from pathlib import Path

def sha(b):
    return hashlib.sha256(b).hexdigest()

def need(x,msg):
    if not x: raise ValueError(msg)

def checked(p,d):
    b=p.read_bytes()
    need(sha(b)==d,"unrecognized "+str(p))
    return b

def sub1(s,a,b):
    need(s.count(a)==1,f"nonunique adaptation point: {a}")
    return s.replace(a,b)

def lead(s):
    # Offsets index private V fields, not native Rattle's Result layout.
    s=sub1(s,"typedef __INT32_TYPE__ i32;","typedef __INT64_TYPE__ i64;")
    s=sub1(s,"typedef struct {u32 w[8];} V;","typedef struct {u64 w[8];} V;")
    s=sub1(s,"extern i32 write_linux_stdout_boundary(u32 fd,u32 start,u32 len);",
            "extern i64 write_linux_stdout_boundary(u64 fd,u64 start,u64 len);")
    s=sub1(s,"static V scalar(u32 a)","static V scalar(u64 a)")
    s=sub1(s,"static u32 checked_sub(u32 a,u32 b)","static u64 checked_sub(u64 a,u64 b)")
    return s

TAIL=r'''
/* Private boundary: bounded buffer, byte count, and semantic status. No general
 * native Rattle Stream or Result layout claim. Caller keeps the buffer live. */
u64 rattle_write_direct_lp64(u32 fd, const unsigned char *buf, u32 len){
 V left={0};
 u64 pos=(u64)(__UINTPTR_TYPE__)buf;
 if(len && (pos==0 || pos+len<pos))__builtin_trap();
 V input={{pos,len}};
 V result=writedirect(scalar(fd),input,&left);
 if(left.w[1]>len || left.w[0]!=pos+(len-left.w[1]))__builtin_trap();
 u64 status;
 if(result.w[0]==0) { status=0; if(left.w[1]!=0)__builtin_trap(); }
 else if(result.w[0]==1 && result.w[1]==0)status=65536u;
 else if(result.w[0]==1 && result.w[1]==1 && result.w[2]>=1 && result.w[2]<=65535u)status=result.w[2];
 else __builtin_trap();
 return (status<<32)|left.w[1];
}
'''
def main(d):
    source=checked(d/"k14.py","1aa07d4f6f7a1cea0a0b0d9c8051159e3eca61d0ef0ec6b70c70c736a2d6c8a3")
    pins=json.loads(checked(d/"pins.json","9c1ab0d12f03e56b6970bbc7ea83bb28a7217d174d061eca6785e37d4ee69875"))
    # Execute only the pinned public generator; the checked MIR fixtures are data.
    p={"__name__":"pinned_k14"};exec(compile(source,"k14.py","exec"),p)
    bodies={n:checked(d/(n+".txt"),pins[n]) for n in p["IDS"]}
    # Confirm it reproduces the upstream Wasm C body exactly before target adaptation.
    previous=p["lower"](bodies,pins).encode()
    need(previous==checked(d/"original-generated.c","4f3733cb610d184e20e28067745b3a86bbc1844cf0088758296dd94ac4b5a9bd"),"K14 text drift")
    p["PROLOGUE"]=lead(p["PROLOGUE"]);p["EPILOGUE"]=TAIL
    c=p["lower"](bodies,pins)
    # Only machine width changes in these native statement translations.
    need("(i32)" in c,"Isize compare not found")
    c=c.replace("(i32)","(i64)")
    c=sub1(c,"scalar((u32)write_linux_stdout_boundary(", "scalar((u64)write_linux_stdout_boundary(")
    need(c.count("write_linux_stdout_boundary(")==2 and "__builtin_wasm" not in c,"unexpected output boundary")
    (d/"generated.c").write_text(c)
    for n,match,changed in (
        ("original-write-directly",b"Arm([4])",b"Arm([9])"),
        ("original-write-once",b"Arm([9])",b"Arm([4])"),
        ("original-io-decode",b"Binary(Lt, Isize",b"Binary(Gt, Isize"),
        ("original-linux-write",b"SystemCall(write)",b"SystemCall(read)"),
        ("original-slice-split-at",b"Sub(Strict)",b"Add(Strict)"),
    ):
        need(bodies[n].count(match)==1,"unsafe witness drift")
        try:p["lower"](dict(bodies,**{n:bodies[n].replace(match,changed)}),pins)
        except AssertionError as e:need("original compiler bytes differ" in str(e),"unrelated mutation failure")
        else:raise ValueError("modified source accepted "+n)
    print("Nine exact original MIR bodies lowered; five altered-source controls rejected.")
if __name__=="__main__":
    main(Path(sys.argv[1]))

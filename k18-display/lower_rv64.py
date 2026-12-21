#!/usr/bin/env python3
"""Reproduce the approved K18 typed-MIR translation, then bind native LP64."""
import hashlib, json, sys, types
from pathlib import Path

PIN = {
  "k14.py":"1aa07d4f6f7a1cea0a0b0d9c8051159e3eca61d0ef0ec6b70c70c736a2d6c8a3",
  "k16-lower.py":"06a6f601992a49bee223c3385cc2465741e3d9b11f3053e5befdd8ef178a7fca",
  "k17-lower.py":"a388dcad7fbadfaa3eb0e144e7cb68bc84762a10c8bf832a4edf019fe5441b63",
  "k18-lower.py":"50fa18e32162eee1d30394fa6209be531fcfe251a03bc829d3e3bf9846893206",
  "k18-pins.json":"e824f3b974157035c2083ee3c681c0ab30eb77c97d6e670deac96e0a2a29b6c0",
  "literal-pool.json":"ad7e9652e2a830bc2eecdd12907228aef352fb63eff91950483671180a290ccd",
  "display-canonical.c":"e174cda481fadde29d48bb219edc75d8c8de5d270987a93a68f7de91e17b536d",
  "stream-canonical.c":"62909e8af9c66e1d4b9344f76f0ad98a43b7ebf2b9843ae3f838ecd55ca792a2",
  "original-decimal.c":"a3f83f1b62420d387733bd8e0c0bda6bfc543f34302831cde76e4a42be1f43b6",
}
def need(x, reason):
    if not x: raise ValueError(reason)
def digest(b):
    return hashlib.sha256(b).hexdigest()
def read(d, name):
    b=(d/name).read_bytes()
    need(digest(b)==PIN[name],"wrong published source "+name)
    return b
def trimmed(s, end):
    # Replace only each helper's file-path import wrapper. All execution is
    # of exact hash-checked first-party public generator source.
    start=s.index("p=Path(__file__).resolve().parents[2]/")
    return s[:start]+s[s.index(end,start):]
def module(name, source, **dependencies):
    m=types.ModuleType(name); m.__file__=name+".py"
    m.__dict__.update(dependencies);exec(compile(source,name+".py","exec"),m.__dict__)
    return m

def recreate(d):
    base=module("rattle_k14",read(d,"k14.py")); sys.modules["lower"]=base
    k16=module("rattle_k16",read(d,"k16-lower.py"))
    k17=module("rattle_k17",trimmed(read(d,"k17-lower.py").decode(),"split,SCALAR"),k16=k16)
    k18=module("rattle_k18",trimmed(read(d,"k18-lower.py").decode(),"k16=bf.k16"),bf=k17)
    pins=json.loads(read(d,"k18-pins.json"))
    for k in ("archive","stream_generated","decimal_generated"):pins.pop(k)
    raw={n:(d/"k18"/n).read_bytes() for n in pins}
    need(all(digest(b)==pins[n] for n,b in raw.items()),"wrong original MIR or declaration")
    meta=json.loads(read(d,"literal-pool.json")); lits={n:bytes.fromhex(v["hex"]) for n,v in meta.items()}
    for n,v in meta.items():
        need(v["size"]==len(lits[n]) and digest(lits[n])==v["sha256"] and v["writable"] is False,"bad literal "+n)
    emitted=k18.lower(raw,pins,lits,meta)
    expected=read(d,"stream-canonical.c")+b"\n"+read(d,"original-decimal.c")+b"\n"+emitted.encode()
    need(expected==read(d,"display-canonical.c"),"published K18 translation differs")
    count=0
    for n in ("printer-display.txt","fmt-to-u32.txt","integer-show.txt","original040.txt","u32-Display-impl.txt"):
        try:k18.lower(dict(raw,**{n:raw[n]+b"\n"}),pins,lits,meta)
        except ValueError as e:need("wrong original" in str(e),"unexpected mutation reason");count+=1
        else:raise ValueError("accepted dirty source "+n)
    for l,m in [(dict(lits,**{"9516865717419458434":b"\r"}),meta),
                (lits,dict(meta,**{"9516865717419458434":dict(meta["9516865717419458434"],writable=True)}))]:
        try:k18.lower(raw,pins,l,m)
        except ValueError as e:need("wrong immutable original literal" in str(e),"unexpected literal rejection");count+=1
        else:raise ValueError("accepted dirty literal")
    print("Exact published C regenerated: 7 original callable bodies, compiler-owned literals; %d dirty controls refused."%count)
    return emitted

def sub(s, old, new):
    need(s.count(old)==1,"not exact adaptation seam: "+old)
    return s.replace(old,new,1)

CONTROLS=r'''
/* Controls are negative witnesses, not alternate production paths. */
void rv64_k18_invalid_room(void) {
    before(1);
    V room=scalar(1);
    V prefix=(V){{(uptr)lit_9515739817512359595,0}};
    original_begin(scalar((uptr)room.w),prefix);
    done(scalar(0));
}
void rv64_k18_invalid_radix(void) {
    before(1);
    V room=scalar(0);
    V prefix=(V){{(uptr)lit_9515739817512359595,0}};
    V printer=original_begin(scalar((uptr)room.w),prefix);
    V f=fmt_new(printer,options_new());
    original_integer_show(scalar((uptr)f.w),scalar(1),scalar(42),scalar(0));
    done(scalar(0));
}
'''
def main(d):
    d=Path(d)
    emitted=recreate(d)
    a=' if(end.w[0]<20||end.w[0]>48||base.w[0]<16||base.w[0]+48u>(u64)__builtin_wasm_memory_size(0)*65536u)__builtin_trap();\n return scalar(spell(base.w[0],end.w[0],n.w[0]));'
    b=' /* base is the original integer-show stack object of exactly 48 bytes. */\n if(end.w[0]<20u||end.w[0]>48u||!base.w[0]||base.w[0]>__UINT64_MAX__-48u)__builtin_trap();\n return scalar(rattle_spell_lp64((u8*)(uptr)base.w[0],(u32)end.w[0],n.w[0]));'
    c='__attribute__((export_name("real_040_print_value")))\nvoid real_040_print_value(u32 value) {'
    e='void rv64_k18_display_u32(u32 value) {'
    native=sub(sub(emitted,a,b),c,e)
    need(sub(sub(native,b,a),e,c)==emitted,"original body changed")
    prefix=(d/"generated-lp64-stream.c").read_bytes()
    need(b'__builtin_wasm' not in prefix and "__builtin_wasm" not in native,"unexpected Wasm boundary")
    out=prefix+b"\nextern u32 rattle_spell_lp64(u8*,u32,u64);\n"+native.encode()+CONTROLS.encode()
    (d/"generated-lp64-display.c").write_bytes(out)
if __name__=="__main__":main(sys.argv[1])

#!/usr/bin/env python3
"""Rebind authenticated original + seed-only 040 mains to checked native RV64."""
import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"k18-display"))
import lower_rv64 as display

BASE=r'''
typedef __INT32_TYPE__ i32;
struct native_owner {u64 start,end;u32 slots[7];};
struct native_option {u32 tag,value;};
_Static_assert(sizeof(struct native_owner)==48&&__builtin_offsetof(struct native_owner,slots)==16,
               "not the previously validated K10 LP64 bridge");
_Static_assert(sizeof(struct native_option)==8,"wrong private u32 Option bridge");
extern struct native_owner *k10_into_iter(const u32*,struct native_owner*);
extern struct native_option *k9_next_u32(struct native_owner*,struct native_option*);
extern u64 k10_drop_iter(struct native_owner*);
extern u32 l2_scalar(u32,u32);

static u64 ctor_count,next_count,drop_count,scalar_count;
static struct native_owner read_owner(const u64 *p){
 struct native_owner it={.start=p[0],.end=p[1]};
 if(it.start>it.end||it.end>7)__builtin_trap();
 for(u32 i=0;i<7u;i++){
  if(p[i+2u]>__UINT32_MAX__)__builtin_trap();
  it.slots[i]=(u32)p[i+2u];
 }
 return it;
}
static void write_owner(u64 *p,const struct native_owner *it){
 p[0]=it->start;p[1]=it->end;
 for(u32 i=0;i<7u;i++)p[i+2u]=it->slots[i];
}
static V original_core_into_iter(V a){
 struct native_owner it;
 u32 src[7];
 for(u32 i=0;i<7u;i++){
  if(a.w[i]>__UINT32_MAX__)__builtin_trap();
  src[i]=(u32)a.w[i];
 }
 if(k10_into_iter(src,&it)!=&it||it.start!=0u||it.end!=7u)__builtin_trap();
 for(u32 i=0;i<7u;i++)if(it.slots[i]!=src[i])__builtin_trap();
 V out=scalar(0);write_owner(out.w,&it);++ctor_count;return out;
}
static V original_core_next(V p){
 u64 *raw=(u64*)(uptr)p.w[0];
 struct native_owner it=read_owner(raw);
 struct native_option r={0,0};
 const u64 start=it.start,end=it.end;
 if(k9_next_u32(&it,&r)!=&r||r.tag>1u||it.end!=end||
    (r.tag==0)!=(start==end)||it.start!=start+r.tag)__builtin_trap();
 if(r.tag&&r.value!=(u32)raw[start+2u])__builtin_trap();
 /* Pinned small-u32 Slot::take_whole only loads/copies the stored bytes. */
 for(u32 i=0;i<7u;i++)if(it.slots[i]!=(u32)raw[i+2u])__builtin_trap();
 write_owner(raw,&it);++next_count;
 return r.tag?(V){{1,r.value}}:scalar(0);
}
static V original_core_drop_iterator(V p){
 u64 *raw=(u64*)(uptr)p.w[0];struct native_owner it=read_owner(raw);
 if(k10_drop_iter(&it)!=0u||it.start!=it.end)__builtin_trap();
 write_owner(raw,&it);++drop_count;return scalar(0);
}
static V original_scalar(V x,V y){
 if(x.w[0]>__UINT32_MAX__||y.w[0]>__UINT32_MAX__)__builtin_trap();
 ++scalar_count;return scalar(l2_scalar((u32)x.w[0],(u32)y.w[0]));
}
'''
END=r'''
#ifndef SELECT_SEED_MUTANT
#error "Pin the original or the separately compiled source mutant"
#endif
_Static_assert(SELECT_SEED_MUTANT==0||SELECT_SEED_MUTANT==1,"unknown entry");
u32 rv64_040_entry(void){
 before(0);output=stream_new(scalar(1),stream_buffer);initialized=1;
 V r=SELECT_SEED_MUTANT?mutant_main_body():actual_main_body();
 ended=1;done(scalar(0));
 if(ctor_count!=8u||next_count!=64u||drop_count!=8u||scalar_count!=65585u||
    rv64_stream_state()!=0u||r.w[0]>255u)__builtin_trap();
 return (u32)r.w[0];
}
'''
def stage_read(d,n,h):
    b=(d/n).read_bytes()
    display.need(hashlib.sha256(b).hexdigest()==h,"wrong canonical source "+n)
    return b

def main(d):
    d=Path(d)
    # Reuse K18 module bootstrapping for exact upstream generator imports.
    base=display.module("rattle_k14",display.read(d,"k14.py"));sys.modules["lower"]=base
    k16=display.module("rattle_k16",display.read(d,"k16-lower.py"))
    k17=display.module("rattle_k17",display.trimmed(display.read(d,"k17-lower.py").decode(),"split,SCALAR"),k16=k16)
    k18=display.module("rattle_k18",display.trimmed(display.read(d,"k18-lower.py").decode(),"k16=bf.k16"),bf=k17)
    k19src=stage_read(d,"k19-lower.py","a7e9c603b737308de52d9a42761703df6c5baf14b093b88fb3995a53bb8ac874")
    k19=display.module("rattle_k19",display.trimmed(k19src.decode(),"bf=last.bf"),last=k18)
    pins=json.loads(stage_read(d,"k19-pins.json","1e3c1469e68a11c23b8840dfddcd59b1f5f55b835b7f9b5f8f7b66568a122a71"))
    pins.pop("archive")
    canonical=display.read(d,"display-canonical.c")
    display.need(display.digest(canonical)==pins.pop("display_generated"),"wrong K18 composition")
    original=stage_read(d,"original-main.rt","710dbe4f7b13fa5c00193243ff2118a5b16d933024f6aff2fa1943dd6350006f")
    mutant=stage_read(d,"mutant-main.rt","fc7efa6069122544dd605109c4808dd8f7f16c9ef4a856cb1a27aa667add2f1d")
    needle=b"let mut seed = 39u32;"
    display.need(original.count(needle)==1 and original.replace(needle,b"let mut seed = 40u32;")==mutant,
                 "not the genuine seed-only source change")
    raw={n:(d/"k19"/n).read_bytes() for n in pins}
    c=k19.lower(raw,pins)
    original_c=stage_read(d,"main-canonical.c","87f7c9e2344aa4d4953f98c16f709104e2a1caa76b08cc7369dd1383f68a6e69")
    display.need(canonical+b"\n"+c.encode()==original_c,"published original mains differ")
    for n in ("original-main.txt","mutant-main.txt","wrapping-add.txt","printer-drop-impl.txt"):
        try:k19.lower(dict(raw,**{n:raw[n]+b"\n"}),pins)
        except ValueError as e:display.need("not original compiler body" in str(e),"unrelated source rejection")
        else:raise ValueError("accepted amended input "+n)
    basetail=c.index("static V original_wrap_add")
    tail=c.index('__attribute__((export_name("actual_rattle_040_main")))',basetail)
    keep=c[basetail:tail]
    display.need(keep.count("static V actual_main_body(")==1 and keep.count("static V mutant_main_body(")==1,
                 "not exactly the two original MIR lowerings")
    native=(d/"generated-lp64-display.c").read_bytes()
    output=native+b"\n"+BASE.encode()+b"\n"+keep.encode()+END.encode()
    display.need(b"__builtin_wasm" not in output and b"import_module" not in output,"foreign runtime transport survives")
    (d/"generated-lp64-entry.c").write_bytes(output)
    print("Both authenticated original mains and seed-only mutation reproduced; 4 source mutations rejected.")
if __name__=="__main__":main(sys.argv[1])

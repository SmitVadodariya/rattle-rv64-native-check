#!/usr/bin/env python3
"""Run only the narrow closed RV64 Operations pair from a pinned typed producer."""
import copy,json,sys
from pathlib import Path
from wire_v1_rv64 import Refused,admit_and_lower,decode,digest,j,lower_checked,param

SELECTOR="operations::main"
ITEM="17422456465260797478"
TARGET="rv64-linux-lp64d"
ROOT=Path(__file__).resolve().parent

def reject(label,fn,reason=None):
    try:fn()
    except Refused as e:
        if reason is not None and reason not in str(e):
            raise RuntimeError(("unexpected rejection",label,str(e),reason)) from e
        return str(e)
    raise RuntimeError(("incorrectly admitted control",label))

def encode(arr):
    return ("\n".join(json.dumps(r,separators=(",",":"),ensure_ascii=True) for r in arr)+"\n").encode()

def reshape(rows, fn):
    r=copy.deepcopy(rows);fn(r);return encode(r)

def first(rows,op,expr=False):
    for i,rec in enumerate(rows):
        if (rec.get("value",{}) if expr else rec).get("op")==op:
            return i
    raise RuntimeError("missing matching original operation "+op)

def main(input_dir, out_dir):
    d,o=map(Path,(input_dir,out_dir));o.mkdir(exist_ok=True)
    pins=(ROOT/"trusted-registry.json").read_bytes()
    pin_line=(ROOT/"trusted-registry.sha256").read_text().strip().split()
    if len(pin_line)!=2 or pin_line[1]!="trusted-registry.json" or digest(pins)!=pin_line[0]:
        raise RuntimeError("trusted reviewed registry bytes changed")
    reg=j(pins.decode("ascii"))
    if reg!=j((d/"candidate-provenance.json").read_text(encoding="ascii")):
        raise RuntimeError("candidate is not the independently pinned producer receipt")
    producer=(d/"typed-reader-x64.elf").read_bytes()
    producer_source=(d/"export-operations.rt").read_bytes()
    target=(d/"terminal.tsv").read_text().split()
    if target!=["complete","0"]:raise RuntimeError("producer failed")
    records={}; cases={}
    for v in ("original","mutant"):
        raw=(d/(v+".jsonl")).read_bytes()
        packed=(d/(v+".mir")).read_bytes()
        src=(d/("operations.rt" if v=="original" else "operations-mutant.rt")).read_bytes()
        native=(d/f"native-{v}.status").read_bytes()
        interp=(d/f"interpreter-{v}-result.txt").read_bytes()
        args=[reg,v,raw,packed,src,native,interp,producer,producer_source]
        emitted,evidence=admit_and_lower(*args,selector=SELECTOR,item_id=ITEM)
        (o/(v+".c")).write_text(emitted,encoding="ascii")
        cases[v]=evidence
        records[v]=args
    base=records["original"]
    def invoke(a, **kw):return admit_and_lower(*a,selector=kw.get("selector",SELECTOR),item_id=kw.get("item_id",ITEM))
    def edited(i,v):return [v if j==i else k for j,k in enumerate(base)]
    controls={}
    for i,tag in [(2,"packet"),(3,"mir"),(4,"source"),(5,"native"),(6,"interpret"),(7,"exporter_binary"),(8,"exporter_source")]:
        controls["wrong_"+tag]=reject("wrong_"+tag,lambda i=i:invoke(edited(i,base[i]+b"\n")),"integrity mismatch")
    controls["wrong_registry_target"]=reject("wrong_registry_target",lambda:invoke(edited(0,{**reg,"target":"wasm32-wasi-preview1"})),"wrong compiler/upstream/target")
    controls["wrong_compiler"]=reject("wrong_compiler",lambda:invoke(edited(0,{**reg,"compiler_sha256":"a"*64})),"wrong compiler/upstream/target")
    controls["unapproved_case"]=reject("unapproved_case",lambda:invoke(edited(1,"third")),"unapproved receipt identity")
    controls["wrong_item"]=reject("wrong_item",lambda:invoke(base,item_id="1"),"pinned compiler function identity")
    controls["wrong_selector"]=reject("wrong_selector",lambda:invoke(base,selector="wide::main"),"pinned compiler function identity")
    rows=[json.loads(row) for row in base[2].splitlines()]
    for field,value in [("target","wasm32-wasi-preview1"),("pointer_bits",32),("byte_order","big"),("pointer_bits",True)]:
        tag=f"bad_{field}_{value}"
        controls[tag]=reject(tag,lambda f=field,v=value:decode(reshape(rows,lambda z:z[0].update({f:v}))),"target ABI mismatch")
    controls["truncated"]=reject("truncated",lambda:decode(base[2][:-1]),"bounded complete")
    duplicate=base[2].replace(b'{"wire":',b'{"pointer_bits":64,"wire":',1)
    controls["duplicate"]=reject("duplicate",lambda:decode(duplicate),"duplicate JSON key")
    def unsupported(r):r[first(r,"return")]["op"]="call"
    controls["unknown_opcode"]=reject("unknown_opcode",lambda:decode(reshape(rows,unsupported)),"unsupported statement")
    def width(r):r[first(r,"store")]["place"]["type"]="u32"
    controls["wide_place"]=reject("wide_place",lambda:decode(reshape(rows,width)),"unsupported place type")
    def extra_offset(r):r[first(r,"store")]["place"]["offset"]=1
    controls["offset"]=reject("offset",lambda:decode(reshape(rows,extra_offset)),"unexpected/missing record keys")
    def forged(r):r[first(r,"with_addr",True)]["value"]["args"][1]={"const":{"type":"uword","bits":(1<<64)-1}}
    controls["forged_address"]=reject("forged_address",lambda:lower_checked(decode(reshape(rows,forged))),"forged/different root")
    def root2(r):
        idx=r[0]["locals"];r[0]["locals"]+=1
        r.insert(1+r[0]["terms"]+idx,{"local":"raw_pointer"})
        r.insert(first(r,"addr",True),{"op":"storage","dst":idx,"type":"u8"})
        r[first(r,"addr",True)]["value"]["args"][0]={"copy":idx}
        r.insert(first(r,"end_storage"),{"op":"end_storage"})
        r[-1]["complete"]+=1
    controls["different_live_root"]=reject("different_live_root",lambda:lower_checked(decode(reshape(rows,root2))),"forged/different root")
    def ended(r):r.insert(first(r,"load",True),r.pop(first(r,"end_storage")))
    controls["stale_root"]=reject("stale_root",lambda:lower_checked(decode(reshape(rows,ended))),"scope/lifetime ended")
    def uninit(r):
        before=len(r);r[:]=[x for x in r if x.get("op")!="store"];r[-1]["complete"]-=before-len(r)
    controls["uninitialized"]=reject("uninitialized",lambda:lower_checked(decode(reshape(rows,uninit))),"before the root was initialized")
    if param({"const":{"type":"uword","bits":(1<<64)-1}})!=("const","uword",(1<<64)-1):
        raise RuntimeError("uword does not retain full width")
    controls["uword_overflow"]=reject("uword_overflow",lambda:param({"const":{"type":"uword","bits":1<<64}}),"integer out of range")
    controls["u32_overflow"]=reject("u32_overflow",lambda:param({"const":{"type":"u32","bits":1<<32}}),"integer out of range")
    summary={"target":TARGET,"selector":SELECTOR,"item_id":ITEM,"checked_target_uword_bits":64,
             "independently_pinned_registry_sha256":pin_line[0],"cases":cases,"rejected":controls}
    (o/"admission.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n",encoding="ascii")
    print("Admitted both fresh RV64 target packets; refused",len(controls),"independent controls.")
if __name__=="__main__":main(*sys.argv[1:])

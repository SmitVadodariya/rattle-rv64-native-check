#!/usr/bin/env python3
"""Original K15 decimal MIR with bounded native LP64 pointers and u64 usize."""
import json,sys
from pathlib import Path
from lower_rv64 import checked,need,sub1,sha

BASE_OLD="""static u32 index_addr(u64 base,u64 idx,u32 limit){
 if(idx>=limit||base+(u64)limit>((u64)__builtin_wasm_memory_size(0)<<16))__builtin_trap();
 return (u32)(base+idx);
}"""
BASE_NEW="""static u64 index_addr(u64 base,u64 idx,u32 limit){
 if(idx>=limit || base+limit<base || (limit!=48u && limit!=200u) ||
    (limit==200u && base!=(uptr)table) || (limit==48u && base==(uptr)table))__builtin_trap();
 return base+idx;
}"""
END_NEW=r'''
/* Experimental internal adapter. Caller owns all 48 buffer bytes. */
u32 rattle_spell_lp64(u8 *window,u32 end,u64 n){
 if(!window||end<20u||end>48u||(u64)(uptr)window+48u<(u64)(uptr)window)__builtin_trap();
 const u64 start=spell((u64)(uptr)window,end,n);
 if(start>=end) __builtin_trap();
 return (u32)start;
}
'''
def main(p):
    src=checked(p/"k15.py","f846081cf02d8beae27c5765ac2e3e88678bbb5d5666c94f6abd3c193c821a94")
    pins=json.loads(checked(p/"decimal-pins.json","d9edb4741c4cb72fbfe6605ffb661c0d23c8c2ce6645e9c1f7140fcee25cf9c7"))
    q={"__name__":"pinned_k15"};exec(compile(src,"k15.py","exec"),q)
    data={k:checked(p/(k+".txt"),pins[k+".txt"]) for k in q["IDS"]}
    table=checked(p/"pairs.raw",pins["pairs.raw"])
    symbols=checked(p/"symbols.tsv","0b9fde8e719302ccc4ed97a95c95da457b2496b329224a3c46e17a4979a6ffed")
    need(q["lower"](data,table,symbols,pins).encode()==checked(p/"original-decimal.c","a3f83f1b62420d387733bd8e0c0bda6bfc543f34302831cde76e4a42be1f43b6"),"reproduction failed")
    q["BASE"]=sub1(q["BASE"],BASE_OLD,BASE_NEW);q["END"]=END_NEW;q["UNSIGNED"]["Usize"]="U64"
    target=q["lower"](data,table,symbols,pins)
    need("__builtin_wasm" not in target,"target-specific builtin not adapted")
    (p/"rv64-decimal.c").write_text(target)
    for f,a,b in (("spell",b"10000",b"10001"),("put-four",b"100",b"99"),("put-two",b"1146674961938478645",b"1146674961938478644")):
        need(a in data[f],"invalid mutation target")
        try:q["lower"](dict(data,**{f:data[f].replace(a,b,1)}),table,symbols,pins)
        except ValueError as e:need("original MIR digest differs" in str(e),"wrong negative reason")
        else:raise ValueError("unsealed decimal source accepted")
    try:q["lower"](data,table[:-1]+b"8",symbols,pins)
    except ValueError as e:need("not original linked static bytes" in str(e),"wrong negative reason")
    else:raise ValueError("unsealed linked table accepted")
    print("Authenticated original three decimal bodies plus linked PAIRS data; all four tampered controls refused.")
if __name__=="__main__":main(Path(sys.argv[1]))

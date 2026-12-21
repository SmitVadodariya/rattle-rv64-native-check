#!/usr/bin/env python3
"""Handoff draft: adapt the known-good generated C, with no runtime claim."""
import argparse
import hashlib
from pathlib import Path

K16_C_SHA = "e7e61aa2f83c68a6281f3c9d899f23d3715397a61e2e47511fa9d83dac1c232d"
K17_COMBINED_C_SHA = "62909e8af9c66e1d4b9344f76f0ad98a43b7ebf2b9843ae3f838ecd55ca792a2"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pinned_text(path, digest):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, "not exact pinned content: " + str(path))
    return raw.decode("utf-8")

def native_delta(pre,stream,abi):
    pre,mark,_=pre.partition("/* Experimental frame and ASCII slice bridge, not a production struct ABI. */")
    require(mark,"unexpected K16 wrapper")
    stream,mark,_=stream.partition("static V ptr(void){return scalar((uptr)output.w);}")
    require(mark,"unexpected K17 wrapper")
    def edit(hay,a,b):
        require(hay.count(a)==1,"nonunique ABI adapter seam: "+a)
        return hay.replace(a,b,1)
    pre=edit(pre,"u64 n=l.w[0]+r.w[0];return scalar(n>0xffffffffu?0xffffffffu:n);",
             "u64 a=l.w[0],b=r.w[0];return scalar(b>__UINT64_MAX__-a?__UINT64_MAX__:a+b);")
    pre=edit(pre,"for(u32 i=0;i<d.w[1];i++)to[i]=from[i];","for(u64 i=0;i<d.w[1];i++)to[i]=from[i];")
    stream=edit(stream,
      "extern u64 write_directly_from_original_mir(u32,u32,u32);\nextern u32 original_decimal_spell(u32,u32,u64);",
      "extern u64 rattle_write_direct_lp64(u32,const unsigned char*,u32);")
    stream=edit(stream,"static u8 stream_buffer[1024], printer_buffer[128];",
      "static u8 stream_buffer[1024], printer_buffer[128], input_scratch[4096];")
    stream=edit(stream,
      "static u32 busy, initialized, ended;", "static u32 busy, initialized, ended;")
    stream=edit(stream,
      " if(base<16u||base+idx>=(u64)__builtin_wasm_memory_size(0)*65536u)__builtin_trap();",
      """ if(idx==__UINT64_MAX__||!owned_span(base,idx+1))__builtin_trap();""")
    i=stream.index("static V byte_offset")
    stream=stream[:i]+r'''
/* Only spans derived from owned buffers are admissible. This check also
 * admits one-past for a zero-count syscall and never overflows an endpoint. */
static int span_within(u64 p,u64 n,const u8 *b,u64 cap){
 u64 start=(uptr)b;
 return p>=start && p-start<=cap && n<=cap-(p-start);
}
static int owned_span(u64 p,u64 n){
 return span_within(p,n,stream_buffer,sizeof stream_buffer)
     || span_within(p,n,printer_buffer,sizeof printer_buffer)
     || span_within(p,n,input_scratch,sizeof input_scratch);
}
'''+stream[i:]
    stream=edit(stream,
      " u64 *span=(u64*)(uptr)p.w[0];u32 n=(u32)span[1];\n u64 r=write_directly_from_original_mir((u32)fd.w[0],(u32)span[0],n);",
      """ u64 *span=(u64*)(uptr)p.w[0];
 if(fd.w[0]>__UINT32_MAX__||span[1]>__UINT32_MAX__||(!owned_span(span[0],span[1])&&!(span[0]==1u&&span[1]==0u)))__builtin_trap();
 u32 n=(u32)span[1];
 u64 r=rattle_write_direct_lp64((u32)fd.w[0],(const u8*)(uptr)span[0],n);""")
    require("__builtin_wasm" not in stream and "__builtin_wasm" not in pre,"foreign pointer narrowing remains")
    return pre+stream+abi


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("k16_c", type=Path)
    parser.add_argument("k17_combined_c", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    formatter = pinned_text(args.k16_c, K16_C_SHA)
    combined = pinned_text(args.k17_combined_c, K17_COMBINED_C_SHA)
    prefix = formatter + "\n"
    require(combined.startswith(prefix), "K17 does not contain the exact K16 prefix")
    bridge = Path(__file__).with_name("native-bridge.c").read_text(encoding="utf-8")
    output = native_delta(formatter, combined[len(prefix):], bridge)
    args.out.write_bytes(output.encode("utf-8"))
    print(hashlib.sha256(output.encode("utf-8")).hexdigest(), args.out)
if __name__ == "__main__":
    main()

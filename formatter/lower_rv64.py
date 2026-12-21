"""Reproduce pinned K16 source translation before an explicit LP64 ABI delta."""
import hashlib,json,sys,types
from pathlib import Path

def sha(blob): return hashlib.sha256(blob).hexdigest()
def need(ok, detail):
    if not ok: raise ValueError(detail)

PINS_DIGEST = "594a621b10d081308452e7e55cabe422179b537e9fd94bbebdab0caa29cb380f"
LOWER_DIGEST = "06a6f601992a49bee223c3385cc2465741e3d9b11f3053e5befdd8ef178a7fca"
K14_DIGEST = "1aa07d4f6f7a1cea0a0b0d9c8051159e3eca61d0ef0ec6b70c70c736a2d6c8a3"
C_DIGEST = "e7e61aa2f83c68a6281f3c9d899f23d3715397a61e2e47511fa9d83dac1c232d"
ABI = r'''
/* Fixture-only caller-owned buffers. All three byte arrays are distinct members
 * of an actual object. No exposed C/Rattle layout equivalence is claimed. */
#include "rv64-formatter.h"
_Static_assert(sizeof(uptr)==8 && sizeof(u64)==8, "K16 requires LP64");
_Static_assert(sizeof(((struct rv64_fmt_frame *)0)->batch)==128u, "source batch capacity");

int rv64_fmt_plain(uint64_t depth, uint64_t plus, uint64_t alt, uint64_t width,
                   uint64_t precision, uint64_t radix, uint64_t placing) {
    if(plus>1 || alt>1 || radix>1 || placing>7) __builtin_trap();
    V opt=options_new();
    opt.w[2]=plus; opt.w[3]=alt; opt.w[6]=width; opt.w[7]=precision;
    opt.w[4]=radix; opt.w[1]=placing;
    V f=fmt_new(scalar(1),opt); f.w[9]=depth;
    return (int)fmt_is_plain(scalar((uptr)f.w)).w[0];
}

uint64_t rv64_fmt_count(uint64_t raw, uint64_t *n) {
    if(!n) __builtin_trap();
    V x=count_get(scalar(raw));
    *n=x.w[1]; return x.w[0];
}
uint64_t rv64_fmt_saturating_add(uint64_t a,uint64_t b) {
    return sat_add(scalar(a),scalar(b)).w[0];
}

/* Ordinary ASCII strings and the fitting 128-byte original batch only. Input
 * spans are checked against their real member bounds before any pointer use.
 * Offsets in this bridge are the pinned private word projections, not a
 * transferable Rattle ABI. K17 will replace the explicit downstream flush. */
uint64_t rv64_fmt_fit(struct rv64_fmt_frame *frame, uint64_t off,
                     uint64_t n, uint64_t suffix_off, uint64_t suffix_n,
                     uint64_t prior_len, unsigned control) {
    if(!frame||off>128u||n>128u-off||suffix_off>128u||suffix_n>128u-suffix_off
      ||prior_len>128u||control>4u) __builtin_trap();
    const u8 *text=frame->text+off, *tail=frame->tail+suffix_off;
    for(u64 i=0;i<n;i++) if(text[i]>127u) __builtin_trap();
    for(u64 i=0;i<suffix_n;i++) if(tail[i]>127u) __builtin_trap();
    const V defaults=options_new();
    V p=printer_new(scalar(1),frame->batch);
    if(p.w[0]!=(uptr)frame->batch||p.w[1]!=1||p.w[2]||p.w[3]||p.w[4]||
       p.w[15]) __builtin_trap();
    /* Seed occupied bytes through the actual method, not a fabricated cursor. */
    u8 prefix[128];
    if(prior_len) {
        for(u64 i=0;i<prior_len;i++) prefix[i]=(u8)('A'+i%26u);
        V r=printer_write_str(scalar((uptr)p.w),(V){{(uptr)prefix,prior_len}});
        if(r.w[0]||p.w[2]!=prior_len) __builtin_trap();
    }
    V f=fmt_new(scalar((uptr)p.w),field(p,7,8));
    if(control==1u) f.w[7]=((u64)1<<32); /* actual is_plain guard */
    if(control==2u) f.w[9]=((u64)1<<32); /* actual depth guard */
    V shown=control==4u?scalar(1):fmt_pad_integral(scalar((uptr)f.w),
            scalar(control!=3u),scalar(0),(V){{(uptr)text,n}});
    /* Nondefault Printer options must be restored by original close_hole,
     * this is not the untouched default→default state. */
    p.w[9]=1; p.w[13]=((u64)1<<32);
    printer_close_hole(scalar((uptr)p.w),shown,(V){{(uptr)tail,suffix_n}});
    for(u32 i=0;i<8u;i++) if(p.w[7u+i]!=defaults.w[i]) __builtin_trap();
    if(p.w[15]!=(control==4u)||p.w[0]!=(uptr)frame->batch||p.w[3]||p.w[4])
        __builtin_trap();
    return p.w[2];
}
'''

def recreate(base):
    formatter=base/'k16'
    k14=(base/'k14.py').read_bytes()
    src=(formatter/'lower.py').read_bytes()
    pinsfile=(formatter/'pins.json').read_bytes()
    committed=(formatter/'reference.c').read_bytes()
    for blob,digest,name in [(k14,K14_DIGEST,'k14 lowerer'),(src,LOWER_DIGEST,'K16 lowerer'),
                             (pinsfile,PINS_DIGEST,'K16 MIR pins'),(committed,C_DIGEST,'K16 generated C')]:
        need(sha(blob)==digest, 'not exact '+name)
    pins=json.loads(pinsfile)
    source={name:(formatter/name).read_bytes() for name in pins}
    k14mod=types.ModuleType('lower');sys.modules['lower']=k14mod
    k16mod=types.ModuleType('k16_original'); k16mod.__file__=str(formatter/'lower.py')
    exec(compile(k14,'k14/lower.py','exec'),k14mod.__dict__)
    exec(compile(src,'k16/lower.py','exec'),k16mod.__dict__)
    original=k16mod.lower(source,pins)
    need(original.encode()==committed,'regenerated original C is not bit exact')
    for f,x,y in [('Options.txt',b'Bool',b'Usize'),
                  ('Printer-Write-impl.txt',b'14921387437706735361',b'5435740930952849274'),
                  ('printer-write-str.txt',b'Field(0, 2)',b'Field(0, 4)'),
                  ('formatter-is-plain.txt',b'Constant(Usize, 0)',b'Constant(Usize, 1)')]:
        need(x in source[f],f)
        try:k16mod.lower(dict(source,**{f:source[f].replace(x,y,1)}),pins)
        except ValueError as e:need('pinned source differs' in str(e),str(e))
        else:raise AssertionError('dirty source accepted: '+f)
    return original

def adapt(original):
    s,marker,_=original.partition('/* Experimental frame and ASCII slice bridge, not a production struct ABI. */')
    need(marker and '__builtin_wasm_memory_size(0)' in original,'wrong published wrapper')
    edits=[
      ('u64 n=l.w[0]+r.w[0];return scalar(n>0xffffffffu?0xffffffffu:n);',
       'u64 a=l.w[0],b=r.w[0];return scalar(b>__UINT64_MAX__-a?__UINT64_MAX__:a+b);'),
      ('for(u32 i=0;i<d.w[1];i++)to[i]=from[i];','for(u64 i=0;i<d.w[1];i++)to[i]=from[i];'),
    ]
    for old,new in edits:
        need(s.count(old)==1,'not exact source leaf: '+old)
        s=s.replace(old,new,1)
    for old,new in reversed(edits):s=s.replace(new,old,1)
    need(original.startswith(s),'original MIR callable bodies changed')
    for old,new in edits:s=s.replace(old,new,1)
    return s+ABI

def main(base):
    base=Path(base)
    original=recreate(base)
    native=adapt(original)
    (base/'rv64-formatter.c').write_text(native)
    print('11 original source bodies/prefixes, all exact; 4 dirty inputs rejected; LP64 ABI delta applied.')
if __name__=='__main__':main(sys.argv[1])

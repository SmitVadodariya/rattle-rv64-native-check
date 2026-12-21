#!/usr/bin/env python3
from copy import deepcopy
from pathlib import Path
import json,sys,struct
import wire_v4_rv64 as w

FORMALS=['u64','u8','u64','u32','u64','u8','u64','u32','u64']
ARGS=[0x8000000000000001,0x81,0x100000000000053,0x80000001,0x200000000000077,0xff,0x300000000000079,0xffffffff,0x400000000000055]
MAIN='width_mixed::main'
LEAF='width_mixed::add_lanes'

def rows(x): return [w.j(s) for s in x.decode().splitlines()]
def pack(x): return b''.join(json.dumps(r,separators=(',',':')).encode()+b'\n' for r in x)
def call(rs):return next(x for x in rs if x.get('op')=='direct_call')

def main(inp,out):
    src,dst=Path(inp),Path(out)
    frozen=Path(__file__).parent/'trusted-candidate.json'
    p=frozen.read_bytes()
    w.need(w.sha(p)==frozen.with_suffix('.sha256').read_text().strip() and p==(src/'candidate.json').read_bytes(),
           'candidate does not match independently pinned RV64 registry')
    reg=w.j(p.decode())
    blobs={n:(src/n).read_bytes() for n in reg['files']}
    raw_reader=(src/'typed-reader-x64.elf').read_bytes()
    w.admit(reg,blobs,raw_reader)

    w.need(ARGS[-1]==0x0400000000000055 and ARGS[-1]+1==0x0400000000000056,'independent full-width ninth argument oracle')
    names={}
    packages={}
    graph={}
    for variant,i,status in [('original',0,73),('mutant',1,91)]:
        for run,e in [('native',f'{status}\n'),('interpreter',f'returned {status}\n')]:
            w.need(blobs[f'{variant}-{run}.status']==e.encode(),'native and interpreter disagreement')
        xx=blobs[f'{variant}-native-x64.elf']
        w.need(xx[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',xx,18)==(62,),'independent native case is not x64 ELF')
        p={MAIN:blobs[f'{variant}-main.jsonl'],LEAF:blobs[f'{variant}-add_lanes.jsonl']}
        c,cc=w.packet_graph(p,MAIN)
        want=ARGS[:];want[-1]+=i
        w.need(call(rows(p[MAIN]))['args']==[{'const':{'type':t,'bits':str(n)}} for t,n in zip(FORMALS,want,strict=True)],'independent nine-width argument oracle')
        for f in c['functions']:
            sym=f['symbol']
            if sym==LEAF:
                w.need(f['parameters']==[w.signature_type(t) for t in FORMALS] and f['result']=='u64' and f['calls']==[],'unexpected mixed-width leaf signature')
            else:
                w.need(sym==MAIN and f['parameters']==[] and f['result']=='u8' and len(f['calls'])==1,'unexpected source root')
            names[sym]=f['item_id']
        w.need(c['functions'][-1]['calls'][0]['callee']==names[LEAF],'root did not resolve exact width callee')
        for uid,b in cc.items():
            (dst/f'{variant}-{uid}.c').write_text(b,encoding='ascii')
        packages[variant]=p
        graph[variant]=c
    o,m=(packages[k] for k in ('original','mutant'))
    w.need(blobs['original.mir']!=blobs['mutant.mir'] and o[LEAF]==m[LEAF],'mutation changed callee or did not change authentic caller MIR')
    w.need(blobs['original-native-x64.elf']!=blobs['mutant-native-x64.elf'],'independently compiled x64 binaries did not separate')
    rr=rows(o[MAIN]); leafid=names[LEAF]
    call(rr)['args'][-1]['const']['bits']=str(ARGS[-1]+1)
    w.need(rr==rows(m[MAIN]) and graph['original']==graph['mutant'],'typed mutation changed more than ninth scalar')
    notes={}
    def refuse(label,fn,why):
        try:fn()
        except w.Refused as e:
            w.need(why in str(e),f'{label}: {str(e)} != {why}')
            notes[label]=str(e)
        else: raise RuntimeError('unchecked negative '+label)
    for n,b in blobs.items():
        refuse('alter_'+n,lambda n=n,b=b:w.admit(reg,dict(blobs,**{n:b+b'X'}),raw_reader),n+' provenance mismatch')
    refuse('replaced_reader',lambda:w.admit(reg,blobs,raw_reader+b'X'),'exporter binary')
    refuse('forged_compiler',lambda:w.admit(dict(reg,compiler_sha256='0'*64),blobs,raw_reader),'untrusted compiler')
    refuse('pointer32_registry',lambda:w.admit(dict(reg,pointer_bits=32),blobs,raw_reader),'schema/version/target')
    def edit(label,symbol,f,why):
        d=dict(o);rs=rows(d[symbol]);f(rs);d[symbol]=pack(rs)
        refuse(label,lambda:w.packet_graph(d,MAIN),why)
    for label,k,v in [('wasm','target','wasm32-wasi-preview1'),('wrong_float_abi','target','rv64-linux-lp64'),('endian','byte_order','big'),('pointer32','pointer_bits',32)]:
        edit(label,MAIN,lambda r,k=k,v=v:r[0].update({k:v}),'wrong target')
    edit('nonfixed_formal',LEAF,lambda r:r[1].update(parameter='uword'),'non-fixed-width')
    edit('pointer_formal',LEAF,lambda r:r[1].update(parameter='raw_pointer'),'non-fixed-width')
    edit('non_scalar_mode',LEAF,lambda r:r[1].update(mode='borrow'),'ownership mode')
    edit('drop_ninth_stack_arg',MAIN,lambda r:call(r)['args'].pop(),'arity/type mismatch')
    edit('wrong_stack_arg_type',MAIN,lambda r:call(r)['args'][-1]['const'].update(type='u32',bits='1'),'arity/type mismatch')
    edit('u32_overflow',MAIN,lambda r:call(r)['args'][3]['const'].update(bits='4294967296'),'outside scalar width')
    edit('u8_overflow',MAIN,lambda r:call(r)['args'][1]['const'].update(bits='256'),'outside scalar width')
    edit('u64_overflow',MAIN,lambda r:call(r)['args'][0]['const'].update(bits='18446744073709551616'),'outside scalar width')
    edit('foreign_callee',MAIN,lambda r:call(r).update(callee='45'),'unbound or recursive')
    edit('unproved_result_pointer',LEAF,lambda r:r[0].update(result='nonnull'),'non-fixed-width')
    edit('dynamic_call',MAIN,lambda r:call(r).update(op='indirect_call'),'unrecognized body op')
    report={'closures':graph,'names':names,'refusals':notes,'numeric_oracle':{'full_width_return':str(ARGS[-1]),'mutation_full_width_return':str(ARGS[-1]+1)}}
    (dst/'leaf.symbol').write_text(w.link_name(leafid)+'\n',encoding='ascii')
    (dst/'admission.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(report,indent=2,sort_keys=True))
if __name__=='__main__':main(*sys.argv[1:])

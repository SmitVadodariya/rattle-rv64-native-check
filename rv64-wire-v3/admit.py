#!/usr/bin/env python3
from copy import deepcopy
from pathlib import Path
import json,sys
import wire_v3_rv64 as w
from cases import CASES,IDS,PARAMS,EDGES

def rows(x): return [w.j(s) for s in x.decode().splitlines()]
def pack(x): return b''.join(json.dumps(r,separators=(',',':')).encode()+b'\n' for r in x)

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
    packages={}
    closure={}
    for variant,(root,status,names) in CASES.items():
        expected_verdict={'native':f'{status}\n','interpreter':f'returned {status}\n'}
        for run,e in expected_verdict.items():
            w.need(blobs[f'{variant}-{run}.status']==e.encode(),'native and interpreter oracle disagreement')
        raws={rt:blobs[f'{variant}-{n}.jsonl'] for rt,n in names.items()}
        graph,cc=w.packet_graph(raws,root)
        w.need(graph['root']==IDS[root],'unexpected resolved root')
        w.need(len(graph['functions'])==len(names),'wrong transitive closure length')
        for f in graph['functions']:
            sym=f['symbol']
            w.need(sym in names and f['item_id']==IDS[sym] and f['result']=='u8','wrong function identity or result size')
            w.need(f['parameters']==[w.signature_type(x) for x in PARAMS.get(sym,[])],'wrong scalar parameter signature')
            w.need([e['callee'] for e in f['calls']]==[IDS[x] for x in EDGES.get(sym,[])],'wrong ordered call graph')
        for uid,c in cc.items():
            (dst/f'{variant}-{uid}.c').write_text(c,encoding='ascii')
        closure[variant]=graph
        packages[variant]=raws
    w.need(blobs['frugal-original.mir']!=blobs['frugal-mutant.mir'],'mutant did not have separately compiled MIR')
    o,m=(packages[f'frugal-{n}'] for n in ('original','mutant'))
    w.need(o['frugal::half']==m['frugal::half'],'mutation modified authentic half callee')
    r=rows(o['frugal::main']); rr=deepcopy(r)
    edge=next(x for x in rr if x.get('op')=='direct_call')
    w.need(edge['args']==[{'const':{'type':'u8','bits':'84'}}],'wrong original source argument')
    edge['args'][0]['const']['bits']='80'
    w.need(rr==rows(m['frugal::main']),'typed mutation changed more than call argument')
    w.need(closure['frugal-original']==closure['frugal-mutant'],'mutation changed call shape')

    checks={}
    def refuse(label,fn,why):
        try:fn()
        except w.Refused as e:
            w.need(why in str(e),f'{label}: {str(e)} != {why}')
            checks[label]=str(e)
        else: raise RuntimeError('unchecked negative '+label)
    for n,b in blobs.items():
        refuse(f'changed_{n}',lambda n=n,b=b:w.admit(reg,dict(blobs,**{n:b+b'X'}),raw_reader),n+' provenance mismatch')
    refuse('replaced_reader_elf',lambda:w.admit(reg,blobs,raw_reader+b'X'),'exporter binary mismatch')
    refuse('forged_compiler',lambda:w.admit(dict(reg,compiler_sha256='0'*64),blobs,raw_reader),'untrusted compiler')
    refuse('forged_oracle',lambda:w.admit(dict(reg,native_oracle_artifact=1),blobs,raw_reader),'untrusted native')
    refuse('manifest_pointer32',lambda:w.admit(dict(reg,pointer_bits=32),blobs,raw_reader),'schema/version/target')
    def bad(label,prompt,sym,edit,why):
        p=dict(packages[prompt]); r=rows(p[sym]); edit(r); p[sym]=pack(r)
        refuse(label,lambda:w.packet_graph(p,CASES[prompt][0]),why)
    f='frugal-original'; lev='levels'; root='frugal::main'; half='frugal::half'
    call=lambda r:next(x for x in r if x.get('op')=='direct_call')
    for label,k,v in [('wasm_descriptor','target','wasm32-wasi-preview1'),('no_double_float','target','rv64-linux-lp64'),('big_endian','byte_order','big'),('pointer32','pointer_bits',32)]:
        bad(label,f,root,lambda r,k=k,v=v:r[0].update({k:v}),'wrong target')
    bad('borrowed_formal_tag',f,half,lambda r:r[1].update(mode='borrow'),'ownership mode')
    bad('pointer_formal',f,half,lambda r:r[1].update(parameter='nonnull'),'non-fixed-width scalar')
    bad('target_word_formal',f,half,lambda r:r[1].update(parameter='uword'),'non-fixed-width scalar')
    bad('unreviewed_u32_formal',f,half,lambda r:r[1].update(parameter='u32'),'only u8 arguments')
    bad('escaping_pointer_result',f,half,lambda r:r[0].update(result='raw_pointer'),'non-fixed-width scalar')
    bad('wrong_arity',f,root,lambda r:call(r).update(args=[]),'arity/type mismatch')
    bad('wrong_actual_type',f,root,lambda r:call(r)['args'][0]['const'].update(type='u32'),'arity/type mismatch')
    bad('unsigned_byte_overflow',f,root,lambda r:call(r)['args'][0]['const'].update(bits='256'),'outside scalar width')
    bad('opaque_scratch_operand',f,root,lambda r:call(r).update(args=[{'copy':1}]),'non-fixed-width scalar')
    bad('read_uninitialized_actual',f,root,lambda r:call(r).update(args=[{'copy':0}]),'dominating initialization')
    bad('dynamic_call',f,root,lambda r:call(r).update(op='indirect_call'),'unrecognized body op')
    bad('unknown_item',f,root,lambda r:call(r).update(callee='22'),'unbound or recursive')
    bad('self_recursive_item',f,root,lambda r:call(r).update(callee=IDS[root]),'unbound or recursive')
    bad('spurious_generic_argument',f,root,lambda r:call(r).update(generic_args=[0]),'not a closed direct call')
    bad('duplicate_item_id',f,half,lambda r:r[0].update(item_id=IDS[root]),'duplicate ItemId')
    bad('invalid_completed_count',lev,'inherits::keep',lambda r:r[-1].update(complete=1),'incomplete typed function')
    # Add a shape-valid edge same->keep to create a real graph cycle. The archived
    # original graph retains keep->same; no unknown target/arity error can mask it.
    def cycle(r):
        z=next(x for x in r if x.get('op')=='assign')
        z.clear();z.update(op='direct_call',dst=1,callee=IDS['inherits::keep'],args=[{'copy':0}],generic_args=[])
    bad('transitive_cycle',lev,'inherits::same',cycle,'call-closure cycle')
    extra=dict(o,**{'inherits::seven':packages[lev]['inherits::seven']})
    refuse('extraneous_unreachable',lambda:w.packet_graph(extra,root),'unreachable/extraneous')
    refuse('partial_packet',lambda:w.Function(o[root][:-1]),'bounded completed')
    emit={'closures':closure,'refusals':checks}
    (dst/'admission.json').write_text(json.dumps(emit,indent=2,sort_keys=True)+'\n')
    print(json.dumps(emit,indent=2,sort_keys=True))
if __name__=='__main__':main(*sys.argv[1:])

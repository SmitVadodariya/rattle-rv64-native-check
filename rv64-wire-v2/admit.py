#!/usr/bin/env python3
"""Pin real producer output, lower two public originals and create negative controls."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import json
import sys
import wire_v2_rv64 as w

def pack(rows):
    return b''.join(json.dumps(x,separators=(',',':'),ensure_ascii=True).encode()+b'\n' for x in rows)

def parts(root,case):
    s='records.rt' if case=='original' else 'records-mutant.rt'
    f={'app_packet':f'{case}-app.jsonl','producer_packet':f'{case}-producer.jsonl','layout_packet':f'{case}-layout.jsonl',
       'app_packed_mir':f'{case}-app.mir','records_packed_mir':f'{case}-records.mir','app_source':'app.rt','records_source':s,
       'native_status':f'native-{case}.status','interpreter_status':f'interpreter-{case}-result.txt'}
    return {k:(root/n).read_bytes() for k,n in f.items()}

def main(source, out):
    src,dst=Path(source),Path(out)
    pin=Path(__file__).parent/'trusted-registry.json'
    pinned=pin.read_bytes()
    expected=(pin.with_suffix('.sha256')).read_text().strip()
    w.need(sha256(pinned).hexdigest()==expected,'wrong frozen registry file')
    w.need(pinned==(src/'candidate-provenance.json').read_bytes(),'candidate registry is not the independently frozen one')
    reg=w.j(pinned.decode())
    reader=(src/'typed-reader-x64.elf').read_bytes()
    exporter=(src/'export-records.rt').read_bytes()
    cases={v:parts(src,v) for v in ('original','mutant')}
    admission={}
    for v,ps in cases.items():
        products,e=w.admit_and_lower(reg,v,ps,reader,exporter)
        for k,content in products.items():
            (dst/f'{v}-{k}').write_text(content,encoding='ascii')
        admission[v]=e
    a,b=cases['original'],cases['mutant']
    for k in ('app_packet','layout_packet','app_packed_mir','app_source'):
        w.need(a[k]==b[k],k+' changed between witnesses')
    for k in ('producer_packet','records_packed_mir','records_source','native_status','interpreter_status'):
        w.need(a[k]!=b[k],k+' did not distinguish mutation')
    p,q=([w.j(s) for s in v['producer_packet'].decode().splitlines()] for v in (a,b))
    diff=[(x,y) for x,y in zip(p,q,strict=True) if x!=y]
    w.need(len(diff)==1,'mutant changed multiple typed records')
    x,y=diff[0]
    w.need(x['op']==y['op']=='assign' and x['value']['op']==y['value']['op']=='construct','changed record is not constructor')
    z=deepcopy(x);z['value']['args'][4]['const']['bits']=5
    w.need(x['value']['args'][4]['const']['bits']==4 and z==y,'constructor did not change 4 to 5 only')

    negative={}
    def refuse(name,fn,expect):
        try: fn()
        except w.Refused as e:
            w.need(expect in str(e),f'{name}: wrong rejection: {e}')
            negative[name]=str(e)
        else: raise RuntimeError('unchecked: '+name)
    def normal(pieces=a,r=reg,rx=reader,sx=exporter):
        return w.admit_and_lower(r,'original',pieces,rx,sx)
    def shape(name,key,change,expect):
        p=dict(a); rows=[w.j(s) for s in p[key].decode().splitlines()]
        change(rows);p[key]=pack(rows)
        refuse(name+'_not_admitted',lambda:normal(p),key+' integrity mismatch')
        refuse(name,lambda:w.close(p),expect)
    for k in a:
        refuse('alter_'+k,lambda k=k:normal(dict(a,**{k:a[k]+b'X'})),k+' integrity mismatch')
    for key,val in [('pointer_bits',32),('target','rv64-linux-lp64'),('byte_order','big'),('x64_oracle_artifact',1)]:
        refuse('registry_'+key,lambda:normal(r=dict(reg,**{key:val})),'wrong trusted producer')
    rr=deepcopy(reg);rr['cases']['original']['items']['producer']='1'
    refuse('registry_item_swap',lambda:normal(r=rr),'item identity mismatch')
    refuse('producer_executable',lambda:normal(rx=reader+b'X'),'elf_sha256 mismatch')
    refuse('producer_source',lambda:normal(sx=exporter+b'X'),'source_sha256 mismatch')
    def find(rows,pred):return next(x for x in rows if pred(x))
    target=lambda x,y: x[0].update(target=y)
    shape('wasm_target','app_packet',lambda x:target(x,'wasm32-wasi-preview1'),'target identity mismatch')
    shape('wrong_pointer_width','app_packet',lambda x:x[0].update(pointer_bits=32),'target identity mismatch')
    shape('wrong_float_abi','app_packet',lambda x:target(x,'rv64-linux-lp64'),'target identity mismatch')
    shape('wrong_endian','app_packet',lambda x:x[0].update(byte_order='big'),'target identity mismatch')
    shape('unbound_callee','app_packet',lambda x:find(x,lambda r:r.get('op')=='direct_call').update(callee='42'),'call identity')
    shape('recursive_callee','app_packet',lambda x:find(x,lambda r:r.get('op')=='direct_call').update(callee=x[0]['item_id']),'call identity')
    shape('unproved_call_arguments','app_packet',lambda x:find(x,lambda r:r.get('op')=='direct_call').update(args=[{'copy':1}]),'call identity')
    shape('generic_call','app_packet',lambda x:find(x,lambda r:r.get('op')=='direct_call').update(generic_args=[0]),'call identity')
    shape('unknown_record','producer_packet',lambda x:x[1]['term'].update(named='1234'),'unbound record type identity')
    shape('nonbyte_field','layout_packet',lambda x:x[1].update(field='u32'),'untagged byte record')
    shape('unsupported_alignment','layout_packet',lambda x:x[0].update(align_request=8),'layout representation')
    shape('unknown_layout_order','layout_packet',lambda x:x[0].update(order='sorted'),'layout representation')
    shape('wrong_field_index','app_packet',lambda x:find(x,lambda r:r.get('op')=='store' and r['place']['project'])['place']['project'][0].update(field=99),'field outside')
    shape('lexical_underflow','app_packet',lambda x:x.__setitem__(-2,{'op':'end_block'}),'unbalanced scope')
    shape('incomplete_function','app_packet',lambda x:x[-1].update(complete=1),'whole-function completion')
    refuse('partial_packet',lambda:w.packet(a['app_packet'][:-1],'function'),'bounded ASCII')
    refuse('duplicate_packet_key',lambda:w.packet(a['app_packet'].replace(b'"version":2',b'"version":2,"version":2',1),'function'),'duplicate')

    negatives={}
    for name in ('oob_u64','bad_root_before_init','strict_u8_overflow'):
        p=dict(a); rs=[w.j(s) for s in a['app_packet'].decode().splitlines()]
        if name=='oob_u64':
            key=find(rs,lambda r:r.get('op')=='assign' and r.get('dst')==20)
            key.update(value={'op':'operand','value':{'const':{'type':'uword','bits':4294967296}}})
        elif name=='bad_root_before_init':
            key=find(rs,lambda r:r.get('op')=='store' and r['place']['project']==[])
            key['place']['local']=2
            # A typed record value would otherwise be stored; the region is an
            # array root, so runtime checks reject this incompatible view.
        elif name=='strict_u8_overflow':
            key=find(rs,lambda r:r.get('value',{}).get('op')=='add_strict')
            key['value']['rhs']['const']['bits']=255
        p['app_packet']=pack(rs)
        refuse(name+'_not_admitted',lambda p=p:normal(p),'app_packet integrity mismatch')
        prod,_=w.close(p)
        # Deliberate negative-only build; these never pass production admission.
        (dst/f'{name}-app.c').write_text(prod['app.c'],encoding='ascii')
        negatives[name]='rejected_by_pin_then_run_as_negative_only'
    evidence={'cases':admission,'provenance_controls':negative,'negative_only_runtime':negatives}
    (dst/'admission.json').write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n')
    print(json.dumps(evidence,indent=2,sort_keys=True))

if __name__=='__main__':main(*sys.argv[1:])

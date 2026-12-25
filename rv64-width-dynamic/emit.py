"""Emit a single input-independent function from the actual width_mixed Stage-5 typed packet.
Only the audited u64 checked-add operator and original nine by-value parameters are admitted.
No input vector, branch trace, expected return, native report or native result is a codegen input.
"""
from pathlib import Path
import hashlib, sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'rv64-width-panic'))
from specialize import F, LEAF, FILE, PANIC, C, WIDTH, bytefile, keys, num, need, Refused

CT={'bool':'uint8_t','u8':'uint8_t','u32':'uint32_t','u64':'uint64_t','nonnull':'const uint64_t *'}
PKT='073e911d5b4468263b9ea9309dd1e535de93f582fd6bd547b7f8cb9370f71568'
FILEPKT='36544ee56d45c8784e2ac9cdbd02f3b1fe3519c9d5018159f513db3191e6fbbd'
def digest(data):return hashlib.sha256(data).hexdigest()
def val(t,n):return f'(({CT[t]})UINT64_C(0x{n:x}))'

def lower(pkt,fp):
    # Shape checks also run independently so even a candidate with an approved new digest
    # cannot replace a guarding comparison, a real abort edge, or its guarded operands.
    fn=F(pkt,LEAF);words,path=bytefile(fp)
    need(path=='build/capsule/rv64-abi-orig.rt','incorrect static file')
    t=fn.locals
    def local(i):
        need(type(i) is int and 0<=i<len(t),'bad local index')
        return t[i]
    decl=set();seen={'guards':0,'narrow_returns':0}
    def operand(o,assigned):
        if 'copy' in o:
            i=keys(o,'copy')['copy'];typ=local(i);need(i in assigned,'copy before assignment')
            return typ,'v'+str(i)
        c=keys(keys(o,'const')['const'],'type bits');typ=c['type'];return typ,val(typ,num(c['bits'],typ))
    def st(body,assigned,indent):
        out=[];i=0
        def emit(s):out.append(' '*indent+s)
        while i<len(body):
            row=body[i];act=row[0];i+=1
            if act=='assign':
                _,d,r=row;dt=local(d);n=r.get('op');decl.add(d)
                need(d not in assigned and d>=len(fn.args),'unapproved reassignment')
                if n=='static_pointer':
                    need(keys(r,'op item_id')['item_id']==FILE and dt=='nonnull','bad source static')
                    expr='actual_file'
                elif n=='ne':
                    a,x=operand(r['lhs'],assigned);b,y=operand(r['rhs'],assigned)
                    keys(r,'op type lhs rhs');need(a==b==r['type'] and a in ('u8','u32') and dt=='bool','bad scalar comparison')
                    expr=x+' != '+y
                elif n=='bit_not_u64':
                    # This IR pattern: ~rhs; lhs > ~rhs; if overflow -> panic + unreachable; strict add.
                    keys(r,'op value');typ,rhs=operand(r['value'],assigned)
                    need(dt==typ=='u64' and i+2<len(body),'missing checked-add pattern')
                    gt,cond,add=body[i:i+3];i+=3
                    need(gt[0]=='assign' and gt[2].get('op')=='gt' and gt[2]['type']=='u64' and gt[2]['rhs']=={'copy':d},'overflow guard not tied to complement')
                    keys(gt[2],'op type lhs rhs');typ,lhs=operand(gt[2]['lhs'],assigned)
                    need(typ=='u64' and local(gt[1])=='bool' and gt[1] not in assigned,'bad guard destination')
                    need(cond[0]=='cond' and cond[1]=={'copy':gt[1]} and cond[3]==[] and len(cond[2])==2,'overflow condition not tied to comparison')
                    call,trap=cond[2];need(call[0]=='direct_call' and call[2]==PANIC and len(call[3])==3 and trap==('unreachable',),'missing real panic edge')
                    reason,ptr,pos=call[3];need(reason=={'const':{'type':'u8','bits':'0'}} and ptr=={'copy':9} and local(call[1])=='opaque_term','incorrect panic signature')
                    pt,px=operand(ptr,assigned);nt,nx=operand(pos,assigned)
                    need(pt=='nonnull' and nt=='u64' and pos=={'const':{'type':'u64','bits':'38654705668'}},'wrong source position')
                    need(add[0]=='assign' and local(add[1])=='u64' and add[1] not in assigned,'bad checked-add destination')
                    need(add[2]=={'op':'add_strict','type':'u64','lhs':gt[2]['lhs'],'rhs':r['value']},'guarded operands differ from sum')
                    need(len({d,gt[1],add[1]})==3,'overlapping guard locals')
                    decl.update((gt[1],add[1]));assigned.update((d,gt[1],add[1]))
                    emit(f'v{d} = ~({rhs});');emit(f'v{gt[1]} = ({lhs} > v{d});')
                    emit(f'if(v{gt[1]}) rattle_failed_operator_at(0,{px},{nx});')
                    emit(f'v{add[1]} = {lhs} + {rhs};');seen['guards']+=1
                    continue
                else:raise Refused('unadmitted typed assignment: '+str(n))
                emit(f'v{d} = {expr};');assigned.add(d)
            elif act=='cond':
                tt,cc=operand(row[1],assigned)
                need(tt=='bool' and row[3]==[] and row[2]==[('return',{'const':{'type':'u64','bits':'0'}})],'unsupported early return')
                emit(f'if ({cc}) return UINT64_C(0);');seen['narrow_returns']+=1
            elif act=='return':
                tt,x=operand(row[1],assigned);need(tt==fn.result and i==len(body),'invalid terminal')
                emit('return '+x+';')
            else:raise Refused('unsupported non-operator statement: '+str(act))
        return out
    lines=st(fn.body,set(range(len(fn.args))),2)
    need(seen=={'guards':4,'narrow_returns':4} and fn.body[-1][0]=='return','incomplete operator coverage')
    need(digest(pkt)==PKT and digest(fp)==FILEPKT,'unapproved sealed typed input')
    proto=','.join(f'{CT[k]} v{j}' for j,k in enumerate(fn.args))
    return '\n'.join(['#include <stdint.h>',
        'extern __attribute__((noreturn)) void rattle_failed_operator_at(uint8_t,const uint64_t *,uint64_t);',
        'static const uint64_t actual_file[32] = {'+','.join(val('u64',x) for x in words)+'};',
        '__attribute__((noinline)) uint64_t compiled_leaf('+proto+'){',
        *['  '+CT[t[j]]+' v'+str(j)+';' for j in sorted(decl)],*lines,'}',''])
if __name__=='__main__':
    stage=Path(sys.argv[1]);Path(sys.argv[2]).write_text(lower((stage/'original-add_lanes.jsonl').read_bytes(),(stage/'original-file.jsonl').read_bytes()))

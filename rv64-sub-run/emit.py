"""Closed lowering of this Stage-5 checked unsigned subtraction family; reject all other operations."""
import json,copy
from pathlib import Path
def need(v,msg):
    if not v:raise ValueError(msg)
def rows(raw):return [json.loads(l) for l in raw.splitlines()]
def emit(packet,words,src):
    h,*r=packet
    need(h==dict(wire='rattle.typed-mir',version=5,target='rv64-linux-lp64d',pointer_bits=64,byte_order='little',kind='function',name='sub_fixture::subtract',item_id='2836822290246486373',result='u64',locals=12,parameters=2,inert_terms=['named']),'function/ABI mismatch')
    need(r[:2]==2*[dict(parameter='u64',mode='copy_scalar')],'parameters')
    need(r[2:14]==[dict(local=t) for t in 'nonnull u64 bool opaque_term nonnull nonnull uword u32 unit raw_pointer nonnull nonnull'.split()],'locals')
    ops=r[14:]
    need(len(ops)==10 and ops[0]==dict(op='assign',dst=2,value=dict(op='static_pointer',item_id='5324299145486025052')),'source static')
    def calc(op):return dict(op=op,type='u64',lhs={'copy':0},rhs={'copy':1})
    need(ops[1]==dict(op='assign',dst=4,value=calc('lt')) and ops[2]==dict(op='cond',test={'copy':4}),'unsigned borrow edge')
    c=ops[3];args=c.get('args',[])
    need(len(args)==3 and args[2].get('const',{}).get('type')=='u64','location')
    bits=args[2]['const']['bits'];need(isinstance(bits,str) and bits.isdecimal() and str(int(bits))==bits and int(bits)<2**64,'location encoding')
    need(c==dict(op='direct_call',dst=5,callee='4175302284485605729',args=[{'const':{'type':'u8','bits':'1'}},{'copy':2},{'const':{'type':'u64','bits':bits}}],generic_args=[]),'typed reason/callee/File')
    need(ops[4:7]==[{'op':x} for x in ('unreachable','else','end_cond')],'nonreturning guard')
    need(ops[7]==dict(op='assign',dst=3,value=calc('sub_strict')) and ops[8:]==[{'op':'return','value':{'copy':3}},{'complete':7}],'strict subtract/return')
    l,n=divmod(int(bits),2**32)
    need(l<len(src.splitlines()) and n<len(src.splitlines()[l]) and src.splitlines()[l][n:].strip()==b'a - b','location not the original expression')
    need(len(words)==32 and all(type(x)==int and 0<=x<2**64 for x in words),'File')
    names={0:'a',1:'b'}
    lhs,rhs=(names[ops[7]['value'][key]['copy']] for key in ('lhs','rhs'))
    return '#include <stdint.h>\nextern __attribute__((noreturn)) void rattle_failed_operator_at(uint8_t,const uint64_t*,uint64_t);\nstatic const uint64_t f[32]={'+','.join('UINT64_C('+str(x)+')' for x in words)+'};\n__attribute__((noinline,noclone)) uint64_t typed_subtract(uint64_t a,uint64_t b){if('+lhs+'<'+rhs+')rattle_failed_operator_at(1,f,UINT64_C('+bits+'));return '+lhs+'-'+rhs+';}\n'
def negatives(p,w,s):
    mutations=[(15,'value','lhs',{'copy':1}),(16,'test','copy',3),(17,None,'callee','bogus'),(17,None,'args',[]),(21,'value','type','u32'),(21,'value','rhs',{'copy':0}),(22,'value','copy',0),(23,None,'complete',6)]
    # indexes above exclude header; make the user-visible original packet distinct.
    for i,inner,key,val in mutations:
        q=copy.deepcopy(p);o=q[1+i];target=o[inner] if inner else o;target[key]=val
        try:emit(q,w,s)
        except ValueError:continue
        raise ValueError('mutation accepted: '+str((i,inner,key)))
    return len(mutations)

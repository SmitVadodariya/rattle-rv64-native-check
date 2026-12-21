"""Isolated fail-closed admission and freestanding Linux RV64 lowering for typed wire v1.

Originating exporter matches typed compiler data; this consumer never reads
human IR output. Trust is a separate pinned build receipt, not caller-supplied
self-validation. This v1 intentionally admits closed scalar storage only.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import json

WIRE='rattle.typed-mir'
TARGET='rv64-linux-lp64d'
COMMIT='3237c1496bb7566637d2bacf51c67d8c984d4e56'
COMPILER='f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0'
COMPILER_ARCHIVE='296aadda92b9371d75bcb51f642f4d8d1b000f59680c35b117fb8852aeb4c497'
REGISTRY='rattle.typed-mir.provenance'
PT={'nonnull','raw_pointer'}
TYPE={'u8','u32','unit','uword',*PT}
C={'u8':'u8','u32':'u32','unit':'u32','uword':'up','nonnull':'up','raw_pointer':'up'}
WORD=(1<<64)-1
U32_MAX=(1<<32)-1


class Refused(ValueError):
    pass


def need(check,why):
    if not check:
        raise Refused(why)


def digest(data):
    return sha256(data).hexdigest()


def dictionary(pairs):
    v={}
    for k,x in pairs:
        need(k not in v,'duplicate JSON key')
        v[k]=x
    return v


def j(line):
    try:
        return json.loads(line,object_pairs_hook=dictionary,
                          parse_constant=lambda _: need(False,'non-finite JSON'))
    except (UnicodeError,json.JSONDecodeError) as e:
        raise Refused('invalid JSON record') from e


def keys(rec,expected):
    need(type(rec) is dict and set(rec)==set(expected.split()),'unexpected/missing record keys')
    return rec


def integer(x,high,why='integer out of range'):
    need(type(x) is int and 0<=x<=high,why)
    return x


def ty(x):
    need(type(x) is str and x in TYPE,'unsupported portable type')
    return x


def param(rec):
    need(type(rec)is dict,'operand needs a typed record')
    if 'copy' in rec:
        return ('copy',integer(keys(rec,'copy')['copy'],63))
    p=keys(keys(rec,'const')['const'],'type bits')
    t=ty(p['type'])
    need(t in ('u8','unit','u32','uword'),'pointer/unknown constant')
    return ('const',t,integer(p['bits'],{'u8':255,'unit':0,'u32':U32_MAX,'uword':WORD}[t]))


def place(rec):
    p=keys(rec,'local type')
    need(p['type']=='u8','unsupported place type or extent')
    return integer(p['local'],63)


def expr(v):
    need(type(v) is dict and 'op' in v,'missing rvalue tag')
    tag=v['op']
    if tag=='operand':
        return tag,param(keys(v,'op value')['value'])
    if tag in ('address_of','load'):
        return tag,place(keys(v,'op place')['place'])
    if tag in ('addr','with_addr'):
        p=keys(v,'op args')['args']
        need(type(p)is list and len(p)==(1 if tag=='addr' else 2),'wrong intrinsic signature')
        return (tag,*map(param,p))
    raise Refused('unsupported rvalue tag')


@dataclass(frozen=True)
class TypedPacket:
    function:str
    item_id:str
    locals:tuple
    terms:tuple
    statements:tuple


def decode(data):
    need(type(data)is bytes and 1<=len(data)<=65536 and data.endswith(b'\n'),'bounded complete wire required')
    try:
        text=data.decode('ascii')
    except UnicodeDecodeError as e:
        raise Refused('expected ASCII JSON lines') from e
    lines=text.split('\n')[:-1]
    need(2<=len(lines)<=610 and all(lines),'bounded nonempty event records required')
    h=keys(j(lines[0]),'wire version target pointer_bits byte_order function item_id result locals terms')
    need(h['wire']==WIRE and type(h['version']) is int and h['version']==1,'unsupported wire/version')
    need((h['target'],h['pointer_bits'],h['byte_order'])==(TARGET,64,'little')
         and type(h['pointer_bits']) is int,'target ABI mismatch')
    need(h['result']=='u8','v1 requires a byte status')
    need(type(h['function'])is str and re.fullmatch(r'[A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)+',h['function'])
         and len(h['function'])<=128,'bad function name')
    need(type(h['item_id'])is str and re.fullmatch(r'[1-9]\d{0,19}',h['item_id'])
         and int(h['item_id']) < (1<<64),'bad compiler item identity')
    locals_n=integer(h['locals'],64);terms_n=integer(h['terms'],32)
    n=1+locals_n+terms_n
    need(locals_n>=1 and n<len(lines)-1,'missing type/statement records')
    terms=tuple(ty(keys(j(z),'term')['term']) for z in lines[1:1+terms_n])
    locals_=tuple(ty(keys(j(z),'local')['local']) for z in lines[1+terms_n:n])
    end=integer(keys(j(lines[-1]),'complete')['complete'],256)
    out=[];depth=0;ticks=0
    for s in lines[n:-1]:
        f=j(s)
        need(type(f)is dict and 'op' in f,'missing statement tag')
        op=f['op']
        if op=='end_storage':
            keys(f,'op');need(depth>0,'unbalanced storage');depth-=1;out.append((op,))
            continue
        ticks+=1
        if op=='storage':
            keys(f,'op dst type');need(f['type']=='u8' and depth<8,'unsupported storage extent/depth')
            out.append((op,integer(f['dst'],63)));depth+=1
        elif op=='assign':
            keys(f,'op dst value');out.append((op,integer(f['dst'],63),expr(f['value'])))
        elif op=='store':
            keys(f,'op place value');out.append((op,place(f['place']),param(f['value'])))
        elif op=='return':
            keys(f,'op value');out.append((op,param(f['value'])))
        else:
            raise Refused('unsupported statement')
    need(depth==0 and ticks==end and end>0,'missing/foreign complete boundary')
    return TypedPacket(h['function'],h['item_id'],locals_,terms,tuple(out))


def provenance(record,variant,raw,packed,source,native,interp,producer,producer_source):
    # The caller chooses this registry from a separately pinned Git commit or
    # compiler job, never from an untrusted envelope alongside the wire bytes.
    p=keys(record,'schema version target upstream compiler_sha256 compiler_archive_sha256 typed_exporter_elf_sha256 typed_exporter_source_sha256 cases')
    need(p['schema']==REGISTRY and p['version']==1 and type(p['version'])is int,'unsupported registry')
    need((p['target'],p['upstream'],p['compiler_sha256'],p['compiler_archive_sha256'])==(TARGET,COMMIT,COMPILER,COMPILER_ARCHIVE),
         'wrong compiler/upstream/target provenance')
    for k in ('compiler_archive_sha256','typed_exporter_elf_sha256','typed_exporter_source_sha256'):
        need(type(p[k])is str and re.fullmatch(r'[0-9a-f]{64}',p[k]),'malformed producer digest')
    for key,data in [('typed_exporter_elf_sha256',producer),('typed_exporter_source_sha256',producer_source)]:
        need(type(data)is bytes and digest(data)==p[key],f'{key} integrity mismatch')
    need(type(variant)is str and re.fullmatch(r'[a-z][a-z0-9_]{0,47}',variant),'invalid receipt identity')
    need(type(p['cases'])is dict and 1<=len(p['cases'])<=32 and variant in p['cases'],
         'unapproved receipt identity')
    x=keys(p['cases'][variant],
           'packet_sha256 packed_mir_sha256 rattle_source_sha256 native_status_digest interpreter_status_digest')
    for k,data in [('packet_sha256',raw),('packed_mir_sha256',packed),('rattle_source_sha256',source),
                   ('native_status_digest',native),('interpreter_status_digest',interp)]:
        need(type(data)is bytes and digest(data)==x[k],f'{k} integrity mismatch')
    return x


@dataclass(frozen=True)
class Val:
    t:str
    expression:str
    root:int|None=None


def lower_checked(packet):
    values={}
    active=set()
    initialized=set()
    roots=[]
    rendered=[];used=set();serial=0;done=False

    def vt(i):
        need(i<len(packet.locals),'unknown typed local')
        used.add(i);return packet.locals[i]

    def cp(i):
        vt(i)
        need(i in values,'uninitialized local')
        v=values[i]
        if v.root is not None:
            need(v.root in active,'scope/lifetime ended')
        return v

    def op(p):
        if p[0]=='copy':
            return cp(p[1])
        return Val(p[1],str(p[2])+('ULL' if p[1]=='uword' else 'u'))

    def assignment(i,v):
        t=vt(i)
        need(t==v.t or (t in PT and v.t in PT),'incompatible assignment types')
        rendered.append(f'v{i}=({C[t]})({v.expression});')
        values[i]=Val(t,f'v{i}',v.root)

    def pointer(i):
        p=cp(i);need(p.t in PT and p.root in active,'not an in-scope typed byte root')
        return p

    for s in packet.statements:
        need(not done,'statements after return')
        tag=s[0]
        if tag=='storage':
            i=s[1];t=vt(i);need(t in PT,'storage handle is not a pointer')
            slot=serial;serial+=1
            rendered.extend(['{',f'volatile u8 slot{slot};'])
            active.add(slot);roots.append(slot)
            assignment(i,Val(t,f'(up)&slot{slot}',slot))
        elif tag=='end_storage':
            slot=roots.pop();active.remove(slot);initialized.discard(slot);rendered.append('}')
        elif tag=='store':
            p,v=pointer(s[1]),op(s[2]);need(v.t=='u8' and v.root is None,'wrong store extent or pointer escape')
            initialized.add(p.root)
            rendered.append(f'*(volatile u8 *){p.expression}={v.expression};')
        elif tag=='assign':
            i,node=s[1:];e=node[0]
            if e=='operand':
                v=op(node[1])
            elif e=='address_of':
                v=pointer(node[1])
            elif e=='load':
                p=pointer(node[1]);need(p.root in initialized,'load before the root was initialized')
                v=Val('u8',f'*(volatile u8 *){p.expression}')
            elif e=='addr':
                p=op(node[1]);need(p.t in PT and p.root in active,'address lacks an in-scope root')
                v=Val('uword',p.expression,p.root)
            elif e=='with_addr':
                p,a=op(node[1]),op(node[2])
                need(p.t in PT and p.root in active and a.t=='uword' and a.root==p.root,'forged/different root address')
                v=Val('raw_pointer',a.expression,p.root)
            else:
                raise Refused('unexpected rvalue after decoding')
            assignment(i,v)
        elif tag=='return':
            v=op(s[1]);need(v.t=='u8' and v.root is None and not roots,'non-byte/escaping return')
            rendered.append('return '+v.expression+';');done=True
        else:
            raise Refused('unexpected statement after decoding')
    need(done and not roots,'incomplete target body')
    decl=[f'{C[packet.locals[i]]} v{i} __attribute__((unused));' for i in sorted(used)]
    return ('typedef __UINT8_TYPE__ u8;\ntypedef __UINT32_TYPE__ u32;\ntypedef __UINTPTR_TYPE__ up;\n'
            '_Static_assert(sizeof(up)==8 && sizeof(u8)==1 && sizeof(u32)==4 && sizeof(unsigned long)==8, "verified Linux RV64 LP64D wire v1");\n'
            'u8 rattle_lowered_main(void){\n'+'\n'.join(decl+rendered)+'\n}\n')


def admit_and_lower(registry,variant,raw,packed,source,native,interp,producer,producer_source,*,selector,item_id):
    evidence=provenance(registry,variant,raw,packed,source,native,interp,producer,producer_source)
    packet=decode(raw)
    need((packet.function,packet.item_id)==(selector,item_id),'not the pinned compiler function identity')
    return lower_checked(packet),{'selector':packet.function,'item_id':packet.item_id,
                                  'events':len(packet.statements),'provenance':evidence}

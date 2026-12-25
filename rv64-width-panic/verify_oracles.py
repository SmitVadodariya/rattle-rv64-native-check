"""Authenticated source and independent oracle gates for the specific original At/overflow path."""
from hashlib import sha1
from pathlib import Path
import re

SOURCE_LINK='65f756a7a2f61ed7039a9a36bf72933c8627fbb6'
SOURCE='4c5c4849e094c6573e332a835148e3e792be1155'
PROCESS='6b08037595bd79171e964fc7713762e01489333a'
TYPED={
 '4175302284485605729':'core::panicking::failed_operator_at',
 '16750023077353751475':'core::panicking::impl-Location::text',
 '14785004980187986185':'core::panicking::impl-LocationText::as_bytes',
 '1175745909229959873':'core::panicking::abort_at',
 '12283075540297368021':'core::panicking::failure',
 '6414841003819114500':'core::panicking::bytes_of',
 '14152972820522366855':'core::panicking::append_number',
 '7721587479956848579':'core::panicking::append',
 '12453992959937290125':'core::panicking::report',
 '18356127217129275394':'core::process::abort',
}

def check(p,msg):
    if not p: raise ValueError(msg)

def pinned(path,want):
    b=path.read_bytes()
    check(sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()==want,'upstream source hash differs')
    return b.decode('utf-8')

def literals(root):
    link=pinned(root/'panicking-link.rt',SOURCE_LINK)
    check(link=='../../third_party/rust/core/src/panicking.rt','unexpected pinned link target')
    source=pinned(root/'panicking.rt',SOURCE)
    process=pinned(root/'process.rt',PROCESS)
    check('pub const fn abort() -> !' in process and 'intrinsics::abort()' in process,'process abort seam')
    snippets=(
        '#[system_call = "report"]',
        'pub type File = [u64; 32];',
        '(number >> 32) + 1',
        '(number & 0xffff_ffff) + 1',
        'abort_at(failure(reason), Location::At(file, number).text().as_bytes())',
        'report_bytes(intrinsics::retype(bytes.start), bytes.len)',
        'crate::process::abort()',
        'let mut buffer = [0; 1024];',
        'let (mut bytes, mut len) = ([0; 277], 0);',
        'while start > 1 && (number > 0 || start == 11)',
        'if 0 < end && end <= whole.len()',
        'end = append(&mut bytes, end, &file[index].to_le_bytes());',
    )
    check(all(s in source for s in snippets),'unsupported source semantic seam')
    abort=source.split('pub const fn abort_at(',1)[1].split('/// What a checked operator',1)[0]
    args=re.findall(r'"((?:\\.|[^"\\])*)"\.as_bytes\(\)',abort)
    check(len(args)==5,'unexpected abort text layout')
    inside=re.search(r'const fn failure\(reason: u8\).*?^\}',source,re.M|re.S)
    check(inside is not None,'missing failure dispatch')
    reason=re.findall(r'^        0 => "((?:\\.|[^"\\])*)",',inside[0],re.M)
    check(len(reason)==1,'reason 0 is not uniquely mapped')
    from json import loads
    return tuple(loads('"'+x+'"').encode('ascii') for x in (*args,reason[0]))

def valid_typed_panic_core(root):
    text=(root/'core-panic-typed.txt').read_text()
    check(text.startswith('unit=core foreign='),'not the core typed reader output')
    rows=re.findall(r'^resolved-function id=(\d+) name=(\S+) parameters=',text,re.M)
    check(len(rows)==len(TYPED) and dict(rows)==TYPED,'unexpected authentic typed core inventory')
    check(len(re.findall(r'^call-depth=',text,re.M))>=10,'partial typed body readback')
    ends=re.findall(r'^resolved-end id=(\d+) statements=(\d+)$',text,re.M)
    check(len(ends)==len(TYPED) and {i for i,n in ends}==set(TYPED)
          and all(0<int(n)<=1400 for i,n in ends),'incomplete typed function-body receipts')
    # The old visitor silently missed nested statement containers; require
    # positive evidence that the new walk actually entered them.
    check(bool(re.search(r'^(?:storage|loop|switch|witness)-depth=',text,re.M)),'no nested body visited')
    check(re.fullmatch(r'[0-9a-f]{64}  packed-official-core\.mir\n',(root/'core-mir.sha256').read_text()),'missing packed typed core pin')
    literals(root)

def expected_panic(root,k,path,bits):
    check(k in ('overflow','relocated') and type(bits) is int and 0 <= bits < 2**64,'wrong panic oracle')
    check(path==f'build/capsule/width-{k}.rt','unsupported static file')
    src=(root/f'{k}.rt').read_bytes().splitlines()
    line,col=(bits>>32),(bits & 0xffffffff)
    check(0<=line<len(src) and 0<=col<len(src[line]) and b'+' in src[line],'misbound caller position')
    at=f'{path}:{line+1}:{col+1}'
    first,_,marker,close,tail,reason=literals(root)
    msg=first+marker+at.encode()+close+reason+tail
    check((root/f'{k}-native.status').read_bytes()==b'132\n','x86-64 did not receive SIGILL')
    check((root/f'{k}-native.stdout').read_bytes()==b'' and (root/f'{k}-native.stderr').read_bytes()==msg,
          'actual x86-64 output does not match closed typed location and pinned source')
    interp=(root/f'{k}-interpreter-result.txt').read_text()
    check(interp.startswith('aborted: UserAbort\n'),'interpreter did not abort')
    trace=re.findall(r'^  thread 0, in (\S+) at ',interp,re.M)
    check(trace==['core::panicking::report','core::panicking::abort_at','core::panicking::failed_operator_at',
                  'width_mixed::add_lanes','width_mixed::main'],'interpreter original call sequence differs')
    return at,msg

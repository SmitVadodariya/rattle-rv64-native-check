"""Lower the pinned source's specialized Location::At / failed_operator_at(0) path.
No native oracle text is passed into the generated ELF. Compile separately without LTO.
"""
from pathlib import Path
from verify_oracles import literals
import sys

template=r'''/* Closed original At(File, line/column) and failure(0) path only. */
#include <stdint.h>
#include <stddef.h>

extern long rv64_linux_report(const uint8_t *,size_t);
extern __attribute__((noreturn)) void rv64_linux_panic_abort(void);
extern __attribute__((noreturn)) void rv64_panic_refuse(void);

@@LITERALS@@

static size_t append(uint8_t *buffer,size_t cap,size_t end,const uint8_t *part,size_t n){
  size_t i=0;
  while(i<n && end<cap){
    buffer[end]=part[i];
    ++i; ++end;
  }
  return end;
}

static size_t append_number(uint8_t *buffer,size_t cap,size_t end,uint64_t number){
  uint8_t digits[11];
  size_t start=11;
  for(size_t i=0;i<11;++i) digits[i]=0x3a;
  while(start>1 && (number>0 || start==11)){
    --start;
    digits[start]=(uint8_t)(0x30+number%10);
    number/=10;
  }
  return append(buffer,cap,end,digits+start-1,11-(start-1));
}

static size_t location_at(uint8_t out[277],const uint64_t file[32],uint64_t number){
  uint8_t unpacked[256];
  for(size_t index=0;index<32;++index){
    const uint64_t word=file[index];
    for(unsigned byte=0;byte<8;++byte)
      unpacked[8*index+byte]=(uint8_t)(word>>(8*byte));
  }
  const size_t n=unpacked[0];
  if(n==0)rv64_panic_refuse();
  for(size_t i=1;i<=n;++i)
    if(unpacked[i]<32 || unpacked[i]>=127)rv64_panic_refuse();
  for(size_t i=n+1;i<256;++i)
    if(unpacked[i]!=0)rv64_panic_refuse();
  size_t end=append(out,277,0,unpacked+1,n);
  end=append_number(out,277,end,(number>>32)+1);
  end=append_number(out,277,end,(number & 0xffffffffULL)+1);
  return end;
}

__attribute__((noreturn,noinline,noclone))
void rattle_failed_operator_at(uint8_t reason,const uint64_t file[32],uint64_t number){
  if(reason!=0 || file==0)rv64_panic_refuse();
  uint8_t location[277], msg[1024];
  size_t loc_end=location_at(location,file,number);
  size_t end=append(msg,sizeof msg,0,first,sizeof first);
  end=append(msg,sizeof msg,end,marker,sizeof marker);
  end=append(msg,sizeof msg,end,location,loc_end);
  end=append(msg,sizeof msg,end,close_text,sizeof close_text);
  end=append(msg,sizeof msg,end,add_overflow,sizeof add_overflow);
  end=append(msg,sizeof msg,end,tail_text,sizeof tail_text);
  if(end==0 || end>sizeof msg)rv64_panic_refuse();
  (void)rv64_linux_report(msg,end);
  rv64_linux_panic_abort();
}
'''

def make(root,out):
    first,_,marker,close,tail,reason=literals(root)
    def init(n,b):
        return "static const uint8_t " + n + "[]={"+','.join(f'0x{x:02x}' for x in b)+"};"
    names=('first','marker','close_text','tail_text','add_overflow')
    data=(first,marker,close,tail,reason)
    out.write_text(template.replace('@@LITERALS@@','\n'.join(init(n,b) for n,b in zip(names,data,strict=True))))

if __name__=='__main__':make(Path(sys.argv[1]),Path(sys.argv[2]))

/* Freestanding compiler-generated aggregate storage helpers only. */
typedef __SIZE_TYPE__ usize;
typedef __UINTPTR_TYPE__ uptr;
void *memset(void *data,int v,usize n){
 unsigned char *a=data;
 for(usize i=0;i<n;i++)a[i]=(unsigned char)v;
 return data;
}
void *memcpy(void *to,const void *from,usize n){
 unsigned char *a=to;const unsigned char *b=from;
 for(usize i=0;i<n;i++)a[i]=b[i];
 return to;
}
void *memmove(void *to,const void *from,usize n){
 unsigned char *a=to;const unsigned char *b=from;
 if((uptr)a<(uptr)b)for(usize i=0;i<n;i++)a[i]=b[i];
 else while(n){--n;a[n]=b[n];}
 return to;
}

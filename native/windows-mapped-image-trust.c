/* SEC-E7-LOAD-01: actual same-process PE image backing and immutable
 * executable-section correspondence against the retained original file.
 * NtAreMappedFilesTheSame is an undocumented Windows ABI; absence or any
 * nonzero result is denial, not an excuse to compare paths. A snapshot is
 * not continuous module inventory, signer trust or a remote attestation. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include "windows-mapped-image-trust.h"
#include <psapi.h>
#include <bcrypt.h>
#include <string.h>
#pragma comment(lib,"bcrypt.lib")
#define NX_MAPPED_MAX (256u*1024u*1024u)
typedef LONG (NTAPI *NX_ARE_SAME)(PVOID,PVOID);
#ifdef NX_OS_ENROLLMENT_LAB
static __declspec(thread) DWORD nx_mapped_diag;
static __declspec(thread) LONG nx_mapped_status;
#define NX_DIAG(value) (nx_mapped_diag=(value))
#define NX_STATUS(value) (nx_mapped_status=(value))
#else
#define NX_DIAG(value) ((void)0)
#define NX_STATUS(value) ((void)0)
#endif
static BOOL nx_mapped_nonzero(const BYTE *p){
  BYTE bits=0;for(DWORD i=0;i<32;i++)bits|=p[i];return bits!=0;
}
static BOOL nx_mapped_file_live(const NX_MAPPED_IMAGE_PIN *p,ULONGLONG *size,DWORD links){
  FILE_ID_INFO id={0};FILE_STANDARD_INFO standard={0};
  FILE_ATTRIBUTE_TAG_INFO tag={0};DWORD flags=0;
  if(!p||!size||!p->original_file||p->original_file==INVALID_HANDLE_VALUE||
     !nx_mapped_nonzero(p->sha256)||!GetHandleInformation(p->original_file,&flags)||
     (flags&HANDLE_FLAG_INHERIT)||GetFileType(p->original_file)!=FILE_TYPE_DISK||
     !GetFileInformationByHandleEx(p->original_file,FileIdInfo,&id,sizeof(id))||
     id.VolumeSerialNumber!=p->file_id.VolumeSerialNumber||
     memcmp(id.FileId.Identifier,p->file_id.FileId.Identifier,16)||
     !GetFileInformationByHandleEx(p->original_file,FileStandardInfo,&standard,sizeof(standard))||
     standard.Directory||standard.DeletePending||standard.NumberOfLinks!=links||
     standard.EndOfFile.QuadPart<=0||standard.EndOfFile.QuadPart>NX_MAPPED_MAX||
     !GetFileInformationByHandleEx(p->original_file,FileAttributeTagInfo,&tag,sizeof(tag))||
     (tag.FileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return FALSE;
  *size=(ULONGLONG)standard.EndOfFile.QuadPart;return TRUE;
}
static BOOL nx_mapped_hash(const BYTE *bytes,DWORD size,const BYTE expected[32]){
  BCRYPT_ALG_HANDLE alg=NULL;BCRYPT_HASH_HANDLE hash=NULL;BYTE digest[32];BOOL ok=FALSE;
  if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)<0||
     BCryptCreateHash(alg,&hash,NULL,0,NULL,0,0)<0||
     BCryptHashData(hash,(PUCHAR)bytes,size,0)<0||
     BCryptFinishHash(hash,digest,sizeof(digest),0)<0)goto done;
  ok=memcmp(digest,expected,sizeof(digest))==0;
done:
  if(hash)BCryptDestroyHash(hash);
  if(alg)BCryptCloseAlgorithmProvider(alg,0);
  return ok;
}
static BOOL nx_mapped_span(ULONGLONG start,ULONGLONG count,ULONGLONG bound){
  return start<=bound&&count<=bound-start;
}
/* Replay only exact AMD64 DIR64 fixups from the independently hash-pinned
 * raw PE. Never accept arbitrary differences or mask relocation bytes. */
static BOOL nx_mapped_rva_raw(const IMAGE_SECTION_HEADER *sections,DWORD count,
    DWORD rva,DWORD bytes,DWORD rawSize,DWORD *offset,DWORD *index){
  for(DWORD i=0;i<count;i++){
    const IMAGE_SECTION_HEADER *s=&sections[i];
    if(rva<s->VirtualAddress)continue;
    DWORD at=rva-s->VirtualAddress;
    if(!nx_mapped_span(at,bytes,s->SizeOfRawData)||
       !nx_mapped_span((ULONGLONG)s->PointerToRawData+at,bytes,rawSize))continue;
    *offset=s->PointerToRawData+at;*index=i;return TRUE;
  }
  return FALSE;
}
static BOOL nx_mapped_replay_relocations(const BYTE *raw,BYTE *expected,DWORD rawSize,
    const IMAGE_NT_HEADERS64 *nt,const IMAGE_SECTION_HEADER *sections,
    ULONGLONG actualBase){
  ULONGLONG delta=actualBase-nt->OptionalHeader.ImageBase;
  if(nt->OptionalHeader.NumberOfRvaAndSizes>IMAGE_NUMBEROF_DIRECTORY_ENTRIES)return FALSE;
  if(nt->OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_BASERELOC)return !delta;
  IMAGE_DATA_DIRECTORY dir=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
  if(!dir.VirtualAddress&&!dir.Size)return !delta;
  if(!dir.VirtualAddress||dir.Size<sizeof(IMAGE_BASE_RELOCATION)||
     (nt->FileHeader.Characteristics&IMAGE_FILE_RELOCS_STRIPPED))return FALSE;
  DWORD offset=0,index=0;
  if(!nx_mapped_rva_raw(sections,nt->FileHeader.NumberOfSections,dir.VirtualAddress,
      dir.Size,rawSize,&offset,&index)||
     (sections[index].Characteristics&IMAGE_SCN_MEM_EXECUTE))return FALSE;
  DWORD cursor=0,previousPage=0;ULONGLONG previousEnd=0;
  while(cursor<dir.Size){
    IMAGE_BASE_RELOCATION block={0};
    if(!nx_mapped_span(cursor,sizeof(block),dir.Size))return FALSE;
    memcpy(&block,raw+offset+cursor,sizeof(block));
    if(block.SizeOfBlock<sizeof(block)||block.SizeOfBlock%4||
       !nx_mapped_span(cursor,block.SizeOfBlock,dir.Size)||
       block.VirtualAddress%4096||(cursor&&block.VirtualAddress<=previousPage))return FALSE;
    previousPage=block.VirtualAddress;
    DWORD entries=(block.SizeOfBlock-(DWORD)sizeof(block))/(DWORD)sizeof(WORD);
    for(DWORD i=0;i<entries;i++){
      WORD entry=0;memcpy(&entry,raw+offset+cursor+sizeof(block)+i*sizeof(entry),sizeof(entry));
      WORD type=(WORD)(entry>>12);if(type==IMAGE_REL_BASED_ABSOLUTE)continue;
      ULONGLONG target=(ULONGLONG)block.VirtualAddress+(entry&0xfffu);
      if(type!=IMAGE_REL_BASED_DIR64||target<previousEnd||
         !nx_mapped_span(target,sizeof(ULONGLONG),nt->OptionalHeader.SizeOfImage))return FALSE;
      previousEnd=target+sizeof(ULONGLONG);
      /* Only initialized bytes of a real section may be relocated. */
      DWORD at=0,section=0;
      if(!nx_mapped_rva_raw(sections,nt->FileHeader.NumberOfSections,(DWORD)target,
           sizeof(ULONGLONG),rawSize,&at,&section))return FALSE;
      if(sections[section].Characteristics&IMAGE_SCN_MEM_EXECUTE){
        ULONGLONG value=0;memcpy(&value,raw+at,sizeof(value));value+=delta;
        memcpy(expected+at,&value,sizeof(value));
      }
    }
    cursor+=block.SizeOfBlock;
  }
  return cursor==dir.Size;
}
static BOOL nx_mapped_exec_bytes(const BYTE *base,DWORD imageSize,const BYTE *raw,
    DWORD rawSize,const IMAGE_SECTION_HEADER *s,DWORD span){
  DWORD initialized=s->SizeOfRawData;
  if(!span||!initialized||initialized>span||(s->Characteristics&IMAGE_SCN_MEM_WRITE)||
     !nx_mapped_span(s->VirtualAddress,span,imageSize)||
     !nx_mapped_span(s->PointerToRawData,initialized,rawSize))return FALSE;
  BYTE buf[4096];
  for(DWORD at=0;at<span;){
    NX_DIAG(9);
    const BYTE *p=base+s->VirtualAddress+at;MEMORY_BASIC_INFORMATION mbi={0};
    if(VirtualQuery(p,&mbi,sizeof(mbi))!=sizeof(mbi)||mbi.AllocationBase!=base||
       mbi.Type!=MEM_IMAGE||mbi.State!=MEM_COMMIT||
       (mbi.Protect!=PAGE_EXECUTE_READ&&mbi.Protect!=PAGE_EXECUTE))return FALSE;
    SIZE_T available=mbi.RegionSize-(SIZE_T)(p-(const BYTE*)mbi.BaseAddress);
    DWORD n=span-at;if(n>sizeof(buf))n=sizeof(buf);if(available<n)n=(DWORD)available;
    NX_DIAG(10);SIZE_T got=0;
    if(!n||!ReadProcessMemory(GetCurrentProcess(),p,buf,n,&got)||got!=n)return FALSE;
    DWORD prefix=at<initialized?initialized-at:0;if(prefix>n)prefix=n;
    NX_DIAG(11);
    if(prefix&&memcmp(buf,raw+s->PointerToRawData+at,prefix))return FALSE;
    NX_DIAG(12);
    for(DWORD i=prefix;i<n;i++)if(buf[i])return FALSE;
    at+=n;
  }
  return TRUE;
}
/* Closed executable-page coverage: section padding is checked too, and
 * no executable protection may appear on headers or non-executable sections.
 * Only validated exact AMD64 relocation arithmetic is allowed. */
typedef struct NX_MAPPED_RANGE {DWORD start,end;} NX_MAPPED_RANGE;
static BOOL nx_mapped_round(DWORD bytes,DWORD page,DWORD *out){
  ULONGLONG n=((ULONGLONG)bytes+page-1)&~((ULONGLONG)page-1);
  if(!bytes||!page||n>NX_MAPPED_MAX)return FALSE;
  *out=(DWORD)n;return TRUE;
}
static BOOL nx_mapped_exec_inventory(const BYTE *base,DWORD size,
    const NX_MAPPED_RANGE *ranges,DWORD count){
  DWORD at=0;
  while(at<size){
    MEMORY_BASIC_INFORMATION mbi={0};ULONG_PTR p=(ULONG_PTR)base+at;
    if(VirtualQuery((LPCVOID)p,&mbi,sizeof(mbi))!=sizeof(mbi)||
       mbi.AllocationBase!=base||!mbi.RegionSize||
       (ULONG_PTR)mbi.BaseAddress>p)return FALSE;
    SIZE_T offset=(SIZE_T)(p-(ULONG_PTR)mbi.BaseAddress);
    if(offset>=mbi.RegionSize)return FALSE;
    SIZE_T available=mbi.RegionSize-offset;
    DWORD length=size-at;if(available<length)length=(DWORD)available;
    if(!length)return FALSE;
    DWORD prot=mbi.Protect&0xffu;
    if(mbi.State==MEM_COMMIT&&(prot==PAGE_EXECUTE||prot==PAGE_EXECUTE_READ||
       prot==PAGE_EXECUTE_READWRITE||prot==PAGE_EXECUTE_WRITECOPY)){
      if(mbi.Type!=MEM_IMAGE||(mbi.Protect!=PAGE_EXECUTE&&mbi.Protect!=PAGE_EXECUTE_READ))return FALSE;
      DWORD next=at,end=at+length;
      for(DWORD i=0;i<count&&next<end;i++){
        if(ranges[i].end<=next)continue;
        if(ranges[i].start>next)return FALSE;
        next=ranges[i].end<end?ranges[i].end:end;
      }
      if(next!=end)return FALSE;
    }
    at+=length;
  }
  return TRUE;
}
static NX_MAPPED_RESULT nx_mapped_image_verify_internal(HMODULE module,const NX_MAPPED_IMAGE_PIN *pin,DWORD links){
  NX_DIAG(1);NX_STATUS(0);
  if(!module||!pin)return NX_MAPPED_INPUT_DENIED;
  NX_MAPPED_IMAGE_PIN p=*pin;ULONGLONG size=0,after=0;
  HANDLE mapping=NULL;const BYTE *raw=NULL;BYTE *expected=NULL;HMODULE heldModule=NULL;
  NX_MAPPED_RESULT result=NX_MAPPED_FILE_DENIED;
  MEMORY_BASIC_INFORMATION mbi={0};MODULEINFO info={0};
  IMAGE_DOS_HEADER dos={0};IMAGE_NT_HEADERS64 nt={0};
  if(!nx_mapped_file_live(&p,&size,links))goto done;
  mapping=CreateFileMappingW(p.original_file,NULL,PAGE_READONLY,0,0,NULL);
  if(!mapping||(raw=(const BYTE*)MapViewOfFile(mapping,FILE_MAP_READ,0,0,0))==NULL||
     !nx_mapped_hash(raw,(DWORD)size,p.sha256))goto done;
  NX_DIAG(2);result=NX_MAPPED_PE_DENIED;
  if(size<sizeof(dos))goto done;
  memcpy(&dos,raw,sizeof(dos));
  if(dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<(LONG)sizeof(dos)||
     !nx_mapped_span((DWORD)dos.e_lfanew,sizeof(nt),size))goto done;
  memcpy(&nt,raw+(DWORD)dos.e_lfanew,sizeof(nt));
  if(nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||
     nt.FileHeader.SizeOfOptionalHeader!=sizeof(IMAGE_OPTIONAL_HEADER64)||
     nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||
     !(nt.FileHeader.Characteristics&IMAGE_FILE_EXECUTABLE_IMAGE)||
     ((nt.FileHeader.Characteristics&IMAGE_FILE_DLL)!=0)!=(p.dll!=FALSE)||
     !nt.OptionalHeader.SizeOfImage||nt.OptionalHeader.SizeOfImage>NX_MAPPED_MAX||
     !nt.FileHeader.NumberOfSections||nt.FileHeader.NumberOfSections>96)goto done;
  DWORD table=(DWORD)dos.e_lfanew+(DWORD)sizeof(nt);
  if(!nx_mapped_span(table,(DWORD)nt.FileHeader.NumberOfSections*sizeof(IMAGE_SECTION_HEADER),size))goto done;
  NX_DIAG(3);result=NX_MAPPED_MODULE_DENIED;
  if(VirtualQuery(module,&mbi,sizeof(mbi))!=sizeof(mbi)||
     mbi.AllocationBase!=module||mbi.Type!=MEM_IMAGE||mbi.State!=MEM_COMMIT||
     !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,(LPCWSTR)module,&heldModule)||
     heldModule!=module||
     !K32GetModuleInformation(GetCurrentProcess(),module,&info,sizeof(info))||
     info.lpBaseOfDll!=module||info.SizeOfImage!=nt.OptionalHeader.SizeOfImage)goto done;
  NX_DIAG(4);result=NX_MAPPED_ABI_DENIED;
  HMODULE ntdll=GetModuleHandleW(L"ntdll.dll");
  FARPROC address=ntdll?GetProcAddress(ntdll,"NtAreMappedFilesTheSame"):NULL;
  NX_ARE_SAME same=NULL;
  if(!address||sizeof(address)!=sizeof(same))goto done;
  memcpy(&same,&address,sizeof(same));
  NX_DIAG(5);result=NX_MAPPED_BACKING_DENIED;
  LONG sameStatus=same(module,(PVOID)raw);NX_STATUS(sameStatus);
  if(sameStatus!=0)goto done;
  NX_DIAG(6);result=NX_MAPPED_CODE_DENIED;
  DWORD executable=0,previous=0;NX_MAPPED_RANGE ranges[96]={0};
  IMAGE_SECTION_HEADER sections[96]={0};
  SYSTEM_INFO system={0};GetSystemInfo(&system);DWORD page=system.dwPageSize;
  if(!page||(page&(page-1))||nt.OptionalHeader.SectionAlignment<page||
     info.SizeOfImage%page||nt.OptionalHeader.SizeOfHeaders>size||
     !nx_mapped_round(nt.OptionalHeader.SizeOfHeaders,page,&previous))goto done;
  for(DWORD i=0;i<nt.FileHeader.NumberOfSections;i++){
    IMAGE_SECTION_HEADER s={0};DWORD span=0;
    memcpy(&s,raw+table+i*sizeof(s),sizeof(s));
    DWORD logical=s.Misc.VirtualSize>s.SizeOfRawData?s.Misc.VirtualSize:s.SizeOfRawData;
    if(!nx_mapped_round(logical,page,&span)||s.VirtualAddress%page||
       s.VirtualAddress<previous||!nx_mapped_span(s.VirtualAddress,span,info.SizeOfImage)||
       (s.SizeOfRawData&&(!s.PointerToRawData||
         !nx_mapped_span(s.PointerToRawData,s.SizeOfRawData,size))))goto done;
    if(s.SizeOfRawData){
      if(s.PointerToRawData<nt.OptionalHeader.SizeOfHeaders)goto done;
      for(DWORD k=0;k<i;k++){
        const IMAGE_SECTION_HEADER *other=&sections[k];
        if(other->SizeOfRawData&&
           (ULONGLONG)s.PointerToRawData+ s.SizeOfRawData>other->PointerToRawData&&
           (ULONGLONG)other->PointerToRawData+other->SizeOfRawData>s.PointerToRawData)goto done;
      }
    }
    previous=s.VirtualAddress+span;sections[i]=s;
    if(!(s.Characteristics&IMAGE_SCN_MEM_EXECUTE))continue;
    ranges[executable].start=s.VirtualAddress;ranges[executable++].end=previous;
  }
  NX_DIAG(7);expected=HeapAlloc(GetProcessHeap(),0,(SIZE_T)size);
  if(!expected)goto done;
  memcpy(expected,raw,(SIZE_T)size);
  NX_DIAG(8);
  if(!nx_mapped_replay_relocations(raw,expected,(DWORD)size,&nt,sections,(ULONGLONG)(ULONG_PTR)module))goto done;
  for(DWORD i=0;i<nt.FileHeader.NumberOfSections;i++){
    const IMAGE_SECTION_HEADER *s=&sections[i];DWORD span=0;
    if(!(s->Characteristics&IMAGE_SCN_MEM_EXECUTE))continue;
    DWORD logical=s->Misc.VirtualSize>s->SizeOfRawData?s->Misc.VirtualSize:s->SizeOfRawData;
    if(!nx_mapped_round(logical,page,&span)||
       !nx_mapped_exec_bytes((const BYTE*)module,info.SizeOfImage,expected,(DWORD)size,s,span))goto done;
  }
  NX_DIAG(13);
  if(!executable||!nx_mapped_exec_inventory((const BYTE*)module,info.SizeOfImage,ranges,executable))goto done;
  NX_DIAG(14);result=NX_MAPPED_BACKING_DENIED;
  sameStatus=same(module,(PVOID)raw);NX_STATUS(sameStatus);
  if(sameStatus!=0)goto done;
  NX_DIAG(15);result=NX_MAPPED_FILE_DENIED;
  if(!nx_mapped_file_live(&p,&after,links)||after!=size||
     !nx_mapped_hash(raw,(DWORD)size,p.sha256))goto done;
  NX_DIAG(0);result=NX_MAPPED_MATCH;
done:
  if(expected)HeapFree(GetProcessHeap(),0,expected);
  if(heldModule)FreeLibrary(heldModule);
  if(raw)UnmapViewOfFile(raw);
  if(mapping)CloseHandle(mapping);
  return result;
}

/* Product ABI remains single-link, with no caller-supplied exemption. */
NX_MAPPED_RESULT nx_mapped_image_verify(HMODULE module,const NX_MAPPED_IMAGE_PIN *pin){
  return nx_mapped_image_verify_internal(module,pin,1);
}
#ifdef NX_OS_ENROLLMENT_LAB
#include "windows-os-image-enrollment.inc"
#endif

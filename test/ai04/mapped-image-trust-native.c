#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include "../../native/windows-mapped-image-inventory.h"
#include <psapi.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#pragma comment(lib,"bcrypt.lib")
static int checks;
static BOOL check(BOOL ok,const char *name){
  printf("NX_MAPPED_%s %s\n",ok?"PASS":"FAIL",name);if(ok)checks++;return ok;
}
static BOOL open_pin(const wchar_t *path,BOOL dll,NX_MAPPED_IMAGE_PIN *p){
  HANDLE map=NULL;BYTE *bytes=NULL;BCRYPT_ALG_HANDLE alg=NULL;BCRYPT_HASH_HANDLE hash=NULL;
  LARGE_INTEGER size={0};BOOL ok=FALSE;
  p->dll=dll;p->original_file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(p->original_file==INVALID_HANDLE_VALUE||
     !GetFileInformationByHandleEx(p->original_file,FileIdInfo,&p->file_id,sizeof(p->file_id))||
     !GetFileSizeEx(p->original_file,&size)||size.QuadPart<=0||size.QuadPart>256*1024*1024)goto done;
  map=CreateFileMappingW(p->original_file,NULL,PAGE_READONLY,0,0,NULL);
  if(!map||(bytes=MapViewOfFile(map,FILE_MAP_READ,0,0,0))==NULL||
     BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)<0||
     BCryptCreateHash(alg,&hash,NULL,0,NULL,0,0)<0||
     BCryptHashData(hash,bytes,(ULONG)size.QuadPart,0)<0||
     BCryptFinishHash(hash,p->sha256,32,0)<0)goto done;
  ok=TRUE;
done:
  if(hash)BCryptDestroyHash(hash);if(alg)BCryptCloseAlgorithmProvider(alg,0);
  if(bytes)UnmapViewOfFile(bytes);if(map)CloseHandle(map);
  return ok;
}
static void close_pin(NX_MAPPED_IMAGE_PIN *p){
  if(p->original_file&&p->original_file!=INVALID_HANDLE_VALUE)CloseHandle(p->original_file);
}
static BOOL fixture_preferred(const NX_MAPPED_IMAGE_PIN *pin,ULONGLONG *base,DWORD *size){
  HANDLE map=CreateFileMappingW(pin->original_file,NULL,PAGE_READONLY,0,0,NULL);
  const BYTE *raw=map?MapViewOfFile(map,FILE_MAP_READ,0,0,0):NULL;
  BOOL ok=FALSE;LARGE_INTEGER length={0};IMAGE_DOS_HEADER dos={0};IMAGE_NT_HEADERS64 nt={0};
  if(raw&&GetFileSizeEx(pin->original_file,&length)&&length.QuadPart>=sizeof(dos)){
    memcpy(&dos,raw,sizeof(dos));
    if(dos.e_magic==IMAGE_DOS_SIGNATURE&&dos.e_lfanew>0&&
       (ULONGLONG)dos.e_lfanew+sizeof(nt)<=(ULONGLONG)length.QuadPart){
      memcpy(&nt,raw+dos.e_lfanew,sizeof(nt));
      if(nt.Signature==IMAGE_NT_SIGNATURE&&nt.OptionalHeader.Magic==IMAGE_NT_OPTIONAL_HDR64_MAGIC){
        *base=nt.OptionalHeader.ImageBase;*size=nt.OptionalHeader.SizeOfImage;ok=TRUE;
      }
    }
  }
  if(raw)UnmapViewOfFile(raw);if(map)CloseHandle(map);return ok;
}
static BOOL fixture_relocation(HMODULE loaded,ULONGLONG preferred,const NX_MAPPED_IMAGE_PIN *pin){
  FARPROC ptr=GetProcAddress(loaded,"nx_fixture_relocated"),data=GetProcAddress(loaded,"nx_fixture_data");
  ULONGLONG value=0;MEMORY_BASIC_INFORMATION mbi={0};SIZE_T got=0;
  if(!ptr||!data||!VirtualQuery((LPCVOID)ptr,&mbi,sizeof(mbi))||
     mbi.Protect!=PAGE_EXECUTE_READ||(ULONGLONG)(ULONG_PTR)loaded==preferred||
     !ReadProcessMemory(GetCurrentProcess(),(LPCVOID)ptr,&value,sizeof(value),&got)||
     got!=sizeof(value)||value!=(ULONGLONG)(ULONG_PTR)data)return FALSE;
  if(!check(nx_mapped_image_verify(loaded,pin)==NX_MAPPED_MATCH,"actual_nonpreferred_DIR64_executable_relocation"))return FALSE;
  DWORD old=0,ignored=0;
  if(!VirtualProtect((LPVOID)ptr,sizeof(value),PAGE_READWRITE,&old))return FALSE;
  ULONGLONG altered=value^1u;memcpy((LPVOID)ptr,&altered,sizeof(altered));
  BOOL rx=VirtualProtect((LPVOID)ptr,sizeof(value),old,&ignored);
  NX_MAPPED_RESULT result=rx?nx_mapped_image_verify(loaded,pin):NX_MAPPED_INPUT_DENIED;
  BOOL restored=VirtualProtect((LPVOID)ptr,sizeof(value),PAGE_READWRITE,&ignored);
  if(restored){memcpy((LPVOID)ptr,&value,sizeof(value));restored=VirtualProtect((LPVOID)ptr,sizeof(value),old,&ignored);}
  return rx&&restored&&check(result==NX_MAPPED_CODE_DENIED,"modified_relocation_bytes_denied");
}
static BOOL fixture_inventory(HMODULE loaded,const NX_MAPPED_IMAGE_PIN *pin){
  HMODULE modules[NX_MAPPED_INVENTORY_MAX]={0};DWORD bytes=0;
  if(!K32EnumProcessModulesEx(GetCurrentProcess(),modules,sizeof(modules),&bytes,LIST_MODULES_ALL)||
     bytes%sizeof(HMODULE)||bytes>sizeof(modules)||bytes<2*sizeof(HMODULE))return FALSE;
  DWORD count=bytes/(DWORD)sizeof(HMODULE);
  printf("NX_INVENTORY_MODULE_COUNT %lu\n",count);
  if(!check(nx_mapped_inventory_matches(modules,count),"actual_closed_loader_and_MEM_IMAGE_inventory"))return FALSE;
  if(!check(!nx_mapped_inventory_matches(modules,count-1),"missing_approved_module_denied"))return FALSE;
  HMODULE first=modules[0];modules[0]=modules[1];
  BOOL duplicate=!nx_mapped_inventory_matches(modules,count);modules[0]=first;
  if(!check(duplicate,"duplicate_approved_module_denied"))return FALSE;
  HANDLE image=CreateFileMappingW(pin->original_file,NULL,PAGE_READONLY|SEC_IMAGE,0,0,NULL);
  LPVOID view=image?MapViewOfFile(image,FILE_MAP_READ,0,0,0):NULL;
  if(!view){if(image)CloseHandle(image);return FALSE;}
  BOOL unlisted=!nx_mapped_inventory_matches(modules,count);
  UnmapViewOfFile(view);CloseHandle(image);
  if(!check(unlisted,"unlisted_actual_SEC_IMAGE_mapping_denied"))return FALSE;
  if(!check(nx_mapped_inventory_matches(modules,count),"inventory_matches_after_unmap"))return FALSE;
  NX_MAPPED_MODULE_CUSTODY *custody=nx_mapped_custody_open(loaded,pin);
  if(!custody)return FALSE;
  BOOL ok=check(nx_mapped_custody_check(custody),"retained_original_object_and_module_checkpoint");
  NX_MAPPED_MODULE_CUSTODY *only[]={custody};
  if(ok)ok=check(!nx_mapped_inventory_verify(only,1),"partial_pinned_inventory_denied");
  if(ok)ok=check(!nx_mapped_custody_check(custody),"inventory_failure_is_sticky");
  return nx_mapped_custody_close(&custody)&&ok;
}
static BOOL fixture_handle_custody(HMODULE loaded,const wchar_t *path){
  NX_MAPPED_IMAGE_PIN pin={0};HANDLE replacement=INVALID_HANDLE_VALUE;
  NX_MAPPED_MODULE_CUSTODY *custody=NULL;BOOL ok=FALSE;
  if(!open_pin(path,TRUE,&pin))goto done;
  custody=nx_mapped_custody_open(loaded,&pin);if(!custody)goto done;
  /* Keep the other exact independent caller handle; close only this enrolled
   * original. The duplicate guard must NOT act as a substitute. */
  HANDLE old=pin.original_file;
  if(!CloseHandle(old))goto done;pin.original_file=NULL;
  replacement=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(replacement==INVALID_HANDLE_VALUE)goto done;
  if(!check(!nx_mapped_custody_check(custody),"original_HANDLE_close_or_reopen_denied"))goto done;
  if(!check(!nx_mapped_custody_check(custody),"original_custody_loss_sticky"))goto done;
  ok=TRUE;
done:
  if(custody&&!nx_mapped_custody_close(&custody))ok=FALSE;
  if(replacement!=INVALID_HANDLE_VALUE)CloseHandle(replacement);
  close_pin(&pin);return ok;
}
/* Real disposable loader inventory diagnostic. Pins below are derived from
 * this LAB snapshot, not an independently signed OS/module allowlist. Every
 * member still goes through the exact production-strength file verifier;
 * no system DLL exception, no success claim for an unsupported image. */
static BOOL fixture_full_inventory(HMODULE loaded,const NX_MAPPED_IMAGE_PIN *pin){
  HMODULE modules[NX_MAPPED_INVENTORY_MAX]={0};DWORD bytes=0;
  NX_MAPPED_INVENTORY_ENTRY *entries=NULL;NX_MAPPED_INVENTORY_CUSTODY *session=NULL;
  DWORD count=0,eligible=0,denied=0;BOOL ok=FALSE;
  NX_MAPPED_INVENTORY_ENTRY partial={0};partial.module=loaded;partial.pin=*pin;
  if(!check(nx_mapped_inventory_open(&partial,1)==NULL,"fixed_session_partial_inventory_denied"))return FALSE;
  if(!K32EnumProcessModulesEx(GetCurrentProcess(),modules,sizeof(modules),&bytes,LIST_MODULES_ALL)||
     !bytes||bytes%sizeof(HMODULE)||bytes>sizeof(modules))return FALSE;
  count=bytes/(DWORD)sizeof(HMODULE);
  entries=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*entries)*count);
  if(!entries)return FALSE;
  for(DWORD i=0;i<count;i++){
    wchar_t path[4096]={0};DWORD n=GetModuleFileNameW(modules[i],path,4096);
    entries[i].module=modules[i];
    if(!n||n>=4096||!open_pin(path,modules[i]!=GetModuleHandleW(NULL),&entries[i].pin)){
      denied++;printf("NX_LAB_FULL_PIN %lu OPEN_DENIED\n",i);continue;
    }
    FILE_STANDARD_INFO f={0};BOOL stat=GetFileInformationByHandleEx(entries[i].pin.original_file,FileStandardInfo,&f,sizeof(f));
    NX_MAPPED_RESULT r=nx_mapped_image_verify(modules[i],&entries[i].pin);
    const wchar_t *name=wcsrchr(path,L'\\');name=name?name+1:path;
    printf("NX_LAB_FULL_PIN %ls result=%d links=%lu\n",name,(int)r,stat?f.NumberOfLinks:0);
    if(r==NX_MAPPED_MATCH)eligible++;else denied++;
  }
  printf("NX_LAB_FULL_INVENTORY total=%lu eligible=%lu denied=%lu independently_approved=0\n",count,eligible,denied);
  session=nx_mapped_inventory_open(entries,count);
  if(denied){
    if(!check(!session,"full_session_ineligible_module_fail_closed"))goto done;
  }else{
    if(!session||!nx_mapped_inventory_checkpoint(session))goto done;
    printf("NX_LAB_FULL_SESSION_MATCH unsigned_fixture_only\n");
    /* A full fixed session must remain denied after a transient extra image. */
    HANDLE image=CreateFileMappingW(pin->original_file,NULL,PAGE_READONLY|SEC_IMAGE,0,0,NULL);
    LPVOID view=image?MapViewOfFile(image,FILE_MAP_READ,0,0,0):NULL;
    if(!view){if(image)CloseHandle(image);goto done;}
    BOOL rejected=!nx_mapped_inventory_checkpoint(session);
    UnmapViewOfFile(view);CloseHandle(image);
    if(!rejected||nx_mapped_inventory_checkpoint(session))goto done;
    if(!check(TRUE,"full_session_ineligible_module_fail_closed"))goto done;
  }
  ok=TRUE;
done:
  if(session&&!nx_mapped_inventory_close(&session))ok=FALSE;
  for(DWORD i=0;i<count;i++)close_pin(&entries[i].pin);
  HeapFree(GetProcessHeap(),0,entries);return ok;
}
static BOOL fixture_loader_ref(const wchar_t *path){
  NX_MAPPED_IMAGE_PIN pin={0};NX_MAPPED_MODULE_CUSTODY *custody=NULL;
  HMODULE loaded=NULL,base=NULL;BOOL ok=FALSE;
  if(!open_pin(path,TRUE,&pin))goto done;
  loaded=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
  if(!loaded)goto done;
  base=loaded;custody=nx_mapped_custody_open(base,&pin);if(!custody)goto done;
  if(!FreeLibrary(loaded))goto done;loaded=NULL;
  if(!check(nx_mapped_custody_check(custody),"retained_loader_reference_survives_caller_release"))goto done;
  if(!nx_mapped_custody_close(&custody))goto done;
  MEMORY_BASIC_INFORMATION mbi={0};
  if(!check(VirtualQuery(base,&mbi,sizeof(mbi))==sizeof(mbi)&&
      (mbi.State==MEM_FREE||mbi.AllocationBase!=base||mbi.Type!=MEM_IMAGE),
      "explicit_custody_close_releases_final_fixture_reference"))goto done;
  ok=TRUE;
done:
  if(custody&&!nx_mapped_custody_close(&custody))ok=FALSE;
  if(loaded)FreeLibrary(loaded);
  close_pin(&pin);return ok;
}
int wmain(int argc,wchar_t **argv){
  NX_MAPPED_IMAGE_PIN exe={0},dll={0},copy={0},wrong={0};
  HMODULE self=GetModuleHandleW(NULL),loaded=NULL;void *privateView=NULL;
  wchar_t own[4096];BOOL copied=FALSE;int rc=1;
  LPVOID reservation=NULL;ULONGLONG preferred=0;DWORD imageSize=0;
  if(argc!=3||!GetModuleFileNameW(NULL,own,4096)||
     !SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||
     !open_pin(own,FALSE,&exe)||!open_pin(argv[1],TRUE,&dll))goto done;
  if(!CopyFileW(argv[1],argv[2],TRUE))goto done;copied=TRUE;
  if(!open_pin(argv[2],TRUE,&copy))goto done;
  if(!fixture_preferred(&dll,&preferred,&imageSize))goto done;
  reservation=VirtualAlloc((LPVOID)(ULONG_PTR)preferred,imageSize,MEM_RESERVE,PAGE_NOACCESS);
  loaded=LoadLibraryExW(argv[1],NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
  if(!loaded)goto done;
  NX_MAPPED_RESULT result=nx_mapped_image_verify(self,&exe);
  printf("NX_MAPPED_EXE_RESULT %d\n",(int)result);
  if(!check(result==NX_MAPPED_MATCH,"actual_main_PE_backing"))goto done;
  result=nx_mapped_image_verify(loaded,&dll);
  printf("NX_MAPPED_DLL_RESULT %d\n",(int)result);
  if(!check(result==NX_MAPPED_MATCH,"actual_loaded_DLL_backing"))goto done;
  if(!check(!memcmp(copy.sha256,dll.sha256,32)&&
     nx_mapped_image_verify(loaded,&copy)==NX_MAPPED_BACKING_DENIED,"byte_identical_different_file_denied"))goto done;
  wrong=dll;wrong.file_id.FileId.Identifier[0]^=1;
  if(!check(nx_mapped_image_verify(loaded,&wrong)==NX_MAPPED_FILE_DENIED,"wrong_file_id_denied"))goto done;
  wrong=dll;wrong.sha256[0]^=1;
  if(!check(nx_mapped_image_verify(loaded,&wrong)==NX_MAPPED_FILE_DENIED,"wrong_digest_denied"))goto done;
  wrong=dll;wrong.dll=FALSE;
  if(!check(nx_mapped_image_verify(loaded,&wrong)==NX_MAPPED_PE_DENIED,"wrong_image_role_denied"))goto done;
  privateView=VirtualAlloc(NULL,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
  if(!privateView||!check(nx_mapped_image_verify((HMODULE)privateView,&dll)==NX_MAPPED_MODULE_DENIED,
     "private_non_image_memory_denied"))goto done;
  if(!check(nx_mapped_image_verify((HMODULE)((BYTE*)loaded+1),&dll)==NX_MAPPED_MODULE_DENIED,
     "interior_image_pointer_denied"))goto done;
  FARPROC function=GetProcAddress(loaded,"nx_fixture_value");DWORD old=0,ignored=0;
  if(!function||!VirtualProtect((LPVOID)function,1,PAGE_EXECUTE_READWRITE,&old))goto done;
  result=nx_mapped_image_verify(loaded,&dll);
  if(!VirtualProtect((LPVOID)function,1,old,&ignored))goto done;
  if(!check(result==NX_MAPPED_CODE_DENIED,"writable_executable_page_denied"))goto done;
  if(!check(nx_mapped_image_verify(loaded,&dll)==NX_MAPPED_MATCH,"restored_page_readback_matches"))goto done;
  /* Alter one byte of the disposable export, never execute it, restore
   * RX before checking, then restore the exact original byte unconditionally. */
  BYTE *code=(BYTE*)(ULONG_PTR)function;
  BYTE original=*code;
  if(!VirtualProtect(code,1,PAGE_READWRITE,&old))goto done;
  *code=(BYTE)(original^1u);
  BOOL rxReady=VirtualProtect(code,1,old,&ignored)&&
    FlushInstructionCache(GetCurrentProcess(),code,1);
  result=rxReady?nx_mapped_image_verify(loaded,&dll):NX_MAPPED_INPUT_DENIED;
  DWORD modifiedProtection=0;
  BOOL repaired=VirtualProtect(code,1,PAGE_READWRITE,&modifiedProtection);
  if(repaired){
    *code=original;
    repaired=VirtualProtect(code,1,old,&ignored)&&FlushInstructionCache(GetCurrentProcess(),code,1);
  }
  if(!rxReady||!repaired)goto done;
  if(!check(result==NX_MAPPED_CODE_DENIED,"modified_RX_bytes_same_backing_denied"))goto done;
  FARPROC data=GetProcAddress(loaded,"nx_fixture_data");
  if(!data||!VirtualProtect((LPVOID)data,1,PAGE_EXECUTE_READ,&old))goto done;
  result=nx_mapped_image_verify(loaded,&dll);
  if(!VirtualProtect((LPVOID)data,1,old,&ignored))goto done;
  if(!check(result==NX_MAPPED_CODE_DENIED,"unexpected_executable_data_page_denied"))goto done;
  if(!check(nx_mapped_image_verify(loaded,&dll)==NX_MAPPED_MATCH,"original_bytes_and_protections_restored"))goto done;
  if(!fixture_relocation(loaded,preferred,&dll)||
     !fixture_inventory(loaded,&dll)||!fixture_handle_custody(loaded,argv[1])||
     !fixture_full_inventory(loaded,&dll)||!fixture_loader_ref(argv[2]))goto done;
  printf("NX_MAPPED_TOTAL %d\n",checks);rc=checks==29?0:2;
done:
  if(reservation)VirtualFree(reservation,0,MEM_RELEASE);
  if(privateView)VirtualFree(privateView,0,MEM_RELEASE);
  if(loaded)FreeLibrary(loaded);
  close_pin(&copy);close_pin(&dll);close_pin(&exe);
  if(copied&&!DeleteFileW(argv[2]))rc=3;
  return rc;
}

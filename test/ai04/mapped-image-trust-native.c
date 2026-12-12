#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include "../../native/windows-mapped-image-trust.h"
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
int wmain(int argc,wchar_t **argv){
  NX_MAPPED_IMAGE_PIN exe={0},dll={0},copy={0},wrong={0};
  HMODULE self=GetModuleHandleW(NULL),loaded=NULL;void *privateView=NULL;
  wchar_t own[4096];BOOL copied=FALSE;int rc=1;
  if(argc!=3||!GetModuleFileNameW(NULL,own,4096)||
     !SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||
     !open_pin(own,FALSE,&exe)||!open_pin(argv[1],TRUE,&dll))goto done;
  if(!CopyFileW(argv[1],argv[2],TRUE))goto done;copied=TRUE;
  if(!open_pin(argv[2],TRUE,&copy))goto done;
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
  printf("NX_MAPPED_TOTAL %d\n",checks);rc=checks==13?0:2;
done:
  if(privateView)VirtualFree(privateView,0,MEM_RELEASE);
  if(loaded)FreeLibrary(loaded);
  close_pin(&copy);close_pin(&dll);close_pin(&exe);
  if(copied&&!DeleteFileW(argv[2]))rc=3;
  return rc;
}

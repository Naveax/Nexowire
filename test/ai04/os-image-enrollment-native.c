/* Disposable LAB signer. No production enrollment, trust-store changes,
 * system file writes, signing of product binaries or protected effects. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include "../../native/windows-os-image-enrollment.h"
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#pragma comment(lib,"bcrypt.lib")
static int checks;
static BOOL check(BOOL yes,const char *name){
  printf("NX_OS_%s %s\n",yes?"PASS":"FAIL",name);if(yes)checks++;return yes;
}
static BOOL hash_bytes(const void *data,DWORD n,BYTE hash[32]){
  BCRYPT_ALG_HANDLE a=NULL;BCRYPT_HASH_HANDLE h=NULL;BOOL ok=FALSE;
  if(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,NULL,0)>=0&&
     BCryptCreateHash(a,&h,NULL,0,NULL,0,0)>=0&&BCryptHashData(h,(PUCHAR)data,n,0)>=0&&
     BCryptFinishHash(h,hash,32,0)>=0)ok=TRUE;
  if(h)BCryptDestroyHash(h);if(a)BCryptCloseAlgorithmProvider(a,0);return ok;
}
static BOOL pin_file(const WCHAR *path,NX_MAPPED_IMAGE_PIN *p){
  HANDLE mapping=NULL;const BYTE *raw=NULL;LARGE_INTEGER length={0};BOOL ok=FALSE;
  p->dll=TRUE;p->original_file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  if(p->original_file==INVALID_HANDLE_VALUE||
     !GetFileInformationByHandleEx(p->original_file,FileIdInfo,&p->file_id,sizeof(p->file_id))||
     !GetFileSizeEx(p->original_file,&length)||length.QuadPart<=0||length.QuadPart>256*1024*1024)goto done;
  mapping=CreateFileMappingW(p->original_file,NULL,PAGE_READONLY,0,0,NULL);
  raw=mapping?MapViewOfFile(mapping,FILE_MAP_READ,0,0,0):NULL;
  if(raw)ok=hash_bytes(raw,(DWORD)length.QuadPart,p->sha256);
done:
  if(raw)UnmapViewOfFile(raw);if(mapping)CloseHandle(mapping);return ok;
}
static void unpin(NX_MAPPED_IMAGE_PIN *p){
  if(p->original_file&&p->original_file!=INVALID_HANDLE_VALUE)CloseHandle(p->original_file);
}
static BOOL sign_record(BCRYPT_KEY_HANDLE key,NX_OS_IMAGE_ENROLLMENT *e){
  BYTE hash[32];DWORD bytes=0;
  return hash_bytes(&e->record,sizeof(e->record),hash)&&
    BCryptSignHash(key,NULL,hash,32,e->signature,sizeof(e->signature),&bytes,0)>=0&&bytes==sizeof(e->signature);
}
static BOOL keypair(BCRYPT_ALG_HANDLE alg,BCRYPT_KEY_HANDLE *key,NX_OS_IMAGE_TRUST *trust){
  DWORD bytes=0;trust->generation=7;
  return BCryptGenerateKeyPair(alg,key,256,0)>=0&&BCryptFinalizeKeyPair(*key,0)>=0&&
    BCryptExportKey(*key,NULL,BCRYPT_ECCPUBLIC_BLOB,trust->independent_key,sizeof(trust->independent_key),&bytes,0)>=0&&
    bytes==sizeof(trust->independent_key);
}
static BOOL signature_tests(BCRYPT_KEY_HANDLE key,const NX_OS_IMAGE_TRUST *trust,const NX_OS_IMAGE_TRUST *foreign,
    NX_OS_IMAGE_ENROLLMENT *e){
  memset(e,0,sizeof(*e));memcpy(e->record.domain,"NX-OS-IMAGE-V1",14);
  e->record.version=1;e->record.generation=trust->generation;e->record.build=20348;e->record.ubr=1;
  if(!sign_record(key,e)||!check(nx_os_enrollment_signature(e,trust),"exact_independent_fixture_signature"))return FALSE;
  NX_OS_IMAGE_ENROLLMENT bad=*e;
  bad.record.sha256[0]^=1;if(!check(!nx_os_enrollment_signature(&bad,trust),"signed_digest_mutation_denied"))return FALSE;
  bad=*e;bad.record.file_id[0]^=1;if(!check(!nx_os_enrollment_signature(&bad,trust),"signed_fileid_mutation_denied"))return FALSE;
  bad=*e;bad.record.system_path[0]=L'X';if(!check(!nx_os_enrollment_signature(&bad,trust),"signed_alias_mutation_denied"))return FALSE;
  bad=*e;bad.record.security_sha256[0]^=1;if(!check(!nx_os_enrollment_signature(&bad,trust),"signed_acl_mutation_denied"))return FALSE;
  bad=*e;bad.record.publisher_sha256[0]^=1;if(!check(!nx_os_enrollment_signature(&bad,trust),"signed_publisher_mutation_denied"))return FALSE;
  bad=*e;bad.record.build++;if(!check(!nx_os_enrollment_signature(&bad,trust),"signed_os_build_mutation_denied"))return FALSE;
  bad=*e;bad.record.ubr++;if(!check(!nx_os_enrollment_signature(&bad,trust),"signed_ubr_mutation_denied"))return FALSE;
  bad=*e;bad.signature[0]^=1;if(!check(!nx_os_enrollment_signature(&bad,trust),"corrupt_signature_denied"))return FALSE;
  if(!check(!nx_os_enrollment_signature(e,foreign),"foreign_enrollment_key_denied"))return FALSE;
  NX_OS_IMAGE_TRUST generation=*trust;generation.generation++;
  return check(!nx_os_enrollment_signature(e,&generation),"stale_policy_generation_denied");
}
static BOOL fixture_hardlink(const WCHAR *path,const WCHAR *alias,BCRYPT_KEY_HANDLE key,
    const NX_OS_IMAGE_TRUST *trust,const NX_OS_IMAGE_ENROLLMENT *e){
  NX_MAPPED_IMAGE_PIN p={0};BOOL ok=FALSE,created=FALSE;HMODULE module=NULL;
  if(!CreateHardLinkW(alias,path,NULL))goto done;created=TRUE;
  if(!pin_file(path,&p))goto done;
  module=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
  if(!module)goto done;
  if(!check(nx_mapped_image_verify(module,&p)==NX_MAPPED_FILE_DENIED,"product_hardlink_remains_denied"))goto done;
  NX_OS_IMAGE_RECORD record={0};
  if(!check(nx_os_image_observe(&p,trust->generation,&record)==NX_OS_ALIAS_DENIED,"non_system_hardlink_alias_denied"))goto done;
  NX_OS_IMAGE_ENROLLMENT signed_bad=*e;signed_bad.record.volume=p.file_id.VolumeSerialNumber;
  memcpy(signed_bad.record.file_id,p.file_id.FileId.Identifier,16);memcpy(signed_bad.record.sha256,p.sha256,32);
  if(!sign_record(key,&signed_bad))goto done;
  if(!check(nx_os_mapped_image_verify(module,&p,&signed_bad,trust)==NX_OS_ALIAS_DENIED,"valid_fixture_signature_cannot_exempt_product"))goto done;
  ok=TRUE;
done:
  if(module)FreeLibrary(module);unpin(&p);if(created&&!DeleteFileW(alias))ok=FALSE;return ok;
}
static const WCHAR *dlls[]={L"ntdll.dll",L"kernel32.dll",L"kernelbase.dll",L"apphelp.dll",L"bcrypt.dll",L"bcryptprimitives.dll",
  L"advapi32.dll",L"msvcrt.dll",L"sechost.dll",L"rpcrt4.dll",L"ntmarta.dll",L"ucrtbase.dll"};
int wmain(int argc,WCHAR **argv){
  BCRYPT_ALG_HANDLE alg=NULL;BCRYPT_KEY_HANDLE key=NULL,foreign_key=NULL;
  NX_OS_IMAGE_TRUST trust={0},foreign={0};NX_OS_IMAGE_ENROLLMENT signed_record={0};int rc=1;
  if(argc!=3||!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||
     BCryptOpenAlgorithmProvider(&alg,BCRYPT_ECDSA_P256_ALGORITHM,NULL,0)<0||
     !keypair(alg,&key,&trust)||!keypair(alg,&foreign_key,&foreign)||
     !signature_tests(key,&trust,&foreign,&signed_record)||
     !fixture_hardlink(argv[1],argv[2],key,&trust,&signed_record))goto done;
  DWORD observed=0,matched=0,blocked=0,strict=0,aliases=0;
  WCHAR system[NX_OS_PATH]={0};UINT n=GetSystemDirectoryW(system,ARRAYSIZE(system));
  if(!n||n>=ARRAYSIZE(system))goto done;
  for(DWORD i=0;i<ARRAYSIZE(dlls);i++){
    WCHAR path[NX_OS_PATH]={0};NX_MAPPED_IMAGE_PIN pin={0};NX_OS_IMAGE_ENROLLMENT e={0};
    HMODULE module=NULL;NX_OS_RESULT collect=NX_OS_INPUT_DENIED,verify=NX_OS_INPUT_DENIED;
    FILE_STANDARD_INFO standard={0};DWORD phase=0xffffffffu;LONG nativeStatus=0;
    if(swprintf_s(path,ARRAYSIZE(path),L"%s\\%s",system,dlls[i])<0||!pin_file(path,&pin))goto item;
    module=LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if(!module||!GetFileInformationByHandleEx(pin.original_file,FileStandardInfo,&standard,sizeof(standard)))goto item;
    observed++;
    if(nx_mapped_image_verify(module,&pin)==NX_MAPPED_FILE_DENIED)strict++;
    collect=nx_os_image_observe(&pin,trust.generation,&e.record);
    if(e.record.servicing_path[0])aliases++;
    if(collect==NX_OS_MATCH){
      if(!sign_record(key,&e)){FreeLibrary(module);unpin(&pin);goto done;}
      verify=nx_os_mapped_image_verify(module,&pin,&e,&trust);
      phase=nx_os_last_mapped_diagnostic(&nativeStatus);
      NX_OS_IMAGE_ENROLLMENT mutated=e;mutated.record.ubr++;
      if(!sign_record(key,&mutated)||nx_os_mapped_image_verify(module,&pin,&mutated,&trust)==NX_OS_MATCH){
        FreeLibrary(module);unpin(&pin);goto done;
      }
      if(verify==NX_OS_MATCH)matched++;else blocked++;
    }else blocked++;
item:
    printf("NX_OS_DLL %ls links=%lu collect=%d verify=%d mapped_phase=%lu native_status=0x%08lx alias=%ls\n",dlls[i],standard.NumberOfLinks,(int)collect,(int)verify,phase,(ULONG)nativeStatus,e.record.servicing_path);
    if(module)FreeLibrary(module);unpin(&pin);
  }
  printf("NX_OS_COUNTS observed=%lu strict_denied=%lu alias_observed=%lu matched=%lu blocked=%lu independent_production_enrollment=0\n",
    observed,strict,aliases,matched,blocked);
  if(!check(observed==ARRAYSIZE(dlls),"actual_12_system_DLLs_examined")||
     !check(matched+blocked==observed,"every_system_DLL_has_explicit_result"))goto done;
  printf("NX_OS_TOTAL %d\n",checks);rc=checks==16?0:2;
done:
  if(foreign_key)BCryptDestroyKey(foreign_key);if(key)BCryptDestroyKey(key);
  if(alg)BCryptCloseAlgorithmProvider(alg,0);return rc;
}

/* Private implementation included ONLY by windows-mapped-image-trust.c.
 * The only multi-link call to the static mapped verifier is after signed
 * OS-specific correspondence, with all alias/ancestor handles retained. */
#include "windows-os-image-enrollment.h"
#include <aclapi.h>
#include <sddl.h>
#pragma warning(push)
#pragma warning(disable:4201) /* Windows SDK mssip.h anonymous union only */
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <wincrypt.h>
#pragma warning(pop)
#include <wchar.h>
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"wintrust.lib")
#pragma comment(lib,"crypt32.lib")
#define NX_OS_HOLD_MAX 12
typedef struct NX_OS_HELD {HANDLE handles[NX_OS_HOLD_MAX];DWORD count;} NX_OS_HELD;
static const BYTE nx_os_domain[16]={'N','X','-','O','S','-','I','M','A','G','E','-','V','1',0,0};
static BOOL nx_os_sha(const void *p,DWORD n,BYTE out[32]){
  BCRYPT_ALG_HANDLE a=NULL;BCRYPT_HASH_HANDLE h=NULL;BOOL ok=FALSE;
  if(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,NULL,0)>=0&&
     BCryptCreateHash(a,&h,NULL,0,NULL,0,0)>=0&&
     BCryptHashData(h,(PUCHAR)p,n,0)>=0&&BCryptFinishHash(h,out,32,0)>=0)ok=TRUE;
  if(h)BCryptDestroyHash(h);if(a)BCryptCloseAlgorithmProvider(a,0);return ok;
}
static BOOL nx_os_equal_path(const WCHAR *a,const WCHAR *b){
  return CompareStringOrdinal(a,-1,b,-1,TRUE)==CSTR_EQUAL;
}
static BOOL nx_os_prefix(const WCHAR *path,const WCHAR *prefix){
  size_t n=wcslen(prefix);return wcslen(path)>n&&path[n]==L'\\'&&
    CompareStringOrdinal(path,(int)n,prefix,(int)n,TRUE)==CSTR_EQUAL;
}
static BOOL nx_os_name(const WCHAR *p){
  if(!*p||!wcscmp(p,L".")||!wcscmp(p,L".."))return FALSE;
  for(;*p;p++)if(*p<32||wcschr(L"\\/:*?\"<>|",*p))return FALSE;
  return TRUE;
}
static BOOL nx_os_final(HANDLE h,WCHAR out[NX_OS_PATH]){
  WCHAR path[NX_OS_PATH+4]={0};DWORD n=GetFinalPathNameByHandleW(h,path,ARRAYSIZE(path),FILE_NAME_OPENED|VOLUME_NAME_DOS);
  if(n<7||n>=ARRAYSIZE(path)||wcsncmp(path,L"\\\\?\\",4)||path[5]!=L':'||path[6]!=L'\\')return FALSE;
  return wcscpy_s(out,NX_OS_PATH,path+4)==0;
}
static BOOL nx_os_id(HANDLE h,const FILE_ID_INFO *id){
  FILE_ID_INFO actual={0};
  return GetFileInformationByHandleEx(h,FileIdInfo,&actual,sizeof(actual))&&
    actual.VolumeSerialNumber==id->VolumeSerialNumber&&!memcmp(actual.FileId.Identifier,id->FileId.Identifier,16);
}
static BOOL nx_os_allowed_sid(PSID sid){
  if(!sid||!IsValidSid(sid))return FALSE;
  if(IsWellKnownSid(sid,WinLocalSystemSid)||IsWellKnownSid(sid,WinBuiltinAdministratorsSid))return TRUE;
  PSID installer=NULL;BOOL ok=FALSE;
  if(ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&installer)){
    ok=EqualSid(sid,installer);LocalFree(installer);
  }
  return ok;
}
/* Conservative ACL: owner and effective allow-write principals must be
 * servicing/system/admin. Inherit-only ACEs are checked on actual children.
 * Unsupported allow ACE types fail closed. No implicit generic write. */
static BOOL nx_os_acl(HANDLE h,BYTE aggregate[32]){
  PSID owner=NULL;PACL dacl=NULL;PSECURITY_DESCRIPTOR sd=NULL;
  DWORD result=GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
      &owner,NULL,&dacl,NULL,&sd);BOOL ok=FALSE;
  if(result!=ERROR_SUCCESS||!sd||!dacl||!nx_os_allowed_sid(owner)||!IsValidAcl(dacl))goto done;
  DWORD danger=GENERIC_ALL|GENERIC_WRITE|WRITE_DAC|WRITE_OWNER|DELETE|FILE_WRITE_DATA|
    FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD;
  for(DWORD i=0;i<dacl->AceCount;i++){
    ACE_HEADER *ace=NULL;if(!GetAce(dacl,i,(LPVOID*)&ace)||!ace)goto done;
    if(ace->AceFlags&INHERIT_ONLY_ACE)continue;
    if(ace->AceType==ACCESS_DENIED_ACE_TYPE)continue;
    if(ace->AceType!=ACCESS_ALLOWED_ACE_TYPE||ace->AceSize<sizeof(ACCESS_ALLOWED_ACE))goto done;
    ACCESS_ALLOWED_ACE *allow=(ACCESS_ALLOWED_ACE*)ace;
    if((allow->Mask&danger)&&!nx_os_allowed_sid(&allow->SidStart))goto done;
  }
  BYTE data[32+32+24]={0},digest[32];FILE_ID_INFO id={0};
  if(!GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id))||
     !nx_os_sha(sd,GetSecurityDescriptorLength(sd),digest))goto done;
  memcpy(data,aggregate,32);memcpy(data+32,digest,32);
  memcpy(data+64,&id.VolumeSerialNumber,8);memcpy(data+72,id.FileId.Identifier,16);
  ok=nx_os_sha(data,sizeof(data),aggregate);
done:
  if(sd)LocalFree(sd);return ok;
}
static void nx_os_release(NX_OS_HELD *held){
  for(DWORD i=held->count;i>0;i--)CloseHandle(held->handles[i-1]);held->count=0;
}
static BOOL nx_os_hold(NX_OS_HELD *held,const WCHAR *path,BOOL directory,
    const FILE_ID_INFO *id,BYTE security[32]){
  if(held->count>=NX_OS_HOLD_MAX)return FALSE;
  HANDLE h=CreateFileW(path,FILE_READ_ATTRIBUTES|READ_CONTROL|(directory?0:GENERIC_READ),
    directory?(FILE_SHARE_READ|FILE_SHARE_WRITE):FILE_SHARE_READ,NULL,OPEN_EXISTING,
    FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0),NULL);
  if(h==INVALID_HANDLE_VALUE)return FALSE;
  held->handles[held->count++]=h;
  WCHAR actual[NX_OS_PATH]={0};FILE_ATTRIBUTE_TAG_INFO tag={0};FILE_STANDARD_INFO standard={0};
  return nx_os_final(h,actual)&&nx_os_equal_path(actual,path)&&
    GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))&&
    !(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&
    GetFileInformationByHandleEx(h,FileStandardInfo,&standard,sizeof(standard))&&
    !standard.DeletePending&&(standard.Directory!=FALSE)==(directory!=FALSE)&&
    (directory||standard.NumberOfLinks==2)&&(!id||nx_os_id(h,id))&&nx_os_acl(h,security);
}
static BOOL nx_os_version(DWORD *build,DWORD *ubr){
  typedef LONG (WINAPI *NX_RTL_VERSION)(OSVERSIONINFOW*);
  HMODULE ntdll=GetModuleHandleW(L"ntdll.dll");FARPROC address=ntdll?GetProcAddress(ntdll,"RtlGetVersion"):NULL;
  NX_RTL_VERSION get=NULL;OSVERSIONINFOW v={0};v.dwOSVersionInfoSize=sizeof(v);
  DWORD size=sizeof(*ubr);
  if(!address||sizeof(address)!=sizeof(get))return FALSE;memcpy(&get,&address,sizeof(get));
  if(get(&v)!=0||v.dwMajorVersion!=10||v.dwMinorVersion!=0||v.dwBuildNumber<19045||
     RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",L"UBR",
       RRF_RT_REG_DWORD|RRF_SUBKEY_WOW6464KEY,NULL,ubr,&size)!=ERROR_SUCCESS||size!=sizeof(*ubr))return FALSE;
  *build=v.dwBuildNumber;return TRUE;
}
/* Actual hardlink enumeration is name-based evidence only; independently
 * held canonical handles + exact FileId and original mapped backing are
 * mandatory. No enumeration result alone can grant approval. */
static BOOL nx_os_aliases(const WCHAR *system,const WCHAR *windows,const WCHAR *original,
    WCHAR servicing[NX_OS_PATH]){
  WCHAR winsxs[NX_OS_PATH]={0},systemdir[NX_OS_PATH]={0},name[NX_OS_PATH]={0};
  if(swprintf_s(winsxs,ARRAYSIZE(winsxs),L"%s\\WinSxS",windows)<0||
     swprintf_s(systemdir,ARRAYSIZE(systemdir),L"%s\\System32",windows)<0||
     !nx_os_prefix(system,systemdir))return FALSE;
  const WCHAR *leaf=system+wcslen(systemdir)+1;
  size_t len=wcslen(leaf);
  if(!nx_os_name(leaf)||len<5||!nx_os_equal_path(leaf+len-4,L".dll"))return FALSE;
  DWORD count=ARRAYSIZE(name);HANDLE search=FindFirstFileNameW(original,0,&count,name);
  if(search==INVALID_HANDLE_VALUE)return FALSE;
  DWORD seen=0;BOOL ok=FALSE;
  for(;;){
    WCHAR full[NX_OS_PATH]={0};if(name[0]!=L'\\'||swprintf_s(full,ARRAYSIZE(full),L"%c:%s",windows[0],name)<0)goto done;
    if(nx_os_equal_path(full,system)){if(seen&1)goto done;seen|=1;}
    else if(nx_os_prefix(full,winsxs)){
      const WCHAR *component=full+wcslen(winsxs)+1,*slash=wcschr(component,L'\\');
      WCHAR part[NX_OS_PATH]={0};
      if((seen&2)||!slash||slash==component||wcsncpy_s(part,ARRAYSIZE(part),component,(size_t)(slash-component))||
         !nx_os_name(part)||_wcsnicmp(part,L"amd64_",6)||!nx_os_equal_path(slash+1,leaf)||
         wcscpy_s(servicing,NX_OS_PATH,full))goto done;
      seen|=2;
    }else goto done;
    count=ARRAYSIZE(name);
    if(!FindNextFileNameW(search,&count,name)){ok=GetLastError()==ERROR_HANDLE_EOF&&seen==3;break;}
  }
done:
  FindClose(search);return ok;
}
/* Require actual verified Microsoft chain and exact signer certificate
 * digest. Cache-only revocation failure is denial, not a weaker fallback. */
static BOOL nx_os_wintrust(WINTRUST_DATA *data,BYTE publisher[32]){
  GUID action=WINTRUST_ACTION_GENERIC_VERIFY_V2;BOOL ok=FALSE;
  data->cbStruct=sizeof(*data);data->dwUIChoice=WTD_UI_NONE;
  data->fdwRevocationChecks=WTD_REVOKE_WHOLECHAIN;
  data->dwProvFlags=WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|WTD_CACHE_ONLY_URL_RETRIEVAL;
  data->dwStateAction=WTD_STATEACTION_VERIFY;
  if(WinVerifyTrust(NULL,&action,data)==ERROR_SUCCESS){
    CRYPT_PROVIDER_DATA *provider=WTHelperProvDataFromStateData(data->hWVTStateData);
    CRYPT_PROVIDER_SGNR *signer=provider?WTHelperGetProvSignerFromChain(provider,0,FALSE,0):NULL;
    CERT_CHAIN_POLICY_PARA para={0};CERT_CHAIN_POLICY_STATUS status={0};
    para.cbSize=sizeof(para);status.cbSize=sizeof(status);
    if(signer&&signer->pChainContext&&signer->csCertChain&&signer->pasCertChain[0].pCert&&
       CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT,signer->pChainContext,&para,&status)&&
       status.dwError==0){
      PCCERT_CONTEXT cert=signer->pasCertChain[0].pCert;
      ok=nx_os_sha(cert->pbCertEncoded,cert->cbCertEncoded,publisher);
    }
  }
  data->dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust(NULL,&action,data);return ok;
}
static BOOL nx_os_publisher(HANDLE file,const WCHAR *path,BYTE publisher[32]){
  WINTRUST_FILE_INFO info={0};WINTRUST_DATA data={0};
  info.cbStruct=sizeof(info);info.pcwszFilePath=path;info.hFile=file;
  data.dwUnionChoice=WTD_CHOICE_FILE;data.pFile=&info;
  if(nx_os_wintrust(&data,publisher))return TRUE;
  HCATADMIN admin=NULL;HCATINFO cat=NULL;BYTE hash[64]={0};DWORD bytes=sizeof(hash);BOOL ok=FALSE;
  if(!CryptCATAdminAcquireContext2(&admin,NULL,BCRYPT_SHA256_ALGORITHM,NULL,0)||
     !CryptCATAdminCalcHashFromFileHandle2(admin,file,&bytes,hash,0)||bytes!=32)goto done;
  cat=CryptCATAdminEnumCatalogFromHash(admin,hash,bytes,0,NULL);
  if(cat){
    CATALOG_INFO ci={0};ci.cbStruct=sizeof(ci);WCHAR tag[65]={0};
    for(DWORD i=0;i<bytes;i++)swprintf_s(tag+i*2,3,L"%02X",(unsigned)hash[i]);
    if(CryptCATCatalogInfoFromContext(cat,&ci,0)){
      WINTRUST_CATALOG_INFO member={0};WINTRUST_DATA cd={0};
      member.cbStruct=sizeof(member);member.pcwszCatalogFilePath=ci.wszCatalogFile;
      member.pcwszMemberTag=tag;member.pcwszMemberFilePath=path;member.hMemberFile=file;
      member.pbCalculatedFileHash=hash;member.cbCalculatedFileHash=bytes;member.hCatAdmin=admin;
      cd.dwUnionChoice=WTD_CHOICE_CATALOG;cd.pCatalog=&member;
      ok=nx_os_wintrust(&cd,publisher);
    }
  }
done:
  if(cat)CryptCATAdminReleaseCatalogContext(admin,cat,0);
  if(admin)CryptCATAdminReleaseContext(admin,0);return ok;
}
static NX_OS_RESULT nx_os_collect(const NX_MAPPED_IMAGE_PIN *pin,DWORD generation,
    NX_OS_IMAGE_RECORD *r,NX_OS_HELD *held){
  WCHAR windows[NX_OS_PATH]={0},systemdir[NX_OS_PATH]={0},original[NX_OS_PATH]={0};
  WCHAR component[NX_OS_PATH]={0},winsxs[NX_OS_PATH]={0};ULONGLONG size=0;
  if(!pin||!r||!held||!generation||!pin->dll)return NX_OS_INPUT_DENIED;
  memset(r,0,sizeof(*r));memcpy(r->domain,nx_os_domain,sizeof(r->domain));r->version=1;r->generation=generation;
  if(!nx_os_version(&r->build,&r->ubr))return NX_OS_BUILD_DENIED;
  if(!nx_mapped_file_live(pin,&size,2)||!nx_os_final(pin->original_file,original))return NX_OS_FILE_DENIED;
  UINT wn=GetWindowsDirectoryW(windows,ARRAYSIZE(windows)),sn=GetSystemDirectoryW(systemdir,ARRAYSIZE(systemdir));
  if(!wn||wn>=ARRAYSIZE(windows)||!sn||sn>=ARRAYSIZE(systemdir)||windows[1]!=L':'||
     !nx_os_prefix(original,systemdir)||wcscpy_s(r->system_path,NX_OS_PATH,original)||
     !nx_os_aliases(r->system_path,windows,original,r->servicing_path)||
     swprintf_s(winsxs,ARRAYSIZE(winsxs),L"%s\\WinSxS",windows)<0||
     wcscpy_s(component,NX_OS_PATH,r->servicing_path))return NX_OS_ALIAS_DENIED;
  WCHAR *slash=wcsrchr(component,L'\\');if(!slash)return NX_OS_ALIAS_DENIED;*slash=0;
  /* Both paths and all Windows-side ancestors retained for this check.
   * The system volume root remains an external platform trust boundary. */
  if(!nx_os_hold(held,windows,TRUE,NULL,r->security_sha256)||
     !nx_os_hold(held,systemdir,TRUE,NULL,r->security_sha256)||
     !nx_os_hold(held,winsxs,TRUE,NULL,r->security_sha256)||
     !nx_os_hold(held,component,TRUE,NULL,r->security_sha256)||
     !nx_os_hold(held,r->system_path,FALSE,&pin->file_id,r->security_sha256)||
     !nx_os_hold(held,r->servicing_path,FALSE,&pin->file_id,r->security_sha256)||
     !nx_os_acl(pin->original_file,r->security_sha256))return NX_OS_ACL_DENIED;
  HANDLE map=CreateFileMappingW(pin->original_file,NULL,PAGE_READONLY,0,0,NULL);
  const BYTE *raw=map?MapViewOfFile(map,FILE_MAP_READ,0,0,0):NULL;
  BOOL hash=raw&&nx_os_sha(raw,(DWORD)size,r->sha256)&&!memcmp(r->sha256,pin->sha256,32);
  if(raw)UnmapViewOfFile(raw);if(map)CloseHandle(map);
  if(!hash)return NX_OS_FILE_DENIED;
  r->volume=pin->file_id.VolumeSerialNumber;memcpy(r->file_id,pin->file_id.FileId.Identifier,16);
  if(!nx_os_publisher(pin->original_file,original,r->publisher_sha256))return NX_OS_PUBLISHER_DENIED;
  WCHAR second[NX_OS_PATH]={0};ULONGLONG after=0;
  if(!nx_os_aliases(r->system_path,windows,original,second)||!nx_os_equal_path(second,r->servicing_path)||
     !nx_mapped_file_live(pin,&after,2)||after!=size)return NX_OS_ALIAS_DENIED;
  return NX_OS_MATCH;
}
NX_OS_RESULT nx_os_image_observe(const NX_MAPPED_IMAGE_PIN *pin,DWORD generation,NX_OS_IMAGE_RECORD *record){
  NX_OS_HELD held={0};NX_OS_RESULT result=nx_os_collect(pin,generation,record,&held);
  nx_os_release(&held);return result;
}
BOOL nx_os_enrollment_signature(const NX_OS_IMAGE_ENROLLMENT *e,const NX_OS_IMAGE_TRUST *t){
  if(!e||!t||!t->generation||e->record.generation!=t->generation||
     e->record.version!=1||memcmp(e->record.domain,nx_os_domain,16))return FALSE;
  BCRYPT_ECCKEY_BLOB header={0};memcpy(&header,t->independent_key,sizeof(header));
  if(header.dwMagic!=BCRYPT_ECDSA_PUBLIC_P256_MAGIC||header.cbKey!=32)return FALSE;
  BCRYPT_ALG_HANDLE a=NULL;BCRYPT_KEY_HANDLE k=NULL;BYTE hash[32];BOOL ok=FALSE;
  if(nx_os_sha(&e->record,sizeof(e->record),hash)&&
     BCryptOpenAlgorithmProvider(&a,BCRYPT_ECDSA_P256_ALGORITHM,NULL,0)>=0&&
     BCryptImportKeyPair(a,NULL,BCRYPT_ECCPUBLIC_BLOB,&k,(PUCHAR)t->independent_key,NX_OS_KEY_BYTES,0)>=0&&
     BCryptVerifySignature(k,NULL,hash,32,(PUCHAR)e->signature,NX_OS_SIGNATURE_BYTES,0)>=0)ok=TRUE;
  if(k)BCryptDestroyKey(k);if(a)BCryptCloseAlgorithmProvider(a,0);return ok;
}
DWORD nx_os_last_mapped_diagnostic(LONG *status){
  if(status)*status=nx_mapped_status;
  return nx_mapped_diag;
}
static BOOL nx_os_same_object(HANDLE a,HANDLE b){
  typedef BOOL (WINAPI *NX_COMPARE)(HANDLE,HANDLE);
  HMODULE kernel=GetModuleHandleW(L"kernelbase.dll");
  FARPROC address=kernel?GetProcAddress(kernel,"CompareObjectHandles"):NULL;
  NX_COMPARE compare=NULL;
  if(!address||sizeof(address)!=sizeof(compare))return FALSE;
  memcpy(&compare,&address,sizeof(compare));return compare(a,b);
}
NX_OS_RESULT nx_os_mapped_image_verify(HMODULE module,const NX_MAPPED_IMAGE_PIN *pin,
    const NX_OS_IMAGE_ENROLLMENT *enrollment,const NX_OS_IMAGE_TRUST *trust){
  NX_DIAG(0xffffffffu);NX_STATUS(0);
  if(!module||!pin||!enrollment||!trust)return NX_OS_INPUT_DENIED;
  NX_OS_IMAGE_ENROLLMENT e=*enrollment;NX_OS_IMAGE_TRUST t=*trust;NX_MAPPED_IMAGE_PIN p=*pin;
  if(!nx_os_enrollment_signature(&e,&t))return NX_OS_SIGNATURE_DENIED;
  NX_OS_IMAGE_RECORD current={0},after={0};NX_OS_HELD held={0},recheck={0};
  HANDLE guard=NULL;NX_OS_RESULT result=NX_OS_FILE_DENIED;
  if(!DuplicateHandle(GetCurrentProcess(),p.original_file,GetCurrentProcess(),&guard,0,FALSE,DUPLICATE_SAME_ACCESS))goto done;
  result=nx_os_collect(&p,t.generation,&current,&held);
  if(result!=NX_OS_MATCH)goto done;
  if(memcmp(&current,&e.record,sizeof(current))){result=NX_OS_SIGNATURE_DENIED;goto done;}
  if(nx_mapped_image_verify_internal(module,&p,2)!=NX_MAPPED_MATCH){result=NX_OS_MAPPED_DENIED;goto done;}
  result=nx_os_collect(&p,t.generation,&after,&recheck);
  if(result==NX_OS_MATCH&&(!nx_os_same_object(p.original_file,guard)||memcmp(&after,&e.record,sizeof(after))))result=NX_OS_FILE_DENIED;
done:
  nx_os_release(&recheck);nx_os_release(&held);if(guard)CloseHandle(guard);return result;
}

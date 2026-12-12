/* Native Nexowire installer ingress. Review only until the canonical
 * independently authenticated mutation provider is available. No shell,
 * child process, task registration, UAC bypass, state writes or rollback.
 * Inputs are independently approved review pins, NOT operating authority.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000000
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdio.h>
#include <wchar.h>
#include <string.h>
#pragma comment(lib,"wintrust.lib")
#pragma comment(lib,"crypt32.lib")
#pragma comment(lib,"bcrypt.lib")
#pragma warning(push)
#pragma warning(disable:4505) /* private supervisor entrypoints not exposed by CLI */
#include "windows-scheduled-v6-custody.c"
#include "windows-scheduled-v6-writer-fence.h"
#include "windows-ordinary-writer-fence-session.h"
#include "windows-ordinary-writer-r5-boundary.h"
#include "windows-ordinary-writer-r6-history.h"
#include "windows-ordinary-writer-r6-archive.h"
#include "windows-installer-lifecycle-custody.h"
#include "windows-installer-stage-retirement.h"
#include "windows-protected-supervisor.h"
#include "windows-installer-supervisor-binding.h"
#pragma comment(lib,"advapi32.lib")
#pragma warning(pop)
#define LIMIT (256LL*1024*1024)
#define PATH_CAP 4096
typedef struct { HANDLE file; BY_HANDLE_FILE_INFORMATION id; const wchar_t *path; ULONGLONG max_bytes; } held_file;
typedef struct { const wchar_t *sha,*der,*thumb,*subject; } publisher_pin;
static volatile LONG cancelled=0;
static ULONGLONG deadline=0;
static BOOL WINAPI on_ctrl(DWORD event) {
    if(event==CTRL_C_EVENT||event==CTRL_BREAK_EVENT){InterlockedExchange(&cancelled,1);return TRUE;}
    return FALSE;
}
static int active(void){return InterlockedCompareExchange(&cancelled,0,0)==0 && GetTickCount64()<deadline;}
static int hex_pin(const wchar_t *s,size_t n){
    size_t i;if(!s||wcslen(s)!=n)return 0;
    for(i=0;i<n;i++)if(!((s[i]>=L'0'&&s[i]<=L'9')||(s[i]>=L'a'&&s[i]<=L'f')))return 0;
    return 1;
}
static int equal_hex(const BYTE *bytes,DWORD size,const wchar_t *pin){
    static const wchar_t h[]=L"0123456789abcdef";DWORD i;
    if(!hex_pin(pin,(size_t)size*2))return 0;
    for(i=0;i<size;i++)if(pin[2*i]!=h[bytes[i]>>4]||pin[2*i+1]!=h[bytes[i]&15])return 0;
    return 1;
}
static int valid_pin(publisher_pin p){
    size_t i,n;if(!hex_pin(p.sha,64)||!hex_pin(p.der,64)||!hex_pin(p.thumb,40)||!p.subject)return 0;
    n=wcslen(p.subject);if(n<3||n>512)return 0;
    for(i=0;i<n;i++)if(p.subject[i]<32)return 0;
    return 1;
}
/* Refuse aliases, alternate streams, network/removable roots and reparse
 * ancestors. Read-only review, not a protected loader/ACL attestation. */
static int plain_path(const wchar_t *p){
    wchar_t full[PATH_CAP],cursor[PATH_CAP],root[4];DWORD n,attr;size_t i,len;
    if(!p)return 0;len=wcslen(p);
    if(len<5||len>=PATH_CAP-5||!((p[0]>=L'A'&&p[0]<=L'Z')||(p[0]>=L'a'&&p[0]<=L'z'))||p[1]!=L':'||p[2]!=L'\\')return 0;
    for(i=3;i<len;i++)if(p[i]<32||p[i]==L':'||p[i]==L'/'||p[i]==L'*'||p[i]==L'?'||p[i]==L'"')return 0;
    n=GetFullPathNameW(p,PATH_CAP,full,NULL);
    if(!n||n>=PATH_CAP||_wcsicmp(full,p)!=0)return 0;
    root[0]=p[0];root[1]=L':';root[2]=L'\\';root[3]=0;
    if(GetDriveTypeW(root)!=DRIVE_FIXED)return 0;
    if(wcscpy_s(cursor,PATH_CAP,p)!=0)return 0;
    for(i=3;i<=len;i++)if(i==len||p[i]==L'\\'){
        wchar_t old=cursor[i];cursor[i]=0;
        attr=GetFileAttributesW(cursor);cursor[i]=old;
        if(attr==INVALID_FILE_ATTRIBUTES||(attr&FILE_ATTRIBUTE_REPARSE_POINT))return 0;
        if(i<len&&!(attr&FILE_ATTRIBUTE_DIRECTORY))return 0;
    }
    return 1;
}
static int same_id(const BY_HANDLE_FILE_INFORMATION *a,const BY_HANDLE_FILE_INFORMATION *b){
    return a->dwVolumeSerialNumber==b->dwVolumeSerialNumber&&a->nFileIndexHigh==b->nFileIndexHigh&&a->nFileIndexLow==b->nFileIndexLow;
}
static int stable(const held_file *f){
    BY_HANDLE_FILE_INFORMATION b;wchar_t actual[PATH_CAP];DWORD n;
    if(!GetFileInformationByHandle(f->file,&b)||!same_id(&f->id,&b)||b.nNumberOfLinks!=1||
       (b.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||
       b.nFileSizeHigh!=f->id.nFileSizeHigh||b.nFileSizeLow!=f->id.nFileSizeLow||
       CompareFileTime(&b.ftLastWriteTime,&f->id.ftLastWriteTime)!=0)return 0;
    n=GetFinalPathNameByHandleW(f->file,actual,PATH_CAP,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    return n>4&&n<PATH_CAP&&wcsncmp(actual,L"\\\\?\\",4)==0&&_wcsicmp(actual+4,f->path)==0&&plain_path(f->path);
}
static int open_held(held_file *f,const wchar_t *p,ULONGLONG max_bytes){
    LARGE_INTEGER size;f->file=INVALID_HANDLE_VALUE;f->path=p;f->max_bytes=max_bytes;
    if(!active()||!plain_path(p))return 0;
    f->file=CreateFileW(p,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,NULL);
    if(f->file==INVALID_HANDLE_VALUE)return 0;
    return GetFileType(f->file)==FILE_TYPE_DISK&&GetFileInformationByHandle(f->file,&f->id)&&
        GetFileSizeEx(f->file,&size)&&size.QuadPart>0&&(ULONGLONG)size.QuadPart<=max_bytes&&stable(f);
}
static int hash_matches(const held_file *f,const wchar_t *pin){
    BCRYPT_ALG_HANDLE alg=NULL;BCRYPT_HASH_HANDLE hash=NULL;BYTE *object=NULL;
    BYTE buffer[65536],digest[32];DWORD object_size=0,got=0,n=0;LARGE_INTEGER zero;ULONGLONG total=0;int ok=0;
    zero.QuadPart=0;
    if(!active()||!hex_pin(pin,64)||!stable(f)||!SetFilePointerEx(f->file,zero,NULL,FILE_BEGIN))goto done;
    if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,NULL,0)<0||
       BCryptGetProperty(alg,BCRYPT_OBJECT_LENGTH,(PUCHAR)&object_size,sizeof(object_size),&got,0)<0||
       got!=sizeof(object_size)||!object_size||object_size>1048576)goto done;
    object=(BYTE*)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,object_size);
    if(!object||BCryptCreateHash(alg,&hash,object,object_size,NULL,0,0)<0)goto done;
    do{
        if(!active()||!ReadFile(f->file,buffer,(DWORD)sizeof(buffer),&n,NULL))goto done;
        total+=n;if(total>f->max_bytes||BCryptHashData(hash,buffer,n,0)<0)goto done;
    }while(n);
    if(total!=((ULONGLONG)f->id.nFileSizeHigh<<32|f->id.nFileSizeLow)||
       BCryptFinishHash(hash,digest,sizeof(digest),0)<0)goto done;
    ok=active()&&equal_hex(digest,sizeof(digest),pin)&&stable(f);
done:
    if(hash)BCryptDestroyHash(hash);
    if(object)HeapFree(GetProcessHeap(),0,object);
    if(alg)BCryptCloseAlgorithmProvider(alg,0);
    return ok;
}
static int read_at(HANDLE f,LONGLONG offset,void *p,DWORD size){
    LARGE_INTEGER at;DWORD got=0;at.QuadPart=offset;
    return SetFilePointerEx(f,at,NULL,FILE_BEGIN)&&ReadFile(f,p,size,&got,NULL)&&got==size;
}
/* Authenticode must be embedded in an AMD64 PE, not a catalog-only signature. */
static int embedded_pe(const held_file *f){
    IMAGE_DOS_HEADER dos;IMAGE_NT_HEADERS64 nt;ULONGLONG size,offset,bytes;
    size=((ULONGLONG)f->id.nFileSizeHigh<<32)|f->id.nFileSizeLow;
    if(!read_at(f->file,0,&dos,sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||
       dos.e_lfanew<(LONG)sizeof(dos)||(ULONGLONG)dos.e_lfanew+sizeof(nt)>size||
       !read_at(f->file,dos.e_lfanew,&nt,sizeof(nt))||nt.Signature!=IMAGE_NT_SIGNATURE||
       nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||nt.FileHeader.SizeOfOptionalHeader<sizeof(nt.OptionalHeader)||
       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_SECURITY)return 0;
    offset=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress;
    bytes=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size;
    return offset>0&&bytes>=8&&offset%8==0&&offset+bytes<=size;
}
static int rfc3161(const CRYPT_PROVIDER_SGNR *s,const CRYPT_PROVIDER_SGNR *counter){
    DWORD i,found=0;const CRYPT_ATTRIBUTES *attrs;const CRYPT_DATA_BLOB *token=NULL;
    PCRYPT_TIMESTAMP_CONTEXT ctx=NULL;PCCERT_CONTEXT tsa=NULL;int ok=0;
    if(!s||!s->psSigner||s->csCounterSigners!=1||!s->pasCounterSigners||
       !counter||counter->dwError||!counter->csCertChain||!counter->pasCertChain||!counter->pasCertChain[0].pCert)return 0;
    attrs=&s->psSigner->UnauthAttrs;
    for(i=0;i<attrs->cAttr;i++)if(attrs->rgAttr[i].pszObjId&&
       strcmp(attrs->rgAttr[i].pszObjId,"1.3.6.1.4.1.311.3.3.1")==0){
        if(attrs->rgAttr[i].cValue!=1||!attrs->rgAttr[i].rgValue)return 0;
        token=&attrs->rgAttr[i].rgValue[0];found++;
    }
    if(found!=1||!token||!s->psSigner->EncryptedHash.cbData)return 0;
    if(CryptVerifyTimeStampSignature(token->pbData,token->cbData,
       s->psSigner->EncryptedHash.pbData,s->psSigner->EncryptedHash.cbData,NULL,&ctx,&tsa,NULL)&&
       ctx&&ctx->pTimeStamp&&ctx->pTimeStamp->HashAlgorithm.pszObjId&&
       strcmp(ctx->pTimeStamp->HashAlgorithm.pszObjId,szOID_NIST_sha256)==0&&
       tsa&&tsa->cbCertEncoded==counter->pasCertChain[0].pCert->cbCertEncoded&&
       memcmp(tsa->pbCertEncoded,counter->pasCertChain[0].pCert->pbCertEncoded,tsa->cbCertEncoded)==0)ok=1;
    if(tsa)CertFreeCertificateContext(tsa);
    if(ctx)CryptMemFree(ctx);
    return ok;
}
static int trusted_signature(const held_file *f,publisher_pin p){
    WINTRUST_FILE_INFO file={0};WINTRUST_DATA data={0};WINTRUST_SIGNATURE_SETTINGS settings={0};
    GUID action=WINTRUST_ACTION_GENERIC_VERIFY_V2;LONG result;int ok=0;
    CRYPT_PROVIDER_DATA *provider;CRYPT_PROVIDER_SGNR *signer,*timestamp;CRYPT_PROVIDER_CERT *cert;
    BYTE digest[32],thumb[20];DWORD n;wchar_t subject[513];
    if(!active()||!embedded_pe(f)||!stable(f))return 0;
    file.cbStruct=sizeof(file);file.pcwszFilePath=f->path;file.hFile=f->file;
    settings.cbStruct=sizeof(settings);settings.dwFlags=WSS_GET_SECONDARY_SIG_COUNT;
    data.cbStruct=sizeof(data);data.dwUIChoice=WTD_UI_NONE;data.fdwRevocationChecks=WTD_REVOKE_WHOLECHAIN;
    data.dwUnionChoice=WTD_CHOICE_FILE;data.pFile=&file;data.dwStateAction=WTD_STATEACTION_VERIFY;
    data.dwProvFlags=WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|WTD_DISABLE_MD2_MD4;
    data.pSignatureSettings=&settings;
    result=WinVerifyTrust(NULL,&action,&data);
    if(result!=ERROR_SUCCESS||settings.cSecondarySigs!=0||!active())goto done;
    provider=WTHelperProvDataFromStateData(data.hWVTStateData);
    if(!provider||provider->csSigners!=1)goto done;
    signer=WTHelperGetProvSignerFromChain(provider,0,FALSE,0);
    if(!signer||signer->dwError!=0||!signer->psSigner||!signer->psSigner->HashAlgorithm.pszObjId||
       strcmp(signer->psSigner->HashAlgorithm.pszObjId,szOID_NIST_sha256)!=0)goto done;
    timestamp=WTHelperGetProvSignerFromChain(provider,0,TRUE,0);
    if(!rfc3161(signer,timestamp))goto done;
    cert=WTHelperGetProvCertFromChain(signer,0);
    if(!cert||!cert->pCert)goto done;
    n=sizeof(digest);
    if(!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM,0,NULL,cert->pCert->pbCertEncoded,cert->pCert->cbCertEncoded,digest,&n)||
       n!=sizeof(digest)||!equal_hex(digest,n,p.der))goto done;
    n=sizeof(thumb);
    if(!CryptHashCertificate2(BCRYPT_SHA1_ALGORITHM,0,NULL,cert->pCert->pbCertEncoded,cert->pCert->cbCertEncoded,thumb,&n)||
       n!=sizeof(thumb)||!equal_hex(thumb,n,p.thumb))goto done;
    n=CertNameToStrW(X509_ASN_ENCODING,&cert->pCert->pCertInfo->Subject,
       CERT_X500_NAME_STR|CERT_NAME_STR_REVERSE_FLAG,subject,(DWORD)(sizeof(subject)/sizeof(subject[0])));
    if(!n||n>512||wcscmp(subject,p.subject)!=0)goto done;
    ok=1;
done:
    data.dwStateAction=WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL,&action,&data);
    return ok&&active()&&stable(f)&&hash_matches(f,p.sha);
}
static int deny(const char *code,int status){fputs(code,stderr);fputc('\n',stderr);return status;}
/* Five-image post-signing readback only. The protected caller independently
 * pins the signed inventory, host path, build correspondence and signer
 * policy. This is not a new release-set or a manifest parser. */
static int review_signed_images(int argc,wchar_t **argv){
    NX_HELD_FILE originals[5]={0};held_file f[5]={0};
    publisher_pin pins[5];wchar_t self[PATH_CAP];DWORD n;int rc=4;
    const wchar_t *names[4]={L"windows-native-installer.exe",
      L"windows-protected-supervisor-worker.exe",L"nx_recovery_clock.node",L"windows-job-owner.exe"};
    if(argc!=27)return deny("NATIVE_INSTALLER_SIGNING_INPUT_INVALID",2);
    n=GetModuleFileNameW(NULL,self,PATH_CAP);
    if(!n||n>=PATH_CAP||_wcsicmp(self,argv[2]))return deny("NATIVE_INSTALLER_SIGNING_SELF_DENIED",2);
    deadline=GetTickCount64()+60000;
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||!SetConsoleCtrlHandler(on_ctrl,TRUE))
        return deny("NATIVE_INSTALLER_PLATFORM_UNVERIFIED",2);
    for(int i=0;i<5;i++){
        const wchar_t *p=argv[2+i*5],*name=wcsrchr(p,L'\\');BYTE digest[32];
        pins[i]=(publisher_pin){argv[3+i*5],argv[4+i*5],argv[5+i*5],argv[6+i*5]};
        if(!name||!valid_pin(pins[i])||(i<4&&wcscmp(name+1,names[i])))goto done;
        if(i==4&&wcscmp(name+1,L"windows-protected-supervisor-host.exe"))goto done;
        for(int j=0;j<32;j++){
            wchar_t a=pins[i].sha[j*2],b=pins[i].sha[j*2+1];
            digest[j]=(BYTE)(((a<=L'9'?a-L'0':a-L'a'+10)<<4)|(b<=L'9'?b-L'0':b-L'a'+10));
        }
        if(!active()||!nx_v6_hold_file(p,digest,&originals[i]))goto done;
        f[i].file=originals[i].file;f[i].path=p;f[i].max_bytes=LIMIT;
        if(!GetFileInformationByHandle(f[i].file,&f[i].id)||!hash_matches(&f[i],pins[i].sha))goto done;
        for(int j=0;j<i;j++)if(same_id(&f[i].id,&f[j].id)||!wcscmp(pins[i].sha,pins[j].sha))goto done;
    }
    for(int i=0;i<5;i++)if(!trusted_signature(&f[i],pins[i]))goto done;
    for(int i=0;i<5;i++)if(!active()||!nx_v6_recheck_file(&originals[i])||!hash_matches(&f[i],pins[i].sha))goto done;
    puts("{\"status\":\"five_signed_images_reviewed_status_only\",\"publisherAndTimestampMatched\":true,\"releaseAuthorized\":false,\"executionSafe\":false,\"productionApproved\":false}");
    rc=0;
done:
    for(int i=0;i<5;i++)nx_v6_close_file(&originals[i]);
    if(rc)return deny("NATIVE_INSTALLER_SIGNING_INTAKE_DENIED",rc);
    return rc;
}

/* --review takes explicit independent pins for self, target and rollback.
 * Signed release manifests are checked by the existing-contract review
 * bridge; these native checks do not confer an operating permission.
 */
int wmain(int argc,wchar_t **argv){
    held_file f[13];publisher_pin pins[3];wchar_t self[PATH_CAP];const wchar_t *paths[13],*digests[13];int i,rc=2,count=9;DWORD n;
    NX_HELD_FILE retained[13]={0};NX_HELD_FILE *refs[13]={0};NX_INSTALLER_RELEASE_CUSTODY custody={0};
    const ULONGLONG limits[13]={LIMIT,LIMIT,LIMIT,32768,1024,NX_MAX_FILE_BYTES,32768,1024,NX_MAX_FILE_BYTES,8388608,1024,8388608,1024};
    /* No mutation operation has a positive provider in frozen canonical.
     * Never silently substitute Setup.cmd, MSI, PowerShell or an old runtime. */
    if(argc>=2&&wcscmp(argv[1],L"--review-signed-images")==0)return review_signed_images(argc,argv);
    if(argc==2){
        if(wcscmp(argv[1],L"--install")==0||wcscmp(argv[1],L"--update")==0)
            return deny("NATIVE_INSTALLER_FORWARD_AUTHORITY_REQUIRED",20);
        if(wcscmp(argv[1],L"--resume")==0||wcscmp(argv[1],L"--rollback")==0)
            return deny("NATIVE_INSTALLER_TERMINAL_RECONCILIATION_REQUIRED",21);
        if(wcscmp(argv[1],L"--uninstall")==0)
            return deny("NATIVE_INSTALLER_COORDINATED_UNINSTALL_REQUIRED",22);
    }
    if(argc==36&&wcscmp(argv[1],L"--review-lifecycle")==0)count=13;
    else if(argc!=28||wcscmp(argv[1],L"--review")!=0)return deny("NATIVE_INSTALLER_INPUT_INVALID",2);
    deadline=GetTickCount64()+60000;
    if(!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)||!SetConsoleCtrlHandler(on_ctrl,TRUE))
        return deny("NATIVE_INSTALLER_PLATFORM_UNVERIFIED",2);
    for(i=0;i<13;i++)f[i].file=INVALID_HANDLE_VALUE;
    n=GetModuleFileNameW(NULL,self,PATH_CAP);
    if(!n||n>=PATH_CAP)return deny("NATIVE_INSTALLER_IMAGE_UNVERIFIED",2);
    paths[0]=self;paths[1]=argv[6];paths[2]=argv[11];
    pins[0]=(publisher_pin){argv[2],argv[3],argv[4],argv[5]};
    pins[1]=(publisher_pin){argv[7],argv[8],argv[9],argv[10]};
    pins[2]=(publisher_pin){argv[12],argv[13],argv[14],argv[15]};
    for(i=0;i<3;i++){if(!valid_pin(pins[i]))return deny("NATIVE_INSTALLER_POLICY_INVALID",2);digests[i]=pins[i].sha;}
    for(i=3;i<count;i++){paths[i]=argv[16+(i-3)*2];digests[i]=argv[17+(i-3)*2];if(!hex_pin(digests[i],64))return deny("NATIVE_INSTALLER_POLICY_INVALID",2);}
    if(wcscmp(pins[1].sha,pins[2].sha)==0)return deny("NATIVE_INSTALLER_ROLLBACK_IDENTICAL",2);
    /* Open both complete EXE artifacts before signature inspection; retain
     * read handles, deny write/delete sharing, and hash again at readback. */
    for(i=0;i<count;i++){
        if(count==13){
            BYTE digest[32];size_t j;
            for(j=0;j<32;j++){
                wchar_t a=digests[i][2*j],b=digests[i][2*j+1];
                digest[j]=(BYTE)(((a<=L'9'?a-L'0':a-L'a'+10)<<4)|(b<=L'9'?b-L'0':b-L'a'+10));
            }
            if(!active()||!nx_v6_hold_file(paths[i],digest,&retained[i])){
                rc=deny("NATIVE_INSTALLER_ARTIFACT_UNVERIFIED",3);goto done;
            }
            refs[i]=&retained[i];
            f[i].file=retained[i].file;f[i].path=paths[i];f[i].max_bytes=limits[i];
            if(!GetFileInformationByHandle(f[i].file,&f[i].id)||!hash_matches(&f[i],digests[i])){
                rc=deny("NATIVE_INSTALLER_ARTIFACT_UNVERIFIED",3);goto done;
            }
        }else if(!open_held(&f[i],paths[i],limits[i])||!hash_matches(&f[i],digests[i])){
            rc=deny("NATIVE_INSTALLER_ARTIFACT_UNVERIFIED",3);goto done;
        }
    }
    if(count==13&&!nx_installer_release_attach(&custody,refs)){
        rc=deny("NATIVE_INSTALLER_ARTIFACT_UNVERIFIED",3);goto done;
    }
    if(same_id(&f[1].id,&f[2].id)){rc=deny("NATIVE_INSTALLER_ROLLBACK_IDENTICAL",2);goto done;}
    for(i=0;i<3;i++)if(!trusted_signature(&f[i],pins[i])){
        rc=deny("NATIVE_INSTALLER_SIGNATURE_OR_TIMESTAMP_DENIED",4);goto done;
    }
    for(i=0;i<count;i++)if(!hash_matches(&f[i],digests[i])){
        rc=deny("NATIVE_INSTALLER_ARTIFACT_UNVERIFIED",3);goto done;
    }
    if(!active()){rc=deny("NATIVE_INSTALLER_REVIEW_CANCELLED",5);goto done;}
    if(count==13&&!nx_installer_release_live(&custody,!active())){rc=deny("NATIVE_INSTALLER_ARTIFACT_UNVERIFIED",3);goto done;}
    /* A successful inspection is still explicitly NOT an install receipt. */
    if(count==13)puts("{\"status\":\"native_lifecycle_artifacts_reviewed\",\"inventoryBytesHeld\":true,\"executionSafe\":false,\"productionApproved\":false,\"rollbackAuthorized\":false,\"activationAuthorized\":false,\"releaseAnchorAdvanced\":false}");
    else puts("{\"status\":\"native_artifacts_reviewed\",\"executionSafe\":false,\"productionApproved\":false,\"rollbackAuthorized\":false,\"activationAuthorized\":false,\"releaseAnchorAdvanced\":false}");
    rc=0;
done:
    for(i=0;i<count;i++){
        if(count==13)nx_v6_close_file(&retained[i]);
        else if(f[i].file!=INVALID_HANDLE_VALUE)CloseHandle(f[i].file);
    }
    return rc;
}

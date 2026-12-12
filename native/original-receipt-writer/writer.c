/* Private one-operation Node producer. Only an enrolled pre-start receiver
 * may load this module; no authorization is inferred from loading it.
 * CREATE_NEW and FILE_SHARE_READ (no WRITE/DELETE sharing), no path reopen.
 * The Node CRT slot and original same-object guard survive every ambiguity.
 * No GC finalizer, no automatic close, no retry or overwrite. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <node_api.h>
#include <uv.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static volatile LONG started=0;
static HANDLE original=NULL,guard=NULL;
static int fd=-1;
static DWORD owner_thread=0;
static napi_env owner_env=NULL;
static FILE_ID_INFO identity;
static BOOL uncertain=FALSE;
typedef BOOL (WINAPI *compare_fn)(HANDLE,HANDLE);
static napi_value fail(napi_env env,const char *why){napi_throw_error(env,NULL,why);return NULL;}
static BOOL same(HANDLE a,HANDLE b){
  HMODULE k=GetModuleHandleW(L"kernelbase.dll");
  compare_fn cmp=k?(compare_fn)(void*)GetProcAddress(k,"CompareObjectHandles"):NULL;
  return cmp&&a&&b&&cmp(a,b);
}
static BOOL live(napi_env env){
  DWORD flags=0;FILE_ID_INFO id={0};FILE_ATTRIBUTE_TAG_INFO tag={0};FILE_STANDARD_INFO st={0};
  return !uncertain&&owner_env==env&&owner_thread==GetCurrentThreadId()&&fd>=0&&original&&guard&&
    uv_get_osfhandle(fd)==original&&same(original,guard)&&
    GetHandleInformation(original,&flags)&&!(flags&HANDLE_FLAG_INHERIT)&&
    GetFileInformationByHandleEx(original,FileIdInfo,&id,sizeof(id))&&
    id.VolumeSerialNumber==identity.VolumeSerialNumber&&!memcmp(id.FileId.Identifier,identity.FileId.Identifier,16)&&
    GetFileInformationByHandleEx(original,FileAttributeTagInfo,&tag,sizeof(tag))&&
    !(tag.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))&&
    GetFileInformationByHandleEx(original,FileStandardInfo,&st,sizeof(st))&&
    !st.DeletePending&&st.NumberOfLinks==1;
}
static napi_value create(napi_env env,napi_callback_info info){
  size_t argc=1,len=0,got=0;napi_value arg,out,v;FILETIME ct,et,kt,ut;DWORD session=0;
  if(napi_get_cb_info(env,info,&argc,&arg,NULL,NULL)!=napi_ok||argc!=1||
    napi_get_value_string_utf16(env,arg,NULL,0,&len)!=napi_ok||!len||len>32760||
    InterlockedCompareExchange(&started,1,0)!=0)return fail(env,"NX07_WRITER_CREATE_DENIED");
  owner_env=env;owner_thread=GetCurrentThreadId();
  wchar_t *name=(wchar_t*)calloc(len+1,sizeof(wchar_t));
  if(!name)return fail(env,"NX07_WRITER_MEMORY");
  if(napi_get_value_string_utf16(env,arg,(char16_t*)name,len+1,&got)!=napi_ok||got!=len||wcslen(name)!=len){
    free(name);return fail(env,"NX07_WRITER_PATH_DENIED");
  }
  original=CreateFileW(name,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ,NULL,CREATE_NEW,
    FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  free(name);
  if(original==INVALID_HANDLE_VALUE){original=NULL;return fail(env,"NX07_WRITER_CREATE_FAILED");}
  /* Never close the original on partial setup. The enrolled producer Job
   * remains owned by the host, and independent recovery must reconcile it. */
  if(!DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
    !GetFileInformationByHandleEx(original,FileIdInfo,&identity,sizeof(identity)))
    return fail(env,"NX07_WRITER_GUARD_FAILED");
  fd=uv_open_osfhandle(original);
  if(!live(env)||!GetProcessTimes(GetCurrentProcess(),&ct,&et,&kt,&ut)||
    !ProcessIdToSessionId(GetCurrentProcessId(),&session))return fail(env,"NX07_WRITER_IDENTITY_DENIED");
  ULARGE_INTEGER born;born.LowPart=ct.dwLowDateTime;born.HighPart=ct.dwHighDateTime;
  if(napi_create_object(env,&out)!=napi_ok)return fail(env,"NX07_WRITER_RETURN_DENIED");
#define SET(name,expr) do{if((expr)!=napi_ok||napi_set_named_property(env,out,name,v)!=napi_ok)return fail(env,"NX07_WRITER_RETURN_DENIED");}while(0)
  SET("fd",napi_create_int32(env,fd,&v));
  SET("handle",napi_create_bigint_uint64(env,(uint64_t)(uintptr_t)original,&v));
  SET("pid",napi_create_uint32(env,GetCurrentProcessId(),&v));
  SET("creation100ns",napi_create_bigint_uint64(env,born.QuadPart,&v));
  SET("session",napi_create_uint32(env,session,&v));
  SET("volumeSerial",napi_create_bigint_uint64(env,identity.VolumeSerialNumber,&v));
  SET("fileId",napi_create_buffer_copy(env,16,identity.FileId.Identifier,NULL,&v));
#undef SET
  return out;
}
static napi_value assert_live(napi_env env,napi_callback_info info){
  (void)info;napi_value out;
  if(!live(env))return fail(env,"NX07_WRITER_SLOT_DRIFT");
  return napi_get_undefined(env,&out)==napi_ok?out:fail(env,"NX07_WRITER_RETURN_DENIED");
}
/* Only the trusted receiver orchestration may invoke this AFTER the
 * independently authenticated stage finish ACK. Native handle liveness
 * does not authenticate an ACK. Never call from persist or an error path. */
static napi_value close_after_finish(napi_env env,napi_callback_info info){
  (void)info;napi_value out;uv_fs_t req;
  if(!live(env))return fail(env,"NX07_WRITER_CLOSE_DENIED");
  uncertain=TRUE;int rc=uv_fs_close(NULL,&req,fd,NULL);uv_fs_req_cleanup(&req);
  if(rc<0)return fail(env,"NX07_WRITER_CLOSE_UNKNOWN");
  fd=-1;original=NULL;
  if(!CloseHandle(guard))return fail(env,"NX07_WRITER_GUARD_CLOSE_UNKNOWN");
  guard=NULL;
  return napi_get_undefined(env,&out)==napi_ok?out:fail(env,"NX07_WRITER_RETURN_DENIED");
}
static napi_value init(napi_env env,napi_value exports){
  const napi_property_descriptor props[]={
    {"create",NULL,create,NULL,NULL,NULL,napi_default,NULL},
    {"assertLive",NULL,assert_live,NULL,NULL,NULL,napi_default,NULL},
    {"closeAfterFinish",NULL,close_after_finish,NULL,NULL,NULL,napi_default,NULL}};
  if(napi_define_properties(env,exports,3,props)!=napi_ok)return fail(env,"NX07_WRITER_INIT_DENIED");
  return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)

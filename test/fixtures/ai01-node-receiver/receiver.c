/* LAB only. Use Node's own libuv CRT table, not an addon's CRT fd.
 * Host supplies a receiver-owned GENERIC_READ duplicate. No path opens. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <node_api.h>
#include <uv.h>
#include <io.h>
#include <fcntl.h>
#include <stdint.h>
static int adopted=-1;
static HANDLE original=NULL;
static napi_value fail(napi_env env,const char *why){napi_throw_error(env,NULL,why);return NULL;}
static napi_value adopt(napi_env env,napi_callback_info info){
  size_t argc=1;napi_value arg,out;uint64_t raw=0;bool lossless=false;DWORD flags=0;
  if(adopted!=-1||napi_get_cb_info(env,info,&argc,&arg,NULL,NULL)!=napi_ok||argc!=1||
     napi_get_value_bigint_uint64(env,arg,&raw,&lossless)!=napi_ok||!lossless||!raw||(uint64_t)(uintptr_t)raw!=raw)
    return fail(env,"LAB_LOCATOR_DENIED");
  HANDLE h=(HANDLE)(uintptr_t)raw;
  if(GetFileType(h)!=FILE_TYPE_DISK||!GetHandleInformation(h,&flags)||(flags&HANDLE_FLAG_INHERIT))
    return fail(env,"LAB_HANDLE_TYPE_DENIED");
  /* Probe original addon-local CRT behavior using a separate same-object
   * duplicate. Never use/close its fd through Node if tables differ. */
  HANDLE probe=NULL;
  if(!DuplicateHandle(GetCurrentProcess(),h,GetCurrentProcess(),&probe,0,FALSE,DUPLICATE_SAME_ACCESS))
    return fail(env,"LAB_CRT_PROBE_DUP_DENIED");
  int local=_open_osfhandle((intptr_t)probe,_O_RDONLY|_O_BINARY|_O_NOINHERIT);
  if(local<0){CloseHandle(probe);return fail(env,"LAB_LOCAL_CRT_ADOPT_DENIED");}
  if(_get_osfhandle(local)!=(intptr_t)probe)return fail(env,"LAB_LOCAL_CRT_ID_DENIED");
  BOOL shared=uv_get_osfhandle(local)==probe;
  if(_close(local)!=0)return fail(env,"LAB_LOCAL_CRT_CLOSE_DENIED");
  /* Actual adoption uses the CRT in the exported libuv API. */
  int fd=uv_open_osfhandle(h);
  if(fd<0)return fail(env,"LAB_NODE_CRT_ADOPT_DENIED");
  adopted=fd;original=h;
  if(uv_get_osfhandle(fd)!=h||!GetHandleInformation(h,&flags)||(flags&HANDLE_FLAG_INHERIT))
    return fail(env,"LAB_NODE_CRT_ID_DENIED");
  napi_value value,flag;
  if(napi_create_object(env,&out)!=napi_ok||napi_create_int32(env,fd,&value)!=napi_ok||
     napi_get_boolean(env,shared!=FALSE,&flag)!=napi_ok||
     napi_set_named_property(env,out,"fd",value)!=napi_ok||napi_set_named_property(env,out,"shared",flag)!=napi_ok)
    return fail(env,"LAB_NODE_CRT_RETURN_DENIED");
  return out;
}
static napi_value live(napi_env env,napi_callback_info info){
  (void)info;napi_value out;DWORD flags=0;
  if(adopted<0||uv_get_osfhandle(adopted)!=original||
     !GetHandleInformation(original,&flags)||(flags&HANDLE_FLAG_INHERIT))
    return fail(env,"LAB_NODE_CRT_SLOT_DRIFT");
  return napi_get_undefined(env,&out)==napi_ok?out:fail(env,"LAB_NODE_CRT_RETURN_DENIED");
}
static napi_value release(napi_env env,napi_callback_info info){
  (void)info;napi_value out;uv_fs_t req;
  if(adopted<0||uv_get_osfhandle(adopted)!=original)return fail(env,"LAB_NODE_CRT_CLOSE_ID_DENIED");
  int rc=uv_fs_close(NULL,&req,adopted,NULL);uv_fs_req_cleanup(&req);
  if(rc<0)return fail(env,"LAB_NODE_CRT_CLOSE_DENIED");
  adopted=-2;original=NULL;
  return napi_get_undefined(env,&out)==napi_ok?out:fail(env,"LAB_NODE_CRT_RETURN_DENIED");
}
static napi_value init(napi_env env,napi_value exports){
  napi_value a,b,c;
  if(napi_create_function(env,"adopt",NAPI_AUTO_LENGTH,adopt,NULL,&a)!=napi_ok||
     napi_create_function(env,"release",NAPI_AUTO_LENGTH,release,NULL,&b)!=napi_ok||
     napi_create_function(env,"live",NAPI_AUTO_LENGTH,live,NULL,&c)!=napi_ok||
     napi_set_named_property(env,exports,"adopt",a)!=napi_ok||
     napi_set_named_property(env,exports,"release",b)!=napi_ok||
     napi_set_named_property(env,exports,"live",c)!=napi_ok)return fail(env,"LAB_INIT_DENIED");
  return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)

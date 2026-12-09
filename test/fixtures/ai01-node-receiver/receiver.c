/* Disposable LAB-only Node receiver. Not shipped or an authority.
 * Host duplicates GENERIC_READ into this actual process. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <node_api.h>
#include <io.h>
#include <fcntl.h>
#include <stdint.h>
static int adopted=-1;
static napi_value fail(napi_env env){napi_throw_error(env,NULL,"LAB_RECEIVER_DESCRIPTOR_DENIED");return NULL;}
static napi_value adopt(napi_env env,napi_callback_info info){
  size_t argc=1;napi_value arg,out;uint64_t raw=0;bool lossless=false;DWORD flags=0;
  if(adopted!=-1||napi_get_cb_info(env,info,&argc,&arg,NULL,NULL)!=napi_ok||argc!=1||
     napi_get_value_bigint_uint64(env,arg,&raw,&lossless)!=napi_ok||!lossless||!raw||(uint64_t)(uintptr_t)raw!=raw)return fail(env);
  HANDLE h=(HANDLE)(uintptr_t)raw;
  if(GetFileType(h)!=FILE_TYPE_DISK||!GetHandleInformation(h,&flags)||(flags&HANDLE_FLAG_INHERIT))return fail(env);
  int fd=_open_osfhandle((intptr_t)h,_O_RDONLY|_O_BINARY|_O_NOINHERIT);
  if(fd<0)return fail(env);
  adopted=fd;
  if(_get_osfhandle(fd)!=(intptr_t)h||napi_create_int32(env,fd,&out)!=napi_ok)return fail(env);
  return out;
}
static napi_value release(napi_env env,napi_callback_info info){
  (void)info;napi_value out;
  if(adopted<0||_close(adopted)!=0)return fail(env);
  adopted=-2;
  return napi_get_undefined(env,&out)==napi_ok?out:fail(env);
}
static napi_value init(napi_env env,napi_value exports){
  napi_value a,b;
  if(napi_create_function(env,"adopt",NAPI_AUTO_LENGTH,adopt,NULL,&a)!=napi_ok||
     napi_create_function(env,"release",NAPI_AUTO_LENGTH,release,NULL,&b)!=napi_ok||
     napi_set_named_property(env,exports,"adopt",a)!=napi_ok||
     napi_set_named_property(env,exports,"release",b)!=napi_ok)return fail(env);
  return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)

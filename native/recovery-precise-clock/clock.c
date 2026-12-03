/* Native UTC clock only; no authority, consent, effect or key API.
 * Python 3.13 on Windows uses the same OS realtime source. */
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif
#include <windows.h>
#include <node_api.h>
static napi_value now_ms(napi_env env,napi_callback_info info) {
    FILETIME ft; ULARGE_INTEGER t; napi_value out;
    (void)info;
    GetSystemTimePreciseAsFileTime(&ft);
    t.LowPart=ft.dwLowDateTime; t.HighPart=ft.dwHighDateTime;
    if(t.QuadPart<116444736000000000ULL ||
       napi_create_double(env,(double)((t.QuadPart-116444736000000000ULL)/10000ULL),&out)!=napi_ok){
        napi_throw_error(env,NULL,"RECOVERY_PRECISE_CLOCK_UNAVAILABLE"); return NULL;
    }
    return out;
}
static napi_value init(napi_env env,napi_value exports) {
    napi_value f;
    if(napi_create_function(env,"nowMs",NAPI_AUTO_LENGTH,now_ms,NULL,&f)!=napi_ok ||
       napi_set_named_property(env,exports,"nowMs",f)!=napi_ok){
        napi_throw_error(env,NULL,"RECOVERY_PRECISE_CLOCK_INIT_FAILED"); return NULL;
    }
    return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME,init)

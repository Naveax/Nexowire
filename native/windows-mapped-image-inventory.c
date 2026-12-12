#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include "windows-mapped-image-inventory.h"
#include <psapi.h>
#include <string.h>
#include <stdint.h>
struct NX_MAPPED_MODULE_CUSTODY {
  struct NX_MAPPED_MODULE_CUSTODY *self;
  DWORD owner_thread;
  HMODULE module;
  HANDLE guard;
  NX_MAPPED_IMAGE_PIN pin;
  BOOL failed;
};
static BOOL nx_inventory_contains(const HMODULE *modules,DWORD count,HMODULE target){
  for(DWORD i=0;i<count;i++)if(modules[i]==target)return TRUE;
  return FALSE;
}
static BOOL nx_inventory_valid(const HMODULE *modules,DWORD count){
  if(!modules||!count||count>NX_MAPPED_INVENTORY_MAX)return FALSE;
  for(DWORD i=0;i<count;i++)if(!modules[i]||nx_inventory_contains(modules,i,modules[i]))return FALSE;
  return TRUE;
}
static BOOL nx_inventory_loader_matches(const HMODULE *approved,DWORD count){
  HMODULE actual[NX_MAPPED_INVENTORY_MAX];DWORD needed=0;
  if(!K32EnumProcessModulesEx(GetCurrentProcess(),actual,sizeof(actual),&needed,LIST_MODULES_ALL)||
     needed!=count*sizeof(HMODULE)||!nx_inventory_valid(actual,count))return FALSE;
  for(DWORD i=0;i<count;i++)if(!nx_inventory_contains(approved,count,actual[i]))return FALSE;
  return TRUE;
}
BOOL nx_mapped_inventory_matches(const HMODULE *approved,DWORD count){
  if(!nx_inventory_valid(approved,count)||!nx_inventory_loader_matches(approved,count))return FALSE;
  /* Enumerate actual image allocations too; a SEC_IMAGE view outside the
   * loader list must not disappear behind a successful PSAPI snapshot. */
  SYSTEM_INFO system={0};GetSystemInfo(&system);
  ULONG_PTR at=(ULONG_PTR)system.lpMinimumApplicationAddress;
  ULONG_PTR maximum=(ULONG_PTR)system.lpMaximumApplicationAddress;
  HMODULE images[NX_MAPPED_INVENTORY_MAX]={0};DWORD found=0,regions=0;
  while(at<=maximum){
    MEMORY_BASIC_INFORMATION mbi={0};
    if(++regions>65536||VirtualQuery((LPCVOID)at,&mbi,sizeof(mbi))!=sizeof(mbi)||
       !mbi.RegionSize||(ULONG_PTR)mbi.BaseAddress>at||
       mbi.RegionSize>UINTPTR_MAX-(ULONG_PTR)mbi.BaseAddress)return FALSE;
    ULONG_PTR next=(ULONG_PTR)mbi.BaseAddress+mbi.RegionSize;
    if(next<=at)return FALSE;
    if(mbi.Type==MEM_IMAGE&&mbi.State==MEM_COMMIT){
      HMODULE base=(HMODULE)mbi.AllocationBase;
      if(!nx_inventory_contains(approved,count,base))return FALSE;
      if(!nx_inventory_contains(images,found,base)){
        if(found>=count)return FALSE;
        images[found++]=base;
      }
    }
    at=next;
  }
  return found==count&&nx_inventory_loader_matches(approved,count);
}
static BOOL nx_custody_owner(const NX_MAPPED_MODULE_CUSTODY *c){
  return c&&c->self==c&&c->owner_thread==GetCurrentThreadId();
}
static BOOL nx_custody_same(HANDLE a,HANDLE b){
  /* Windows 10/Server 2016+ API. Unsupported exports deny via dynamic lookup. */
  typedef BOOL (WINAPI *NX_COMPARE)(HANDLE,HANDLE);
  HMODULE kernel=GetModuleHandleW(L"kernelbase.dll");
  FARPROC proc=kernel?GetProcAddress(kernel,"CompareObjectHandles"):NULL;NX_COMPARE compare=NULL;
  if(!proc||sizeof(proc)!=sizeof(compare))return FALSE;
  memcpy(&compare,&proc,sizeof(compare));return compare(a,b);
}
BOOL nx_mapped_custody_check(NX_MAPPED_MODULE_CUSTODY *c){
  if(!nx_custody_owner(c)||c->failed)return FALSE;
  if(!nx_custody_same(c->pin.original_file,c->guard)||
     nx_mapped_image_verify(c->module,&c->pin)!=NX_MAPPED_MATCH||
     !nx_custody_same(c->pin.original_file,c->guard)){
    c->failed=TRUE;return FALSE;
  }
  return TRUE;
}
NX_MAPPED_MODULE_CUSTODY *nx_mapped_custody_open(HMODULE module,const NX_MAPPED_IMAGE_PIN *pin){
  if(!module||!pin)return NULL;
  NX_MAPPED_MODULE_CUSTODY *c=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*c));
  if(!c)return NULL;
  c->self=c;c->owner_thread=GetCurrentThreadId();c->pin=*pin;
  if(!DuplicateHandle(GetCurrentProcess(),pin->original_file,GetCurrentProcess(),
       &c->guard,0,FALSE,DUPLICATE_SAME_ACCESS)||
     !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,(LPCWSTR)module,&c->module)||
     c->module!=module||!nx_mapped_custody_check(c)){
    nx_mapped_custody_close(&c);return NULL;
  }
  return c;
}
BOOL nx_mapped_custody_close(NX_MAPPED_MODULE_CUSTODY **slot){
  if(!slot||!nx_custody_owner(*slot))return FALSE;
  NX_MAPPED_MODULE_CUSTODY *c=*slot;BOOL ok=TRUE;
  if(c->module&&!FreeLibrary(c->module))ok=FALSE;
  if(c->guard&&!CloseHandle(c->guard))ok=FALSE;
  SecureZeroMemory(c,sizeof(*c));HeapFree(GetProcessHeap(),0,c);*slot=NULL;return ok;
}
BOOL nx_mapped_inventory_verify(NX_MAPPED_MODULE_CUSTODY *const *approved,DWORD count){
  if(!approved||!count||count>NX_MAPPED_INVENTORY_MAX)return FALSE;
  HMODULE modules[NX_MAPPED_INVENTORY_MAX];
  for(DWORD i=0;i<count;i++){
    if(!nx_custody_owner(approved[i])||approved[i]->failed)return FALSE;
    modules[i]=approved[i]->module;
  }
  BOOL ok=nx_mapped_inventory_matches(modules,count);
  for(DWORD i=0;ok&&i<count;i++)ok=nx_mapped_custody_check(approved[i]);
  if(ok)ok=nx_mapped_inventory_matches(modules,count);
  if(!ok)for(DWORD i=0;i<count;i++)approved[i]->failed=TRUE;
  return ok;
}

/* Fixed approved set for one enclosing operation. Failure cannot be erased
 * by swapping the caller's array or rebuilding a subset in this session. */
struct NX_MAPPED_INVENTORY_CUSTODY {
  struct NX_MAPPED_INVENTORY_CUSTODY *self;
  DWORD owner_thread,count;
  BOOL failed;
  NX_MAPPED_MODULE_CUSTODY *modules[NX_MAPPED_INVENTORY_MAX];
};
static BOOL nx_inventory_session_owner(const NX_MAPPED_INVENTORY_CUSTODY *c){
  return c&&c->self==c&&c->owner_thread==GetCurrentThreadId();
}
BOOL nx_mapped_inventory_checkpoint(NX_MAPPED_INVENTORY_CUSTODY *c){
  if(!nx_inventory_session_owner(c)||c->failed)return FALSE;
  if(!nx_mapped_inventory_verify(c->modules,c->count)){c->failed=TRUE;return FALSE;}
  return TRUE;
}
BOOL nx_mapped_inventory_close(NX_MAPPED_INVENTORY_CUSTODY **slot){
  if(!slot||!nx_inventory_session_owner(*slot))return FALSE;
  NX_MAPPED_INVENTORY_CUSTODY *c=*slot;BOOL ok=TRUE;
  for(DWORD i=0;i<c->count;i++)
    if(c->modules[i]&&!nx_mapped_custody_close(&c->modules[i]))ok=FALSE;
  SecureZeroMemory(c,sizeof(*c));HeapFree(GetProcessHeap(),0,c);*slot=NULL;return ok;
}
NX_MAPPED_INVENTORY_CUSTODY *nx_mapped_inventory_open(const NX_MAPPED_INVENTORY_ENTRY *approved,DWORD count){
  if(!approved||!count||count>NX_MAPPED_INVENTORY_MAX)return NULL;
  HMODULE modules[NX_MAPPED_INVENTORY_MAX];
  for(DWORD i=0;i<count;i++)modules[i]=approved[i].module;
  if(!nx_mapped_inventory_matches(modules,count))return NULL;
  NX_MAPPED_INVENTORY_CUSTODY *c=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(*c));
  if(!c)return NULL;
  c->self=c;c->owner_thread=GetCurrentThreadId();c->count=count;
  for(DWORD i=0;i<count;i++){
    if(approved[i].module!=modules[i]||
       !(c->modules[i]=nx_mapped_custody_open(modules[i],&approved[i].pin)))goto denied;
  }
  if(nx_mapped_inventory_checkpoint(c))return c;
denied:
  nx_mapped_inventory_close(&c);return NULL;
}

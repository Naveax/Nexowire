/* Test-only: exercise the exact native source without adding a production
 * fixture switch, an installation grant, or a substitute trust provider. */
#define wmain nx_installer_entry
#include "../../native/windows-native-installer.c"
#undef wmain
int wmain(int argc,wchar_t **argv){
    held_file file;int result=1;
    if(argc!=3||!hex_pin(argv[2],64))return 2;
    InterlockedExchange(&cancelled,0);
    deadline=GetTickCount64()+60000;
    file.file=INVALID_HANDLE_VALUE;
    if(!open_held(&file,argv[1],LIMIT)||!hash_matches(&file,argv[2]))goto done;
    puts("PASS native_cancel_positive_control");
    if(!on_ctrl(CTRL_BREAK_EVENT)||active()||hash_matches(&file,argv[2]))goto done;
    puts("PASS native_cancel_handler_denies_readback");
    InterlockedExchange(&cancelled,0);
    deadline=GetTickCount64();
    if(active()||hash_matches(&file,argv[2]))goto done;
    puts("PASS native_expired_monotonic_budget_denies_readback");
    InterlockedExchange(&cancelled,0);
    deadline=GetTickCount64()+60000;
    if(!hash_matches(&file,argv[2]))goto done;
    puts("PASS native_fixture_hash_preserved");
    result=0;
done:
    if(file.file!=INVALID_HANDLE_VALUE)CloseHandle(file.file);
    return result;
}

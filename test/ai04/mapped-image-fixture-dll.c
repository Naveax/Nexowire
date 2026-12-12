/* Unsigned disposable mapped-image identity fixture, no product effects. */
__declspec(dllexport) int nx_fixture_value(void){return 42;}

__declspec(dllexport) const int nx_fixture_data=42;

/* Force a real DIR64 relocation in a read/execute section. The test only
 * reads this exported pointer; it never executes these bytes. */
#pragma section(".nxrel",read,execute)
__declspec(allocate(".nxrel")) __declspec(dllexport)
const int * const nx_fixture_relocated=&nx_fixture_data;

/* Unsigned disposable mapped-image identity fixture, no product effects. */
__declspec(dllexport) int nx_fixture_value(void){return 42;}

__declspec(dllexport) const int nx_fixture_data=42;
/* Disposable DIR64 relocation *inside* an RX section, not an executable
 * function. The hosted test reads these eight bytes; never invokes them. */
#pragma section(".nxreloc", read, execute)
__declspec(allocate(".nxreloc")) __declspec(dllexport)
const int * const nx_fixture_relocated = &nx_fixture_data;

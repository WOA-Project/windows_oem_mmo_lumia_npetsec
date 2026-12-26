#include <windows.h>

//
// The original image has no DllMain of its own: its CRT entry falls back to
// the default one, which disables thread attach/detach notifications.
//

extern "C" BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    UNREFERENCED_PARAMETER(reserved);

    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
    }

    return TRUE;
}

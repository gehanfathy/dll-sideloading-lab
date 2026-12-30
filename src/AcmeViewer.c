// AcmeViewer.c - lab app for DLL sideloading demo (isolated lab use only).
// Loads acmehelper.dll by bare name: the sideloading weakness being shown.

#include <windows.h>
#include <stdio.h>

typedef void (*LabFunctionType)(void);

#define DEMO_RUNTIME_MS 60000

int main(void)
{
    printf("AcmeViewer Lab App starting...\n");
    printf("Attempting to load acmehelper.dll by name (default search order)...\n");

    HMODULE hMod = LoadLibraryA("acmehelper.dll");
    if (hMod == NULL)
    {
        printf("Failed to load acmehelper.dll. Error code: %lu\n", GetLastError());
        return 1;
    }

    char path[MAX_PATH];
    GetModuleFileNameA(hMod, path, MAX_PATH);
    printf("Loaded DLL from: %s\n", path);

    LabFunctionType LabFunction = (LabFunctionType)GetProcAddress(hMod, "LabFunction");
    if (LabFunction == NULL)
    {
        printf("Failed to find LabFunction export.\n");
        FreeLibrary(hMod);          // safe: nothing launched yet
        return 1;
    }

    LabFunction();                  // returns immediately; work runs on a background thread

    printf("AcmeViewer Lab App running (lab beacon active in background).\n");
    Sleep(DEMO_RUNTIME_MS);

    // no FreeLibrary here: ReconnectLoop still executes inside this DLL;
    // process exit tears down its threads safely.
    return 0;
}

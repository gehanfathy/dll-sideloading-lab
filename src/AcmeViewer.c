#include <windows.h>
#include <stdio.h>

typedef void (*LabFunctionType)(void);

#define DEMO_RUNTIME_MS 60000   /* 60s instead of hard-coded 10 min */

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
        FreeLibrary(hMod);
        return 1;
    }

    LabFunction();
    printf("AcmeViewer Lab App running (lab beacon active in background).\n");

    Sleep(DEMO_RUNTIME_MS);

    FreeLibrary(hMod);      
    return 0;
}

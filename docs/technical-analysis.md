# Technical Analysis — DLL Side-Loading Lab

This document explains the execution flow, the Windows API functions used,
their source headers/libraries, and their behaviour in this laboratory project.

> Educational use only — isolated lab environment.

---

## 1. Execution Flow

```
[Windows Test Machine]                          [Kali Linux]
────────────────────────                        ──────────────
1. AcmeViewer.exe starts (main)
2. LoadLibraryA("acmehelper.dll")
   └─ Windows DLL Search Order:
      ① Application directory  ← lab DLL placed here
      ② System32 / System16
      ③ Current Directory
      ④ PATH
   └─ DllMain(DLL_PROCESS_ATTACH) → DisableThreadLibraryCalls only
3. GetProcAddress → LabFunction
4. LabFunction()
   └─ CreateThread(ReconnectLoop)  ← returns immediately (background thread)
5. main prints status then sleeps 60 seconds

═══ Background thread (ReconnectLoop) ═══
6. ConnectToC2()
   ├─ WSAStartup
   ├─ reads LAB_HOST / LAB_PORT from environment or defaults
   ├─ getaddrinfo → socket → connect (non-blocking)
   ├─ select + SO_ERROR → 10-second connect timeout
   └─ switch to blocking mode + 120-second I/O timeouts
7. On success:
   ├─ InstallPersistence()
   │    ├─ copy EXE + DLL to %APPDATA%\AcmeHelper
   │    └─ add HKCU Run key
   ├─ CollectDocuments(sock)
   │    ├─ SHGetFolderPathA(Documents)
   │    ├─ FindFirstFileA / FindNextFileA enumeration
   │    └─ SendFileContent per file (10 MB cap)
   │         └─ FILESTART|name|size|namelen → raw bytes → FILEEND
   └─ RunShell(sock)
        ├─ send banner
        ├─ CreatePipe ×2 (cmd stdin/stdout)
        ├─ CreateProcessA("cmd.exe", CREATE_NO_WINDOW,
        │                 STARTF_USESTDHANDLES)
        ├─ two threads: PipeToSocket + SocketToPipe
        └─ on disconnect → TerminateProcess(cmd) → cleanup
8. Sleep(15 seconds) → loop back to step 6
```

**Core idea:** step 2 is the weakness — the trusted application itself
loads the unintended DLL by bare filename, so everything afterwards runs
under the application's privileges with no elevation prompt.

---

## 2. Headers and Libraries

| Header | Source | Purpose |
|---|---|---|
| `winsock2.h` | Windows SDK | All socket APIs (`WSAStartup`, `socket`, `send`, ...) |
| `ws2tcpip.h` | Windows SDK | `getaddrinfo` / `freeaddrinfo` |
| `windows.h` | Windows SDK | Processes, threads, files, registry, pipes |
| `shlobj.h` | Windows SDK | `SHGetFolderPathA` (known folder paths) |
| `strsafe.h` | Windows SDK | `StringCchPrintfA` (safe string formatting) |
| `stdio.h` | C standard | `printf`, `strlen` |
| `ws2_32.lib` (`#pragma comment`) | Winsock | Socket runtime linkage |
| `shlwapi.lib` (`#pragma comment`) | Shell API | shlwapi linkage for strsafe helpers |

**MinGW link flags:** `-lws2_32 -lshell32 -ladvapi32`
(sockets, SHGetFolderPath, Registry).

`winsock2.h` must be included **before** `windows.h` to avoid conflicts
with the legacy `winsock.h`.

---

## 3. Windows API Functions Used

### 3.1 DLL loading (AcmeViewer)

| Function | Library | Behaviour |
|---|---|---|
| `LoadLibraryA(name)` | kernel32 | Loads a DLL through the **DLL search order**. Loading by bare name means whichever same-named file is found first is loaded — this is the sideloading weakness. Returns `HMODULE` or `NULL`. |
| `GetProcAddress(hMod, "LabFunction")` | kernel32 | Returns the address of an exported function by name. Resolves to the lab DLL's export when substituted. |
| `GetModuleFileNameA(hMod, ...)` | kernel32 | Returns the DLL's actual path — used to prove which DLL was loaded. |
| `FreeLibrary(hMod)` | kernel32 | Decrements the DLL reference count. Called after the demo window; safe because background work has finished by then. |
| `Sleep(ms)` | kernel32 | Suspends the current thread only — keeps the host process alive during the demo and spaces retry attempts. |

### 3.2 DLL entry point

| Function | Library | Behaviour |
|---|---|---|
| `DllMain` | loader entry | Called by the loader on attach/detach. Only `DisableThreadLibraryCalls` here — no heavy work under loader lock. |
| `DisableThreadLibraryCalls` | kernel32 | Suppresses per-thread `DllMain` notifications. |
| `CreateThread` | kernel32 | Starts a new thread running a given function (used for `ReconnectLoop` and socket pumping). |
| `WaitForSingleObject(h, INFINITE)` | kernel32 | Waits for a thread/process handle to finish. |

### 3.3 Networking (Winsock2)

| Function | Library | Behaviour |
|---|---|---|
| `WSAStartup` | ws2_32 | Initialises Winsock per process — mandatory before socket calls. |
| `getaddrinfo` / `freeaddrinfo` | ws2tcpip | Resolves hostname/port to `sockaddr` addresses, and frees the result list. |
| `socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)` | ws2_32 | Creates an IPv4 TCP socket. |
| `ioctlsocket(FIONBIO)` | ws2_32 | Switches blocking/non-blocking mode so `connect` does not hang in SYN retries. |
| `connect` | ws2_32 | Starts the TCP handshake; with non-blocking mode returns `WSAEWOULDBLOCK` while continuing in background. |
| `select` | ws2_32 | Waits for writability (handshake complete) or timeout (10 s). This implements the connect timeout. |
| `getsockopt(SO_ERROR)` | ws2_32 | Reads the final connect result after `select`. |
| `setsockopt(SO_RCVTIMEO/SO_SNDTIMEO)` | ws2_32 | Sets receive/send timeouts (120 s) so the shell cannot hang forever. |
| `send` / `recv` | ws2_32 | Transmit/receive bytes; `0` on recv means orderly shutdown. |
| `closesocket` | ws2_32 | Closes a socket handle (Windows equivalent of `close`). |
| `WSAGetLastError` / `WSACleanup` | ws2_32 | Last Winsock error / teardown; every `WSAStartup` is paired with `WSACleanup`. |

### 3.4 Process and pipe handling (shell session)

| Function | Library | Behaviour |
|---|---|---|
| `CreatePipe` | kernel32 | Creates an anonymous byte pipe with inheritable handles (`SECURITY_ATTRIBUTES` `bInheritHandle = TRUE`). Two pipes: stdout/stderr and stdin. |
| `CreateProcessA` | kernel32 | Spawns `cmd.exe`. `STARTF_USESTDHANDLES` binds its stdin/stdout/stderr to our pipe ends. `CREATE_NO_WINDOW` hides it; `bInheritHandles = TRUE` transfers the ends. |
| `ReadFile` | kernel32 | Blocking read from pipe — reads cmd output. |
| `WriteFile` | kernel32 | Writes socket data into cmd stdin. |
| `TerminateProcess` | kernel32 | Ends a process — kills `cmd.exe` when the peer disconnects or the session ends. |
| `CloseHandle` | kernel32 | Releases any handle to avoid leaks. |

### 3.5 Persistence

| Function | Library | Behaviour |
|---|---|---|
| `GetModuleFileNameA(NULL, ...)` | kernel32 | Path of the host EXE (`AcmeViewer.exe`). |
| `GetModuleFileNameA((HMODULE)&__ImageBase, ...)` | kernel32 | Path of the DLL itself via `__ImageBase`. |
| `SHGetFolderPathA` | shell32 | Returns known folders (`CSIDL_APPDATA`, `CSIDL_MYDOCUMENTS`). |
| `CreateDirectoryA` | kernel32 | Creates `%APPDATA%\AcmeHelper` if missing. |
| `CopyFileA(src, dst, FALSE)` | kernel32 | Copies files, overwriting existing ones — makes install idempotent. |
| `RegCreateKeyExA` | advapi32 | Opens/creates `HKCU\...\Run` (no admin rights needed). |
| `RegSetValueExA` | advapi32 | Writes the `AcmeHelper` value pointing to the copied EXE. Windows runs it at user logon. |
| `RegCloseKey` | advapi32 | Closes the key handle. |
| `StringCchPrintfA` | strsafe.h / shlwapi | Overflow-safe formatting with bounded output. |

### 3.6 File enumeration and transfer

| Function | Library | Behaviour |
|---|---|---|
| `FindFirstFileA` / `FindNextFileA` | kernel32 | Enumerate `Documents\*.*`, reading names/sizes/attributes into `WIN32_FIND_DATAA`. |
| `FindClose` | kernel32 | Releases the search handle. |
| `CreateFileA(... GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING)` | kernel32 | Opens an existing file for reading even if another process holds it open. |
| `GetFileSizeEx` | kernel32 | 64-bit file size for the transfer cap check. |
| `ReadFile` (loop) | kernel32 | Reads 4 KB chunks and streams them without loading the whole file in memory. |

---

## 4. Custom Internal Functions

| Function | Behaviour |
|---|---|
| `ConnectToC2()` | Opens TCP to the C2 with a 10 s connect timeout and 120 s I/O timeouts; target read from `LAB_HOST`/`LAB_PORT` env vars with defaults. Returns socket or `INVALID_SOCKET`. |
| `RunShell(sock)` | Sends banner → creates pipes → spawns hidden `cmd.exe` → two pump threads → on disconnect kills cmd and cleans up. |
| `InstallPersistence()` | Copies EXE+DLL to `%APPDATA%\AcmeHelper` and writes the HKCU Run key (idempotent). |
| `BuildLabDir()` | Prepares the install directory path. |
| `SendFrame()` | Sends a uniform protocol header line. |
| `SendFileContent()` | Opens a file, checks size cap, streams with FILESTART/FILEEND frames. |
| `CollectDocuments()` | Enumerates Documents and sends every file, silently skipping failures. |
| `ReconnectLoop()` | Main loop: connect → persistence → collect → shell → sleep 15 s → repeat. |
| `LabFunction()` | Exported entry point: launches `ReconnectLoop` on a detached thread and returns immediately. |
| `DllMain()` | On `DLL_PROCESS_ATTACH`, calls `DisableThreadLibraryCalls` only (loader-lock safe). |

---

## 5. Transfer Protocol

```
FILESTART|<name>|<size>|<nameLen>\r\n   ← SendFrame
<raw file bytes>                        ← ReadFile/send loop
FILEEND|<name>|<size>|<nameLen>\r\n     ← SendFrame
SKIP|<name>|<size>\r\n                  ← files larger than 10 MB
```

Markers allow the receiver on Kali to separate files inside a raw TCP
byte stream.

"""Plain-language meaning for graph nodes (0.2.5, phase G1).

Static only. Everything here is derived from bytes already in the CFG
artifact plus the PE import table; nothing is executed.

Label honesty:
  observed  the instruction is present and its target resolves to a named
            import (or a thunk that jumps to one). The API's documented
            meaning is attached as the behavior.
  inferred  a structural reading (loop, decision, exit) from the CFG shape.
  unknown   an indirect call or jump that could not be resolved. Never
            guessed.
A behavior says what the API is documented to do. It does not prove intent.
"""
from __future__ import annotations

import re
import struct
from typing import Any

# category -> display name
CATEGORIES = {
    "file": "File",
    "network": "Network",
    "registry": "Registry",
    "process": "Process",
    "memory": "Memory",
    "crypto": "Crypto",
    "antianalysis": "Debugger check (also common in benign code)",
    "system": "System info",
    "ui": "Window / UI",
    "string": "Text handling",
    "time": "Time / delay",
    "library": "Loads code",
    "sync": "Threads / sync",
}

# api (no A/W/Ex suffix, lowercase) -> (category, plain sentence)
_API: dict[str, tuple[str, str]] = {}


def _add(cat: str, items: dict[str, str]) -> None:
    for k, v in items.items():
        _API[k.lower()] = (cat, v)


_add("file", {
    "CreateFile": "opens or creates a file or device",
    "ReadFile": "reads data from a file",
    "WriteFile": "writes data to a file",
    "DeleteFile": "deletes a file",
    "CopyFile": "copies a file",
    "MoveFile": "moves or renames a file",
    "FindFirstFile": "starts listing files in a folder",
    "FindNextFile": "continues listing files in a folder",
    "GetFileAttributes": "checks a file's attributes or whether it exists",
    "SetFileAttributes": "changes a file's attributes",
    "GetFileSize": "gets a file's size",
    "SetFilePointer": "moves the position inside a file",
    "CreateDirectory": "creates a folder",
    "RemoveDirectory": "deletes a folder",
    "GetTempPath": "gets the temporary folder path",
    "GetTempFileName": "creates a temporary file name",
    "fopen": "opens a file (C runtime)",
    "fread": "reads from a file (C runtime)",
    "fwrite": "writes to a file (C runtime)",
    "SHGetFolderPath": "looks up a special folder path",
    "CreateFileMapping": "maps a file into memory",
    "MapViewOfFile": "maps a file view into memory",
})
_add("network", {
    "socket": "creates a network socket",
    "connect": "connects to a remote host",
    "send": "sends data over the network",
    "recv": "receives data from the network",
    "sendto": "sends a network datagram",
    "recvfrom": "receives a network datagram",
    "bind": "binds a socket to a local address",
    "listen": "waits for incoming connections",
    "accept": "accepts an incoming connection",
    "closesocket": "closes a network socket",
    "WSAStartup": "initialises the Windows network layer",
    "WSASocket": "creates a network socket",
    "gethostbyname": "resolves a host name to an address",
    "getaddrinfo": "resolves a host name to an address",
    "inet_addr": "converts a text IP address to a number",
    "InternetOpen": "starts an internet (WinINet) session",
    "InternetOpenUrl": "opens a URL",
    "InternetConnect": "connects to an internet server",
    "InternetReadFile": "downloads data from the internet",
    "HttpOpenRequest": "creates an HTTP request",
    "HttpSendRequest": "sends an HTTP request",
    "URLDownloadToFile": "downloads a file from a URL to disk",
    "WinHttpOpen": "starts an HTTP (WinHTTP) session",
    "WinHttpConnect": "connects to an HTTP server",
    "WinHttpSendRequest": "sends an HTTP request",
    "DnsQuery": "asks DNS for a record",
    "select": "waits for network activity",
    "ioctlsocket": "changes socket settings",
    "WSAConnect": "connects to a remote host",
    "WSASend": "sends data over the network",
    "WSARecv": "receives data from the network",
})
_add("registry", {
    "RegOpenKey": "opens a registry key",
    "RegCreateKey": "creates or opens a registry key",
    "RegSetValue": "writes a registry value",
    "RegQueryValue": "reads a registry value",
    "RegDeleteKey": "deletes a registry key",
    "RegDeleteValue": "deletes a registry value",
    "RegEnumKey": "lists sub-keys of a registry key",
    "RegEnumValue": "lists values of a registry key",
    "RegCloseKey": "closes a registry key",
})
_add("process", {
    "CreateProcess": "starts a new program",
    "ShellExecute": "runs a file or opens a document or URL",
    "WinExec": "runs a command",
    "system": "runs a shell command (C runtime)",
    "OpenProcess": "gets a handle to another running process",
    "TerminateProcess": "forces a process to end",
    "ExitProcess": "ends this program",
    "CreateRemoteThread": "starts a thread inside another process",
    "WriteProcessMemory": "writes into another process's memory",
    "ReadProcessMemory": "reads another process's memory",
    "CreateToolhelp32Snapshot": "lists running processes or modules",
    "Process32First": "starts walking the process list",
    "Process32Next": "continues walking the process list",
    "QueueUserAPC": "queues code to run in a thread",
    "SetThreadContext": "changes a thread's CPU state",
    "ResumeThread": "resumes a suspended thread",
    "SuspendThread": "suspends a thread",
    "NtUnmapViewOfSection": "unmaps memory of a process",
    "OpenProcessToken": "opens a process's security token",
    "AdjustTokenPrivileges": "changes security privileges",
    "CreateService": "installs a Windows service",
    "StartService": "starts a Windows service",
})
_add("memory", {
    "VirtualAlloc": "reserves or allocates memory",
    "VirtualAllocEx": "allocates memory in another process",
    "VirtualProtect": "changes memory permissions",
    "VirtualProtectEx": "changes memory permissions in another process",
    "VirtualFree": "frees memory",
    "HeapAlloc": "allocates heap memory",
    "HeapFree": "frees heap memory",
    "HeapCreate": "creates a heap",
    "GlobalAlloc": "allocates memory",
    "LocalAlloc": "allocates memory",
    "malloc": "allocates memory (C runtime)",
    "free": "frees memory (C runtime)",
    "memcpy": "copies a block of memory",
    "memmove": "moves a block of memory",
    "memset": "fills memory with a value",
    "RtlMoveMemory": "copies a block of memory",
})
_add("crypto", {
    "CryptAcquireContext": "opens the Windows crypto provider",
    "CryptEncrypt": "encrypts data",
    "CryptDecrypt": "decrypts data",
    "CryptGenKey": "generates an encryption key",
    "CryptDeriveKey": "derives a key from a password or hash",
    "CryptCreateHash": "starts computing a hash",
    "CryptHashData": "adds data to a hash",
    "CryptGenRandom": "generates random bytes",
    "BCryptEncrypt": "encrypts data",
    "BCryptDecrypt": "decrypts data",
    "BCryptGenRandom": "generates random bytes",
    "CryptProtectData": "encrypts data tied to this user",
    "CryptUnprotectData": "decrypts data tied to this user",
})
_add("antianalysis", {
    "IsDebuggerPresent": "checks whether a debugger is attached",
    "CheckRemoteDebuggerPresent": "checks whether a debugger is attached",
    "NtQueryInformationProcess": "queries low-level process info (often debugger checks)",
    "OutputDebugString": "sends text to a debugger",
})
# Common in ordinary programs: timers and crash handlers are NOT labelled
# anti-analysis (0.2.5: GetTickCount in benign PuTTY was shown as such).
_add("time", {
    "GetTickCount": "reads the uptime clock (ordinary timing; some malware also uses it for timing checks)",
    "QueryPerformanceCounter": "reads a high-resolution timer",
})
_add("system", {"SetUnhandledExceptionFilter": "sets a crash handler"})
_add("system", {
    "GetComputerName": "gets the computer name",
    "GetUserName": "gets the current user name",
    "GetVersion": "gets the Windows version",
    "GetSystemInfo": "gets hardware information",
    "GetModuleFileName": "gets the path of a loaded program or module",
    "GetCurrentProcess": "gets this process's handle",
    "GetCurrentProcessId": "gets this process's id",
    "GetCommandLine": "gets this program's command line",
    "GetEnvironmentVariable": "reads an environment variable",
    "GetLastError": "reads the last error code",
    "GetSystemDirectory": "gets the Windows system folder path",
    "GetWindowsDirectory": "gets the Windows folder path",
    "GetLocalTime": "gets the local time",
    "GetSystemTime": "gets the system time",
})
_add("ui", {
    "MessageBox": "shows a message box",
    "CreateWindow": "creates a window",
    "ShowWindow": "shows or hides a window",
    "DialogBox": "shows a dialog",
    "GetMessage": "waits for the next window message",
    "PeekMessage": "checks for a window message",
    "DispatchMessage": "sends a window message to its handler",
    "SetWindowsHook": "installs a hook on window events",
    "GetAsyncKeyState": "reads whether a key is pressed",
    "GetKeyState": "reads whether a key is pressed",
    "GetForegroundWindow": "gets the window the user is using",
    "SetClipboardData": "writes to the clipboard",
    "GetClipboardData": "reads the clipboard",
    "BitBlt": "copies a bitmap area (screen or window drawing)",
    "GetDC": "gets a drawing context for a window or the screen",
})
_add("string", {
    "lstrcpy": "copies text",
    "lstrcat": "appends text",
    "lstrlen": "measures text length",
    "strcpy": "copies text (C runtime)",
    "strcat": "appends text (C runtime)",
    "strlen": "measures text length (C runtime)",
    "strcmp": "compares text (C runtime)",
    "wcscpy": "copies wide text (C runtime)",
    "wcslen": "measures wide text length (C runtime)",
    "MultiByteToWideChar": "converts text encoding to wide text",
    "WideCharToMultiByte": "converts wide text to byte text",
    "sprintf": "formats text (C runtime)",
    "wsprintf": "formats text",
})
_add("time", {
    "Sleep": "pauses for a while",
    "SleepEx": "pauses for a while",
    "WaitForSingleObject": "waits for something to finish or signal",
    "WaitForMultipleObjects": "waits for several things",
    "SetTimer": "starts a timer",
    "timeGetTime": "reads a millisecond clock",
})
_add("library", {
    "LoadLibrary": "loads a DLL into this program",
    "GetProcAddress": "looks up a function by name at run time",
    "GetModuleHandle": "gets a handle to an already loaded module",
    "FreeLibrary": "unloads a DLL",
    "LdrLoadDll": "loads a DLL (low-level)",
})
_add("sync", {
    "CreateThread": "starts a new thread",
    "CreateMutex": "creates a named lock (often used to run only once)",
    "OpenMutex": "opens a named lock",
    "CreateEvent": "creates an event object",
    "EnterCriticalSection": "takes a lock",
    "LeaveCriticalSection": "releases a lock",
    "InitializeCriticalSection": "creates a lock",
    "TlsAlloc": "allocates a per-thread storage slot",
})

_add("ui", {
    "SendMessage": "sends a message to a window",
    "SendDlgItemMessage": "sends a message to a control in a dialog",
    "PostMessage": "posts a message to a window",
    "PostQuitMessage": "asks the message loop to stop",
    "GetDlgItem": "finds a control in a dialog",
    "SetWindowPos": "moves or resizes a window",
    "MoveWindow": "moves or resizes a window",
    "GetClientRect": "gets a window's inner size",
    "GetWindowRect": "gets a window's position and size",
    "GetDesktopWindow": "gets the desktop window",
    "GetWindowLongPtr": "reads a window setting",
    "SetWindowLongPtr": "changes a window setting",
    "GetWindowLong": "reads a window setting",
    "SetWindowLong": "changes a window setting",
    "ReleaseDC": "releases a drawing context",
    "SelectObject": "selects a drawing object",
    "DeleteObject": "deletes a drawing object",
    "SetBkMode": "sets the text background mode",
    "SetBkColor": "sets the background colour",
    "SetTextColor": "sets the text colour",
    "CreateFont": "creates a font",
    "CreateFontIndirect": "creates a font",
    "GetTextMetrics": "measures font sizes",
    "IsZoomed": "checks whether a window is maximised",
    "InvalidateRect": "marks a window area to be redrawn",
    "UpdateWindow": "redraws a window",
    "SetFocus": "gives keyboard focus to a window",
    "EnableWindow": "enables or disables a window",
    "DestroyWindow": "closes a window",
    "EndDialog": "closes a dialog",
    "LoadIcon": "loads an icon",
    "LoadCursor": "loads a mouse cursor",
    "SetCursor": "changes the mouse cursor",
    "TextOut": "draws text",
    "DrawText": "draws text in a box",
    "FillRect": "fills a rectangle",
    "CreateCompatibleDC": "creates an off-screen drawing context",
    "CreateCompatibleBitmap": "creates an off-screen bitmap",
    "CreateBitmap": "creates a bitmap",
    "CreatePen": "creates a drawing pen",
    "GetStockObject": "gets a standard drawing object",
    "GetSystemMetrics": "reads a screen or system size",
    "SetWindowText": "sets a window's title or text",
    "GetWindowText": "reads a window's title or text",
    "TrackPopupMenu": "shows a pop-up menu",
    "DefWindowProc": "default window message handling",
    "RegisterClass": "registers a window type",
    "ScreenToClient": "converts screen to window coordinates",
    "ClientToScreen": "converts window to screen coordinates",
    "GetCursorPos": "reads the mouse position",
    "SetCapture": "captures the mouse",
    "ReleaseCapture": "releases the mouse",
    "GetKeyboardState": "reads the keyboard state",
    "MapVirtualKey": "translates key codes",
    "GetKeyboardLayout": "reads the keyboard layout",
})
_add("system", {
    "CloseHandle": "closes a handle (file, process, thread, ...)",
    "SetLastError": "sets the last error code",
    "GetProcessHeap": "gets the default heap",
    "GetCPInfo": "reads code page info",
    "GetACP": "reads the ANSI code page",
    "GetLocaleInfo": "reads locale (language/region) info",
    "FlsAlloc": "allocates fiber-local storage",
    "FlsSetValue": "stores a fiber-local value",
    "FlsGetValue": "reads a fiber-local value",
    "LocalFree": "frees memory",
    "IsBadReadPtr": "checks whether memory can be read",
    "GetCurrentDirectory": "gets the current folder",
    "SetCurrentDirectory": "changes the current folder",
    "GetCurrentThreadId": "gets this thread's id",
    "CoCreateInstance": "creates a COM object",
    "CoInitialize": "starts COM",
    "SetHandleInformation": "changes handle settings",
    "_CxxThrowException": "raises a C++ exception",
    "_initterm": "runs C runtime start-up routines",
    "srand": "seeds the random number generator",
    "rand": "returns a pseudo-random number",
    "FindResource": "finds an embedded resource",
    "LoadResource": "loads an embedded resource",
    "LockResource": "gets a pointer to an embedded resource",
    "SizeofResource": "gets an embedded resource's size",
    "GetStartupInfo": "reads startup settings",
    "GetStdHandle": "gets the console input/output handle",
    "SetErrorMode": "changes error dialog behaviour",
    "InterlockedIncrement": "atomically adds one",
    "InterlockedDecrement": "atomically subtracts one",
    "EncodePointer": "obfuscates a pointer",
    "DecodePointer": "restores an obfuscated pointer",
    "RaiseException": "raises an exception",
})
_add("sync", {
    "SetEvent": "signals an event",
    "ResetEvent": "clears an event",
    "DeleteCriticalSection": "deletes a lock",
    "TryEnterCriticalSection": "tries to take a lock",
    "ReleaseMutex": "releases a named lock",
    "ExitThread": "ends this thread",
    "GetCurrentThread": "gets this thread's handle",
    "CreateSemaphore": "creates a counter lock",
})
_add("process", {
    "GetExitCodeProcess": "reads a program's exit code",
    "OpenSCManager": "opens the Windows service manager",
    "OpenService": "opens a Windows service",
    "CloseServiceHandle": "closes a service handle",
    "ControlService": "stops or controls a service",
    "DeleteService": "removes a Windows service",
    "ChangeServiceConfig": "changes a service's settings",
})
_add("crypto", {"CryptReleaseContext": "closes the Windows crypto provider",
                "CryptDestroyKey": "destroys an encryption key",
                "CryptDestroyHash": "destroys a hash",
                "CryptGetHashParam": "reads a computed hash"})
_add("file", {"fclose": "closes a file (C runtime)",
              "fseek": "moves inside a file (C runtime)",
              "ftell": "reads the position in a file (C runtime)",
              "fgets": "reads a line from a file (C runtime)",
              "fputs": "writes text to a file (C runtime)",
              "fprintf": "writes formatted text to a file (C runtime)",
              "FlushFileBuffers": "forces file data to disk",
              "SetEndOfFile": "cuts or extends a file",
              "FindClose": "ends a folder listing",
              "GetFullPathName": "gets a full file path",
              "GetFileType": "tells whether a handle is a file, pipe or console",
              "SetFilePointerEx": "moves the position inside a file",
              "GetFileSizeEx": "gets a file's size",
              "GetFileAttributesEx": "gets a file's attributes",
              "GetFileTime": "gets a file's timestamps",
              "SetFileTime": "changes a file's timestamps"})
_add("memory", {"??2@YAPAXI@Z": "allocates memory (C++ new)",
                "??3@YAXPAX@Z": "frees memory (C++ delete)",
                "??2@YAPEAX_K@Z": "allocates memory (C++ new)",
                "??3@YAXPEAX@Z": "frees memory (C++ delete)",
                "memcmp": "compares two blocks of memory",
                "realloc": "resizes allocated memory (C runtime)",
                "calloc": "allocates zeroed memory (C runtime)",
                "HeapReAlloc": "resizes heap memory",
                "HeapSize": "gets a heap block's size",
                "GlobalFree": "frees memory",
                "GlobalLock": "locks memory to get a pointer",
                "GlobalUnlock": "unlocks memory",
                "VirtualQuery": "reads memory region info"})
_add("string", {"wcscat": "appends wide text (C runtime)",
                "swprintf": "formats wide text (C runtime)",
                "strncpy": "copies up to n characters of text",
                "strncmp": "compares up to n characters",
                "strstr": "finds text inside text",
                "strchr": "finds a character in text",
                "wcscmp": "compares wide text",
                "_stricmp": "compares text ignoring case",
                "lstrcmp": "compares text",
                "lstrcmpi": "compares text ignoring case",
                "CharUpper": "upper-cases text",
                "CharLower": "lower-cases text",
                "vsprintf": "formats text (C runtime)",
                "_snprintf": "formats text safely (C runtime)",
                "atoi": "converts text to a number",
                "strtol": "converts text to a number"})

_SUFFIX = re.compile(r"(ExA|ExW|Ex|A|W)$")


def api_info(name: str) -> tuple[str, str] | None:
    """(category, plain sentence) for an import name, or None. Matching is
    exact (case-insensitive) after trying with and without an A/W/Ex
    suffix; there is no fuzzy matching."""
    n = name.lower()
    if n in _API:
        return _API[n]
    for suf in ("exa", "exw", "ex", "a", "w"):
        if n.endswith(suf) and n[: -len(suf)] in _API:
            return _API[n[: -len(suf)]]
    return None


# -- IAT ---------------------------------------------------------------

def iat_map(data: bytes, structure: dict[str, Any]) -> dict[int, tuple[str, str]]:
    """slot VA -> (dll, import name). Walks the import directory; imports
    by ordinal get the name '#<n>'. Bounded and tolerant of bad data."""
    st = structure
    is64 = bool(st.get("pe32plus"))
    ptr = 8 if is64 else 4
    base = int(st.get("optional_header", {}).get("image_base", "0x0"), 16)
    secs = []
    for s in st.get("sections", []):
        secs.append((int(s["virtual_address"], 16), int(s["raw_offset"], 16),
                     min(int(s["raw_size"], 16), max(0, len(data) - int(s["raw_offset"], 16)))))

    def rva_off(rva: int) -> int | None:
        for va, off, size in secs:
            if va <= rva < va + size:
                return off + rva - va
        return None

    def u(off: int, n: int) -> int:
        return int.from_bytes(data[off:off + n], "little")

    def cstr(rva: int) -> str:
        o = rva_off(rva)
        if o is None:
            return ""
        end = data.find(b"\0", o, o + 256)
        return data[o:end if end >= 0 else o + 256].decode("latin-1")

    imp = next((d for d in st.get("data_directories", [])
                if d.get("name") == "import"), None)
    out: dict[int, tuple[str, str]] = {}
    if not imp:
        return out
    d_rva = int(imp["rva"], 16)
    o = rva_off(d_rva)
    if o is None or d_rva == 0:
        return out
    for k in range(256):  # descriptor cap
        ent = o + k * 20
        if ent + 20 > len(data):
            break
        oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, ent)
        if name_rva == 0 and ft == 0:
            break
        dll = cstr(name_rva)
        look = oft or ft
        lo = rva_off(look)
        if lo is None:
            continue
        for i in range(4096):  # thunk cap
            v = u(lo + i * ptr, ptr)
            if v == 0:
                break
            if v >> (ptr * 8 - 1):
                nm = f"#{v & 0xFFFF}"
            else:
                nm = cstr((v & 0x7FFFFFFF) + 2)
            out[base + ft + i * ptr] = (dll, nm)
    return out


# -- block / function semantics --------------------------------------------

_RIP = re.compile(r"\[rip\s*([+-])\s*(0x[0-9a-f]+)\]")
_ABS = re.compile(r"\[(0x[0-9a-f]+)\]")
_IMM = re.compile(r"^(0x[0-9a-f]+)$")


def _call_target(ins: dict[str, Any]) -> tuple[str, int] | None:
    """('slot', va) for call/jmp through an IAT-style memory operand,
    ('direct', va) for a direct target, else None."""
    op = ins["operands"]
    m = _IMM.match(op.strip())
    if m:
        return ("direct", int(m.group(1), 16))
    m = _RIP.search(op)
    if m:
        size = len(ins.get("bytes", "")) // 2
        disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
        return ("slot", int(ins["va"], 16) + size + disp)
    m = _ABS.search(op)
    if m and "ptr" in op:
        return ("slot", int(m.group(1), 16))
    return None


def _api_label(dll: str, name: str) -> dict[str, Any]:
    info = api_info(name)
    return {"api": name, "dll": dll,
            "category": info[0] if info else None,
            "meaning": info[1] if info else None}


_JCC_WORDS = {  # jcc -> (relation to a second operand, relation to zero)
    "je": ("equal to", "zero"), "jz": ("equal to", "zero"),
    "jne": ("not equal to", "not zero"), "jnz": ("not equal to", "not zero"),
    "jl": ("less than (signed)", "negative"), "jnge": ("less than (signed)", "negative"),
    "jg": ("greater than (signed)", "greater than zero"),
    "jnle": ("greater than (signed)", "greater than zero"),
    "jle": ("less than or equal to (signed)", "zero or negative"),
    "jge": ("greater than or equal to (signed)", "zero or positive"),
    "jb": ("below (unsigned)", None), "jc": ("below (unsigned)", None),
    "jae": ("above or equal to (unsigned)", None),
    "jnc": ("above or equal to (unsigned)", None),
    "ja": ("above (unsigned)", None), "jbe": ("below or equal to (unsigned)", None),
    "js": ("negative", "negative"), "jns": ("not negative", "not negative"),
}


def _decision_title(ins: list[dict[str, Any]], calls: list[dict[str, Any]]) -> str | None:
    """Plain description of the compare behind a conditional jump. Only
    produced when the compare and the jump are literally the block's last
    two instructions; otherwise None (caller falls back to the generic
    title)."""
    if len(ins) < 2:
        return None
    j, c = ins[-1], ins[-2]
    words = _JCC_WORDS.get(j["mnemonic"])
    if not words or c["mnemonic"] not in ("cmp", "test"):
        return None
    ops = [o.strip() for o in c["operands"].split(",")]
    if len(ops) != 2:
        return None
    a, b = ops
    zero_test = (c["mnemonic"] == "test" and a == b) or (
        c["mnemonic"] == "cmp" and b == "0")
    # result of a just-made API call?
    last_call = None
    for k in range(len(ins) - 2, -1, -1):
        if ins[k]["mnemonic"] == "call":
            last_call = k
            break
    api = None
    if last_call is not None and a in ("eax", "rax") and zero_test:
        for lab in calls:
            if lab["call_va"] == ins[last_call]["va"]:
                api = lab["api"]
    if api:
        if words[1]:
            return f"Checks the result of {api}: is it {words[1]}?"
        return f"Checks the result of {api} ({j['mnemonic']})"
    if zero_test and words[1]:
        return f"Decision: is {a} {words[1]}?"
    if c["mnemonic"] == "test":
        return f"Decision: tests bits of {a} with {b} ({j['mnemonic']})"
    return f"Decision: is {a} {words[0]} {b}?"


_REG = re.compile(r"^(e|r)?(ax|bx|cx|dx|si|di|bp|sp)$|^r(8|9|1[0-5])[dwb]?$")


def _plain_title(ins: list[dict[str, Any]]) -> str:
    mns = [i["mnemonic"] for i in ins]
    if not ins:
        return "Plain steps"
    ops0 = [i["operands"] for i in ins]
    if mns[:2] == ["push", "mov"] and ops0[0] in ("ebp", "rbp") and \
            ops0[1].replace(" ", "") in ("ebp,esp", "rbp,rsp"):
        return "Sets up the function (stack frame)"
    if mns and all(m in ("push", "pop") for m in mns) and \
            all(_REG.match(o.strip()) for o in ops0):
        return "Saves or restores registers" if len(mns) > 1 else \
            ("Saves a register" if mns[0] == "push" else "Restores a register")
    if mns and all(m == "push" for m in mns):
        return "Pushes a value onto the stack" if len(mns) == 1 else \
            f"Pushes {len(mns)} values onto the stack"
    if mns == ["jmp"]:
        return "Jumps ahead (no work done here)"
    body = [i for i in ins if i["mnemonic"] not in ("jmp", "nop")]
    if len(body) == 1 and body[0]["mnemonic"] == "xor":
        a = [o.strip() for o in body[0]["operands"].split(",")]
        if len(a) == 2 and a[0] == a[1]:
            if a[0] in ("eax", "rax"):
                return "Sets the result to 0 (often 'false' or 'fail')"
            return f"Sets {a[0]} to 0"
    if len(body) == 1 and body[0]["mnemonic"] == "mov":
        a = [o.strip() for o in body[0]["operands"].split(",")]
        if len(a) == 2 and a[0] in ("eax", "rax") and a[1] in ("1", "0x1"):
            return "Sets the result to 1 (often 'true' or 'ok')"
    n_push = sum(1 for m in mns if m == "push")
    if n_push >= 2 and n_push >= len(mns) - 1:
        return f"Prepares values on the stack ({n_push} pushes)"
    return f"Moves and combines values ({len(ins)} instructions)"


# ---- 0.6.0: register calls resolved through a single import-slot load ----
_NONVOLATILE = {"b", "si", "di", "r12", "r13", "r14", "r15"}
_NO_WRITE = {"cmp", "test", "push", "call", "jmp", "nop", "bt", "ret",
             "retn", "leave", "endbr64"}
_IMPLICIT = ("movs", "stos", "lods", "scas", "cmps", "rep", "xchg",
             "cmpxchg", "xadd")
_REG_TOKEN = re.compile(r"[a-z][a-z0-9]*")


def _fam(reg: str) -> str | None:
    from .pseudoc import _FAMILY
    return _FAMILY.get(reg.lower())


def _slot_load(ins: dict[str, Any]) -> tuple[str, int] | None:
    """('family', slot_va) for `mov reg, [rip+X]` / `mov reg, [abs]`."""
    if ins.get("mnemonic") != "mov":
        return None
    parts = [x.strip() for x in ins.get("operands", "").split(",", 1)]
    if len(parts) != 2 or _fam(parts[0]) is None or "[" not in parts[1]:
        return None
    t = _call_target({"operands": parts[1], "va": ins["va"],
                      "bytes": ins.get("bytes", "")})
    if t and t[0] == "slot":
        return (_fam(parts[0]), t[1])
    return None


def resolve_register_calls(functions, bmap, edges, iat) -> dict[str, dict]:
    """call <callee-saved reg> -> import slot, when the function writes
    that register exactly once, the write loads an import slot, and the
    write dominates the call. Returns {call_va: {slot, reg, def_va}}.

    Strict on purpose. Any other write to the register family in the
    function (including a pop outside a returning block, string and
    exchange instructions) cancels the resolution, so a register that
    could hold something else at the call is never named."""
    out_e: dict[str, list[str]] = {}
    for e in edges:
        if e["type"] != "call":
            out_e.setdefault(e["from"], []).append(e["to"])
    res: dict[str, dict] = {}
    for fn in functions:
        blocks = fn["blocks"]
        if not blocks:
            continue
        # cheap pre-check: any call through a non-volatile register?
        cands = []
        for b in blocks:
            for j, ins in enumerate(bmap.get(b, {}).get("instructions", [])):
                if ins["mnemonic"] == "call":
                    op = ins["operands"].strip().lower()
                    f = _fam(op) if _REG_TOKEN.fullmatch(op) else None
                    if f in _NONVOLATILE:
                        cands.append((b, j, ins, f))
        if not cands:
            continue
        fams = {c[3] for c in cands}
        defs: dict[str, list] = {f: [] for f in fams}
        bad: set[str] = set()
        for b in blocks:
            insns = bmap.get(b, {}).get("instructions", [])
            ret_block = bool(insns) and insns[-1]["mnemonic"].startswith("ret")
            for j, ins in enumerate(insns):
                mn = ins["mnemonic"]
                ops = ins.get("operands", "")
                toks = _REG_TOKEN.findall(ops.lower())
                if any(mn.startswith(x) for x in _IMPLICIT):
                    for f in fams:
                        if any(_fam(t) == f for t in toks) or mn.startswith(
                                _IMPLICIT[:6]):
                            bad.add(f)
                    continue
                if mn in _NO_WRITE or mn.startswith("j"):
                    continue
                first = ops.split(",")[0].strip().lower()
                if mn == "pop":
                    f = _fam(first)
                    if f in fams and not ret_block:
                        bad.add(f)
                    continue
                f = _fam(first) if _REG_TOKEN.fullmatch(first) else None
                if f in fams:
                    sl = _slot_load(ins)
                    defs[f].append((b, j, sl[1] if sl and sl[1] in iat
                                    else None, ins["va"]))
        todo = [c for c in cands
                if c[3] not in bad and len(defs[c[3]]) == 1
                and defs[c[3]][0][2] is not None]
        if not todo:
            continue
        # dominators over this function's blocks
        idx = {b: i for i, b in enumerate(blocks)}
        n = len(blocks)
        full = (1 << n) - 1
        preds: dict[int, list[int]] = {i: [] for i in range(n)}
        for b in blocks:
            for t in out_e.get(b, []):
                if t in idx:
                    preds[idx[t]].append(idx[b])
        dom = [full] * n
        dom[0] = 1
        changed = True
        while changed:
            changed = False
            for i in range(1, n):
                if not preds[i]:
                    new = 1 << i
                else:
                    acc = full
                    for p in preds[i]:
                        acc &= dom[p]
                    new = acc | (1 << i)
                if new != dom[i]:
                    dom[i] = new
                    changed = True
        for b, j, ins, f in todo:
            db, dj, slot, dva = defs[f][0]
            if db == b:
                ok = dj < j
            else:
                ok = bool(dom[idx[b]] >> idx[db] & 1)
            if ok:
                res[ins["va"]] = {"slot": slot, "reg": ins["operands"].strip(),
                                  "def_va": dva}
    return res


_PATH_CATEGORIES = ("process", "network", "crypto", "registry", "file",
                    "antianalysis", "memory", "library")


def _entry_paths(structure, functions, fn_of, sem_blocks, callees,
                 max_paths: int = 60, max_depth: int = 12) -> dict[str, Any]:
    """How does the entry point reach each notable API call?

    Shortest chain of DIRECT internal calls from the function holding the
    PE entry point to the function that contains the call. Every hop is a
    `call <address>` instruction in the CFG. Calls through registers,
    objects or unresolved pointers are not followed, so a missing path
    means "not reachable through direct calls", not "never runs"."""
    oh = structure.get("optional_header", {})
    try:
        entry_va = (int(oh["image_base"], 16) + int(oh["entry_point_rva"], 16))
    except (KeyError, ValueError, TypeError):
        return {"entry": None, "paths": [], "unreachable": 0,
                "note": "entry point not available"}
    fn_vas = {fn["va"] for fn in functions}
    entry_fn = hex(entry_va) if hex(entry_va) in fn_vas else fn_of.get(
        hex(entry_va))
    if not entry_fn:
        return {"entry": hex(entry_va), "paths": [], "unreachable": 0,
                "note": "entry point is not inside a recovered function"}
    parent: dict[str, str | None] = {entry_fn: None}
    depth = {entry_fn: 0}
    queue = [entry_fn]
    for cur in queue:
        if depth[cur] >= max_depth:
            continue
        for c in sorted(callees.get(cur, ())):
            if c in fn_vas and c not in parent:
                parent[c] = cur
                depth[c] = depth[cur] + 1
                queue.append(c)
    found: dict[tuple[str, str], dict[str, Any]] = {}
    unreachable = 0
    for bstart, sb in sem_blocks.items():
        fa = fn_of.get(bstart)
        for beh in sb.get("behaviors", []):
            if beh.get("category") not in _PATH_CATEGORIES:
                continue
            if fa not in parent:
                unreachable += 1
                continue
            key = (fa, beh["api"])
            if key in found:
                continue
            chain = []
            x: str | None = fa
            while x is not None:
                chain.append(x)
                x = parent[x]
            chain.reverse()
            found[key] = {"api": beh["api"], "dll": beh["dll"],
                          "category": beh["category"],
                          "call_va": beh["call_va"], "function": fa,
                          "path": chain, "hops": len(chain) - 1,
                          "confidence": beh.get("confidence", "observed")}
    rank = {c: i for i, c in enumerate(_PATH_CATEGORIES)}
    rows = sorted(found.values(),
                  key=lambda r: (rank[r["category"]], r["hops"], r["api"]))
    return {"entry": hex(entry_va), "entry_function": entry_fn,
            "paths": rows[:max_paths], "total": len(rows),
            "unreachable": unreachable,
            "note": "Each hop is a direct call instruction. Calls through "
                    "registers, objects or unresolved pointers are not "
                    "followed; 'unreachable' counts notable API calls in "
                    "functions the entry cannot reach through direct calls."}


_CONF_RANK = {"unknown": 0, "inferred": 1, "observed": 2}

# Label precedence (decision report F1). "structural" keeps a block's
# structural role as the title and states unresolved calls on a status line
# the reader sees on the node. "call" lets the unresolved call take the
# title instead. Both keep every fact; they differ only in which one is
# the headline. Set MH_LABEL_PRECEDENCE=call to get the other rendering.
def _call_first() -> bool:
    import os
    return os.environ.get("MH_LABEL_PRECEDENCE", "structural").lower() == "call"


def annotate(data: bytes, structure: dict[str, Any],
             blocks: list[dict[str, Any]], edges: list[dict[str, Any]],
             functions: list[dict[str, Any]]) -> dict[str, Any]:
    iat = iat_map(data, structure)
    bmap = {b["start"]: b for b in blocks}
    # thunks: function whose only block is a single `jmp [slot]`
    thunks: dict[int, tuple[str, str]] = {}
    for fn in functions:
        if len(fn["blocks"]) != 1:
            continue
        ins = bmap.get(fn["blocks"][0], {}).get("instructions", [])
        if len(ins) == 1 and ins[0]["mnemonic"] == "jmp":
            t = _call_target(ins[0])
            if t and t[0] == "slot" and t[1] in iat:
                thunks[int(fn["va"], 16)] = iat[t[1]]
    fn_of: dict[str, str] = {}
    for fn in functions:
        for b in fn["blocks"]:
            fn_of.setdefault(b, fn["va"])
    out_e: dict[str, list[dict[str, Any]]] = {}
    for e in edges:
        out_e.setdefault(e["from"], []).append(e)
    # loop heads: targets of DFS back edges (edge to a block still on the
    # DFS stack), per function from its entry. Address order is NOT used:
    # a jump to a lower address is not necessarily a loop.
    loop_heads: set[str] = set()
    for fn in functions:
        if not fn["blocks"]:
            continue
        mem = set(fn["blocks"])
        state: dict[str, int] = {}
        entry_b = fn["blocks"][0]
        stack: list[tuple[str, int]] = [(entry_b, 0)]
        state[entry_b] = 1
        while stack:
            node, i = stack[-1]
            succ = [e["to"] for e in out_e.get(node, [])
                    if e["type"] != "call" and e["to"] in mem]
            if i < len(succ):
                stack[-1] = (node, i + 1)
                t = succ[i]
                st_t = state.get(t)
                if st_t == 1:
                    loop_heads.add(t)
                elif st_t is None:
                    state[t] = 1
                    stack.append((t, 0))
            else:
                state[node] = 2
                stack.pop()
    entries = {fn["blocks"][0] for fn in functions if fn["blocks"]}
    # A function's entry is its declared start. blocks[0] is not used as a
    # fallback: the CFG builder appends blocks in discovery order, so
    # blocks[0] was never guaranteed to be the entry (decision report L4).
    # A function whose start is not a recovered block gets no entry label.
    entries = {fn["va"] for fn in functions
               if fn["blocks"] and fn["va"] in bmap}

    fn_va_set = {fn["va"] for fn in functions}
    reg_calls = resolve_register_calls(functions, bmap, edges, iat)
    callees: dict[str, set[str]] = {}
    reg_resolved_n = 0
    sem_blocks: dict[str, Any] = {}
    unresolved_calls = 0
    internal_calls = 0
    resolved_calls = 0
    mapped_calls = 0
    blocks_partial = 0
    call_first = _call_first()
    fn_behaviors: dict[str, dict[str, Any]] = {}
    for b in blocks:
        calls = []
        unresolved_vas: list[str] = []
        for ins in b["instructions"]:
            if ins["mnemonic"] != "call":
                continue
            t = _call_target(ins)
            res = None
            via = None
            if t is None and ins["va"] in reg_calls:
                rc = reg_calls[ins["va"]]
                t = ("slot", rc["slot"])
                via = (f"register {rc['reg']} was loaded from this import "
                       f"at {rc['def_va']} and never rewritten in the "
                       f"function")
            if t and t[0] == "slot" and t[1] in iat:
                res = iat[t[1]]
            elif t and t[0] == "direct" and t[1] in thunks:
                res = thunks[t[1]]
            if res:
                resolved_calls += 1
                lab = _api_label(*res)
                lab["call_va"] = ins["va"]
                lab["confidence"] = "observed" if via is None else "inferred"
                # The label carries how the target was established, so a
                # reader can weigh it (decision report F1/F2).
                if via:
                    lab["resolution"] = "register-inferred"
                    lab["via"] = via
                    reg_resolved_n += 1
                elif t[0] == "direct":
                    lab["resolution"] = "thunk"
                else:
                    lab["resolution"] = "iat"
                if lab["category"]:
                    mapped_calls += 1
                calls.append(lab)
            elif t and t[0] == "direct":
                internal_calls += 1
                fa0 = fn_of.get(b["start"])
                if fa0:
                    callees.setdefault(fa0, set()).add(hex(t[1]))
            else:
                # vtable slot, unresolved register, or a slot outside the
                # import table: the target is not established statically.
                unresolved_calls += 1
                unresolved_vas.append(ins["va"])
        last = b["instructions"][-1]["mnemonic"] if b["instructions"] else ""
        if last == "jmp":
            # tail jump into another function's entry: a call edge
            tj = _IMM.match(b["instructions"][-1]["operands"].strip())
            fa1 = fn_of.get(b["start"])
            if tj and fa1 and tj.group(1) in fn_va_set and tj.group(1) != fa1:
                callees.setdefault(fa1, set()).add(tj.group(1))
        kinds = {e["type"] for e in out_e.get(b["start"], [])}
        mapped = [c for c in calls if c["category"]]
        basis: list[dict[str, Any]] = []
        if mapped:
            c0 = mapped[0]
            more = f" (+{len(mapped) - 1} more)" if len(mapped) > 1 else ""
            title = f"{CATEGORIES[c0['category']]}: {c0['meaning']}{more}"
            kind = "behavior"
            basis = mapped  # the title covers every mapped call
        elif calls:
            title = f"Calls {calls[0]['api']}"
            kind = "api_call"
            basis = calls[:1]
        elif b["start"] in entries:
            title = "Function start"
            kind, conf = "entry", "inferred"
        elif unresolved_vas and call_first:
            title = "Calls a function that could not be named"
            kind, conf = "unresolved_call", "unknown"
        elif last.startswith("ret"):
            title = "Return to caller"
            kind, conf = "exit", "inferred"
        elif b["start"] in loop_heads:
            title = "Loop start: the code below can repeat"
            kind, conf = "loop", "inferred"
        elif {"cond_true", "cond_false"} & kinds:
            title = (_decision_title(b["instructions"], calls)
                     or "Decision: picks one of two paths")
            kind, conf = "decision", "inferred"
        elif "indirect" in kinds or last == "jmp" and "[" in (
                b["instructions"][-1]["operands"]):
            title = "Jump chosen at run time (not resolved statically)"
            kind, conf = "indirect", "unknown"
        elif unresolved_vas:
            # Nothing structural describes this block and its only call could
            # not be named. It used to read "Calls another function in this
            # program" with confidence `observed`, which is how 1,723
            # unresolved calls on PuTTY sat behind confident labels
            # (decision report F1).
            title = "Calls a function that could not be named"
            kind, conf = "unresolved_call", "unknown"
        elif any(i["mnemonic"] == "call" for i in b["instructions"]):
            title = "Calls another function in this program"
            kind, conf = "internal_call", "observed"
        else:
            title = _plain_title(b["instructions"])
            kind, conf = "plain", "inferred"
        if basis:
            # Weakest link over the calls this title actually covers. A
            # claim is never stronger than the evidence under it, and a
            # separate call elsewhere in the block does not weaken it.
            conf = min((c["confidence"] for c in basis),
                       key=lambda c: _CONF_RANK[c])
        entry = {
            "title": title, "kind": kind, "confidence": conf,
            "behaviors": calls,
            # structural facts are kept even when another label wins the
            # title, so no information is lost to label precedence
            "is_entry": b["start"] in entries,
            "is_loop_head": b["start"] in loop_heads,
            "is_decision": bool({"cond_true", "cond_false"} & kinds),
            "ends_with_return": last.startswith("ret"),
        }
        if basis:
            # which calls the title rests on, so the basis is auditable
            entry["basis"] = [c.get("call_va") for c in basis]
        if unresolved_vas:
            # Carried on the label itself, so a reader sees the gap on the
            # node without opening anything: the title keeps the block's
            # structural role and the status line states the uncertainty.
            n = len(unresolved_vas)
            entry["status"] = (
                f"{n} call{'s' if n != 1 else ''} not resolved")
            entry["unresolved_calls"] = unresolved_vas
            entry["completeness"] = "partial"
            blocks_partial += 1
        sem_blocks[b["start"]] = entry
        fa = fn_of.get(b["start"])
        if fa and mapped:
            f = fn_behaviors.setdefault(
                fa, {"categories": {}, "apis": 0, "weakest": "observed"})
            for c in mapped:
                f["categories"].setdefault(c["category"], []).append(c["api"])
                f["apis"] += 1
                if _CONF_RANK[c["confidence"]] < _CONF_RANK[f["weakest"]]:
                    f["weakest"] = c["confidence"]
    sem_fns: dict[str, Any] = {}
    for fn in functions:
        fb = fn_behaviors.get(fn["va"])
        if int(fn["va"], 16) in thunks:
            d = thunks[int(fn["va"], 16)]
            info = api_info(d[1])
            summary = (f"Wrapper for {d[0]}!{d[1]}"
                       + (f": {info[1]}" if info else ""))
            sem_fns[fn["va"]] = {"summary": summary, "categories": (
                [info[0]] if info else []), "confidence": "observed"}
        elif fb:
            cats = sorted(fb["categories"])
            summary = "Uses: " + ", ".join(CATEGORIES[c] for c in cats)
            sem_fns[fn["va"]] = {
                "summary": summary, "categories": cats,
                "apis": {c: sorted(set(v)) for c, v in fb["categories"].items()},
                "confidence": fb["weakest"], "hops": 0}
        elif not fn.get("blocks"):
            # Nothing was analysed here. Saying "no recognised system
            # behavior" would read as a finding about the code; this is a
            # finding about the analysis (decision report F3/I3).
            sem_fns[fn["va"]] = {
                "summary": "Not analysed: no basic blocks were recovered "
                           "for this function, so nothing is known about it",
                "categories": [], "confidence": "unknown",
                "analysed": False}
        else:
            # no direct behavior. Look through the internal calls
            # (depth <= 3) for behavior in helper functions.
            seen = {fn["va"]}
            frontier = [fn["va"]]
            reach: dict[str, list[str]] = {}
            hops: dict[str, int] = {}
            for _depth in range(3):
                nxt = []
                for f0 in frontier:
                    for c0 in callees.get(f0, ()):
                        if c0 in seen:
                            continue
                        seen.add(c0)
                        nxt.append(c0)
                        hops.setdefault(c0, _depth + 1)
                        fb2 = fn_behaviors.get(c0)
                        if fb2:
                            for cat in fb2["categories"]:
                                reach.setdefault(cat, []).append(c0)
                        elif int(c0, 16) in thunks:
                            inf = api_info(thunks[int(c0, 16)][1])
                            if inf:
                                reach.setdefault(inf[0], []).append(c0)
                frontier = nxt
            if reach:
                cats = sorted(reach)
                nearest = min((hops.get(h, 1) for v in reach.values()
                               for h in v), default=1)
                sem_fns[fn["va"]] = {
                    "summary": "Calls helper functions that use: "
                               + ", ".join(CATEGORIES[c] for c in cats)
                               + f" (nearest helper {nearest} "
                                 f"hop{'s' if nearest != 1 else ''} away)",
                    "categories": cats, "confidence": "inferred",
                    "hops": nearest,
                    "via_helpers": {c: sorted(set(v))[:5]
                                    for c, v in reach.items()}}
            else:
                sem_fns[fn["va"]] = {
                    "summary": "No recognised system behavior (only program "
                               "logic or unresolved calls)",
                    "categories": [], "confidence": "unknown"}
    paths = _entry_paths(structure, functions, fn_of, sem_blocks, callees)
    return {
        "blocks": sem_blocks, "functions": sem_fns,
        "paths": paths,
        "stats": {"iat_slots": len(iat), "calls_resolved": resolved_calls,
                  "calls_mapped_to_behavior": mapped_calls,
                  "calls_internal_direct": internal_calls,
                  "calls_unresolved": unresolved_calls,
                  "calls_resolved_via_register": reg_resolved_n,
                  "blocks_with_unresolved_calls": blocks_partial,
                  "thunks": len(thunks)},
        "note": "Behaviors are what the called API is documented to do; "
                "they show capability, not proven intent. unresolved = "
                "register/indirect calls the static pass could not name.",
    }

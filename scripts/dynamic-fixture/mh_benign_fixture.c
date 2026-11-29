/* MALHOUND benign dynamic fixture (DYN-003 / audit §8.6 step 2).
 *
 * A small, harmless program with a KNOWN behavior list, used to
 * validate dynamic analysis on a real Windows guest: what MALHOUND
 * observes is compared against this program's own ground-truth log.
 *
 * Behaviors, in order (each line also lands in C:\malhound-fixture\ground-truth.log):
 *   1. process  - spawns a child (cmd.exe /c exit) and waits for it
 *   2. file     - creates and writes C:\malhound-fixture\created.txt
 *   3. registry - sets HKCU\Software\MalhoundFixture\Marker = "1"
 *   4. network  - DNS lookup of localhost + loopback TCP connect attempt
 *                 to 127.0.0.1:9 (discard port; expected to fail -
 *                 a failed connect is still observable behavior)
 *   5. module   - loads advapi32.dll explicitly at runtime
 *
 * Build on the analysis host (MSVC, from a "x64 Native Tools" prompt):
 *   cl /W4 /EHsc mh_benign_fixture.c /Fe:malhound-benign-fixture.exe
 *
 * The program does nothing harmful and cleans up nothing: its traces
 * are exactly what the validation compares. Run it ONLY inside the
 * analysis guest.
 */
#include <windows.h>
#include <stdio.h>

static FILE *g_log;

static void truth(const char *category, const char *detail)
{
    if (g_log) {
        fprintf(g_log, "[%lu] %s: %s (pid=%lu)\n",
                GetTickCount(), category, detail, GetCurrentProcessId());
        fflush(g_log);
    }
}

int main(void)
{
    CreateDirectoryA("C:\\malhound-fixture", NULL);
    g_log = fopen("C:\\malhound-fixture\\ground-truth.log", "w");
    if (!g_log) {
        MessageBoxA(NULL, "cannot open ground-truth log", "fixture", MB_ICONERROR);
        return 1;
    }

    /* 2. file (done first so the log itself exists) */
    truth("file", "create C:\\malhound-fixture\\ground-truth.log");
    {
        HANDLE h = CreateFileA("C:\\malhound-fixture\\created.txt",
                               GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD written;
            WriteFile(h, "malhound fixture\n", 18, &written, NULL);
            CloseHandle(h);
            truth("file", "create+write C:\\malhound-fixture\\created.txt");
        }
    }

    /* 1. process */
    {
        STARTUPINFOA si = { sizeof(si) };
        PROCESS_INFORMATION pi;
        if (CreateProcessA("C:\\Windows\\System32\\cmd.exe",
                           (LPSTR)"cmd.exe /c exit 0",
                           NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            truth("process", "spawned cmd.exe /c exit 0");
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            truth("process", "child exited");
        }
    }

    /* 3. registry */
    {
        HKEY key;
        if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\MalhoundFixture",
                            0, NULL, 0, KEY_WRITE, NULL, &key, NULL)
                == ERROR_SUCCESS) {
            const char *v = "1";
            RegSetValueExA(key, "Marker", 0, REG_SZ, (const BYTE *)v, 2);
            RegCloseKey(key);
            truth("registry", "set HKCU\\Software\\MalhoundFixture\\Marker=1");
        }
    }

    /* 4. network */
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            struct hostent *he = gethostbyname("localhost");
            truth("network", he ? "dns localhost resolved"
                                : "dns localhost failed");
            SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            if (s != INVALID_SOCKET) {
                struct sockaddr_in addr = { 0 };
                addr.sin_family = AF_INET;
                addr.sin_port = htons(9);
                addr.sin_addr.s_addr = htonl(0x7F000001); /* 127.0.0.1 */
                int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
                truth("network", rc == 0 ? "tcp connect 127.0.0.1:9 ok"
                                         : "tcp connect 127.0.0.1:9 failed (expected)");
                closesocket(s);
            }
            WSACleanup();
        }
    }

    /* 5. module */
    if (LoadLibraryA("advapi32.dll"))
        truth("module", "LoadLibrary advapi32.dll");

    truth("fixture", "done");
    fclose(g_log);
    return 0;
}

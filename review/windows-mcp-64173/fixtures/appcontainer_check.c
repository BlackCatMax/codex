#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <userenv.h>
#include <aclapi.h>
#include <objbase.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#define INPUT_ACCESS FILE_GENERIC_READ
#define OUTPUT_ACCESS (FILE_WRITE_DATA | SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
#define FIXTURE_PREFIX L"\\\\.\\pipe\\mcp-64173-test-"
#define TIMEOUT_MS 10000
#define ACCESS_MEASURED 0x40000000

typedef NTSTATUS (NTAPI *QueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);

static DWORD child(const wchar_t *sid_string, const wchar_t *name, DWORD access) {
    HANDLE token, pipe;
    DWORD size = 0, rc;
    PSID expected = NULL;
    unsigned char data[256];

    if (wcsncmp(name, FIXTURE_PREFIX, wcslen(FIXTURE_PREFIX)) != 0 ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return 101;
    if (!ConvertStringSidToSidW(sid_string, &expected) ||
        !GetTokenInformation(token, TokenAppContainerSid, data, sizeof(data), &size)) {
        if (expected) LocalFree(expected);
        CloseHandle(token);
        return 102;
    }
    PSID current = ((TOKEN_APPCONTAINER_INFORMATION *)data)->TokenAppContainer;
    BOOL equal = current && EqualSid(current, expected);
    LocalFree(expected);
    CloseHandle(token);
    if (!equal) return 103;

    pipe = CreateFileW(name, access, 0, NULL, OPEN_EXISTING,
                       SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
    if (pipe == INVALID_HANDLE_VALUE) {
        rc = GetLastError();
        return rc == ERROR_ACCESS_DENIED || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PIPE_BUSY
               ? rc : 0x10000 | rc;
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    // Load the documented object query dynamically. No handles leave this child.
    QueryObject query = NULL;
    FARPROC address = ntdll ? GetProcAddress(ntdll, "NtQueryObject") : NULL;
    CopyMemory(&query, &address, sizeof(query));
    PUBLIC_OBJECT_BASIC_INFORMATION info = {0};
    NTSTATUS status = query ? query(pipe, ObjectBasicInformation, &info, sizeof(info), NULL) : -1;
    CloseHandle(pipe);
    if (status < 0 || info.GrantedAccess & ACCESS_MEASURED) return 110;
    return ACCESS_MEASURED | info.GrantedAccess;
}

static BOOL grant_fixture_read(wchar_t *path, PSID first, PSID second) {
    PACL old = NULL, updated = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    EXPLICIT_ACCESSW ace[2] = {0};
    DWORD rc = GetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                    NULL, NULL, &old, NULL, &sd);
    if (rc != ERROR_SUCCESS) goto done;
    for (unsigned i = 0; i < 2; i++) {
        ace[i].grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        ace[i].grfAccessMode = GRANT_ACCESS;
        BuildTrusteeWithSidW(&ace[i].Trustee, i == 0 ? first : second);
    }
    rc = SetEntriesInAclW(2, ace, old, &updated);
    if (rc == ERROR_SUCCESS)
        rc = SetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                   NULL, NULL, updated, NULL);
done:
    if (updated) LocalFree(updated);
    if (sd) LocalFree(sd);
    if (rc != ERROR_SUCCESS) fwprintf(stderr, L"fixture.file_acl=%lu\n", rc);
    return rc == ERROR_SUCCESS;
}

static BOOL fixture_environment(wchar_t *buffer, size_t room) {
    const wchar_t *names[] = {L"APPDATA", L"HOMEDRIVE", L"HOMEPATH", L"LOCALAPPDATA",
                              L"SystemDrive", L"SystemRoot", L"TEMP", L"TMP",
                              L"USERPROFILE", L"windir"};
    for (unsigned i = 0; i < _countof(names); i++) {
        wchar_t value[4096];
        DWORD length = GetEnvironmentVariableW(names[i], value, _countof(value));
        if (!length || length >= _countof(value)) return FALSE;
        int written = swprintf_s(buffer, room, L"%ls=%ls", names[i], value);
        if (written < 0 || (size_t)written + 1 >= room) return FALSE;
        room -= (size_t)written + 1;
        buffer += (size_t)written + 1;
    }
    *buffer = L'\0';
    return TRUE;
}

static DWORD launch(const wchar_t *exe, PSID sid, const wchar_t *sid_string,
                    const wchar_t *name, DWORD access) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION process = {0};
    SECURITY_CAPABILITIES capabilities = {0};
    SIZE_T size = 0;
    DWORD result = 104;
    wchar_t cmd[4096], root[MAX_PATH], env[8192] = {0};
    BOOL initialized = FALSE;

    if (!GetWindowsDirectoryW(root, MAX_PATH) ||
        !fixture_environment(env, _countof(env)) ||
        swprintf_s(cmd, _countof(cmd), L"\"%ls\" --client %ls %ls %08lx",
                   exe, sid_string, name, access) < 0)
        return 105;
    InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    if (!size) return 106;
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, size);
    if (!si.lpAttributeList) return 107;
    initialized = InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size);
    if (!initialized) goto done;
    capabilities.AppContainerSid = sid;
    if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                                   &capabilities, sizeof(capabilities), NULL, NULL))
        goto done;
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
                        env, root, &si.StartupInfo, &process)) {
        DWORD rc = GetLastError();
        fwprintf(stderr, L"container.spawn=%lu\n", rc);
        result = 0x20000 | rc;
        goto done;
    }
    if (WaitForSingleObject(process.hProcess, TIMEOUT_MS) == WAIT_OBJECT_0) {
        if (!GetExitCodeProcess(process.hProcess, &result)) result = 108;
    } else {
        TerminateProcess(process.hProcess, 109);
        WaitForSingleObject(process.hProcess, TIMEOUT_MS);
        result = 109;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
done:
    if (initialized) DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    return result;
}

static HANDLE new_pipe(const wchar_t *name, const wchar_t *first, const wchar_t *second,
                       BOOL output, DWORD access) {
    PSECURITY_DESCRIPTOR sd;
    wchar_t acl[768];
    int length = second
        ? swprintf_s(acl, _countof(acl),
            L"D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x%08lx;;;%ls)(A;;0x%08lx;;;%ls)S:(ML;;NW;;;LW)",
            access, first, access, second)
        : swprintf_s(acl, _countof(acl),
            L"D:P(A;;GA;;;SY)(A;;GA;;;OW)(A;;0x%08lx;;;%ls)S:(ML;;NW;;;LW)", access, first);
    if (length < 0 || !ConvertStringSecurityDescriptorToSecurityDescriptorW(
                         acl, SDDL_REVISION_1, &sd, NULL))
        return INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa = {sizeof(sa), sd, FALSE};
    HANDLE server = CreateNamedPipeW(name, FILE_FLAG_FIRST_PIPE_INSTANCE |
        (output ? PIPE_ACCESS_INBOUND : PIPE_ACCESS_OUTBOUND),
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 1024, 1024, 0, &sa);
    DWORD rc = GetLastError();
    LocalFree(sd);
    SetLastError(rc);
    return server;
}

static int observe(const wchar_t *exe, PSID *sid, wchar_t **str, const wchar_t *suffix) {
    wchar_t name[160];
    int pass = 1;
    for (unsigned index = 0; index < 3; index++) {
        BOOL output = index != 0;
        DWORD mask = output ? OUTPUT_ACCESS : INPUT_ACCESS;
        for (unsigned test = 0; test < 4; test++) {
            // A new server for every check. A successful or queued open cannot mask a later result.
            swprintf_s(name, _countof(name), FIXTURE_PREFIX L"%ls-%u-%u", suffix, index, test);
            HANDLE server = new_pipe(name, str[0], test == 0 ? str[1] : NULL, output, mask);
            if (server == INVALID_HANDLE_VALUE) {
                fwprintf(stderr, L"fixture.create_pipe=%lu\n", GetLastError());
                return 0;
            }
            unsigned client = test < 2 ? 1 : 0;
            DWORD result = launch(exe, sid[client], str[client], name,
                                  test == 3 ? mask | FILE_CREATE_PIPE_INSTANCE : mask);
            CloseHandle(server);
            DWORD measured = 0;
            if (result & ACCESS_MEASURED && result < 0x80000000) {
                measured = result & ~ACCESS_MEASURED;
                result = 0;
            }
            DWORD expected = test == 1 || test == 3 ? ERROR_ACCESS_DENIED : 0;
            printf("endpoint=%u test=%u actual=%lu expected=%lu granted=%lu\n",
                   index, test, result, expected, measured);
            fflush(stdout);
            if (result != expected) pass = 0;
            if (!result && test < 3 &&
                ((measured & mask) != mask || (measured & FILE_CREATE_PIPE_INSTANCE))) pass = 0;
            if (result >= 100 && result != ERROR_PIPE_BUSY) return 0;
        }
    }
    return pass;
}

int wmain(int argc, wchar_t **argv) {
    if (argc == 5 && wcscmp(argv[1], L"--client") == 0)
        return child(argv[2], argv[3], wcstoul(argv[4], NULL, 16));
    if (argc != 1) return 2;
    HANDLE token;
    TOKEN_ELEVATION elevation = {0};
    DWORD size = 0, inside_container = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 4;
    BOOL token_ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)
        && GetTokenInformation(token, TokenIsAppContainer, &inside_container, sizeof(inside_container), &size);
    CloseHandle(token);
    if (!token_ok || elevation.TokenIsElevated || inside_container) {
        fwprintf(stderr, L"fixture.requires_ordinary_non_container_host token=%d elevated=%lu appcontainer=%lu\n",
                 token_ok, elevation.TokenIsElevated, inside_container);
        return 4;
    }
    wchar_t exe[4096], names[2][100], suffix[48];
    PSID sid[2] = {NULL, NULL};
    wchar_t *str[2] = {NULL, NULL};
    BOOL created[2] = {FALSE, FALSE};
    int pass = 0;
    GUID id;
    if (!GetModuleFileNameW(NULL, exe, _countof(exe)) ||
        CoCreateGuid(&id) != S_OK ||
        swprintf_s(suffix, _countof(suffix), L"%08lx%04x%04x%04x%08lx%04x",
                   id.Data1, id.Data2, id.Data3, (unsigned)id.Data4[0] * 256u + id.Data4[1],
                   ((unsigned long)id.Data4[2] << 24) | ((unsigned long)id.Data4[3] << 16) |
                   ((unsigned long)id.Data4[4] << 8) | id.Data4[5],
                   (unsigned)id.Data4[6] * 256u + id.Data4[7]) < 0)
        return 3;
    for (unsigned i = 0; i < 2; i++) {
        swprintf_s(names[i], _countof(names[i]), L"mcp-fixture-64173-%ls-%u", suffix, i);
        HRESULT hr = CreateAppContainerProfile(names[i], L"MCP temporary pipe check",
                                               L"Disposable named-pipe test", NULL, 0, &sid[i]);
        created[i] = SUCCEEDED(hr);
        if (FAILED(hr) || !ConvertSidToStringSidW(sid[i], &str[i])) {
            fwprintf(stderr, L"fixture.create_profile=0x%08lx\n", (unsigned long)hr);
            goto out;
        }
    }
    if (EqualSid(sid[0], sid[1]) || !grant_fixture_read(exe, sid[0], sid[1])) goto out;
    pass = observe(exe, sid, str, suffix);
out:
    for (unsigned i = 0; i < 2; i++) {
        if (created[i]) {
            HRESULT hr = DeleteAppContainerProfile(names[i]);
            if (FAILED(hr)) {
                fwprintf(stderr, L"fixture.delete_profile=0x%08lx\n", (unsigned long)hr);
                pass = 0;
            } else {
                printf("fixture.profile_removed=%u\n", i);
            }
        }
        if (str[i]) LocalFree(str[i]);
        if (sid[i]) FreeSid(sid[i]);
    }
    return pass ? 0 : 1;
}

/* Minimal native Win32 path-resolution shim for BloodTest (`bt_keys.Win32PathSys`).
 * Windows calls GetFullPathNameW + GetLongPathNameW directly (no PowerShell/C# spawn).
 * Fails closed (< 0) on ANY error, truncation, invalid UTF-8, or missing path.
 * POSIX builds compile the stub cleanly with zero extra dependencies.
 */
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

int32_t bt_win_long_path(
    const uint8_t *in_utf8,
    size_t in_len,
    uint8_t *out_utf8,
    size_t out_cap
) {
    if (!in_utf8 || in_len == 0 || !out_utf8 || out_cap == 0) {
        return -1;
    }
    int wlen = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)in_utf8, (int)in_len, NULL, 0
    );
    if (wlen <= 0 || wlen > 32767) {
        return -2;
    }
    wchar_t *wsrc = (wchar_t *)HeapAlloc(
        GetProcessHeap(), 0, ((size_t)wlen + 1) * sizeof(wchar_t)
    );
    if (!wsrc) {
        return -3;
    }
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)in_utf8, (int)in_len, wsrc, wlen
        ) <= 0) {
        HeapFree(GetProcessHeap(), 0, wsrc);
        return -4;
    }
    wsrc[wlen] = 0;

    DWORD full_need = GetFullPathNameW(wsrc, 0, NULL, NULL);
    if (full_need == 0 || full_need > 32768) {
        HeapFree(GetProcessHeap(), 0, wsrc);
        return -5;
    }
    wchar_t *wfull = (wchar_t *)HeapAlloc(
        GetProcessHeap(), 0, ((size_t)full_need + 1) * sizeof(wchar_t)
    );
    if (!wfull) {
        HeapFree(GetProcessHeap(), 0, wsrc);
        return -6;
    }
    DWORD full_got = GetFullPathNameW(wsrc, full_need, wfull, NULL);
    HeapFree(GetProcessHeap(), 0, wsrc);
    if (full_got == 0 || full_got >= full_need) {
        HeapFree(GetProcessHeap(), 0, wfull);
        return -7;
    }

    DWORD long_need = GetLongPathNameW(wfull, NULL, 0);
    if (long_need == 0 || long_need > 32768) {
        HeapFree(GetProcessHeap(), 0, wfull);
        return -8;
    }
    wchar_t *wlong = (wchar_t *)HeapAlloc(
        GetProcessHeap(), 0, ((size_t)long_need + 1) * sizeof(wchar_t)
    );
    if (!wlong) {
        HeapFree(GetProcessHeap(), 0, wfull);
        return -9;
    }
    DWORD long_got = GetLongPathNameW(wfull, wlong, long_need);
    HeapFree(GetProcessHeap(), 0, wfull);
    if (long_got == 0 || long_got >= long_need) {
        HeapFree(GetProcessHeap(), 0, wlong);
        return -10;
    }

    int u8len = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, wlong, (int)long_got, NULL, 0, NULL, NULL
    );
    if (u8len <= 0 || (size_t)u8len > out_cap) {
        HeapFree(GetProcessHeap(), 0, wlong);
        return -11;
    }
    int written = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, wlong, (int)long_got, (char *)out_utf8, (int)out_cap, NULL, NULL
    );
    HeapFree(GetProcessHeap(), 0, wlong);
    if (written <= 0) {
        return -12;
    }
    return (int32_t)written;
}

int32_t bt_win_remove_file(
    const uint8_t *path_utf8,
    size_t path_len
) {
    if (!path_utf8 || path_len == 0) {
        return -1;
    }
    int wlen = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)path_utf8, (int)path_len, NULL, 0
    );
    if (wlen <= 0 || wlen > 32767) {
        return -2;
    }
    wchar_t *wpath = (wchar_t *)HeapAlloc(
        GetProcessHeap(), 0, ((size_t)wlen + 1) * sizeof(wchar_t)
    );
    if (!wpath) {
        return -3;
    }
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)path_utf8, (int)path_len, wpath, wlen
        ) <= 0) {
        HeapFree(GetProcessHeap(), 0, wpath);
        return -4;
    }
    wpath[wlen] = 0;

    BOOL ok = DeleteFileW(wpath);
    DWORD err = ok ? 0 : GetLastError();
    HeapFree(GetProcessHeap(), 0, wpath);
    if (ok) {
        return 0;
    }
    if (err == 0 || err > 2147483647U) {
        return -5;
    }
    return (int32_t)err;
}

int32_t bt_win_probe_read_error(
    const uint8_t *path_utf8,
    size_t path_len
) {
    if (!path_utf8 || path_len == 0) {
        return -1;
    }
    int wlen = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)path_utf8, (int)path_len, NULL, 0
    );
    if (wlen <= 0 || wlen > 32767) {
        return -2;
    }
    wchar_t *wpath = (wchar_t *)HeapAlloc(
        GetProcessHeap(), 0, ((size_t)wlen + 1) * sizeof(wchar_t)
    );
    if (!wpath) {
        return -3;
    }
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)path_utf8, (int)path_len, wpath, wlen
        ) <= 0) {
        HeapFree(GetProcessHeap(), 0, wpath);
        return -4;
    }
    wpath[wlen] = 0;

    HANDLE h = CreateFileW(
        wpath,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    DWORD err = (h == INVALID_HANDLE_VALUE) ? GetLastError() : 0;
    HeapFree(GetProcessHeap(), 0, wpath);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
        return 0;
    }
    if (err == 0 || err > 2147483647U) {
        return -5;
    }
    return (int32_t)err;
}
#else
int32_t bt_win_long_path(
    const uint8_t *in_utf8,
    size_t in_len,
    uint8_t *out_utf8,
    size_t out_cap
) {
    (void)in_utf8;
    (void)in_len;
    (void)out_utf8;
    (void)out_cap;
    return -99;
}

int32_t bt_win_remove_file(
    const uint8_t *path_utf8,
    size_t path_len
) {
    (void)path_utf8;
    (void)path_len;
    return -99;
}

int32_t bt_win_probe_read_error(
    const uint8_t *path_utf8,
    size_t path_len
) {
    (void)path_utf8;
    (void)path_len;
    return -99;
}
#endif

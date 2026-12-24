#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#pragma intrinsic(_ReturnAddress)

// Сохраняем точное mangled-имя экспорта из dumpbin
#pragma comment(linker, "/EXPORT:?getGameTokenInterface@@YAPEAVIGameTokenInterface@@PEAX_K@Z=getGameTokenInterface")

namespace {

constexpr bool kFlushEachLine = true;

HMODULE g_Module = nullptr;
CRITICAL_SECTION g_LogCs;
bool g_CsInitialized = false;
HANDLE g_LogFile = INVALID_HANDLE_VALUE;
std::string g_ActiveLogPath;

using AuxArg = uint64_t;

std::string GetModuleDirLogPath() {
    char buf[MAX_PATH] = {0};
    const DWORD len = GetModuleFileNameA(g_Module, buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::string full(buf);
        const size_t slash = full.find_last_of("\\/");
        if (slash != std::string::npos) {
            return full.substr(0, slash + 1) + "uplay_aux_r1_loader64_stub.log";
        }
    }
    return "uplay_aux_r1_loader64_stub.log";
}

std::string GetTempLogPath() {
    char tempDir[MAX_PATH] = {0};
    const DWORD len = GetTempPathA(MAX_PATH, tempDir);
    if (len > 0 && len < MAX_PATH) {
        std::string path(tempDir);
        if (!path.empty() && path.back() != '\\' && path.back() != '/') {
            path.push_back('\\');
        }
        return path + "uplay_aux_r1_loader64_stub.log";
    }
    return "uplay_aux_r1_loader64_stub.log";
}

HANDLE OpenLogFileInternal(const std::string& path) {
    return CreateFileA(
        path.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
}

bool TryReadAsciiHint(AuxArg val, char* outBuf, size_t outSize) {
    if (outSize < 2 || val < 0x10000ULL) {
        return false;
    }

    __try {
        const char* p = reinterpret_cast<const char*>(static_cast<uintptr_t>(val));
        size_t i = 0;
        for (; i + 1 < outSize; ++i) {
            const unsigned char ch = static_cast<unsigned char>(p[i]);
            if (ch == 0) {
                break;
            }
            if ((ch < 0x20 || ch > 0x7E) && ch != '\t') {
                return false;
            }
            outBuf[i] = static_cast<char>(ch);
        }
        outBuf[i] = '\0';
        return i >= 2;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void WriteLineLocked(const char* line) {
    OutputDebugStringA(line);

    if (!g_CsInitialized) {
        return;
    }

    EnterCriticalSection(&g_LogCs);
    if (g_LogFile != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        const DWORD len = static_cast<DWORD>(std::strlen(line));
        if (WriteFile(g_LogFile, line, len, &written, nullptr) && kFlushEachLine) {
            FlushFileBuffers(g_LogFile);
        }
    }
    LeaveCriticalSection(&g_LogCs);
}

void InitLogger() {
    InitializeCriticalSection(&g_LogCs);
    g_CsInitialized = true;

    const std::string primaryPath = GetModuleDirLogPath();
    g_LogFile = OpenLogFileInternal(primaryPath);
    g_ActiveLogPath = primaryPath;

    if (g_LogFile == INVALID_HANDLE_VALUE) {
        const std::string fallbackPath = GetTempLogPath();
        g_LogFile = OpenLogFileInternal(fallbackPath);
        g_ActiveLogPath = fallbackPath;
    }
}

void CloseLogger() {
    if (!g_CsInitialized) {
        return;
    }
    EnterCriticalSection(&g_LogCs);
    if (g_LogFile != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_LogFile);
        CloseHandle(g_LogFile);
        g_LogFile = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&g_LogCs);
    DeleteCriticalSection(&g_LogCs);
    g_CsInitialized = false;
}

void LogCallWithRet(
    const char* funcName,
    uintptr_t retAddr,
    AuxArg a = 0,
    AuxArg b = 0,
    AuxArg c = 0,
    AuxArg d = 0
) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    char strHint[64] = {0};
    const bool hasStrA = TryReadAsciiHint(a, strHint, sizeof(strHint));

    char line[512];
    if (hasStrA) {
        std::snprintf(
            line,
            sizeof(line),
            "[%02u:%02u:%02u.%03u] [pid:%lu tid:%lu] [ret:0x%llX] %s(0x%llX [\"%s\"], 0x%llX, 0x%llX, 0x%llX)\r\n",
            st.wHour,
            st.wMinute,
            st.wSecond,
            st.wMilliseconds,
            static_cast<unsigned long>(GetCurrentProcessId()),
            static_cast<unsigned long>(GetCurrentThreadId()),
            static_cast<unsigned long long>(retAddr),
            funcName,
            static_cast<unsigned long long>(a),
            strHint,
            static_cast<unsigned long long>(b),
            static_cast<unsigned long long>(c),
            static_cast<unsigned long long>(d)
        );
    } else {
        std::snprintf(
            line,
            sizeof(line),
            "[%02u:%02u:%02u.%03u] [pid:%lu tid:%lu] [ret:0x%llX] %s(0x%llX, 0x%llX, 0x%llX, 0x%llX)\r\n",
            st.wHour,
            st.wMinute,
            st.wSecond,
            st.wMilliseconds,
            static_cast<unsigned long>(GetCurrentProcessId()),
            static_cast<unsigned long>(GetCurrentThreadId()),
            static_cast<unsigned long long>(retAddr),
            funcName,
            static_cast<unsigned long long>(a),
            static_cast<unsigned long long>(b),
            static_cast<unsigned long long>(c),
            static_cast<unsigned long long>(d)
        );
    }

    WriteLineLocked(line);
}

void LogMessage(const char* tag, const char* msg) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[512];
    std::snprintf(
        line,
        sizeof(line),
        "[%02u:%02u:%02u.%03u] [pid:%lu tid:%lu] [%s] %s\r\n",
        st.wHour,
        st.wMinute,
        st.wSecond,
        st.wMilliseconds,
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(GetCurrentThreadId()),
        tag,
        msg
    );

    WriteLineLocked(line);
}

// Заглушка интерфейса IGameTokenInterface (если вызывающий код разыменует vtable)
struct DummyGameTokenVtbl {
    void* methods[16];
};

struct DummyGameTokenInterface {
    DummyGameTokenVtbl* vtbl;
};

DummyGameTokenVtbl g_DummyVtbl = { { nullptr } };
DummyGameTokenInterface g_DummyTokenInterface = { &g_DummyVtbl };

} // namespace

#define LOG_THIS_CALL(name, a, b, c, d) \
    LogCallWithRet(name, reinterpret_cast<uintptr_t>(_ReturnAddress()), (a), (b), (c), (d))

extern "C" {

// Сигнатура из dumpbin: IGameTokenInterface* getGameTokenInterface(void* arg0, uint64_t arg1)
void* getGameTokenInterface(void* arg0, uint64_t arg1) {
    LOG_THIS_CALL(
        "getGameTokenInterface",
        reinterpret_cast<AuxArg>(arg0),
        static_cast<AuxArg>(arg1),
        0,
        0
    );

    // Если при вызове методов интерфейса возникнет краш из-за nullptr в vtable,
    // можно вернуть nullptr или исследовать vtable в отладчике/дизассемблере.
    return &g_DummyTokenInterface;
}

} // extern "C"

BOOL WINAPI DllMain(HMODULE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        g_Module = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
        InitLogger();
        LogMessage("LIFECYCLE", ("DLL_PROCESS_ATTACH log=" + g_ActiveLogPath).c_str());
        LogCallWithRet(
            "DLL_PROCESS_ATTACH",
            reinterpret_cast<uintptr_t>(_ReturnAddress()),
            reinterpret_cast<AuxArg>(hinstDLL)
        );
        break;
    case DLL_PROCESS_DETACH:
        LogCallWithRet(
            "DLL_PROCESS_DETACH",
            reinterpret_cast<uintptr_t>(_ReturnAddress()),
            reinterpret_cast<AuxArg>(hinstDLL)
        );
        CloseLogger();
        break;
    }
    return TRUE;
}
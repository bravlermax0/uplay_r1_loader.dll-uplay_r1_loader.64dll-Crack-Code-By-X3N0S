#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

HMODULE g_hModule = nullptr;
CRITICAL_SECTION g_LogCs;
bool g_CsInitialized = false;
HANDLE g_hLogFile = INVALID_HANDLE_VALUE;

// Типовые заглушки данных для эмуляции
static char g_FakeUserId[]   = "00000000-0000-0000-0000-000000000001";
static char g_FakeUserName[] = "Player";
static char g_FakeTicket[]   = "EMU_UPC_TICKET_TOKEN_OK";
static char g_FakeLanguage[] = "en-US";
static uint32_t g_FakeUserFlag = 1;

struct FakeUpcUser {
    const char* userId;       // +0x00 -> копируется в [rdi+20h] и [rdi+50h]
    const char* userName;     // +0x08 -> копируется в [rdi+80h]
    uint64_t    reserved10;   // +0x10
    const uint32_t* flagPtr;  // +0x18 -> копируется в [rdi+0B0h]
};

static FakeUpcUser g_FakeUserStruct{
    g_FakeUserId,
    g_FakeUserName,
    0,
    &g_FakeUserFlag
};

using UpcArg = uint64_t;
using UpcUserCallback = void(__fastcall*)(uint32_t status, void* context);

std::string GetModuleDirLogPath() {
    char buf[MAX_PATH] = {0};
    DWORD len = GetModuleFileNameA(g_hModule, buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::string fullPath(buf);
        const size_t pos = fullPath.find_last_of("\\/");
        if (pos != std::string::npos) {
            return fullPath.substr(0, pos + 1) + "upc_r2_loader64.log";
        }
    }
    return "upc_r2_loader64.log";
}

void InitLog() {
    InitializeCriticalSection(&g_LogCs);
    g_CsInitialized = true;

    const std::string logPath = GetModuleDirLogPath();
    g_hLogFile = CreateFileA(
        logPath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
}

void CloseLog() {
    if (!g_CsInitialized) {
        return;
    }
    EnterCriticalSection(&g_LogCs);
    if (g_hLogFile != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_hLogFile);
        CloseHandle(g_hLogFile);
        g_hLogFile = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&g_LogCs);
    DeleteCriticalSection(&g_LogCs);
    g_CsInitialized = false;
}

void WriteRawLine(const char* line) {
    OutputDebugStringA(line);

    if (!g_CsInitialized) {
        return;
    }

    EnterCriticalSection(&g_LogCs);
    if (g_hLogFile != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        const DWORD toWrite = static_cast<DWORD>(std::strlen(line));
        WriteFile(g_hLogFile, line, toWrite, &written, nullptr);
    }
    LeaveCriticalSection(&g_LogCs);
}

void LogCall(const char* name, uint64_t a = 0, uint64_t b = 0, uint64_t c = 0, uint64_t d = 0, uint64_t e = 0) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[480];
    std::snprintf(
        line,
        sizeof(line),
        "[%02u:%02u:%02u.%03u] [tid:%lu] %s (a=0x%llX, b=0x%llX, c=0x%llX, d=0x%llX, e=0x%llX)\r\n",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        static_cast<unsigned long>(GetCurrentThreadId()),
        name,
        static_cast<unsigned long long>(a),
        static_cast<unsigned long long>(b),
        static_cast<unsigned long long>(c),
        static_cast<unsigned long long>(d),
        static_cast<unsigned long long>(e)
    );
    WriteRawLine(line);
}

LONG WINAPI CrashFilter(EXCEPTION_POINTERS* ep) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    const DWORD code = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionCode : 0;
    const void* addr = (ep && ep->ExceptionRecord) ? ep->ExceptionRecord->ExceptionAddress : nullptr;

    char line[320];
    std::snprintf(
        line,
        sizeof(line),
        "[%02u:%02u:%02u.%03u] [tid:%lu] EXCEPTION code=0x%08lX addr=%p\r\n",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        static_cast<unsigned long>(GetCurrentThreadId()),
        static_cast<unsigned long>(code),
        addr
    );
    WriteRawLine(line);
    if (g_CsInitialized && g_hLogFile != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_hLogFile);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

// Безопасная запись указателя в выходной параметр, если он валиден
void TryWritePtr(uint64_t outPtrAddr, const void* value) {
    if (outPtrAddr != 0 && !IsBadWritePtr(reinterpret_cast<void*>(outPtrAddr), sizeof(void*))) {
        *reinterpret_cast<const void**>(outPtrAddr) = value;
    }
}

} // namespace

#define UPC_STUB_RET0(fn) \
    extern "C" __declspec(dllexport) int64_t fn( \
        UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, \
        UpcArg d = 0, UpcArg e = 0, UpcArg f = 0 \
    ) { \
        (void)f; \
        LogCall(#fn, a, b, c, d, e); \
        return 0; \
    }

#define UPC_STUB_VOID(fn) \
    extern "C" __declspec(dllexport) void fn( \
        UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, \
        UpcArg d = 0, UpcArg e = 0, UpcArg f = 0 \
    ) { \
        (void)f; \
        LogCall(#fn, a, b, c, d, e); \
    }

extern "C" {

__declspec(dllexport) int64_t UPC_Init(uint32_t version, uint32_t appId) {
    LogCall("UPC_Init", version, appId);
    return 0;
}

__declspec(dllexport) int64_t UPC_Uninit(UpcArg a = 0) {
    LogCall("UPC_Uninit", a);
    return 0;
}

__declspec(dllexport) void UPC_Update(UpcArg a = 0) {
    (void)a;
}

__declspec(dllexport) void* UPC_ContextCreate(UpcArg a = 0) {
    LogCall("UPC_ContextCreate", a);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(0x1));
}

__declspec(dllexport) int64_t UPC_ContextFree(void* ctx) {
    LogCall("UPC_ContextFree", reinterpret_cast<uintptr_t>(ctx));
    return 0;
}

__declspec(dllexport) const char* UPC_ErrorToString(int64_t err) {
    LogCall("UPC_ErrorToString", static_cast<uint64_t>(err));
    return "OK";
}

__declspec(dllexport) int64_t UPC_IdGet(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    LogCall("UPC_IdGet", a, b, c, d);
    TryWritePtr(b, g_FakeUserId);
    TryWritePtr(c, g_FakeUserId);
    return 0;
}

__declspec(dllexport) int64_t UPC_IdGet_Extended(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    LogCall("UPC_IdGet_Extended", a, b, c, d);
    TryWritePtr(b, g_FakeUserId);
    TryWritePtr(c, g_FakeUserId);
    return 0;
}

__declspec(dllexport) int64_t UPC_NameGet(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    LogCall("UPC_NameGet", a, b, c, d);
    TryWritePtr(b, g_FakeUserName);
    TryWritePtr(c, g_FakeUserName);
    return 0;
}

__declspec(dllexport) int64_t UPC_NameGet_Extended(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    LogCall("UPC_NameGet_Extended", a, b, c, d);
    TryWritePtr(b, g_FakeUserName);
    TryWritePtr(c, g_FakeUserName);
    return 0;
}

__declspec(dllexport) int64_t UPC_UserGet(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0, UpcArg e = 0) {
    LogCall("UPC_UserGet", a, b, c, d, e);

    // c (r8) = указатель [rbx+18h] на структуру пользователя
    TryWritePtr(c, &g_FakeUserStruct);

    // d (r9) = коллбэк sub_140C1E530, e ([rsp+20h]) = контекст игры rbx
    if (d != 0 && !IsBadCodePtr(reinterpret_cast<FARPROC>(static_cast<uintptr_t>(d)))) {
        auto cb = reinterpret_cast<UpcUserCallback>(static_cast<uintptr_t>(d));
        cb(0, reinterpret_cast<void*>(static_cast<uintptr_t>(e)));
    }

    return 0;
}

__declspec(dllexport) int64_t UPC_TicketGet(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    LogCall("UPC_TicketGet", a, b, c, d);
    TryWritePtr(b, g_FakeTicket);
    TryWritePtr(c, g_FakeTicket);
    return 0;
}

__declspec(dllexport) int64_t UPC_TicketGet_Extended(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    LogCall("UPC_TicketGet_Extended", a, b, c, d);
    // b (rdx) = [rbx+180h]
    TryWritePtr(b, g_FakeTicket);
    return 0;
}

__declspec(dllexport) int64_t UPC_InstallLanguageGet(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    LogCall("UPC_InstallLanguageGet", a, b, c, d);
    TryWritePtr(b, g_FakeLanguage);
    TryWritePtr(c, g_FakeLanguage);
    return 0;
}

__declspec(dllexport) int64_t UPC_InstallLanguageGet_Extended(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    LogCall("UPC_InstallLanguageGet_Extended", a, b, c, d);
    TryWritePtr(b, g_FakeLanguage);
    TryWritePtr(c, g_FakeLanguage);
    return 0;
}

__declspec(dllexport) int64_t UPC_EventNextPoll(UpcArg a = 0, UpcArg b = 0, UpcArg c = 0, UpcArg d = 0) {
    (void)a; (void)b; (void)c; (void)d;
    return 0;
}

UPC_STUB_RET0(UPC_AchievementImageFree)
UPC_STUB_RET0(UPC_AchievementImageGet)
UPC_STUB_RET0(UPC_AchievementListFree)
UPC_STUB_RET0(UPC_AchievementListGet)
UPC_STUB_RET0(UPC_AchievementUnlock)
UPC_STUB_RET0(UPC_ApplicationIdGet)
UPC_STUB_VOID(UPC_AvatarFree)
UPC_STUB_RET0(UPC_AvatarGet)
UPC_STUB_RET0(UPC_BlacklistAdd)
UPC_STUB_RET0(UPC_BlacklistHas)
UPC_STUB_RET0(UPC_BlacklistHas_Extended)
UPC_STUB_RET0(UPC_CPUScoreGet)
UPC_STUB_RET0(UPC_Cancel)
UPC_STUB_RET0(UPC_EmailGet)
UPC_STUB_RET0(UPC_EmailGet_Extended)
UPC_STUB_RET0(UPC_EventNextPeek)
UPC_STUB_RET0(UPC_EventRegisterHandler)
UPC_STUB_RET0(UPC_FriendAdd)
UPC_STUB_RET0(UPC_FriendCheck)
UPC_STUB_RET0(UPC_FriendCheck_Extended)
UPC_STUB_VOID(UPC_FriendListFree)
UPC_STUB_RET0(UPC_FriendListGet)
UPC_STUB_RET0(UPC_FriendRemove)
UPC_STUB_RET0(UPC_GPUScoreGet)
UPC_STUB_VOID(UPC_InstallChunkListFree)
UPC_STUB_RET0(UPC_InstallChunkListGet)
UPC_STUB_RET0(UPC_InstallChunksOrderUpdate)
UPC_STUB_RET0(UPC_InstallChunksOrderUpdate_Extended)
UPC_STUB_RET0(UPC_InstallChunksPresenceCheck)
UPC_STUB_RET0(UPC_LaunchApp)
UPC_STUB_RET0(UPC_MultiplayerInvite)
UPC_STUB_RET0(UPC_MultiplayerInviteAnswer)
UPC_STUB_RET0(UPC_MultiplayerSessionClear)
UPC_STUB_RET0(UPC_MultiplayerSessionClear_Extended)
UPC_STUB_VOID(UPC_MultiplayerSessionFree)
UPC_STUB_RET0(UPC_MultiplayerSessionGet)
UPC_STUB_RET0(UPC_MultiplayerSessionSet)
UPC_STUB_RET0(UPC_MultiplayerSessionSet_Extended)
UPC_STUB_RET0(UPC_OverlayBrowserUrlShow)
UPC_STUB_RET0(UPC_OverlayFriendInvitationShow)
UPC_STUB_RET0(UPC_OverlayFriendInvitationShow_Extended)
UPC_STUB_VOID(UPC_OverlayFriendSelectionFree)
UPC_STUB_RET0(UPC_OverlayFriendSelectionShow)
UPC_STUB_RET0(UPC_OverlayMicroAppShow)
UPC_STUB_RET0(UPC_OverlayNotificationShow)
UPC_STUB_RET0(UPC_OverlayNotificationShow_Extended)
UPC_STUB_RET0(UPC_OverlayShow)
UPC_STUB_RET0(UPC_ProductConsume)
UPC_STUB_VOID(UPC_ProductConsumeSignatureFree)
UPC_STUB_VOID(UPC_ProductListFree)
UPC_STUB_RET0(UPC_ProductListGet)
UPC_STUB_RET0(UPC_RichPresenceSet)
UPC_STUB_RET0(UPC_RichPresenceSet_Extended)
UPC_STUB_RET0(UPC_ShowBrowserUrl)
UPC_STUB_RET0(UPC_StorageFileClose)
UPC_STUB_RET0(UPC_StorageFileDelete)
UPC_STUB_VOID(UPC_StorageFileListFree)
UPC_STUB_RET0(UPC_StorageFileListGet)
UPC_STUB_RET0(UPC_StorageFileOpen)
UPC_STUB_RET0(UPC_StorageFileRead)
UPC_STUB_RET0(UPC_StorageFileWrite)
UPC_STUB_RET0(UPC_StoreCheckout)
UPC_STUB_RET0(UPC_StoreIsEnabled)
UPC_STUB_RET0(UPC_StoreIsEnabled_Extended)
UPC_STUB_RET0(UPC_StoreLanguageSet)
UPC_STUB_RET0(UPC_StorePartnerGet)
UPC_STUB_RET0(UPC_StorePartnerGet_Extended)
UPC_STUB_RET0(UPC_StoreProductDetailsShow)
UPC_STUB_VOID(UPC_StoreProductListFree)
UPC_STUB_RET0(UPC_StoreProductListGet)
UPC_STUB_RET0(UPC_StoreProductsShow)
UPC_STUB_VOID(UPC_StreamingCurrentUserCountryFree)
UPC_STUB_RET0(UPC_StreamingCurrentUserCountryGet)
UPC_STUB_RET0(UPC_StreamingDeviceTypeGet)
UPC_STUB_RET0(UPC_StreamingInputGamepadTypeGet)
UPC_STUB_RET0(UPC_StreamingInputTypeGet)
UPC_STUB_RET0(UPC_StreamingNetworkDelayForInputGet)
UPC_STUB_RET0(UPC_StreamingNetworkDelayForVideoGet)
UPC_STUB_RET0(UPC_StreamingNetworkDelayRoundtripGet)
UPC_STUB_VOID(UPC_StreamingResolutionFree)
UPC_STUB_RET0(UPC_StreamingResolutionGet)
UPC_STUB_RET0(UPC_StreamingTypeGet)
UPC_STUB_VOID(UPC_UserFree)
UPC_STUB_RET0(UPC_UserPlayedWithAdd)
UPC_STUB_RET0(UPC_UserPlayedWithAdd_Extended)

} // extern "C"

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    switch (fdwReason) {
    case DLL_PROCESS_ATTACH:
        g_hModule = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
        InitLog();
        SetUnhandledExceptionFilter(CrashFilter);
        LogCall("DLL_PROCESS_ATTACH", reinterpret_cast<uintptr_t>(hinstDLL));
        break;
    case DLL_PROCESS_DETACH:
        LogCall("DLL_PROCESS_DETACH", reinterpret_cast<uintptr_t>(hinstDLL));
        CloseLog();
        break;
    }
    return TRUE;
}
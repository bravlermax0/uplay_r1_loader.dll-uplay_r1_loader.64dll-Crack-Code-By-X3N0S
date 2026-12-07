#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#pragma intrinsic(_ReturnAddress)

namespace {

// Настройки логирования
constexpr bool kFlushEachLine = true;          // Надёжнее при крашах; можно поставить false для скорости
constexpr uint64_t kPollLogInterval = 1000;   // 0 = не логировать Update/Peek/GetNextEvent, N = раз в N вызовов

// Строки для функций профиля, языка и тикета (должны жить всё время работы DLL)
constexpr const char* kStubUsername  = "Player";
constexpr const char* kStubPassword  = "password";
constexpr const char* kStubEmail     = "player@example.com";
constexpr const char* kStubAccountId = "10000000-0000-0000-0000-000000000001";
constexpr const char* kStubTicket    = "DEFAULT_TICKET";
constexpr const char* kStubLanguage  = "en-US";

HMODULE g_Module = nullptr;
CRITICAL_SECTION g_LogCs;
bool g_CsInitialized = false;
HANDLE g_LogFile = INVALID_HANDLE_VALUE;
std::string g_ActiveLogPath;

volatile uint64_t g_UpdateCount = 0;
volatile uint64_t g_PeekCount = 0;
volatile uint64_t g_GetEventCount = 0;

using UplayArg = uint64_t;

std::string GetModuleDirLogPath() {
    char buf[MAX_PATH] = {0};
    const DWORD len = GetModuleFileNameA(g_Module, buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::string full(buf);
        const size_t slash = full.find_last_of("\\/");
        if (slash != std::string::npos) {
            return full.substr(0, slash + 1) + "uplay_r1_loader_stub.log";
        }
    }
    return "uplay_r1_loader_stub.log";
}

std::string GetTempLogPath() {
    char tempDir[MAX_PATH] = {0};
    const DWORD len = GetTempPathA(MAX_PATH, tempDir);
    if (len > 0 && len < MAX_PATH) {
        std::string path(tempDir);
        if (!path.empty() && path.back() != '\\' && path.back() != '/') {
            path.push_back('\\');
        }
        return path + "uplay_r1_loader_stub.log";
    }
    return "uplay_r1_loader_stub.log";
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

// Безопасная попытка прочитать ASCII-строку по адресу, если аргумент похож на указатель
bool TryReadAsciiHint(UplayArg val, char* outBuf, size_t outSize) {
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
    UplayArg a = 0,
    UplayArg b = 0,
    UplayArg c = 0,
    UplayArg d = 0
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

} // namespace

#define LOG_THIS_CALL(name, a, b, c, d) \
    LogCallWithRet(name, reinterpret_cast<uintptr_t>(_ReturnAddress()), (a), (b), (c), (d))

#define UPLAY_STUB_RET0(name) \
    extern "C" __declspec(dllexport) int64_t name( \
        UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0 \
    ) { \
        LOG_THIS_CALL(#name, a, b, c, d); \
        return 0; \
    }

#define UPLAY_STUB_VOID(name) \
    extern "C" __declspec(dllexport) void name( \
        UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0 \
    ) { \
        LOG_THIS_CALL(#name, a, b, c, d); \
    }

extern "C" {

// Горячий цикл: можно полностью отключить (kPollLogInterval = 0) или логировать каждый N-й вызов
__declspec(dllexport) int64_t UPLAY_Update(UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0) {
    const uint64_t n = ++g_UpdateCount;
    if (kPollLogInterval > 0 && (n == 1 || n % kPollLogInterval == 0)) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "count=%llu", static_cast<unsigned long long>(n));
        LogMessage("POLL", ("UPLAY_Update " + std::string(buf)).c_str());
    }
    (void)a; (void)b; (void)c; (void)d;
    return 0;
}

__declspec(dllexport) int64_t UPLAY_PeekNextEvent(UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0) {
    const uint64_t n = ++g_PeekCount;
    if (kPollLogInterval > 0 && (n == 1 || n % kPollLogInterval == 0)) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "count=%llu", static_cast<unsigned long long>(n));
        LogMessage("POLL", ("UPLAY_PeekNextEvent " + std::string(buf)).c_str());
    }
    (void)a; (void)b; (void)c; (void)d;
    return 0;
}

__declspec(dllexport) int64_t UPLAY_GetNextEvent(UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0) {
    const uint64_t n = ++g_GetEventCount;
    if (kPollLogInterval > 0 && (n == 1 || n % kPollLogInterval == 0)) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "count=%llu", static_cast<unsigned long long>(n));
        LogMessage("POLL", ("UPLAY_GetNextEvent " + std::string(buf)).c_str());
    }
    (void)a; (void)b; (void)c; (void)d;
    return 0;
}

// Сообщаем вызывающему коду, что асинхронная операция завершена
__declspec(dllexport) int64_t UPLAY_HasOverlappedOperationCompleted(
    UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0
) {
    LOG_THIS_CALL("UPLAY_HasOverlappedOperationCompleted", a, b, c, d);
    return 1;
}

// Функции профиля, языка и тикета (возвращают const char* в RAX)
__declspec(dllexport) const char* UPLAY_USER_GetUsernameUtf8(
    UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0
) {
    LOG_THIS_CALL("UPLAY_USER_GetUsernameUtf8", a, b, c, d);
    return kStubUsername;
}

__declspec(dllexport) const char* UPLAY_USER_GetPasswordUtf8(
    UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0
) {
    LOG_THIS_CALL("UPLAY_USER_GetPasswordUtf8", a, b, c, d);
    return kStubPassword;
}

__declspec(dllexport) const char* UPLAY_USER_GetEmailUtf8(
    UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0
) {
    LOG_THIS_CALL("UPLAY_USER_GetEmailUtf8", a, b, c, d);
    return kStubEmail;
}

__declspec(dllexport) const char* UPLAY_USER_GetAccountIdUtf8(
    UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0
) {
    LOG_THIS_CALL("UPLAY_USER_GetAccountIdUtf8", a, b, c, d);
    return kStubAccountId;
}

__declspec(dllexport) const char* UPLAY_USER_GetTicketUtf8(
    UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0
) {
    LOG_THIS_CALL("UPLAY_USER_GetTicketUtf8", a, b, c, d);
    return kStubTicket;
}

__declspec(dllexport) const char* UPLAY_USER_GetNameUtf8(
    UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0
) {
    LOG_THIS_CALL("UPLAY_USER_GetNameUtf8", a, b, c, d);
    return kStubUsername;
}

__declspec(dllexport) const char* UPLAY_INSTALLER_GetLanguageUtf8(
    UplayArg a = 0, UplayArg b = 0, UplayArg c = 0, UplayArg d = 0
) {
    LOG_THIS_CALL("UPLAY_INSTALLER_GetLanguageUtf8", a, b, c, d);
    return kStubLanguage;
}

// Остальные экспорты из .def
UPLAY_STUB_RET0(UPLAY_ACH_EarnAchievement)
UPLAY_STUB_RET0(UPLAY_ACH_GetAchievementImage)
UPLAY_STUB_RET0(UPLAY_ACH_GetAchievements)
UPLAY_STUB_VOID(UPLAY_ACH_ReleaseAchievementImage)
UPLAY_STUB_VOID(UPLAY_ACH_ReleaseAchievementList)
UPLAY_STUB_RET0(UPLAY_ACH_Write)
UPLAY_STUB_RET0(UPLAY_AVATAR_Get)
UPLAY_STUB_VOID(UPLAY_AVATAR_Release)
UPLAY_STUB_RET0(UPLAY_FRIENDS_AddPlayedWith)
UPLAY_STUB_RET0(UPLAY_FRIENDS_AddToBlackList)
UPLAY_STUB_RET0(UPLAY_FRIENDS_GetFriendList)
UPLAY_STUB_RET0(UPLAY_FRIENDS_Init)
UPLAY_STUB_RET0(UPLAY_FRIENDS_InviteToGame)
UPLAY_STUB_RET0(UPLAY_FRIENDS_IsBlackListed)
UPLAY_STUB_RET0(UPLAY_FRIENDS_IsFriend)
UPLAY_STUB_RET0(UPLAY_FRIENDS_RemoveFriendship)
UPLAY_STUB_RET0(UPLAY_FRIENDS_RemoveFromBlackList)
UPLAY_STUB_RET0(UPLAY_FRIENDS_RequestFriendship)
UPLAY_STUB_RET0(UPLAY_FRIENDS_RespondToGameInvite)
UPLAY_STUB_RET0(UPLAY_FRIENDS_ShowFriendSelectionUI)
UPLAY_STUB_RET0(UPLAY_FRIENDS_ShowInviteFriendsToGameUI)
UPLAY_STUB_RET0(UPLAY_GetLastError)
UPLAY_STUB_RET0(UPLAY_GetOverlappedOperationResult)
UPLAY_STUB_RET0(UPLAY_INSTALLER_AreChunksInstalled)
UPLAY_STUB_RET0(UPLAY_INSTALLER_GetChunkIdsFromTag)
UPLAY_STUB_RET0(UPLAY_INSTALLER_GetChunks)
UPLAY_STUB_RET0(UPLAY_INSTALLER_Init)
UPLAY_STUB_VOID(UPLAY_INSTALLER_ReleaseChunkIdList)
UPLAY_STUB_RET0(UPLAY_INSTALLER_UpdateInstallOrder)
UPLAY_STUB_RET0(UPLAY_METADATA_ClearContinuousTag)
UPLAY_STUB_RET0(UPLAY_METADATA_SetContinuousTag)
UPLAY_STUB_RET0(UPLAY_METADATA_SetSingleEventTag)
UPLAY_STUB_RET0(UPLAY_OPTIONS_Apply)
UPLAY_STUB_RET0(UPLAY_OPTIONS_Close)
UPLAY_STUB_RET0(UPLAY_OPTIONS_Enumerate)
UPLAY_STUB_RET0(UPLAY_OPTIONS_Get)
UPLAY_STUB_RET0(UPLAY_OPTIONS_Open)
UPLAY_STUB_VOID(UPLAY_OPTIONS_ReleaseKeyValueList)
UPLAY_STUB_RET0(UPLAY_OPTIONS_Set)
UPLAY_STUB_RET0(UPLAY_OPTIONS_SetInGameState)
UPLAY_STUB_RET0(UPLAY_OVERLAY_SetShopUrl)
UPLAY_STUB_RET0(UPLAY_OVERLAY_Show)
UPLAY_STUB_RET0(UPLAY_OVERLAY_ShowBrowserUrl)
UPLAY_STUB_RET0(UPLAY_OVERLAY_ShowNotification)
UPLAY_STUB_RET0(UPLAY_OVERLAY_ShowShopUrl)
UPLAY_STUB_RET0(UPLAY_PARTY_GetFullMemberList)
UPLAY_STUB_RET0(UPLAY_PARTY_GetId)
UPLAY_STUB_RET0(UPLAY_PARTY_GetInGameMemberList)
UPLAY_STUB_RET0(UPLAY_PARTY_Init)
UPLAY_STUB_RET0(UPLAY_PARTY_InvitePartyToGame)
UPLAY_STUB_RET0(UPLAY_PARTY_InviteToParty)
UPLAY_STUB_RET0(UPLAY_PARTY_IsInParty)
UPLAY_STUB_RET0(UPLAY_PARTY_IsPartyLeader)
UPLAY_STUB_RET0(UPLAY_PARTY_PromoteToLeader)
UPLAY_STUB_RET0(UPLAY_PARTY_RespondToGameInvite)
UPLAY_STUB_RET0(UPLAY_PARTY_SetUserData)
UPLAY_STUB_RET0(UPLAY_PARTY_ShowGameInviteOverlayUI)
UPLAY_STUB_RET0(UPLAY_PRESENCE_SetPresence)
UPLAY_STUB_RET0(UPLAY_PRODUCT_GetProductList)
UPLAY_STUB_VOID(UPLAY_PRODUCT_ReleaseProductList)
UPLAY_STUB_RET0(UPLAY_Quit)
UPLAY_STUB_RET0(UPLAY_Release)
UPLAY_STUB_RET0(UPLAY_SAVE_Close)
UPLAY_STUB_RET0(UPLAY_SAVE_GetSavegames)
UPLAY_STUB_RET0(UPLAY_SAVE_Open)
UPLAY_STUB_RET0(UPLAY_SAVE_Read)
UPLAY_STUB_VOID(UPLAY_SAVE_ReleaseGameList)
UPLAY_STUB_RET0(UPLAY_SAVE_Remove)
UPLAY_STUB_RET0(UPLAY_SAVE_SetName)
UPLAY_STUB_RET0(UPLAY_SAVE_Write)
UPLAY_STUB_RET0(UPLAY_STORE_Checkout)
UPLAY_STUB_RET0(UPLAY_STORE_GetPartner)
UPLAY_STUB_RET0(UPLAY_STORE_GetProducts)
UPLAY_STUB_RET0(UPLAY_STORE_IsEnabled)
UPLAY_STUB_VOID(UPLAY_STORE_ReleaseProductsList)
UPLAY_STUB_RET0(UPLAY_STORE_ShowProductDetails)
UPLAY_STUB_RET0(UPLAY_STORE_ShowProducts)
UPLAY_STUB_RET0(UPLAY_SetLanguage)
UPLAY_STUB_RET0(UPLAY_Start)
UPLAY_STUB_RET0(UPLAY_Startup)
UPLAY_STUB_RET0(UPLAY_USER_ClearGameSession)
UPLAY_STUB_RET0(UPLAY_USER_ConsumeItem)
UPLAY_STUB_RET0(UPLAY_USER_GetCPUScore)
UPLAY_STUB_RET0(UPLAY_USER_GetCdKeyUtf8)
UPLAY_STUB_RET0(UPLAY_USER_GetCdKeys)
UPLAY_STUB_RET0(UPLAY_USER_GetConsumableItems)
UPLAY_STUB_RET0(UPLAY_USER_GetGPUScore)
UPLAY_STUB_RET0(UPLAY_USER_GetGPUScoreConfidenceLevel)
UPLAY_STUB_RET0(UPLAY_USER_GetProfile)
UPLAY_STUB_RET0(UPLAY_USER_IsInOfflineMode)
UPLAY_STUB_RET0(UPLAY_USER_IsOwned)
UPLAY_STUB_VOID(UPLAY_USER_ReleaseCdKeyList)
UPLAY_STUB_VOID(UPLAY_USER_ReleaseConsumeItemResult)
UPLAY_STUB_VOID(UPLAY_USER_ReleaseProfile)
UPLAY_STUB_RET0(UPLAY_USER_SetGameSession)
UPLAY_STUB_RET0(UPLAY_WIN_GetActions)
UPLAY_STUB_RET0(UPLAY_WIN_GetRewards)
UPLAY_STUB_RET0(UPLAY_WIN_GetUnitBalance)
UPLAY_STUB_RET0(UPLAY_WIN_RefreshActions)
UPLAY_STUB_VOID(UPLAY_WIN_ReleaseActionList)
UPLAY_STUB_VOID(UPLAY_WIN_ReleaseRewardList)
UPLAY_STUB_RET0(UPLAY_WIN_SetActionsCompleted)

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
            reinterpret_cast<uintptr_t>(hinstDLL)
        );
        break;
    case DLL_PROCESS_DETACH:
        LogCallWithRet(
            "DLL_PROCESS_DETACH",
            reinterpret_cast<uintptr_t>(_ReturnAddress()),
            reinterpret_cast<uintptr_t>(hinstDLL)
        );
        CloseLogger();
        break;
    }
    return TRUE;
}
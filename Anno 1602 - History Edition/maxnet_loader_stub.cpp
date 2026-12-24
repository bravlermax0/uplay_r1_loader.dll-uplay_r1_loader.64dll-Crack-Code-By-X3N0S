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
constexpr uint64_t kPollLogInterval = 1000;   // 0 = не логировать частые poll-функции, N = раз в N вызовов
constexpr bool kLogXmlExports = true;          // false = не логировать вызовы xml* / __xml* заглушек
constexpr const char* kLogFileName = "MaxNet_stub.log";

HMODULE g_Module = nullptr;
CRITICAL_SECTION g_LogCs;
bool g_CsInitialized = false;
HANDLE g_LogFile = INVALID_HANDLE_VALUE;
std::string g_ActiveLogPath;

volatile uint64_t g_PollCount = 0;

using MaxNetArg = uint64_t;

std::string GetModuleDirLogPath() {
    char buf[MAX_PATH] = {0};
    const DWORD len = GetModuleFileNameA(g_Module, buf, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        std::string full(buf);
        const size_t slash = full.find_last_of("\\/");
        if (slash != std::string::npos) {
            return full.substr(0, slash + 1) + kLogFileName;
        }
    }
    return kLogFileName;
}

std::string GetTempLogPath() {
    char tempDir[MAX_PATH] = {0};
    const DWORD len = GetTempPathA(MAX_PATH, tempDir);
    if (len > 0 && len < MAX_PATH) {
        std::string path(tempDir);
        if (!path.empty() && path.back() != '\\' && path.back() != '/') {
            path.push_back('\\');
        }
        return path + kLogFileName;
    }
    return kLogFileName;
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
bool TryReadAsciiHint(MaxNetArg val, char* outBuf, size_t outSize) {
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
    MaxNetArg a = 0,
    MaxNetArg b = 0,
    MaxNetArg c = 0,
    MaxNetArg d = 0,
    bool skipIfXml = false
) {
    if (skipIfXml && !kLogXmlExports) {
        return;
    }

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

void LogThrottledPoll(const char* funcName, MaxNetArg a, MaxNetArg b, MaxNetArg c, MaxNetArg d) {
    const uint64_t n = ++g_PollCount;
    if (kPollLogInterval > 0 && (n == 1 || n % kPollLogInterval == 0)) {
        char buf[192];
        std::snprintf(
            buf,
            sizeof(buf),
            "%s count=%llu (0x%llX, 0x%llX, 0x%llX, 0x%llX)",
            funcName,
            static_cast<unsigned long long>(n),
            static_cast<unsigned long long>(a),
            static_cast<unsigned long long>(b),
            static_cast<unsigned long long>(c),
            static_cast<unsigned long long>(d)
        );
        LogMessage("POLL", buf);
    }
}

} // namespace

#define LOG_THIS_CALL(name, a, b, c, d, isXml) \
    LogCallWithRet(name, reinterpret_cast<uintptr_t>(_ReturnAddress()), (a), (b), (c), (d), (isXml))

#define MAXNET_STUB_RET0(name) \
    extern "C" __declspec(dllexport) int64_t name( \
        MaxNetArg a = 0, MaxNetArg b = 0, MaxNetArg c = 0, MaxNetArg d = 0 \
    ) { \
        LOG_THIS_CALL(#name, a, b, c, d, false); \
        return 0; \
    }

#define MAXNET_STUB_POLL_RET0(name) \
    extern "C" __declspec(dllexport) int64_t name( \
        MaxNetArg a = 0, MaxNetArg b = 0, MaxNetArg c = 0, MaxNetArg d = 0 \
    ) { \
        LogThrottledPoll(#name, a, b, c, d); \
        return 0; \
    }

#define XML_STUB_RET0(name) \
    extern "C" __declspec(dllexport) int64_t name( \
        MaxNetArg a = 0, MaxNetArg b = 0, MaxNetArg c = 0, MaxNetArg d = 0 \
    ) { \
        LOG_THIS_CALL(#name, a, b, c, d, true); \
        return 0; \
    }

extern "C" {

// Основные функции Maxnet
MAXNET_STUB_RET0(MaxnetAlertDesync)
MAXNET_STUB_RET0(MaxnetClrConfirm)
MAXNET_STUB_RET0(MaxnetClrConnect)
MAXNET_STUB_RET0(MaxnetClrNetGroupStruct)
MAXNET_STUB_RET0(MaxnetCreate)
MAXNET_STUB_RET0(MaxnetGetNetGroupStruct)
MAXNET_STUB_RET0(MaxnetIsOnlineOverlayVisible)
MAXNET_STUB_RET0(MaxnetOnlineOverlayCopyText)
MAXNET_STUB_RET0(MaxnetOnlineOverlayDestroy)
MAXNET_STUB_RET0(MaxnetOnlineOverlayFindTextAllLanguages)
MAXNET_STUB_RET0(MaxnetOnlineOverlayGetLanguage)
MAXNET_STUB_RET0(MaxnetOnlineOverlayGetLengthWithReplacedTextTags)
MAXNET_STUB_RET0(MaxnetOnlineOverlayGetTextLength)
MAXNET_STUB_RET0(MaxnetOnlineOverlayInitialize)
MAXNET_STUB_RET0(MaxnetOnlineOverlayMultiplayerSelected)
MAXNET_STUB_RET0(MaxnetOnlineOverlayOnWindowsMessage)
MAXNET_STUB_RET0(MaxnetOnlineOverlayReplaceTextTags)
MAXNET_STUB_RET0(MaxnetOnlineOverlayReplaceTextTagsW)
MAXNET_STUB_POLL_RET0(MaxnetOnlineOverlayUpdate)
MAXNET_STUB_RET0(MaxnetPause)
MAXNET_STUB_RET0(MaxnetRun)
MAXNET_STUB_RET0(MaxnetSaveAbsoluteTime)
MAXNET_STUB_RET0(MaxnetSend)
MAXNET_STUB_RET0(MaxnetSendConfirm)
MAXNET_STUB_RET0(MaxnetSetConfirm)
MAXNET_STUB_RET0(MaxnetSetForceDeclineInvites)
MAXNET_STUB_RET0(MaxnetSetIsUIStartupFinished)
MAXNET_STUB_RET0(MaxnetSetNetGroup)
MAXNET_STUB_RET0(MaxnetSetOptionSettings)
MAXNET_STUB_RET0(MaxnetSetPlayer)
MAXNET_STUB_RET0(MaxnetShowCreditsScreen)
MAXNET_STUB_RET0(MaxnetShowDestroyShipPopup)
MAXNET_STUB_RET0(MaxnetShowEpilepsyScreen)
MAXNET_STUB_RET0(MaxnetShowSettingsScreen)
MAXNET_STUB_RET0(MaxnetShowVersionScene)
MAXNET_STUB_RET0(MaxnetStopMPGame)
MAXNET_STUB_RET0(MaxnetTakeScreenshot)
MAXNET_STUB_RET0(MaxnetTrackingEndGame)
MAXNET_STUB_RET0(MaxnetTrackingStartGame)

// Экспорты libxml2 из MaxNet.dll
XML_STUB_RET0(__oldXMLWDcompatibility)
XML_STUB_RET0(__xmlBufferAllocScheme)
XML_STUB_RET0(__xmlDefaultBufferSize)
XML_STUB_RET0(__xmlDefaultSAXHandler)
XML_STUB_RET0(__xmlDefaultSAXLocator)
XML_STUB_RET0(__xmlDeregisterNodeDefaultValue)
XML_STUB_RET0(__xmlDoValidityCheckingDefaultValue)
XML_STUB_RET0(__xmlErrEncoding)
XML_STUB_RET0(__xmlGenericError)
XML_STUB_RET0(__xmlGenericErrorContext)
XML_STUB_RET0(__xmlGetWarningsDefaultValue)
XML_STUB_RET0(__xmlIndentTreeOutput)
XML_STUB_RET0(__xmlKeepBlanksDefaultValue)
XML_STUB_RET0(__xmlLastError)
XML_STUB_RET0(__xmlLineNumbersDefaultValue)
XML_STUB_RET0(__xmlLoadExtDtdDefaultValue)
XML_STUB_RET0(__xmlOutputBufferCreateFilenameValue)
XML_STUB_RET0(__xmlParserDebugEntities)
XML_STUB_RET0(__xmlParserInputBufferCreateFilenameValue)
XML_STUB_RET0(__xmlParserVersion)
XML_STUB_RET0(__xmlPedanticParserDefaultValue)
XML_STUB_RET0(__xmlRaiseError)
XML_STUB_RET0(__xmlRegisterNodeDefaultValue)
XML_STUB_RET0(__xmlSaveNoEmptyTags)
XML_STUB_RET0(__xmlSimpleError)
XML_STUB_RET0(__xmlStructuredError)
XML_STUB_RET0(__xmlStructuredErrorContext)
XML_STUB_RET0(__xmlSubstituteEntitiesDefaultValue)
XML_STUB_RET0(__xmlTreeIndentString)
XML_STUB_RET0(initGenericErrorDefaultFunc)
XML_STUB_RET0(inputPop)
XML_STUB_RET0(inputPush)
XML_STUB_RET0(isolat1ToUTF8)
XML_STUB_RET0(namePop)
XML_STUB_RET0(namePush)
XML_STUB_RET0(nodePop)
XML_STUB_RET0(nodePush)
XML_STUB_RET0(xmlAddAttributeDecl)
XML_STUB_RET0(xmlAddChild)
XML_STUB_RET0(xmlAddChildList)
XML_STUB_RET0(xmlAddDocEntity)
XML_STUB_RET0(xmlAddDtdEntity)
XML_STUB_RET0(xmlAddElementDecl)
XML_STUB_RET0(xmlAddEncodingAlias)
XML_STUB_RET0(xmlAddID)
XML_STUB_RET0(xmlAddNextSibling)
XML_STUB_RET0(xmlAddNotationDecl)
XML_STUB_RET0(xmlAddRef)
XML_STUB_RET0(xmlAddSibling)
XML_STUB_RET0(xmlAllocParserInputBuffer)
XML_STUB_RET0(xmlBufContent)
XML_STUB_RET0(xmlBufEnd)
XML_STUB_RET0(xmlBufGetNodeContent)
XML_STUB_RET0(xmlBufShrink)
XML_STUB_RET0(xmlBufUse)
XML_STUB_RET0(xmlBufferAdd)
XML_STUB_RET0(xmlBufferAddHead)
XML_STUB_RET0(xmlBufferCCat)
XML_STUB_RET0(xmlBufferCat)
XML_STUB_RET0(xmlBufferContent)
XML_STUB_RET0(xmlBufferCreate)
XML_STUB_RET0(xmlBufferCreateSize)
XML_STUB_RET0(xmlBufferCreateStatic)
XML_STUB_RET0(xmlBufferDetach)
XML_STUB_RET0(xmlBufferDump)
XML_STUB_RET0(xmlBufferEmpty)
XML_STUB_RET0(xmlBufferFree)
XML_STUB_RET0(xmlBufferGrow)
XML_STUB_RET0(xmlBufferLength)
XML_STUB_RET0(xmlBufferResize)
XML_STUB_RET0(xmlBufferSetAllocationScheme)
XML_STUB_RET0(xmlBufferShrink)
XML_STUB_RET0(xmlBufferWriteCHAR)
XML_STUB_RET0(xmlBufferWriteChar)
XML_STUB_RET0(xmlBufferWriteQuotedString)
XML_STUB_RET0(xmlBuildQName)
XML_STUB_RET0(xmlBuildRelativeURI)
XML_STUB_RET0(xmlBuildURI)
XML_STUB_RET0(xmlByteConsumed)
XML_STUB_RET0(xmlCanonicPath)
XML_STUB_RET0(xmlCharEncCloseFunc)
XML_STUB_RET0(xmlCharEncFirstLine)
XML_STUB_RET0(xmlCharEncInFunc)
XML_STUB_RET0(xmlCharEncOutFunc)
XML_STUB_RET0(xmlCharInRange)
XML_STUB_RET0(xmlCharStrdup)
XML_STUB_RET0(xmlCharStrndup)
XML_STUB_RET0(xmlCheckFilename)
XML_STUB_RET0(xmlCheckHTTPInput)
XML_STUB_RET0(xmlCheckLanguageID)
XML_STUB_RET0(xmlCheckUTF8)
XML_STUB_RET0(xmlCheckVersion)
XML_STUB_RET0(xmlCleanupCharEncodingHandlers)
XML_STUB_RET0(xmlCleanupEncodingAliases)
XML_STUB_RET0(xmlCleanupGlobals)
XML_STUB_RET0(xmlCleanupInputCallbacks)
XML_STUB_RET0(xmlCleanupMemory)
XML_STUB_RET0(xmlCleanupParser)
XML_STUB_RET0(xmlCleanupThreads)
XML_STUB_RET0(xmlClearNodeInfoSeq)
XML_STUB_RET0(xmlClearParserCtxt)
XML_STUB_RET0(xmlCopyChar)
XML_STUB_RET0(xmlCopyCharMultiByte)
XML_STUB_RET0(xmlCopyDocElementContent)
XML_STUB_RET0(xmlCopyElementContent)
XML_STUB_RET0(xmlCopyError)
XML_STUB_RET0(xmlCopyNamespace)
XML_STUB_RET0(xmlCopyNamespaceList)
XML_STUB_RET0(xmlCopyNode)
XML_STUB_RET0(xmlCopyNodeList)
XML_STUB_RET0(xmlCopyProp)
XML_STUB_RET0(xmlCopyPropList)
XML_STUB_RET0(xmlCreateDocParserCtxt)
XML_STUB_RET0(xmlCreateEntitiesTable)
XML_STUB_RET0(xmlCreateEntityParserCtxt)
XML_STUB_RET0(xmlCreateEnumeration)
XML_STUB_RET0(xmlCreateFileParserCtxt)
XML_STUB_RET0(xmlCreateIOParserCtxt)
XML_STUB_RET0(xmlCreateIntSubset)
XML_STUB_RET0(xmlCreateMemoryParserCtxt)
XML_STUB_RET0(xmlCreatePushParserCtxt)
XML_STUB_RET0(xmlCreateURI)
XML_STUB_RET0(xmlCreateURLParserCtxt)
XML_STUB_RET0(xmlCtxtGetLastError)
XML_STUB_RET0(xmlCtxtReadDoc)
XML_STUB_RET0(xmlCtxtReadFd)
XML_STUB_RET0(xmlCtxtReadFile)
XML_STUB_RET0(xmlCtxtReadIO)
XML_STUB_RET0(xmlCtxtReadMemory)
XML_STUB_RET0(xmlCtxtReset)
XML_STUB_RET0(xmlCtxtResetLastError)
XML_STUB_RET0(xmlCtxtResetPush)
XML_STUB_RET0(xmlCtxtUseOptions)
XML_STUB_RET0(xmlCurrentChar)
XML_STUB_RET0(xmlDOMWrapAdoptNode)
XML_STUB_RET0(xmlDOMWrapCloneNode)
XML_STUB_RET0(xmlDOMWrapFreeCtxt)
XML_STUB_RET0(xmlDOMWrapNewCtxt)
XML_STUB_RET0(xmlDOMWrapReconcileNamespaces)
XML_STUB_RET0(xmlDOMWrapRemoveNode)
XML_STUB_RET0(xmlDefaultSAXHandlerInit)
XML_STUB_RET0(xmlDelEncodingAlias)
XML_STUB_RET0(xmlDeregisterNodeDefault)
XML_STUB_RET0(xmlDetectCharEncoding)
XML_STUB_RET0(xmlDictCleanup)
XML_STUB_RET0(xmlDictCreate)
XML_STUB_RET0(xmlDictCreateSub)
XML_STUB_RET0(xmlDictExists)
XML_STUB_RET0(xmlDictFree)
XML_STUB_RET0(xmlDictGetUsage)
XML_STUB_RET0(xmlDictLookup)
XML_STUB_RET0(xmlDictOwns)
XML_STUB_RET0(xmlDictQLookup)
XML_STUB_RET0(xmlDictReference)
XML_STUB_RET0(xmlDictSetLimit)
XML_STUB_RET0(xmlDictSize)
XML_STUB_RET0(xmlDocCopyNode)
XML_STUB_RET0(xmlDocCopyNodeList)
XML_STUB_RET0(xmlDocGetRootElement)
XML_STUB_RET0(xmlEncodeEntitiesReentrant)
XML_STUB_RET0(xmlEncodeSpecialChars)
XML_STUB_RET0(xmlErrMemory)
XML_STUB_RET0(xmlFileClose)
XML_STUB_RET0(xmlFileMatch)
XML_STUB_RET0(xmlFileOpen)
XML_STUB_RET0(xmlFileRead)
XML_STUB_RET0(xmlFindCharEncodingHandler)
XML_STUB_RET0(xmlFree)
XML_STUB_RET0(xmlFreeAttributeTable)
XML_STUB_RET0(xmlFreeDoc)
XML_STUB_RET0(xmlFreeDocElementContent)
XML_STUB_RET0(xmlFreeDtd)
XML_STUB_RET0(xmlFreeElementContent)
XML_STUB_RET0(xmlFreeElementTable)
XML_STUB_RET0(xmlFreeEntitiesTable)
XML_STUB_RET0(xmlFreeEnumeration)
XML_STUB_RET0(xmlFreeIDTable)
XML_STUB_RET0(xmlFreeInputStream)
XML_STUB_RET0(xmlFreeMutex)
XML_STUB_RET0(xmlFreeNode)
XML_STUB_RET0(xmlFreeNodeList)
XML_STUB_RET0(xmlFreeNotationTable)
XML_STUB_RET0(xmlFreeNs)
XML_STUB_RET0(xmlFreeNsList)
XML_STUB_RET0(xmlFreeParserCtxt)
XML_STUB_RET0(xmlFreeParserInputBuffer)
XML_STUB_RET0(xmlFreeProp)
XML_STUB_RET0(xmlFreePropList)
XML_STUB_RET0(xmlFreeRMutex)
XML_STUB_RET0(xmlFreeRefTable)
XML_STUB_RET0(xmlFreeURI)
XML_STUB_RET0(xmlGcMemGet)
XML_STUB_RET0(xmlGcMemSetup)
XML_STUB_RET0(xmlGetBufferAllocationScheme)
XML_STUB_RET0(xmlGetCharEncodingHandler)
XML_STUB_RET0(xmlGetCharEncodingName)
XML_STUB_RET0(xmlGetCompressMode)
XML_STUB_RET0(xmlGetDocCompressMode)
XML_STUB_RET0(xmlGetDocEntity)
XML_STUB_RET0(xmlGetDtdAttrDesc)
XML_STUB_RET0(xmlGetDtdElementDesc)
XML_STUB_RET0(xmlGetDtdEntity)
XML_STUB_RET0(xmlGetDtdNotationDesc)
XML_STUB_RET0(xmlGetDtdQAttrDesc)
XML_STUB_RET0(xmlGetDtdQElementDesc)
XML_STUB_RET0(xmlGetEncodingAlias)
XML_STUB_RET0(xmlGetExternalEntityLoader)
XML_STUB_RET0(xmlGetGlobalState)
XML_STUB_RET0(xmlGetID)
XML_STUB_RET0(xmlGetIntSubset)
XML_STUB_RET0(xmlGetLastChild)
XML_STUB_RET0(xmlGetLastError)
XML_STUB_RET0(xmlGetLineNo)
XML_STUB_RET0(xmlGetNoNsProp)
XML_STUB_RET0(xmlGetNsProp)
XML_STUB_RET0(xmlGetParameterEntity)
XML_STUB_RET0(xmlGetPredefinedEntity)
XML_STUB_RET0(xmlGetProp)
XML_STUB_RET0(xmlGetRefs)
XML_STUB_RET0(xmlGetThreadId)
XML_STUB_RET0(xmlGetUTF8Char)
XML_STUB_RET0(xmlHasFeature)
XML_STUB_RET0(xmlHasNsProp)
XML_STUB_RET0(xmlHasProp)
XML_STUB_RET0(xmlHashAddEntry)
XML_STUB_RET0(xmlHashAddEntry2)
XML_STUB_RET0(xmlHashAddEntry3)
XML_STUB_RET0(xmlHashCopy)
XML_STUB_RET0(xmlHashCreate)
XML_STUB_RET0(xmlHashCreateDict)
XML_STUB_RET0(xmlHashFree)
XML_STUB_RET0(xmlHashLookup)
XML_STUB_RET0(xmlHashLookup2)
XML_STUB_RET0(xmlHashLookup3)
XML_STUB_RET0(xmlHashQLookup)
XML_STUB_RET0(xmlHashQLookup2)
XML_STUB_RET0(xmlHashQLookup3)
XML_STUB_RET0(xmlHashRemoveEntry)
XML_STUB_RET0(xmlHashRemoveEntry2)
XML_STUB_RET0(xmlHashRemoveEntry3)
XML_STUB_RET0(xmlHashScan)
XML_STUB_RET0(xmlHashScan3)
XML_STUB_RET0(xmlHashScanFull)
XML_STUB_RET0(xmlHashScanFull3)
XML_STUB_RET0(xmlHashSize)
XML_STUB_RET0(xmlHashUpdateEntry)
XML_STUB_RET0(xmlHashUpdateEntry2)
XML_STUB_RET0(xmlHashUpdateEntry3)
XML_STUB_RET0(xmlIOFTPClose)
XML_STUB_RET0(xmlIOFTPMatch)
XML_STUB_RET0(xmlIOFTPOpen)
XML_STUB_RET0(xmlIOFTPRead)
XML_STUB_RET0(xmlIOHTTPClose)
XML_STUB_RET0(xmlIOHTTPMatch)
XML_STUB_RET0(xmlIOHTTPOpen)
XML_STUB_RET0(xmlIOHTTPRead)
XML_STUB_RET0(xmlInitCharEncodingHandlers)
XML_STUB_RET0(xmlInitGlobals)
XML_STUB_RET0(xmlInitMemory)
XML_STUB_RET0(xmlInitNodeInfoSeq)
XML_STUB_RET0(xmlInitParser)
XML_STUB_RET0(xmlInitParserCtxt)
XML_STUB_RET0(xmlInitThreads)
XML_STUB_RET0(xmlInitializeDict)
XML_STUB_RET0(xmlInitializeGlobalState)
XML_STUB_RET0(xmlIsBaseChar)
XML_STUB_RET0(xmlIsBaseCharGroup)
XML_STUB_RET0(xmlIsBlank)
XML_STUB_RET0(xmlIsBlankNode)
XML_STUB_RET0(xmlIsChar)
XML_STUB_RET0(xmlIsCharGroup)
XML_STUB_RET0(xmlIsCombining)
XML_STUB_RET0(xmlIsCombiningGroup)
XML_STUB_RET0(xmlIsDigit)
XML_STUB_RET0(xmlIsDigitGroup)
XML_STUB_RET0(xmlIsExtender)
XML_STUB_RET0(xmlIsExtenderGroup)
XML_STUB_RET0(xmlIsID)
XML_STUB_RET0(xmlIsIdeographic)
XML_STUB_RET0(xmlIsIdeographicGroup)
XML_STUB_RET0(xmlIsLetter)
XML_STUB_RET0(xmlIsMainThread)
XML_STUB_RET0(xmlIsMixedElement)
XML_STUB_RET0(xmlIsPubidChar)
XML_STUB_RET0(xmlIsPubidChar_tab)
XML_STUB_RET0(xmlIsRef)
XML_STUB_RET0(xmlKeepBlanksDefault)
XML_STUB_RET0(xmlLineNumbersDefault)
XML_STUB_RET0(xmlLinkGetData)
XML_STUB_RET0(xmlListAppend)
XML_STUB_RET0(xmlListClear)
XML_STUB_RET0(xmlListCopy)
XML_STUB_RET0(xmlListCreate)
XML_STUB_RET0(xmlListDelete)
XML_STUB_RET0(xmlListDup)
XML_STUB_RET0(xmlListEmpty)
XML_STUB_RET0(xmlListEnd)
XML_STUB_RET0(xmlListFront)
XML_STUB_RET0(xmlListInsert)
XML_STUB_RET0(xmlListMerge)
XML_STUB_RET0(xmlListPopBack)
XML_STUB_RET0(xmlListPopFront)
XML_STUB_RET0(xmlListPushBack)
XML_STUB_RET0(xmlListPushFront)
XML_STUB_RET0(xmlListRemoveAll)
XML_STUB_RET0(xmlListRemoveFirst)
XML_STUB_RET0(xmlListRemoveLast)
XML_STUB_RET0(xmlListReverse)
XML_STUB_RET0(xmlListReverseSearch)
XML_STUB_RET0(xmlListReverseWalk)
XML_STUB_RET0(xmlListSearch)
XML_STUB_RET0(xmlListSize)
XML_STUB_RET0(xmlListSort)
XML_STUB_RET0(xmlListWalk)
XML_STUB_RET0(xmlLoadExternalEntity)
XML_STUB_RET0(xmlLockLibrary)
XML_STUB_RET0(xmlMalloc)
XML_STUB_RET0(xmlMallocAtomic)
XML_STUB_RET0(xmlMallocAtomicLoc)
XML_STUB_RET0(xmlMallocLoc)
XML_STUB_RET0(xmlMemBlocks)
XML_STUB_RET0(xmlMemDisplay)
XML_STUB_RET0(xmlMemDisplayLast)
XML_STUB_RET0(xmlMemFree)
XML_STUB_RET0(xmlMemGet)
XML_STUB_RET0(xmlMemMalloc)
XML_STUB_RET0(xmlMemRealloc)
XML_STUB_RET0(xmlMemSetup)
XML_STUB_RET0(xmlMemShow)
XML_STUB_RET0(xmlMemStrdup)
XML_STUB_RET0(xmlMemStrdupLoc)
XML_STUB_RET0(xmlMemUsed)
XML_STUB_RET0(xmlMemoryDump)
XML_STUB_RET0(xmlMemoryStrdup)
XML_STUB_RET0(xmlMutexLock)
XML_STUB_RET0(xmlMutexUnlock)
XML_STUB_RET0(xmlNanoFTPCheckResponse)
XML_STUB_RET0(xmlNanoFTPCleanup)
XML_STUB_RET0(xmlNanoFTPClose)
XML_STUB_RET0(xmlNanoFTPCloseConnection)
XML_STUB_RET0(xmlNanoFTPConnect)
XML_STUB_RET0(xmlNanoFTPConnectTo)
XML_STUB_RET0(xmlNanoFTPCwd)
XML_STUB_RET0(xmlNanoFTPDele)
XML_STUB_RET0(xmlNanoFTPFreeCtxt)
XML_STUB_RET0(xmlNanoFTPGet)
XML_STUB_RET0(xmlNanoFTPGetConnection)
XML_STUB_RET0(xmlNanoFTPGetResponse)
XML_STUB_RET0(xmlNanoFTPGetSocket)
XML_STUB_RET0(xmlNanoFTPInit)
XML_STUB_RET0(xmlNanoFTPList)
XML_STUB_RET0(xmlNanoFTPNewCtxt)
XML_STUB_RET0(xmlNanoFTPOpen)
XML_STUB_RET0(xmlNanoFTPProxy)
XML_STUB_RET0(xmlNanoFTPQuit)
XML_STUB_RET0(xmlNanoFTPRead)
XML_STUB_RET0(xmlNanoFTPScanProxy)
XML_STUB_RET0(xmlNanoFTPUpdateURL)
XML_STUB_RET0(xmlNanoHTTPAuthHeader)
XML_STUB_RET0(xmlNanoHTTPCleanup)
XML_STUB_RET0(xmlNanoHTTPClose)
XML_STUB_RET0(xmlNanoHTTPContentLength)
XML_STUB_RET0(xmlNanoHTTPEncoding)
XML_STUB_RET0(xmlNanoHTTPFetch)
XML_STUB_RET0(xmlNanoHTTPInit)
XML_STUB_RET0(xmlNanoHTTPMethod)
XML_STUB_RET0(xmlNanoHTTPMethodRedir)
XML_STUB_RET0(xmlNanoHTTPMimeType)
XML_STUB_RET0(xmlNanoHTTPOpen)
XML_STUB_RET0(xmlNanoHTTPOpenRedir)
XML_STUB_RET0(xmlNanoHTTPRead)
XML_STUB_RET0(xmlNanoHTTPRedir)
XML_STUB_RET0(xmlNanoHTTPReturnCode)
XML_STUB_RET0(xmlNanoHTTPScanProxy)
XML_STUB_RET0(xmlNewCDataBlock)
XML_STUB_RET0(xmlNewCharEncodingHandler)
XML_STUB_RET0(xmlNewCharRef)
XML_STUB_RET0(xmlNewComment)
XML_STUB_RET0(xmlNewDoc)
XML_STUB_RET0(xmlNewDocComment)
XML_STUB_RET0(xmlNewDocElementContent)
XML_STUB_RET0(xmlNewDocNode)
XML_STUB_RET0(xmlNewDocNodeEatName)
XML_STUB_RET0(xmlNewDocPI)
XML_STUB_RET0(xmlNewDocProp)
XML_STUB_RET0(xmlNewDocText)
XML_STUB_RET0(xmlNewDocTextLen)
XML_STUB_RET0(xmlNewDtd)
XML_STUB_RET0(xmlNewElementContent)
XML_STUB_RET0(xmlNewEntity)
XML_STUB_RET0(xmlNewEntityInputStream)
XML_STUB_RET0(xmlNewIOInputStream)
XML_STUB_RET0(xmlNewInputFromFile)
XML_STUB_RET0(xmlNewInputStream)
XML_STUB_RET0(xmlNewMutex)
XML_STUB_RET0(xmlNewNode)
XML_STUB_RET0(xmlNewNodeEatName)
XML_STUB_RET0(xmlNewNs)
XML_STUB_RET0(xmlNewNsProp)
XML_STUB_RET0(xmlNewNsPropEatName)
XML_STUB_RET0(xmlNewPI)
XML_STUB_RET0(xmlNewParserCtxt)
XML_STUB_RET0(xmlNewRMutex)
XML_STUB_RET0(xmlNewReference)
XML_STUB_RET0(xmlNewStringInputStream)
XML_STUB_RET0(xmlNewText)
XML_STUB_RET0(xmlNewTextLen)
XML_STUB_RET0(xmlNextChar)
XML_STUB_RET0(xmlNoNetExternalEntityLoader)
XML_STUB_RET0(xmlNodeAddContent)
XML_STUB_RET0(xmlNodeAddContentLen)
XML_STUB_RET0(xmlNodeBufGetContent)
XML_STUB_RET0(xmlNodeGetBase)
XML_STUB_RET0(xmlNodeGetContent)
XML_STUB_RET0(xmlNodeGetLang)
XML_STUB_RET0(xmlNodeGetSpacePreserve)
XML_STUB_RET0(xmlNodeIsText)
XML_STUB_RET0(xmlNodeListGetString)
XML_STUB_RET0(xmlNodeSetContent)
XML_STUB_RET0(xmlNormalizeURIPath)
XML_STUB_RET0(xmlNormalizeWindowsPath)
XML_STUB_RET0(xmlOutputBufferCreateFilenameDefault)
XML_STUB_RET0(xmlParseAttValue)
XML_STUB_RET0(xmlParseAttribute)
XML_STUB_RET0(xmlParseAttributeListDecl)
XML_STUB_RET0(xmlParseAttributeType)
XML_STUB_RET0(xmlParseBalancedChunkMemory)
XML_STUB_RET0(xmlParseBalancedChunkMemoryRecover)
XML_STUB_RET0(xmlParseCDSect)
XML_STUB_RET0(xmlParseCharData)
XML_STUB_RET0(xmlParseCharEncoding)
XML_STUB_RET0(xmlParseCharRef)
XML_STUB_RET0(xmlParseChunk)
XML_STUB_RET0(xmlParseComment)
XML_STUB_RET0(xmlParseContent)
XML_STUB_RET0(xmlParseCtxtExternalEntity)
XML_STUB_RET0(xmlParseDefaultDecl)
XML_STUB_RET0(xmlParseDoc)
XML_STUB_RET0(xmlParseDocTypeDecl)
XML_STUB_RET0(xmlParseDocument)
XML_STUB_RET0(xmlParseElement)
XML_STUB_RET0(xmlParseElementChildrenContentDecl)
XML_STUB_RET0(xmlParseElementContentDecl)
XML_STUB_RET0(xmlParseElementDecl)
XML_STUB_RET0(xmlParseElementMixedContentDecl)
XML_STUB_RET0(xmlParseEncName)
XML_STUB_RET0(xmlParseEncodingDecl)
XML_STUB_RET0(xmlParseEndTag)
XML_STUB_RET0(xmlParseEntity)
XML_STUB_RET0(xmlParseEntityDecl)
XML_STUB_RET0(xmlParseEntityRef)
XML_STUB_RET0(xmlParseEntityValue)
XML_STUB_RET0(xmlParseEnumeratedType)
XML_STUB_RET0(xmlParseEnumerationType)
XML_STUB_RET0(xmlParseExtParsedEnt)
XML_STUB_RET0(xmlParseExternalEntity)
XML_STUB_RET0(xmlParseExternalID)
XML_STUB_RET0(xmlParseExternalSubset)
XML_STUB_RET0(xmlParseFile)
XML_STUB_RET0(xmlParseInNodeContext)
XML_STUB_RET0(xmlParseMarkupDecl)
XML_STUB_RET0(xmlParseMemory)
XML_STUB_RET0(xmlParseMisc)
XML_STUB_RET0(xmlParseName)
XML_STUB_RET0(xmlParseNmtoken)
XML_STUB_RET0(xmlParseNotationDecl)
XML_STUB_RET0(xmlParseNotationType)
XML_STUB_RET0(xmlParsePEReference)
XML_STUB_RET0(xmlParsePI)
XML_STUB_RET0(xmlParsePITarget)
XML_STUB_RET0(xmlParsePubidLiteral)
XML_STUB_RET0(xmlParseReference)
XML_STUB_RET0(xmlParseSDDecl)
XML_STUB_RET0(xmlParseStartTag)
XML_STUB_RET0(xmlParseSystemLiteral)
XML_STUB_RET0(xmlParseTextDecl)
XML_STUB_RET0(xmlParseURI)
XML_STUB_RET0(xmlParseURIRaw)
XML_STUB_RET0(xmlParseURIReference)
XML_STUB_RET0(xmlParseVersionInfo)
XML_STUB_RET0(xmlParseVersionNum)
XML_STUB_RET0(xmlParseXMLDecl)
XML_STUB_RET0(xmlParserAddNodeInfo)
XML_STUB_RET0(xmlParserError)
XML_STUB_RET0(xmlParserFindNodeInfo)
XML_STUB_RET0(xmlParserFindNodeInfoIndex)
XML_STUB_RET0(xmlParserGetDirectory)
XML_STUB_RET0(xmlParserHandlePEReference)
XML_STUB_RET0(xmlParserInputBufferCreateFd)
XML_STUB_RET0(xmlParserInputBufferCreateFile)
XML_STUB_RET0(xmlParserInputBufferCreateFilename)
XML_STUB_RET0(xmlParserInputBufferCreateFilenameDefault)
XML_STUB_RET0(xmlParserInputBufferCreateIO)
XML_STUB_RET0(xmlParserInputBufferCreateMem)
XML_STUB_RET0(xmlParserInputBufferCreateStatic)
XML_STUB_RET0(xmlParserInputBufferGrow)
XML_STUB_RET0(xmlParserInputBufferPush)
XML_STUB_RET0(xmlParserInputBufferRead)
XML_STUB_RET0(xmlParserInputGrow)
XML_STUB_RET0(xmlParserInputRead)
XML_STUB_RET0(xmlParserInputShrink)
XML_STUB_RET0(xmlParserMaxDepth)
XML_STUB_RET0(xmlParserPrintFileContext)
XML_STUB_RET0(xmlParserPrintFileInfo)
XML_STUB_RET0(xmlParserValidityError)
XML_STUB_RET0(xmlParserValidityWarning)
XML_STUB_RET0(xmlParserWarning)
XML_STUB_RET0(xmlPathToURI)
XML_STUB_RET0(xmlPedanticParserDefault)
XML_STUB_RET0(xmlPopInput)
XML_STUB_RET0(xmlPopInputCallbacks)
XML_STUB_RET0(xmlPrintURI)
XML_STUB_RET0(xmlPushInput)
XML_STUB_RET0(xmlRMutexLock)
XML_STUB_RET0(xmlRMutexUnlock)
XML_STUB_RET0(xmlReadDoc)
XML_STUB_RET0(xmlReadFd)
XML_STUB_RET0(xmlReadFile)
XML_STUB_RET0(xmlReadIO)
XML_STUB_RET0(xmlReadMemory)
XML_STUB_RET0(xmlRealloc)
XML_STUB_RET0(xmlReallocLoc)
XML_STUB_RET0(xmlRecoverDoc)
XML_STUB_RET0(xmlRecoverFile)
XML_STUB_RET0(xmlRecoverMemory)
XML_STUB_RET0(xmlRegisterCharEncodingHandler)
XML_STUB_RET0(xmlRegisterDefaultInputCallbacks)
XML_STUB_RET0(xmlRegisterInputCallbacks)
XML_STUB_RET0(xmlRegisterNodeDefault)
XML_STUB_RET0(xmlRemoveID)
XML_STUB_RET0(xmlRemoveProp)
XML_STUB_RET0(xmlRemoveRef)
XML_STUB_RET0(xmlResetError)
XML_STUB_RET0(xmlResetLastError)
XML_STUB_RET0(xmlSAX2AttributeDecl)
XML_STUB_RET0(xmlSAX2CDataBlock)
XML_STUB_RET0(xmlSAX2Characters)
XML_STUB_RET0(xmlSAX2Comment)
XML_STUB_RET0(xmlSAX2ElementDecl)
XML_STUB_RET0(xmlSAX2EndDocument)
XML_STUB_RET0(xmlSAX2EndElement)
XML_STUB_RET0(xmlSAX2EndElementNs)
XML_STUB_RET0(xmlSAX2EntityDecl)
XML_STUB_RET0(xmlSAX2ExternalSubset)
XML_STUB_RET0(xmlSAX2GetColumnNumber)
XML_STUB_RET0(xmlSAX2GetEntity)
XML_STUB_RET0(xmlSAX2GetLineNumber)
XML_STUB_RET0(xmlSAX2GetParameterEntity)
XML_STUB_RET0(xmlSAX2GetPublicId)
XML_STUB_RET0(xmlSAX2GetSystemId)
XML_STUB_RET0(xmlSAX2HasExternalSubset)
XML_STUB_RET0(xmlSAX2HasInternalSubset)
XML_STUB_RET0(xmlSAX2IgnorableWhitespace)
XML_STUB_RET0(xmlSAX2InitDefaultSAXHandler)
XML_STUB_RET0(xmlSAX2InternalSubset)
XML_STUB_RET0(xmlSAX2IsStandalone)
XML_STUB_RET0(xmlSAX2NotationDecl)
XML_STUB_RET0(xmlSAX2ProcessingInstruction)
XML_STUB_RET0(xmlSAX2Reference)
XML_STUB_RET0(xmlSAX2ResolveEntity)
XML_STUB_RET0(xmlSAX2SetDocumentLocator)
XML_STUB_RET0(xmlSAX2StartDocument)
XML_STUB_RET0(xmlSAX2StartElement)
XML_STUB_RET0(xmlSAX2StartElementNs)
XML_STUB_RET0(xmlSAX2UnparsedEntityDecl)
XML_STUB_RET0(xmlSAXDefaultVersion)
XML_STUB_RET0(xmlSAXParseDoc)
XML_STUB_RET0(xmlSAXParseEntity)
XML_STUB_RET0(xmlSAXParseFile)
XML_STUB_RET0(xmlSAXParseFileWithData)
XML_STUB_RET0(xmlSAXParseMemory)
XML_STUB_RET0(xmlSAXParseMemoryWithData)
XML_STUB_RET0(xmlSAXUserParseFile)
XML_STUB_RET0(xmlSAXUserParseMemory)
XML_STUB_RET0(xmlSAXVersion)
XML_STUB_RET0(xmlSaveUri)
XML_STUB_RET0(xmlSearchNs)
XML_STUB_RET0(xmlSearchNsByHref)
XML_STUB_RET0(xmlSetBufferAllocationScheme)
XML_STUB_RET0(xmlSetCompressMode)
XML_STUB_RET0(xmlSetDocCompressMode)
XML_STUB_RET0(xmlSetExternalEntityLoader)
XML_STUB_RET0(xmlSetGenericErrorFunc)
XML_STUB_RET0(xmlSetListDoc)
XML_STUB_RET0(xmlSetNs)
XML_STUB_RET0(xmlSetStructuredErrorFunc)
XML_STUB_RET0(xmlSetTreeDoc)
XML_STUB_RET0(xmlSetupParserForBuffer)
XML_STUB_RET0(xmlSkipBlankChars)
XML_STUB_RET0(xmlSnprintfElementContent)
XML_STUB_RET0(xmlSplitQName)
XML_STUB_RET0(xmlSplitQName2)
XML_STUB_RET0(xmlSplitQName3)
XML_STUB_RET0(xmlStopParser)
XML_STUB_RET0(xmlStrEqual)
XML_STUB_RET0(xmlStrPrintf)
XML_STUB_RET0(xmlStrQEqual)
XML_STUB_RET0(xmlStrVPrintf)
XML_STUB_RET0(xmlStrcasecmp)
XML_STUB_RET0(xmlStrcasestr)
XML_STUB_RET0(xmlStrcat)
XML_STUB_RET0(xmlStrchr)
XML_STUB_RET0(xmlStrcmp)
XML_STUB_RET0(xmlStrdup)
XML_STUB_RET0(xmlStringComment)
XML_STUB_RET0(xmlStringCurrentChar)
XML_STUB_RET0(xmlStringDecodeEntities)
XML_STUB_RET0(xmlStringGetNodeList)
XML_STUB_RET0(xmlStringLenDecodeEntities)
XML_STUB_RET0(xmlStringLenGetNodeList)
XML_STUB_RET0(xmlStringText)
XML_STUB_RET0(xmlStringTextNoenc)
XML_STUB_RET0(xmlStrlen)
XML_STUB_RET0(xmlStrncasecmp)
XML_STUB_RET0(xmlStrncat)
XML_STUB_RET0(xmlStrncatNew)
XML_STUB_RET0(xmlStrncmp)
XML_STUB_RET0(xmlStrndup)
XML_STUB_RET0(xmlStrstr)
XML_STUB_RET0(xmlStrsub)
XML_STUB_RET0(xmlSubstituteEntitiesDefault)
XML_STUB_RET0(xmlSwitchEncoding)
XML_STUB_RET0(xmlSwitchInputEncoding)
XML_STUB_RET0(xmlSwitchToEncoding)
XML_STUB_RET0(xmlTextConcat)
XML_STUB_RET0(xmlTextMerge)
XML_STUB_RET0(xmlThrDefBufferAllocScheme)
XML_STUB_RET0(xmlThrDefDefaultBufferSize)
XML_STUB_RET0(xmlThrDefDeregisterNodeDefault)
XML_STUB_RET0(xmlThrDefDoValidityCheckingDefaultValue)
XML_STUB_RET0(xmlThrDefGetWarningsDefaultValue)
XML_STUB_RET0(xmlThrDefIndentTreeOutput)
XML_STUB_RET0(xmlThrDefKeepBlanksDefaultValue)
XML_STUB_RET0(xmlThrDefLineNumbersDefaultValue)
XML_STUB_RET0(xmlThrDefLoadExtDtdDefaultValue)
XML_STUB_RET0(xmlThrDefOutputBufferCreateFilenameDefault)
XML_STUB_RET0(xmlThrDefParserDebugEntities)
XML_STUB_RET0(xmlThrDefParserInputBufferCreateFilenameDefault)
XML_STUB_RET0(xmlThrDefPedanticParserDefaultValue)
XML_STUB_RET0(xmlThrDefRegisterNodeDefault)
XML_STUB_RET0(xmlThrDefSaveNoEmptyTags)
XML_STUB_RET0(xmlThrDefSetGenericErrorFunc)
XML_STUB_RET0(xmlThrDefSetStructuredErrorFunc)
XML_STUB_RET0(xmlThrDefSubstituteEntitiesDefaultValue)
XML_STUB_RET0(xmlThrDefTreeIndentString)
XML_STUB_RET0(xmlURIEscape)
XML_STUB_RET0(xmlURIEscapeStr)
XML_STUB_RET0(xmlURIUnescapeString)
XML_STUB_RET0(xmlUTF8Charcmp)
XML_STUB_RET0(xmlUTF8Size)
XML_STUB_RET0(xmlUTF8Strlen)
XML_STUB_RET0(xmlUTF8Strloc)
XML_STUB_RET0(xmlUTF8Strndup)
XML_STUB_RET0(xmlUTF8Strpos)
XML_STUB_RET0(xmlUTF8Strsize)
XML_STUB_RET0(xmlUTF8Strsub)
XML_STUB_RET0(xmlUnlinkNode)
XML_STUB_RET0(xmlUnlockLibrary)
XML_STUB_RET0(xmlValidateNCName)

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
            reinterpret_cast<uintptr_t>(hinstDLL),
            0, 0, 0, false
        );
        break;
    case DLL_PROCESS_DETACH:
        LogCallWithRet(
            "DLL_PROCESS_DETACH",
            reinterpret_cast<uintptr_t>(_ReturnAddress()),
            reinterpret_cast<uintptr_t>(hinstDLL),
            0, 0, 0, false
        );
        CloseLogger();
        break;
    }
    return TRUE;
}
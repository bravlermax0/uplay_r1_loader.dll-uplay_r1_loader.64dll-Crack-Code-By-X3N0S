// emulator.cpp — эмулятор Tobii.EyeX.Client.dll (для ACC.exe / любого EyeX-приложения)
// Сборка: см. build.bat. Никаких __declspec(dllexport) — все экспорты идут через .def.
//
// Все символы объявлены extern "C" и имеют ровно те имена, что в .def.
// Функции, не реализованные здесь, направляются .def-файлом на StubZero.

#include <windows.h>
#include <cstdint>
#include <atomic>
#include <mutex>
#include <vector>
#include <thread>
#include <chrono>
#include <cstring>

// ---------- Коды ----------
enum TX_RESULT {
    TX_RESULT_OK = 0,
    TX_RESULT_INVALIDARGUMENT = 1,
    TX_RESULT_INVALIDSTATE = 2,
    TX_RESULT_NOTIMPL = 3,
    TX_RESULT_NOTFOUND = 4,
    TX_RESULT_INVALIDBUFFERSIZE = 5,
    TX_RESULT_EYEXNOTINITIALIZED = 6,
};
enum TX_CONNECTIONSTATE {
    TX_CONNECTIONSTATE_CONNECTED = 0,
    TX_CONNECTIONSTATE_DISCONNECTED = 1,
};
enum TX_EYEXAVAILABILITY {
    TX_EYEXAVAILABILITY_AVAILABLE = 0,
    TX_EYEXAVAILABILITY_NOTAVAILABLE = 1,
};

// ---------- Структуры данных EyeX ----------
#pragma pack(push, 8)
struct TX_GAZEPOINTDATAEVENTPARAMS {
    int    GazePointDataMode;   // 0
    int    _pad0;               // 4
    double Timestamp;           // 8
    double X;                   // 16
    double Y;                   // 24
};
struct TX_FIXATIONDATAEVENTPARAMS {
    int    FixationDataMode;
    int    _pad0;
    double Timestamp;
    double X;
    double Y;
    double Duration;
};
struct TX_RECT    { double X, Y, Width, Height; };
struct TX_SIZE2   { double Width, Height; };
struct TX_VECTOR2 { double X, Y; };
#pragma pack(pop)

// ---------- Внутреннее состояние ----------
struct EmContext {
    std::mutex mtx;
    std::atomic<int>  state{ TX_CONNECTIONSTATE_DISCONNECTED };
    std::atomic<bool> enabled{ false };
    int nextHandlerId = 1;

    struct ConnEntry  { int id; void(__cdecl* cb)(int, void*); void* ud; };
    struct EventEntry { int id; void(__cdecl* cb)(const void*, void*); void* ud; };
    struct QueryEntry { int id; void(__cdecl* cb)(const void*, void*); void* ud; };
    struct StateEntry { int id; void(__cdecl* cb)(const void*, void*); void* ud; };

    std::vector<ConnEntry>  connHandlers;
    std::vector<EventEntry> eventHandlers;
    std::vector<QueryEntry> queryHandlers;
    std::vector<StateEntry> stateHandlers;

    std::thread worker;
    std::atomic<bool> running{ false };

    ~EmContext() {
        running = false;
        if (worker.joinable()) worker.join();
    }
};

static std::atomic<bool> g_initialized{ false };

static void fireConnectionState(EmContext* ctx, int state) {
    std::vector<EmContext::ConnEntry> copy;
    {
        std::lock_guard<std::mutex> lk(ctx->mtx);
        copy = ctx->connHandlers;
    }
    for (auto& h : copy) if (h.cb) h.cb(state, h.ud);
}

// ==========================================================================
//  ВСЕ РЕАЛИЗАЦИИ  (extern "C", без dllexport — экспорт через .def)
// ==========================================================================
extern "C" {

// --- Общие заглушки, на которые ссылается .def (=StubZero) ---
int  StubZero() { return 0; }
void StubVoid() { }

// ---------- Init / lifecycle ----------
TX_RESULT txIsEyeXInitialized(int* initialized) {
    if (!initialized) return TX_RESULT_INVALIDARGUMENT;
    *initialized = g_initialized ? 1 : 0;
    return TX_RESULT_OK;
}

TX_RESULT txInitializeEyeX(int, const void*, const void*, const void*, void*) {
    g_initialized = true;
    return TX_RESULT_OK;
}

TX_RESULT txUninitializeEyeX() {
    g_initialized = false;
    return TX_RESULT_OK;
}

TX_RESULT txGetEyeXAvailability(int* availability) {
    if (!availability) return TX_RESULT_INVALIDARGUMENT;
    *availability = TX_EYEXAVAILABILITY_AVAILABLE;
    return TX_RESULT_OK;
}

TX_RESULT txCreateContext(EmContext** ctx, int) {
    if (!ctx) return TX_RESULT_INVALIDARGUMENT;
    *ctx = new EmContext();
    return TX_RESULT_OK;
}

TX_RESULT txReleaseContext(EmContext** ctx) {
    if (!ctx || !*ctx) return TX_RESULT_INVALIDARGUMENT;
    delete *ctx;
    *ctx = nullptr;
    return TX_RESULT_OK;
}

TX_RESULT txShutdownContext(EmContext* ctx, int, int) {
    if (!ctx) return TX_RESULT_INVALIDARGUMENT;
    ctx->running = false;
    if (ctx->worker.joinable()) ctx->worker.join();
    return TX_RESULT_OK;
}

// ---------- Connection ----------
TX_RESULT txEnableConnection(EmContext* ctx) {
    if (!ctx) return TX_RESULT_INVALIDARGUMENT;
    ctx->enabled = true;
    ctx->state = TX_CONNECTIONSTATE_CONNECTED;
    if (!ctx->running) {
        ctx->running = true;
        ctx->worker = std::thread([ctx] {
            while (ctx->running)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
        });
    }
    fireConnectionState(ctx, TX_CONNECTIONSTATE_CONNECTED);
    return TX_RESULT_OK;
}

TX_RESULT txDisableConnection(EmContext* ctx) {
    if (!ctx) return TX_RESULT_INVALIDARGUMENT;
    ctx->enabled = false;
    ctx->state = TX_CONNECTIONSTATE_DISCONNECTED;
    ctx->running = false;
    if (ctx->worker.joinable()) ctx->worker.join();
    fireConnectionState(ctx, TX_CONNECTIONSTATE_DISCONNECTED);
    return TX_RESULT_OK;
}

TX_RESULT txGetConnectionState(EmContext* ctx, int* state) {
    if (!ctx || !state) return TX_RESULT_INVALIDARGUMENT;
    *state = ctx->state.load();
    return TX_RESULT_OK;
}

// ---------- Хендлеры ----------
TX_RESULT txRegisterConnectionStateChangedHandler(
        EmContext* ctx, int* handlerId,
        void(__cdecl* cb)(int, void*), void* userData) {
    if (!ctx || !handlerId || !cb) return TX_RESULT_INVALIDARGUMENT;
    std::lock_guard<std::mutex> lk(ctx->mtx);
    int id = ctx->nextHandlerId++;
    *handlerId = id;
    ctx->connHandlers.push_back({ id, cb, userData });
    if (ctx->state == TX_CONNECTIONSTATE_CONNECTED)
        cb(TX_CONNECTIONSTATE_CONNECTED, userData);
    return TX_RESULT_OK;
}

TX_RESULT txUnregisterConnectionStateChangedHandler(EmContext* ctx, int handlerId) {
    if (!ctx) return TX_RESULT_INVALIDARGUMENT;
    std::lock_guard<std::mutex> lk(ctx->mtx);
    auto& v = ctx->connHandlers;
    for (auto it = v.begin(); it != v.end(); ++it)
        if (it->id == handlerId) { v.erase(it); break; }
    return TX_RESULT_OK;
}

TX_RESULT txRegisterEventHandler(
        EmContext* ctx, int* handlerId,
        void(__cdecl* cb)(const void*, void*), void* userData) {
    if (!ctx || !handlerId || !cb) return TX_RESULT_INVALIDARGUMENT;
    std::lock_guard<std::mutex> lk(ctx->mtx);
    int id = ctx->nextHandlerId++;
    *handlerId = id;
    ctx->eventHandlers.push_back({ id, cb, userData });
    return TX_RESULT_OK;
}

TX_RESULT txUnregisterEventHandler(EmContext* ctx, int handlerId) {
    if (!ctx) return TX_RESULT_INVALIDARGUMENT;
    std::lock_guard<std::mutex> lk(ctx->mtx);
    auto& v = ctx->eventHandlers;
    for (auto it = v.begin(); it != v.end(); ++it)
        if (it->id == handlerId) { v.erase(it); break; }
    return TX_RESULT_OK;
}

TX_RESULT txRegisterQueryHandler(
        EmContext* ctx, int* handlerId,
        void(__cdecl* cb)(const void*, void*), void* userData) {
    if (!ctx || !handlerId || !cb) return TX_RESULT_INVALIDARGUMENT;
    std::lock_guard<std::mutex> lk(ctx->mtx);
    int id = ctx->nextHandlerId++;
    *handlerId = id;
    ctx->queryHandlers.push_back({ id, cb, userData });
    return TX_RESULT_OK;
}

TX_RESULT txUnregisterQueryHandler(EmContext* ctx, int handlerId) {
    if (!ctx) return TX_RESULT_INVALIDARGUMENT;
    std::lock_guard<std::mutex> lk(ctx->mtx);
    auto& v = ctx->queryHandlers;
    for (auto it = v.begin(); it != v.end(); ++it)
        if (it->id == handlerId) { v.erase(it); break; }
    return TX_RESULT_OK;
}

TX_RESULT txRegisterStateChangedHandler(
        EmContext* ctx, int* handlerId, const char*,
        void(__cdecl* cb)(const void*, void*), void* userData) {
    if (!ctx || !handlerId || !cb) return TX_RESULT_INVALIDARGUMENT;
    std::lock_guard<std::mutex> lk(ctx->mtx);
    int id = ctx->nextHandlerId++;
    *handlerId = id;
    ctx->stateHandlers.push_back({ id, cb, userData });
    return TX_RESULT_OK;
}

TX_RESULT txUnregisterStateChangedHandler(EmContext* ctx, int handlerId) {
    if (!ctx) return TX_RESULT_INVALIDARGUMENT;
    std::lock_guard<std::mutex> lk(ctx->mtx);
    auto& v = ctx->stateHandlers;
    for (auto it = v.begin(); it != v.end(); ++it)
        if (it->id == handlerId) { v.erase(it); break; }
    return TX_RESULT_OK;
}

// ---------- Прочее ----------
TX_RESULT txPerformScheduledJobs(EmContext*) { return TX_RESULT_OK; }
TX_RESULT txEnableMonoCallbacks(const char*)  { return TX_RESULT_OK; }
TX_RESULT txWriteLogMessage(int, const char*, const char*) { return TX_RESULT_OK; }
TX_RESULT txSetInvalidArgumentHandler(
        void(__cdecl*)(const char*, const char*, void*), void*) { return TX_RESULT_OK; }

// ---------- Создание объектов / снимков ----------
TX_RESULT txCreateInteractor(
        void*, void** outInteractor, const char*, const char*, const char*) {
    if (!outInteractor) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outInteractor = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txCreateInteractorBehavior(void*, void** outBehavior, int) {
    if (!outBehavior) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outBehavior = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txCreateGazePointDataBehavior(void*, void** outBehavior, const void*) {
    if (!outBehavior) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outBehavior = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txCreateFixationDataBehavior(void*, void** outBehavior, const void*) {
    if (!outBehavior) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outBehavior = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txCreateActivatableBehavior(void*, const void*) {
    return TX_RESULT_OK;
}

TX_RESULT txCreateRectangularInteractor(
        void*, void** outInteractor, const char*,
        const TX_RECT*, const char*, const char*) {
    if (!outInteractor) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outInteractor = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txCreateSnapshot(void*, void** outSnapshot) {
    if (!outSnapshot) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outSnapshot = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txCreateSnapshotForQuery(const void*, void** outSnapshot) {
    if (!outSnapshot) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outSnapshot = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txCreateSnapshotWithQueryBounds(const void*, void** outSnapshot) {
    if (!outSnapshot) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outSnapshot = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txCreateGlobalInteractorSnapshot(
        EmContext*, const char*, void** outSnapshot, void** outInteractor) {
    if (!outSnapshot || !outInteractor) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outSnapshot = &dummy; *outInteractor = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txAddSnapshotWindowId(void*, const char*) {
    return TX_RESULT_OK;
}

TX_RESULT txCommitSnapshotAsync(
        void*, void(__cdecl* completionHandler)(const void*, void*), void* userData) {
    if (completionHandler) completionHandler(nullptr, userData);
    return TX_RESULT_OK;
}

TX_RESULT txReleaseObject(void** obj) {
    if (!obj) return TX_RESULT_INVALIDARGUMENT;
    *obj = nullptr;
    return TX_RESULT_OK;
}

// ---------- Данные ----------
TX_RESULT txGetGazePointDataEventParams(
        const void*, TX_GAZEPOINTDATAEVENTPARAMS* out) {
    if (!out) return TX_RESULT_INVALIDARGUMENT;
    out->GazePointDataMode = 0;
    out->Timestamp = (double)GetTickCount64() / 1000.0;
    out->X = 960.0;
    out->Y = 540.0;
    return TX_RESULT_OK;
}

TX_RESULT txGetFixationDataEventParams(
        const void*, TX_FIXATIONDATAEVENTPARAMS* out) {
    if (!out) return TX_RESULT_INVALIDARGUMENT;
    out->FixationDataMode = 0;
    out->Timestamp = (double)GetTickCount64() / 1000.0;
    out->X = 960.0;
    out->Y = 540.0;
    out->Duration = 200.0;
    return TX_RESULT_OK;
}

TX_RESULT txGetGazePointDataBehaviorParams(const void*, void* outParams) {
    if (!outParams) return TX_RESULT_INVALIDARGUMENT;
    *reinterpret_cast<int*>(outParams) = 1;
    return TX_RESULT_OK;
}

TX_RESULT txSetGazePointDataBehaviorParams(void*, const void*) {
    return TX_RESULT_OK;
}

TX_RESULT txGetRectangularBoundsData(const void*, TX_RECT* out) {
    if (!out) return TX_RESULT_INVALIDARGUMENT;
    out->X = 0.0; out->Y = 0.0;
    out->Width = 1920.0; out->Height = 1080.0;
    return TX_RESULT_OK;
}

TX_RESULT txGetQueryBounds(const void*, void** outBounds) {
    if (!outBounds) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outBounds = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txGetQueryWindowIdCount(const void*, int* outCount) {
    if (!outCount) return TX_RESULT_INVALIDARGUMENT;
    *outCount = 1;
    return TX_RESULT_OK;
}

TX_RESULT txGetQueryWindowId(
        const void*, int, char* outBuffer, int* inoutSize) {
    if (!inoutSize) return TX_RESULT_INVALIDARGUMENT;
    const char* winId = "0x00000000";
    int need = (int)strlen(winId) + 1;
    if (!outBuffer || *inoutSize < need) {
        *inoutSize = need;
        return TX_RESULT_INVALIDBUFFERSIZE;
    }
    memcpy(outBuffer, winId, need);
    *inoutSize = need;
    return TX_RESULT_OK;
}

TX_RESULT txGetAsyncDataContent(const void*, void** outContent) {
    if (!outContent) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outContent = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txGetStateAsync(
        EmContext*, const char*,
        void(__cdecl* cb)(const void*, void*), void* userData) {
    if (cb) { static char dummy; cb(&dummy, userData); }
    return TX_RESULT_OK;
}

TX_RESULT txGetStateValueAsInteger(const void*, const char*, int* outValue) {
    if (!outValue) return TX_RESULT_INVALIDARGUMENT;
    *outValue = 0;
    return TX_RESULT_OK;
}

TX_RESULT txGetStateValueAsSize2(const void*, const char*, TX_SIZE2* out) {
    if (!out) return TX_RESULT_INVALIDARGUMENT;
    out->Width = 1920.0; out->Height = 1080.0;
    return TX_RESULT_OK;
}

TX_RESULT txGetStateValueAsRectangle(const void*, const char*, TX_RECT* out) {
    if (!out) return TX_RESULT_INVALIDARGUMENT;
    out->X = 0.0; out->Y = 0.0;
    out->Width = 1920.0; out->Height = 1080.0;
    return TX_RESULT_OK;
}

TX_RESULT txGetActivatableEventType(const void*, int* outType) {
    if (!outType) return TX_RESULT_INVALIDARGUMENT;
    *outType = 0;
    return TX_RESULT_OK;
}

TX_RESULT txGetEventBehavior(const void*, void** outBehavior, int) {
    if (!outBehavior) return TX_RESULT_INVALIDARGUMENT;
    static char dummy; *outBehavior = &dummy;
    return TX_RESULT_OK;
}

TX_RESULT txFormatObjectAsText(const void*, char* outBuffer, int* inoutSize) {
    if (!inoutSize) return TX_RESULT_INVALIDARGUMENT;
    const char* text = "TobiiEyeXEmulator";
    int need = (int)strlen(text) + 1;
    if (!outBuffer || *inoutSize < need) {
        *inoutSize = need;
        return TX_RESULT_INVALIDBUFFERSIZE;
    }
    memcpy(outBuffer, text, need);
    *inoutSize = need;
    return TX_RESULT_OK;
}

} // extern "C"

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(hinst);
    return TRUE;
}
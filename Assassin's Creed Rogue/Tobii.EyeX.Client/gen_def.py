#!/usr/bin/env python3
# gen_def.py — строит .def из exports.txt.
# ВСЕ 550 экспортов идут через .def: реальные реализации — по прямому имени,
# остальные — на StubZero. Никаких __declspec(dllexport) в emulator.cpp.

import re, sys

src = sys.argv[1] if len(sys.argv) > 1 else "exports.txt"
out = sys.argv[2] if len(sys.argv) > 2 else "Tobii.EyeX.Client.def"

# Имена, реально реализованные в emulator.cpp (extern "C", без dllexport).
REAL = {
    # --- базовые / init ---
    "txInitializeEyeX", "txUninitializeEyeX", "txIsEyeXInitialized",
    "txGetEyeXAvailability", "txCreateContext", "txReleaseContext",
    "txEnableConnection", "txDisableConnection", "txGetConnectionState",
    # --- хендлеры ---
    "txRegisterConnectionStateChangedHandler",
    "txUnregisterConnectionStateChangedHandler",
    "txRegisterEventHandler", "txUnregisterEventHandler",
    "txRegisterQueryHandler", "txUnregisterQueryHandler",
    "txRegisterStateChangedHandler", "txUnregisterStateChangedHandler",
    "txPerformScheduledJobs", "txWriteLogMessage",
    "txSetInvalidArgumentHandler", "txEnableMonoCallbacks",
    # --- объекты / снимки ---
    "txCreateInteractor", "txCreateInteractorBehavior",
    "txCreateGazePointDataBehavior", "txCreateFixationDataBehavior",
    "txCreateActivatableBehavior", "txCreateRectangularInteractor",
    "txCreateSnapshot", "txCreateSnapshotForQuery",
    "txCreateSnapshotWithQueryBounds", "txCreateGlobalInteractorSnapshot",
    "txAddSnapshotWindowId", "txCommitSnapshotAsync", "txReleaseObject",
    "txShutdownContext",
    # --- данные ---
    "txGetGazePointDataEventParams", "txGetGazePointDataBehaviorParams",
    "txSetGazePointDataBehaviorParams",
    "txGetFixationDataEventParams", "txGetRectangularBoundsData",
    "txGetQueryBounds", "txGetQueryWindowIdCount", "txGetQueryWindowId",
    "txGetAsyncDataContent", "txGetStateAsync",
    "txGetStateValueAsInteger", "txGetStateValueAsSize2",
    "txGetStateValueAsRectangle", "txGetActivatableEventType",
    "txGetEventBehavior", "txFormatObjectAsText",
}

exports = []
with open(src, encoding="utf-8") as f:
    for line in f:
        m = re.match(r"\s*\d+\s+(\S+)\s+\[rva\s+0x([0-9a-fA-F]+)\]", line)
        if m:
            exports.append(m.group(1))

with open(out, "w", encoding="utf-8") as f:
    f.write("LIBRARY Tobii.EyeX.Client.dll\n")
    f.write("EXPORTS\n")
    for name in exports:
        if name in REAL:
            f.write(f"    {name}\n")
        else:
            f.write(f"    {name}=StubZero\n")

nreal = sum(1 for e in exports if e in REAL)
print(f"[+] {len(exports)} export(s) -> {out} ({nreal} real, {len(exports)-nreal} stubs)")
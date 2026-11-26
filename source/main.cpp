#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <intrin.h>

#include <cstddef>
#include <cstdint>

static_assert(sizeof(void*) == 4, "!0antiafk.asi must be built for Win32.");

// Keep the size-optimized build independent of the CRT.
#pragma function(memcpy, memset)
extern "C" void* __cdecl memcpy(void* destination, const void* source, std::size_t size) {
    __movsb(static_cast<unsigned char*>(destination), static_cast<const unsigned char*>(source), size);
    return destination;
}
extern "C" void* __cdecl memset(void* destination, int value, std::size_t size) {
    __stosb(static_cast<unsigned char*>(destination), static_cast<unsigned char>(value), size);
    return destination;
}

#include "patching.h"

namespace {

using antiafk_patch::Bytes;
using antiafk_patch::CodeMatches;
using antiafk_patch::ImageMemory;
using antiafk_patch::Patch;
using antiafk_patch::kImageBase;

enum : std::uintptr_t {
    kForeground = 0x008D621C,
    kGameState = 0x00C8D4C0,
    kSetCursorPosImport = 0x00858300,
    kFrameLimiter = 0x00BA6794,
    kStartupMenu = 0x00BA6831,
    kPlaying = 9,
    kUncappedBackgroundDelay = 14,
};

const std::uintptr_t kGameplayIdle = 0x00748D1F;
const std::uintptr_t kInactiveIdle = 0x00748DB3;

const std::uintptr_t kAfterFocusPrologue = 0x0053BC65;

enum : LONG {
    kEnabled = 1,
    kSuppressCursor = 2,
    kSuppressBackgroundCursor = kEnabled | kSuppressCursor,
};

using SetArizonaMode = void (__cdecl*)(bool);
using GetArizonaMode = bool (__cdecl*)();

volatile LONG g_mode;
bool g_nativeInstalled;
SetArizonaMode g_setArizonaMode;
GetArizonaMode g_getArizonaMode;

// WinMain branches here only when the original focus flag is zero.
__declspec(naked) void BackgroundIdle() {
    __asm {
        test dword ptr [g_mode], kEnabled
        jz inactive
        cmp dword ptr ds:[kGameState], kPlaying
        jne inactive
        // Yield while the stock limiter waits. With it off, keep the original Idle cadence.
        mov eax, 1
        cmp byte ptr ds:[kFrameLimiter], 0
        jne waitForTick
        mov eax, kUncappedBackgroundDelay
    waitForTick:
        push eax
        call Sleep
        jmp dword ptr [kGameplayIdle]
    inactive:
        jmp dword ptr [kInactiveIdle]
    }
}

__declspec(naked) void SetCursorPosForMode() {
    __asm {
        mov eax, dword ptr [g_mode]
        and eax, kSuppressBackgroundCursor
        cmp eax, kSuppressBackgroundCursor
        jne setPosition
        cmp dword ptr ds:[kForeground], 0
        je skipMove
    setPosition:
        jmp dword ptr ds:[kSetCursorPosImport]
    skipMove:
        mov eax, 1
        ret 8
    }
}

// CGame::InitAfterLostFocus only requests the return-to-focus menu.
__declspec(naked) void HandleFocusMenu() {
    __asm {
        test dword ptr [g_mode], kEnabled
        jz stock
        cmp dword ptr ds:[kGameState], kPlaying
        je skipMenu
    stock:
        mov al, byte ptr ds:[kStartupMenu]
        jmp dword ptr [kAfterFocusPrologue]
    skipMenu:
        ret
    }
}

const IMAGE_NT_HEADERS32* ReadHostHeader() {
    if (reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr)) != kImageBase
        || !ImageMemory(kImageBase, sizeof(IMAGE_DOS_HEADER))) return nullptr;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(kImageBase);
    const auto offset = static_cast<DWORD>(dos->e_lfanew);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || offset < sizeof(IMAGE_DOS_HEADER)
        || offset > antiafk_patch::kPageSize - sizeof(IMAGE_NT_HEADERS32)
        || !ImageMemory(kImageBase + offset, sizeof(IMAGE_NT_HEADERS32))) return nullptr;

    const auto* pe = reinterpret_cast<const IMAGE_NT_HEADERS32*>(kImageBase + offset);
    if (pe->Signature != IMAGE_NT_SIGNATURE || pe->FileHeader.Machine != IMAGE_FILE_MACHINE_I386
        || pe->FileHeader.SizeOfOptionalHeader < sizeof(pe->OptionalHeader)
        || pe->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC
        || pe->OptionalHeader.ImageBase != kImageBase) return nullptr;

    return pe;
}

bool BindArizonaAntiAfk() {
    const HMODULE vorbis = GetModuleHandleW(L"vorbisFile.dll");
    if (!vorbis) return false;

    const auto setter = GetProcAddress(vorbis, "setAntiAfk");
    const auto getter = GetProcAddress(vorbis, "isAntiAfk");
    if (!setter && !getter) return false;

    g_setArizonaMode = reinterpret_cast<SetArizonaMode>(reinterpret_cast<std::uintptr_t>(setter));
    g_getArizonaMode = reinterpret_cast<GetArizonaMode>(reinterpret_cast<std::uintptr_t>(getter));

    if (!g_setArizonaMode) {
        OutputDebugStringW(L"!0antiafk: Arizona AntiAFK status only; setAntiAfk unavailable.\n");
        return true;
    }

    g_setArizonaMode(true);
    g_mode = kEnabled;
    if (!g_getArizonaMode) {
        OutputDebugStringW(L"!0antiafk: Arizona AntiAFK requested; isAntiAfk unavailable.\n");
    } else if (g_getArizonaMode()) {
        OutputDebugStringW(L"!0antiafk: Arizona AntiAFK enabled.\n");
    } else {
        OutputDebugStringW(L"!0antiafk: Arizona still reports AntiAFK disabled.\n");
    }
    return true;
}

void Install(HINSTANCE instance) {
    // The client API is independent of the patch layout in gta_sa.exe.
    if (BindArizonaAntiAfk()) return;

    const auto* host = ReadHostHeader();
    if (!host) return;

    constexpr DWORD kArizonaTimestamp = 0x437101CA;
    if (host->FileHeader.TimeDateStamp == kArizonaTimestamp) {
        OutputDebugStringW(L"!0antiafk: Arizona AntiAFK exports unavailable.\n");
        return;
    }

    if (host->OptionalHeader.SizeOfImage < kGameState - kImageBase + sizeof(DWORD)
        || !ImageMemory(kForeground, sizeof(DWORD))
        || !ImageMemory(kGameState, sizeof(DWORD))
        || !ImageMemory(kFrameLimiter, sizeof(BYTE))
        || !ImageMemory(kStartupMenu, sizeof(BYTE))
        || !ImageMemory(kSetCursorPosImport, sizeof(void*))
        || !CodeMatches(0x00748A87, {0x39, 0x1D, 0x1C, 0x62, 0x8D, 0x00})
        || !CodeMatches(kAfterFocusPrologue, {0x84, 0xC0, 0x75, 0x10})
        || !CodeMatches(0x00748D62, {0x38, 0x1D, 0x94, 0x67, 0xBA, 0x00})) return;

    Patch patches[] = {
        Bytes(0x00748A8D, {0x0F, 0x84, 0x20, 0x03, 0x00, 0x00}, {0x0F, 0x84, 0, 0, 0, 0}),
        Bytes(0x0074542D, {0xFF, 0x15, 0x00, 0x83, 0x85, 0x00}, {0xE8, 0, 0, 0, 0, 0x90}),
        Bytes(0x0057C59B, {0xFF, 0x15, 0x00, 0x83, 0x85, 0x00}, {0xE8, 0, 0, 0, 0, 0x90}),
        Bytes(0x0053BC60, {0xA0, 0x31, 0x68, 0xBA, 0x00}, {0xE9, 0, 0, 0, 0}),
    };
    antiafk_patch::SetRelativeTarget(patches[0], 2, &BackgroundIdle);
    antiafk_patch::SetRelativeTarget(patches[1], 1, &SetCursorPosForMode);
    antiafk_patch::SetRelativeTarget(patches[2], 1, &SetCursorPosForMode);
    antiafk_patch::SetRelativeTarget(patches[3], 1, &HandleFocusMenu);

    g_nativeInstalled = antiafk_patch::Apply(patches, sizeof(patches) / sizeof(patches[0]), instance);
    if (g_nativeInstalled) g_mode = kSuppressBackgroundCursor;
}

}  // namespace

extern "C" __declspec(dllexport) void WINAPI SetAFKMode(bool enabled, bool suppressCursor) {
    if (!g_nativeInstalled && !g_setArizonaMode) return;
    if (g_setArizonaMode) g_setArizonaMode(enabled);

    LONG mode = enabled ? kEnabled : 0;
    if (g_nativeInstalled && suppressCursor) mode |= kSuppressCursor;
    InterlockedExchange(&g_mode, mode);
}

extern "C" __declspec(dllexport) BOOL WINAPI IsAFKMode() {
    if (g_getArizonaMode) return g_getArizonaMode();
    return (g_mode & kEnabled) != 0;
}

extern "C" __declspec(dllexport) BOOL WINAPI IsDontSetCursorMode() {
    return (g_mode & kSuppressCursor) != 0;
}

extern "C" __declspec(dllexport) BOOL WINAPI IsDontForegroundWindow() {
    return g_nativeInstalled && (g_mode & kEnabled) != 0
        && *reinterpret_cast<const volatile DWORD*>(kForeground) == 0;
}

extern "C" __declspec(dllexport) const char* WINAPI AuthorInfo() {
    return "!0antiafk";
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
        Install(instance);
    }
    return TRUE;
}

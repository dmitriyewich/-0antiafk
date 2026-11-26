#pragma once

namespace antiafk_patch {

constexpr std::uintptr_t kImageBase = 0x00400000;
constexpr std::size_t kPageSize = 0x1000;
constexpr std::size_t kMaxPatches = 4;

struct Patch {
    std::uintptr_t address;
    std::size_t size;
    unsigned char original[7];
    unsigned char replacement[7];
};

template <std::size_t Size>
constexpr Patch Bytes(std::uintptr_t address, const unsigned char (&original)[Size],
                      const unsigned char (&replacement)[Size]) {
    static_assert(Size <= sizeof(Patch::original));
    Patch patch{address, Size, {}, {}};
    for (std::size_t i = 0; i < Size; ++i) {
        patch.original[i] = original[i];
        patch.replacement[i] = replacement[i];
    }
    return patch;
}

inline bool ImageMemory(std::uintptr_t address, std::size_t size, bool executable = false) {
    MEMORY_BASIC_INFORMATION region{};
    if (!VirtualQuery(reinterpret_cast<const void*>(address), &region, sizeof(region))
        || region.State != MEM_COMMIT || region.Type != MEM_IMAGE
        || reinterpret_cast<std::uintptr_t>(region.AllocationBase) != kImageBase
        || (region.Protect & PAGE_GUARD)) return false;

    const DWORD protection = region.Protect & 0xFF;
    const bool code = protection == PAGE_EXECUTE_READ || protection == PAGE_EXECUTE_READWRITE
                   || protection == PAGE_EXECUTE_WRITECOPY;
    const bool data = protection == PAGE_READONLY || protection == PAGE_READWRITE
                    || protection == PAGE_WRITECOPY;
    const auto offset = address - reinterpret_cast<std::uintptr_t>(region.BaseAddress);
    return (code || (!executable && data)) && offset < region.RegionSize
        && size <= region.RegionSize - offset;
}

inline bool Equal(std::uintptr_t address, const unsigned char* bytes, std::size_t size) {
    const auto* actual = reinterpret_cast<const volatile unsigned char*>(address);
    for (std::size_t i = 0; i < size; ++i) {
        if (actual[i] != bytes[i]) return false;
    }
    return true;
}

inline bool CodeMatches(std::uintptr_t address, const unsigned char* bytes, std::size_t size) {
    return ImageMemory(address, size, true) && Equal(address, bytes, size);
}

template <std::size_t Size>
bool CodeMatches(std::uintptr_t address, const unsigned char (&bytes)[Size]) {
    return CodeMatches(address, bytes, Size);
}

inline void SetRelativeTarget(Patch& patch, std::size_t opcodeSize, void (*target)()) {
    // Win32 relative branches use wraparound 32-bit addresses.
    const auto displacement = reinterpret_cast<std::uintptr_t>(target)
                            - patch.address - opcodeSize - sizeof(std::uint32_t);
    memcpy(patch.replacement + opcodeSize, &displacement, sizeof(std::uint32_t));
}

struct Page {
    std::uintptr_t address;
    DWORD protection;
    bool open;
};

inline bool Open(Page& page, bool saveProtection) {
    if (page.open) return true;
    DWORD previous = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(page.address), kPageSize, PAGE_EXECUTE_READWRITE, &previous))
        return false;
    if (saveProtection) page.protection = previous;
    page.open = true;
    return true;
}

inline bool Close(Page* pages, std::size_t count) {
    bool restored = true;
    for (std::size_t i = 0; i < count; ++i) {
        auto& page = pages[i];
        if (!page.open) continue;
        DWORD previous = 0;
        if (VirtualProtect(reinterpret_cast<void*>(page.address), kPageSize, page.protection, &previous))
            page.open = false;
        else
            restored = false;
    }
    return restored;
}

inline bool Flush(const Page* pages, std::size_t count) {
    bool flushed = true;
    const HANDLE process = GetCurrentProcess();
    for (std::size_t i = 0; i < count; ++i) {
        if (!FlushInstructionCache(process, reinterpret_cast<const void*>(pages[i].address), kPageSize))
            flushed = false;
    }
    return flushed;
}

inline bool Apply(const Patch* patches, std::size_t count, HINSTANCE instance) {
    if (!count || count > kMaxPatches) return false;

    Page pages[kMaxPatches]{};
    std::size_t pageForPatch[kMaxPatches]{};
    std::size_t pageCount = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const auto& patch = patches[i];
        const auto page = patch.address & ~(kPageSize - 1);
        if (!patch.size || patch.size > sizeof(patch.original)
            || patch.address - page + patch.size > kPageSize
            || !CodeMatches(patch.address, patch.original, patch.size)) return false;

        std::size_t index = 0;
        while (index < pageCount && pages[index].address != page) ++index;
        if (index == pageCount) pages[pageCount++].address = page;
        pageForPatch[i] = index;
    }

    for (std::size_t i = 0; i < pageCount; ++i) {
        if (!Open(pages[i], true)) {
            if (!Close(pages, pageCount)) (void)Close(pages, pageCount);
            return false;
        }
    }
    for (std::size_t i = 0; i < count; ++i) {
        const auto& patch = patches[i];
        if (!Equal(patch.address, patch.original, patch.size)) {
            if (!Close(pages, pageCount)) (void)Close(pages, pageCount);
            return false;
        }
    }

    // GTA keeps these branch targets for the lifetime of the process.
    HMODULE pinned = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCWSTR>(instance), &pinned)) {
        if (!Close(pages, pageCount)) (void)Close(pages, pageCount);
        return false;
    }

    for (std::size_t i = 0; i < count; ++i) {
        const auto& patch = patches[i];
        memcpy(reinterpret_cast<void*>(patch.address), patch.replacement, patch.size);
    }
    if (Flush(pages, pageCount) && Close(pages, pageCount)) return true;

    for (std::size_t i = 0; i < pageCount; ++i) (void)Open(pages[i], false);
    for (std::size_t i = 0; i < count; ++i) {
        const auto& patch = patches[i];
        if (pages[pageForPatch[i]].open && Equal(patch.address, patch.replacement, patch.size))
            memcpy(reinterpret_cast<void*>(patch.address), patch.original, patch.size);
    }
    if (!Flush(pages, pageCount)) (void)Flush(pages, pageCount);
    if (!Close(pages, pageCount)) (void)Close(pages, pageCount);
    return false;
}

}  // namespace antiafk_patch

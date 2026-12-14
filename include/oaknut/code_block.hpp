// SPDX-FileCopyrightText: Copyright (c) 2022 merryhime <https://mary.rs>
// SPDX-License-Identifier: MIT

#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <new>

#if defined(_WIN32)
#    define NOMINMAX
#    include <windows.h>
#elif defined(__APPLE__)
#    include <TargetConditionals.h>
#    include <libkern/OSCacheControl.h>
#    include <pthread.h>
#    include <sys/mman.h>
#    include <unistd.h>
#else
#    include <sys/mman.h>
#endif

#if defined(OAKNUT_DUAL_MAP)
// Host provides a dual-mapped (RX + RW alias) region: needed on iOS with TXM (no MAP_JIT).
// near_hint: executable address the new region should be placed close to (nullptr = anywhere).
extern "C" bool oaknut_dual_map_alloc(std::size_t size, const void* near_hint, void** rx, void** rw);
extern "C" void oaknut_dual_map_free(void* rx, void* rw, std::size_t size);
// MAP_JIT mode (TXM/SPTM hosts before iOS 26: one MAP_JIT region, rw == rx): per-thread write toggle.
// begin/end nest (depth per thread); restore(d) puts the depth back to d (scope exit, also after an exception).
// All are no-ops in dual-map mode.
extern "C" void oaknut_jit_write_begin(void);
extern "C" void oaknut_jit_write_end(void);
extern "C" int oaknut_jit_write_depth(void);
extern "C" void oaknut_jit_write_restore(int depth);
#endif

namespace oaknut {

class CodeBlock {
public:
    explicit CodeBlock(std::size_t size)
        : CodeBlock(size, nullptr)
    {
    }

    CodeBlock(std::size_t size, const void* near_hint)
        : m_size(size)
    {
        (void)near_hint;
#if defined(OAKNUT_DUAL_MAP)
        void* rx = nullptr;
        void* rw = nullptr;
        if (!oaknut_dual_map_alloc(size, near_hint, &rx, &rw))
            throw std::bad_alloc{};
        m_memory = (std::uint32_t*)rx;
        m_rw = (std::uint32_t*)rw;
#elif defined(_WIN32)
        m_memory = (std::uint32_t*)VirtualAlloc(nullptr, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
#elif defined(__APPLE__)
#    if TARGET_OS_IPHONE
        m_memory = (std::uint32_t*)mmap(nullptr, size, PROT_READ | PROT_EXEC, MAP_ANON | MAP_PRIVATE, -1, 0);
#    else
        m_memory = (std::uint32_t*)mmap(nullptr, size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
#    endif
#elif defined(__NetBSD__)
        m_memory = (std::uint32_t*)mmap(nullptr, size, PROT_MPROTECT(PROT_READ | PROT_WRITE | PROT_EXEC), MAP_ANON | MAP_PRIVATE, -1, 0);
#elif defined(__OpenBSD__)
        m_memory = (std::uint32_t*)mmap(nullptr, size, PROT_READ | PROT_EXEC, MAP_ANON | MAP_PRIVATE, -1, 0);
#else
        m_memory = (std::uint32_t*)mmap(nullptr, size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE, -1, 0);
#endif

        if (m_memory == nullptr)
            throw std::bad_alloc{};
    }

    ~CodeBlock()
    {
        if (m_memory == nullptr)
            return;

#if defined(_WIN32)
        VirtualFree((void*)m_memory, 0, MEM_RELEASE);
#elif defined(OAKNUT_DUAL_MAP)
        oaknut_dual_map_free(m_memory, m_rw, m_size);
#else
        munmap(m_memory, m_size);
#endif
    }

    CodeBlock(const CodeBlock&) = delete;
    CodeBlock& operator=(const CodeBlock&) = delete;
    CodeBlock(CodeBlock&&) = delete;
    CodeBlock& operator=(CodeBlock&&) = delete;

    // Executable view.
    std::uint32_t* ptr() const
    {
        return m_memory;
    }

    // Writable view (same as ptr() unless dual-mapped).
    std::uint32_t* wptr() const
    {
        return m_rw ? m_rw : m_memory;
    }

    void protect()
    {
#if defined(OAKNUT_DUAL_MAP)
        // Dual map: the RW alias is always writable. MAP_JIT mode: this thread back to RX (nests with unprotect).
        oaknut_jit_write_end();
#elif defined(__APPLE__) && !TARGET_OS_IPHONE
        pthread_jit_write_protect_np(1);
#elif defined(__APPLE__) || defined(__NetBSD__) || defined(__OpenBSD__)
        mprotect(m_memory, m_size, PROT_READ | PROT_EXEC);
#endif
    }

    void unprotect()
    {
#if defined(OAKNUT_DUAL_MAP)
        oaknut_jit_write_begin();
#elif defined(__APPLE__) && !TARGET_OS_IPHONE
        pthread_jit_write_protect_np(0);
#elif defined(__APPLE__) || defined(__NetBSD__) || defined(__OpenBSD__)
        mprotect(m_memory, m_size, PROT_READ | PROT_WRITE);
#endif
    }

    void invalidate(std::uint32_t* mem, std::size_t size)
    {
#if defined(__APPLE__)
        sys_icache_invalidate(mem, size);
#elif defined(_WIN32)
        FlushInstructionCache(GetCurrentProcess(), mem, size);
#else
        static std::size_t icache_line_size = 0x10000, dcache_line_size = 0x10000;

        std::uint64_t ctr;
        __asm__ volatile("mrs %0, ctr_el0"
                         : "=r"(ctr));

        const std::size_t isize = icache_line_size = std::min<std::size_t>(icache_line_size, 4 << ((ctr >> 0) & 0xf));
        const std::size_t dsize = dcache_line_size = std::min<std::size_t>(dcache_line_size, 4 << ((ctr >> 16) & 0xf));

        const std::uintptr_t end = (std::uintptr_t)mem + size;

        for (std::uintptr_t addr = ((std::uintptr_t)mem) & ~(dsize - 1); addr < end; addr += dsize) {
            __asm__ volatile("dc cvau, %0"
                             :
                             : "r"(addr)
                             : "memory");
        }
        __asm__ volatile("dsb ish\n"
                         :
                         :
                         : "memory");

        for (std::uintptr_t addr = ((std::uintptr_t)mem) & ~(isize - 1); addr < end; addr += isize) {
            __asm__ volatile("ic ivau, %0"
                             :
                             : "r"(addr)
                             : "memory");
        }
        __asm__ volatile("dsb ish\nisb\n"
                         :
                         :
                         : "memory");
#endif
    }

    void invalidate_all()
    {
        invalidate(m_memory, m_size);
    }

protected:
    std::uint32_t* m_memory;
    std::uint32_t* m_rw = nullptr;
    std::size_t m_size = 0;
};

#if defined(OAKNUT_DUAL_MAP)
// Code may be written while this lives (MAP_JIT mode: this thread's JIT pages are RW, not executable).
// On exit the thread's write depth goes back to what it was, so unbalanced protect()/unprotect() inside are healed.
class JitWriteScope {
public:
    JitWriteScope()
        : m_depth(oaknut_jit_write_depth())
    {
        oaknut_jit_write_begin();
    }
    ~JitWriteScope() { oaknut_jit_write_restore(m_depth); }
    JitWriteScope(const JitWriteScope&) = delete;
    JitWriteScope& operator=(const JitWriteScope&) = delete;

private:
    int m_depth;
};
#else
class JitWriteScope {};
#endif

}  // namespace oaknut

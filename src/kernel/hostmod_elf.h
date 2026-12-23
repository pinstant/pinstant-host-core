// hostmod_elf.h - load a host module image (an AArch64 static-PIE ELF built by the
// SDK, sdk/host/drivers/) from memory: pure functions, no kernel state, so the host
// test (test/hostmod_host) runs them as they are. GPL-2.0-or-later.
#ifndef HOSTMOD_ELF_H
#define HOSTMOD_ELF_H
#include <stdint.h>
#include <string.h>

typedef struct { uint8_t ident[16]; uint16_t type, machine; uint32_t version; uint64_t entry, phoff, shoff;
                 uint32_t flags; uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx; } hm_ehdr;
typedef struct { uint32_t type, flags; uint64_t offset, vaddr, paddr, filesz, memsz, align; } hm_phdr;
typedef struct { int64_t tag; uint64_t val; } hm_dyn;
typedef struct { uint64_t offset, info; int64_t addend; } hm_rela;

#define HM_IMAGE_ALIGN 0x10000ULL                 // as loader_layout: 64 KB

// The image's size in memory (highest PT_LOAD end, rounded to 64 KB), or 0 if
// `elf` is not a loadable AArch64 static-PIE linked at 0.
static inline uint64_t hm_elf_image_size(const uint8_t *elf, uint64_t len)
{
    hm_ehdr eh;
    if (!elf || len < sizeof eh) return 0;
    memcpy(&eh, elf, sizeof eh);
    if (memcmp(eh.ident, "\177ELF", 4) || eh.ident[4] != 2 || eh.ident[5] != 1 || eh.machine != 183 ||
        eh.type != 3 || eh.phentsize != sizeof(hm_phdr) || !eh.phnum || eh.phnum > 32 ||
        eh.phoff > len || (uint64_t)eh.phnum * sizeof(hm_phdr) > len - eh.phoff) return 0;
    uint64_t lo = ~0ULL, hi = 0;
    for (unsigned i = 0; i < eh.phnum; i++) {
        hm_phdr ph;
        memcpy(&ph, elf + eh.phoff + i * sizeof ph, sizeof ph);
        if (ph.type != 1) continue;                                  // PT_LOAD
        if (ph.filesz > ph.memsz || ph.offset > len || ph.filesz > len - ph.offset ||
            ph.vaddr > (1ULL << 32) || ph.memsz > (1ULL << 32)) return 0;
        if (ph.vaddr < lo) lo = ph.vaddr;
        if (ph.vaddr + ph.memsz > hi) hi = ph.vaddr + ph.memsz;
    }
    if (lo != 0 || !hi || eh.entry >= hi) return 0;
    return (hi + HM_IMAGE_ALIGN - 1) & ~(HM_IMAGE_ALIGN - 1);
}

// Copy the image to `dst` (room >= hm_elf_image_size), zero the rest, apply
// R_AARCH64_RELATIVE relocations for run address `run_base` (dst's address
// when it runs). Returns the entry's offset in the image, or -1.
static inline int64_t hm_elf_load(const uint8_t *elf, uint64_t len, uint8_t *dst, uint64_t room, uint64_t run_base)
{
    uint64_t img = hm_elf_image_size(elf, len);
    if (!img || img > room) return -1;
    hm_ehdr eh;
    memcpy(&eh, elf, sizeof eh);
    memset(dst, 0, img);
    for (unsigned i = 0; i < eh.phnum; i++) {
        hm_phdr ph;
        memcpy(&ph, elf + eh.phoff + i * sizeof ph, sizeof ph);
        if (ph.type == 1 && ph.filesz) memcpy(dst + ph.vaddr, elf + ph.offset, ph.filesz);
    }
    for (unsigned i = 0; i < eh.phnum; i++) {
        hm_phdr ph;
        memcpy(&ph, elf + eh.phoff + i * sizeof ph, sizeof ph);
        if (ph.type != 2) continue;                                  // PT_DYNAMIC
        if (ph.vaddr >= img) return -1;
        uint64_t rela = 0, relasz = 0, relaent = sizeof(hm_rela);
        for (uint64_t at = ph.vaddr; at + sizeof(hm_dyn) <= img; at += sizeof(hm_dyn)) {
            hm_dyn d;
            memcpy(&d, dst + at, sizeof d);
            if (d.tag == 0) break;                                   // DT_NULL
            if (d.tag == 7) rela = d.val;
            else if (d.tag == 8) relasz = d.val;
            else if (d.tag == 9) relaent = d.val;
            else if (d.tag == 36) return -1;                         // DT_RELR: not produced by the SDK
        }
        if (relaent != sizeof(hm_rela) || rela > img || relasz > img - rela) return -1;
        for (uint64_t k = 0; k < relasz / sizeof(hm_rela); k++) {
            hm_rela r;
            memcpy(&r, dst + rela + k * sizeof r, sizeof r);
            uint32_t t = (uint32_t)r.info;
            if (t == 0) continue;
            if (t != 1027 || r.offset > img - 8) return -1;          // R_AARCH64_RELATIVE only
            uint64_t v = run_base + (uint64_t)r.addend;
            memcpy(dst + r.offset, &v, 8);
        }
    }
    return (int64_t)eh.entry;
}
#endif

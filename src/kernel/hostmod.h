// hostmod.h - host modules: drivers built by the SDK (sdk/host/drivers/), embedded in
// the kernel and run beside a program to serve one of its side tables
// (sdk docs/graphics-architecture.md section 4; contract: pin_hostmod.h).
//
// Module #1: "shaderpkg-v3d" (Mesa V3DV + sdk host/shaderpkg) -> PIN_SHADERPKG_ABI.
// Module #2: "pgl-v3d" (sdk host/pgl: pgl's renderer on the V3D) -> PIN_PGL_ABI.
//
// Memory: a program whose ELF asks for it (a PIN_NOTE_TYPE_HOSTMEM note, emitted by
// pgl's pgl_shader.o and pgl_client.o) gets the top of its slot kept for the module
// when it loads:
//   [region: module image | module heap | record (64 KB) ] = slot top
// With two modules the second region sits right under the first (its record at its
// own top); rec_of() walks down from the slot top.
// so everything the module touches is the program's memory: the kernel's pointer
// checks, GPU buffer ownership, threads and suspend snapshots treat it as the
// program's, and it goes when the program goes. The record (state, the published
// table) lives in the region too, so a program restored from a snapshot keeps it.
//
// The program reaches the driver only through the table get_abi returns.
// GPL-2.0-or-later.
#ifndef HOSTMOD_H
#define HOSTMOD_H
#include <stdint.h>

#define HOSTMOD_SHADERPKG_ABI 0x53504B01u   // PIN_SHADERPKG_ABI (sdk pin_shaderpkg.h)
#define HOSTMOD_PGL_ABI       0x50474C01u   // PIN_PGL_ABI (sdk pin_pgl.h)
#define HOSTMOD_MAX_REGIONS   2             // modules one program can have
#define HOSTMOD_PGL_HEAP_MIN_MB 4u          // pgl's renderer needs little (textures are GPU buffers)
#define HOSTMOD_REC_BYTES     0x10000ULL    // the record page at the slot's top
#define HOSTMOD_HEAP_MIN_MB   32u
#define HOSTMOD_HEAP_MAX_MB   128u

struct prog;

// Is a module for side table `table` built into this kernel?
int hostmod_serves(uint32_t table);

// The bytes kept at the slot's top for `table` with a heap hint of heap_mb (0 = none).
uint64_t hostmod_region_bytes(uint32_t table, uint32_t heap_mb);

// At load (loader.c load_elf): keep the region at the heap's top for `table` if the
// heap [heap_base, heap_base + *heap_size) can spare it; shrinks *heap_size and writes
// the record. Call once per table (at most HOSTMOD_MAX_REGIONS), the first time with
// the heap reaching slot_top. Returns the region's base, or 0 (nothing kept; table 0
// or no room on the first call clears a stale record).
uint64_t hostmod_reserve(uint32_t table, uint32_t heap_mb, uint64_t heap_base, uint64_t *heap_size,
                         uint64_t slot_top);

// get_abi for a module-served table: the module's table (loaded on first use, on the
// calling program's context), or 0 when this program has no region / the module failed.
// *handled = 1 when `major` is a module table (the caller must not look further).
const void *hostmod_get_abi(struct prog *p, uint32_t major, uint32_t min_size, int *handled);

// 1 if [a, a+n) is inside one of p's ready modules: kind 1 its image (code), kind 2
// its heap. The thread ABI's create uses it so a module may start a worker of its
// program (Mesa's queue thread) with its own code and stack; a cart's own threads
// still have to live in the cart's image and heap.
int hostmod_range(struct prog *p, uint64_t a, uint64_t n, int kind);

// Pure layout helper (host-tested): may a region of `need` bytes come off the top of a
// heap of heap_size bytes? The heap keeps at least half and at least 64 MB.
static inline int hostmod_fits(uint64_t heap_size, uint64_t need)
{
    if (need >= heap_size) return 0;
    uint64_t left = heap_size - need;
    return left >= (64ULL << 20) && left >= heap_size / 2;
}
// pgl's renderer is small and every pgl program needs it: the heap keeps half and >= 16 MB.
static inline int hostmod_fits_small(uint64_t heap_size, uint64_t need)
{
    if (need >= heap_size) return 0;
    uint64_t left = heap_size - need;
    return left >= (16ULL << 20) && left >= heap_size / 2;
}
#endif

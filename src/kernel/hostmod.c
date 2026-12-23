// hostmod.c - host modules (hostmod.h): load an SDK-built driver module into the top
// of a program's slot and serve its side table. GPL-2.0-or-later.
#include <stdio.h>
#include <string.h>
#include "hostmod.h"
#include "hostmod_elf.h"
#include "pin_hostmod.h"
#include "pin_shaderpkg.h"
#include "loader_int.h"
#define PIN_PLAT_HOSTMOD                  // platform hooks this file uses (pin_plat.h)
#include "pin_plat.h"

void ctx_switch(struct ctx *save, const struct ctx *load);   // loader.c

#ifndef USE_HOSTMOD
#define USE_HOSTMOD 1
#endif

#if USE_HOSTMOD
// Module #1, built in sdk/host/drivers/shaderpkg-v3d (assets/hostmod/README.md).
__asm__(".section .rodata\n.balign 16\n.global hostmod_spk_elf\nhostmod_spk_elf:\n"
        ".incbin \"assets/hostmod/shaderpkg-v3d.elf\"\n"
        ".global hostmod_spk_elf_end\nhostmod_spk_elf_end:\n.previous\n");
extern const uint8_t hostmod_spk_elf[], hostmod_spk_elf_end[];
// Module #2, built in sdk/host/drivers/pgl-v3d: pgl's renderer (PIN_PGL_ABI).
__asm__(".section .rodata\n.balign 16\n.global hostmod_pgl_elf\nhostmod_pgl_elf:\n"
        ".incbin \"assets/hostmod/pgl-v3d.elf\"\n"
        ".global hostmod_pgl_elf_end\nhostmod_pgl_elf_end:\n.previous\n");
extern const uint8_t hostmod_pgl_elf[], hostmod_pgl_elf_end[];
#endif

static const uint8_t *blob(uint32_t table, uint64_t *len)
{
#if USE_HOSTMOD
    if (table == HOSTMOD_SHADERPKG_ABI) {
        *len = (uint64_t)(hostmod_spk_elf_end - hostmod_spk_elf);
        return hostmod_spk_elf;
    }
    if (table == HOSTMOD_PGL_ABI) {
        *len = (uint64_t)(hostmod_pgl_elf_end - hostmod_pgl_elf);
        return hostmod_pgl_elf;
    }
#endif
    (void)table;
    *len = 0;
    return 0;
}

int hostmod_serves(uint32_t table)
{
    uint64_t n;
    const uint8_t *b = blob(table, &n);
    return b && hm_elf_image_size(b, n) != 0;
}

// ------------------------------------------------------------------ record ---
#define REC_MAGIC 0x52444D48u   // "HMDR"
enum { HM_RESERVED = 1, HM_LOADING, HM_READY, HM_FAILED };
struct hm_rec {
    uint32_t magic, state;
    uint32_t table, heap_mb;
    uint64_t base, size, image;          // region, image bytes
    const void *api;                     // the published table
    int32_t status;
    uint32_t _pad;
    struct ctx kctx, mctx;               // the kernel's side / the module's set-up
    struct pin_boot boot;
    char *argv[2];
    char name[32];
    struct pin_hostmod_api hm;
};
_Static_assert(sizeof(struct hm_rec) < HOSTMOD_REC_BYTES / 2, "record + set-up stack fit the page");

static struct hm_rec *rec_at(uint64_t slot_top) { return (struct hm_rec *)(uintptr_t)(slot_top - HOSTMOD_REC_BYTES); }

uint64_t hostmod_region_bytes(uint32_t table, uint32_t heap_mb)
{
    uint64_t n;
    const uint8_t *b = blob(table, &n);
    uint64_t img = b ? hm_elf_image_size(b, n) : 0;
    if (!img) return 0;
    uint32_t min_mb = table == HOSTMOD_PGL_ABI ? HOSTMOD_PGL_HEAP_MIN_MB : HOSTMOD_HEAP_MIN_MB;
    if (heap_mb < min_mb) heap_mb = min_mb;
    if (heap_mb > HOSTMOD_HEAP_MAX_MB) heap_mb = HOSTMOD_HEAP_MAX_MB;
    uint64_t need = img + ((uint64_t)heap_mb << 20) + HOSTMOD_REC_BYTES;
    return (need + 0x1FFFFF) & ~0x1FFFFFULL;              // 2 MB blocks
}

uint64_t hostmod_reserve(uint32_t table, uint32_t heap_mb, uint64_t heap_base, uint64_t *heap_size,
                         uint64_t slot_top)
{
    uint64_t need = table ? hostmod_region_bytes(table, heap_mb) : 0;
    uint64_t top = heap_base + *heap_size;                // under the regions kept so far
    int fits = table == HOSTMOD_PGL_ABI ? hostmod_fits_small(*heap_size, need) : hostmod_fits(*heap_size, need);
    if (!need || top > slot_top || !fits) {
        if (top == slot_top && *heap_size >= HOSTMOD_REC_BYTES)
            rec_at(slot_top)->magic = 0;                  // no stale record from the slot's last program
        if (table && need) st_log("hostmod: no room for table %08x's module (%lluM heap)", table,
                                  (unsigned long long)(*heap_size >> 20));
        return 0;
    }
    (void)slot_top;
    uint64_t base = top - need;
    struct hm_rec *r = rec_at(top);
    memset(r, 0, sizeof *r);
    r->magic = REC_MAGIC;
    r->state = HM_RESERVED;
    r->table = table;
    r->heap_mb = heap_mb;
    r->base = base;
    r->size = need;
    *heap_size = base - heap_base;
    return base;
}

// ------------------------------------------------------- the module's tables ---
static struct hm_rec *loading;           // the module being set up (one at a time: the caller's context)
static union { struct pin_abi t; uint8_t b[4096]; } mod_abi;   // the program's table with the module's heap
static uint32_t mod_abi_size;
static void (*real_exit)(int) __attribute__((noreturn));
static int (*real_region)(uint32_t, struct pin_mem_region *);

void hostmod_enter(struct hm_rec *r, uint64_t entry);
__asm__(".text\n.global hostmod_tramp\n.type hostmod_tramp, %function\nhostmod_tramp:\n"
        "    mov x0, x19\n    mov x1, x20\n    mov x29, #0\n    bl hostmod_enter\n1:  b 1b\n"
        ".size hostmod_tramp, . - hostmod_tramp\n");
void hostmod_tramp(void);

static void __attribute__((noreturn)) finish(struct hm_rec *r, int status)
{
    r->status = status;
    r->state = status == 0 && r->api ? HM_READY : HM_FAILED;
    struct ctx dead;
    ctx_switch(&dead, &r->kctx);
    for (;;) ;
}

void hostmod_enter(struct hm_rec *r, uint64_t entry)
{
    int code = ((int (*)(const struct pin_boot *))(uintptr_t)entry)(&r->boot);
    finish(r, code ? code : -1);         // returned without ready(): not set up
}

static void __attribute__((noreturn)) m_exit(int code)
{
    if (loading) finish(loading, code ? code : -1);
    real_exit(code);                     // later: a module fault ends its program, like its own code would
}
static int m_region(uint32_t which, struct pin_mem_region *o)
{
    if (!loading || which != PIN_MEM_HEAP || !o) return real_region(which, o);
    o->base = loading->base + loading->image;
    o->size = (uint64_t)(uintptr_t)loading - o->base;
    o->flags = PIN_MEM_CACHED;
    o->_pad = 0;
    return 0;
}
static int m_publish(uint32_t tag, const void *api)
{
    if (!loading || tag != loading->table || !api) return PIN_E_INVAL;
    loading->api = api;
    return 0;
}
static void __attribute__((noreturn)) m_ready(int status) { if (loading) finish(loading, status); for (;;) ; }

static const struct pin_abi *m_get_abi(uint32_t major, uint32_t min_size)
{
    if (major == PIN_HOSTMOD_ABI)
        return loading && min_size <= sizeof loading->hm ? (const struct pin_abi *)&loading->hm : 0;
    if (major == PIN_ABI_MAJOR) return min_size <= mod_abi_size ? &mod_abi.t : 0;
    if (major == HOSTMOD_SHADERPKG_ABI || major == HOSTMOD_PGL_ABI) return 0;   // never a module's own
    struct prog *p = cur;
    return p && p->boot.get_abi ? p->boot.get_abi(major, min_size) : 0;
}

static int mod_abi_init(void)
{
    if (mod_abi_size) return 0;
    const struct pin_abi *t = abi_get_table(PIN_ABI_MAJOR, sizeof(struct pin_abi));
    if (!t || t->size > sizeof mod_abi || t->size < sizeof(struct pin_abi)) return -1;
    memcpy(mod_abi.b, t, t->size);
    real_exit = t->sys_exit;
    real_region = t->mem_region;
    mod_abi.t.sys_exit = m_exit;
    mod_abi.t.mem_region = m_region;
    mod_abi_size = t->size;
    return 0;
}

static int load(struct prog *p, struct hm_rec *r)
{
    uint64_t n;
    const uint8_t *b = blob(r->table, &n);
    uint64_t img = b ? hm_elf_image_size(b, n) : 0;
    if (!img || img + HOSTMOD_REC_BYTES >= r->size || mod_abi_init()) return -1;
    int64_t entry = hm_elf_load(b, n, (uint8_t *)(uintptr_t)r->base, r->size - HOSTMOD_REC_BYTES, r->base);
    if (entry < 0) return -1;
    cache_sync_code((const void *)(uintptr_t)r->base, img);
    r->image = img;
    snprintf(r->name, sizeof r->name, "hostmod");
    r->argv[0] = r->name;
    r->argv[1] = 0;
    r->boot.magic = PIN_BOOT_MAGIC;
    r->boot.size = sizeof r->boot;
    r->boot.abi_major_min = r->boot.abi_major_max = PIN_ABI_MAJOR;
    r->boot.get_abi = m_get_abi;
    r->boot.argc = 1;
    r->boot.argv = r->argv;
    r->boot.game_id = p->boot.game_id;
    r->boot.app_type = p->boot.app_type;
    r->boot.permissions = p->boot.permissions;
    r->hm = (struct pin_hostmod_api){ .abi_major = PIN_HOSTMOD_ABI, .abi_minor = PIN_HOSTMOD_MINOR,
                                      .size = sizeof r->hm, .table = r->table,
                                      .publish = m_publish, .ready = m_ready };
    memset(&r->mctx, 0, sizeof r->mctx);
    r->mctx.x[0] = (uint64_t)(uintptr_t)r;                         // x19
    r->mctx.x[1] = r->base + (uint64_t)entry;                       // x20
    r->mctx.x[11] = (uint64_t)(uintptr_t)hostmod_tramp;             // x30
    r->mctx.sp = ((uint64_t)(uintptr_t)r + HOSTMOD_REC_BYTES - 64) & ~15ULL;   // the record page's top half
    r->state = HM_LOADING;
    loading = r;
    uint64_t t0 = st_ms();
    ctx_switch(&r->kctx, &r->mctx);                                 // back from finish()
    loading = 0;
    st_log("hostmod: table %08x for %s: %s (%d) in %llu ms, image %lluK, heap %lluM", r->table, p->id,
           r->state == HM_READY ? "ready" : "failed", r->status, (unsigned long long)(st_ms() - t0),
           (unsigned long long)(img >> 10), (unsigned long long)((r->size - img - HOSTMOD_REC_BYTES) >> 20));
    return r->state == HM_READY ? 0 : -1;
}

// This program's record for `table`, or 0. The regions are stacked down from the
// slot's top, each record at its own region's top.
static struct hm_rec *rec_of(struct prog *p, uint32_t table)
{
    if (!p) return 0;
    uint64_t heap_top = p->heap_base + p->heap_size;  // the regions are above the heap
    uint64_t top = p->base + p->size;
    for (int i = 0; i < HOSTMOD_MAX_REGIONS && top > heap_top; i++) {
        struct hm_rec *r = rec_at(top);
        if (r->magic != REC_MAGIC || r->base < heap_top || r->base + r->size != top) return 0;
        if (r->table == table) return r;
        top = r->base;
    }
    return 0;
}

int hostmod_range(struct prog *p, uint64_t a, uint64_t n, int kind)
{
    if (!p || !n || (kind != 1 && kind != 2)) return 0;
    uint64_t heap_top = p->heap_base + p->heap_size;
    uint64_t top = p->base + p->size;
    for (int i = 0; i < HOSTMOD_MAX_REGIONS && top > heap_top; i++) {
        struct hm_rec *r = rec_at(top);
        if (r->magic != REC_MAGIC || r->base < heap_top || r->base + r->size != top) return 0;
        uint64_t lo = kind == 1 ? r->base : r->base + r->image;
        uint64_t hi = kind == 1 ? r->base + r->image : top - HOSTMOD_REC_BYTES;
        if (r->state == HM_READY && a >= lo && a < hi && n <= hi - a) return 1;
        top = r->base;
    }
    return 0;
}

// PIN_PGL_ABI: the module is loaded when the program first asks for the table
// (libpgl does at pgl_init), on the caller's own context; then the program calls
// the module's own table.
static const void *pgl_module(struct prog *p, uint32_t min_size)
{
    struct hm_rec *r = rec_of(p, HOSTMOD_PGL_ABI);
    if (!r || r->state == HM_FAILED) return 0;
    if (r->state == HM_RESERVED && !loading) load(p, r);
    if (r->state != HM_READY || !r->api) return 0;
    const uint32_t *a = r->api;                         // abi_major, abi_minor, size
    return a[0] == HOSTMOD_PGL_ABI && a[2] >= min_size ? r->api : 0;
}

// The table programs get: in the kernel, so asking for it costs nothing (the dashboard
// asks at start to decide whether to offer shader wallpapers). The module is loaded at
// the first create(), on the caller's own context, then every entry forwards to it.
static const struct pin_shaderpkg_api *spk_module(int load_now)
{
    struct prog *p = cur;
    struct hm_rec *r = rec_of(p, HOSTMOD_SHADERPKG_ABI);
    if (!r) return 0;
    if (r->state == HM_RESERVED && load_now && !loading) load(p, r);
    if (r->state != HM_READY || !r->api) return 0;
    const struct pin_shaderpkg_api *a = r->api;
    return a->abi_major == PIN_SHADERPKG_ABI && a->size >= sizeof *a ? a : 0;
}
static int lz_create(const void *pshd, uint64_t len, uint32_t root, const char *assets)
{
    const struct pin_shaderpkg_api *a = spk_module(1);
    return a ? a->create(pshd, len, root, assets) : PIN_E_NOSYS;
}
static int lz_frame(int h, uint32_t tex, const struct pin_shaderpkg_frame *in, struct pin_shaderpkg_result *out)
{
    const struct pin_shaderpkg_api *a = spk_module(0);
    return a ? a->frame(h, tex, in, out) : PIN_E_INVAL;
}
static int lz_uses_audio(int h) { const struct pin_shaderpkg_api *a = spk_module(0); return a ? a->uses_audio(h) : 0; }
static void lz_destroy(int h) { const struct pin_shaderpkg_api *a = spk_module(0); if (a) a->destroy(h); }
static const struct pin_shaderpkg_api spk_lazy = {
    .abi_major = PIN_SHADERPKG_ABI, .abi_minor = PIN_SHADERPKG_MINOR, .size = sizeof spk_lazy,
    .create = lz_create, .frame = lz_frame, .uses_audio = lz_uses_audio, .destroy = lz_destroy,
};

const void *hostmod_get_abi(struct prog *p, uint32_t major, uint32_t min_size, int *handled)
{
    *handled = 0;
    if (major == HOSTMOD_PGL_ABI) { *handled = 1; return pgl_module(p, min_size); }
    if (major != HOSTMOD_SHADERPKG_ABI) return 0;
    *handled = 1;
    struct hm_rec *r = rec_of(p, major);
    if (!r || r->state == HM_FAILED || min_size > sizeof spk_lazy) return 0;
    return &spk_lazy;
}

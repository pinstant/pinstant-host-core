// platset.c - PPS1, the platform settings table (pin_platform_settings.h,
// docs/performance.md): the Pi's overclock ceilings and clock governor as
// descriptors for any shell to render, over system/config/perf.json (same
// format as before, so existing cards keep their settings; perfboot.c and the
// governor read it as they always did). The descriptors and the readings
// are pure (src/lib/platset_pi.h, host-tested in test/platset_host).
// GPL-2.0-or-later.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "pin_abi.h"
#include "../lib/json.h"
#define PIN_PLAT_PLATSET                  // platform hooks this file uses (pin_plat.h)
#include "pin_plat.h"
#include "platset.h"

#define PS_JSON SYS_DRV "/system/config/perf.json"

int  abi_caller_has(uint64_t perm);           // abi_core.c: the calling program holds the permission
void abi_caller_reboot(void);                 // abi.c: sys_reboot(PIN_REBOOT_NORMAL) for the caller

static struct perf_cfg cfg;
static uint32_t file_gen = 1, read_gen, my_gen = 1;

void platset_path_changed(const char *path)
{
    (void)path;                                // perfboot.c calls this only for perf.json
    __atomic_add_fetch(&file_gen, 1, __ATOMIC_RELEASE);
}

static void load(void)
{
    uint32_t g = __atomic_load_n(&file_gen, __ATOMIC_ACQUIRE);
    if (g == read_gen) return;
    read_gen = g;
    size_t n = 0;
    char *js = sysdrive_mounted() && st_exists(PS_JSON) ? st_read_file(PS_JSON, 4096, &n) : 0;
    perf_cfg_from_json(js, n, &cfg);
    free(js);
    my_gen++;
}

static void status(struct pspi_status *s)
{
    struct clockgov_status g;
    clockgov_status(&g);
    memset(s, 0, sizeof *s);
    s->known = g.arm_mhz != 0 || g.temp_mc != 0;
    s->arm_mhz = g.arm_mhz; s->v3d_mhz = g.v3d_mhz; s->temp_mc = g.temp_mc; s->throttled = g.throttled;
    s->mode = g.mode; s->state = g.state;
    s->arm_target = g.arm_target; s->v3d_target = g.v3d_target;
    s->arm_lo = g.arm_lo; s->arm_hi = g.arm_hi; s->v3d_lo = g.v3d_lo; s->v3d_hi = g.v3d_hi;
    s->arm_ceil = g.arm_ceil; s->v3d_ceil = g.v3d_ceil; s->ov = g.ov;
    s->cpu_pct = g.cpu_pct; s->gpu_pct = g.gpu_pct; s->flags = g.flags;
}

static int ps_info(struct pin_pset_info *o) { if (!o) return PIN_E_INVAL; pspi_info(o); return 0; }
static int ps_count(void) { return PSPI_N; }
static int ps_describe(uint32_t i, struct pin_pset_desc *o)
{
    if (!o) return PIN_E_INVAL;
    load();
    struct pspi_status s;
    status(&s);
    struct pin_pset_desc d;
    int r = pspi_describe((int)i, &cfg, &s, &d);
    if (r) return r;
    uint32_t want = o->size && o->size < sizeof d ? o->size : sizeof d;
    memcpy(o, &d, want);
    o->size = want;
    return 0;
}
static int ps_option(uint32_t i, uint32_t n, struct pin_pset_option *o)
{
    if (!o) return PIN_E_INVAL;
    return i < PSPI_N ? pspi_option((int)i, (int)n, o) : PIN_E_NOENT;
}
static int ps_get(const char *id, int32_t *v)
{
    int i = pspi_find(id);
    if (i < 0) return PIN_E_NOENT;
    load();
    if (v) *v = pspi_value(i, &cfg);
    return 0;
}
static int ps_set(const char *id, int32_t v)
{
    int i = pspi_find(id);
    if (i < 0) return PIN_E_NOENT;
    if (!abi_caller_has(PIN_PERM_SYSTEM)) return PIN_E_ACCES;
    load();
    struct pspi_status s;
    status(&s);
    if ((s.flags & PSPI_F_NOCFG) && i <= PSPI_OV) return PIN_E_ACCES;     // READONLY on boot.img
    struct perf_cfg c = cfg;
    int r = pspi_set(i, v, &c);
    if (r < 0) return r;
    if (r == 1) { abi_caller_reboot(); return 0; }                         // "Restart now" (an armed trial runs on it)
    char js[512];
    int n = pspi_to_json(&c, js, sizeof js);
    if (st_write_atomic(PS_JSON, js, (size_t)n) != 0) return PIN_E_IO;
    cfg = c;
    perfboot_path_changed(PS_JSON);           // the governor takes the ranges; perfboot arms new ceilings
    read_gen = __atomic_load_n(&file_gen, __ATOMIC_ACQUIRE);   // our own write: cfg is already it
    my_gen++;
    return 0;
}
static int ps_apply(uint32_t *needs)
{
    if (!abi_caller_has(PIN_PERM_SYSTEM)) return PIN_E_ACCES;
    struct pspi_status s;
    status(&s);
    if (needs) *needs = pspi_reboot_pending(&s) ? PIN_PSET_APPLY_REBOOT : 0;
    return 0;
}
static uint32_t ps_generation(void)
{
    load();
    struct clockgov_status g;
    clockgov_status(&g);
    return my_gen + (g.flags << 20);          // perfboot's verdicts (restart, trial, failed) change descriptors
}
static int ps_stat_count(void) { struct pspi_status s; status(&s); return pspi_stat_count(&s); }
static int ps_stat(uint32_t i, struct pin_pset_stat *o)
{
    if (!o) return PIN_E_INVAL;
    struct pspi_status s;
    status(&s);
    struct pin_pset_stat t;
    int r = pspi_stat((int)i, &s, &t);
    if (r) return r;
    uint32_t want = o->size && o->size < sizeof t ? o->size : sizeof t;
    memcpy(o, &t, want);
    o->size = want;
    return 0;
}

static const struct pin_platform_settings_api api = {
    PIN_PLATFORM_SETTINGS_ABI, PIN_PSET_ABI_MINOR, sizeof api, 0,
    ps_info, ps_count, ps_describe, ps_option, ps_get, ps_set, ps_apply, ps_generation, ps_stat_count, ps_stat,
};

const struct pin_platform_settings_api *platset_table(uint32_t min_size)
{
    return min_size <= sizeof api ? &api : 0;
}

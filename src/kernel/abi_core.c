// abi_core.c - permission gates, PIN_ROOT_* path rules and the side-table dispatch
// of pin_abi (host core). GPL-2.0-or-later. See abi_core.h.
// Moved from the Pi kernel's abi.c (mkpath, NEED/NET_ANY, mp_only, migration_access,
// abi_caller_has, abi_get_abi), December 2026. The platform parts (which volume a
// root lives on, its folder, the platform's own side tables) are the PIN_PLAT_ABI_CORE
// hooks declared in abi_core.h.
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "abi_core.h"
#include "abi_table.h"
#include "hostmod.h"
#include "loader.h"
#include "pin_live_surface.h"
#include "pin_live_view.h"
#include "pin_wifi.h"
#include "syspolicy.h"
#define PIN_PLAT_ABI_CORE                    // platform hooks this file uses (pin_plat.h)
#include "pin_plat.h"

// ------------------------------------------------------ permission gates ---
int abi_caller_has(uint64_t perm) { return abi_perm_all(plat_abi_caller(), perm); }
int abi_mp_only(const struct prog *p) { return p && !(p->perms & PIN_PERM_NET) && (p->perms & PIN_PERM_MULTIPLAYER); }
// rc13: both privileges are required; never inspect an out pointer first.
int abi_migration_access(const struct prog *p) { return abi_perm_all(p, PIN_PERM_STORAGE_ALL | PIN_PERM_SYSTEM); }
int abi_shell_caller(const struct prog *p) { return p && p->slot == SLOT_SHELL; }
int abi_side_shell_only(uint32_t major)
{
    return major == PIN_WIFI_ABI || major == PIN_LIVE_SURFACE_ABI || major == PIN_LIVE_VIEW_ABI;   // agent D: anything else is told it does not exist
}

// -------------------------------------------------------- file-path rules ---
int abi_root_allowed(const struct prog *p, uint32_t root, const char *path, int write)
{
    static const uint64_t need[5] = { 0, 0, PIN_PERM_STORAGE_ALL, PIN_PERM_APPS_MANAGE, PIN_PERM_SAVES_ALL };
    if (root > PIN_ROOT_LOCAL || !path || !p) return PIN_E_INVAL;
    if (root == PIN_ROOT_LOCAL) return 0;            // (agent E) rc7: own local folder on the system drive, any program
    if (root == PIN_ROOT_SYSTEM)                     // (agent E) rc5: the system drive's /system/ folder; without
        // "system": stores.json for store clients, certs/cacert.pem read-only for "net" (syspolicy.h; agent C)
        return syspolicy_allowed(p->perms, path, write, loader_first_party(p)) ? 0 : PIN_E_ACCES;
    if (root >= PIN_ROOT_ENGINE) return p->app_type == PIN_APP_ENGINE ? 0 : PIN_E_ACCES;
    return (p->perms & need[root]) == need[root] ? 0 : PIN_E_ACCES;
}

int abi_path_check(const char *path)
{
    if (!path) return PIN_E_INVAL;
    if (strlen(path) > 255) return PIN_E_NAMETOOLONG;
    if (path[0] == '/') return PIN_E_ACCES;
    const char *s = path;
    while (*s) {
        const char *e = s;
        while (*e && *e != '/') e++;
        size_t k = (size_t)(e - s);
        if (k == 0 || (k == 1 && s[0] == '.') || (k == 2 && s[0] == '.' && s[1] == '.')) return PIN_E_ACCES;
        for (const char *q = s; q < e; q++) if (*q == '\\' || *q == ':' || (unsigned char)*q < 32) return PIN_E_ACCES;
        s = *e ? e + 1 : e;
    }
    return 0;
}

// Validate a relative sandbox path and build the platform path. 0 or PIN_E_*.
int abi_mkpath(struct prog *p, uint32_t root, const char *path, char *out, size_t outsz, int write)
{
    int r = abi_root_allowed(p, root, path, write);
    if (r) return r;
    if ((r = plat_fs_root_ready(p, root, write))) return r;
    if ((r = abi_path_check(path))) return r;
    if (root == PIN_ROOT_LOCAL &&                    // the folder is named after the id
        (!p->id[0] || strchr(p->id, '/') || strchr(p->id, '\\') || strchr(p->id, ':'))) return PIN_E_ACCES;
    char buf[160];
    const char *dir = 0;
    if ((r = plat_fs_root_dir(p, root, buf, sizeof buf, &dir))) return r;
    if (!dir) return PIN_E_IO;
    int w = path[0] ? snprintf(out, outsz, "%s/%s", dir, path) : snprintf(out, outsz, "%s", dir);
    return w < 0 || (size_t)w >= outsz ? PIN_E_NAMETOOLONG : 0;
}

// ------------------------------------------------------- side tables ---
const struct pin_abi *abi_get_abi(uint32_t major, uint32_t min_size)
{
    struct prog *p = plat_abi_caller();
    if (abi_side_shell_only(major) && !abi_shell_caller(p)) return 0;
    const void *side = 0;
    if (plat_abi_side(p, major, min_size, &side)) {
        const struct pin_abi *t = side;
        return t && min_size <= t->size ? t : 0;
    }
    int hm = 0;                                       // a host module's table (hostmod.h: pgl's shader path on V3DV)
    const void *mt = hostmod_get_abi(p, major, min_size, &hm);
    if (hm) return (const struct pin_abi *)mt;
    const struct pin_abi *t = abi_get_table(major, min_size);
    if (!t) st_log("abi: program asked for ABI %u size %u: not served", major, min_size);
    return t;
}

// abi_core.h - the platform-neutral rules behind the pin_abi entries (host core):
// permission gates, the PIN_ROOT_* file-path rules, and the side-table dispatch
// abi_get_abi(). GPL-2.0-or-later.
// Moved from the Pi kernel's abi.c (December 2026, docs/PLATFORM_PORTING.md 3.2).
// The platform's entries (abi_table.h) call these; the platform supplies the four
// PIN_PLAT_ABI_CORE hooks below (the first hook group with real plat_* prototypes).
#ifndef ABI_CORE_H
#define ABI_CORE_H

#include <stddef.h>
#include <stdint.h>
#include "pin_abi.h"

struct prog;

// ---------------------------------------------- platform hooks (ABI_CORE) ---
// The program the current call is made for (pi400: the foreground program, or the
// owner of the worker/background context running the call). 0 outside a program.
struct prog *plat_abi_caller(void);
// Is `root` usable now for `p`? 0, PIN_E_GONE (its volume is not there: no card, no
// system drive, the program's card was pulled) or PIN_E_ACCES (read-only now: a
// read-only root, or the volume is being written by an install). Called after the
// permission gate passed; `write` is any change.
int plat_fs_root_ready(const struct prog *p, uint32_t root, int write);
// The platform path of `root`'s folder for `p`, in `*dir` (may point into `buf`, which
// has `cap` bytes; PIN_ROOT_LOCAL's folder is made on first use). 0 or PIN_E_*.
// PIN_ROOT_GAME/SAVE/ENGINE/ENGINE_SAVE are normally p->game_dir etc. as the loader set them.
int plat_fs_root_dir(struct prog *p, uint32_t root, char *buf, size_t cap, const char **dir);
// The platform's side table for `major` (pin_*.h tables beginning with a struct
// pin_abi-style header: major, minor, size). Return 1 and set *table (0 = refused for
// this caller) if `major` is one the platform serves, else 0. The core then checks
// min_size against the table's size field and applies the shell-only gate.
int plat_abi_side(struct prog *p, uint32_t major, uint32_t min_size, const void **table);

// ------------------------------------------------------ permission gates ---
#define ABI_NET_ANY (PIN_PERM_NET | PIN_PERM_MULTIPLAYER)
// Any bit of `perm` granted (the NEED gate of most entries).
static inline int abi_perm_any(const struct prog *p, uint64_t perm);
// Every bit of `perm` granted.
static inline int abi_perm_all(const struct prog *p, uint64_t perm);
// The entry gate: return PIN_E_ACCES from the calling entry unless the caller has any
// bit of `perm`.
#define ABI_NEED(perm) do { if (!abi_perm_any(plat_abi_caller(), (perm))) return PIN_E_ACCES; } while (0)
int abi_caller_has(uint64_t perm);                  // all of `perm`, for the caller (platset.c, ...)
int abi_mp_only(const struct prog *p);              // "multiplayer" without "net": LAN peers only
int abi_migration_access(const struct prog *p);     // storage migration: storage.all AND system
int abi_shell_caller(const struct prog *p);         // the shell slot (Wi-Fi, live view, surfaces)
// Side tables only the shell may see (the core refuses them to anyone else).
int abi_side_shell_only(uint32_t major);

// -------------------------------------------------------- file-path rules ---
// The permission gate of a root: PIN_E_INVAL (no such root), PIN_E_ACCES or 0.
// PIN_ROOT_SYSTEM paths go through syspolicy.h; engine roots need an engine.
int abi_root_allowed(const struct prog *p, uint32_t root, const char *path, int write);
// A relative sandbox path: no leading '/', no empty, "." or ".." parts, no '\\', ':'
// or control characters, at most 255 bytes. 0, PIN_E_ACCES or PIN_E_NAMETOOLONG.
int abi_path_check(const char *path);
// Validate (gate, readiness, path) and build the platform path of `path` under `root`
// into out[outsz]. 0 or PIN_E_*. Used by every fs_* entry and worker file requests.
int abi_mkpath(struct prog *p, uint32_t root, const char *path, char *out, size_t outsz, int write);

// ------------------------------------------------------- side tables ---
// boot->get_abi: the platform's side tables, then host modules, then the v1 table.
const struct pin_abi *abi_get_abi(uint32_t major, uint32_t min_size);

// inline gates (need struct prog)
#include "loader_int.h"
static inline int abi_perm_any(const struct prog *p, uint64_t perm) { return p && (p->perms & perm) != 0; }
static inline int abi_perm_all(const struct prog *p, uint64_t perm) { return p && (p->perms & perm) == perm; }

#endif

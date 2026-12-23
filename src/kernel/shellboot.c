// shellboot.c - the boot shim for shell carts (docs/CARTS.md 1.6). GPL-2.0-or-later.
//
// /pinstant/system/shell (card) names the shell cart's id. The shim runs it
// from its verified cart (loader start() checks the Pinstant signature and the
// "shell" grant every time); a cart that is in /pinstant/carts/<id>/ but not
// unpacked yet is installed first. If there is no shell cart, or it can't
// start, or it crashes 3 times (or exits right away 5 times in a row), boot
// falls back to the legacy path: system/shell.json on the system drive, then
// the dashboard built into the kernel.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define PIN_PLAT_SHELLBOOT                  // platform hooks this file uses (pin_plat.h)
#include "pin_plat.h"
#include "loader.h"
#include "cartfs.h"
#include "games.h"

#define SHELL_ID_FILE PIN_DIR "/system/shell"

// The platform's version tag / dev-state names the running dashboard: a shell
// cart is not in the system drive's shells folder it reads by default (0: it
// failed; name the fallback again).
extern void plat_shell_cart_started(const char *id) __attribute__((weak));


static int read_id(char *id, size_t n)
{
    size_t len;
    char *s = st_read_file(SHELL_ID_FILE, 256, &len);
    if (!s) return -1;
    size_t k = 0;
    for (size_t i = 0; i < len && k + 1 < n; i++) {
        char c = s[i];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') { if (k) break; continue; }
        id[k++] = c;
    }
    id[k] = 0;
    free(s);
    for (const char *c = id; *c; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '.' || *c == '-')) return -1;
    return k ? 0 : -1;
}

// 0: no shell cart (or it failed): continue with the legacy shell. Does not
// return while the shell cart keeps running.
int shellboot_run(void)
{
    char id[72], err[96] = "", path[200];
    if (!storage_mounted()) return 0;
    if (read_id(id, sizeof id)) return 0;
    sysboot_logq("shellboot: shell cart %s", id);
    uint32_t v;
    if (!cartfs_installed(id, 0, 0, 0, 0)) {
        if (cartfs_newest(id, path, sizeof path, &v)) {
            sysboot_log("shellboot: shell cart %s is not installed", id);
            return 0;
        }
        if (cartfs_install(path, 0, 0, err, sizeof err)) {
            sysboot_log("shellboot: %s: %s. Shell cart failed, using recovery dashboard", id, err);
            return 0;
        }
        games_rescan();
    }
    char gdir[128], sdir[128];
    snprintf(gdir, sizeof gdir, PIN_GAMES "/%s", id);
    snprintf(sdir, sizeof sdir, PIN_SAVES "/%s", id);
    int quick = 0;
    for (;;) {
        uint64_t t0 = st_ms();
        err[0] = 0;
        sysboot_logq("shellboot: starting %s", id);
        if (plat_shell_cart_started) plat_shell_cart_started(id);
        int x = loader_shell_session_cart(id, gdir, sdir, err, sizeof err);
        sysboot_log("shellboot: %s ended (%d%s%s)", id, x, err[0] ? ", " : "", err);
        if (x < 0) break;                            // refused, or crashed 3 times
        quick = st_ms() - t0 < 2000 ? quick + 1 : 0;
        if (quick >= 5) { snprintf(err, sizeof err, "quit right after starting 5 times"); break; }
    }
    sysboot_log("Shell cart failed, using recovery dashboard (%s)", err[0] ? err : "?");
    if (plat_shell_cart_started) plat_shell_cart_started(0);   // back to the fallback dashboard's name
    return 0;
}

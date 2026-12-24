// cartfs.c - PCT4 carts on the card: trust, install, launch gate (cartfs.h).
// GPL-2.0-or-later.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cartfs.h"
#define PIN_PLAT_CARTFS                  // platform hooks this file uses (pin_plat.h)
#include "pin_plat.h"
#include "loader.h"
#include "../lib/json.h"
#include "pin_abi.h"
#if USE_REMOTE
#include "../net/remote.h"
#endif

// Built-in root keys: build.sh writes $OUT/gen/cart_roots.inc from
// PCART_ROOT_KEYS (272-byte files: key id + modulus, `pin cart` / signer
// output). No roots = no cart verifies (fail closed).
static const uint8_t cart_roots[][272] = {
#if __has_include("cart_roots.inc")
#include "cart_roots.inc"
#endif
    { 0 }
};

static struct cart_trust trust;
static int trust_ok, trust_dev;
static uint32_t trust_ring;                          // keyring file version trust was loaded from (0 = none)

static int devmode(void)
{
#if USE_REMOTE
    return remote_enabled() || remote_devmode_forced();
#else
    return 0;
#endif
}

// ------------------------------------------------------------- file I/O ---
static int fil_read(void *u, uint64_t off, void *buf, uint64_t n)
{
    FIL *f = u;
    UINT br;
    if (f_lseek(f, off) != FR_OK) return -1;
    uint8_t *p = buf;
    while (n) {
        UINT k = n > (8u << 20) ? (8u << 20) : (UINT)n;
        if (f_read(f, p, k, &br) != FR_OK || br != k) return -1;
        p += k; n -= k;
    }
    st_busy_tick();                                  // long verifies keep the watchdog fed
    return 0;
}

static int open_src(const char *path, FIL *f, struct cart_src *s)
{
    if (f_open(f, path, FA_READ) != FR_OK) return -1;
    s->read = fil_read;
    s->u = f;
    s->size = f_size(f);
    return 0;
}

int cartfs_newest(const char *id, char *path, size_t psz, uint32_t *version)
{
    char d[160];
    snprintf(d, sizeof d, CART_DIR "/%s", id);
    DIR dd;
    FILINFO fi;
    long best = -1;
    if (f_opendir(&dd, d) != FR_OK) return -1;
    while (f_readdir(&dd, &fi) == FR_OK && fi.fname[0]) {
        if (fi.fattrib & AM_DIR) continue;
        char *e;
        long v = strtol(fi.fname, &e, 10);
        if (e != fi.fname && !strcmp(e, ".pcart") && v > best) best = v;
    }
    f_closedir(&dd);
    if (best < 0) return -1;
    snprintf(path, psz, "%s/%ld.pcart", d, best);
    if (version) *version = (uint32_t)best;
    return 0;
}

// ---------------------------------------------------------------- trust ---
void cartfs_trust_reset(void) { trust_ok = 0; }

const struct cart_trust *cartfs_trust(void)
{
    int dm = devmode();
    // the shell installs a new keyring as a plain file (libpinsys): look for it on every call, so it
    // counts at once and not only after a restart
    char p[200];
    uint32_t v = 0;
    int have = cartfs_newest(CART_KEYRING_ID, p, sizeof p, &v) == 0;
    if (trust_ok && dm == trust_dev && v == trust_ring) return &trust;
    memset(&trust, 0, sizeof trust);
    static const uint8_t zero16[16];
    for (size_t i = 0; i < sizeof cart_roots / sizeof cart_roots[0]; i++)
        if (memcmp(cart_roots[i], zero16, 16)) cart_trust_add_key(&trust, cart_roots[i], cart_roots[i] + 16, PCT4_KEYROLE_RELEASE);
    trust.nroots = trust.nkeys;
    if (!trust.nroots) st_log("carts: no root key built in (PCART_ROOT_KEYS): carts can't be verified");
    trust.dev = dm;
    if (have) {
        FIL f;
        struct cart_src s;
        char err[96] = "";
        if (open_src(p, &f, &s) == 0) {
            int r = cart_trust_load_keyring(&trust, &s, err, sizeof err);
            f_close(&f);
            if (r) st_log("carts: keyring v%u refused: %s", (unsigned)v, err);
            else st_log("carts: keyring v%u: %u keys, %u+%u+%u revoked", (unsigned)v, trust.nkeys,
                        trust.n_rev_key, trust.n_rev_cart, trust.n_rev_sha);
        }
    }
    trust.now = 0;                                   // expiry checks need a trusted clock: off for now
    trust_ok = 1;
    trust_dev = dm;
    trust_ring = v;
    return &trust;
}

int cartfs_verify_path(const char *path, int level, struct cart_info *ci, char *err, size_t es)
{
    FIL f;
    struct cart_src s;
    if (open_src(path, &f, &s)) { snprintf(err, es, "can't open %s", path); memset(ci, 0, sizeof *ci); return -1; }
    int r = cart_verify(&s, cartfs_trust(), level, ci, err, es);
    f_close(&f);
    return r;
}

// ------------------------------------------------------------ installed ---
static int id_ok(const char *id)
{
    size_t n = strlen(id);
    if (!n || n > 63 || id[0] == '.') return 0;
    for (const char *c = id; *c; c++)
        if (!((*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '.' || *c == '-')) return 0;
    return 1;
}

int cartfs_installed(const char *id, char *cart_path, size_t psz, uint32_t *version, uint8_t sha[32])
{
    if (!id_ok(id)) return 0;
    char p[200];
    snprintf(p, sizeof p, PIN_GAMES "/%s/cart.json", id);
    size_t n;
    char *js = st_read_file(p, 4096, &n);
    if (!js) return 0;
    json_tok_t t[16];
    int nt = json_parse(js, n, t, 16);
    int64_t v = 0;
    char hx[72] = "";
    int ok = nt > 0 && !json_get_int(js, t, nt, 0, "version", &v) && v > 0 && v < 0x7fffffff;
    json_get_str(js, t, nt > 0 ? nt : 0, 0, "sha256", hx, sizeof hx);
    free(js);
    if (!ok) return 0;
    if (sha && cart_unhex(hx, sha, 32)) memset(sha, 0, 32);
    if (cart_path) snprintf(cart_path, psz, CART_DIR "/%s/%ld.pcart", id, (long)v);
    if (version) *version = (uint32_t)v;
    return 1;
}

int cartfs_launch_check(const char *id, struct cartfs_launch *out, char *err, size_t es)
{
    uint8_t sha[32];
    memset(out, 0, sizeof *out);
    if (!cartfs_installed(id, out->path, sizeof out->path, &out->version, sha)) return 0;
    if (cart_revoked_sha(cartfs_trust(), sha)) { snprintf(err, es, "withdrawn by Pinstant"); return -1; }
    struct cart_info ci;
    int r = cartfs_verify_path(out->path, CART_V_CODE, &ci, err, es);
    if (r) { st_log("carts: %s refused at launch: %s", id, err); return r < 0 ? r : -1; }
    if (strcmp(ci.id, id) || ci.version != out->version) {
        snprintf(err, es, "cart does not match its install");
        cart_info_free(&ci);
        return -1;
    }
    out->slice_off = ci.slice_off;
    out->slice_size = ci.slice_size;
    out->perms = ci.perms;
    out->flags = ci.flags;
    out->kind = ci.kind;
    cart_info_free(&ci);
    if (out->kind == PCT4_KIND_BRIDGE) { snprintf(err, es, "a store bridge is never started (the shell runs its script)"); return -1; }
    if (!out->slice_size && out->kind != PCT4_KIND_DATA) { snprintf(err, es, "no %s program in this cart", pct4_cpu_name(CART_HOST_CPU)); return -1; }
    return 1;
}

// -------------------------------------------------------------- install ---
static int copy_file(const char *from, const char *to, char *err, size_t es)
{
    FIL a, b;
    if (f_open(&a, from, FA_READ) != FR_OK) { snprintf(err, es, "can't open the cart"); return -1; }
    if (f_open(&b, to, FA_CREATE_ALWAYS | FA_WRITE) != FR_OK) { f_close(&a); snprintf(err, es, "can't create %s", to); return -1; }
    uint8_t *buf = malloc(256 << 10);
    int r = buf ? 0 : -1;
    UINT br, bw;
    if (f_size(&a)) f_expand(&b, f_size(&a), 0);
    while (!r) {
        if (f_read(&a, buf, 256 << 10, &br) != FR_OK) { r = -1; break; }
        if (!br) break;
        if (f_write(&b, buf, br, &bw) != FR_OK || bw != br) { r = -1; break; }
        st_busy_tick();
    }
    free(buf);
    f_close(&a);
    if (f_close(&b) != FR_OK) r = -1;
    if (r) { f_unlink(to); snprintf(err, es, "copy failed (card full?)"); }
    return r;
}

struct unpack { struct cart_src *s; const char *dir; const char *prefix; char *err; size_t es; uint8_t *buf; };

static int unpack_cb(void *u, const char *name, uint64_t off, uint64_t size, const uint8_t sha[32])
{
    struct unpack *x = u;
    char p[300];
    snprintf(p, sizeof p, "%s/%s%s", x->dir, x->prefix, name);
    if (!strcmp(name, "cart.json") || !strcmp(name, "manifest.json") || !strcmp(name, ".verified")) {
        snprintf(x->err, x->es, "reserved file name in the cart: %s", name);
        return -1;
    }
    char *slash = strrchr(p, '/');
    *slash = 0;
    if (st_mkdir_p(p) != FR_OK) { snprintf(x->err, x->es, "mkdir failed"); return -1; }
    *slash = '/';
    FIL f;
    if (f_open(&f, p, FA_CREATE_ALWAYS | FA_WRITE) != FR_OK) { snprintf(x->err, x->es, "create %.60s failed", name); return -1; }
    if (size) f_expand(&f, size, 0);
    struct pct4_sha256 h;
    pct4_sha256_init(&h);
    int r = 0;
    while (size && !r) {
        uint64_t k = size > (256u << 10) ? (256u << 10) : size;
        UINT bw;
        if (x->s->read(x->s->u, off, x->buf, k) || f_write(&f, x->buf, (UINT)k, &bw) != FR_OK || bw != k) r = -1;
        pct4_sha256_update(&h, x->buf, (size_t)k);
        off += k; size -= k;
    }
    if (f_close(&f) != FR_OK) r = -1;
    if (r) { snprintf(x->err, x->es, "write %.60s failed (card full?)", name); return -1; }
    uint8_t d[32];
    pct4_sha256_final(&h, d);
    if (memcmp(d, sha, 32)) { snprintf(x->err, x->es, "%.60s: sha256 mismatch", name); return -1; }
    return 0;
}

static void remove_other_versions(const char *id, uint32_t keep)
{
    char d[160], p[200];
    snprintf(d, sizeof d, CART_DIR "/%s", id);
    DIR dd;
    FILINFO fi;
    char names[16][32];
    int n = 0;
    if (f_opendir(&dd, d) != FR_OK) return;
    while (n < 16 && f_readdir(&dd, &fi) == FR_OK && fi.fname[0]) {
        char *e;
        long v = strtol(fi.fname, &e, 10);
        if (!(fi.fattrib & AM_DIR) && e != fi.fname && (!strcmp(e, ".pcart") || !strcmp(e, ".pcart.tmp")) &&
            (uint32_t)v != keep && strlen(fi.fname) < 32) strcpy(names[n++], fi.fname);
    }
    f_closedir(&dd);
    for (int i = 0; i < n; i++) { snprintf(p, sizeof p, "%s/%s", d, names[i]); f_unlink(p); }
}

int cartfs_install(const char *path, char *id_out, size_t idsz, char *err, size_t es)
{
    // 1. the header, for the id and version (nothing is trusted yet)
    FIL f;
    struct cart_src s;
    uint8_t hdr[PCT4_HEADER_SIZE + PCT4_SECTION_SIZE * PCT4_MAX_SECTIONS];
    struct pct4_cart pc;
    if (open_src(path, &f, &s)) { snprintf(err, es, "can't open the cart"); return -1; }
    uint64_t pre = s.size < sizeof hdr ? s.size : sizeof hdr;
    int r = (s.size < PCT4_HEADER_SIZE || s.read(s.u, 0, hdr, pre)) ? PCT4_E_TRUNCATED : pct4_parse(hdr, pre, s.size, &pc);
    f_close(&f);
    if (r) { snprintf(err, es, "not a valid cart: %s", pct4_strerror(r)); return r; }
    char id[65];
    memcpy(id, pc.id, 64);
    id[64] = 0;
    if (!id_ok(id)) { snprintf(err, es, "bad cart id"); return -1; }
    if (id_out) snprintf(id_out, idsz, "%s", id);
    // 2. copy into place as .tmp, then verify THAT copy in full (no swap-after-check)
    char dir[160], tmp[200], fin[200];
    snprintf(dir, sizeof dir, CART_DIR "/%s", id);
    snprintf(tmp, sizeof tmp, "%s/%u.pcart.tmp", dir, (unsigned)pc.version);
    snprintf(fin, sizeof fin, "%s/%u.pcart", dir, (unsigned)pc.version);
    if (st_mkdir_p(dir) != FR_OK) { snprintf(err, es, "can't create %s", dir); return -1; }
    int was_fin = !strcmp(path, fin);                // installing the file already in place (shellboot)
    if (strcmp(path, fin) && strcmp(path, tmp)) { if (copy_file(path, tmp, err, es)) return -1; }
    else if (was_fin) { f_unlink(tmp); if (f_rename(fin, tmp) != FR_OK) { snprintf(err, es, "rename failed"); return -1; } }
    struct cart_info ci;
    if (open_src(tmp, &f, &s)) { snprintf(err, es, "can't reopen the cart"); return -1; }
    r = cart_verify(&s, cartfs_trust(), CART_V_FULL, &ci, err, es);
    if (!r && (strcmp(ci.id, id) || ci.version != pc.version)) { r = -1; snprintf(err, es, "cart changed while installing"); }
    if (r) { f_close(&f); if (was_fin) f_rename(tmp, fin); else f_unlink(tmp); cart_info_free(&ci); return r < 0 ? r : -1; }
    // 3. kind gates
    if (ci.kind == PCT4_KIND_SYSTEM && strcmp(id, CART_KEYRING_ID)) {
        r = -1; snprintf(err, es, "system carts install through the OS update");
    } else if (ci.kind != PCT4_KIND_DATA && ci.kind != PCT4_KIND_SYSTEM && ci.kind != PCT4_KIND_BRIDGE) {   // codeless kinds
        if (!ci.slice_size) { r = -1; snprintf(err, es, "no %s program in this cart", pct4_cpu_name(CART_HOST_CPU)); }
        else if ((r = loader_check_elf_at(tmp, ci.slice_off, ci.slice_size, err, es))) r = r < 0 ? r : -1;
    }
    if (!r && ci.kind == PCT4_KIND_SYSTEM) {               // the keyring: no games folder
        f_close(&f);
        f_unlink(fin);
        if (f_rename(tmp, fin) != FR_OK) { snprintf(err, es, "rename failed"); cart_info_free(&ci); return -1; }
        remove_other_versions(id, ci.version);
        cart_info_free(&ci);
        cartfs_trust_reset();
        cartfs_trust();
        st_log("carts: installed keyring v%u", (unsigned)pc.version);
        return 0;
    }
    // 4. unpack to /pinstant/games/<id>.new
    char nw[160], cur[160], old[160], mk[200];
    snprintf(cur, sizeof cur, PIN_GAMES "/%s", id);
    snprintf(nw, sizeof nw, "%s.new", cur);
    snprintf(old, sizeof old, "%s.old", cur);
    if (!r) { st_rm_rf(nw); st_rm_rf(old); if (st_mkdir_p(nw) != FR_OK) { r = -1; snprintf(err, es, "can't create %s", nw); } }
    struct unpack u = { &s, nw, "", err, es, malloc(256 << 10) };
    if (!r && !u.buf) { r = -1; snprintf(err, es, "out of memory"); }
    const struct pct4_section *sec;
    if (!r && (sec = pct4_find(&ci.c, PCT4_SEC_ASSETS, 0))) r = cart_par1_each(&s, sec, unpack_cb, &u, err, es);
    if (!r && (sec = pct4_find(&ci.c, PCT4_SEC_DATA, 0))) r = cart_par1_each(&s, sec, unpack_cb, &u, err, es);
    if (!r && (sec = pct4_find(&ci.c, PCT4_SEC_MEDIA, 0))) { u.prefix = "media/"; r = cart_par1_each(&s, sec, unpack_cb, &u, err, es); }
    free(u.buf);
    f_close(&f);
    if (!r) {
        snprintf(mk, sizeof mk, "%s/manifest.json", nw);
        if (st_write_atomic(mk, ci.manifest, ci.manifest_len) != FR_OK) { r = -1; snprintf(err, es, "manifest write failed"); }
    }
    if (!r) {
        char hx[65], js[160];
        cart_hex(ci.file_sha, 32, hx);
        int n = snprintf(js, sizeof js, "{\"version\":%u,\"sha256\":\"%s\"}\n", (unsigned)ci.version, hx);
        snprintf(mk, sizeof mk, "%s/cart.json", nw);
        if (st_write_atomic(mk, js, (size_t)n) != FR_OK) { r = -1; snprintf(err, es, "cart.json write failed"); }
    }
    // 5. the cart file into place, mark verified, swap (games.c recover() finishes a crashed swap)
    if (!r) { f_unlink(fin); if (f_rename(tmp, fin) != FR_OK) { r = -1; snprintf(err, es, "rename failed"); } }
    if (!r) { snprintf(mk, sizeof mk, "%s/.verified", nw); if (st_write_atomic(mk, "1\n", 2) != FR_OK) { r = -1; snprintf(err, es, "marker write failed"); } }
    if (!r && st_exists(cur) && f_rename(cur, old) != FR_OK) { r = -1; snprintf(err, es, "rename old failed"); }
    if (!r && f_rename(nw, cur) != FR_OK) { f_rename(old, cur); r = -1; snprintf(err, es, "swap failed"); }
    if (r) { st_rm_rf(nw); if (was_fin) f_rename(tmp, fin); else f_unlink(tmp); cart_info_free(&ci); return r < 0 ? r : -1; }
    snprintf(mk, sizeof mk, "%s/.verified", cur);
    f_unlink(mk);
    st_rm_rf(old);
    remove_other_versions(id, ci.version);
    snprintf(mk, sizeof mk, PIN_SAVES "/%s", id);
    st_mkdir_p(mk);
    st_log("carts: installed %s v%u (%s%s)", id, (unsigned)ci.version, cart_kind_name(ci.kind), (ci.flags & CART_F_DEV) ? ", dev" : "");
    cart_info_free(&ci);
    return 0;
}

// ---------------------------------------------------------- host identity ---
// CARTS.md 2.2 / 5: what this host runs, sent as X-Pinstant-Host by the
// kernel's own store requests (sysupdate.c) and written to
// /pinstant/system/host for the shell's libpinsys (pinsys_core.c).
int cartfs_host_value(char *out, size_t n)
{
    // No features=: the store offers everything built for the CPU/ABI; carts declare their
    // needs (manifest.host_features) as information and nothing is enforced.
    // A platform names itself and the ABI minor it serves (ps101: host=ps101, abi=1.0).
#ifndef CART_HOST_NAME
#define CART_HOST_NAME "pi-kernel"
#endif
#ifndef CART_HOST_ABI_MINOR
#define CART_HOST_ABI_MINOR PIN_ABI_MINOR
#endif
    return snprintf(out, n, "cpu=%s; host=%s; abi=%d.%d", pct4_cpu_name(CART_HOST_CPU), CART_HOST_NAME,
                    PIN_ABI_MAJOR, CART_HOST_ABI_MINOR);
}

void cartfs_write_host_file(void)
{
    char v[200], cur[200];
    int n = cartfs_host_value(v, sizeof v);
    if (n <= 0 || n >= (int)sizeof v) return;
    v[n++] = '\n';
    v[n] = 0;
    size_t len;
    char *old = st_read_file(PIN_DIR "/system/host", sizeof cur, &len);
    int same = old && len == (size_t)n && !memcmp(old, v, len);
    free(old);
    if (same) return;
    st_mkdir_p(PIN_DIR "/system");
    st_write_atomic(PIN_DIR "/system/host", v, (size_t)n);
}

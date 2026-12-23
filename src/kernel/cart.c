// cart.c - PCT4 cart verification core (see cart.h). No FatFs here: the
// kernel glue is cartfs.c, the host tests are test/cart_host.
#include "cart.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../lib/json.h"
#include "pin_abi.h"

static int fail(char *err, size_t es, int code, const char *msg)
{
    if (err && es) snprintf(err, es, "%s", msg);
    return code;
}

void cart_hex(const uint8_t *b, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = hx[b[i] >> 4]; out[2 * i + 1] = hx[b[i] & 15]; }
    out[2 * n] = 0;
}

static int hexv(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int cart_unhex(const char *s, uint8_t *out, size_t n)
{
    if (strlen(s) != 2 * n) return -1;
    for (size_t i = 0; i < n; i++) {
        int a = hexv(s[2 * i]), b = hexv(s[2 * i + 1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)(a << 4 | b);
    }
    return 0;
}

const char *cart_kind_name(uint32_t kind)
{
    static const char *n[] = { "?", "game", "app", "micro", "saver", "engine", "data", "shell", "player", "system", "bridge" };
    return kind < sizeof n / sizeof n[0] ? n[kind] : "?";
}

int cart_trust_add_key(struct cart_trust *t, const uint8_t key_id[16], const uint8_t modulus[256], uint32_t roles)
{
    for (unsigned i = 0; i < t->n_rev_key; i++) if (!memcmp(t->rev_key[i], key_id, 16)) return -1;
    for (unsigned i = 0; i < t->nkeys; i++)
        if (!memcmp(t->keys[i].key_id, key_id, 16)) { t->keys[i].roles |= roles; return 0; }
    if (t->nkeys >= CART_MAX_KEYS) return -1;
    struct pct4_key *k = &t->keys[t->nkeys];
    memcpy(k->key_id, key_id, 16);
    memcpy(k->modulus, modulus, 256);
    k->roles = roles;
    t->key_not_after[t->nkeys] = 0;
    t->nkeys++;
    return 0;
}

int cart_revoked_sha(const struct cart_trust *t, const uint8_t sha[32])
{
    for (unsigned i = 0; i < t->n_rev_sha; i++) if (!memcmp(t->rev_sha[i], sha, 32)) return 1;
    return 0;
}

// ----------------------------------------------------------- permissions ---
struct perm_name { const char *name; uint64_t bits; uint32_t flags; };
static const struct perm_name perm_names[] = {
    { "storage.all",   PIN_PERM_STORAGE_ALL, 0 },
    { "apps.manage",   PIN_PERM_APPS_MANAGE, 0 },
    { "net",           PIN_PERM_NET, 0 },
    { "net.client",    PIN_PERM_NET, 0 },
    { "net.server",    PIN_PERM_NET, 0 },
    { "saves.all",     PIN_PERM_SAVES_ALL, 0 },
    { "system",        PIN_PERM_SYSTEM, 0 },
    { "system.update", PIN_PERM_SYSTEM, CART_F_SYSUPDATE },
    { "input.inject",  PIN_PERM_INPUT_INJECT, 0 },
    { "social",        0, CART_F_SOCIAL },
    // the shell: what the legacy dashboard's manifest asks for today
    { "shell",         PIN_PERM_STORAGE_ALL | PIN_PERM_APPS_MANAGE | PIN_PERM_NET | PIN_PERM_SAVES_ALL | PIN_PERM_SYSTEM, CART_F_SHELL },
};

static int perm_lookup(const char *s, uint64_t *bits, uint32_t *flags)
{
    if (!strncmp(s, "engine.serve:", 13)) { *flags |= CART_F_ENGINE_SERVE; return 0; }
    for (size_t i = 0; i < sizeof perm_names / sizeof perm_names[0]; i++)
        if (!strcmp(perm_names[i].name, s)) { *bits |= perm_names[i].bits; *flags |= perm_names[i].flags; return 0; }
    return -1;                                       // unknown (e.g. fs.card.read-all: no kernel bit yet)
}

// tokens for a small JSON document (manifest/grants/keyring): malloc'd
static json_tok_t *parse_doc(const char *js, size_t len, int *n)
{
    int max = 64;
    for (;;) {
        json_tok_t *t = malloc(sizeof(json_tok_t) * (size_t)max);
        if (!t) return 0;
        int r = json_parse(js, len, t, max);
        if (r >= 0) { *n = r; return t; }
        free(t);
        if (r != JSON_ERR_NOMEM || max >= 65536) return 0;
        max *= 4;
    }
}

uint64_t cart_perms(uint32_t kind, const char *manifest, size_t mlen, const char *grants, size_t glen,
                    uint32_t *flags)
{
    uint64_t bits = 0;
    uint32_t fl = 0;
    // kind defaults (CARTS.md 1.5): net.client for code that runs in the foreground
    if (kind == PCT4_KIND_GAME || kind == PCT4_KIND_APP || kind == PCT4_KIND_ENGINE ||
        kind == PCT4_KIND_PLAYER || kind == PCT4_KIND_MICRO) bits |= PIN_PERM_NET;
    int mn = 0, gn = 0;
    json_tok_t *mt = manifest ? parse_doc(manifest, mlen, &mn) : 0;
    json_tok_t *gt = grants ? parse_doc(grants, glen, &gn) : 0;
    if (mt && gt) {
        int mp = json_obj_get(manifest, mt, mn, 0, "permissions");
        int gp = json_obj_get(grants, gt, gn, 0, "permissions");
        if (mp >= 0 && gp >= 0 && mt[mp].type == JSON_ARR && gt[gp].type == JSON_ARR)
            for (int i = 0; i < mt[mp].size; i++) {
                int e = json_arr_get(mt, mn, mp, i);
                char s[64];
                if (e < 0 || json_str(manifest, &mt[e], s, sizeof s) < 0) continue;
                int granted = 0;
                for (int k = 0; k < gt[gp].size && !granted; k++) {
                    int g = json_arr_get(gt, gn, gp, k);
                    if (g >= 0 && json_streq(grants, &gt[g], s)) granted = 1;
                }
                if (granted) perm_lookup(s, &bits, &fl);
            }
    }
    free(mt);
    free(gt);
    if (kind != PCT4_KIND_SHELL) fl &= ~CART_F_SHELL;   // "shell" only means something on a shell cart
    if (flags) *flags = fl;
    return bits;
}

// --------------------------------------------------------------- hashing ---
#define CHUNK (256u << 10)

static int hash_range(const struct cart_src *s, uint64_t off, uint64_t n, uint8_t *buf, uint8_t out[32])
{
    struct pct4_sha256 h;
    pct4_sha256_init(&h);
    while (n) {
        uint64_t k = n > CHUNK ? CHUNK : n;
        if (s->read(s->u, off, buf, k)) return -1;
        pct4_sha256_update(&h, buf, (size_t)k);
        off += k; n -= k;
    }
    pct4_sha256_final(&h, out);
    return 0;
}

// One sequential pass: every section hash, zero padding, whole-file sha256.
static int hash_full(const struct cart_src *s, const struct pct4_cart *c, uint8_t *buf, uint8_t file_sha[32],
                     char *err, size_t es)
{
    struct pct4_sha256 fh, sh;
    pct4_sha256_init(&fh);
    uint64_t dir_end = PCT4_HEADER_SIZE + (uint64_t)PCT4_SECTION_SIZE * c->section_count;
    uint64_t off = 0;
    unsigned si = 0;
    int in_sec = 0;
    while (off < s->size) {
        // the next boundary: section start/end or chunk size
        uint64_t lim = off + CHUNK;
        if (lim > s->size) lim = s->size;
        if (off < dir_end && dir_end < lim) lim = dir_end;
        if (si < c->section_count) {
            const struct pct4_section *x = &c->sec[si];
            uint64_t b = in_sec ? x->offset + x->size : x->offset;
            if (b > off && b < lim) lim = b;
        }
        uint64_t k = lim - off;
        if (k && s->read(s->u, off, buf, k)) return fail(err, es, -1, "read error");
        pct4_sha256_update(&fh, buf, (size_t)k);
        if (in_sec) pct4_sha256_update(&sh, buf, (size_t)k);
        else if (off >= dir_end) {                   // padding between sections: zero
            for (uint64_t i = 0; i < k; i++) if (buf[i]) return fail(err, es, PCT4_E_SECTION, "nonzero padding");
        }
        off = lim;
        // crossing boundaries at `off`
        while (si < c->section_count) {
            const struct pct4_section *x = &c->sec[si];
            if (!in_sec && off == x->offset) {
                pct4_sha256_init(&sh);
                in_sec = 1;
                if (x->size) break;
            }
            if (in_sec && off == x->offset + x->size) {
                uint8_t d[32];
                pct4_sha256_final(&sh, d);
                if (memcmp(d, x->sha256, 32)) return fail(err, es, PCT4_E_HASH, "a section's sha256 does not match");
                in_sec = 0;
                si++;
                continue;
            }
            break;
        }
    }
    if (si != c->section_count) return fail(err, es, PCT4_E_TRUNCATED, "truncated");
    pct4_sha256_final(&fh, file_sha);
    return 0;
}

// ------------------------------------------------------------- verifying ---
int cart_verify(const struct cart_src *s, const struct cart_trust *t, int level,
                struct cart_info *out, char *err, size_t es)
{
    memset(out, 0, sizeof *out);
    uint8_t *buf = malloc(CHUNK);
    uint8_t *sigb = 0;
    char *grants = 0;
    int r;
    char msg[96];
    if (!buf) return fail(err, es, -1, "out of memory");
    // header + directory
    uint64_t pre = PCT4_HEADER_SIZE + (uint64_t)PCT4_SECTION_SIZE * PCT4_MAX_SECTIONS;
    if (pre > s->size) pre = s->size;
    if (s->size < PCT4_HEADER_SIZE || s->read(s->u, 0, buf, pre)) { r = fail(err, es, PCT4_E_TRUNCATED, "not a cart (too short)"); goto out; }
    if ((r = pct4_parse(buf, pre, s->size, &out->c))) {
        snprintf(msg, sizeof msg, "bad cart: %s", pct4_strerror(r)); fail(err, es, r, msg); goto out;
    }
    memcpy(out->id, out->c.id, 64);
    out->id[64] = 0;
    out->version = out->c.version;
    out->kind = out->c.kind;
    // signature
    const struct pct4_section *ss = pct4_find(&out->c, PCT4_SEC_SIG, 0);
    if (!ss) { r = fail(err, es, PCT4_E_NOSIG, "not signed by Pinstant"); goto out; }
    if (ss->size > PCT4_SIG_STRUCT + PCT4_MAX_GRANTS || !(sigb = malloc((size_t)ss->size)) ||
        s->read(s->u, ss->offset, sigb, ss->size)) { r = fail(err, es, PCT4_E_SIGFORMAT, "unreadable signature"); goto out; }
    {   // the SIG section's own directory hash (it is outside the TBS, but a mismatch means corruption)
        uint8_t d[32];
        pct4_sha256(sigb, (size_t)ss->size, d);
        if (memcmp(d, ss->sha256, 32)) { r = fail(err, es, PCT4_E_HASH, "signature section corrupt"); goto out; }
    }
    struct pct4_sig_view v;
    if ((r = pct4_sig_parse(sigb, ss->size, &v)) || v.alg != PCT4_ALG_RSA2048_SHA256 || v.role != PCT4_ROLE_PINSTANT) {
        r = fail(err, es, PCT4_E_SIGFORMAT, "malformed signature"); goto out;
    }
    for (unsigned i = 0; i < t->n_rev_key; i++)
        if (!memcmp(t->rev_key[i], v.key_id, 16)) { r = fail(err, es, PCT4_E_KEY, "signing key revoked"); goto out; }
    uint32_t allowed = PCT4_KEYROLE_RELEASE | (t->dev ? PCT4_KEYROLE_DEV : 0);
    const struct pct4_key *key = 0;
    int64_t key_na = 0;
    for (unsigned i = 0; i < t->nkeys; i++)
        if (!memcmp(t->keys[i].key_id, v.key_id, 16) && (t->keys[i].roles & allowed)) { key = &t->keys[i]; key_na = t->key_not_after[i]; break; }
    if (!key) {
        char kid[33];
        cart_hex(v.key_id, 16, kid);
        snprintf(msg, sizeof msg, "unknown signing key %.16s", kid);
        r = fail(err, es, PCT4_E_KEY, msg);
        goto out;
    }
    if (t->now && key_na && t->now > key_na) { r = fail(err, es, PCT4_E_KEY, "signing key expired"); goto out; }
    if (!(key->roles & PCT4_KEYROLE_RELEASE)) out->flags |= CART_F_DEV;
    uint8_t digest[32];
    pct4_tbs_digest(&out->c, PCT4_ROLE_PINSTANT, v.grants, v.grants_size, digest);
    if (!pct4_rsa2048_verify(key->modulus, digest, v.signature)) { r = fail(err, es, PCT4_E_BADSIG, "bad Pinstant signature"); goto out; }
    // grants (signed): channel, not_after, permissions
    grants = malloc(v.grants_size + 1);
    if (!grants) { r = fail(err, es, -1, "out of memory"); goto out; }
    memcpy(grants, v.grants, v.grants_size);
    grants[v.grants_size] = 0;
    {
        int gn = 0;
        json_tok_t *gt = parse_doc(grants, v.grants_size, &gn);
        if (!gt || gn < 1 || gt[0].type != JSON_OBJ) { free(gt); r = fail(err, es, PCT4_E_SIGFORMAT, "bad grants"); goto out; }
        char ch[16] = "stable";
        json_get_str(grants, gt, gn, 0, "channel", ch, sizeof ch);
        int64_t na = 0;
        if (json_get_int(grants, gt, gn, 0, "not_after", &na)) na = 0;
        free(gt);
        if (!strcmp(ch, "dev")) {
            if (!t->dev) { r = fail(err, es, PCT4_E_KEY, "a developer build (developer mode is off)"); goto out; }
            out->flags |= CART_F_DEV;
        } else if (strcmp(ch, "stable")) { r = fail(err, es, PCT4_E_SIGFORMAT, "unknown channel"); goto out; }
        out->not_after = na;
        if (t->now && na && t->now > na) { r = fail(err, es, PCT4_E_KEY, "signature expired"); goto out; }
    }
    // revocations by (id, version)
    for (unsigned i = 0; i < t->n_rev_cart; i++)
        if (!strcmp(t->rev_cart[i].id, out->id) && (t->rev_cart[i].version == 0 || t->rev_cart[i].version == out->version)) {
            r = fail(err, es, PCT4_E_KEY, "withdrawn by Pinstant"); goto out;
        }
    // manifest (always): hash-checked bytes for the caller
    const struct pct4_section *ms = pct4_find(&out->c, PCT4_SEC_MANIFEST, 0);
    if (!ms || ms->size > PCT4_MAX_MANIFEST) { r = fail(err, es, PCT4_E_MISSING, "no manifest"); goto out; }
    out->manifest = malloc((size_t)ms->size + 1);
    if (!out->manifest || s->read(s->u, ms->offset, out->manifest, ms->size)) { r = fail(err, es, -1, "read error"); goto out; }
    out->manifest[ms->size] = 0;
    out->manifest_len = (uint32_t)ms->size;
    {
        uint8_t d[32];
        pct4_sha256(out->manifest, (size_t)ms->size, d);
        if (memcmp(d, ms->sha256, 32)) { r = fail(err, es, PCT4_E_HASH, "manifest corrupt"); goto out; }
    }
    const struct pct4_section *sl = pct4_find(&out->c, PCT4_SEC_SLICE, CART_HOST_CPU);
    if (sl) { out->slice_off = sl->offset; out->slice_size = sl->size; }
    if (level == CART_V_CODE && sl) {
        uint8_t d[32];
        if (hash_range(s, sl->offset, sl->size, buf, d)) { r = fail(err, es, -1, "read error"); goto out; }
        if (memcmp(d, sl->sha256, 32)) { r = fail(err, es, PCT4_E_HASH, "program (code slice) corrupt"); goto out; }
    }
    if (level == CART_V_FULL) {
        if ((r = hash_full(s, &out->c, buf, out->file_sha, err, es))) goto out;
        out->have_file_sha = 1;
        if (cart_revoked_sha(t, out->file_sha)) { r = fail(err, es, PCT4_E_KEY, "withdrawn by Pinstant"); goto out; }
    }
    uint32_t pf = 0;
    out->perms = cart_perms(out->kind, out->manifest, out->manifest_len, grants, v.grants_size, &pf);
    out->flags |= pf;
    r = 0;
out:
    free(buf);
    free(sigb);
    free(grants);
    if (r) { free(out->manifest); out->manifest = 0; }
    return r;
}

void cart_info_free(struct cart_info *ci)
{
    free(ci->manifest);
    ci->manifest = 0;
}

// ------------------------------------------------------------------ PAR1 ---
int cart_par1_each(const struct cart_src *s, const struct pct4_section *sec, cart_par1_fn fn, void *u,
                   char *err, size_t es)
{
    if (sec->compression) return fail(err, es, PCT4_E_PAR1, "compressed archive (zstd) not supported yet");
    uint8_t hdr[16];
    if (sec->size < 16 || s->read(s->u, sec->offset, hdr, 16)) return fail(err, es, PCT4_E_PAR1, "bad archive");
    uint32_t magic, count;
    uint64_t data_off;
    memcpy(&magic, hdr, 4); memcpy(&count, hdr + 4, 4); memcpy(&data_off, hdr + 8, 8);
    if (magic != PAR1_MAGIC || count > (sec->size - 16) / PAR1_ENTRY_SIZE ||
        data_off != 16 + (uint64_t)PAR1_ENTRY_SIZE * count) return fail(err, es, PCT4_E_PAR1, "bad archive");
    // the directory in memory, then pct4's checker over header + directory with fake bounds is
    // not possible (it wants the data); validate the rules that matter here ourselves
    uint64_t prev_end = data_off;
    char prev[113] = "";
    for (uint32_t i = 0; i < count; i++) {
        uint8_t e[PAR1_ENTRY_SIZE];
        if (s->read(s->u, sec->offset + 16 + (uint64_t)PAR1_ENTRY_SIZE * i, e, sizeof e)) return fail(err, es, -1, "read error");
        char name[113];
        memcpy(name, e, 112);
        name[112] = 0;
        size_t nl = strlen(name);
        if (!nl || nl > 111) return fail(err, es, PCT4_E_PAR1, "bad archive name");
        for (size_t k = nl; k < 112; k++) if (e[k]) return fail(err, es, PCT4_E_PAR1, "bad archive name");
        // [A-Za-z0-9_.-]+(/...)*, no "." / ".." components
        const char *c = name;
        while (*c) {
            const char *seg = c;
            while (*c && *c != '/') {
                char ch = *c;
                if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-'))
                    return fail(err, es, PCT4_E_PAR1, "bad archive name");
                c++;
            }
            size_t sl = (size_t)(c - seg);
            if (!sl || (sl == 1 && seg[0] == '.') || (sl == 2 && seg[0] == '.' && seg[1] == '.'))
                return fail(err, es, PCT4_E_PAR1, "bad archive name");
            if (*c == '/') { c++; if (!*c) return fail(err, es, PCT4_E_PAR1, "bad archive name"); }
        }
        if (i && strcmp(prev, name) >= 0) return fail(err, es, PCT4_E_PAR1, "archive not sorted");
        memcpy(prev, name, sizeof prev);
        uint64_t off, size;
        memcpy(&off, e + 112, 8); memcpy(&size, e + 120, 8);
        if (off % 16 || off < prev_end || off > sec->size || size > sec->size - off) return fail(err, es, PCT4_E_PAR1, "bad archive entry");
        prev_end = off + size;
        int r = fn(u, name, sec->offset + off, size, e + 128);
        if (r) return r;
    }
    return 0;
}

// --------------------------------------------------------------- keyring ---
struct find_ctx { const char *want; uint64_t off, size; int found; };
static int find_cb(void *u, const char *name, uint64_t off, uint64_t size, const uint8_t sha[32])
{
    (void)sha;
    struct find_ctx *f = u;
    if (!strcmp(name, f->want)) { f->off = off; f->size = size; f->found = 1; }
    return 0;
}

static char *read_member(const struct cart_src *s, const struct pct4_section *sec, const char *name, size_t *len,
                         char *err, size_t es)
{
    struct find_ctx f = { name, 0, 0, 0 };
    if (cart_par1_each(s, sec, find_cb, &f, err, es) || !f.found || f.size > (1u << 20)) return 0;
    char *b = malloc((size_t)f.size + 1);
    if (!b || s->read(s->u, f.off, b, f.size)) { free(b); return 0; }
    b[f.size] = 0;
    *len = (size_t)f.size;
    return b;
}

int cart_trust_load_keyring(struct cart_trust *t, const struct cart_src *s, char *err, size_t es)
{
    // only the built-in roots may sign the keyring
    struct cart_trust *roots = malloc(sizeof *roots);
    if (!roots) return fail(err, es, -1, "out of memory");
    *roots = *t;
    roots->nkeys = t->nroots;
    roots->dev = 0;
    struct cart_info ci;
    int r = cart_verify(s, roots, CART_V_FULL, &ci, err, es);
    free(roots);
    if (r) return r;
    char *kj = 0, *rj = 0;
    json_tok_t *tk = 0;
    size_t kl = 0, rl = 0;
    int n = 0;
    if (strcmp(ci.id, CART_KEYRING_ID) || ci.kind != PCT4_KIND_SYSTEM) { r = fail(err, es, -1, "not the keyring cart"); goto out; }
    const struct pct4_section *data = pct4_find(&ci.c, PCT4_SEC_DATA, 0);
    if (!data || !(kj = read_member(s, data, "keys.json", &kl, err, es))) { r = fail(err, es, -1, "keyring: no keys.json"); goto out; }
    rj = read_member(s, data, "revoked.json", &rl, err, es);
    // revoked.json first, so revoked keys are never added
    if (rj && (tk = parse_doc(rj, rl, &n)) && n > 0) {
        int a = json_obj_get(rj, tk, n, 0, "keys");
        for (int i = 0; a >= 0 && tk[a].type == JSON_ARR && i < tk[a].size && t->n_rev_key < CART_MAX_REVOKED; i++) {
            int e = json_arr_get(tk, n, a, i);
            char hx[40];
            if (e >= 0 && json_str(rj, &tk[e], hx, sizeof hx) >= 0 && strlen(hx) >= 32) {
                hx[32] = 0;
                if (!cart_unhex(hx, t->rev_key[t->n_rev_key], 16)) t->n_rev_key++;
            }
        }
        a = json_obj_get(rj, tk, n, 0, "carts");
        for (int i = 0; a >= 0 && tk[a].type == JSON_ARR && i < tk[a].size && t->n_rev_cart < CART_MAX_REVOKED; i++) {
            int e = json_arr_get(tk, n, a, i);
            int64_t v = 0;
            if (e < 0 || json_get_str(rj, tk, n, e, "id", t->rev_cart[t->n_rev_cart].id, 64)) continue;
            if (json_get_int(rj, tk, n, e, "version", &v)) v = 0;       // no version: every version
            t->rev_cart[t->n_rev_cart++].version = (uint32_t)v;
        }
        a = json_obj_get(rj, tk, n, 0, "sha256");
        for (int i = 0; a >= 0 && tk[a].type == JSON_ARR && i < tk[a].size && t->n_rev_sha < CART_MAX_REVOKED; i++) {
            int e = json_arr_get(tk, n, a, i);
            char hx[72];
            if (e >= 0 && json_str(rj, &tk[e], hx, sizeof hx) >= 0 && !cart_unhex(hx, t->rev_sha[t->n_rev_sha], 32)) t->n_rev_sha++;
        }
    }
    free(tk);
    tk = 0;
    // drop roots that were revoked (a root can't sign anything after that)
    for (unsigned i = 0; i < t->nkeys; i++)
        for (unsigned k = 0; k < t->n_rev_key; k++)
            if (!memcmp(t->keys[i].key_id, t->rev_key[k], 16)) t->keys[i].roles = 0;
    if (!(tk = parse_doc(kj, kl, &n)) || n < 1) { r = fail(err, es, -1, "keyring: bad keys.json"); goto out; }
    int a = json_obj_get(kj, tk, n, 0, "keys");
    for (int i = 0; a >= 0 && tk[a].type == JSON_ARR && i < tk[a].size; i++) {
        int e = json_arr_get(tk, n, a, i);
        char kid[40], mod[520], alg[16] = "rsa2048";
        int64_t ex = 65537, nb = 0, na = 0;
        uint8_t id[16], m[256];
        if (e < 0 || json_get_str(kj, tk, n, e, "key_id", kid, sizeof kid) ||
            json_get_str(kj, tk, n, e, "modulus", mod, sizeof mod)) continue;
        json_get_str(kj, tk, n, e, "alg", alg, sizeof alg);
        json_get_int(kj, tk, n, e, "exponent", &ex);
        if (strcmp(alg, "rsa2048") || ex != 65537) continue;
        if (strlen(kid) > 32) kid[32] = 0;
        if (cart_unhex(kid, id, 16) || cart_unhex(mod, m, 256)) continue;
        if (json_get_int(kj, tk, n, e, "not_before", &nb)) nb = 0;
        if (json_get_int(kj, tk, n, e, "not_after", &na)) na = 0;
        if (t->now && nb && t->now < nb) continue;
        uint32_t roles = 0;
        int ra = json_obj_get(kj, tk, n, e, "roles");
        for (int k = 0; ra >= 0 && tk[ra].type == JSON_ARR && k < tk[ra].size; k++) {
            int x = json_arr_get(tk, n, ra, k);
            if (x >= 0 && json_streq(kj, &tk[x], "release")) roles |= PCT4_KEYROLE_RELEASE;
            if (x >= 0 && json_streq(kj, &tk[x], "dev")) roles |= PCT4_KEYROLE_DEV;
        }
        if (!roles) continue;
        unsigned before = t->nkeys;
        if (cart_trust_add_key(t, id, m, roles) == 0 && t->nkeys > before) t->key_not_after[t->nkeys - 1] = na;
    }
    t->keyring_version = ci.version;
    r = 0;
out:
    free(tk);
    free(kj);
    free(rj);
    cart_info_free(&ci);
    return r;
}

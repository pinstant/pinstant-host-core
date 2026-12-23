/* Vendored from sdk/runtime/pcart/pcart4.c (virtual-runtime). Re-copy on format changes; do not edit here. */
/* PCT4 reader/verifier (docs/CARTS.md 1.1-1.3). Freestanding: no libc, no malloc.
 * Mirrors tools/pinlib/pcart4.py; the two must accept and reject the same containers.
 * SPDX-License-Identifier: MIT */
#include "pcart.h"

/* ------------------------------------------------------------------ helpers */
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static void wr16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void wr64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static void cpy(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; }
static void zero(void *d, size_t n) { uint8_t *a = d; while (n--) *a++ = 0; }
static int eq(const void *x, const void *y, size_t n) {
    const uint8_t *a = x, *b = y; uint8_t r = 0;
    while (n--) r |= *a++ ^ *b++;
    return r == 0;
}
static int allzero(const uint8_t *p, uint64_t n) { while (n--) if (*p++) return 0; return 1; }

/* ------------------------------------------------------------------ SHA-256 */
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(uint32_t *h, const uint8_t *p) {
    uint32_t w[64], a, b, c, d, e, f, g, hh;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void pct4_sha256_init(struct pct4_sha256 *c) {
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    cpy(c->h, iv, sizeof iv);
    c->n = 0;
    c->used = 0;
}

void pct4_sha256_update(struct pct4_sha256 *c, const void *data, size_t len) {
    const uint8_t *p = data;
    c->n += len;
    while (len) {
        if (c->used == 0 && len >= 64) {
            sha_block(c->h, p);
            p += 64; len -= 64;
            continue;
        }
        size_t k = 64 - c->used;
        if (k > len) k = len;
        cpy(c->buf + c->used, p, k);
        c->used += (uint32_t)k; p += k; len -= k;
        if (c->used == 64) { sha_block(c->h, c->buf); c->used = 0; }
    }
}

void pct4_sha256_final(struct pct4_sha256 *c, uint8_t out[32]) {
    uint64_t bits = c->n * 8;
    uint8_t pad = 0x80, z = 0, len[8];
    pct4_sha256_update(c, &pad, 1);
    while (c->used != 56) pct4_sha256_update(c, &z, 1);
    for (int i = 0; i < 8; i++) len[i] = (uint8_t)(bits >> (56 - 8 * i));
    pct4_sha256_update(c, len, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24); out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8); out[4 * i + 3] = (uint8_t)c->h[i];
    }
}

void pct4_sha256(const void *data, size_t len, uint8_t out[32]) {
    struct pct4_sha256 c;
    pct4_sha256_init(&c);
    pct4_sha256_update(&c, data, len);
    pct4_sha256_final(&c, out);
}

/* ------------------------------------------------------------------ RSA-2048 verify (e=65537)
 * Same bit-serial modular arithmetic as cart-runner/common/verify.h, with the modulus passed in.
 * All operands are public; never use for private-key operations. */
static int ge_n(const uint32_t *a, const uint32_t *n) {
    for (int i = 63; i >= 0; i--) if (a[i] != n[i]) return a[i] > n[i];
    return 1;
}
static void add_mod(uint32_t *a, const uint32_t *b, const uint32_t *n) {
    uint64_t carry = 0;
    for (int i = 0; i < 64; i++) { carry += (uint64_t)a[i] + b[i]; a[i] = (uint32_t)carry; carry >>= 32; }
    if (carry || ge_n(a, n)) {
        uint64_t borrow = 0;
        for (int i = 0; i < 64; i++) { uint64_t d = (uint64_t)a[i] - n[i] - borrow; a[i] = (uint32_t)d; borrow = d >> 63; }
    }
}
static void mul_mod(uint32_t *a, const uint32_t *b, const uint32_t *n) {
    uint32_t t[64];
    zero(t, sizeof t);
    for (int i = 2047; i >= 0; i--) {
        add_mod(t, t, n);
        if ((b[i / 32] >> (i % 32)) & 1) add_mod(t, a, n);
    }
    cpy(a, t, sizeof t);
}

int pct4_rsa2048_verify(const uint8_t modulus_be[256], const uint8_t digest[32], const uint8_t sig_be[256]) {
    static const uint8_t der[19] = {0x30, 0x31, 0x30, 0x0d, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0, 4, 32};
    uint32_t n[64], x[64], s[64];
    uint8_t em[256], expect[256];
    for (int i = 0; i < 64; i++) {
        n[i] = (uint32_t)modulus_be[255 - 4 * i] | (uint32_t)modulus_be[254 - 4 * i] << 8 |
               (uint32_t)modulus_be[253 - 4 * i] << 16 | (uint32_t)modulus_be[252 - 4 * i] << 24;
        x[i] = (uint32_t)sig_be[255 - 4 * i] | (uint32_t)sig_be[254 - 4 * i] << 8 |
               (uint32_t)sig_be[253 - 4 * i] << 16 | (uint32_t)sig_be[252 - 4 * i] << 24;
    }
    if (!(n[63] >> 31) || !(n[0] & 1)) return 0;       /* a real 2048-bit odd modulus */
    if (ge_n(x, n)) return 0;
    cpy(s, x, sizeof s);
    for (int i = 0; i < 16; i++) mul_mod(x, x, n);
    mul_mod(x, s, n);
    for (int i = 0; i < 64; i++) {
        em[255 - 4 * i] = (uint8_t)x[i]; em[254 - 4 * i] = (uint8_t)(x[i] >> 8);
        em[253 - 4 * i] = (uint8_t)(x[i] >> 16); em[252 - 4 * i] = (uint8_t)(x[i] >> 24);
    }
    expect[0] = 0; expect[1] = 1;
    for (int i = 2; i < 204; i++) expect[i] = 0xff;
    expect[204] = 0;
    cpy(expect + 205, der, sizeof der);
    cpy(expect + 224, digest, 32);
    return eq(em, expect, 256);
}

/* ------------------------------------------------------------------ container */
static int order_of(unsigned t) {
    switch (t) {
    case PCT4_SEC_MANIFEST: return 0;
    case PCT4_SEC_CREATOR_SIG: return 1;
    case PCT4_SEC_SIG: return 2;
    case PCT4_SEC_SLICE: return 3;
    case PCT4_SEC_ASSETS: return 4;
    case PCT4_SEC_DATA: return 5;
    case PCT4_SEC_MEDIA: return 6;
    default: return -1;
    }
}

static int id_ok(const uint8_t *id) {
    /* [a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+, NUL padded, id[63] == 0 */
    int len = 0, dots = 0, seg = 0;
    while (len < 64 && id[len]) len++;
    if (len == 0 || len > 63 || !allzero(id + len, 64 - len)) return 0;
    if (!(id[0] >= 'a' && id[0] <= 'z')) return 0;
    for (int i = 0; i < len; i++) {
        uint8_t ch = id[i];
        if (ch == '.') {
            if (seg == 0) return 0;
            dots++; seg = 0;
            continue;
        }
        int alnum = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
        if (!(alnum || (ch == '-' && seg > 0))) return 0;
        seg++;
    }
    return dots > 0 && seg > 0;
}

int pct4_parse(const void *buf, uint64_t buf_len, uint64_t file_size, struct pct4_cart *out) {
    const uint8_t *b = buf;
    if (!buf || !out) return PCT4_E_ARG;
    zero(out, sizeof *out);
    if (buf_len < PCT4_HEADER_SIZE || file_size < PCT4_HEADER_SIZE) return PCT4_E_TRUNCATED;
    if (rd32(b) != PCT4_MAGIC) return PCT4_E_MAGIC;
    if (rd16(b + 4) != PCT4_LAYOUT || rd16(b + 6) != PCT4_HEADER_SIZE) return PCT4_E_HEADER;
    uint64_t total = rd64(b + 8);
    uint32_t count = rd32(b + 16), flags = rd32(b + 20);
    if (total != file_size) return PCT4_E_TRUNCATED;
    if (count < 1 || count > PCT4_MAX_SECTIONS) return PCT4_E_HEADER;
    if ((flags & ~1u) || !allzero(b + 96, 32)) return PCT4_E_HEADER;
    if (!id_ok(b + 24)) return PCT4_E_HEADER;
    uint32_t version = rd32(b + 88), kind = rd32(b + 92);
    if (version < 1 || version > 0x7fffffffu || kind < 1 || kind > PCT4_KIND_BRIDGE) return PCT4_E_HEADER;
    uint64_t dir_end = PCT4_HEADER_SIZE + (uint64_t)PCT4_SECTION_SIZE * count;
    if (dir_end > total || buf_len < dir_end) return PCT4_E_TRUNCATED;

    out->total_size = total; out->section_count = count; out->flags = flags;
    out->version = version; out->kind = kind;
    cpy(out->id, b + 24, 64);

    uint64_t prev_end = dir_end;
    int prev_ord = -1, manifests = 0, compressed = 0;
    unsigned prev_cpu = 0, cpus = 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *e = b + PCT4_HEADER_SIZE + PCT4_SECTION_SIZE * i;
        struct pct4_section *s = &out->sec[i];
        s->type = rd16(e); s->cpu = rd16(e + 2); s->compression = rd16(e + 4); s->reserved = rd16(e + 6);
        s->offset = rd64(e + 8); s->size = rd64(e + 16); cpy(s->sha256, e + 24, 32); s->raw_size = rd64(e + 56);
        int ord = order_of(s->type);
        if (ord < 0 || s->reserved) return PCT4_E_SECTION;
        /* A slice's cpu: nonzero, and at most PCT4_CPU_MAX. The bound is checked here,
         * before any `1u << s->cpu` below and before the slice is ever selected. */
        if ((s->type == PCT4_SEC_SLICE) != (s->cpu != 0) || s->cpu > PCT4_CPU_MAX) return PCT4_E_SECTION;
        if (s->compression > 1) return PCT4_E_SECTION;
        if (s->compression && !(s->type == PCT4_SEC_ASSETS || s->type == PCT4_SEC_DATA || s->type == PCT4_SEC_MEDIA))
            return PCT4_E_SECTION;
        if (!s->compression && s->raw_size != s->size) return PCT4_E_SECTION;
        if (s->offset % PCT4_ALIGN || s->offset < prev_end || s->size > total || s->offset > total - s->size)
            return PCT4_E_SECTION;
        if (ord < prev_ord || (ord == prev_ord && (s->type != PCT4_SEC_SLICE || s->cpu <= prev_cpu)))
            return PCT4_E_SECTION;      /* out of order or duplicate */
        if (s->type == PCT4_SEC_MANIFEST) {
            manifests++;
            if (s->size > PCT4_MAX_MANIFEST) return PCT4_E_LIMIT;
        }
        if (s->type == PCT4_SEC_SLICE) {
            if (s->size > PCT4_MAX_SLICE) return PCT4_E_LIMIT;
            cpus |= 1u << s->cpu;
        }
        compressed |= s->compression != 0;
        prev_ord = ord; prev_cpu = s->cpu; prev_end = s->offset + s->size;
    }
    if (prev_end != total) return PCT4_E_SECTION;
    if ((flags & 1u) != (unsigned)compressed) return PCT4_E_HEADER;
    if (manifests != 1) return PCT4_E_MISSING;
    if (kind == PCT4_KIND_DATA || kind == PCT4_KIND_SYSTEM || kind == PCT4_KIND_BRIDGE) {   /* codeless */
        if (cpus) return PCT4_E_SECTION;
    } else {
        unsigned need = 1u << PCT4_CPU_AARCH64 | 1u << PCT4_CPU_X86_64;   /* Decision 3 */
        if ((cpus & need) != need) return PCT4_E_MISSING;
    }
    return PCT4_OK;
}

int pct4_check_sections(const struct pct4_cart *c, const void *file, uint64_t file_len) {
    const uint8_t *b = file;
    uint8_t h[32];
    if (!c || !file) return PCT4_E_ARG;
    if (file_len != c->total_size) return PCT4_E_TRUNCATED;
    uint64_t prev_end = PCT4_HEADER_SIZE + (uint64_t)PCT4_SECTION_SIZE * c->section_count;
    for (uint32_t i = 0; i < c->section_count; i++) {
        const struct pct4_section *s = &c->sec[i];
        if (!allzero(b + prev_end, s->offset - prev_end)) return PCT4_E_SECTION;
        if (s->size > (uint64_t)(size_t)-1) return PCT4_E_LIMIT;     /* 32-bit hosts */
        pct4_sha256(b + s->offset, (size_t)s->size, h);
        if (!eq(h, s->sha256, 32)) return PCT4_E_HASH;
        prev_end = s->offset + s->size;
    }
    return PCT4_OK;
}

const struct pct4_section *pct4_find(const struct pct4_cart *c, unsigned type, unsigned cpu) {
    for (uint32_t i = 0; c && i < c->section_count; i++)
        if (c->sec[i].type == type && c->sec[i].cpu == cpu) return &c->sec[i];
    return 0;
}

int pct4_sig_parse(const void *data, uint64_t size, struct pct4_sig_view *out) {
    const uint8_t *b = data;
    if (!data || !out) return PCT4_E_ARG;
    if (size < PCT4_SIG_STRUCT || rd32(b) != PCT4_SIG_MAGIC) return PCT4_E_SIGFORMAT;
    out->alg = rd32(b + 4);
    out->key_id = b + 8;
    out->grants_size = rd32(b + 24);
    out->role = rd32(b + 28);
    out->signature = b + 32;
    out->grants = b + PCT4_SIG_STRUCT;
    if (out->grants_size > PCT4_MAX_GRANTS || size != PCT4_SIG_STRUCT + (uint64_t)out->grants_size)
        return PCT4_E_SIGFORMAT;
    return PCT4_OK;
}

void pct4_tbs_digest(const struct pct4_cart *c, uint32_t role, const uint8_t *grants,
                     uint32_t grants_size, uint8_t out[32]) {
    struct pct4_sha256 h;
    uint8_t hdr[160], ent[48];
    const struct pct4_section *m = pct4_find(c, PCT4_SEC_MANIFEST, 0);
    uint32_t k = 0;
    for (uint32_t i = 0; i < c->section_count; i++) {
        unsigned t = c->sec[i].type;
        if (t != PCT4_SEC_MANIFEST && t != PCT4_SEC_SIG && t != PCT4_SEC_CREATOR_SIG) k++;
    }
    zero(hdr, sizeof hdr);
    cpy(hdr, "PCT4TBS1", 8);
    wr32(hdr + 8, role);
    wr32(hdr + 12, k);
    cpy(hdr + 16, c->id, 64);
    wr32(hdr + 80, c->version);
    wr32(hdr + 84, c->kind);
    wr32(hdr + 88, m ? (uint32_t)m->size : 0);
    wr32(hdr + 92, grants_size);
    if (m) cpy(hdr + 96, m->sha256, 32);
    pct4_sha256(grants, grants_size, hdr + 128);
    pct4_sha256_init(&h);
    pct4_sha256_update(&h, hdr, sizeof hdr);
    for (uint32_t i = 0; i < c->section_count; i++) {
        const struct pct4_section *s = &c->sec[i];
        if (s->type == PCT4_SEC_MANIFEST || s->type == PCT4_SEC_SIG || s->type == PCT4_SEC_CREATOR_SIG) continue;
        wr16(ent, s->type); wr16(ent + 2, s->cpu); wr16(ent + 4, s->compression); wr16(ent + 6, 0);
        wr64(ent + 8, s->size);
        cpy(ent + 16, s->sha256, 32);
        pct4_sha256_update(&h, ent, sizeof ent);
    }
    pct4_sha256_final(&h, out);
}

int pct4_verify(const void *file, uint64_t file_len, const struct pct4_key *keys, unsigned nkeys,
                uint32_t allowed_roles, struct pct4_cart *out, struct pct4_sig_view *sig) {
    const uint8_t *b = file;
    struct pct4_sig_view v;
    uint8_t digest[32];
    int rc = pct4_parse(file, file_len, file_len, out);
    if (rc) return rc;
    if ((rc = pct4_check_sections(out, file, file_len))) return rc;
    const struct pct4_section *s = pct4_find(out, PCT4_SEC_SIG, 0);
    if (!s) return PCT4_E_NOSIG;
    if ((rc = pct4_sig_parse(b + s->offset, s->size, &v))) return rc;
    if (v.alg != PCT4_ALG_RSA2048_SHA256 || v.role != PCT4_ROLE_PINSTANT) return PCT4_E_SIGFORMAT;
    const struct pct4_key *key = 0;
    for (unsigned i = 0; i < nkeys; i++)
        if (eq(keys[i].key_id, v.key_id, 16) && (keys[i].roles & allowed_roles)) { key = &keys[i]; break; }
    if (!key) return PCT4_E_KEY;
    pct4_tbs_digest(out, PCT4_ROLE_PINSTANT, v.grants, v.grants_size, digest);
    if (!pct4_rsa2048_verify(key->modulus, digest, v.signature)) return PCT4_E_BADSIG;
    if (sig) *sig = v;
    return PCT4_OK;
}

/* ------------------------------------------------------------------ PAR1 */
static int name_ok(const uint8_t *n, uint32_t *len_out) {
    uint32_t len = 0;
    while (len < 112 && n[len]) len++;
    if (len == 0 || len > 111 || !allzero(n + len, 112 - len)) return 0;
    uint32_t seg = 0, start = 0;
    for (uint32_t i = 0; i <= len; i++) {
        if (i == len || n[i] == '/') {
            if (seg == 0) return 0;
            if ((seg == 1 && n[start] == '.') || (seg == 2 && n[start] == '.' && n[start + 1] == '.')) return 0;
            seg = 0; start = i + 1;
            continue;
        }
        uint8_t ch = n[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
              ch == '_' || ch == '.' || ch == '-')) return 0;
        seg++;
    }
    *len_out = len;
    return 1;
}

static int name_cmp(const uint8_t *a, const uint8_t *b) {   /* bytewise over NUL-padded names */
    for (int i = 0; i < 112; i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

static int par1_walk(const uint8_t *b, uint64_t len, int hash, const char *want,
                     uint64_t *offset, uint64_t *size) {
    if (!b || len < 16 || rd32(b) != PAR1_MAGIC) return PCT4_E_PAR1;
    uint32_t count = rd32(b + 4);
    uint64_t data_off = rd64(b + 8);
    if (count > (len - 16) / PAR1_ENTRY_SIZE || data_off != 16 + (uint64_t)PAR1_ENTRY_SIZE * count) return PCT4_E_PAR1;
    uint64_t prev_end = data_off;
    const uint8_t *prev = 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *e = b + 16 + (uint64_t)PAR1_ENTRY_SIZE * i;
        uint32_t nl;
        if (!name_ok(e, &nl)) return PCT4_E_PAR1;
        if (prev && name_cmp(prev, e) >= 0) return PCT4_E_PAR1;
        uint64_t off = rd64(e + 112), sz = rd64(e + 120);
        if (off % 16 || off < prev_end || sz > len || off > len - sz) return PCT4_E_PAR1;
        if (hash) {
            uint8_t h[32];
            if (sz > (uint64_t)(size_t)-1) return PCT4_E_LIMIT;
            pct4_sha256(b + off, (size_t)sz, h);
            if (!eq(h, e + 128, 32)) return PCT4_E_HASH;
        }
        if (want) {
            uint32_t wl = 0;
            while (wl < 112 && want[wl]) wl++;
            if (wl == nl && eq(want, e, nl)) { *offset = off; *size = sz; return PCT4_OK; }
        }
        prev = e; prev_end = off + sz;
    }
    return want ? PCT4_E_NOTFOUND : PCT4_OK;
}

int par1_check(const void *ar, uint64_t len) { return par1_walk(ar, len, 1, 0, 0, 0); }

int par1_find(const void *ar, uint64_t len, const char *name, uint64_t *offset, uint64_t *size) {
    if (!name || !offset || !size) return PCT4_E_ARG;
    return par1_walk(ar, len, 0, name, offset, size);
}

const char *pct4_strerror(int err) {
    switch (err) {
    case PCT4_OK: return "ok";
    case PCT4_E_TRUNCATED: return "truncated (size does not match total_size)";
    case PCT4_E_MAGIC: return "not a PCT4 cart";
    case PCT4_E_HEADER: return "invalid header";
    case PCT4_E_SECTION: return "invalid section directory";
    case PCT4_E_HASH: return "section hash mismatch (tampered)";
    case PCT4_E_MISSING: return "missing manifest or required cpu slice";
    case PCT4_E_LIMIT: return "size limit exceeded";
    case PCT4_E_NOSIG: return "no Pinstant signature";
    case PCT4_E_SIGFORMAT: return "malformed signature section";
    case PCT4_E_KEY: return "signing key not trusted";
    case PCT4_E_BADSIG: return "signature does not verify";
    case PCT4_E_PAR1: return "malformed PAR1 archive";
    case PCT4_E_NOTFOUND: return "not found";
    case PCT4_E_ARG: return "bad argument";
    default: return "unknown error";
    }
}

/* Names for the ids a reader knows, then "cpu5".."cpu31" for the ids it accepts but has no
 * name for, then one string for anything above PCT4_CPU_MAX (the parser refuses those).
 * All constant strings: no writable state, safe from any thread, never NULL. */
static const char *const CPU_NAMES[] = {
    "none", "aarch64", "x86_64", "armv7", "wasm64", "cpu5", "cpu6", "cpu7", "cpu8", "cpu9",
    "cpu10", "cpu11", "cpu12", "cpu13", "cpu14", "cpu15", "cpu16", "cpu17", "cpu18", "cpu19",
    "cpu20", "cpu21", "cpu22", "cpu23", "cpu24", "cpu25", "cpu26", "cpu27", "cpu28", "cpu29",
    "cpu30", "cpu31"
};

const char *pct4_cpu_name(unsigned cpu) {
    return cpu <= PCT4_CPU_MAX ? CPU_NAMES[cpu] : "cpu?";
}

// cart.h - PCT4 signed carts on the Pi kernel (docs/CARTS.md in the superproject).
//
// The portable core (cart.c) verifies a cart read through a callback, so the
// same code runs in the kernel (FatFs, cartfs.c) and in the host tests
// (test/cart_host, stdio). It never trusts anything a cart says before the
// Pinstant signature over the TBS block checks out against a trusted key:
//
//   trust  = root keys built into the kernel (build.sh PCART_ROOT_KEYS)
//          + keys from the installed org.pinstant.keyring cart (itself
//            signed by a root key), minus revoked key ids.
//   verify = pct4_parse(header + directory) -> SIG -> key lookup -> TBS digest
//            -> RSA -> grants -> revocations -> section hashes (how many
//            depends on the level).
//
// Levels: CART_V_SIG (manifest hash only: the registry scan), CART_V_CODE
// (+ the aarch64 slice: every launch), CART_V_FULL (every section, zero
// padding and the whole-file sha256: install).
#ifndef KERNEL_CART_H
#define KERNEL_CART_H

#include <stddef.h>
#include <stdint.h>
#include "../lib/pcart.h"

#define CART_KEYRING_ID   "org.pinstant.keyring"
#define CART_MAX_KEYS     16
#define CART_MAX_REVOKED  64
// The code slice this host runs (pcart.h enum pct4_cpu). The Pi and its host tests
// use aarch64; another platform builds the core with its own (ps101: -DCART_HOST_CPU=3).
#ifndef CART_HOST_CPU
#define CART_HOST_CPU PCT4_CPU_AARCH64
#endif

typedef int (*cart_read_fn)(void *u, uint64_t off, void *buf, uint64_t n);   // 0 ok
struct cart_src { cart_read_fn read; void *u; uint64_t size; };

struct cart_trust {
    struct pct4_key keys[CART_MAX_KEYS];
    int64_t key_not_after[CART_MAX_KEYS];        // 0 = none
    unsigned nkeys, nroots;                      // keys[0..nroots) are the built-in roots
    uint8_t  rev_key[CART_MAX_REVOKED][16];  unsigned n_rev_key;
    struct { char id[64]; uint32_t version; } rev_cart[CART_MAX_REVOKED]; unsigned n_rev_cart;
    uint8_t  rev_sha[CART_MAX_REVOKED][32];  unsigned n_rev_sha;
    uint32_t keyring_version;                    // 0 = no keyring installed
    int dev;                                     // developer mode: dev-role keys and channel "dev" accepted
    int64_t now;                                 // trusted unix time, 0 = unknown (no expiry checks)
};

enum { CART_V_SIG = 0, CART_V_CODE = 1, CART_V_FULL = 2 };

// flags from the honoured permissions that are not PIN_PERM_* bits
#define CART_F_SHELL        (1u << 0)            // "shell": launched as the shell
#define CART_F_ENGINE_SERVE (1u << 1)            // "engine.serve:*"
#define CART_F_SOCIAL       (1u << 2)
#define CART_F_SYSUPDATE    (1u << 3)            // "system.update"
#define CART_F_DEV          (1u << 8)            // signed by a dev key / dev channel

struct cart_info {
    struct pct4_cart c;
    char     id[65];
    uint32_t version, kind;
    char    *manifest;                           // malloc'd, NUL terminated, hash-checked
    uint32_t manifest_len;
    uint64_t perms;                              // PIN_PERM_* honoured (kind defaults + manifest ∩ grants)
    uint32_t flags;                              // CART_F_*
    int64_t  not_after;                          // grants.not_after (0 = none)
    uint64_t slice_off, slice_size;              // the CART_HOST_CPU slice (0 size: none)
    uint8_t  file_sha[32];                       // CART_V_FULL only
    int      have_file_sha;
};

int  cart_trust_add_key(struct cart_trust *t, const uint8_t key_id[16], const uint8_t modulus[256], uint32_t roles);
// The keyring cart: verified against the root keys only; then its keys.json is
// added and revoked.json loaded. 0 ok.
int  cart_trust_load_keyring(struct cart_trust *t, const struct cart_src *s, char *err, size_t es);

int  cart_verify(const struct cart_src *s, const struct cart_trust *t, int level,
                 struct cart_info *out, char *err, size_t es);
void cart_info_free(struct cart_info *ci);
int  cart_revoked_sha(const struct cart_trust *t, const uint8_t sha[32]);

// Honoured permissions: kind defaults + (manifest.permissions ∩ grants.permissions).
uint64_t cart_perms(uint32_t kind, const char *manifest, size_t mlen, const char *grants, size_t glen,
                    uint32_t *flags);

// PAR1 walk of one section (ASSETS / DATA / MEDIA, uncompressed): calls fn per
// file with the archive-relative offset already turned into a file offset.
// fn returning nonzero stops (and is returned).
typedef int (*cart_par1_fn)(void *u, const char *name, uint64_t file_off, uint64_t size, const uint8_t sha[32]);
int  cart_par1_each(const struct cart_src *s, const struct pct4_section *sec, cart_par1_fn fn, void *u,
                    char *err, size_t es);

const char *cart_kind_name(uint32_t kind);
void cart_hex(const uint8_t *b, size_t n, char *out);
int  cart_unhex(const char *s, uint8_t *out, size_t n);

#endif

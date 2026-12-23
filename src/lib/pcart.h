/* Vendored from sdk/include/pinstant/pcart.h (virtual-runtime). Re-copy on format changes; do not edit here. */
/* PCT4 signed carts: on-disk structures and the reference reader/verifier.
 *
 * Normative description: docs/CARTS.md 1.1-1.3 (superproject). Python mirror:
 * tools/pinlib/pcart4.py. Implementation: runtime/pcart/pcart4.c.
 *
 * The reader is freestanding: no malloc, no libc (only <stdint.h>/<stddef.h>), every length is
 * bounds-checked against the buffer, and nothing is read through unaligned struct pointers.
 * (The compiler may still emit memcpy/memset calls for the internal copy loops.)
 * It checks the container, the section hashes and the Pinstant RSA-2048 signature. It does not
 * parse JSON: the manifest and grants bytes are handed back for the host to interpret.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef PINSTANT_PCART_H
#define PINSTANT_PCART_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PCT4_MAGIC        0x34544350u   /* "PCT4" */
#define PCT4_LAYOUT       1u
#define PCT4_HEADER_SIZE  128u
#define PCT4_SECTION_SIZE 64u
#define PCT4_MAX_SECTIONS 32u
#define PCT4_ALIGN        64u
#define PCT4_SIG_MAGIC    0x31475350u   /* "PSG1" */
#define PCT4_SIG_STRUCT   288u
#define PAR1_MAGIC        0x31524150u   /* "PAR1" */
#define PAR1_ENTRY_SIZE   160u

#define PCT4_MAX_SLICE    (64ull << 20)
#define PCT4_MAX_MANIFEST (64u << 10)
#define PCT4_MAX_GRANTS   (64u << 10)

enum pct4_section_type {
    PCT4_SEC_MANIFEST = 1, PCT4_SEC_SIG = 2, PCT4_SEC_SLICE = 3, PCT4_SEC_ASSETS = 4,
    PCT4_SEC_DATA = 5, PCT4_SEC_MEDIA = 6, PCT4_SEC_CREATOR_SIG = 7
};
enum pct4_cpu {
    PCT4_CPU_NONE = 0, PCT4_CPU_AARCH64 = 1, PCT4_CPU_X86_64 = 2, PCT4_CPU_ARMV7 = 3,
    PCT4_CPU_WASM64 = 4          /* a CPU this reader does not run: the slice is skipped */
};
/* Largest accepted slice cpu id. A cart may carry slices for CPUs a host does not run
 * (wasm64, or an id not defined yet); a reader accepts ids 1..PCT4_CPU_MAX and skips the
 * ones it has no code for. Anything above is refused before any `1u << cpu`. */
#define PCT4_CPU_MAX 31u
enum pct4_kind {
    PCT4_KIND_GAME = 1, PCT4_KIND_APP = 2, PCT4_KIND_MICRO = 3, PCT4_KIND_SAVER = 4,
    PCT4_KIND_ENGINE = 5, PCT4_KIND_DATA = 6, PCT4_KIND_SHELL = 7, PCT4_KIND_PLAYER = 8,
    PCT4_KIND_SYSTEM = 9, PCT4_KIND_BRIDGE = 10
};
enum pct4_alg { PCT4_ALG_RSA2048_SHA256 = 1, PCT4_ALG_ED25519 = 2 };
enum pct4_role { PCT4_ROLE_CREATOR = 1, PCT4_ROLE_PINSTANT = 2 };

/* On-disk layouts (little-endian). The reader decodes bytes explicitly; these structs document
 * the layout and are safe to use on little-endian hosts with suitably aligned buffers. */
struct pct4_header {
    uint32_t magic;
    uint16_t layout;
    uint16_t header_size;
    uint64_t total_size;
    uint32_t section_count;
    uint32_t flags;          /* bit0: a section is compressed */
    uint8_t  id[64];
    uint32_t version;
    uint32_t kind;
    uint8_t  reserved[32];
};
struct pct4_section {
    uint16_t type;
    uint16_t cpu;
    uint16_t compression;    /* 0 none, 1 zstd (ASSETS/DATA/MEDIA only) */
    uint16_t reserved;
    uint64_t offset;
    uint64_t size;
    uint8_t  sha256[32];
    uint64_t raw_size;
};
struct pct4_sig {
    uint32_t magic;
    uint32_t alg;
    uint8_t  key_id[16];
    uint32_t grants_size;
    uint32_t role;
    uint8_t  signature[256];
    /* grants JSON follows */
};
struct par1_header { uint32_t magic; uint32_t count; uint64_t data_offset; };
struct par1_entry  { char name[112]; uint64_t offset; uint64_t size; uint8_t sha256[32]; };

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct pct4_header) == 128, "pct4_header");
_Static_assert(sizeof(struct pct4_section) == 64, "pct4_section");
_Static_assert(sizeof(struct pct4_sig) == 288, "pct4_sig");
_Static_assert(sizeof(struct par1_header) == 16, "par1_header");
_Static_assert(sizeof(struct par1_entry) == 160, "par1_entry");
#endif

enum pct4_err {
    PCT4_OK = 0,
    PCT4_E_TRUNCATED = -1,   /* buffer shorter than header/directory/total_size */
    PCT4_E_MAGIC = -2,
    PCT4_E_HEADER = -3,      /* layout, sizes, reserved bits, id, version, kind */
    PCT4_E_SECTION = -4,     /* directory entry invalid, overlap, order, padding, duplicate */
    PCT4_E_HASH = -5,        /* a section's sha256 does not match */
    PCT4_E_MISSING = -6,     /* no manifest, or a required cpu slice is missing */
    PCT4_E_LIMIT = -7,       /* size limit exceeded */
    PCT4_E_NOSIG = -8,       /* no Pinstant SIG section */
    PCT4_E_SIGFORMAT = -9,   /* malformed signature section */
    PCT4_E_KEY = -10,        /* key id not in the trusted set (or role not allowed) */
    PCT4_E_BADSIG = -11,     /* RSA verification failed */
    PCT4_E_PAR1 = -12,       /* malformed PAR1 archive */
    PCT4_E_NOTFOUND = -13,
    PCT4_E_ARG = -14
};

/* A parsed header + directory. Values are host-endian copies; no pointers into the buffer. */
struct pct4_cart {
    uint64_t total_size;
    uint32_t section_count;
    uint32_t flags;
    uint32_t version;
    uint32_t kind;
    uint8_t  id[64];
    struct pct4_section sec[PCT4_MAX_SECTIONS];
};

struct pct4_sig_view {
    uint32_t alg, role, grants_size;
    const uint8_t *key_id;      /* 16 bytes */
    const uint8_t *signature;   /* 256 bytes */
    const uint8_t *grants;      /* grants_size bytes (canonical JSON) */
};

struct pct4_key {               /* one trusted Pinstant RSA-2048 key (e = 65537) */
    uint8_t  key_id[16];
    uint8_t  modulus[256];      /* big-endian */
    uint32_t roles;             /* PCT4_KEYROLE_* mask */
};
#define PCT4_KEYROLE_RELEASE 1u
#define PCT4_KEYROLE_DEV     2u

struct pct4_sha256 { uint32_t h[8]; uint64_t n; uint8_t buf[64]; uint32_t used; };
void pct4_sha256_init(struct pct4_sha256 *c);
void pct4_sha256_update(struct pct4_sha256 *c, const void *data, size_t len);
void pct4_sha256_final(struct pct4_sha256 *c, uint8_t out[32]);
void pct4_sha256(const void *data, size_t len, uint8_t out[32]);

/* Parse the header and directory. `buf`/`buf_len` must hold at least 128 + 64*n bytes (a
 * streaming host passes just that prefix); `file_size` is the whole file's size. Checks every
 * structural rule in CARTS.md 1.1 that does not need section bytes (not hashes or padding). */
int pct4_parse(const void *buf, uint64_t buf_len, uint64_t file_size, struct pct4_cart *out);

/* With the whole file in memory: zero padding and every section's sha256. */
int pct4_check_sections(const struct pct4_cart *c, const void *file, uint64_t file_len);

/* The section of a type (and cpu for slices), or NULL. */
const struct pct4_section *pct4_find(const struct pct4_cart *c, unsigned type, unsigned cpu);

int pct4_sig_parse(const void *data, uint64_t size, struct pct4_sig_view *out);

/* SHA-256 of the TBS block (CARTS.md 1.3) for `role`, from the directory (which carries the
 * manifest and content hashes) and the grants bytes. */
void pct4_tbs_digest(const struct pct4_cart *c, uint32_t role, const uint8_t *grants,
                     uint32_t grants_size, uint8_t out[32]);

/* RSASSA-PKCS1-v1_5 / SHA-256 verify with e = 65537. Returns 1 if valid. Public data only. */
int pct4_rsa2048_verify(const uint8_t modulus_be[256], const uint8_t digest[32],
                        const uint8_t sig_be[256]);

/* Everything a host does before loading, on a whole file in memory: parse, padding + hashes,
 * find SIG, look up its key id in `keys` (role must intersect `allowed_roles`), RSA verify.
 * On success fills `out` and `sig` (pointers into `file`). */
int pct4_verify(const void *file, uint64_t file_len, const struct pct4_key *keys, unsigned nkeys,
                uint32_t allowed_roles, struct pct4_cart *out, struct pct4_sig_view *sig);

/* PAR1: validate a whole archive (hashes too), or find one file in it. */
int par1_check(const void *ar, uint64_t len);
int par1_find(const void *ar, uint64_t len, const char *name, uint64_t *offset, uint64_t *size);

const char *pct4_strerror(int err);
const char *pct4_cpu_name(unsigned cpu);

#ifdef __cplusplus
}
#endif
#endif

// cartfs.h - PCT4 carts on the card (kernel glue for cart.c).
//
// Card layout (docs/CARTS.md 1.6, "Pi pilot"):
//   /pinstant/carts/<id>/<version>.pcart   the signed cart, as installed (the only copy of the code)
//   /pinstant/games/<id>/                  its unpacked ASSETS (or DATA) files, MEDIA under media/,
//                                          manifest.json (the cart's manifest bytes) and cart.json
//                                          {"version": N, "sha256": "<whole cart>"}. PIN_ROOT_GAME.
//   /pinstant/carts/org.pinstant.keyring/<v>.pcart   the keyring (no games folder)
//   /pinstant/system/shell                 text: the id of the shell cart to boot (shellboot.c)
//
// The code runs from the cart: the loader reads the aarch64 slice at its
// offset inside the .pcart file. Nothing in the games folder is trusted for
// code or permissions.
#ifndef KERNEL_CARTFS_H
#define KERNEL_CARTFS_H

#include <stddef.h>
#include <stdint.h>
#include "cart.h"

#define CART_DIR   "/pinstant/carts"

const struct cart_trust *cartfs_trust(void);   // built-in roots + installed keyring (lazy)
void cartfs_trust_reset(void);                 // after a keyring install / developer mode change

// Verify a cart file on the card at `level` against cartfs_trust().
int  cartfs_verify_path(const char *path, int level, struct cart_info *ci, char *err, size_t es);

// Install a .pcart from anywhere on the card: full verification, copy to
// /pinstant/carts/<id>/<v>.pcart, unpack to /pinstant/games/<id>/ (staged as
// <id>.new and swapped like a package install), older versions removed.
// The keyring cart only lands in /pinstant/carts. id_out may be 0.
int  cartfs_install(const char *path, char *id_out, size_t idsz, char *err, size_t es);

// Is /pinstant/games/<id> a cart install? Fills the cart path (from id + cart.json version).
int  cartfs_installed(const char *id, char *cart_path, size_t psz, uint32_t *version, uint8_t sha[32]);

// Launch gate: CODE-level verification of the installed cart of `id`, plus the
// sha256 revocation list. 1 = a cart (out filled), 0 = not a cart (legacy), < 0 refused.
struct cartfs_launch {
    char     path[160];
    uint64_t slice_off, slice_size;
    uint64_t perms;
    uint32_t flags, kind, version;
};
int  cartfs_launch_check(const char *id, struct cartfs_launch *out, char *err, size_t es);

// The newest installed cart file of an id under /pinstant/carts (0 ok).
int  cartfs_newest(const char *id, char *path, size_t psz, uint32_t *version);

// X-Pinstant-Host value ("cpu=aarch64; host=pi-kernel; abi=M.m"; no features list).
int  cartfs_host_value(char *out, size_t n);
void cartfs_write_host_file(void);              // /pinstant/system/host (for libpinsys)

#endif

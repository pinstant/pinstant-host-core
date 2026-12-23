# pinstant-host-core

The platform-independent half of a Pinstant host: the code every platform
(`pinstant-platform-<name>`) compiles in rather than rewrites. Split out of
`pinstant-kernel` in December 2026 with history kept (`git log --follow`).
See the superproject's `docs/PLATFORM_PORTING.md` (sections 3 and 4).

| Path | What |
|---|---|
| `src/kernel/loader.*`, `loader_int.h`, `loader_layout.h` | ELF loading and relocation, program slots, lifecycle |
| `src/kernel/cart.*`, `cartfs.*`, `src/lib/pcart4.c`, `pcart.h` | PCT4 parse + verify, trust roots, keyring, grants, atomic install (the slice and host string come from `CART_HOST_CPU`, `CART_HOST_NAME`, `CART_HOST_ABI_MINOR`; defaults are the Pi's) |
| `src/kernel/wifi_crypto.*` | WPA2-Personal primitives: SHA-1, HMAC-SHA1, PBKDF2, the 802.11 PRF, AES-128, RFC 3394 unwrap (pi400, ps101) |
| `src/kernel/games.*`, `shellboot.c` | games registry, data cart → engine resolution, shell boot shim |
| `src/kernel/platset.*` | PPS1 platform-settings framework (descriptors come from the platform, e.g. pi400 `src/lib/platset_pi.h`) |
| `src/kernel/hostmod.*`, `hostmod_elf.h` | host-module loader (GPU drivers beside a program) |
| `src/kernel/pin_*.h`, `semver.h`, `pin_hints.c` | the ABI contract headers (kept equal to the SDK's by `tools/check_contracts.py`) |
| `src/net/` (lwIP 2.2.1, `nsock`, `net_abi`, `ktls`, `nettime`, `remote`, `jpegenc`) | socket semantics, host TLS, pinctl server |
| `src/lib/` | json, sha256, tar, zstd, http, clock, qrcodegen, stb_image |
| `src/libc`, `src/fatfs`, `src/mbedtls`, `src/codec`, `src/faad2`, `src/opus`, `src/font` | freestanding libc, FatFs, mbedTLS, audio codecs, fonts |
| `src/pgl/` (`pgl.c`, `pgl_soft.c`, `include/GL`) | pgl GL 1.1 front end and software rasteriser (the V3D back end is in pi400) |
| `cart/` | the legacy embedded-cart shelf shared by the partial ports (pc64, ps101, r40) |

## How a platform uses it

The core is not a library with its own build yet. Its `src/` mirrors a platform
repo's `src/` layout, and the platform build adds both trees to the quoted-include
path (`-iquote src/kernel -iquote $CORE/src/kernel`, likewise `lib`, `net`, `pgl`), so
an existing `#include "../lib/json.h"` resolves into whichever repo has the file.
In the superproject the core is `host-core/` and platforms are `platforms/<name>/`, so
a platform finds it at `../../host-core` (`PINSTANT_CORE_DIR` overrides).

Some core files still include platform headers by name (`smp.h`, `storage_int.h`,
`spin.h`, `audio.h`, ...): those are the hooks a platform provides. Turning them
into a declared hook header, and moving the platform-neutral parts of the Pi's
`abi.c`, `storage.c`, `suspend.c` and `audio.c` here, is the next phase
(PLATFORM_PORTING.md 3.2).

Host tests for core code live with the Pi platform for now
(`platforms/pi400/test/*_host`), which builds against this tree.

Licence: as `LICENSE` (the kernel's), third-party code under its own licence in place.

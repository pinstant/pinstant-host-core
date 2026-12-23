/*
 * pin_hostmod.h - the contract between a host and a HOST MODULE: a driver
 * (e.g. Mesa V3DV + host/shaderpkg) built like a program, against the SDK's
 * runtime, but loaded by the host, never by or into a cart's own build.
 * docs/graphics-architecture.md section 4.
 *
 * How the console kernel runs one (src/kernel/hostmod.c):
 *  - A program whose ELF carries a PIN_NOTE_TYPE_HOSTMEM note for side table
 *    T (pgl's pgl_shader.o emits one for PIN_SHADERPKG_ABI) gets room kept at
 *    the top of its memory slot when it is loaded.
 *  - The first time it asks get_abi(T), the kernel copies the module image
 *    (built into the kernel) into that room, relocates it and runs its entry
 *    on the program's own context. The module's pin_boot.get_abi serves the
 *    program's own tables (the module acts for that program: its GPU
 *    buffers, threads and files are the program's), except PIN_MEM_HEAP,
 *    which is the module's working memory, and this table.
 *  - The module sets itself up, publishes its table and calls ready(); the
 *    kernel returns the published table from get_abi. The program then calls
 *    the table directly. It never sees the driver's own symbols.
 *  - The module lives and dies with the program (its memory is the
 *    program's slot): no teardown hook.
 *
 * Host-only header: not on a cart's include path.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 The Pinstant SDK authors
 */
#ifndef PINSTANT_PIN_HOSTMOD_H
#define PINSTANT_PIN_HOSTMOD_H
#include <stdint.h>

#define PIN_HOSTMOD_ABI   0x444D4801u   /* "HMD" 1 */
#define PIN_HOSTMOD_MINOR 0

struct pin_hostmod_api {
    uint32_t abi_major;          /* PIN_HOSTMOD_ABI */
    uint32_t abi_minor;
    uint32_t size;               /* sizeof(struct pin_hostmod_api) */
    uint32_t table;              /* the side table tag this module was loaded for */
    /* Offer `api` as side table `tag` (only the tag the module was loaded for). */
    int  (*publish)(uint32_t tag, const void *api);
    /* Set-up finished (status 0) or failed (< 0): back to the kernel, never returns.
     * Code the module runs later runs only through its published table. */
    void (*ready)(int status) __attribute__((noreturn));
};

#endif

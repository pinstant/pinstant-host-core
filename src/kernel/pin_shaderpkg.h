/*
 * pin_shaderpkg.h - the "shader package" extension table: the host runs a
 * shader package (shader.pshd, Shadertoy-style multipass, SPIR-V fragment
 * passes; `pin shader package`) on its GPU and puts each frame into a pgl
 * texture. Programs do not use this table directly: they call pgl
 * (<pgl/pgl_shader.h>), which looks it up the way it looks up PIN_HOSTGL_ABI:
 *
 *     const struct pin_shaderpkg_api *s =
 *         (const void *)pin_boot_info()->get_abi(PIN_SHADERPKG_ABI, sizeof *s);
 *
 * NULL means this host has no programmable GPU path for carts (pgl_shader_*
 * then fails and the program draws its plain version).
 *
 * Why a host table: no cart links a GPU driver (Mesa V3DV, a desktop Vulkan
 * loader, GL). The SPIR-V in the package is portable; the driver that runs it
 * is the host's (docs/graphics-architecture.md). Hosts share one
 * implementation of the pass logic, sdk/host/shaderpkg (Vulkan, any device).
 *
 * Calling convention: the program's (SysV on x86-64, AAPCS64, AAPCS-VFP).
 * Append-only, like pin_abi.h.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 The Pinstant SDK authors
 */
#ifndef PINSTANT_PIN_SHADERPKG_H
#define PINSTANT_PIN_SHADERPKG_H

#include <stdint.h>

#define PIN_SHADERPKG_ABI   0x53504B01u   /* "SPK" 1: the "major" passed to pin_boot.get_abi */
#define PIN_SHADERPKG_MINOR 0

#define PIN_SHADERPKG_AUDIO_BINS 512

/* One frame's inputs. */
struct pin_shaderpkg_frame {
    uint32_t size;               /* sizeof(struct pin_shaderpkg_frame) */
    uint32_t flags;              /* PIN_SHADERPKG_F_* */
    double   dt;                 /* seconds since the previous frame (the host clamps it) */
    float    date[4];            /* year, month 0-11, day, seconds since midnight (iDate) */
    /* With PIN_SHADERPKG_F_AUDIO: 512 spectrum + 512 waveform bytes (Shadertoy's music
     * texture; NULL = silence), the track position (< 0 = iTime) and sample rate (0 keeps). */
    const uint8_t *fft, *wave;
    double   channel_time;
    float    sample_rate;
    uint32_t _reserved[3];
};
#define PIN_SHADERPKG_F_AUDIO 1u

/* What the host did with the frame. */
struct pin_shaderpkg_result {
    uint32_t size;               /* sizeof(struct pin_shaderpkg_result) */
    uint32_t width, height;      /* the texture's size */
    uint32_t render_w, render_h; /* the picture is the top-left render_w x render_h of it */
    uint32_t frame;              /* iFrame of the next frame */
    float    gpu_ms;             /* this frame's host work */
    /* 0: the host has defined the program's pgl texture `texture` itself (host-GL hosts).
     * Otherwise a GPU buffer (pin_abi gpu_bo_info) holding the picture as an RGBA8 image
     * in the GPU's native texture layout, for pgl's back-end to sample directly (V3D). */
    uint32_t bo;
    uint32_t nearest;            /* the package asks for nearest-neighbour upscaling */
    uint32_t _reserved[4];
};

struct pin_shaderpkg_api {
    uint32_t abi_major;          /* PIN_SHADERPKG_ABI */
    uint32_t abi_minor;
    uint32_t size;               /* sizeof(struct pin_shaderpkg_api) as the host knows it */
    uint32_t _pad;
    /* Load a package. pshd/len: the shader.pshd bytes (the host copies what it needs).
     * assets: directory under the root `root` (PIN_ROOT_*) holding the engine's
     * <name>.pstx assets, or NULL. Returns a handle > 0, or a negative PIN_E_*. */
    int  (*create)(const void *pshd, uint64_t len, uint32_t root, const char *assets);
    /* Render one frame into pgl texture `texture` (a name the program generated and
     * did not fill). Call before drawing with it, once per frame. 0 or PIN_E_*;
     * after an error destroy the handle. */
    int  (*frame)(int handle, uint32_t texture, const struct pin_shaderpkg_frame *in,
                  struct pin_shaderpkg_result *out);
    /* 1 when some pass reads the audio input (worth reading the audio then). */
    int  (*uses_audio)(int handle);
    void (*destroy)(int handle);
};

#endif

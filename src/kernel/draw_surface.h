// draw_surface.h - the CPU drawing surface draw.c and logo.c render into.
// SPDX-License-Identifier: GPL-2.0-or-later
// The platform defines these (the Pi in fb.c, the partial ports in their
// board code). Pixels are 32-bit 0x00RRGGBB, `pitch` bytes per line.
#ifndef DRAW_SURFACE_H
#define DRAW_SURFACE_H
extern unsigned int width;
extern unsigned int height;
extern unsigned int pitch;
extern unsigned char *fb;
#endif

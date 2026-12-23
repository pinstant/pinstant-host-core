// kbd_layout.h - keyboard layouts for text entry (the Pi's keylayout.c, the on-screen
// keyboard osk_core.c); games always get HID usages. GPL-2.0-or-later.
#ifndef KBD_LAYOUT_H
#define KBD_LAYOUT_H
enum { INPUT_KBD_DEFAULT = 0, INPUT_KBD_US, INPUT_KBD_UK, INPUT_KBD_DE, INPUT_KBD_FR, INPUT_KBD_N };
// Platform hook: HID usage + modifiers -> code point in `layout` (the Pi's keylayout.c).
// osk_core.c calls it only for physical-keyboard typing; a port without a keymap need not
// link that path (--gc-sections) or can supply a stub.
int keylayout_cp(int layout, unsigned usage, unsigned mods);
#endif

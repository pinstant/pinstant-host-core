// SPDX-License-Identifier: GPL-2.0-or-later
// cc -O2 -ffunction-sections -Wl,--gc-sections -I../dashboard/src/ui -Isrc/kernel cart/test_dash_keyboard.c src/kernel/osk_core.c src/kernel/keylayout.c -o /tmp/test-pad
#include <assert.h>
#include "dash_keyboard.h"

int (*ui_osk_frame)(long, unsigned);
int (*ui_osk_open)(int, const char *, const char *, int);
int (*ui_osk_poll)(int *, char *, int);
void (*ui_osk_close)(void);
static char shown[96];
void ui_keyboard_begin(const char *title, const char *status) { assert(*title && *status); }
void ui_keyboard_preview(const char *s, const char *hint) { strcpy(shown, s); }
void ui_keyboard_key(int r, int u, int span, const char *label, int focus) { assert(*label); }
void ui_keyboard_end(void) {}
static long ms;
static int frame(unsigned held) { return ui_osk_frame(ms += 20, held); }
static void tap(unsigned key) { assert(frame(key)); assert(frame(0)); }
static void finish(unsigned key, int event, const char *value)
{
    char result[64];
    int type;
    assert(frame(key));
    assert(frame(key)); // holding Start must not re-open the field
    assert(!frame(0));
    assert(ui_osk_poll(&type,result,sizeof result)==1);
    assert(type==event && !strcmp(value,result));
    assert(!ui_osk_poll(&type,result,sizeof result));
    const unsigned char *p = (const unsigned char *)&pad_edit;
    for (unsigned i=0; i<sizeof pad_edit; ++i) assert(!p[i]);
}
int main(void)
{
    pad_keyboard_setup(NULL);
    assert(!ui_osk_open(UI_OSK_SEARCH, "Find", "", 8));
    tap(UIK_OK); // opening press
    assert(!strcmp(shown,"|"));
    tap(UIK_ALT); tap(UIK_OK); tap(UIK_INFO); tap(UIK_OK);
    tap(UIK_TAB_PREV); tap(UIK_BACK);
    finish(UIK_TAB, UI_OSK_EV_DONE, "Qq");
    assert(!ui_osk_open(UI_OSK_URL, "Address", "abc", 8));
    assert(frame(0)); tap(UIK_OK);
    finish(UIK_CANCEL, UI_OSK_EV_CANCEL, "abc");
    assert(!ui_osk_open(UI_OSK_TEXT, "Name", "xyz", 3));
    assert(frame(0)); tap(UIK_OK);
    finish(UIK_TAB, UI_OSK_EV_DONE, "xyz");
    assert(!ui_osk_open(UI_OSK_PASSWORD, "Wi-Fi", "", 63));
    assert(frame(0)); tap(UIK_OK);
    assert(!strcmp(shown,"*|"));
    finish(UIK_CANCEL, UI_OSK_EV_CANCEL, "");
    puts("Controller keyboard passed");
}

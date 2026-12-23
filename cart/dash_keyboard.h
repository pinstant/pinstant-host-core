// Shared controller keyboard for embedded dashboard hosts.
// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include "ui.h"
#include "osk_core.h"
#include <stdio.h>
#include <string.h>

static struct osk_core pad_edit;
static unsigned pad_previous;
static long pad_repeat;
static int pad_open, pad_wait_release;
static void (*pad_notice)(int event);

static int pad_keyboard_open(int kind, const char *title, const char *text, int limit)
{
    if (pad_open || limit <= 0) return -1;
    osk_core_open(&pad_edit, kind, 0, limit, title, text, -1, 0);
    pad_open = pad_wait_release = 1;
    pad_previous = 0;
    if (pad_notice) pad_notice(0);
    return 0;
}
static void pad_keyboard_close(void)
{
    osk_core_wipe(&pad_edit);
    pad_open = pad_wait_release = 0;
}
static int pad_keyboard_poll(int *type, char *out, int cap)
{
    if (!pad_open || !pad_edit.result || cap < 1) return 0;
    *type = pad_edit.result;
    snprintf(out, cap, "%s", pad_edit.text);
    if (pad_notice) pad_notice(*type);
    pad_keyboard_close();
    return 1;
}
static void pad_keyboard_draw(void)
{
    struct osk_core *k = &pad_edit;
    char preview[84], label[24];
    int password = k->kind == PIN_OSK_PASSWORD;
    int pos = 0, first = k->cur > 14 ? k->cur - 14 : 0;
    while (first && ((unsigned char)k->text[first] & 0xc0) == 0x80) --first;
    if (first) preview[pos++] = '<';
    for (int i = first; i <= k->len && pos < 76;) {
        if (i == k->cur) preview[pos++] = '|';
        if (i == k->len) break;
        int bytes;
        osk_utf8_dec(k->text + i, &bytes);
        if (password && !k->show) preview[pos++] = '*';
        else { memcpy(preview + pos, k->text + i, bytes); pos += bytes; }
        i += bytes;
    }
    preview[pos] = 0;
    ui_keyboard_begin(k->title, password ? "Start  Connect" : "Start  Done");
    ui_keyboard_preview(preview, password ? "8-63 characters" : "L1 / R1  Cursor");
    volatile char *wipe = preview;
    for (unsigned i = 0; i < sizeof preview; ++i) wipe[i] = 0;
    for (int i = 0; i < k->g.nrows; ++i) for (int j = 0; j < k->g.r[i].n; ++j) {
        struct osk_key *key = &k->g.r[i].k[j];
        if (key->act == OSK_A_LEFT) strcpy(label, "<");
        else if (key->act == OSK_A_RIGHT) strcpy(label, ">");
        else osk_key_label(k, key, label, sizeof label);
        ui_keyboard_key(i, key->x, key->w, label, k->row == i && k->col == j);
    }
    ui_keyboard_end();
    k->dirty = 0;
}
// Consume the opening and closing buttons, including any held repeats.
static int pad_keyboard_frame(long ms, unsigned held)
{
    if (!pad_open) return 0;
    if (pad_edit.result) return held != 0;
    if (pad_wait_release && !held) pad_wait_release = 0;
    unsigned edge = pad_wait_release ? 0 : held & ~pad_previous;
    if (held != pad_previous) pad_repeat = ms + 400;
    else if (!pad_wait_release && ms >= pad_repeat) {
        edge |= held & (UIK_UP | UIK_DOWN | UIK_LEFT | UIK_RIGHT);
        pad_repeat = ms + 125;
    }
    pad_previous = held;
    static const struct { unsigned mask; int command; } map[] = {
        {UIK_CANCEL, OSK_C_CANCEL}, {UIK_TAB, OSK_C_DONE},
        {UIK_UP, OSK_C_UP}, {UIK_DOWN, OSK_C_DOWN},
        {UIK_LEFT, OSK_C_LEFT}, {UIK_RIGHT, OSK_C_RIGHT},
        {UIK_OK, OSK_C_PRESS}, {UIK_BACK, OSK_C_BKSP},
        {UIK_ALT, OSK_C_SHIFT}, {UIK_INFO, OSK_C_SPACE},
        {UIK_TAB_PREV, OSK_C_CURL}, {UIK_TAB_NEXT, OSK_C_CURR}
    };
    for (unsigned i = 0; i < sizeof map / sizeof map[0]; ++i)
        if (edge & map[i].mask) { osk_core_cmd(&pad_edit, map[i].command); break; }
    if (!pad_edit.result && pad_edit.dirty) pad_keyboard_draw();
    return 1;
}
static void pad_keyboard_setup(void (*notice)(int))
{
    pad_notice = notice;
    ui_osk_open = pad_keyboard_open;
    ui_osk_poll = pad_keyboard_poll;
    ui_osk_close = pad_keyboard_close;
    ui_osk_frame = pad_keyboard_frame;
}

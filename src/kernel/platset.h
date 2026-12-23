// platset.h - PPS1 platform settings (platset.c, pin_platform_settings.h).
// GPL-2.0-or-later.
#ifndef PLATSET_H
#define PLATSET_H
#include <stdint.h>
#include "pin_platform_settings.h"
const struct pin_platform_settings_api *platset_table(uint32_t min_size);
void platset_path_changed(const char *path);   // perfboot.c: perf.json was written by someone
#endif

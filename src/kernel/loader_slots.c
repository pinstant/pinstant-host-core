// loader_slots.c - the fixed program-slot memory map (loader.h SLOT_*).
//
// Split out of loader.c so a board can swap this one file at link time
// (PLATFORM_PORTING.md 8): the Pi 4 keeps the values below unchanged; the
// Pi 3B+ (platforms/pi3) supplies its own loader_slots.c for its 1 GB. The
// background slots (SLOT_BG0..) have no fixed memory - bgsched.c places each
// in its pool and passes base/size to loader_start_bg - so only the five
// fixed slots live here.
//
//   game   0x80000000 .. 0xC0000000  (1 GB: image, entry stack, heap)
//   shell  0xC0000000 .. 0xEC000000  (704 MB)
//   saver  0xEC000000 .. 0xFA000000  (224 MB: screensaver / modal app)
//   micro  0xFA000000 .. 0xFC000000  (32 MB: microapp over the mini-dash)
//   duo    0xA0000000 .. 0xC0000000  (Duo copy 2: upper half of the game slot)
//
// A slot a board does not have is given size 0; loader_slot_base/size then
// report 0 and the loader refuses to start a program in it (see loader.c).
#include <stdint.h>
#include "loader.h"

const struct loader_slot loader_slot_table[SLOT_BG0] = {
    { 0x80000000ULL, 0x40000000ULL },     // game
    { 0xC0000000ULL, 0x2C000000ULL },     // shell (704 MB)
    { 0xEC000000ULL, 0x0E000000ULL },     // screensaver / modal app over the frozen shell (224 MB)
    { 0xFA000000ULL, 0x02000000ULL },     // microapp over the mini-dash (32 MB, up to the peripherals)
    { 0xA0000000ULL, 0x20000000ULL },     // Duo copy 2: the upper half of the game slot while a pair runs (duo.c)
};

uint64_t loader_slot_base(int slot)
{
    if (slot < 0 || slot >= SLOT_BG0) return 0;
    return loader_slot_table[slot].base;
}

uint64_t loader_slot_size(int slot)
{
    if (slot < 0 || slot >= SLOT_BG0) return 0;
    return loader_slot_table[slot].size;
}
/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_EVO_KEYPAD_H
#define HW_ARM_EVO_KEYPAD_H

#include "hw/core/irq.h"
#include "system/memory.h"

typedef struct EvoKeypad EvoKeypad;
typedef MemTxResult (*EvoKeypadUnsupported)(void *, hwaddr, unsigned, bool,
                                          MemTxAttrs, const char *);

EvoKeypad *evo_keypad_create(Object *owner, MemoryRegion *memory,
                            const char *profile, qemu_irq scan, qemu_irq on,
                            EvoKeypadUnsupported unsupported, void *opaque);
void evo_keypad_reset(EvoKeypad *s);
void evo_keypad_destroy(EvoKeypad *s);

#endif

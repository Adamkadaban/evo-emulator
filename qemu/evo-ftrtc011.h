/*
 * Explicit virtual FTRTC011-compatible RTC.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_EVO_FTRTC011_H
#define HW_ARM_EVO_FTRTC011_H

#include "system/memory.h"
#include "hw/core/irq.h"

typedef struct EvoFTRTC011 EvoFTRTC011;
typedef MemTxResult (*EvoRTCUnsupported)(void *opaque, hwaddr address,
                                       unsigned size, bool write,
                                       MemTxAttrs attrs, const char *reason);

EvoFTRTC011 *evo_ftrtc011_create(Object *owner, MemoryRegion *memory,
                               const char *profile, qemu_irq irq,
                               EvoRTCUnsupported unsupported, void *opaque);
void evo_ftrtc011_reset(EvoFTRTC011 *s);
void evo_ftrtc011_destroy(EvoFTRTC011 *s);

#endif

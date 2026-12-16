/*
 * Explicit virtual FTSSP010/panel experiment.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_EVO_FTSSP010_H
#define HW_ARM_EVO_FTSSP010_H

#include "system/memory.h"
#include "hw/core/irq.h"

typedef struct EvoFTSSP010 EvoFTSSP010;
typedef MemTxResult (*EvoSSPUnsupported)(void *opaque, hwaddr address,
                                       unsigned size, bool write,
                                       MemTxAttrs attrs, const char *reason);

EvoFTSSP010 *evo_ftssp010_create(Object *owner, MemoryRegion *memory,
                               const char *profile,
                               qemu_irq panel_mv, qemu_irq panel_enabled,
                               EvoSSPUnsupported unsupported, void *opaque);
void evo_ftssp010_reset(EvoFTSSP010 *s);
void evo_ftssp010_destroy(EvoFTSSP010 *s);

#endif

/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HW_ARM_EVO_FTSPI020_H
#define HW_ARM_EVO_FTSPI020_H

#include "system/memory.h"
#include "hw/core/irq.h"

typedef struct EvoFTSPI020 EvoFTSPI020;
typedef MemTxResult (*EvoSPIUnsupported)(void *opaque, hwaddr address,
                                      unsigned size, bool write,
                                      MemTxAttrs attrs, const char *reason);

EvoFTSPI020 *evo_ftspi020_create(Object *owner, MemoryRegion *memory,
                               MemoryRegion *flash, const char *profile,
                               const char *drive, EvoSPIUnsupported unsupported,
                               void *opaque);
void evo_ftspi020_connect_irq(EvoFTSPI020 *s, qemu_irq irq);
void evo_ftspi020_reset(EvoFTSPI020 *s);
void evo_ftspi020_destroy(EvoFTSPI020 *s);

#endif

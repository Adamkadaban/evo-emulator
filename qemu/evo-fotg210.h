/*
 * Explicit disconnected FOTG210-compatible USB engine.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_EVO_FOTG210_H
#define HW_ARM_EVO_FOTG210_H

#include "system/memory.h"
#include "hw/core/irq.h"

typedef struct EvoFOTG210 EvoFOTG210;
typedef MemTxResult (*EvoFOTGUnsupported)(void *opaque, hwaddr address,
                                        unsigned size, bool write,
                                        MemTxAttrs attrs, const char *reason);

EvoFOTG210 *evo_fotg210_create(Object *owner, MemoryRegion *memory,
                              const char *profile, qemu_irq irq,
                              EvoFOTGUnsupported unsupported, void *opaque);
void evo_fotg210_reset(EvoFOTG210 *s);
void evo_fotg210_destroy(EvoFOTG210 *s);
bool evo_fotg210_packets_enabled(EvoFOTG210 *s);
bool evo_fotg210_attached(EvoFOTG210 *s);
void evo_fotg210_host_packet(EvoFOTG210 *s, const char *packet, Error **errp);
char *evo_fotg210_host_result(EvoFOTG210 *s);

#endif

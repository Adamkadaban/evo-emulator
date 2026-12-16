/*
 * Explicit disconnected FTCPD210/TCPCI slice.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_EVO_FTCPD210_H
#define HW_ARM_EVO_FTCPD210_H

#include "system/memory.h"
#include "hw/core/irq.h"

typedef struct EvoFTCPD210 EvoFTCPD210;
typedef MemTxResult (*EvoTCPCUnsupported)(void *opaque, hwaddr address,
                                        unsigned size, bool write,
                                        MemTxAttrs attrs, const char *reason);

EvoFTCPD210 *evo_ftcpd210_create(Object *owner, MemoryRegion *memory,
                               const char *profile, qemu_irq irq,
                               EvoTCPCUnsupported unsupported, void *opaque);
void evo_ftcpd210_reset(EvoFTCPD210 *s);
void evo_ftcpd210_destroy(EvoFTCPD210 *s);
bool evo_ftcpd210_supports_usb_host(EvoFTCPD210 *s);
void evo_ftcpd210_usb_host(EvoFTCPD210 *s, bool present);

#endif

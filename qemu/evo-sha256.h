/*
 * Firmware-observed TI-84 Evo SHA-256 block engine interface.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_EVO_SHA256_H
#define HW_ARM_EVO_SHA256_H

#include "system/memory.h"

typedef struct EvoSHA256 EvoSHA256;
typedef MemTxResult (*EvoSHA256Unsupported)(void *opaque, hwaddr address,
                                          unsigned size, bool write,
                                          MemTxAttrs attrs,
                                          const char *reason);

EvoSHA256 *evo_sha256_create(Object *owner, MemoryRegion *memory,
                           EvoSHA256Unsupported unsupported, void *opaque);
void evo_sha256_reset(EvoSHA256 *s);
void evo_sha256_destroy(EvoSHA256 *s);

#endif

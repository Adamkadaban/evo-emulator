/*
 * Explicit virtual entropy source for the firmware-observed TRNG interface.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_EVO_TRNG_H
#define HW_ARM_EVO_TRNG_H

#include "system/memory.h"

typedef struct EvoTRNG EvoTRNG;
typedef MemTxResult (*EvoTRNGUnsupported)(void *opaque, hwaddr address,
                                        unsigned size, bool write,
                                        MemTxAttrs attrs, const char *reason);

EvoTRNG *evo_trng_create(Object *owner, MemoryRegion *memory,
                         const char *profile, EvoTRNGUnsupported unsupported,
                         void *opaque);
void evo_trng_destroy(EvoTRNG *s);

#endif

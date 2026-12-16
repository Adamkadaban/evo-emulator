/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qemu/module.h"
#undef type_init
#define type_init(function) \
    static void (* const unused_init)(void) G_GNUC_UNUSED = function;
#include "evo-ftspi020.c"

int main(void)
{
    /*
     * W25Q128JV/FV Status Register Memory Protection tables, CMP=0.
     * SEC=1/BP=6 is unspecified and must remain rejected by this model.
     */
    static const uint32_t protected_bytes[2][8] = {
        { 0, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000,
          0x800000, NOR_SIZE },
        { 0, 0x1000, 0x2000, 0x4000, 0x8000, 0x8000,
          UINT32_MAX, NOR_SIZE },
    };
    static const uint32_t sizes[] = { 1, 256, 4096, 32768, 65536, NOR_SIZE };
    unsigned probes = 0;
    unsigned supported = 0;

    for (unsigned sec = 0; sec < 2; sec++) {
        for (unsigned bp = 0; bp < 8; bp++) {
            for (unsigned tb = 0; tb < 2; tb++) {
                for (unsigned cmp = 0; cmp < 2; cmp++) {
                    EvoFTSPI020 s = { .status = {
                        (sec << 6) | (tb << 5) | (bp << 2),
                        cmp << 6, 0 } };
                    uint32_t length = protected_bytes[sec][bp];
                    uint32_t low, high;

                    assert(nor_status_supported(s.status) ==
                           (length != UINT32_MAX));
                    if (length == UINT32_MAX) {
                        continue;
                    }
                    supported++;
                    low = tb ? 0 : NOR_SIZE - length;
                    high = low + length;
                    for (unsigned i = 0; i < ARRAY_SIZE(sizes); i++) {
                        uint32_t size = sizes[i];

                        for (uint32_t page = 0; page < NOR_SIZE; page += 4096) {
                            for (unsigned edge = 0; edge < 2; edge++) {
                                uint32_t start = page + (edge ? 4095 : 0);
                                bool expected;

                                if (size > NOR_SIZE - start) {
                                    continue;
                                }
                                expected = cmp ?
                                    start < low || start + size > high :
                                    start < high && start + size > low;
                                assert(nor_protected(&s, start, size) ==
                                       expected);
                                s.status[0] |= 2;
                                s.status[1] |= 0x3b;
                                s.status[2] = 0x60;
                                assert(nor_status_supported(s.status));
                                assert(nor_protected(&s, start, size) ==
                                       expected);
                                probes++;
                            }
                        }
                    }
                }
            }
        }
    }
    assert(supported == 60 && probes > 2000000);
    printf("NOR actual-source protection matrix: "
           "%u encodings, %u ranges PASS\n",
           supported, probes);
    return 0;
}

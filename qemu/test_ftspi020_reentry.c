/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qemu/module.h"
#undef type_init
#define type_init(function) \
    static void (* const unused_init)(void) G_GNUC_UNUSED = function;
#include "evo-ftspi020.c"

static int64_t now;
static unsigned irq_calls;
static int irq_level;
static EvoFTSPI020 *chip;
static uint8_t main_array[NOR_SIZE];
static unsigned scenario;

int64_t qemu_clock_get_ns(QEMUClockType type)
{
    return now;
}

void timer_mod(QEMUTimer *timer, int64_t when)
{
    timer->expire_time = when;
}

void timer_del(QEMUTimer *timer)
{
    timer->expire_time = -1;
}

void qemu_set_irq(qemu_irq irq, int level)
{
    irq_calls++;
    irq_level = level;
}

Object *object_ref(void *object)
{
    return object;
}

void object_unref(void *object)
{
}

void *memory_region_get_ram_ptr(const MemoryRegion *region)
{
    return main_array;
}

void error_report(const char *format, ...)
{
    abort();
}

void g_assertion_message_expr(const char *domain, const char *file, int line,
                              const char *function, const char *expression)
{
    abort();
}

int blk_get_flags(BlockBackend *blk)
{
    return 0;
}

void memory_region_flush_rom_device(MemoryRegion *region, hwaddr start,
                                    hwaddr length)
{
    assert(start == 0x8000 && length == 512);
}

int blk_pwrite(BlockBackend *blk, int64_t offset, int64_t bytes,
               const void *buffer, BdrvRequestFlags flags)
{
    assert(chip->busy && chip->pending_write && !chip->completion);
    assert((chip->status[0] & 2) && flags == BDRV_REQ_FUA);
    assert(offset == 0x8000 && bytes == 512);
    assert(main_array[0x8000] == 0xff);
    if (scenario == 8) {
        uint64_t ready;

        evo_ftspi020_reset(chip);
        chip->tx = true;
        chip->discard_tx = true;
        chip->running = true;
        chip->chunk = 4;
        chip->active.count = 4;
        chip->active.command = 0x02000002;
        assert(spi_read(chip, 0x18, &ready, 4, MEMTXATTRS_UNSPECIFIED) ==
               MEMTX_OK && ready == 1);
        assert(spi_write(chip, 0x100, 0x12345678, 4,
                         MEMTXATTRS_UNSPECIFIED) == MEMTX_OK);
        assert(chip->completion && !chip->running && !chip->fifo_count);
        assert(chip->pending_write && chip->busy && chip->status[0] == 2);
        now = chip->busy_deadline + 1;
        nor_update_ready(chip);
        assert(chip->busy && chip->status[0] == 2);
        return 0;
    }
    if (scenario & 1) {
        now = chip->busy_deadline + 1;
        timer_del(&chip->ready_timer);
        nor_ready(chip);
        nor_update_ready(chip);
        assert(chip->busy && !chip->completion);
        assert(chip->status[0] & 2);
    }
    if (scenario & 2) {
        evo_ftspi020_reset(chip);
        memset(chip->page, 0x75, sizeof(chip->page));
        memset(&chip->active, 0x85, sizeof(chip->active));
        assert(chip->busy && chip->pending_write && !chip->completion);
        assert(chip->status[0] & 2);
        assert(((const uint8_t *)buffer)[0] == 0x12);
        irq_calls = 0;
        if (scenario & 4) {
            /* A post-reset status response survives the old write return. */
            chip->fifo[0] = chip->status[0] | chip->busy;
            chip->fifo_count = 1;
            spi_complete(chip);
        }
    }
    return 0;
}

int main(void)
{
    for (scenario = 0; scenario < 8; scenario++) {
        for (unsigned poll = 0; poll < 2; poll++) {
            EvoFTSPI020 s = { .blk = (BlockBackend *)&scenario,
                .running = true, .mask = 2, .initial[1] = 2,
                .status[0] = 2, .autopoll = poll };
            uint8_t data[512] = { 0x12 };
            bool reset = scenario & 2;
            bool status = reset && (scenario & 4);

            chip = &s;
            memset(main_array, 0xff, sizeof(main_array));
            now = 0;
            irq_calls = 0;
            irq_level = 0;
            nor_accept(&s, 0x8000, sizeof(data), data, NULL, PROGRAM_NS);
            assert(!s.pending_write && main_array[0x8000] == 0x12);
            assert(s.busy == !(scenario & 1));
            assert(!!(s.status[0] & 2) == s.busy);
            assert(s.completion == (reset ? status : !poll || (scenario & 1)));
            if (reset) {
                assert(irq_calls == status && irq_level == status);
                assert(!s.autopoll);
                if (status) {
                    assert(s.fifo_count == 1 && s.fifo[0] == 3);
                }
            }
            now = PROGRAM_NS + 2;
            nor_update_ready(&s);
            assert(!s.busy);
            assert(!(s.status[0] & 2));
            assert(s.completion == (!reset || status));
            unsigned calls = irq_calls;
            nor_ready(&s);
            nor_update_ready(&s);
            assert(irq_calls == calls);
        }
    }
    {
        EvoFTSPI020 s = { .blk = (BlockBackend *)&scenario,
            .running = true, .mask = 2, .initial[1] = 2, .status[0] = 2 };
        uint8_t data[512] = { 0x12 };

        scenario = 8;
        chip = &s;
        memset(main_array, 0xff, sizeof(main_array));
        now = 0;
        irq_calls = 0;
        nor_accept(&s, 0x8000, sizeof(data), data, NULL, PROGRAM_NS);
        assert(!s.pending_write && !s.busy && s.status[0] == 0);
        assert(main_array[0x8000] == 0x12 && s.completion);
        assert(irq_calls == 2 && irq_level == 1);
    }
    puts("NOR actual-source FUA/reset/timer reentry matrix: PASS");
    return 0;
}

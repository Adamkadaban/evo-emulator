/*
 * Explicit FTSPI020-compatible PIO controller and Winbond-compatible NOR.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "evo-ftspi020.h"
#include "crypto/hash.h"
#include "hw/core/loader.h"
#include "hw/core/qdev-properties.h"
#include "hw/core/qdev-properties-system.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "qobject/qnum.h"
#include "system/block-backend.h"

#define SPI_BASE 0x50001000
#define NOR_SIZE (16 * 1024 * 1024)
#define PAGE_SIZE 256
#define FIFO_SIZE 252
#define PROGRAM_NS 100000
#define ERASE_NS 1000000
#define STATE_TRAILER_SIZE 4096
#define STATE_SIZE (NOR_SIZE + STATE_TRAILER_SIZE)
#define STATE_SECURITY 512
#define STATE_STATUS (STATE_SECURITY + 3 * PAGE_SIZE)
#define STATE_MUTABLE_SIZE 1024
#define STATE_END "EVONOR-END-00001"
#define TYPE_EVO_FTSPI020 "evo-ftspi020"

OBJECT_DECLARE_SIMPLE_TYPE(EvoFTSPI020, EVO_FTSPI020)

static const uint8_t nv_mask[3] = { 0x7c, 0x7a, 0x60 };

typedef struct EvoSPIDescriptor {
    uint32_t address;
    uint32_t format;
    uint32_t count;
    uint32_t command;
} EvoSPIDescriptor;

struct EvoFTSPI020 {
    DeviceState parent_obj;
    MemoryRegion mmio;
    MemoryRegion *flash;
    BlockBackend *blk;
    qemu_irq irq;
    EvoSPIUnsupported unsupported;
    void *opaque;
    MemTxAttrs access_attrs;
    uint32_t initial[6];
    uint32_t config;
    uint32_t mask;
    uint32_t completion;
    uint32_t xip;
    uint32_t cache;
    uint32_t feature;
    EvoSPIDescriptor staged;
    EvoSPIDescriptor active;
    unsigned chunk;
    uint8_t fifo[FIFO_SIZE];
    unsigned fifo_count;
    unsigned fifo_pos;
    uint32_t transferred;
    bool running;
    bool tx;
    bool discard_tx;
    bool autopoll;
    bool nor_known;
    const char *part;
    uint8_t jedec_type;
    uint8_t status[3];
    uint8_t response[3];
    uint8_t page[PAGE_SIZE];
    bool page_written[PAGE_SIZE];
    uint8_t security[3 * PAGE_SIZE];
    bool security_known;
    unsigned security_offset;
    uint8_t sfdp[256];
    bool sfdp_known;
    bool busy;
    uint8_t busy_opcode;
    bool pending_write;
    bool quiescing;
    int64_t busy_deadline;
    uint64_t generation;
    QEMUTimer ready_timer;
};

static MemTxResult spi_fail(EvoFTSPI020 *s, hwaddr offset, unsigned size,
                            bool write, MemTxAttrs attrs, const char *reason)
{
    return s->unsupported(s->opaque, SPI_BASE + offset, size, write, attrs,
                          reason);
}

static void spi_state_fail(EvoFTSPI020 *s, const char *reason)
{
    fprintf(stderr, "EVO_SPI_FAILURE {\"opcode\":%u,"
            "\"wire_address\":%u,\"count\":%u}\n",
            s->active.command >> 24, s->active.address, s->active.count);
    spi_fail(s, 0x0c, 4, true, s->access_attrs, reason);
    g_assert_not_reached();
}

static void spi_irq(EvoFTSPI020 *s)
{
    if (!s->quiescing) {
        qemu_set_irq(s->irq, (s->mask & 2) && s->completion);
    }
}

static void spi_complete(EvoFTSPI020 *s)
{
    s->running = false;
    s->completion = 1;
    spi_irq(s);
}

static void nor_ready(void *opaque)
{
    EvoFTSPI020 *s = opaque;

    if (s->quiescing || !s->busy || s->pending_write ||
        qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) < s->busy_deadline) {
        return;
    }
    s->status[0] &= ~2;
    s->busy = false;
    if (s->autopoll) {
        s->autopoll = false;
        spi_complete(s);
    }
}

static int64_t nor_update_ready(EvoFTSPI020 *s)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    /* An MMIO access can observe the deadline before timer dispatch does. */
    if (s->busy && now >= s->busy_deadline) {
        timer_del(&s->ready_timer);
        nor_ready(s);
    }
    return now;
}

static void nor_start_busy(EvoFTSPI020 *s, int64_t duration)
{
    s->busy = true;
    s->busy_opcode = s->active.command >> 24;
    s->busy_deadline = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + duration;
    timer_mod(&s->ready_timer, s->busy_deadline);
    if (!s->autopoll && !s->pending_write) {
        spi_complete(s);
    }
}

static bool nor_status_supported(const uint8_t *status)
{
    unsigned bp = (status[0] >> 2) & 7;

    /*
     * SRP needs a physical WP input; SEC=1/BP=6 is absent from the part's
     * protection table. WPS, suspend and reserved fields are not implemented.
     */
    return !(status[0] & 0x81) && !(status[1] & 0x84) &&
           !(status[2] & ~0x60) &&
           !((status[0] & 0x40) && bp == 6);
}

static bool nor_protected(EvoFTSPI020 *s, uint32_t start, uint32_t size)
{
    unsigned bp = (s->status[0] >> 2) & 7;
    uint32_t length, low, high;

    if (!bp) {
        length = 0;
    } else if (bp == 7) {
        length = NOR_SIZE;
    } else if (s->status[0] & 0x40) {
        length = 4096u << (MIN(bp, 4) - 1);
    } else {
        length = 262144u << (bp - 1);
    }
    low = s->status[0] & 0x20 ? 0 : NOR_SIZE - length;
    high = low + length;
    if (s->status[1] & 0x40) {
        return start < low || start + size > high;
    }
    return start < high && start + size > low;
}

static void nor_ignore_write(EvoFTSPI020 *s, const char *reason, int64_t now)
{
    assert(s->tx);
    s->discard_tx = true;
    s->running = true;
    fprintf(stderr, "EVO_NOR_IGNORED_COMMAND {\"opcode\":%u,"
            "\"count\":%u,\"now_ns\":%" PRId64 ","
            "\"deadline_ns\":%" PRId64 ",\"prior_opcode\":%u,"
            "\"busy\":%s,\"wel\":%s,\"reason\":\"%s\"}\n",
            s->active.command >> 24, s->active.count, now, s->busy_deadline,
            s->busy_opcode, s->busy ? "true" : "false",
            s->status[0] & 2 ? "true" : "false", reason);
    if (!s->active.count && (!s->autopoll || !s->busy)) {
        spi_complete(s);
    }
}

static void nor_array_range(EvoFTSPI020 *s, uint32_t start, uint32_t count)
{
    if (!count || start >= NOR_SIZE || count > NOR_SIZE - start) {
        spi_state_fail(s, "nor-array-bounds");
    }
}

static void nor_security_range(EvoFTSPI020 *s, bool erase)
{
    uint32_t address = s->active.address;
    unsigned bank = address >> 12;
    unsigned offset = address & 0xff;

    if (!s->security_known) {
        spi_state_fail(s, "nor-security-input-missing");
    }
    if (bank < 1 || bank > 3 || (address & 0xf00) ||
        (erase ? offset != 0 : !s->active.count ||
         s->active.count > PAGE_SIZE - offset)) {
        spi_state_fail(s, "nor-security-bounds");
    }
    s->security_offset = (bank - 1) * PAGE_SIZE + offset;
    if (s->tx && (s->status[1] & (1u << (bank + 2)))) {
        spi_state_fail(s, "nor-security-OTP-locked");
    }
}

static void nor_flush(EvoFTSPI020 *s, uint32_t start, uint32_t count)
{
    assert(count && start < NOR_SIZE && count <= NOR_SIZE - start);
    /* One ROMD backing: invalidate translations through BOTH MPC aliases. */
    memory_region_flush_rom_device(s->flash, start, count);
}

static void nor_metadata(EvoFTSPI020 *s, uint8_t *data)
{
    memset(data, 0, STATE_MUTABLE_SIZE);
    memcpy(data, s->security, sizeof(s->security));
    for (unsigned i = 0; i < 3; i++) {
        data[STATE_STATUS - STATE_SECURITY + i] = s->status[i] & nv_mask[i];
    }
}

static void nor_apply(EvoFTSPI020 *s, uint32_t offset, uint32_t count,
                      const uint8_t *data, const uint8_t *status)
{
    if (offset < NOR_SIZE) {
        memcpy(memory_region_get_ram_ptr(s->flash) + offset, data, count);
        nor_flush(s, offset, count);
    } else {
        assert(offset == NOR_SIZE + STATE_SECURITY &&
               count == STATE_MUTABLE_SIZE);
        memcpy(s->security, data, sizeof(s->security));
    }
    if (status) {
        memcpy(s->status, status, sizeof(s->status));
    }
}

static void nor_accept(EvoFTSPI020 *s, uint32_t offset, uint32_t count,
                       const uint8_t *data, const uint8_t *status,
                       int64_t duration)
{
    uint64_t generation = s->generation;
    bool autopoll = s->autopoll;
    int ret;

    assert(!s->pending_write);
    assert(s->status[0] & 2);
    if (!s->blk) {
        nor_apply(s, offset, count, data, status);
        nor_start_busy(s, duration);
        return;
    }
    if (blk_get_flags(s->blk) & BDRV_O_NO_FLUSH) {
        error_report("NOR state requires flushes; "
                     "cache.no-flush is unsupported");
        exit(1);
    }

    /*
     * blk_pwrite pumps aio_poll: reset, timers and MMIO can reenter here.
     * Callers supply private buffers, never live latches or ROMD storage.
     */
    object_ref(OBJECT(s));
    s->pending_write = true;
    nor_start_busy(s, duration);
    ret = blk_pwrite(s->blk, offset, count, data, BDRV_REQ_FUA);
    if (ret < 0) {
        error_report("EVO_NOR_IO_ERROR offset=%u length=%u: %s; "
                     "no SPI acknowledgment; backing may be partially written",
                     offset, count, strerror(-ret));
        exit(1);
    }
    if (!s->quiescing) {
        nor_apply(s, offset, count, data, status);
    }
    s->pending_write = false;
    if (!s->quiescing) {
        nor_update_ready(s);
        if (s->generation == generation && !autopoll) {
            spi_complete(s);
        }
    }
    object_unref(OBJECT(s));
}

static void nor_finish_tx(EvoFTSPI020 *s)
{
    uint8_t opcode = s->active.command >> 24;
    uint32_t base = s->active.address & ~511u;
    uint8_t data[STATE_MUTABLE_SIZE];

    if (opcode == 1 || opcode == 0x31 || opcode == 0x11) {
        unsigned index = opcode == 1 ? 0 : opcode == 0x31 ? 1 : 2;
        uint8_t next[3];

        memcpy(next, s->status, sizeof(next));
        next[index] = s->page[0];
        if (index == 0) {
            /* WIP and WEL are read-only in Write Status Register-1. */
            next[0] = (next[0] & ~3) | (s->status[0] & 2);
        }
        if (!nor_status_supported(next)) {
            spi_state_fail(s, "nor-unsupported-status-write");
        }
        if ((next[1] & s->status[1] & 0x38) != (s->status[1] & 0x38)) {
            spi_state_fail(s, "nor-security-OTP-lock-clear");
        }
        nor_metadata(s, data);
        for (unsigned i = 0; i < 3; i++) {
            data[STATE_STATUS - STATE_SECURITY + i] = next[i] & nv_mask[i];
        }
        nor_accept(s, NOR_SIZE + STATE_SECURITY, sizeof(data), data, next,
                   PROGRAM_NS);
    } else {
        uint32_t page = s->active.address & 256;

        if (opcode == 0x42) {
            nor_metadata(s, data);
            page = s->security_offset & ~255u;
        } else {
            memcpy(data, memory_region_get_ram_ptr(s->flash) + base, 512);
        }
        for (unsigned i = 0; i < PAGE_SIZE; i++) {
            if (s->page_written[i]) {
                data[page + i] &= s->page[i];
            }
        }
        nor_accept(s, opcode == 0x42 ? NOR_SIZE + STATE_SECURITY : base,
                   opcode == 0x42 ? sizeof(data) : 512, data, NULL, PROGRAM_NS);
    }
}

static void spi_rx_fill(EvoFTSPI020 *s)
{
    uint8_t opcode = s->active.command >> 24;
    unsigned count = MIN(s->chunk, s->active.count - s->transferred);
    const uint8_t *source;

    assert(!s->fifo_count && count);
    switch (opcode) {
    case 3:
    case 0x0b:
    case 0x6b:
        source = memory_region_get_ram_ptr(s->flash);
        source += s->active.address + s->transferred;
        break;
    case 0x48:
        source = s->security + s->security_offset + s->transferred;
        break;
    case 0x5a:
        source = s->sfdp + s->active.address + s->transferred;
        break;
    default:
        source = s->response + s->transferred;
        break;
    }
    memcpy(s->fifo, source, count);
    s->fifo_pos = 0;
    s->fifo_count = count;
    s->transferred += count;
    if (s->transferred == s->active.count) {
        spi_complete(s);
    }
}

static void spi_tx_drain(EvoFTSPI020 *s)
{
    uint8_t opcode = s->active.command >> 24;
    bool status = opcode == 1 || opcode == 0x31 || opcode == 0x11;

    if (s->discard_tx) {
        s->transferred += s->fifo_count;
        s->fifo_count = 0;
        if (s->transferred == s->active.count) {
            spi_complete(s);
        }
        return;
    }
    for (unsigned i = 0; i < s->fifo_count; i++) {
        unsigned index = status ? 0 :
            (s->active.address + s->transferred + i) & 255;

        /* Page wrap overwrites the latch, not the already-programmed array. */
        s->page[index] = s->fifo[i];
        s->page_written[index] = true;
    }
    s->transferred += s->fifo_count;
    s->fifo_count = 0;
    if (s->transferred == s->active.count) {
        nor_finish_tx(s);
    }
}

static void spi_submit(EvoFTSPI020 *s)
{
    uint8_t opcode = s->staged.command >> 24;
    uint32_t format = 0x01000000;
    uint32_t flags = 0;
    uint32_t erase_size = 0;
    bool variable = false;
    unsigned count = 0;
    int64_t now = nor_update_ready(s);

    if (s->running || s->fifo_count || s->completion) {
        spi_state_fail(s, "ftspi020-command-overrun");
    }
    s->active = s->staged;
    s->transferred = 0;
    s->fifo_pos = 0;
    s->tx = false;
    s->discard_tx = false;
    s->autopoll = false;
    if (!s->nor_known) {
        spi_state_fail(s, "nor-identity-status-unknown");
    }
    switch (opcode) {
    case 0x9f:
        count = 3;
        s->response[0] = 0xef;
        s->response[1] = s->jedec_type;
        s->response[2] = 0x18;
        break;
    case 5:
    case 0x35:
    case 0x15:
        count = 1;
        s->response[0] = opcode == 5 ? s->status[0] | s->busy :
            s->status[opcode == 0x35 ? 1 : 2];
        break;
    case 3:
    case 0x0b:
    case 0x6b:
    case 0x48:
    case 0x5a:
        variable = true;
        format |= 3;
        if (opcode != 3) {
            format |= 8 << 16;
        }
        if (opcode == 0x6b) {
            flags = 0x40;
        }
        break;
    case 6:
    case 4:
    case 0xff:
        flags = 2;
        break;
    case 1:
    case 0x31:
    case 0x11:
        flags = 2;
        count = 1;
        break;
    case 2:
    case 0x32:
    case 0x42:
        variable = true;
        flags = opcode == 0x32 ? 0x42 : 2;
        format |= 3;
        break;
    case 0x20:
    case 0x52:
    case 0xd8:
    case 0x44:
        format |= 3;
        /* Reference-policy auto-poll is optional only on erase commands. */
        flags = s->active.command & 4 ? 6 : 2;
        erase_size = opcode == 0x20 ? 4096 : opcode == 0x52 ? 32768 :
                     opcode == 0xd8 ? 65536 : PAGE_SIZE;
        break;
    case 0xc7:
    case 0x60:
        flags = s->active.command & 4 ? 6 : 2;
        erase_size = NOR_SIZE;
        break;
    default:
        spi_state_fail(s, "nor-unsupported-opcode");
    }
    if (s->active.format != format ||
        s->active.command != ((uint32_t)opcode << 24 | flags) ||
        (variable ? !s->active.count || s->active.count > NOR_SIZE :
                    s->active.count != count) ||
        (!(format & 3) && s->active.address)) {
        spi_state_fail(s, "ftspi020-unsupported-descriptor");
    }
    s->tx = flags & 2;
    s->autopoll = flags & 4;
    if (s->busy && opcode != 5 && opcode != 0x35 && opcode != 0x15) {
        if (!s->tx) {
            spi_state_fail(s, "nor-ignored-read-response-unsupported");
        }
        nor_ignore_write(s, "busy", now);
        return;
    }
    if ((erase_size || (s->tx && s->active.count)) && !(s->status[0] & 2)) {
        nor_ignore_write(s, "write-disabled", now);
        return;
    }
    if ((opcode == 1 || opcode == 0x31 || opcode == 0x11) &&
        (s->status[1] & 1)) {
        spi_state_fail(s, "nor-status-SRL-locked");
    }
    if ((opcode == 0x6b || opcode == 0x32) && !(s->status[1] & 2)) {
        spi_state_fail(s, "nor-quad-requires-QE");
    }
    if (opcode == 0x48 || opcode == 0x42 || opcode == 0x44) {
        nor_security_range(s, opcode == 0x44);
    } else if (opcode == 0x5a) {
        if (!s->sfdp_known) {
            spi_state_fail(s, "nor-sfdp-input-missing");
        }
        if (s->active.address >= sizeof(s->sfdp) ||
            s->active.count > sizeof(s->sfdp) - s->active.address) {
            spi_state_fail(s, "nor-sfdp-capture-bounds");
        }
    } else if (variable) {
        if (s->tx) {
            nor_array_range(s, s->active.address, 1);
            if (nor_protected(s, s->active.address & ~255u, PAGE_SIZE)) {
                spi_state_fail(s, "nor-array-protected");
            }
        } else {
            nor_array_range(s, s->active.address, s->active.count);
        }
    }
    s->running = true;
    if (erase_size) {
        uint32_t address = s->active.address;
        uint32_t write_count = erase_size;
        g_autofree uint8_t *data = NULL;

        if (opcode == 0x44) {
            data = g_malloc(STATE_MUTABLE_SIZE);
            nor_metadata(s, data);
            memset(data + s->security_offset, 0xff, PAGE_SIZE);
            address = NOR_SIZE + STATE_SECURITY;
            write_count = STATE_MUTABLE_SIZE;
        } else {
            nor_array_range(s, address, 1);
            /* The part ignores address bits below the selected erase size. */
            address &= ~(erase_size - 1);
            nor_array_range(s, address, erase_size);
            if (nor_protected(s, address, erase_size)) {
                spi_state_fail(s, "nor-array-protected");
            }
            data = g_malloc(erase_size);
            memset(data, 0xff, erase_size);
        }
        nor_accept(s, address, write_count, data, NULL,
                   erase_size == NOR_SIZE ? 10 * ERASE_NS :
                   erase_size == 65536 ? 4 * ERASE_NS :
                   erase_size == 32768 ? 2 * ERASE_NS : ERASE_NS);
    } else if (!s->active.count) {
        if (opcode == 6) {
            s->status[0] |= 2;
        } else if (opcode == 4) {
            s->status[0] &= ~2;
        }
        /* Single-lane FF in the declared SPI state is an inert exit request. */
        spi_complete(s);
    } else if (s->tx) {
        memset(s->page_written, 0, sizeof(s->page_written));
    } else {
        spi_rx_fill(s);
    }
}

static MemTxResult spi_read(void *opaque, hwaddr offset, uint64_t *value,
                            unsigned size, MemTxAttrs attrs)
{
    EvoFTSPI020 *s = opaque;

    if (s->quiescing) {
        return MEMTX_ERROR;
    }
    if (!attrs.unspecified && (!attrs.secure || attrs.user)) {
        return spi_fail(s, offset, size, false, attrs,
                        "ftspi020-nonsecure-or-unprivileged");
    }
    nor_update_ready(s);
    if (offset == 0x100 && (size == 1 || size == 4)) {
        if (s->tx || s->fifo_count < size) {
            return spi_fail(s, offset, size, false, attrs,
                            "ftspi020-RX-underflow");
        }
        *value = 0;
        for (unsigned i = 0; i < size; i++) {
            *value |= (uint64_t)s->fifo[s->fifo_pos++] << (8 * i);
        }
        s->fifo_count -= size;
        if (!s->fifo_count && s->running) {
            spi_rx_fill(s);
        }
        return MEMTX_OK;
    }
    if (size != 4 || (offset & 3)) {
        return spi_fail(s, offset, size, false, attrs, "ftspi020-access-width");
    }
    switch (offset) {
    case 0x00:
        *value = s->staged.address;
        break;
    case 0x04:
        *value = s->staged.format;
        break;
    case 0x08:
        *value = s->staged.count;
        break;
    case 0x0c:
        *value = s->staged.command;
        break;
    case 0x10:
        *value = s->config;
        break;
    case 0x18:
        *value = s->tx ?
            s->running && !s->autopoll &&
            (!s->pending_write || s->discard_tx) &&
            s->chunk - s->fifo_count >=
                MIN(s->chunk, s->active.count - s->transferred -
                    s->fifo_count) :
            s->fifo_count ? 2 : 0;
        break;
    case 0x20:
        *value = s->mask;
        break;
    case 0x24:
        *value = s->completion;
        break;
    case 0x30:
        *value = s->xip;
        break;
    case 0x34:
        *value = s->cache;
        break;
    case 0x54:
        *value = s->feature;
        break;
    default:
        return spi_fail(s, offset, size, false, attrs,
                        "ftspi020-unknown-register");
    }
    return MEMTX_OK;
}

static MemTxResult spi_write(void *opaque, hwaddr offset, uint64_t value,
                             unsigned size, MemTxAttrs attrs)
{
    EvoFTSPI020 *s = opaque;

    if (s->quiescing) {
        return MEMTX_ERROR;
    }
    s->access_attrs = attrs;
    if (!attrs.unspecified && (!attrs.secure || attrs.user)) {
        return spi_fail(s, offset, size, true, attrs,
                        "ftspi020-nonsecure-or-unprivileged");
    }
    nor_update_ready(s);
    if (offset == 0x100 && (size == 1 || size == 4)) {
        if ((s->pending_write && !s->discard_tx) ||
            !s->running || !s->tx || s->autopoll ||
            size > s->active.count - s->transferred - s->fifo_count ||
            size > s->chunk - s->fifo_count) {
            return spi_fail(s, offset, size, true, attrs,
                            "ftspi020-TX-overrun");
        }
        for (unsigned i = 0; i < size; i++) {
            s->fifo[s->fifo_count++] = value >> (8 * i);
        }
        if (s->fifo_count == s->chunk ||
            s->transferred + s->fifo_count == s->active.count) {
            spi_tx_drain(s);
        }
        return MEMTX_OK;
    }
    if (size != 4 || (offset & 3)) {
        return spi_fail(s, offset, size, true, attrs, "ftspi020-access-width");
    }
    switch (offset) {
    case 0x00:
        s->staged.address = value;
        break;
    case 0x04:
        s->staged.format = value;
        break;
    case 0x08:
        s->staged.count = value;
        break;
    case 0x0c:
        s->staged.command = value;
        spi_submit(s);
        break;
    case 0x10:
        if ((value ^ s->config) & ~0x13u) {
            return spi_fail(s, offset, size, true, attrs,
                            "ftspi020-unsupported-control");
        }
        s->config = value;
        break;
    case 0x20:
        if ((value ^ s->mask) & ~0x1102u) {
            return spi_fail(s, offset, size, true, attrs,
                            "ftspi020-unsupported-IRQ-control");
        }
        s->mask = value;
        spi_irq(s);
        break;
    case 0x24:
        if (value & ~1u) {
            return spi_fail(s, offset, size, true, attrs,
                            "ftspi020-unsupported-ACK");
        }
        s->completion &= ~value;
        spi_irq(s);
        break;
    case 0x30:
        if (value != ((s->xip & 0xeff00000u) | 0x100eb404u)) {
            return spi_fail(s, offset, size, true, attrs,
                            "ftspi020-unsupported-XIP-options");
        }
        s->xip = value;
        break;
    case 0x34:
        if ((value ^ s->cache) & ~0x400u) {
            return spi_fail(s, offset, size, true, attrs,
                            "ftspi020-unsupported-cache-options");
        }
        if (value & 0x400) {
            nor_flush(s, 0, NOR_SIZE);
        }
        break;
    default:
        return spi_fail(s, offset, size, true, attrs,
                        "ftspi020-unknown-register");
    }
    return MEMTX_OK;
}

static const MemoryRegionOps spi_ops = {
    .read_with_attrs = spi_read,
    .write_with_attrs = spi_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static uint32_t profile_word(QDict *dict, const char *key)
{
    QNum *number = qobject_to(QNum, qdict_get(dict, key));
    uint64_t value;

    if (!number || !qnum_get_try_uint(number, &value) || value > UINT32_MAX) {
        error_report("FTSPI020 profile requires unsigned integer %s", key);
        exit(1);
    }
    return value;
}

static void nor_load_sfdp(EvoFTSPI020 *s, const char *path)
{
    g_autofree char *contents = NULL;
    gsize length;
    unsigned headers;

    if (!g_file_test(path, G_FILE_TEST_IS_REGULAR) ||
        get_image_size(path, &error_fatal) != sizeof(s->sfdp) ||
        !g_file_get_contents(path, &contents, &length, NULL) ||
        length != sizeof(s->sfdp) || memcmp(contents, "SFDP", 4)) {
        error_report("NOR sfdp-file must be an explicit 256-byte SFDP capture");
        exit(1);
    }
    memcpy(s->sfdp, contents, sizeof(s->sfdp));
    headers = s->sfdp[6] + 1;
    if (headers > (sizeof(s->sfdp) - 8) / 8) {
        error_report("NOR SFDP parameter headers exceed captured bytes");
        exit(1);
    }
    for (unsigned i = 0; i < headers; i++) {
        const uint8_t *header = s->sfdp + 8 + 8 * i;
        unsigned offset = header[4] | header[5] << 8 | header[6] << 16;
        unsigned bytes = header[3] * 4;

        if (!bytes || offset >= sizeof(s->sfdp) ||
            bytes > sizeof(s->sfdp) - offset) {
            error_report("NOR SFDP parameter table exceeds captured bytes");
            exit(1);
        }
    }
    s->sfdp_known = true;
}

static void spi_load_profile(EvoFTSPI020 *s, const char *path)
{
    static const char * const keys[] = {
        "0x50001010", "0x50001020", "0x50001024",
        "0x50001030", "0x50001034", "0x50001054",
    };
    g_autofree char *text = NULL;
    gsize length;
    QObject *object;
    QDict *root, *registers, *nor;
    const char *kind, *part, *security, *sfdp;

    if (!g_file_test(path, G_FILE_TEST_IS_REGULAR) ||
        get_image_size(path, &error_fatal) > 8192 ||
        !g_file_get_contents(path, &text, &length, NULL) ||
        length > 8192 || strlen(text) != length) {
        error_report("FTSPI020 profile must be regular JSON <=8192 bytes");
        exit(1);
    }
    object = qobject_from_json(text, &error_fatal);
    root = qobject_to(QDict, object);
    kind = root ? qdict_get_try_str(root, "kind") : NULL;
    registers = root ? qobject_to(QDict, qdict_get(root, "registers")) : NULL;
    nor = root ? qobject_to(QDict, qdict_get(root, "nor")) : NULL;
    if (!root || !kind || strcmp(kind, "synthetic-hypothesis") ||
        !registers || qdict_size(registers) != ARRAY_SIZE(keys) ||
        qdict_size(root) != (nor ? 3 : 2)) {
        error_report("FTSPI020 requires synthetic-hypothesis, six registers "
                     "and optional explicit nor object");
        exit(1);
    }
    for (unsigned i = 0; i < ARRAY_SIZE(keys); i++) {
        s->initial[i] = profile_word(registers, keys[i]);
    }
    s->chunk = (s->initial[5] >> 8) & 255;
    if (s->chunk < 4 || s->chunk > FIFO_SIZE || (s->chunk & 3) ||
        (s->initial[0] & ~0x93u) || (s->initial[1] & ~0x1102u) ||
        (s->initial[2] & ~1u) || (s->initial[4] & ~8u) ||
        (s->initial[3] & ~0xeff00000u)) {
        error_report("FTSPI020 unsupported initial bits or FIFO chunk "
                     "(must be 4..252, multiple of four)");
        exit(1);
    }
    if (nor) {
        part = qdict_get_try_str(nor, "part");
        security = qdict_get_try_str(nor, "security-file");
        sfdp = qdict_get_try_str(nor, "sfdp-file");
        if (!part ||
            (strcmp(part, "virtual-w25q128jv-dtr") &&
             strcmp(part, "winbond-ef4018")) ||
            qdict_size(nor) != 4 + !!security + !!sfdp) {
            error_report("NOR requires virtual-w25q128jv-dtr or "
                         "winbond-ef4018, explicit sr1/sr2/sr3 "
                         "and optional security-file/sfdp-file");
            exit(1);
        }
        if (!strcmp(part, "winbond-ef4018")) {
            s->part = "winbond-ef4018";
            s->jedec_type = 0x40;
        } else {
            s->part = "virtual-w25q128jv-dtr";
            s->jedec_type = 0x70;
        }
        for (unsigned i = 0; i < 3; i++) {
            char key[4];
            uint32_t value;

            snprintf(key, sizeof(key), "sr%u", i + 1);
            value = profile_word(nor, key);
            if (value > 255) {
                error_report("NOR status must be a byte");
                exit(1);
            }
            s->status[i] = value;
        }
        if (!nor_status_supported(s->status)) {
            error_report("NOR initial status contains unsupported protection, "
                         "pin, busy, reserved or suspend state");
            exit(1);
        }
        s->nor_known = true;
        if (security) {
            g_autofree char *contents = NULL;

            if (!g_file_test(security, G_FILE_TEST_IS_REGULAR) ||
                get_image_size(security, &error_fatal) != sizeof(s->security) ||
                !g_file_get_contents(security, &contents, &length, NULL) ||
                length != sizeof(s->security)) {
                error_report("NOR security-file must contain exactly "
                             "three explicit 256-byte banks");
                exit(1);
            }
            memcpy(s->security, contents, sizeof(s->security));
            s->security_known = true;
        }
        if (sfdp) {
            nor_load_sfdp(s, sfdp);
        }
    }
    qobject_unref(object);
}

static void nor_hash(const void *data, size_t length, uint8_t *result)
{
    size_t size = 32;

    qcrypto_hash_bytes(QCRYPTO_HASH_ALGO_SHA256, data, length, &result, &size,
                       &error_fatal);
}

static void nor_load_state(EvoFTSPI020 *s)
{
    uint8_t header[STATE_SECURITY] = { 0 };
    uint8_t *main = memory_region_get_ram_ptr(s->flash);
    g_autofree uint8_t *image = NULL;
    g_autofree char *seed_main = NULL;
    g_autofree char *seed_security = NULL;
    g_autofree char *effective_main = NULL;
    g_autofree char *effective_security = NULL;
    g_autofree char *state_hash = NULL;

    qcrypto_hash_digest(QCRYPTO_HASH_ALGO_SHA256, main, NOR_SIZE,
                        &seed_main, &error_fatal);
    if (s->security_known) {
        qcrypto_hash_digest(QCRYPTO_HASH_ALGO_SHA256, s->security,
                            sizeof(s->security), &seed_security, &error_fatal);
    }
    if (s->blk) {
        const uint8_t *trailer;
        int ret;

        if (!s->nor_known || !s->security_known) {
            error_report("NOR state requires explicit model/status and "
                         "all three security seed banks");
            exit(1);
        }
        if (!blk_supports_write_perm(s->blk)) {
            error_report("NOR state requires a writable private backend");
            exit(1);
        }
        if (blk_get_flags(s->blk) & BDRV_O_NO_FLUSH) {
            error_report("NOR state requires flushes; "
                         "cache.no-flush is unsupported");
            exit(1);
        }
        if (blk_set_perm(s->blk, BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE,
                         BLK_PERM_CONSISTENT_READ, &error_fatal) < 0) {
            exit(1);
        }
        if (blk_getlength(s->blk) != STATE_SIZE) {
            error_report("NOR state must be exactly %u bytes", STATE_SIZE);
            exit(1);
        }
        image = g_malloc(STATE_SIZE);
        ret = blk_pread(s->blk, 0, STATE_SIZE, image, 0);
        if (ret < 0) {
            error_report("could not read NOR state: %s", strerror(-ret));
            exit(1);
        }
        memcpy(header, "EVONOR1", 8);
        stl_le_p(header + 8, 1);
        stl_le_p(header + 12, STATE_TRAILER_SIZE);
        stl_le_p(header + 16, NOR_SIZE);
        stl_le_p(header + 20, s->jedec_type == 0x70 ? 1 : 2);
        stl_le_p(header + 24, s->sfdp_known);
        nor_hash(main, NOR_SIZE, header + 32);
        nor_hash(s->security, sizeof(s->security), header + 64);
        if (s->sfdp_known) {
            nor_hash(s->sfdp, sizeof(s->sfdp), header + 96);
        }
        for (unsigned i = 0; i < 3; i++) {
            header[128 + i] = s->status[i] & nv_mask[i];
        }
        trailer = image + NOR_SIZE;
        if (memcmp(header, trailer, sizeof(header))) {
            error_report("NOR state header/model/seed binding mismatch");
            exit(1);
        }
        /*
         * Raw block lengths round up to sectors and pad reads past EOF.
         * A nonzero end marker also detects a sub-sector truncated trailer.
         */
        if (memcmp(trailer + STATE_TRAILER_SIZE - 16, STATE_END, 16)) {
            error_report("NOR state end marker missing (truncated backing)");
            exit(1);
        }
        for (unsigned i = STATE_STATUS + 3; i < STATE_TRAILER_SIZE - 16; i++) {
            if (trailer[i]) {
                error_report("NOR state reserved trailer bytes must be zero");
                exit(1);
            }
        }
        for (unsigned i = 0; i < 3; i++) {
            if (trailer[STATE_STATUS + i] & ~nv_mask[i]) {
                error_report("NOR state contains volatile or unsupported bits");
                exit(1);
            }
        }
        if (!nor_status_supported(trailer + STATE_STATUS) ||
            (trailer[STATE_STATUS + 1] & header[129] & 0x38) !=
            (header[129] & 0x38)) {
            error_report("NOR state contains invalid protection/OTP status");
            exit(1);
        }
        memcpy(main, image, NOR_SIZE);
        memcpy(s->security, trailer + STATE_SECURITY, sizeof(s->security));
        /*
         * Persistent starts power-cycle the chip before the BL2 handoff.
         * WIP/WEL and SRP=0/SRL=1's power-supply lock are not replayed.
         */
        memcpy(s->status, trailer + STATE_STATUS, sizeof(s->status));
        qcrypto_hash_digest(QCRYPTO_HASH_ALGO_SHA256, image, STATE_SIZE,
                            &state_hash, &error_fatal);
    }
    qcrypto_hash_digest(QCRYPTO_HASH_ALGO_SHA256, main, NOR_SIZE,
                        &effective_main, &error_fatal);
    if (s->security_known) {
        qcrypto_hash_digest(QCRYPTO_HASH_ALGO_SHA256, s->security,
                            sizeof(s->security), &effective_security,
                            &error_fatal);
    }
    fprintf(stderr, "EVO_NOR_STATE {\"storage\":\"%s\","
            "\"cold_policy\":\"%s\",\"seed_main_sha256\":\"%s\","
            "\"effective_main_sha256\":\"%s\",\"seed_security_sha256\":%s%s%s,"
            "\"effective_security_sha256\":%s%s%s,\"initial_state_sha256\":%s%s%s,"
            "\"initial_status\":[%u,%u,%u]}\n",
            s->blk ? "block-fua" : "volatile-working-copy",
            s->blk ? "power-cycle-before-BL2" : "explicit-profile-handoff",
            seed_main, effective_main,
            seed_security ? "\"" : "", seed_security ?: "null",
            seed_security ? "\"" : "",
            effective_security ? "\"" : "", effective_security ?: "null",
            effective_security ? "\"" : "",
            state_hash ? "\"" : "", state_hash ?: "null",
            state_hash ? "\"" : "",
            s->status[0], s->status[1], s->status[2]);
}

void evo_ftspi020_reset(EvoFTSPI020 *s)
{
    s->generation++;
    s->config = s->initial[0];
    s->mask = s->initial[1];
    s->completion = s->initial[2];
    s->xip = s->initial[3];
    s->cache = s->initial[4];
    s->feature = s->initial[5];
    memset(&s->staged, 0, sizeof(s->staged));
    memset(&s->active, 0, sizeof(s->active));
    s->running = false;
    s->autopoll = false;
    s->tx = false;
    s->discard_tx = false;
    s->fifo_count = 0;
    s->fifo_pos = 0;
    s->transferred = 0;
    s->access_attrs = MEMTXATTRS_UNSPECIFIED;
    /* MCU reset does not power-cycle NOR, undo accepted writes or clear WIP. */
    spi_irq(s);
}

static void spi_quiesce(DeviceState *dev)
{
    EvoFTSPI020 *s = EVO_FTSPI020(dev);

    s->quiescing = true;
    s->generation++;
    qdev_connect_gpio_out(dev, 0, NULL);
    timer_del(&s->ready_timer);
    if (s->mmio.container) {
        memory_region_del_subregion(s->mmio.container, &s->mmio);
    }
    if (s->blk) {
        blk_drain(s->blk);
    }
}

static void spi_finalize(Object *object)
{
    EvoFTSPI020 *s = EVO_FTSPI020(object);

    assert(!s->pending_write);
    timer_deinit(&s->ready_timer);
}

static void spi_init(Object *object)
{
    EvoFTSPI020 *s = EVO_FTSPI020(object);

    qdev_init_gpio_out(DEVICE(s), &s->irq, 1);
    timer_init_ns(&s->ready_timer, QEMU_CLOCK_VIRTUAL, nor_ready, s);
    memory_region_init_io(&s->mmio, object, &spi_ops, s,
                          "evo.ftspi020-candidate", 0x1000);
}

static void spi_realize(DeviceState *dev, Error **errp)
{
    EvoFTSPI020 *s = EVO_FTSPI020(dev);

    if (s->quiescing) {
        error_setg(errp, "NOR realization is startup-only");
        return;
    }
    nor_load_state(s);
    evo_ftspi020_reset(s);
}

static PropertyInfo nor_drive_info;
static const Property spi_properties[] = {
    DEFINE_PROP("drive", EvoFTSPI020, blk, nor_drive_info, BlockBackend *),
};

static void spi_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    /* A live node swap would replace the seed-bound chip behind its ROMD. */
    nor_drive_info = qdev_prop_drive;
    nor_drive_info.realized_set_allowed = false;
    device_class_set_props(dc, spi_properties);
    dc->realize = spi_realize;
    dc->unrealize = spi_quiesce;
    dc->user_creatable = false;
    dc->hotpluggable = false;
}

static const TypeInfo spi_type = {
    .name = TYPE_EVO_FTSPI020,
    .parent = TYPE_DEVICE,
    .instance_size = sizeof(EvoFTSPI020),
    .instance_init = spi_init,
    .instance_finalize = spi_finalize,
    .class_init = spi_class_init,
};

static void spi_register_types(void)
{
    type_register_static(&spi_type);
}

type_init(spi_register_types)

EvoFTSPI020 *evo_ftspi020_create(Object *owner, MemoryRegion *memory,
                               MemoryRegion *flash, const char *profile,
                               const char *drive, EvoSPIUnsupported unsupported,
                               void *opaque)
{
    EvoFTSPI020 *s = EVO_FTSPI020(qdev_new(TYPE_EVO_FTSPI020));

    assert(memory_region_size(flash) == NOR_SIZE &&
           memory_region_is_romd(flash));
    s->flash = flash;
    s->unsupported = unsupported;
    s->opaque = opaque;
    spi_load_profile(s, profile);
    object_property_add_child(owner, "spi", OBJECT(s));
    if (drive) {
        object_property_set_str(OBJECT(s), "drive", drive, &error_fatal);
    }
    qdev_realize(DEVICE(s), NULL, &error_fatal);
    memory_region_add_subregion(memory, SPI_BASE, &s->mmio);
    fprintf(stderr, "EVO_MODEL {\"device\":\"ftspi020\","
            "\"hardware_verified\":false,\"fifo_chunk\":%u,\"irq\":22,"
            "\"nor\":\"%s\",\"security_input_provided\":%s,"
            "\"sfdp_input_provided\":%s,"
            "\"array_visibility\":\"%s\",\"storage\":\"%s\"}\n",
            s->chunk, s->nor_known ? s->part : "unknown",
            s->security_known ? "true" : "false",
            s->sfdp_known ? "true" : "false",
            s->blk ? "after-FUA-before-ack" : "atomic-at-serial-acceptance",
            s->blk ? "block-fua" : "volatile-working-copy");
    return s;
}

void evo_ftspi020_connect_irq(EvoFTSPI020 *s, qemu_irq irq)
{
    qdev_connect_gpio_out(DEVICE(s), 0, irq);
    spi_irq(s);
}

void evo_ftspi020_destroy(EvoFTSPI020 *s)
{
    qdev_unrealize(DEVICE(s));
    object_unparent(OBJECT(s));
    /* The board's reference outlives child unparenting and RCU MMIO readers. */
    object_unref(OBJECT(s));
}

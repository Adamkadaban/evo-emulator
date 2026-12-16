/*
 * Finite FTSSP010-compatible PIO and explicitly identified virtual panel.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Faraday FTSSP010 extended registers; TI BL2 BE4C/C088 and panel 5A70/593C.
 * The fixed profile clock and external panel are hypotheses, not TI wiring.
 */
#include "qemu/osdep.h"
#include "evo-ftssp010.h"
#include "hw/core/loader.h"
#include "migration/blocker.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "qobject/qnum.h"

#define SSP_BASE 0x40107000
#define SSP_ENABLE 0x183
#define SSP_STROBES 0x4c
#define SSP_CR0_MASK 0x3f0cf
#define SSP_CR1_MASK 0x7fffff
#define SSP_CR2_MASK (SSP_ENABLE | SSP_STROBES | 0xc00)
#define SSP_FIFO_MAX 32

struct EvoFTSSP010 {
    MemoryRegion mmio;
    EvoSSPUnsupported unsupported;
    void *opaque;
    Error *migration_blocker;
    QEMUTimer timer;
    MemTxAttrs attrs;
    uint32_t initial[5];
    uint32_t cr[4];
    uint32_t clock_hz;
    unsigned tx_depth, rx_depth;
    uint16_t tx[SSP_FIFO_MAX], rx[SSP_FIFO_MAX];
    unsigned tx_head, tx_count, rx_head, rx_count;
    uint16_t active;
    bool busy, allow_nonsecure;
    int64_t deadline;
    uint8_t id[3];
    uint8_t command, parameters[256][14], counts[256];
    unsigned parameter_count, id_remaining;
    bool command_valid, awake, display_on;
    qemu_irq panel_mv, panel_enabled;
};

static MemTxResult ssp_fail(EvoFTSSP010 *s, hwaddr offset, unsigned size,
                           bool write, MemTxAttrs attrs, const char *reason)
{
    return s->unsupported(s->opaque, SSP_BASE + offset, size, write,
                          attrs, reason);
}

static void ssp_cancel(EvoFTSSP010 *s)
{
    timer_del(&s->timer);
    s->busy = false;
}

static void ssp_async_fail(EvoFTSSP010 *s, const char *reason)
{
    ssp_cancel(s);
    ssp_fail(s, 0x18, 4, true, s->attrs, reason);
}

static bool panel_update(EvoFTSSP010 *s)
{
    if (s->panel_mv) {
        if (s->parameters[0x36][0] & ~0x28) {
            ssp_async_fail(s, "ssp-panel-presentation-unsupported-madctl");
            return false;
        }
        qemu_set_irq(s->panel_mv, !!(s->parameters[0x36][0] & 0x20));
        qemu_set_irq(s->panel_enabled, s->awake && s->display_on);
    }
    return true;
}

static void panel_reset(EvoFTSSP010 *s)
{
    memset(s->parameters, 0, sizeof(s->parameters));
    memset(s->counts, 0, sizeof(s->counts));
    s->command_valid = false;
    s->parameter_count = 0;
    s->id_remaining = 0;
    s->awake = false;
    s->display_on = false;
    panel_update(s);
}

static int panel_parameter_limit(uint8_t command)
{
    switch (command) {
    case 0x01:
    case 0x10:
    case 0x11:
    case 0x20:
    case 0x21:
    case 0x28:
    case 0x29:
    case 0x2c:
    case 0x04:
        return 0;
    case 0x26:
    case 0x36:
    case 0x3a:
    case 0xb7:
    case 0xbb:
    case 0xc0:
    case 0xc3:
    case 0xc4:
    case 0xc6:
    case 0xd2:
    case 0xd6:
    case 0xe8:
        return 1;
    case 0xb0:
    case 0xc2:
    case 0xd0:
        return 2;
    case 0xb1:
    case 0xb8:
    case 0xe9:
        return 3;
    case 0xb2:
        return 5;
    case 0xe0:
    case 0xe1:
        return 14;
    default:
        return -1;
    }
}

static bool panel_complete_command(EvoFTSSP010 *s)
{
    unsigned expected;

    if (!s->command_valid || s->command == 0x04) {
        return true;
    }
    expected = panel_parameter_limit(s->command);
    if (s->parameter_count != expected &&
        !(s->command == 0xc2 && s->parameter_count == 1)) {
        ssp_async_fail(s, "ssp-panel-incomplete-command");
        return false;
    }
    return true;
}

static bool panel_shift(EvoFTSSP010 *s, uint16_t tx, uint16_t *rx)
{
    int limit;

    *rx = 0;
    if (s->id_remaining) {
        if (tx != 0) {
            ssp_async_fail(s, "ssp-panel-id-dummy-frame");
            return false;
        }
        switch (s->id_remaining--) {
        case 3:
            *rx = s->id[0];
            break;
        case 2:
            *rx = (s->id[1] << 1) | (s->id[2] >> 7);
            break;
        case 1:
            *rx = (s->id[2] & 0x7f) << 2;
            break;
        }
        return true;
    }
    if (tx & 0x100) {
        limit = s->command_valid ? panel_parameter_limit(s->command) : 0;
        if (s->parameter_count >= (unsigned)limit) {
            ssp_async_fail(s, "ssp-panel-unexpected-data-or-pixel-upload");
            return false;
        }
        s->parameters[s->command][s->parameter_count++] = tx;
        s->counts[s->command] = s->parameter_count;
        return s->command != 0x36 || panel_update(s);
    }
    if (!panel_complete_command(s)) {
        return false;
    }
    if (panel_parameter_limit(tx) < 0) {
        ssp_async_fail(s, "ssp-panel-unsupported-command-or-read");
        return false;
    }
    if (tx == 0x01) {
        panel_reset(s);
    }
    s->command = tx;
    s->command_valid = true;
    s->parameter_count = 0;
    s->counts[tx] = 0;
    if (tx == 0x04) {
        s->id_remaining = 3;
    } else if (tx == 0x10) {
        s->awake = false;
    } else if (tx == 0x11) {
        s->awake = true;
    } else if (tx == 0x28) {
        s->display_on = false;
    } else if (tx == 0x29) {
        s->display_on = true;
        fprintf(stderr, "EVO_PANEL {\"display_on\":true,\"awake\":%s,"
                "\"madctl\":%u,\"pixel_format\":%u,"
                "\"ramctrl\":[%u,%u],\"rgbctrl\":[%u,%u,%u],"
                "\"lcmctrl\":%u,\"physical_wiring_verified\":false,"
                "\"framebuffer_injected\":false}\n",
                s->awake ? "true" : "false", s->parameters[0x36][0],
                s->parameters[0x3a][0], s->parameters[0xb0][0],
                s->parameters[0xb0][1], s->parameters[0xb1][0],
                s->parameters[0xb1][1], s->parameters[0xb1][2],
                s->parameters[0xc0][0]);
    }
    return panel_update(s);
}

static uint64_t ssp_frame_ns(EvoFTSSP010 *s)
{
    uint64_t cycles = 9 * 2 * ((s->cr[1] & 0xffff) + 1);

    return (cycles * 1000000000 + s->clock_hz - 1) / s->clock_hz;
}

static void ssp_start(EvoFTSSP010 *s, int64_t now)
{
    if (s->busy || !s->tx_count ||
        (s->cr[2] & 0x103) != 0x103) {
        return;
    }
    if (s->cr[0] != 0x3100f || s->cr[1] >> 16 != 8 || s->cr[3]) {
        ssp_async_fail(s, "ssp-unsupported-frame-format");
        return;
    }
    s->active = s->tx[s->tx_head];
    s->tx_head = (s->tx_head + 1) % s->tx_depth;
    s->tx_count--;
    s->busy = true;
    s->deadline = now + ssp_frame_ns(s);
    timer_mod(&s->timer, s->deadline);
}

static void ssp_complete(void *opaque)
{
    EvoFTSSP010 *s = opaque;
    uint16_t rx;
    int64_t completed = s->deadline;

    if ((s->cr[2] & 0x80) && s->rx_count == s->rx_depth) {
        ssp_async_fail(s, "ssp-rx-overflow");
        return;
    }
    if (!panel_shift(s, s->active, &rx)) {
        return;
    }
    if (s->cr[2] & 0x80) {
        s->rx[(s->rx_head + s->rx_count) % s->rx_depth] = rx;
        s->rx_count++;
    }
    s->busy = false;
    ssp_start(s, completed);
}

static bool ssp_access(EvoFTSSP010 *s, hwaddr offset, unsigned size,
                       bool write, MemTxAttrs attrs)
{
    const char *reason = NULL;

    if (size != 4 || (offset & 3)) {
        reason = "ssp-access-width-or-alignment";
    } else if (!attrs.unspecified &&
               (attrs.user || (!attrs.secure && !s->allow_nonsecure))) {
        reason = "ssp-security-policy";
    }
    if (reason) {
        ssp_fail(s, offset, size, write, attrs, reason);
        return false;
    }
    return true;
}

static MemTxResult ssp_read(void *opaque, hwaddr offset, uint64_t *value,
                            unsigned size, MemTxAttrs attrs)
{
    EvoFTSSP010 *s = opaque;

    if (!ssp_access(s, offset, size, false, attrs)) {
        return MEMTX_ERROR;
    }
    switch (offset) {
    case 0:
    case 4:
    case 8:
        *value = s->cr[offset / 4];
        break;
    case 0x1c:
        *value = s->cr[3];
        break;
    case 0xc:
        *value = (s->rx_count == s->rx_depth) |
                 ((s->tx_count < s->tx_depth) << 1) | (s->busy << 2) |
                 (s->rx_count << 4) | (s->tx_count << 12);
        break;
    case 0x18:
        if (!s->rx_count) {
            return ssp_fail(s, offset, size, false, attrs, "ssp-rx-underflow");
        }
        *value = s->rx[s->rx_head];
        s->rx_head = (s->rx_head + 1) % s->rx_depth;
        s->rx_count--;
        break;
    case 0x64:
        *value = s->initial[4];
        break;
    default:
        return ssp_fail(s, offset, size, false, attrs, "ssp-unknown-register");
    }
    return MEMTX_OK;
}

static MemTxResult ssp_write(void *opaque, hwaddr offset, uint64_t value,
                             unsigned size, MemTxAttrs attrs)
{
    EvoFTSSP010 *s = opaque;

    if (!ssp_access(s, offset, size, true, attrs)) {
        return MEMTX_ERROR;
    }
    if (offset == 0 || offset == 4 || offset == 0x1c) {
        uint32_t mask = offset == 0 ? SSP_CR0_MASK :
                        offset == 4 ? SSP_CR1_MASK : 0x3ff;
        unsigned index = offset == 0x1c ? 3 : offset / 4;

        if (s->busy || s->tx_count || (value & ~mask)) {
            return ssp_fail(s, offset, size, true, attrs,
                            "ssp-busy-reconfiguration-or-unsupported-bits");
        }
        s->cr[index] = value;
    } else if (offset == 8) {
        if (value & ~SSP_CR2_MASK || (value & 0xc00)) {
            return ssp_fail(s, offset, size, true, attrs,
                            "ssp-unsupported-control");
        }
        if (value & 0x40) {
            ssp_cancel(s);
            s->tx_head = s->tx_count = s->rx_head = s->rx_count = 0;
        } else if (s->busy && ((value ^ s->cr[2]) & SSP_ENABLE)) {
            return ssp_fail(s, offset, size, true, attrs,
                            "ssp-busy-enable-change-requires-reset");
        }
        if (value & 8) {
            s->tx_head = s->tx_count = 0;
        }
        if (value & 4) {
            s->rx_head = s->rx_count = 0;
        }
        s->cr[2] = value & ~SSP_STROBES;
        s->attrs = attrs;
        ssp_start(s, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    } else if (offset == 0x18) {
        if (value > 0x1ff || s->tx_count == s->tx_depth) {
            return ssp_fail(s, offset, size, true, attrs,
                            "ssp-tx-overflow-or-frame-width");
        }
        s->tx[(s->tx_head + s->tx_count) % s->tx_depth] = value;
        s->tx_count++;
        s->attrs = attrs;
        ssp_start(s, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    } else {
        return ssp_fail(s, offset, size, true, attrs,
                        "ssp-readonly-or-unknown");
    }
    return MEMTX_OK;
}

static const MemoryRegionOps ssp_ops = {
    .read_with_attrs = ssp_read,
    .write_with_attrs = ssp_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static uint32_t ssp_profile_word(QDict *dict, const char *key)
{
    QNum *number = qobject_to(QNum, qdict_get(dict, key));
    uint64_t value;

    if (!number || !qnum_get_try_uint(number, &value) || value > UINT32_MAX) {
        error_report("FTSSP010 profile requires unsigned integer %s", key);
        exit(1);
    }
    return value;
}

static void ssp_load_profile(EvoFTSSP010 *s, const char *path)
{
    static const char * const keys[] = {
        "0x40107000", "0x40107004", "0x40107008",
        "0x4010701c", "0x40107064",
    };
    g_autofree char *text = NULL;
    gsize length;
    QObject *object;
    QDict *root, *registers, *panel;
    const char *kind, *access;

    if (!g_file_test(path, G_FILE_TEST_IS_REGULAR) ||
        get_image_size(path, &error_fatal) > 8192 ||
        !g_file_get_contents(path, &text, &length, NULL) ||
        length > 8192 || strlen(text) != length) {
        error_report("FTSSP010 profile must be regular JSON <=8192 bytes");
        exit(1);
    }
    object = qobject_from_json(text, &error_fatal);
    root = qobject_to(QDict, object);
    kind = root ? qdict_get_try_str(root, "kind") : NULL;
    access = root ? qdict_get_try_str(root, "access") : NULL;
    registers = root ? qobject_to(QDict, qdict_get(root, "registers")) : NULL;
    panel = root ? qobject_to(QDict, qdict_get(root, "virtual-panel")) : NULL;
    if (!kind || strcmp(kind, "synthetic-hypothesis") || !registers ||
        !panel || !access || qdict_size(root) != 5 ||
        qdict_size(registers) != 5 || qdict_size(panel) != 3 ||
        (strcmp(access, "secure-privileged") &&
         strcmp(access, "secure-or-nonsecure-privileged"))) {
        error_report("FTSSP010 requires kind, five registers, input-clock-hz, "
                     "access and three explicit virtual-panel ID bytes");
        exit(1);
    }
    s->allow_nonsecure = !strcmp(access, "secure-or-nonsecure-privileged");
    s->clock_hz = ssp_profile_word(root, "input-clock-hz");
    for (unsigned i = 0; i < ARRAY_SIZE(keys); i++) {
        s->initial[i] = ssp_profile_word(registers, keys[i]);
    }
    for (unsigned i = 0; i < 3; i++) {
        char key[4];
        uint32_t value;

        snprintf(key, sizeof(key), "id%u", i);
        value = ssp_profile_word(panel, key);
        if (value > 255) {
            error_report("FTSSP010 virtual identity must contain bytes");
            exit(1);
        }
        s->id[i] = value;
    }
    s->tx_depth = ((s->initial[4] >> 16) & 255) + 1;
    s->rx_depth = ((s->initial[4] >> 8) & 255) + 1;
    if (!s->clock_hz || s->clock_hz > 1000000000 ||
        (s->initial[0] & ~SSP_CR0_MASK) ||
        (s->initial[1] & ~SSP_CR1_MASK) ||
        (s->initial[2] & ~SSP_ENABLE) || s->initial[3] ||
        (s->initial[4] & ~0x00ffff00u) ||
        s->tx_depth > SSP_FIFO_MAX || s->rx_depth > SSP_FIFO_MAX) {
        error_report("FTSSP010 unsupported initial bits, clock or FIFO depth");
        exit(1);
    }
    qobject_unref(object);
}

void evo_ftssp010_reset(EvoFTSSP010 *s)
{
    ssp_cancel(s);
    memcpy(s->cr, s->initial, sizeof(s->cr));
    s->tx_head = s->tx_count = s->rx_head = s->rx_count = 0;
    s->attrs = MEMTXATTRS_UNSPECIFIED;
    panel_reset(s);
}

EvoFTSSP010 *evo_ftssp010_create(Object *owner, MemoryRegion *memory,
                               const char *profile,
                               qemu_irq panel_mv, qemu_irq panel_enabled,
                               EvoSSPUnsupported unsupported, void *opaque)
{
    EvoFTSSP010 *s = g_new0(EvoFTSSP010, 1);

    s->unsupported = unsupported;
    s->opaque = opaque;
    s->panel_mv = panel_mv;
    s->panel_enabled = panel_enabled;
    ssp_load_profile(s, profile);
    timer_init_ns(&s->timer, QEMU_CLOCK_VIRTUAL, ssp_complete, s);
    evo_ftssp010_reset(s);
    error_setg(&s->migration_blocker, "virtual FTSSP010/panel cannot migrate");
    migrate_add_blocker(&s->migration_blocker, &error_fatal);
    memory_region_init_io(&s->mmio, owner, &ssp_ops, s,
                          "evo.ftssp010-virtual-panel", 0x1000);
    memory_region_add_subregion(memory, SSP_BASE, &s->mmio);
    fprintf(stderr, "EVO_MODEL {\"device\":\"ftssp010\","
            "\"kind\":\"synthetic-hypothesis\",\"input_clock_hz\":%u,"
            "\"hardware_verified\":false,"
            "\"clock_source\":\"explicit-fixed-profile\","
            "\"virtual_panel_id\":[%u,%u,%u],\"tx_depth\":%u,\"rx_depth\":%u,"
            "\"nonsecure_privileged_allowed\":%s,"
            "\"physical_identity_verified\":false,"
            "\"physical_panel_wiring_verified\":false,"
            "\"gpio_reset_wired\":false,\"clcd_gated\":%s,"
            "\"panel_mv_exported\":%s,"
            "\"irq_wired\":false,\"dma_modeled\":false}\n",
            s->clock_hz, s->id[0], s->id[1], s->id[2], s->tx_depth, s->rx_depth,
            s->allow_nonsecure ? "true" : "false",
            s->panel_enabled ? "true" : "false",
            s->panel_mv ? "true" : "false");
    return s;
}

void evo_ftssp010_destroy(EvoFTSSP010 *s)
{
    ssp_cancel(s);
    timer_deinit(&s->timer);
    migrate_del_blocker(&s->migration_blocker);
    if (s->mmio.container) {
        memory_region_del_subregion(s->mmio.container, &s->mmio);
    }
    object_unparent(OBJECT(&s->mmio));
    g_free(s);
}

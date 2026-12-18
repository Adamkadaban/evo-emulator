/*
 * Explicit disconnected FOTG210-compatible USB engine.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Original wrapper around QEMU's LGPL-2.1-or-later EHCI core. Register facts
 * cross-checked with Linux drivers/usb/fotg210 (GPL-2.0-or-later).
 */
#include "qemu/osdep.h"
#include "evo-fotg210.h"
#include "hw/usb/hcd-ehci.h"
#include "qapi/error.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/module.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "qobject/qnum.h"
#include "migration/blocker.h"
#include "system/address-spaces.h"

#define TYPE_EVO_FOTG_HOST "evo-fotg210-ehci"
#define FOTG_BASE 0x40003000
#define FOTG_SIZE 0x1000
#define FOTG_REVISION 0x10000
#define FOTG_FIFOS 4
#define FOTG_ENDPOINTS 8
#define FOTG_FEATURES ((FOTG_FIFOS << 9) | (FOTG_ENDPOINTS << 5))
#define FOTG_DMCR 0x100
#define FOTG_SFRST 0x10
#define FOTG_GMIR 0xc4
#define REG(s, offset) ((s)->registers[(offset) / 4])
#define FOTG_PACKET_LIMIT 64
#define FOTG_FIFO_CAPACITY 3072

typedef struct EvoUSBBuffer {
    uint8_t data[FOTG_FIFO_CAPACITY];
    unsigned length;
    bool short_packet;
    bool zlp;
} EvoUSBBuffer;

typedef struct EvoUSBDMA {
    uint32_t address;
    unsigned remaining;
    bool active;
    bool in;
} EvoUSBDMA;

struct EvoFOTG210 {
    struct rcu_head rcu;
    MemoryRegion mmio;
    AddressSpace host_space;
    DeviceState *host;
    QEMUTimer reset_timer;
    Error *migration_blocker;
    EvoFOTGUnsupported unsupported;
    void *opaque;
    qemu_irq irq;
    qemu_irq host_irq;
    uint32_t registers[0x340 / 4];
    uint32_t reset_ns;
    bool secure_only;
    bool host_role;
    bool host_level;
    bool destroying;
    bool packets;
    bool attached;
    bool cx_done;
    bool cx_stall;
    uint8_t setup[8];
    unsigned setup_pos;
    bool setup_valid;
    unsigned control_address;
    bool control_active;
    unsigned control_remaining;
    EvoUSBBuffer fifo[5];
    char *host_result;
    bool dma_active;
    bool dma_in;
    unsigned dma_fifo;
    uint32_t dma_address;
    unsigned dma_remaining;
    EvoUSBDMA vdma[5];
};

static uint32_t fotg_word(QDict *dict, const char *key)
{
    QNum *number = qobject_to(QNum, qdict_get(dict, key));
    uint64_t value;

    if (!number || !qnum_get_try_uint(number, &value) || value > UINT32_MAX) {
        error_report("FOTG profile requires unsigned integer %s", key);
        exit(EXIT_FAILURE);
    }
    return value;
}

static bool fotg_string(QDict *dict, const char *key, const char *expected)
{
    return g_strcmp0(qdict_get_try_str(dict, key), expected) == 0;
}

static void fotg_profile(EvoFOTG210 *s, const char *path)
{
    g_autofree char *text = NULL;
    g_autoptr(GError) io_error = NULL;
    QObject *object;
    QDict *dict;
    struct stat st;
    gsize size;

    if (stat(path, &st) || !S_ISREG(st.st_mode) || st.st_size > 8192 ||
        !g_file_get_contents(path, &text, &size, &io_error) ||
        size > 8192 || strlen(text) != size) {
        error_report("FOTG profile must be a regular JSON file <=8192 bytes");
        exit(EXIT_FAILURE);
    }
    object = qobject_from_json(text, &error_fatal);
    dict = qobject_to(QDict, object);
    s->packets = dict &&
        fotg_string(dict, "kind", "virtual-fotg210-host-packets-v1");
    if (!dict || qdict_size(dict) != 14 ||
        !fotg_string(dict, "SPDX-License-Identifier", "GPL-2.0-or-later") ||
        (!s->packets &&
         !fotg_string(dict, "kind", "virtual-fotg210-disconnected-v1")) ||
        !fotg_string(dict, "connector-policy", s->packets ?
                     "virtual-full-speed-host" : "no-vbus-no-partner") ||
        !fotg_string(dict, "transfer-policy", s->packets ?
                     "host-packets-nonsecure-dma" : "unsupported") ||
        !fotg_string(dict, "extension-policy", "audited-storage-only") ||
        !fotg_string(dict, "feature-policy",
                     "virtual-fifo4-endpoint8-hypothesis") ||
        !fotg_string(dict, "clock-source", "qemu-virtual") ||
        !(fotg_string(dict, "usb-role", "device") ||
          fotg_string(dict, "usb-role", "host")) ||
        !(fotg_string(dict, "access-policy", "secure-privileged") ||
          fotg_string(dict, "access-policy",
                      "secure-and-nonsecure-privileged"))) {
        error_report("unsupported explicit FOTG profile schema or policy");
        exit(EXIT_FAILURE);
    }
    s->reset_ns = fotg_word(dict, "device-reset-ns");
    if (fotg_word(dict, "virtual-revision") != FOTG_REVISION ||
        fotg_word(dict, "virtual-features") != FOTG_FEATURES ||
        fotg_word(dict, "fifo-slots") != FOTG_FIFOS ||
        fotg_word(dict, "noncontrol-endpoint-slots") != FOTG_ENDPOINTS ||
        !s->reset_ns || s->reset_ns > 100000000) {
        error_report("FOTG virtual resources/revision or delay unsupported");
        exit(EXIT_FAILURE);
    }
    s->secure_only = fotg_string(dict, "access-policy", "secure-privileged");
    s->host_role = fotg_string(dict, "usb-role", "host");
    if (s->packets && s->host_role) {
        error_report("USB host-packet ingress requires the device role");
        exit(EXIT_FAILURE);
    }
    qobject_unref(object);
}

static uint32_t fotg_groups(EvoFOTG210 *s)
{
    uint32_t groups = 0;

    for (unsigned i = 0; i < 3; i++) {
        if (REG(s, 0x144 + 4 * i) & ~REG(s, 0x134 + 4 * i)) {
            groups |= 1U << i;
        }
        if (s->packets && (REG(s, 0x328) & ~REG(s, 0x32c))) {
            groups |= 8;
        }
    }
    return groups;
}

static void fotg_irq(EvoFOTG210 *s)
{
    uint32_t mask = REG(s, FOTG_GMIR);
    bool host = s->host_level && !(mask & 4);
    bool device = !s->host_role && !(REG(s, FOTG_DMCR) & FOTG_SFRST) &&
                  (REG(s, FOTG_DMCR) & 4) &&
                  (fotg_groups(s) & ~REG(s, 0x130)) && !(mask & 1);
    bool otg = (REG(s, 0x84) & REG(s, 0x88)) && !(mask & 2);

    qemu_set_irq(s->irq, host || device || otg);
}

static void fotg_host_irq(void *opaque, int number, int level)
{
    EvoFOTG210 *s = opaque;

    s->host_level = level;
    if (!s->destroying) {
        fotg_irq(s);
    }
}

static void fotg_packet_result(EvoFOTG210 *s, const char *status,
                               const uint8_t *data, unsigned length);

static void fotg_end_session(EvoFOTG210 *s)
{
    memset(s->fifo, 0, sizeof(s->fifo));
    s->setup_valid = false;
    s->setup_pos = 0;
    s->cx_done = s->cx_stall = false;
    s->control_active = false;
    s->control_address = s->control_remaining = 0;
    s->dma_active = false;
    memset(s->vdma, 0, sizeof(s->vdma));
    REG(s, 0x104) = 0;
    REG(s, 0x144) = REG(s, 0x148) = REG(s, 0x14c) = 0;
    REG(s, 0x150) = REG(s, 0x154) = 0;
    for (unsigned i = 0; i < FOTG_ENDPOINTS; i++) {
        REG(s, 0x160 + i * 4) &= ~0x8000U;
    }
    REG(s, 0x1c8) &= ~1U;
    for (unsigned i = 0; i < ARRAY_SIZE(s->vdma); i++) {
        REG(s, 0x300 + i * 8) &= ~1U;
    }
    REG(s, 0x328) = 0;
}

static void fotg_device_reset(EvoFOTG210 *s)
{
    /* Reset the controller, not the external cable or its VBUS supply. */
    fotg_end_session(s);
    memset(&REG(s, 0x100), 0, sizeof(s->registers) - 0x100);
    REG(s, 0x114) = 1;
    REG(s, 0x130) = 7;
    REG(s, 0x134) = 0x3f;
    REG(s, 0x138) = 0xf00ff;
    REG(s, 0x13c) = 0xfff;
    if (s->host_result) {
        fotg_packet_result(s, "disconnected", NULL, 0);
    }
}

static void fotg_reset_done(void *opaque)
{
    EvoFOTG210 *s = opaque;

    fotg_device_reset(s);
    fotg_irq(s);
}

static MemTxResult fotg_fail(EvoFOTG210 *s, hwaddr offset, unsigned size,
                             bool write, MemTxAttrs attrs, const char *reason)
{
    return s->unsupported(s->opaque, FOTG_BASE + offset, size, write,
                          attrs, reason);
}

static const char *fotg_access(EvoFOTG210 *s, hwaddr offset, unsigned size,
                               MemTxAttrs attrs)
{
    if (s->destroying) {
        return "fotg-destroying";
    }
    if (size != 4 || (offset & 3) || offset > FOTG_SIZE - 4) {
        return "fotg-width-or-alignment";
    }
    if (attrs.user ||
        (s->secure_only && !attrs.unspecified && !attrs.secure)) {
        return "fotg-access-policy";
    }
    return NULL;
}

static bool fotg_host_register(hwaddr offset)
{
    switch (offset) {
    case 0x00: case 0x04: case 0x08:
    case 0x10: case 0x14: case 0x18: case 0x1c:
    case 0x20: case 0x24: case 0x28: case 0x30:
        return true;
    default:
        return false;
    }
}

static bool fotg_storage(hwaddr offset)
{
    switch (offset) {
    case 0x84: case 0x88: case 0xc4:
    case 0x100: case 0x104: case 0x108: case 0x110: case 0x114:
    case 0x124: case 0x130: case 0x134: case 0x138: case 0x13c:
    case 0x144: case 0x14c:
    case 0x160 ... 0x19c:
    case 0x1a0: case 0x1a4: case 0x1a8: case 0x1ac:
    case 0x1c0: case 0x32c: case 0x330: case 0x338: case 0x33c:
        return true;
    default:
        return false;
    }
}

static unsigned fotg_fifo_capacity(EvoFOTG210 *s, unsigned fifo)
{
    unsigned config;

    if (fifo == 4) {
        return FOTG_PACKET_LIMIT;
    }
    config = REG(s, 0x1ac) >> (8 * fifo);
    return (config & 0x10 ? 1024 : 512) * (1 + ((config >> 2) & 3));
}

static void fotg_fifo_status(EvoFOTG210 *s)
{
    uint32_t status = 0;

    for (unsigned i = 0; i < FOTG_FIFOS; i++) {
        unsigned config = REG(s, 0x1ac) >> (8 * i);
        unsigned map = REG(s, 0x1a8) >> (8 * i);
        EvoUSBBuffer *fifo = &s->fifo[i];

        if (!(config & 0x20)) {
            continue;
        }
        if ((map & 0x30) != 0x10 && (fifo->length || fifo->zlp)) {
            status |= 1U << (2 * i);
            if (fifo->short_packet) {
                status |= 2U << (2 * i);
            }
        }
        if ((map & 0x30) != 0 && !fifo->length && !fifo->zlp) {
            status |= 1U << (16 + i);
        }
    }
    REG(s, 0x148) = status;
}

static void fotg_dma_pump(EvoFOTG210 *s)
{
    EvoUSBBuffer *fifo;
    unsigned count;
    MemTxResult result;
    MemTxAttrs attrs = { .secure = false };

    if (!s->dma_active) {
        return;
    }

    fifo = &s->fifo[s->dma_fifo];
    count = MIN(s->dma_remaining, s->dma_in ?
                (fifo->length || fifo->zlp ? 0 :
                 fotg_fifo_capacity(s, s->dma_fifo)) :
                fifo->length);
    if (!count && s->dma_remaining) {
        return;
    }
    if (s->dma_in) {
        result = address_space_read(&address_space_memory, s->dma_address,
                                    attrs, fifo->data + fifo->length, count);
    } else {
        result = address_space_write(&address_space_memory, s->dma_address,
                                     attrs, fifo->data, count);
    }
    if (result != MEMTX_OK) {
        s->dma_active = false;
        REG(s, 0x1c8) &= ~1U;
        REG(s, 0x14c) |= 0x100;
        fprintf(stderr, "EVO_USB_DMA {\"outcome\":\"bus-error\","
                "\"address\":%u,\"access_secure\":false}\n", s->dma_address);
        fotg_irq(s);
        return;
    }
    if (s->dma_in) {
        fifo->length += count;
    } else {
        fifo->length -= count;
        memmove(fifo->data, fifo->data + count, fifo->length);
        if (!fifo->length) {
            fifo->short_packet = fifo->zlp = false;
        }
    }
    s->dma_address += count;
    s->dma_remaining -= count;
    if (!s->dma_remaining) {
        s->dma_active = false;
        REG(s, 0x1c8) &= ~1U;
        REG(s, 0x14c) |= 0x80;
        if (s->dma_fifo == 4) {
            REG(s, 0x144) &= ~(s->dma_in ? 2U : 4U);
        }
    }
    fotg_fifo_status(s);
    fotg_irq(s);
}

static void fotg_vdma_pump(EvoFOTG210 *s)
{
    MemTxAttrs attrs = { .secure = false };

    if (!(REG(s, 0x330) & 1)) {
        return;
    }
    for (unsigned channel = 0; channel < 5; channel++) {
        EvoUSBDMA *dma = &s->vdma[channel];
        unsigned index = channel ? channel - 1 : 4;
        unsigned control = 0x300 + channel * 8;
        EvoUSBBuffer *fifo = &s->fifo[index];
        unsigned count;
        bool short_out;
        MemTxResult result;

        if (!dma->active) {
            continue;
        }
        if (!channel && !dma->in && s->setup_valid) {
            memcpy(fifo->data, s->setup, 8);
            fifo->length = 8;
            fifo->short_packet = true;
            s->setup_valid = false;
        }
        count = dma->in ? (fifo->length || fifo->zlp ?
                          0 : fotg_fifo_capacity(s, index)) : fifo->length;
        count = MIN(dma->remaining, count);
        if (!count && dma->remaining && !(fifo->zlp && !dma->in)) {
            continue;
        }
        short_out = !dma->in && fifo->short_packet && count == fifo->length;
        if (dma->in) {
            result = address_space_read(&address_space_memory, dma->address,
                                        attrs, fifo->data + fifo->length,
                                        count);
        } else {
            result = address_space_write(&address_space_memory, dma->address,
                                         attrs, fifo->data, count);
        }
        if (result != MEMTX_OK) {
            dma->active = false;
            REG(s, control) &= ~1U;
            REG(s, 0x328) |= 1U << (16 + channel);
            continue;
        }
        if (dma->in) {
            fifo->length += count;
            if (!count && !dma->remaining) {
                fifo->zlp = true;
            }
        } else {
            fifo->length -= count;
            memmove(fifo->data, fifo->data + count, fifo->length);
            if (!fifo->length) {
                fifo->short_packet = fifo->zlp = false;
            }
        }
        dma->address += count;
        dma->remaining -= count;
        REG(s, control) = (REG(s, control) & ~0x1ffff00U) |
                          (dma->remaining << 8);
        if (!dma->remaining || short_out) {
            dma->active = false;
            REG(s, control) &= ~1U;
            REG(s, 0x328) |= 1U << channel;
            if (!channel) {
                REG(s, 0x144) &= ~(dma->in ? 2U : 4U);
            }
        }
    }
    fotg_fifo_status(s);
    fotg_irq(s);
}

static int fotg_endpoint_fifo(EvoFOTG210 *s, unsigned endpoint, bool in)
{
    unsigned shift, map, fifo, config, reverse;

    if (!endpoint) {
        return 4;
    }
    shift = ((endpoint - 1) % 4) * 8 + (in ? 0 : 4);
    map = REG(s, 0x1a0 + ((endpoint - 1) / 4) * 4);
    fifo = (map >> shift) & 15;
    if (fifo >= FOTG_FIFOS) {
        return -1;
    }
    config = (REG(s, 0x1ac) >> (fifo * 8)) & 0xff;
    reverse = (REG(s, 0x1a8) >> (fifo * 8)) & 0xff;
    if (!(config & 0x20) || (reverse & 15) != endpoint ||
        ((reverse >> 4) != 2 && (reverse >> 4) != (in ? 1 : 0))) {
        return -1;
    }
    return fifo;
}

static void fotg_packet_result(EvoFOTG210 *s, const char *status,
                               const uint8_t *data, unsigned length)
{
    char hex[FOTG_PACKET_LIMIT * 2 + 1];

    for (unsigned i = 0; i < length; i++) {
        snprintf(hex + 2 * i, 3, "%02x", data[i]);
    }
    hex[length * 2] = 0;
    g_free(s->host_result);
    s->host_result = g_strdup_printf(
        "{\"status\":\"%s\",\"data\":\"%s\",\"address\":%u,"
        "\"dmcr\":%u,\"phy\":%u,\"group0\":%u,\"group2\":%u,"
        "\"virtual_ns\":%" PRId64 "}",
        status, hex, REG(s, 0x104) & 0x7f, REG(s, 0x100), REG(s, 0x114),
        REG(s, 0x144), REG(s, 0x14c), qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
}

bool evo_fotg210_packets_enabled(EvoFOTG210 *s)
{
    return s && s->packets;
}

bool evo_fotg210_attached(EvoFOTG210 *s)
{
    return s && s->attached;
}

char *evo_fotg210_host_result(EvoFOTG210 *s)
{
    return g_strdup(s && s->host_result ? s->host_result :
                    "{\"status\":\"no-request\",\"data\":\"\"}");
}

void evo_fotg210_host_packet(EvoFOTG210 *s, const char *packet, Error **errp)
{
    QObject *object;
    g_autoptr(QDict) dict = NULL;
    const char *token, *hex;
    uint8_t data[FOTG_PACKET_LIMIT];
    int64_t endpoint, address, requested;
    unsigned length, mps = FOTG_PACKET_LIMIT;
    bool in;
    int index;
    EvoUSBBuffer *fifo;

    if (!s || !s->packets || strlen(packet) > 512) {
        error_setg(errp, "USB packet ingress requires its explicit profile");
        return;
    }
    object = qobject_from_json(packet, errp);
    if (!object) {
        return;
    }
    dict = qobject_to(QDict, object);
    if (!dict) {
        qobject_unref(object);
        error_setg(errp, "USB packet must be a JSON object");
        return;
    }
    token = qdict_get_try_str(dict, "token");
    hex = qdict_get_try_str(dict, "data");
    if (qdict_size(dict) != 5 || !token || !hex) {
        error_setg(errp, "USB packet needs token,address,endpoint,length,data");
        return;
    }
    address = qdict_get_try_int(dict, "address", -1);
    endpoint = qdict_get_try_int(dict, "endpoint", -1);
    requested = qdict_get_try_int(dict, "length", -1);
    length = strlen(hex);
    if (address < 0 || address > 127 || endpoint < 0 || endpoint > 8 ||
        requested < 0 || requested > FOTG_PACKET_LIMIT ||
        length > 2 * FOTG_PACKET_LIMIT || (length & 1)) {
        error_setg(errp, "USB packet address, endpoint or length out of range");
        return;
    }
    length /= 2;
    for (unsigned i = 0; i < length; i++) {
        int high = g_ascii_xdigit_value(hex[2 * i]);
        int low = g_ascii_xdigit_value(hex[2 * i + 1]);

        if (high < 0 || low < 0) {
            error_setg(errp, "USB payload must be hexadecimal");
            return;
        }
        data[i] = (high << 4) | low;
    }
    if (!strcmp(token, "attach") || !strcmp(token, "detach") ||
        !strcmp(token, "reset") || !strcmp(token, "status")) {
        if (length || requested || address || endpoint) {
            error_setg(errp, "USB bus events cannot contain packet fields");
            return;
        }
        if (!strcmp(token, "status")) {
            fotg_packet_result(s, "ack", NULL, 0);
            return;
        } else if (!strcmp(token, "reset")) {
            if (!s->attached || !(REG(s, 0x100) & 0x20) ||
                (REG(s, 0x100) & FOTG_SFRST) ||
                (REG(s, 0x114) & 1)) {
                fotg_packet_result(s, "disconnected", NULL, 0);
                return;
            }
            fotg_end_session(s);
            REG(s, 0x14c) = 1;
        } else {
            s->attached = !strcmp(token, "attach");
            if (!s->attached) {
                fotg_end_session(s);
                REG(s, 0x84) |= 0x40;
            }
        }
        fotg_packet_result(s, "ack", NULL, 0);
        fotg_irq(s);
        return;
    }
    in = !strcmp(token, "in");
    if ((!in && strcmp(token, "out") && strcmp(token, "setup")) ||
        (in && (length || !requested ||
                (!endpoint && requested != FOTG_PACKET_LIMIT))) ||
        (!in && requested) ||
        (!strcmp(token, "setup") && (endpoint || length != 8))) {
        error_setg(errp, "Invalid USB token or payload shape");
        return;
    }
    if (!s->attached || !(REG(s, 0x100) & 0x20) ||
        (REG(s, 0x100) & FOTG_SFRST) || (REG(s, 0x114) & 1)) {
        fotg_packet_result(s, "disconnected", NULL, 0);
        return;
    }
    if (address != (REG(s, 0x104) & 0x7f) &&
        (endpoint || !strcmp(token, "setup") ||
         address != s->control_address)) {
        fotg_packet_result(s, "no-response", NULL, 0);
        return;
    }
    if (!strcmp(token, "setup")) {
        bool abort = s->control_active;

        if (abort) {
            s->vdma[0].active = false;
            REG(s, 0x300) &= ~1U;
            REG(s, 0x328) &= ~0x10001U;
        }
        s->control_address = address;
        s->control_active = true;
        s->control_remaining = lduw_le_p(data + 6);
        memcpy(s->setup, data, 8);
        s->setup_pos = 0;
        s->setup_valid = true;
        s->cx_done = s->cx_stall = false;
        memset(&s->fifo[4], 0, sizeof(s->fifo[4]));
        REG(s, 0x144) = (REG(s, 0x144) & 0x38) | 1 | (abort ? 0x20 : 0);
        fotg_packet_result(s, "ack", NULL, 0);
        fotg_irq(s);
        return;
    }
    if ((!endpoint && s->cx_stall) ||
        (endpoint && (REG(s, (in ? 0x160 : 0x180) +
                         4 * (endpoint - 1)) & 0x800))) {
        fotg_packet_result(s, "stall", NULL, 0);
        return;
    }
    index = fotg_endpoint_fifo(s, endpoint, in);
    if (index < 0 || (endpoint && !(REG(s, 0x104) & 0x80))) {
        fotg_packet_result(s, "nak", NULL, 0);
        return;
    }
    if (endpoint) {
        mps = REG(s, (in ? 0x160 : 0x180) + (endpoint - 1) * 4) & 0x7ff;
        if (!mps || mps > FOTG_PACKET_LIMIT ||
            (in ? requested < mps : length > mps)) {
            fotg_packet_result(s, "unsupported-max-packet", NULL, 0);
            return;
        }
    }
    fifo = &s->fifo[index];
    if (!endpoint) {
        bool data_in = s->setup[0] & 0x80;
        bool status_stage = !s->control_remaining;

        if (!s->control_active || s->setup_valid ||
            (status_stage && (in == data_in || !s->cx_done ||
                              fifo->length || length)) ||
            (!status_stage && (in != data_in ||
                               (!in && length > s->control_remaining)))) {
            fotg_packet_result(s, "nak", NULL, 0);
            return;
        }
    }
    if (!endpoint && !s->control_remaining) {
        s->cx_done = false;
        s->control_active = false;
        REG(s, 0x144) |= 8;
        fotg_packet_result(s, "ack", NULL, 0);
    } else if (in) {
        if (!endpoint && s->cx_done && !fifo->length && !fifo->zlp) {
            s->control_remaining = 0;
            REG(s, 0x144) |= 2;
            fotg_packet_result(s, "ack", NULL, 0);
        } else if (!fifo->length && !fifo->zlp) {
            if (!endpoint && !s->setup_valid) {
                REG(s, 0x144) |= 2;
            }
            fotg_packet_result(s, "nak", NULL, 0);
        } else {
            unsigned count = MIN(fifo->length, mps);

            fotg_packet_result(s, "ack", fifo->data, count);
            fifo->length -= count;
            memmove(fifo->data, fifo->data + count, fifo->length);
            if (!count) {
                fifo->zlp = false;
                if (endpoint) {
                    REG(s, 0x160 + (endpoint - 1) * 4) &= ~0x8000U;
                    REG(s, 0x154) |= 1U << (endpoint - 1);
                    REG(s, 0x14c) |= 0x20;
                }
            }
            if (!endpoint && !fifo->length) {
                if (count < FOTG_PACKET_LIMIT ||
                    count >= s->control_remaining) {
                    s->control_remaining = 0;
                } else {
                    s->control_remaining -= count;
                }
                REG(s, 0x144) |= 2;
            }
        }
    } else if (length > fotg_fifo_capacity(s, index) - fifo->length ||
               fifo->zlp || fifo->short_packet) {
        fotg_packet_result(s, "nak", NULL, 0);
    } else {
        memcpy(fifo->data + fifo->length, data, length);
        fifo->length += length;
        fifo->zlp = length == 0;
        fifo->short_packet = length < mps;
        if (!endpoint) {
            s->control_remaining = length < FOTG_PACKET_LIMIT ?
                                   0 : s->control_remaining - length;
            REG(s, 0x144) |= 4;
        } else if (!length) {
            REG(s, 0x150) |= 1U << (endpoint - 1);
            REG(s, 0x14c) |= 0x40;
        }
        fotg_packet_result(s, "ack", NULL, 0);
    }
    fotg_dma_pump(s);
    fotg_vdma_pump(s);
    fotg_fifo_status(s);
    fotg_irq(s);
}

static MemTxResult fotg_read(void *opaque, hwaddr offset, uint64_t *value,
                             unsigned size, MemTxAttrs attrs)
{
    EvoFOTG210 *s = opaque;
    const char *reason = fotg_access(s, offset, size, attrs);
    uint8_t bytes[4];
    MemTxResult result;

    if (reason) {
        return fotg_fail(s, offset, size, false, attrs, reason);
    }
    if (s->packets) {
        switch (offset) {
        case 0x120:
            *value = (s->cx_done ? 1 : 0) | (s->cx_stall ? 4 : 0) |
                     (!s->fifo[4].length && !s->setup_valid ? 0x20 : 0) |
                     (MIN(s->fifo[4].length, 127U) << 24);
            for (unsigned i = 0; i < FOTG_FIFOS; i++) {
                if (!s->fifo[i].length && !s->fifo[i].zlp) {
                    *value |= 1U << (8 + i);
                }
            }
            return MEMTX_OK;
        case 0x1b0: case 0x1b4: case 0x1b8: case 0x1bc:
            *value = s->fifo[(offset - 0x1b0) / 4].length;
            return MEMTX_OK;
        case 0x150: case 0x154: case 0x1c8: case 0x1cc:
        case 0x300 ... 0x328:
            *value = REG(s, offset);
            return MEMTX_OK;
        case 0x1c4:
            *value = 0;
            return MEMTX_OK;
        case 0x1d0:
            if (!s->setup_valid || REG(s, 0x1c0) != 0x10 ||
                s->setup_pos > 4) {
                return fotg_fail(s, offset, size, false, attrs,
                                 "fotg-setup-fifo-not-selected-or-empty");
            }
            *value = ldl_le_p(s->setup + s->setup_pos);
            s->setup_pos += 4;
            if (s->setup_pos == 8) {
                s->setup_valid = false;
                REG(s, 0x144) &= ~1U;
                fotg_irq(s);
            }
            return MEMTX_OK;
        }
    }
    if (fotg_host_register(offset)) {
        result = address_space_read(&s->host_space, offset, attrs, bytes, 4);
        if (result == MEMTX_OK) {
            *value = ldl_le_p(bytes);
            if (offset == 0x30) {
                /* Native EHCI power/owner bits are not FOTG VBUS status. */
                *value &= 0xfff;
            }
        }
        return result;
    }
    switch (offset) {
    case 0x80:
        *value = (s->host_role ? 0 : 0x300000) | REG(s, 0x80) |
                 (s->packets ? (s->attached ? 0x20000 : 0x10000) : 0);
        break;
    case 0xe0:
        *value = FOTG_REVISION;
        break;
    case 0xe4:
        *value = FOTG_FEATURES;
        break;
    case 0x120:
        *value = 0xf20;
        break;
    case 0x140:
        *value = fotg_groups(s);
        break;
    case 0x148:
        *value = REG(s, 0x148);
        break;
    case 0x10c: case 0x150: case 0x154:
    case 0x1b0: case 0x1b4: case 0x1b8: case 0x1bc:
        *value = 0;
        break;
    default:
        if (!fotg_storage(offset)) {
            return fotg_fail(s, offset, size, false, attrs,
                             "fotg-register-read");
        }
        *value = REG(s, offset);
    }
    return MEMTX_OK;
}

static const char *fotg_host_write_reason(EvoFOTG210 *s, hwaddr offset,
                                          uint32_t value)
{
    switch (offset) {
    case 0x10:
        if ((value & ~0xff0073U) || ((value & 1) && (value & 0x30))) {
            return "fotg-host-schedule-or-command-unsupported";
        }
        /* Native EHCI retains ASE/PSE while halted without fetching lists. */
        if ((value & 1) && !s->host_role) {
            return "fotg-host-run-requires-host-role";
        }
        /* Async-advance without a modeled schedule is not a completed DMA. */
        return value & 0x40 ? "fotg-host-doorbell-unsupported" : NULL;
    case 0x14: case 0x18:
        return value & ~0x3fU ? "fotg-host-interrupt-bits" : NULL;
    case 0x1c:
        return value & ~0x3fffU ? "fotg-host-frame-index-bits" : NULL;
    case 0x20:
        return value ? "fotg-host-64bit-dma-unsupported" : NULL;
    case 0x24:
        return value & 0xfff ? "fotg-host-periodic-alignment" : NULL;
    case 0x28:
        return value & 0x1f ? "fotg-host-async-alignment" : NULL;
    case 0x30:
        return value & ~0x1caU ? "fotg-host-port-bits" : NULL;
    default:
        return "fotg-host-read-only";
    }
}

static const char *fotg_write_reason(hwaddr offset, uint32_t value)
{
    uint32_t mask;

    switch (offset) {
    case 0x80:
        if ((value & 0x30) == 0x30) {
            return "fotg-conflicting-bus-request";
        }

        mask = 0x00ff0030;
        break;
    case 0x84: case 0x88:
        mask = 0x40;
        break;
    case 0xc4:
        mask = 0xf;
        break;
    case 0x100:
        mask = 0x060002bf;
        break;
    case 0x104:
        mask = 0xff;
        break;
    case 0x108: case 0x114: case 0x338: case 0x33c:
        mask = 1;
        break;
    case 0x110: case 0x124:
        mask = 0xffff;
        break;
    case 0x120:
        mask = 8;
        break;
    case 0x130:
        mask = 7;
        break;
    case 0x134: case 0x144:
        mask = 0x3f;
        break;
    case 0x138:
        mask = 0xf00ff;
        break;
    case 0x13c:
        mask = 0xfff;
        break;
    case 0x14c:
        return value ? "fotg-group2-ack-unresolved" : NULL;
    case 0x160 ... 0x19c:
        mask = 0x1fff;
        break;
    case 0x1a0: case 0x1a4:
        for (unsigned shift = 0; shift < 32; shift += 4) {
            if (((value >> shift) & 15) >= FOTG_FIFOS) {
                return "fotg-endpoint-map-resource";
            }
        }
        return NULL;
    case 0x1a8:
        for (unsigned shift = 0; shift < 32; shift += 8) {
            unsigned byte = value >> shift & 0xff;

            if (byte & 0xc0 ||
                ((byte & 15) > FOTG_ENDPOINTS && (byte & 15) != 15)) {
                return "fotg-fifo-map-resource";
            }
        }
        return NULL;
    case 0x1ac:
        return value ? "fotg-active-fifo-unsupported" : NULL;
    case 0x1b0: case 0x1b4: case 0x1b8: case 0x1bc:
        mask = 0x1000;
        break;
    case 0x1c0:
        return value ? "fotg-device-dma-unsupported" : NULL;
    case 0x32c:
        mask = 0x1f001f;
        break;
    case 0x330:
        mask = 0;
        break;
    default:
        return "fotg-register-write";
    }
    return value & ~mask ? "fotg-unmodeled-write-bits" : NULL;
}

static const char *fotg_packet_write_reason(EvoFOTG210 *s, hwaddr offset,
                                           uint32_t value)
{
    switch (offset) {
    case 0x160 ... 0x17c:
        if ((value & 0x8000) &&
            fotg_endpoint_fifo(s, (offset - 0x160) / 4 + 1, true) < 0) {
            return "fotg-zlp-unmapped-endpoint";
        }
        return value & ~0x9fffU ? "fotg-in-endpoint-bits" : NULL;
    case 0x138:
        return NULL;
    case 0x300: case 0x308: case 0x310: case 0x318: case 0x320:
        if (value & ~0x1ffff1bU) {
            return "fotg-vdma-control-bits";
        }
        if ((value & 1) &&
            REG(s, offset + 4) > UINT32_MAX - ((value >> 8) & 0x1ffff)) {
            return "fotg-vdma-address-overflow";
        }
        return NULL;
    case 0x304: case 0x30c: case 0x314: case 0x31c: case 0x324:
        return NULL;
    case 0x328:
        return value & ~0x1ff01ffU ? "fotg-vdma-status-bits" : NULL;
    case 0x32c:
        return value & ~0x1ff01ffU ? "fotg-vdma-interrupt-mask-bits" : NULL;
    case 0x330:
        return value & ~1U ? "fotg-vdma-global-bits" : NULL;
    case 0x120:
        return value & ~0x7f000f2dU ? "fotg-control-fifo-bits" : NULL;
    case 0x14c:
        return value & ~0xfffU ? "fotg-group2-bits" : NULL;
    case 0x150: case 0x154:
        return value & ~0xffU ? "fotg-zlp-endpoint-bits" : NULL;
    case 0x1b0: case 0x1b4: case 0x1b8: case 0x1bc:
        /* On OFF the OS sets FIFO reset by reading back the byte count
         * and ORing in bit 12. The count itself is read-only. */
        if (value == (0x1000U | s->fifo[(offset - 0x1b0) / 4].length)) {
            return NULL;
        }
        return fotg_write_reason(offset, value);
    case 0x1ac:
        for (unsigned i = 0; i < 4; i++) {
            unsigned config = (value >> (8 * i)) & 0xff;
            unsigned capacity = (config & 0x10 ? 1024 : 512) *
                                (1 + ((config >> 2) & 3));
            if ((config & 0xc0) || (config & 0xc) == 0xc ||
                ((config & 0x20) && (config & 3) != 2 &&
                 (config & 3) != 3)) {
                return "fotg-fifo-type-or-buffer-count";
            }
            if (s->fifo[i].length > capacity) {
                return "fotg-fifo-reconfigure-while-buffered";
            }
        }
        return NULL;
    case 0x1c0:
        if (value == 0x1000) {
            return s->dma_active ? "fotg-dma-selection-while-active" : NULL;
        }
        if (value & ~0x1fU || (value && (value & (value - 1)))) {
            return "fotg-dma-fifo-selection";
        }
        return s->dma_active ? "fotg-dma-selection-while-active" : NULL;
    case 0x1c4:
        return value == 0x1000 ?
               NULL : "fotg-reserved-dma-register";
    case 0x1c8:
        if (value & ~0xffff0bU) {
            return "fotg-dma-control-bits";
        }
        if ((value & 1) && !REG(s, 0x1c0)) {
            return "fotg-dma-without-selected-fifo";
        }
        if ((value & 1) &&
            REG(s, 0x1cc) > UINT32_MAX - ((value >> 8) & 0xffff)) {
            return "fotg-dma-address-overflow";
        }
        return s->dma_active && !(value & 8) ?
               "fotg-dma-reprogram-while-active" : NULL;
    case 0x1cc:
        return s->dma_active ? "fotg-dma-address-while-active" : NULL;
    default:
        return fotg_write_reason(offset, value);
    }
}

static MemTxResult fotg_write(void *opaque, hwaddr offset, uint64_t value,
                              unsigned size, MemTxAttrs attrs)
{
    EvoFOTG210 *s = opaque;
    const char *reason = fotg_access(s, offset, size, attrs);
    uint8_t bytes[4];
    int64_t now;

    if (reason) {
        return fotg_fail(s, offset, size, true, attrs, reason);
    }
    if (fotg_host_register(offset)) {
        reason = fotg_host_write_reason(s, offset, value);
        if (reason) {
            if (offset == 0x10) {
                fprintf(stderr, "EVO_FOTG_REJECTED_USBCMD "
                        "{\"value\":%" PRIu64 "}\n", value);
            }
            return fotg_fail(s, offset, size, true, attrs, reason);
        }
        if (offset == 0x30) {
            value |= 0x1000;
        }
        stl_le_p(bytes, value);
        return address_space_write(&s->host_space, offset, attrs, bytes, 4);
    }
    reason = s->packets ? fotg_packet_write_reason(s, offset, value) :
                         fotg_write_reason(offset, value);
    if (reason) {
        if (s->packets) {
            fprintf(stderr, "EVO_USB_REJECTED_WRITE "
                    "{\"offset\":%" PRIu64 ",\"value\":%" PRIu64 "}\n",
                    (uint64_t)offset, value);
        }
        return fotg_fail(s, offset, size, true, attrs, reason);
    }
    if (offset == FOTG_DMCR && (value & FOTG_SFRST) &&
        !timer_pending(&s->reset_timer)) {
        now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        if (now >= INT64_MAX - s->reset_ns) {
            return fotg_fail(s, offset, size, true, attrs,
                             "fotg-reset-clock-overflow");
        }
        timer_mod(&s->reset_timer, now + s->reset_ns);
    }
    if (s->packets) {
        switch (offset) {
        case 0x300: case 0x308: case 0x310: case 0x318: case 0x320:
        {
            unsigned channel = (offset - 0x300) / 8;
            EvoUSBDMA *dma = &s->vdma[channel];

            REG(s, offset) = value;
            dma->active = value & 1;
            dma->in = value & 2;
            dma->address = REG(s, offset + 4);
            dma->remaining = (value >> 8) & 0x1ffff;
            fotg_vdma_pump(s);
            break;
        }
        case 0x304: case 0x30c: case 0x314: case 0x31c: case 0x324:
            REG(s, offset) = value;
            break;
        case 0x328:
            REG(s, offset) &= ~value;
            break;
        case 0x1c4:
            fprintf(stderr, "EVO_HYPOTHESIS {\"device\":\"fotg\","
                    "\"contract\":\"inactive-fifo5-reset-reserved-write\","
                    "\"offset\":452,\"value\":4096,"
                    "\"effect\":\"ignored-no-dma-or-fifo-mutation\","
                    "\"hardware_verified\":false}\n");
            break;
        case 0x330:
            REG(s, offset) = value;
            fotg_vdma_pump(s);
            break;
        case 0x120:
            if (value & 8) {
                memset(&s->fifo[4], 0, sizeof(s->fifo[4]));
                s->setup_valid = false;
            }
            s->cx_done |= (value & 1) != 0;
            s->cx_stall |= (value & 4) != 0;
            break;
        case 0x144: case 0x14c: case 0x150: case 0x154:
            REG(s, offset) &= ~value;
            break;
        case 0x1b0: case 0x1b4: case 0x1b8: case 0x1bc:
            if (value & 0x1000) {
                memset(&s->fifo[(offset - 0x1b0) / 4], 0,
                       sizeof(s->fifo[0]));
            }
            break;
        case 0x1c8:
            REG(s, offset) = value;
            if (value & 8) {
                s->dma_active = false;
                REG(s, offset) &= ~9U;
            } else if (value & 1) {
                s->dma_fifo = ctz32(REG(s, 0x1c0));
                s->dma_in = value & 2;
                s->dma_address = REG(s, 0x1cc);
                s->dma_remaining = (value >> 8) & 0xffff;
                s->dma_active = true;
                fotg_dma_pump(s);
            }
            break;
        case 0x1cc: case 0x1c0: case 0x1ac:
            if (offset == 0x1c0 && value == 0x1000) {
                REG(s, offset) = 0;
                fprintf(stderr, "EVO_HYPOTHESIS {\"device\":\"fotg\","
                        "\"contract\":\"inactive-fifo4-reset-reserved-write\","
                        "\"offset\":448,\"value\":4096,"
                        "\"effect\":\"reserved-bit-ignored-selector-cleared\","
                        "\"hardware_verified\":false}\n");
            } else {
                REG(s, offset) = value;
            }
            break;
        default:
            goto common_write;
        }
        fotg_fifo_status(s);
        fotg_irq(s);
        return MEMTX_OK;
    }
common_write:
    switch (offset) {
    case 0x80:
        REG(s, offset) = value & 0x30;
        break;
    case 0x84: case 0x144:
        REG(s, offset) &= ~value;
        break;
    case FOTG_DMCR:
        REG(s, offset) = value |
                        (timer_pending(&s->reset_timer) ? FOTG_SFRST : 0);
        break;
    case 0x108: case 0x120:
    case 0x1b0: case 0x1b4: case 0x1b8: case 0x1bc:
        break;
    case 0x160 ... 0x19c:
        REG(s, offset) = value & ~0x1000U;
        break;
    default:
        REG(s, offset) = value;
    }
    if (s->packets) {
        if (offset >= 0x160 && offset <= 0x17c && (value & 0x8000)) {
            int fifo = fotg_endpoint_fifo(s, (offset - 0x160) / 4 + 1, true);
            if (fifo >= 0) {
                s->fifo[fifo].zlp = true;
            } else {
                return fotg_fail(s, offset, size, true, attrs,
                                 "fotg-zlp-unmapped-endpoint");
            }
        }
        fotg_fifo_status(s);
    }
    fotg_irq(s);
    return MEMTX_OK;
}

static const MemoryRegionOps fotg_ops = {
    .read_with_attrs = fotg_read,
    .write_with_attrs = fotg_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static void fotg_host_unrealize(DeviceState *dev)
{
    usb_ehci_unrealize(&SYS_BUS_EHCI(dev)->ehci, dev);
}

static void fotg_host_class_init(ObjectClass *klass, const void *data)
{
    SysBusEHCIClass *sec = SYS_BUS_EHCI_CLASS(klass);
    DeviceClass *dc = DEVICE_CLASS(klass);

    sec->capsbase = 0;
    sec->opregbase = 0x10;
    sec->portscbase = 0x20;
    sec->portnr = 1;
    dc->unrealize = fotg_host_unrealize;
    dc->user_creatable = false;
}

static const TypeInfo fotg_host_type = {
    .name = TYPE_EVO_FOTG_HOST,
    .parent = TYPE_SYS_BUS_EHCI,
    .class_init = fotg_host_class_init,
};

static void fotg_register_types(void)
{
    type_register_static(&fotg_host_type);
}

type_init(fotg_register_types)

void evo_fotg210_reset(EvoFOTG210 *s)
{
    timer_del(&s->reset_timer);
    memset(s->registers, 0, sizeof(s->registers));
    REG(s, FOTG_GMIR) = 7;
    fotg_device_reset(s);
    ehci_reset(&SYS_BUS_EHCI(s->host)->ehci);
    s->host_level = false;
    fotg_irq(s);
}

EvoFOTG210 *evo_fotg210_create(Object *owner, MemoryRegion *memory,
                              const char *profile, qemu_irq irq,
                              EvoFOTGUnsupported unsupported, void *opaque)
{
    EvoFOTG210 *s = g_new0(EvoFOTG210, 1);
    EHCIState *host;

    s->irq = irq;
    s->unsupported = unsupported;
    s->opaque = opaque;
    fotg_profile(s, profile);
    error_setg(&s->migration_blocker,
               "experimental disconnected FOTG210 state cannot be migrated");
    migrate_add_blocker(&s->migration_blocker, &error_fatal);
    timer_init_ns(&s->reset_timer, QEMU_CLOCK_VIRTUAL, fotg_reset_done, s);
    s->host = qdev_new(TYPE_EVO_FOTG_HOST);
    object_property_add_child(owner, "fotg-host", OBJECT(s->host));
    sysbus_realize_and_unref(SYS_BUS_DEVICE(s->host), &error_fatal);
    host = &SYS_BUS_EHCI(s->host)->ehci;
    qbus_mark_full(BUS(&host->bus));
    s->host_irq = qemu_allocate_irq(fotg_host_irq, s, 0);
    sysbus_connect_irq(SYS_BUS_DEVICE(s->host), 0, s->host_irq);
    address_space_init(&s->host_space,
                       sysbus_mmio_get_region(SYS_BUS_DEVICE(s->host), 0),
                       "evo-fotg-native-ehci");
    memory_region_init_io(&s->mmio, owner, &fotg_ops, s, "evo.fotg210",
                          FOTG_SIZE);
    memory_region_add_subregion(memory, FOTG_BASE, &s->mmio);
    evo_fotg210_reset(s);
    fprintf(stderr, "EVO_PROFILE {\"device\":\"fotg\","
            "\"kind\":\"%s\",\"hardware_values_verified\":false}\n",
            s->packets ? "virtual-fotg210-host-packets-v1" :
                         "virtual-fotg210-disconnected-v1");
    fprintf(stderr, "EVO_MODEL {\"device\":\"fotg\","
            "\"contract\":\"%s\","
            "\"irq\":16,\"virtual_revision\":%u,\"virtual_features\":%u,"
            "\"fifo_slots\":%u,\"noncontrol_endpoint_slots\":%u,"
            "\"feature_policy\":\"virtual-fifo4-endpoint8-hypothesis\","
            "\"device_reset_ns\":%u,\"role\":\"%s\","
            "\"connector\":\"%s\","
            "\"host_core\":\"native-QEMU-EHCI\",\"transfers\":\"%s\","
            "\"packet_dma_attribution\":\"%s\","
            "\"bus_request_effect\":\"control-latch-only-no-power-wire\","
            "\"session_comparators_modeled\":false,"
            "\"access_policy\":\"%s\",\"hardware_verified\":false,"
            "\"hardware_acceptance_eligible\":false}\n",
            s->packets ? "FOTG210-full-speed-host-packets-v1" :
                         "FOTG210-disconnected-initialization-slice",
            FOTG_REVISION, FOTG_FEATURES, FOTG_FIFOS, FOTG_ENDPOINTS,
            s->reset_ns, s->host_role ? "host" : "device",
            s->packets ? "explicit-virtual-host-events" : "no-vbus-no-partner",
            s->packets ? "control-and-mapped-bulk-interrupt" : "unsupported",
            s->packets ? "nonsecure-privileged-hypothesis" : "none",
            s->secure_only ? "secure-privileged" :
            "secure-and-nonsecure-privileged");
    return s;
}

static void fotg_free(EvoFOTG210 *s)
{
    qemu_free_irq(s->host_irq);
    g_free(s->host_result);
    g_free(s);
}

void evo_fotg210_destroy(EvoFOTG210 *s)
{
    s->destroying = true;
    timer_del(&s->reset_timer);
    timer_deinit(&s->reset_timer);
    migrate_del_blocker(&s->migration_blocker);
    if (s->mmio.container) {
        memory_region_del_subregion(s->mmio.container, &s->mmio);
    }
    object_unparent(OBJECT(&s->mmio));
    address_space_destroy(&s->host_space);
    qdev_unrealize(s->host);
    object_unparent(OBJECT(s->host));
    call_rcu(s, fotg_free, rcu);
}

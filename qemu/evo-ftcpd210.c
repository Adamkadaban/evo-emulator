/*
 * Explicit disconnected FTCPD210/TCPCI slice.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Register definitions cross-checked against Linux include/linux/usb/tcpci.h
 * (GPL-2.0+, Google 2015-2017). No upstream implementation was copied.
 * The optional local dialect is explicitly incomplete and not USB-IF certified.
 */
#include "qemu/osdep.h"
#include "evo-ftcpd210.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "qobject/qnum.h"
#include "migration/blocker.h"

#define TCPC_BASE 0x4010c000
#define TCPC_SIZE 0x1000
#define TCPC_ALERT 0x10
#define TCPC_ALERT_MASK 0x12
#define TCPC_POWER_MASK 0x14
#define TCPC_FAULT_MASK 0x15
#define TCPC_ROLE 0x1a
#define TCPC_CC 0x1d
#define TCPC_POWER 0x1e
#define TCPC_FAULT 0x1f
#define TCPC_COMMAND 0x23
#define TCPC_UNINIT 0x40
#define TCPC_VBUS_DETECT 0x08
#define TCPC_ALERT_SUPPORTED 0x0203
#define TCPC_LOCAL_ALERTS 0x6b8b
#define TCPC_EXT_MASK 0x16
#define TCPC_EXT_ALERT_MASK 0x17
#define TCPC_CONTROL 0x19
#define TCPC_POWER_CONTROL 0x1c
#define TCPC_EXT_STATUS 0x20
#define TCPC_EXT_ALERT 0x21
#define TCPC_HEADER 0x2e
#define TCPC_RX_DETECT 0x2f
#define TCPC_VOLTAGE 0x70
#define TCPC_ALARM_HIGH 0x76
#define TCPC_ALARM_LOW 0x78
#define TCPC_DEFAULT_MV 5000

enum {
    TCPC_PENDING_POWER,
    TCPC_PENDING_FAULT,
    TCPC_PENDING_EXT_STATUS,
    TCPC_PENDING_EXT_ALERT,
    TCPC_PENDING_COUNT,
};

struct EvoFTCPD210 {
    struct rcu_head rcu;
    MemoryRegion mmio;
    QEMUTimer event;
    Error *migration_blocker;
    EvoTCPCUnsupported unsupported;
    void *opaque;
    qemu_irq irq;
    uint32_t vendor_reset[3];
    uint32_t vendor[3];
    uint32_t initialization_ns;
    uint32_t transition_ns;
    uint32_t identity[10];
    uint16_t alarm_reset[2];
    uint16_t vbus_mv;
    uint16_t vbus_target;
    int64_t initialized_at;
    int64_t vbus_at;
    int64_t vconn_at;
    uint8_t registers[0x7a];
    uint8_t pending[TCPC_PENDING_COUNT];
    bool secure_only;
    bool local;
    bool source_enabled;
    bool sink_enabled;
    bool vconn_present;
    bool vconn_target;
    bool discharge_active;
    bool searching;
    bool detection_enabled;
    bool usb_host_present;
    unsigned usb_observations;
};

static const hwaddr vendor_offsets[] = { 0x84, 0x190, 0x1a4 };
static const uint32_t vendor_masks[] = { 0x10000, 0x10000, 0x3ff };
static const unsigned identity_offsets[] = {
    0, 2, 4, 6, 8, 10, 0x24, 0x26, 0x28, 0x29,
};
static const char *const identity_keys[] = {
    "local-vendor-token", "local-product-token", "software-release",
    "type-c-release", "pd-revision", "interface-revision",
    "capabilities-1", "capabilities-2", "input-capabilities",
    "output-capabilities",
};

static void tcpc_local_event(void *opaque);

static uint32_t tcpc_word(QDict *dict, const char *key)
{
    QNum *number = qobject_to(QNum, qdict_get(dict, key));
    uint64_t value;

    if (!number || !qnum_get_try_uint(number, &value) || value > UINT32_MAX) {
        error_report("TCPC profile requires unsigned integer %s", key);
        exit(EXIT_FAILURE);
    }
    return value;
}

static bool tcpc_string(QDict *dict, const char *key, const char *expected)
{
    return g_strcmp0(qdict_get_try_str(dict, key), expected) == 0;
}

static void tcpc_profile(EvoFTCPD210 *s, const char *path)
{
    g_autofree char *text = NULL;
    g_autoptr(GError) io_error = NULL;
    QObject *object;
    QDict *dict;
    gsize size;
    struct stat st;

    if (stat(path, &st) || !S_ISREG(st.st_mode) || st.st_size > 8192 ||
        !g_file_get_contents(path, &text, &size, &io_error) ||
        size > 8192 || strlen(text) != size) {
        error_report("TCPC profile must be a regular JSON file <=8192 bytes");
        exit(EXIT_FAILURE);
    }
    object = qobject_from_json(text, &error_fatal);
    dict = qobject_to(QDict, object);
    s->local = dict &&
        tcpc_string(dict, "kind", "local-software-tcpci-startup-v1");
    if (!dict || qdict_size(dict) != (s->local ? 19 : 12) ||
        !tcpc_string(dict, "SPDX-License-Identifier", "GPL-2.0-or-later") ||
        (!s->local &&
         !tcpc_string(dict, "kind", "virtual-ftcpd210-disconnected-v1")) ||
        !tcpc_string(dict, "connector-policy",
                     s->local ? "no-external-vbus-no-peer" :
                                "cc-open-no-vbus-no-partner") ||
        !tcpc_string(dict, "identity-policy", s->local ?
                     "local-unassigned-software-only" : "unsupported") ||
        !tcpc_string(dict, "pd-policy", s->local ?
                     "startup-registers-only-no-packets" : "unsupported") ||
        !tcpc_string(dict, "vendor-policy", "audited-rmw-storage-only") ||
        !tcpc_string(dict, "clock-source", "qemu-virtual") ||
        !(tcpc_string(dict, "access-policy", "secure-privileged") ||
          tcpc_string(dict, "access-policy",
                      "secure-and-nonsecure-privileged"))) {
        error_report("unsupported explicit TCPC profile schema or policy");
        exit(EXIT_FAILURE);
    }
    s->secure_only = tcpc_string(dict, "access-policy", "secure-privileged");
    s->initialization_ns = tcpc_word(dict, "initialization-ns");
    s->vendor_reset[0] = tcpc_word(dict, "vendor-84-reset");
    s->vendor_reset[1] = tcpc_word(dict, "vendor-190-reset");
    s->vendor_reset[2] = tcpc_word(dict, "vendor-1a4-reset");
    if (!s->initialization_ns || s->initialization_ns > 100000000) {
        error_report("TCPC initialization-ns must be 1..100000000");
        exit(EXIT_FAILURE);
    }
    if (s->local) {
        QDict *identity = qobject_to(QDict, qdict_get(dict, "identity"));
        uint32_t high = tcpc_word(dict, "alarm-high-reset");
        uint32_t low = tcpc_word(dict, "alarm-low-reset");

        s->transition_ns = tcpc_word(dict, "transition-ns");
        if (!identity || qdict_size(identity) != ARRAY_SIZE(identity_keys) ||
            !tcpc_string(dict, "resource-policy",
                         "finite-5v-vconn-sink-force-discharge-alarms") ||
            !tcpc_string(dict, "buffer-policy", "unimplemented-no-packet-io") ||
            !tcpc_string(dict, "compliance-policy",
                         "incomplete-not-usb-if-certified") ||
            !s->transition_ns || s->transition_ns > 100000000 ||
            high > 0x3ff || low > high) {
            error_report("TCPC local profile resource/timing schema invalid");
            exit(EXIT_FAILURE);
        }
        for (unsigned i = 0; i < ARRAY_SIZE(identity_keys); i++) {
            s->identity[i] = tcpc_word(identity, identity_keys[i]);
        }
        if (!s->identity[0] || s->identity[0] >= 0xffff ||
            !s->identity[1] || s->identity[1] >= 0xffff ||
            s->identity[2] != 0x0100 || s->identity[3] != 0x0013 ||
            s->identity[4] != 0x3012 || s->identity[5] != 0x2011 ||
            s->identity[6] != 0x0ccd || s->identity[7] ||
            s->identity[8] || s->identity[9]) {
            error_report("TCPC local identity/revision resource mismatch");
            exit(EXIT_FAILURE);
        }
        s->alarm_reset[0] = high;
        s->alarm_reset[1] = low;
    }
    qobject_unref(object);
}

static uint16_t tcpc_half(EvoFTCPD210 *s, unsigned offset)
{
    return s->registers[offset] | s->registers[offset + 1] << 8;
}

static void tcpc_irq(EvoFTCPD210 *s)
{
    uint16_t enabled = tcpc_half(s, TCPC_ALERT) &
                       tcpc_half(s, TCPC_ALERT_MASK);

    if (s->local) {
        static const uint16_t causes[] = { 2, 0x200, 0x2000, 0x4000 };

        /* Live-low status must not erase an unacknowledged falling edge. */
        for (unsigned i = 0; i < TCPC_PENDING_COUNT; i++) {
            if (!(s->pending[i] & s->registers[TCPC_POWER_MASK + i])) {
                enabled &= ~causes[i];
            }
        }
    }
    qemu_set_irq(s->irq, !!enabled);
}

static void tcpc_latch(EvoFTCPD210 *s, uint16_t cause)
{
    s->registers[TCPC_ALERT] |= cause;
    s->registers[TCPC_ALERT + 1] |= cause >> 8;
}

static void tcpc_status(EvoFTCPD210 *s, unsigned offset, uint8_t value,
                        unsigned group, uint16_t cause)
{
    uint8_t changed = s->registers[offset] ^ value;

    s->registers[offset] = value;
    if (changed) {
        s->pending[group] |= changed;
        tcpc_latch(s, cause);
    }
}

static void tcpc_power(EvoFTCPD210 *s, uint8_t value)
{
    if (s->local) {
        tcpc_status(s, TCPC_POWER, value, TCPC_PENDING_POWER, 2);
        return;
    }
    if ((s->registers[TCPC_POWER] ^ value) & s->registers[TCPC_POWER_MASK]) {
        s->registers[TCPC_ALERT] |= 2;
    }
    s->registers[TCPC_POWER] = value;
}

static void tcpc_initialized(void *opaque)
{
    EvoFTCPD210 *s = opaque;

    if (s->local) {
        tcpc_local_event(s);
    } else {
        tcpc_power(s, s->registers[TCPC_POWER] & ~TCPC_UNINIT);
        tcpc_irq(s);
    }
}

static void tcpc_store_half(EvoFTCPD210 *s, unsigned offset, uint16_t value)
{
    s->registers[offset] = value;
    s->registers[offset + 1] = value >> 8;
}

static void tcpc_local_refresh(EvoFTCPD210 *s)
{
    uint8_t power = s->initialized_at >= 0 ? TCPC_UNINIT : 0;
    /* DRP has no new connection result until a partner is actually found. */
    uint8_t cc = s->registers[TCPC_ROLE] & 0x40 ?
                 s->registers[TCPC_CC] & 0x10 :
                 (s->registers[TCPC_ROLE] & 3) == 2 ? 0x10 : 0;
    uint8_t changed;

    power |= s->detection_enabled ? TCPC_VBUS_DETECT : 0;
    power |= s->detection_enabled && s->vbus_mv >= 4000 ? 4 : 0;
    power |= s->source_enabled ? 0x10 : 0;
    power |= s->vconn_present ? 2 : 0;
    power |= s->sink_enabled && s->vbus_mv ? 1 : 0;
    if ((s->registers[TCPC_POWER] & 4) && !(power & 4) &&
        s->detection_enabled && s->sink_enabled &&
        (s->registers[TCPC_POWER_CONTROL] & 0x10)) {
        tcpc_latch(s, 0x800);
    }
    tcpc_power(s, power);
    tcpc_status(s, TCPC_EXT_STATUS,
                s->initialized_at < 0 && s->detection_enabled &&
                s->vbus_mv < 800, TCPC_PENDING_EXT_STATUS, 0x2000);
    if (s->searching) {
        cc |= 0x20;
    }
    if (s->usb_host_present &&
        ((s->registers[TCPC_ROLE] & 0x40) ||
         (s->registers[TCPC_ROLE] & 3) == 2)) {
        cc = 0x11;
        s->searching = false;
    }
    changed = s->registers[TCPC_CC] ^ cc;
    s->registers[TCPC_CC] = cc;
    if (!(s->registers[TCPC_CONTROL] & 0x40)) {
        changed &= ~0x20;
    }
    if (changed) {
        tcpc_latch(s, 1);
    }
    tcpc_store_half(s, TCPC_VOLTAGE,
                    s->registers[TCPC_POWER_CONTROL] & 0x40 ?
                    0 : s->vbus_mv / 25);
    if (!(s->registers[TCPC_POWER_CONTROL] & 0x20) &&
        s->initialized_at < 0) {
        if (s->vbus_mv > 25 * tcpc_half(s, TCPC_ALARM_HIGH)) {
            tcpc_latch(s, 0x80);
        }
        if (s->vbus_mv < 25 * tcpc_half(s, TCPC_ALARM_LOW)) {
            tcpc_latch(s, 0x100);
        }
    }
}

static void tcpc_local_schedule(EvoFTCPD210 *s)
{
    int64_t next = INT64_MAX;
    int64_t deadlines[] = { s->initialized_at, s->vbus_at, s->vconn_at };

    for (unsigned i = 0; i < ARRAY_SIZE(deadlines); i++) {
        if (deadlines[i] >= 0) {
            next = MIN(next, deadlines[i]);
        }
    }
    if (next == INT64_MAX) {
        timer_del(&s->event);
    } else {
        timer_mod(&s->event, next);
    }
}

static void tcpc_local_targets(EvoFTCPD210 *s, int64_t now)
{
    uint16_t target = s->usb_host_present || s->source_enabled ?
                      TCPC_DEFAULT_MV :
                      (s->discharge_active || s->sink_enabled) ?
                      0 : s->vbus_mv;
    bool vconn = s->registers[TCPC_POWER_CONTROL] & 1;

    if (target == s->vbus_mv) {
        s->vbus_at = -1;
    } else if (target != s->vbus_target || s->vbus_at < 0) {
        s->vbus_at = now + s->transition_ns;
    }
    s->vbus_target = target;
    if (vconn == s->vconn_present) {
        s->vconn_at = -1;
    } else if (vconn != s->vconn_target || s->vconn_at < 0) {
        s->vconn_at = now + s->transition_ns;
    }
    s->vconn_target = vconn;
}

static void tcpc_local_event(void *opaque)
{
    EvoFTCPD210 *s = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    if (s->initialized_at >= 0 && s->initialized_at <= now) {
        s->initialized_at = -1;
    }
    if (s->vbus_at >= 0 && s->vbus_at <= now) {
        s->vbus_mv = s->vbus_target;
        s->vbus_at = -1;
        if (s->vbus_mv < 800) {
            s->discharge_active = false;
        }
    }
    if (s->vconn_at >= 0 && s->vconn_at <= now) {
        s->vconn_present = s->vconn_target;
        s->vconn_at = -1;
    }
    tcpc_local_refresh(s);
    tcpc_irq(s);
    tcpc_local_schedule(s);
}

static MemTxResult tcpc_fail(EvoFTCPD210 *s, hwaddr offset, unsigned size,
                             bool write, MemTxAttrs attrs, const char *reason)
{
    return s->unsupported(s->opaque, TCPC_BASE + offset, size, write,
                          attrs, reason);
}

static const char *tcpc_access(EvoFTCPD210 *s, hwaddr offset, unsigned size,
                               MemTxAttrs attrs)
{
    if ((size != 1 && size != 2 && size != 4) ||
        (offset & (size - 1)) || offset > TCPC_SIZE - size) {
        return "tcpc-width-or-alignment";
    }
    if (attrs.user ||
        (s->secure_only && !attrs.unspecified && !attrs.secure)) {
        return "tcpc-access-policy";
    }
    return NULL;
}

static int tcpc_vendor(hwaddr offset, unsigned size)
{
    for (unsigned i = 0; i < ARRAY_SIZE(vendor_offsets); i++) {
        if (offset >= vendor_offsets[i] &&
            offset + size <= vendor_offsets[i] + 4) {
            return i;
        }
    }
    return -1;
}

static bool tcpc_readable(EvoFTCPD210 *s, hwaddr offset)
{
    if (s->local) {
        switch (offset) {
        case 0 ... 0x0b:
        case 0x10 ... 0x21:
        case 0x24 ... 0x29:
        case TCPC_HEADER: case TCPC_RX_DETECT:
        case 0x72 ... 0x75:
        case TCPC_ALARM_HIGH ... TCPC_ALARM_LOW + 1:
            return true;
        }
    }
    switch (offset) {
    case 0x10 ... 0x15:
    case 0x18 ... 0x1f:
    case 0x70: case 0x71:
        return true;
    default:
        return false;
    }
}

static const char *tcpc_read_reason(hwaddr offset)
{
    if (offset <= 0x0b || (offset >= 0x24 && offset <= 0x29)) {
        return "tcpc-identity-or-capability-unresolved";
    }
    return "tcpc-register-read";
}

static MemTxResult tcpc_read(void *opaque, hwaddr offset, uint64_t *value,
                             unsigned size, MemTxAttrs attrs)
{
    EvoFTCPD210 *s = opaque;
    const char *reason = tcpc_access(s, offset, size, attrs);
    int vendor;

    if (reason) {
        return tcpc_fail(s, offset, size, false, attrs, reason);
    }
    vendor = tcpc_vendor(offset, size);
    if (vendor >= 0) {
        *value = (s->vendor[vendor] >>
                  (8 * (offset - vendor_offsets[vendor]))) &
                 (UINT64_MAX >> (64 - 8 * size));
        return MEMTX_OK;
    }
    for (unsigned i = 0; i < size; i++) {
        if (!tcpc_readable(s, offset + i)) {
            return tcpc_fail(s, offset, size, false, attrs,
                             tcpc_read_reason(offset + i));
        }
    }
    *value = 0;
    for (unsigned i = 0; i < size; i++) {
        uint8_t byte = offset + i < sizeof(s->registers) ?
                       s->registers[offset + i] : 0;

        *value |= (uint64_t)byte << (i * 8);
    }
    return MEMTX_OK;
}

static const char *tcpc_local_byte(hwaddr offset, uint8_t value)
{
    uint8_t mask;

    switch (offset) {
    case 0 ... 0x0b: case 0x24 ... 0x29:
        return "tcpc-immutable-identity";
    case TCPC_ALERT: case TCPC_ALERT_MASK:
        mask = TCPC_LOCAL_ALERTS & 0xff;
        break;
    case TCPC_ALERT + 1: case TCPC_ALERT_MASK + 1:
        mask = TCPC_LOCAL_ALERTS >> 8;
        break;
    case TCPC_POWER_MASK: case TCPC_FAULT_MASK: case TCPC_FAULT:
        return NULL;
    case TCPC_EXT_MASK:
        mask = 1;
        break;
    case TCPC_EXT_ALERT_MASK:
        mask = 0;
        break;
    case TCPC_EXT_ALERT:
        mask = 7;
        break;
    case 0x18:
        mask = 0;
        break;
    case TCPC_CONTROL:
        mask = 0x41;
        break;
    case 0x1b:
        mask = 8;
        break;
    case TCPC_POWER_CONTROL:
        mask = 0x77;
        break;
    case TCPC_ROLE:
        if (value != 5 && value != 10 && value != 15 &&
            value != 0x45 && value != 0x4a) {
            return "tcpc-role-unsupported";
        }
        return NULL;
    case TCPC_HEADER:
        if ((value & 0xf0) || (value & 6) == 6) {
            return "tcpc-header-unsupported";
        }
        return NULL;
    case TCPC_RX_DETECT:
        mask = 0x27;
        break;
    case TCPC_COMMAND:
        switch (value) {
        case 0x22: case 0x33: case 0x44: case 0x55:
        case 0x66: case 0x77: case 0x99:
            return NULL;
        default:
            return "tcpc-command-unsupported";
        }
    case TCPC_ALARM_HIGH: case TCPC_ALARM_LOW:
    case 0x72: case 0x74:
        return NULL;
    case TCPC_ALARM_HIGH + 1: case TCPC_ALARM_LOW + 1:
    case 0x73: case 0x75:
        mask = 3;
        break;
    default:
        return "tcpc-register-write";
    }
    return value & ~mask ? "tcpc-register-bits" : NULL;
}

static const char *tcpc_local_preflight(EvoFTCPD210 *s, hwaddr offset,
                                        uint64_t value, unsigned size,
                                        int64_t now)
{
    uint8_t power = s->registers[TCPC_POWER_CONTROL];
    uint8_t role = s->registers[TCPC_ROLE];
    uint8_t command = offset == TCPC_COMMAND ? value : 0;
    bool rising_discharge;

    for (unsigned i = 0; i < size; i++) {
        const char *reason = tcpc_local_byte(offset + i, value >> (8 * i));

        if (reason) {
            return reason;
        }
        if (offset + i == TCPC_POWER_CONTROL) {
            power = value >> (8 * i);
        } else if (offset + i == TCPC_ROLE) {
            role = value >> (8 * i);
        }
    }
    rising_discharge = (power & 4) &&
                       !(s->registers[TCPC_POWER_CONTROL] & 4);
    if ((rising_discharge && s->source_enabled) ||
        (command == 0x77 && (s->sink_enabled || s->discharge_active ||
                            (!(role & 0x40) && (role & 3) != 1))) ||
        (command == 0x55 && (s->source_enabled ||
                            (!(role & 0x40) && (role & 3) != 2))) ||
        (command == 0x99 && !(power & 0x10) && (role & 3) == 3)) {
        return "tcpc-power-role-conflict";
    }
    if (now >= INT64_MAX - s->transition_ns) {
        return "tcpc-clock-overflow";
    }
    return NULL;
}

static void tcpc_local_commit(EvoFTCPD210 *s, hwaddr offset, uint64_t value,
                               unsigned size, int64_t now)
{
    uint8_t old_role = s->registers[TCPC_ROLE];
    uint8_t old_power = s->registers[TCPC_POWER_CONTROL];

    for (unsigned i = 0; i < size; i++) {
        unsigned at = offset + i;
        uint8_t byte = value >> (8 * i);

        switch (at) {
        case TCPC_ALERT:
            s->registers[at] &= ~byte;
            if (byte & 2) {
                s->pending[TCPC_PENDING_POWER] = 0;
            }
            break;
        case TCPC_ALERT + 1:
            s->registers[at] &= ~byte;
            if (byte & 2) {
                s->pending[TCPC_PENDING_FAULT] = 0;
            }
            if (byte & 0x20) {
                s->pending[TCPC_PENDING_EXT_STATUS] = 0;
            }
            if (byte & 0x40) {
                s->pending[TCPC_PENDING_EXT_ALERT] = 0;
            }
            break;
        case TCPC_FAULT:
            s->registers[at] &= ~byte;
            s->pending[TCPC_PENDING_FAULT] &= ~byte;
            break;
        case TCPC_EXT_ALERT:
            s->registers[at] &= ~byte;
            s->pending[TCPC_PENDING_EXT_ALERT] &= ~byte;
            break;
        case TCPC_COMMAND:
            switch (byte) {
            case 0x22:
                s->detection_enabled = false;
                break;
            case 0x33:
                s->detection_enabled = true;
                break;
            case 0x44:
                s->sink_enabled = false;
                break;
            case 0x55:
                s->sink_enabled = true;
                s->detection_enabled = true;
                break;
            case 0x66:
                s->source_enabled = false;
                break;
            case 0x77:
                s->source_enabled = true;
                break;
            case 0x99:
                if (!(s->registers[TCPC_POWER_CONTROL] & 0x10)) {
                    s->searching = true;
                }
                break;
            }
            break;
        default:
            s->registers[at] = byte;
            break;
        }
    }
    if (old_role != s->registers[TCPC_ROLE]) {
        s->searching = false;
    }
    if (!(s->registers[TCPC_POWER_CONTROL] & 4)) {
        s->discharge_active = false;
    } else if (!(old_power & 4)) {
        s->discharge_active = s->vbus_mv >= 800;
    }
    tcpc_local_targets(s, now);
    tcpc_local_refresh(s);
    if (s->usb_host_present && s->usb_observations++ < 64) {
        fprintf(stderr, "EVO_USB_TYPEC {\"role\":%u,\"cc\":%u,"
                "\"power\":%u,\"vbus_mv\":%u,\"control\":%u}\n",
                s->registers[TCPC_ROLE], s->registers[TCPC_CC],
                s->registers[TCPC_POWER], s->vbus_mv,
                s->registers[TCPC_POWER_CONTROL]);
    }
    tcpc_irq(s);
    tcpc_local_schedule(s);
}

static const char *tcpc_write_byte(hwaddr offset, uint8_t value)
{
    uint8_t mask;

    switch (offset) {
    case 0x10: case 0x12:
        mask = TCPC_ALERT_SUPPORTED & 0xff;
        break;
    case 0x11: case 0x13:
        mask = TCPC_ALERT_SUPPORTED >> 8;
        break;
    case TCPC_POWER_MASK:
        mask = TCPC_UNINIT | TCPC_VBUS_DETECT;
        break;
    case TCPC_FAULT_MASK: case TCPC_FAULT:
        mask = 0x80;
        break;
    case 0x18: case 0x19: case 0x1b: case 0x1c:
        /* No orientation, VCONN, discharge, BIST or fault-control engine. */
        mask = 0;
        break;
    case TCPC_ROLE:
        if ((value & 0x80) || (value & 3) == 0 ||
            (value & 3) != ((value >> 2) & 3) ||
            ((value & 0x40) && (value & 3) == 3) ||
            ((value >> 4) & 3) == 3) {
            return "tcpc-role-unsupported";
        }
        return NULL;
    case TCPC_COMMAND:
        if (value == 0x22 || value == 0x33 || value == 0x44 ||
            value == 0x66 || value == 0x99) {
            return NULL;
        }
        return "tcpc-command-unsupported";
    default:
        return "tcpc-register-write";
    }
    return value & ~mask ? "tcpc-register-bits" : NULL;
}

static void tcpc_commit_byte(EvoFTCPD210 *s, hwaddr offset, uint8_t value)
{
    switch (offset) {
    case 0x10: case 0x11: case TCPC_FAULT:
        s->registers[offset] &= ~value;
        break;
    case TCPC_ROLE:
        s->registers[offset] = value;
        s->registers[TCPC_CC] = (value & 3) == 2 ? 0x10 : 0;
        break;
    case TCPC_COMMAND:
        switch (value) {
        case 0x22:
            tcpc_power(s, s->registers[TCPC_POWER] & ~TCPC_VBUS_DETECT);
            break;
        case 0x33:
            tcpc_power(s, s->registers[TCPC_POWER] | TCPC_VBUS_DETECT);
            break;
        case 0x99:
            if (s->registers[TCPC_ROLE] & 0x40) {
                s->registers[TCPC_CC] = 0x20;
            }
            break;
        }
        break;
    default:
        s->registers[offset] = value;
        break;
    }
}

static MemTxResult tcpc_write(void *opaque, hwaddr offset, uint64_t value,
                              unsigned size, MemTxAttrs attrs)
{
    EvoFTCPD210 *s = opaque;
    const char *reason = tcpc_access(s, offset, size, attrs);
    int vendor;

    if (reason) {
        return tcpc_fail(s, offset, size, true, attrs, reason);
    }
    vendor = tcpc_vendor(offset, size);
    if (vendor >= 0) {
        unsigned shift = 8 * (offset - vendor_offsets[vendor]);
        uint32_t mask = (UINT64_MAX >> (64 - 8 * size)) << shift;
        uint32_t next = (s->vendor[vendor] & ~mask) |
                        (((uint32_t)value << shift) & mask);

        if ((next ^ s->vendor[vendor]) & ~vendor_masks[vendor]) {
            return tcpc_fail(s, offset, size, true, attrs,
                             "tcpc-vendor-unmodeled-bits");
        }
        s->vendor[vendor] = next;
        return MEMTX_OK;
    }
    if (s->local) {
        int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

        reason = tcpc_local_preflight(s, offset, value, size, now);
        if (reason) {
            return tcpc_fail(s, offset, size, true, attrs, reason);
        }
        tcpc_local_commit(s, offset, value, size, now);
        return MEMTX_OK;
    }
    /* Preflight every byte before W1C, mask, command or IRQ side effects. */
    for (unsigned i = 0; i < size; i++) {
        reason = tcpc_write_byte(offset + i, value >> (8 * i));
        if (reason) {
            return tcpc_fail(s, offset, size, true, attrs, reason);
        }
    }
    for (unsigned i = 0; i < size; i++) {
        tcpc_commit_byte(s, offset + i, value >> (8 * i));
    }
    tcpc_irq(s);
    return MEMTX_OK;
}

static const MemoryRegionOps tcpc_ops = {
    .read_with_attrs = tcpc_read,
    .write_with_attrs = tcpc_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

bool evo_ftcpd210_supports_usb_host(EvoFTCPD210 *s)
{
    return s && s->local;
}

void evo_ftcpd210_usb_host(EvoFTCPD210 *s, bool present)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    assert(s && s->local);
    s->usb_host_present = present;
    tcpc_local_targets(s, now);
    tcpc_local_refresh(s);
    tcpc_irq(s);
    tcpc_local_schedule(s);
}

void evo_ftcpd210_reset(EvoFTCPD210 *s)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    timer_del(&s->event);
    if (now >= INT64_MAX - s->initialization_ns) {
        error_report("TCPC virtual clock overflow at reset");
        exit(EXIT_FAILURE);
    }
    memset(s->registers, 0, sizeof(s->registers));
    memcpy(s->vendor, s->vendor_reset, sizeof(s->vendor));
    s->registers[TCPC_ROLE] = 0x0f;
    s->registers[TCPC_POWER] = TCPC_UNINIT;
    if (s->local) {
        memset(s->pending, 0, sizeof(s->pending));
        s->source_enabled = false;
        s->sink_enabled = false;
        s->vconn_present = s->vconn_target = false;
        s->discharge_active = false;
        s->searching = false;
        s->detection_enabled = true;
        s->vbus_mv = s->vbus_target = s->usb_host_present ? TCPC_DEFAULT_MV : 0;
        s->initialized_at = now + s->initialization_ns;
        s->vbus_at = s->vconn_at = -1;
        for (unsigned i = 0; i < ARRAY_SIZE(identity_offsets); i++) {
            if (i < 8) {
                tcpc_store_half(s, identity_offsets[i], s->identity[i]);
            } else {
                s->registers[identity_offsets[i]] = s->identity[i];
            }
        }
        s->registers[TCPC_POWER] |= TCPC_VBUS_DETECT;
        s->registers[TCPC_POWER_CONTROL] = 0x60;
        s->registers[TCPC_FAULT] = 0x80;
        s->registers[TCPC_FAULT_MASK] = 0x80;
        s->pending[TCPC_PENDING_FAULT] = 0x80;
        tcpc_latch(s, 0x200);
        tcpc_store_half(s, TCPC_ALARM_HIGH, s->alarm_reset[0]);
        tcpc_store_half(s, TCPC_ALARM_LOW, s->alarm_reset[1]);
    }
    tcpc_irq(s);
    timer_mod(&s->event, now + s->initialization_ns);
}

EvoFTCPD210 *evo_ftcpd210_create(Object *owner, MemoryRegion *memory,
                               const char *profile, qemu_irq irq,
                               EvoTCPCUnsupported unsupported, void *opaque)
{
    EvoFTCPD210 *s = g_new0(EvoFTCPD210, 1);

    s->unsupported = unsupported;
    s->opaque = opaque;
    s->irq = irq;
    tcpc_profile(s, profile);
    error_setg(&s->migration_blocker,
               "experimental FTCPD210 disconnected state cannot be migrated");
    migrate_add_blocker(&s->migration_blocker, &error_fatal);
    timer_init_ns(&s->event, QEMU_CLOCK_VIRTUAL, tcpc_initialized, s);
    memory_region_init_io(&s->mmio, owner, &tcpc_ops, s, "evo.ftcpd210",
                          TCPC_SIZE);
    memory_region_add_subregion(memory, TCPC_BASE, &s->mmio);
    evo_ftcpd210_reset(s);
    fprintf(stderr, "EVO_PROFILE {\"device\":\"tcpc\",\"kind\":\"%s\","
            "\"hardware_values_verified\":false}\n",
            s->local ? "local-software-tcpci-startup-v1" :
                       "virtual-ftcpd210-disconnected-v1");
    if (s->local) {
        fprintf(stderr, "EVO_MODEL {\"device\":\"tcpc\","
                "\"contract\":\"local-software-TCPCI-startup-subset\","
                "\"irq\":28,\"initialization_ns\":%u,\"transition_ns\":%u,"
                "\"identity_policy\":\"local-unassigned-software-only\","
                "\"identity\":[%u,%u,%u,%u,%u,%u,%u,%u,%u,%u],"
                "\"usb_if_assigned\":false,\"usb_if_certified\":false,"
                "\"pd_policy\":\"startup-registers-only-no-packets\","
                "\"buffer_policy\":\"unimplemented-no-packet-io\","
                "\"external_vbus\":false,\"external_peer\":false,"
                "\"default_source_mv\":5000,\"initial_vbus_mv\":0,"
                "\"floating_bus_policy\":\"hold-until-load-or-discharge\","
                "\"auto_discharge_policy\":\"sink-fall-no-external-cc-edges\","
                "\"alarm_reset\":[%u,%u],"
                "\"vendor_policy\":\"audited-rmw-storage-only\","
                "\"vendor_reset\":[%u,%u,%u],\"access_policy\":\"%s\","
                "\"hardware_verified\":false,"
                "\"hardware_acceptance_eligible\":false}\n",
                s->initialization_ns, s->transition_ns,
                s->identity[0], s->identity[1], s->identity[2],
                s->identity[3], s->identity[4], s->identity[5],
                s->identity[6], s->identity[7], s->identity[8], s->identity[9],
                s->alarm_reset[0], s->alarm_reset[1],
                s->vendor_reset[0], s->vendor_reset[1], s->vendor_reset[2],
                s->secure_only ? "secure-privileged" :
                                 "secure-and-nonsecure-privileged");
        return s;
    }
    fprintf(stderr, "EVO_MODEL {\"device\":\"tcpc\","
            "\"contract\":\"FTCPD210-TCPCI-pre-identity-slice\","
            "\"irq\":28,\"initialization_ns\":%u,"
            "\"connector\":\"cc-open-no-vbus-no-partner\","
            "\"identity_policy\":\"unsupported\",\"pd_policy\":\"unsupported\","
            "\"vendor_policy\":\"audited-rmw-storage-only\","
            "\"vendor_reset\":[%u,%u,%u],\"access_policy\":\"%s\","
            "\"hardware_verified\":false,"
            "\"hardware_acceptance_eligible\":false}\n",
            s->initialization_ns, s->vendor_reset[0], s->vendor_reset[1],
            s->vendor_reset[2], s->secure_only ? "secure-privileged" :
            "secure-and-nonsecure-privileged");
    return s;
}

static void tcpc_free(EvoFTCPD210 *s)
{
    g_free(s);
}

void evo_ftcpd210_destroy(EvoFTCPD210 *s)
{
    timer_del(&s->event);
    timer_deinit(&s->event);
    migrate_del_blocker(&s->migration_blocker);
    if (s->mmio.container) {
        memory_region_del_subregion(s->mmio.container, &s->mmio);
    }
    object_unparent(OBJECT(&s->mmio));
    call_rcu(s, tcpc_free, rcu);
}

/*
 * Explicit virtual FTRTC011-compatible RTC.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Register/rollover/W1C reference: Faraday Technology, Kuo-Jung (Dante) Su,
 * GPLv2 QEMU patch, 2013-01-25:
 * https://lists.nongnu.org/archive/html/qemu-devel/2013-01/msg04682.html
 * Original implementation here adds finite synchronization and strict access.
 * No physical reset, oscillator timing or TI interrupt wiring is asserted.
 */
#include "qemu/osdep.h"
#include "evo-ftrtc011.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "qobject/qnum.h"
#include "migration/blocker.h"

#define RTC_BASE 0x40102000
#define RTC_NS UINT64_C(1000000000)
#define RTC_DAY 86400u
#define RTC_DAYS 32768u
#define RTC_CONTROL_MASK 0xbfu
#define RTC_IRQ_MASK 0x1fu
#define RTC_HZ 32768u

struct EvoFTRTC011 {
    struct rcu_head rcu;
    MemoryRegion mmio;
    QEMUTimer event;
    Error *migration_blocker;
    EvoRTCUnsupported unsupported;
    void *opaque;
    qemu_irq irq;
    uint32_t reset_control;
    uint32_t reset_isr;
    uint32_t reset_alarm[3];
    uint32_t epoch;
    uint32_t initial_cycles;
    uint32_t sync_cycles;
    uint32_t control;
    uint32_t shadow_control;
    uint32_t isr;
    uint32_t alarm[3];
    uint32_t shadow_alarm[3];
    uint32_t seconds;
    uint64_t phase;
    int64_t timestamp;
    int64_t pending[5];
    bool secure_only;
};

static uint32_t rtc_word(QDict *dict, const char *key)
{
    QNum *number = qobject_to(QNum, qdict_get(dict, key));
    uint64_t value;

    if (!number || !qnum_get_try_uint(number, &value) || value > UINT32_MAX) {
        error_report("RTC profile requires unsigned integer %s", key);
        exit(EXIT_FAILURE);
    }
    return value;
}

static bool rtc_string(QDict *dict, const char *key, const char *expected)
{
    return g_strcmp0(qdict_get_try_str(dict, key), expected) == 0;
}

static void rtc_profile(EvoFTRTC011 *s, const char *path)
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
        error_report("RTC profile must be a regular JSON file <=8192 bytes");
        exit(EXIT_FAILURE);
    }
    object = qobject_from_json(text, &error_fatal);
    dict = qobject_to(QDict, object);
    if (!dict || qdict_size(dict) != 14 ||
        !rtc_string(dict, "kind", "virtual-ftrtc011-v1") ||
        !rtc_string(dict, "clock-source", "qemu-virtual") ||
        !rtc_string(dict, "refresh-policy", "retain-bit-live-current") ||
        !(rtc_string(dict, "access-policy",
                     "secure-and-nonsecure-privileged") ||
          rtc_string(dict, "access-policy", "secure-privileged")) ||
        rtc_word(dict, "clock-hz") != RTC_HZ ||
        rtc_word(dict, "day-modulus") != RTC_DAYS) {
        error_report("unsupported explicit RTC profile schema or policy");
        exit(EXIT_FAILURE);
    }
    s->secure_only = rtc_string(dict, "access-policy", "secure-privileged");
    s->epoch = rtc_word(dict, "epoch-seconds");
    s->sync_cycles = rtc_word(dict, "sync-cycles");
    s->initial_cycles = rtc_word(dict, "initial-sync-cycles");
    s->reset_control = rtc_word(dict, "reset-control");
    s->reset_isr = rtc_word(dict, "reset-isr");
    s->reset_alarm[0] = rtc_word(dict, "alarm-seconds");
    s->reset_alarm[1] = rtc_word(dict, "alarm-minutes");
    s->reset_alarm[2] = rtc_word(dict, "alarm-hours");
    if (s->epoch >= (uint64_t)RTC_DAYS * RTC_DAY ||
        !s->sync_cycles || s->sync_cycles > RTC_HZ ||
        s->initial_cycles > RTC_HZ ||
        (s->reset_control & ~RTC_CONTROL_MASK) ||
        (s->reset_isr & ~RTC_IRQ_MASK) ||
        s->reset_alarm[0] >= 60 || s->reset_alarm[1] >= 60 ||
        s->reset_alarm[2] >= 24) {
        error_report("RTC profile value outside supported virtual contract");
        exit(EXIT_FAILURE);
    }
    qobject_unref(object);
}

static int64_t rtc_latency(uint32_t cycles)
{
    return ((uint64_t)cycles * RTC_NS + RTC_HZ - 1) / RTC_HZ;
}

static void rtc_irq(EvoFTRTC011 *s)
{
    qemu_set_irq(s->irq, !!(s->isr & (s->control >> 1) & RTC_IRQ_MASK));
}

static uint32_t rtc_alarm_distance(EvoFTRTC011 *s)
{
    uint32_t target = s->alarm[0] + 60 * s->alarm[1] + 3600 * s->alarm[2];
    uint32_t distance = (target + RTC_DAY - s->seconds % RTC_DAY) % RTC_DAY;

    return distance ? distance : RTC_DAY;
}

static void rtc_count_to(EvoFTRTC011 *s, int64_t now)
{
    uint64_t delta;
    static const uint32_t periods[] = { 1, 60, 3600, RTC_DAY };

    if (!(s->control & 1)) {
        s->timestamp = now;
        return;
    }
    delta = s->phase + (now - s->timestamp);
    s->phase = delta % RTC_NS;
    delta /= RTC_NS;
    s->timestamp = now;
    if (!delta) {
        return;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(periods); i++) {
        if ((s->control & (2u << i)) &&
            delta >= periods[i] - s->seconds % periods[i]) {
            s->isr |= 1u << i;
        }
    }
    if ((s->control & 0x20) && delta >= rtc_alarm_distance(s)) {
        s->isr |= 0x10;
    }
    s->seconds = (s->seconds + delta) % ((uint64_t)RTC_DAYS * RTC_DAY);
}

/* At most five pending writes; late callbacks never iterate elapsed seconds. */
static void rtc_advance(EvoFTRTC011 *s, int64_t now)
{
    for (;;) {
        int64_t earliest = INT64_MAX;

        for (unsigned i = 0; i < ARRAY_SIZE(s->pending); i++) {
            if (s->pending[i] >= 0) {
                earliest = MIN(earliest, s->pending[i]);
            }
        }
        if (earliest == INT64_MAX || earliest > now) {
            break;
        }
        rtc_count_to(s, earliest);
        for (unsigned i = 0; i < ARRAY_SIZE(s->pending); i++) {
            if (s->pending[i] != earliest) {
                continue;
            }
            s->pending[i] = -1;
            if (i < 3) {
                s->alarm[i] = s->shadow_alarm[i];
            } else if (i == 3) {
                s->control = s->shadow_control;
            }
        }
    }
    rtc_count_to(s, now);
    rtc_irq(s);
}

static void rtc_schedule(EvoFTRTC011 *s)
{
    int64_t deadline = INT64_MAX;
    static const uint32_t periods[] = { 1, 60, 3600, RTC_DAY };

    for (unsigned i = 0; i < ARRAY_SIZE(s->pending); i++) {
        if (s->pending[i] >= 0) {
            deadline = MIN(deadline, s->pending[i]);
        }
    }
    if (s->control & 1) {
        uint32_t distance = UINT32_MAX;
        uint32_t enabled = (s->control >> 1) & ~s->isr;

        for (unsigned i = 0; i < ARRAY_SIZE(periods); i++) {
            if (enabled & (1u << i)) {
                distance = MIN(distance,
                               periods[i] - s->seconds % periods[i]);
            }
        }
        if (enabled & 0x10) {
            distance = MIN(distance, rtc_alarm_distance(s));
        }
        if (distance != UINT32_MAX) {
            uint64_t delay = (uint64_t)distance * RTC_NS - s->phase;

            if (delay < INT64_MAX - s->timestamp) {
                deadline = MIN(deadline, s->timestamp + (int64_t)delay);
            }
        }
    }
    if (deadline == INT64_MAX) {
        timer_del(&s->event);
    } else {
        timer_mod(&s->event, deadline);
    }
}

static void rtc_event(void *opaque)
{
    EvoFTRTC011 *s = opaque;

    rtc_advance(s, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    rtc_schedule(s);
}

static MemTxResult rtc_fail(EvoFTRTC011 *s, hwaddr offset, unsigned size,
                            bool write, MemTxAttrs attrs, const char *reason)
{
    return s->unsupported(s->opaque, RTC_BASE + offset, size, write,
                          attrs, reason);
}

static bool rtc_access(EvoFTRTC011 *s, MemTxAttrs attrs)
{
    return !attrs.user &&
           (attrs.unspecified || !s->secure_only || attrs.secure);
}

static MemTxResult rtc_read(void *opaque, hwaddr offset, uint64_t *value,
                            unsigned size, MemTxAttrs attrs)
{
    EvoFTRTC011 *s = opaque;

    if (size != 4 || (offset & 3)) {
        return rtc_fail(s, offset, size, false, attrs,
                         "rtc-width-or-alignment");
    }
    if (!rtc_access(s, attrs)) {
        return rtc_fail(s, offset, size, false, attrs, "rtc-access-policy");
    }
    rtc_event(s);
    switch (offset) {
    case 0x00:
        *value = s->seconds % 60;
        break;
    case 0x04:
        *value = s->seconds / 60 % 60;
        break;
    case 0x08:
        *value = s->seconds / 3600 % 24;
        break;
    case 0x0c:
        *value = s->seconds / RTC_DAY;
        break;
    case 0x10: case 0x14: case 0x18:
        *value = s->shadow_alarm[(offset - 0x10) / 4];
        break;
    case 0x20:
        *value = s->shadow_control;
        break;
    case 0x34:
        *value = s->isr;
        break;
    case 0x40:
        *value = 0;
        for (unsigned i = 0; i < ARRAY_SIZE(s->pending); i++) {
            if (s->pending[i] >= 0) {
                *value |= i == 4 ? 0x100 : 1u << i;
            }
        }
        break;
    case 0x44:
        *value = (s->seconds / RTC_DAY << 17) |
                 (s->seconds / 3600 % 24 << 12) |
                 (s->seconds / 60 % 60 << 6) | (s->seconds % 60);
        break;
    default:
        return rtc_fail(s, offset, size, false, attrs, "rtc-register-read");
    }
    return MEMTX_OK;
}

static MemTxResult rtc_write(void *opaque, hwaddr offset, uint64_t value,
                             unsigned size, MemTxAttrs attrs)
{
    EvoFTRTC011 *s = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    int index;

    if (size != 4 || (offset & 3)) {
        return rtc_fail(s, offset, size, true, attrs, "rtc-width-or-alignment");
    }
    if (!rtc_access(s, attrs)) {
        return rtc_fail(s, offset, size, true, attrs, "rtc-access-policy");
    }
    rtc_advance(s, now);
    switch (offset) {
    case 0x10: case 0x14: case 0x18:
        if (value >= (offset == 0x18 ? 24 : 60)) {
            return rtc_fail(s, offset, size, true, attrs, "rtc-alarm-range");
        }
        index = (offset - 0x10) / 4;
        s->shadow_alarm[index] = value;
        break;
    case 0x20:
        if (value & ~RTC_CONTROL_MASK) {
            return rtc_fail(s, offset, size, true, attrs, "rtc-control-bits");
        }
        index = 3;
        s->shadow_control = value;
        break;
    case 0x34:
        if (value & ~RTC_IRQ_MASK) {
            return rtc_fail(s, offset, size, true, attrs, "rtc-isr-bits");
        }
        s->isr &= ~value;
        rtc_irq(s);
        rtc_schedule(s);
        return MEMTX_OK;
    default:
        return rtc_fail(s, offset, size, true, attrs, "rtc-register-write");
    }
    /* Latest write wins; APB readback stays coherent while synchronizing. */
    if (now >= INT64_MAX - rtc_latency(s->sync_cycles)) {
        return rtc_fail(s, offset, size, true, attrs, "rtc-clock-overflow");
    }
    s->pending[index] = now + rtc_latency(s->sync_cycles);
    rtc_schedule(s);
    return MEMTX_OK;
}

static const MemoryRegionOps rtc_ops = {
    .read_with_attrs = rtc_read,
    .write_with_attrs = rtc_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

void evo_ftrtc011_reset(EvoFTRTC011 *s)
{
    timer_del(&s->event);
    s->timestamp = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    s->phase = 0;
    s->seconds = s->epoch;
    s->control = s->shadow_control = s->reset_control;
    s->isr = s->reset_isr;
    memcpy(s->alarm, s->reset_alarm, sizeof(s->alarm));
    memcpy(s->shadow_alarm, s->reset_alarm, sizeof(s->alarm));
    for (unsigned i = 0; i < ARRAY_SIZE(s->pending); i++) {
        s->pending[i] = -1;
    }
    if (s->initial_cycles) {
        int64_t delay = rtc_latency(s->initial_cycles);

        if (s->timestamp >= INT64_MAX - delay) {
            error_report("RTC virtual clock overflow at reset");
            exit(EXIT_FAILURE);
        }
        s->pending[4] = s->timestamp + delay;
    }
    rtc_irq(s);
    rtc_schedule(s);
}

EvoFTRTC011 *evo_ftrtc011_create(Object *owner, MemoryRegion *memory,
                               const char *profile, qemu_irq irq,
                               EvoRTCUnsupported unsupported, void *opaque)
{
    EvoFTRTC011 *s = g_new0(EvoFTRTC011, 1);

    s->unsupported = unsupported;
    s->opaque = opaque;
    s->irq = irq;
    rtc_profile(s, profile);
    error_setg(&s->migration_blocker,
               "experimental FTRTC011 synchronization cannot be migrated");
    migrate_add_blocker(&s->migration_blocker, &error_fatal);
    timer_init_ns(&s->event, QEMU_CLOCK_VIRTUAL, rtc_event, s);
    memory_region_init_io(&s->mmio, owner, &rtc_ops, s,
                          "evo.ftrtc011", 0x1000);
    memory_region_add_subregion(memory, RTC_BASE, &s->mmio);
    evo_ftrtc011_reset(s);
    fprintf(stderr, "EVO_PROFILE {\"device\":\"rtc\","
            "\"kind\":\"virtual-ftrtc011-v1\","
            "\"hardware_values_verified\":false}\n");
    fprintf(stderr, "EVO_MODEL {\"device\":\"rtc\","
            "\"contract\":\"FTRTC011-compatible\","
            "\"clock_source\":\"qemu-virtual\",\"clock_hz\":32768,"
            "\"sync_cycles\":%u,\"initial_sync_cycles\":%u,"
            "\"epoch_seconds\":%u,\"day_modulus\":32768,"
            "\"reset_control\":%u,\"reset_isr\":%u,"
            "\"reset_alarm\":[%u,%u,%u],"
            "\"access_policy\":\"%s\","
            "\"refresh_policy\":\"retain-bit-live-current\","
            "\"irq\":15,\"hardware_verified\":false}\n",
            s->sync_cycles, s->initial_cycles, s->epoch,
            s->reset_control, s->reset_isr,
            s->reset_alarm[0], s->reset_alarm[1], s->reset_alarm[2],
            s->secure_only ? "secure-privileged" :
                             "secure-and-nonsecure-privileged");
    return s;
}

static void rtc_free(EvoFTRTC011 *s)
{
    g_free(s);
}

void evo_ftrtc011_destroy(EvoFTRTC011 *s)
{
    timer_del(&s->event);
    timer_deinit(&s->event);
    migrate_del_blocker(&s->migration_blocker);
    if (s->mmio.container) {
        memory_region_del_subregion(s->mmio.container, &s->mmio);
    }
    object_unparent(OBJECT(&s->mmio));
    call_rcu(s, rtc_free, rcu);
}

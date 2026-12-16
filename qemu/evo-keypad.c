/*
 * Independently implemented firmware-observed virtual keypad and ON inputs.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Platform 0x15DD78 initializes this block; 0x10D960 reads matrix snapshots.
 * Timing fields and W1C are compatibility hypotheses, not silicon facts.
 */
#include "qemu/osdep.h"
#include "evo-keypad.h"
#include "hw/core/qdev.h"
#include "hw/core/loader.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "qobject/qnum.h"
#include "ui/input.h"

#define TYPE_EVO_KEYPAD "evo-keypad"
#define KEYPAD_BASE 0x40103000
#define MIN_FRAME_NS 1000

struct EvoKeypad {
    DeviceState parent_obj;
    MemoryRegion mmio;
    QEMUTimer timer;
    qemu_irq scan_irq;
    qemu_irq on_irq;
    EvoKeypadUnsupported unsupported;
    void *opaque;
    uint32_t clock_hz;
    uint32_t initial[4];
    uint32_t control;
    uint32_t dimensions;
    uint32_t status;
    uint32_t mask;
    uint16_t external[8];
    uint16_t held[8];
    uint16_t rows[8];
    uint8_t host_scan[Q_KEY_CODE__MAX];
    QemuInputHandlerState *input;
    bool shift[2];
    bool external_on;
    bool on;
    bool allow_ns;
    bool legacy_french_keys;
};

static void keypad_irq(EvoKeypad *s)
{
    qemu_set_irq(s->scan_irq, !!(s->status & s->mask));
}

static uint64_t keypad_period(EvoKeypad *s, uint32_t control)
{
    uint64_t cycles = 8 * ((control >> 2) & 0x3fff) + (control >> 16);

    return (cycles * NANOSECONDS_PER_SECOND + s->clock_hz - 1) / s->clock_hz;
}

static void keypad_rearm(EvoKeypad *s)
{
    timer_del(&s->timer);
    if (s->control & 2) {
        timer_mod(&s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  keypad_period(s, s->control));
    }
}

static void keypad_scan(void *opaque)
{
    EvoKeypad *s = opaque;
    bool changed = memcmp(s->rows, s->held, sizeof(s->rows)) != 0;

    memcpy(s->rows, s->held, sizeof(s->rows));
    s->status |= 1 | (changed ? 2 : 0);
    keypad_irq(s);
    if (s->control & 1) {
        keypad_rearm(s);
    }
}

static void keypad_update_inputs(EvoKeypad *s)
{
    bool on = s->external_on;

    memcpy(s->held, s->external, sizeof(s->held));
    for (unsigned i = 0; i < ARRAY_SIZE(s->host_scan); i++) {
        unsigned scan = s->host_scan[i];

        if (scan == 16) {
            on = true;
        } else if (scan) {
            s->held[(scan - 1) / 8] |= 1u << ((scan - 1) % 8);
        }
    }
    if (s->on != on) {
        s->on = on;
        qemu_set_irq(s->on_irq, on);
    }
}

static void keypad_matrix(void *opaque, int n, int level)
{
    EvoKeypad *s = opaque;
    uint16_t bit = 1u << (n % 8);
    unsigned row = n / 8;

    if (level) {
        s->external[row] |= bit;
    } else {
        s->external[row] &= ~bit;
    }
    keypad_update_inputs(s);
}

static void keypad_on(void *opaque, int n, int level)
{
    EvoKeypad *s = opaque;

    s->external_on = !!level;
    /*
     * Pinned ARMv7M NVIC keeps inactive held-level IRQs pending across ICPR
     * writes (R_CVJS), including while disabled. No periodic pulse is needed.
     */
    keypad_update_inputs(s);
}

static uint8_t keypad_host_scan(unsigned qcode, bool shift)
{
    static const uint8_t scans[Q_KEY_CODE__MAX] = {
        [Q_KEY_CODE_DOWN] = 1, [Q_KEY_CODE_LEFT] = 2,
        [Q_KEY_CODE_RIGHT] = 3, [Q_KEY_CODE_UP] = 4,
        [Q_KEY_CODE_RET] = 9, [Q_KEY_CODE_KP_ENTER] = 9,
        [Q_KEY_CODE_EQUAL] = 9, [Q_KEY_CODE_G] = 10,
        [Q_KEY_CODE_KP_ADD] = 11, [Q_KEY_CODE_MINUS] = 12,
        [Q_KEY_CODE_KP_SUBTRACT] = 12, [Q_KEY_CODE_ASTERISK] = 13,
        [Q_KEY_CODE_KP_MULTIPLY] = 13, [Q_KEY_CODE_SLASH] = 14,
        [Q_KEY_CODE_KP_DIVIDE] = 14, [Q_KEY_CODE_ESC] = 15,
        [Q_KEY_CODE_HOME] = 16, [Q_KEY_CODE_F9] = 16,
        [Q_KEY_CODE_3] = 18, [Q_KEY_CODE_KP_3] = 18,
        [Q_KEY_CODE_6] = 19, [Q_KEY_CODE_KP_6] = 19,
        [Q_KEY_CODE_9] = 20, [Q_KEY_CODE_KP_9] = 20,
        [Q_KEY_CODE_T] = 22, [Q_KEY_CODE_V] = 23,
        [Q_KEY_CODE_DOT] = 25, [Q_KEY_CODE_KP_DECIMAL] = 25,
        [Q_KEY_CODE_2] = 26, [Q_KEY_CODE_KP_2] = 26,
        [Q_KEY_CODE_5] = 27, [Q_KEY_CODE_KP_5] = 27,
        [Q_KEY_CODE_8] = 28, [Q_KEY_CODE_KP_8] = 28,
        [Q_KEY_CODE_C] = 30, [Q_KEY_CODE_P] = 31,
        [Q_KEY_CODE_F12] = 32,
        [Q_KEY_CODE_0] = 33, [Q_KEY_CODE_KP_0] = 33,
        [Q_KEY_CODE_1] = 34, [Q_KEY_CODE_KP_1] = 34,
        [Q_KEY_CODE_4] = 35, [Q_KEY_CODE_KP_4] = 35,
        [Q_KEY_CODE_7] = 36, [Q_KEY_CODE_KP_7] = 36,
        [Q_KEY_CODE_COMMA] = 37, [Q_KEY_CODE_S] = 38,
        [Q_KEY_CODE_F11] = 39, [Q_KEY_CODE_X] = 40,
        [Q_KEY_CODE_R] = 42, [Q_KEY_CODE_N] = 43,
        [Q_KEY_CODE_L] = 44, [Q_KEY_CODE_Q] = 45,
        [Q_KEY_CODE_F10] = 47, [Q_KEY_CODE_F7] = 48,
        [Q_KEY_CODE_F5] = 49, [Q_KEY_CODE_F4] = 50,
        [Q_KEY_CODE_F3] = 51, [Q_KEY_CODE_F2] = 52,
        [Q_KEY_CODE_F1] = 53, [Q_KEY_CODE_F6] = 54,
        [Q_KEY_CODE_F8] = 55, [Q_KEY_CODE_BACKSPACE] = 56,
        [Q_KEY_CODE_DELETE] = 56,
    };

    if (shift) {
        switch (qcode) {
        case Q_KEY_CODE_EQUAL:
            return 11;
        case Q_KEY_CODE_MINUS:
            return 17;
        case Q_KEY_CODE_0:
            return 21;
        case Q_KEY_CODE_9:
            return 29;
        case Q_KEY_CODE_6:
            return 46;
        case Q_KEY_CODE_8:
            return 13;
        }
    }
    return scans[qcode];
}

static uint8_t keypad_layout_scan(EvoKeypad *s, unsigned qcode)
{
    uint8_t scan = keypad_host_scan(qcode, s->shift[0] || s->shift[1]);

    /* On the earlier French layout TOG and the five operators rotate. */
    if (s->legacy_french_keys) {
        if (scan == 10) {
            return 46;
        }
        if (scan == 46) {
            return 14;
        }
        if (scan >= 11 && scan <= 14) {
            return scan - 1;
        }
    }
    return scan;
}

static void keypad_host_event(DeviceState *dev, QemuConsole *src,
                              QemuInputEvent *event)
{
    EvoKeypad *s = (EvoKeypad *)dev;
    int qcode = qemu_input_linux_to_qcode(event->key.key);

    if (qcode <= Q_KEY_CODE_UNMAPPED || qcode >= Q_KEY_CODE__MAX) {
        return;
    }
    if (qcode == Q_KEY_CODE_SHIFT || qcode == Q_KEY_CODE_SHIFT_R) {
        s->shift[qcode == Q_KEY_CODE_SHIFT_R] = event->key.down;
        return;
    }
    if (!event->key.down) {
        s->host_scan[qcode] = 0;
    } else if (!s->host_scan[qcode]) {
        /* Keep the press-time mapping if Shift changes before key release. */
        s->host_scan[qcode] = keypad_layout_scan(s, qcode);
    }
    keypad_update_inputs(s);
}

static const QemuInputHandler keypad_input = {
    .name = "TI-84 Evo keypad",
    .mask = INPUT_EVENT_MASK_KEY,
    .event = keypad_host_event,
};

static MemTxResult keypad_fail(EvoKeypad *s, hwaddr offset, unsigned size,
                               bool write, MemTxAttrs attrs, const char *reason)
{
    return s->unsupported(s->opaque, KEYPAD_BASE + offset, size, write,
                          attrs, reason);
}

static bool keypad_allowed(EvoKeypad *s, MemTxAttrs attrs)
{
    return attrs.unspecified ||
           (!attrs.user && (attrs.secure || s->allow_ns));
}

static MemTxResult keypad_read(void *opaque, hwaddr offset, uint64_t *value,
                               unsigned size, MemTxAttrs attrs)
{
    EvoKeypad *s = opaque;

    if (!keypad_allowed(s, attrs)) {
        return keypad_fail(s, offset, size, false, attrs,
                           "keypad-access-policy");
    }
    if (offset >= 0x10 && offset + size <= 0x20 &&
        (size == 2 || size == 4) && !(offset & (size - 1))) {
        unsigned row = (offset - 0x10) / 2;

        *value = s->rows[7 - row];
        if (size == 4) {
            *value |= (uint32_t)s->rows[6 - row] << 16;
        }
        return MEMTX_OK;
    }
    if (size != 4 || (offset & 3) || offset > 0xc) {
        return keypad_fail(s, offset, size, false, attrs,
                           "keypad-register-or-width");
    }
    switch (offset) {
    case 0:
        *value = s->control;
        break;
    case 4:
        *value = s->dimensions;
        break;
    case 8:
        *value = s->status;
        break;
    case 12:
        *value = s->mask;
        break;
    }
    return MEMTX_OK;
}

static MemTxResult keypad_write(void *opaque, hwaddr offset, uint64_t value,
                                unsigned size, MemTxAttrs attrs)
{
    EvoKeypad *s = opaque;

    if (!keypad_allowed(s, attrs)) {
        return keypad_fail(s, offset, size, true, attrs,
                           "keypad-access-policy");
    }
    if (size != 4 || (offset & 3) || offset > 0xc) {
        return keypad_fail(s, offset, size, true, attrs,
                           "keypad-register-or-width");
    }
    switch (offset) {
    case 0:
        if ((value & 2) && keypad_period(s, value) < MIN_FRAME_NS) {
            return keypad_fail(s, offset, size, true, attrs,
                               "keypad-zero-or-excessive-scan-rate");
        }
        s->control = value;
        keypad_rearm(s);
        break;
    case 4:
        if (value != 0x808) {
            return keypad_fail(s, offset, size, true, attrs,
                               "keypad-only-explicit-8x8-supported");
        }
        s->dimensions = value;
        break;
    case 8:
    case 12:
        if (value & ~3u) {
            return keypad_fail(s, offset, size, true, attrs,
                               "keypad-unknown-status-or-enable-bit");
        }
        if (offset == 8) {
            s->status &= ~value;
        } else {
            s->mask = value;
        }
        keypad_irq(s);
        break;
    }
    return MEMTX_OK;
}

static const MemoryRegionOps keypad_ops = {
    .read_with_attrs = keypad_read,
    .write_with_attrs = keypad_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

void evo_keypad_reset(EvoKeypad *s)
{
    timer_del(&s->timer);
    s->control = s->initial[0];
    s->dimensions = s->initial[1];
    s->status = s->initial[2];
    s->mask = s->initial[3];
    memset(s->rows, 0, sizeof(s->rows));
    /* Host-held inputs survive warm reset; the next scan samples them again. */
    keypad_irq(s);
    qemu_set_irq(s->on_irq, 0);
    qemu_set_irq(s->on_irq, s->on);
}

static uint32_t keypad_word(QDict *root, const char *key)
{
    QNum *number = qobject_to(QNum, qdict_get(root, key));
    uint64_t value;

    if (!number || !qnum_get_try_uint(number, &value) || value > UINT32_MAX) {
        error_report("keypad profile requires unsigned %s", key);
        exit(EXIT_FAILURE);
    }
    return value;
}

static void keypad_profile(EvoKeypad *s, const char *path)
{
    g_autofree char *text = NULL;
    gsize length;
    QObject *object;
    QDict *root;
    const char *policy;

    if (!g_file_test(path, G_FILE_TEST_IS_REGULAR) ||
        get_image_size(path, &error_fatal) > 4096 ||
        !g_file_get_contents(path, &text, &length, NULL) || length > 4096 ||
        strlen(text) != length) {
        error_report("keypad profile must be regular JSON <=4096 bytes");
        exit(EXIT_FAILURE);
    }
    object = qobject_from_json(text, &error_fatal);
    root = qobject_to(QDict, object);
    if (!root || qdict_size(root) != 9u + qdict_haskey(root, "host-layout") ||
        g_strcmp0(qdict_get_try_str(root, "kind"), "synthetic-hypothesis") ||
        g_strcmp0(qdict_get_try_str(root, "semantics"), "w1c-active-high") ||
        g_strcmp0(qdict_get_try_str(root, "reset-inputs"), "preserve-held")) {
        error_report("keypad requires explicit W1C/active-high/reset profile");
        exit(EXIT_FAILURE);
    }
    if (qdict_haskey(root, "host-layout")) {
        if (g_strcmp0(qdict_get_try_str(root, "host-layout"), "83fr-legacy")) {
            error_report("unsupported keypad host-layout");
            exit(EXIT_FAILURE);
        }
        s->legacy_french_keys = true;
    }
    policy = qdict_get_try_str(root, "access");
    s->allow_ns = !g_strcmp0(policy, "secure-and-nonsecure-privileged");
    if (!s->allow_ns && g_strcmp0(policy, "secure-privileged")) {
        error_report("keypad requires explicit privileged access policy");
        exit(EXIT_FAILURE);
    }
    s->clock_hz = keypad_word(root, "clock-hz");
    s->initial[0] = keypad_word(root, "control");
    s->initial[1] = keypad_word(root, "size");
    s->initial[2] = keypad_word(root, "status");
    s->initial[3] = keypad_word(root, "mask");
    if (!s->clock_hz || s->clock_hz > 1000000000 ||
        s->initial[0] || s->initial[1] != 0x808 ||
        s->initial[2] || s->initial[3]) {
        error_report("keypad requires empty 8x8 reset and finite clock");
        exit(EXIT_FAILURE);
    }
    qobject_unref(object);
}

EvoKeypad *evo_keypad_create(Object *owner, MemoryRegion *memory,
                            const char *profile, qemu_irq scan, qemu_irq on,
                            EvoKeypadUnsupported unsupported, void *opaque)
{
    DeviceState *dev = qdev_new(TYPE_EVO_KEYPAD);
    EvoKeypad *s = (EvoKeypad *)dev;

    s->scan_irq = scan;
    s->on_irq = on;
    s->unsupported = unsupported;
    s->opaque = opaque;
    keypad_profile(s, profile);
    object_property_add_child(owner, "keypad", OBJECT(dev));
    qdev_init_gpio_in_named(dev, keypad_matrix, "matrix", 64);
    qdev_init_gpio_in_named(dev, keypad_on, "on", 1);
    timer_init_ns(&s->timer, QEMU_CLOCK_VIRTUAL, keypad_scan, s);
    memory_region_init_io(&s->mmio, OBJECT(dev), &keypad_ops, s,
                          "evo.keypad-candidate", 0x1000);
    memory_region_add_subregion(memory, KEYPAD_BASE, &s->mmio);
    qdev_realize(dev, NULL, &error_fatal);
    s->input = qemu_input_handler_register(dev, &keypad_input);
    evo_keypad_reset(s);
    /* Keep the caller's reference until the board destroys the device. */
    fprintf(stderr, "EVO_MODEL {\"device\":\"keypad\","
            "\"hardware_verified\":false,"
            "\"clock_hz\":%u,\"status\":\"W1C-hypothesis\","
            "\"matrix\":\"active-high-8x8\",\"irq\":13,\"on_irq\":0,"
            "\"host_input\":\"%s\","
            "\"nonsecure_privileged\":%s}\n", s->clock_hz,
            s->legacy_french_keys ? "83fr-legacy" : "qemu-us-keyboard-v1",
            s->allow_ns ? "true" : "false");
    return s;
}

void evo_keypad_destroy(EvoKeypad *s)
{
    qemu_input_handler_unregister(s->input);
    timer_del(&s->timer);
    timer_deinit(&s->timer);
    if (s->mmio.container) {
        memory_region_del_subregion(s->mmio.container, &s->mmio);
    }
    qdev_unrealize(DEVICE(s));
    object_unparent(OBJECT(s));
    object_unref(OBJECT(s));
}

static void keypad_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->user_creatable = false;
}

static const TypeInfo keypad_type = {
    .name = TYPE_EVO_KEYPAD,
    .parent = TYPE_DEVICE,
    .instance_size = sizeof(EvoKeypad),
    .class_init = keypad_class_init,
};

static void keypad_register_types(void)
{
    type_register_static(&keypad_type);
}

type_init(keypad_register_types)

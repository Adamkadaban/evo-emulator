/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qemu/module.h"
#undef type_init
#define type_init(function)
#include "ti84-evo.c"

static Ti84EvoMachineState *board;
static unsigned irq_calls;
static int irq_level;
static uint32_t expected_cause;
static unsigned lifecycle;
static unsigned power_calls;
static bool power_level;
static unsigned delivery_order;
static unsigned power_order;
static unsigned on_order;
static unsigned wake_calls;
static unsigned wake_order;
static bool wake_level;

void qemu_set_irq(qemu_irq irq, int level)
{
    assert(board->control_value[evo_control_index(0x08)] == expected_cause);
    if (irq == board->wfi_wake_irq) {
        wake_calls++;
        wake_level = level;
        wake_order = ++delivery_order;
        return;
    }
    if (irq == board->on_wake_power_irq) {
        power_calls++;
        power_level = level;
        power_order = ++delivery_order;
        return;
    }
    assert(irq == board->on_wake_target);
    on_order = ++delivery_order;
    irq_calls++;
    irq_level = level;
}

void evo_keypad_reset(EvoKeypad *keypad)
{
    bool held = board->on_wake_level;

    assert(keypad == board->keypad && board->on_wake_in_reset);
    evo_on_wake(board, 0, 0);
    evo_on_wake(board, 0, held);
}

void qemu_unregister_reset(QEMUResetHandler *function, void *opaque)
{
    assert(function == evo_keypad_machine_reset && opaque == board);
    assert(lifecycle++ == 0);
}

void evo_keypad_destroy(EvoKeypad *keypad)
{
    assert(keypad == board->keypad && lifecycle++ == 1);
    assert(board->wfi_wake_irq == NULL);
    evo_on_wake(board, 0, 0);
}

void qemu_free_irq(qemu_irq irq)
{
    if (irq) {
        assert(irq == board->on_wake_irq && lifecycle++ == 2);
    }
}

int main(void)
{
    static const uint32_t masks[] = { 1, 2, 64, 8, 16 };
    Ti84EvoMachineState s = { 0 };
    int cause = evo_control_index(0x08);
    int control = evo_control_index(0x94);
    int power;
    unsigned wake_calls_before_destroy;

    board = &s;
    s.secctl_experiment_profile = (char *)"synthetic";
    memset(s.secctl_experiment_known, 1, sizeof(s.secctl_experiment_known));
    power = evo_secctl_experiment_index(&s, 0xd4);
    assert(power >= 0);
    s.on_wake_target = (qemu_irq)&irq_calls;
    s.on_wake_irq = (qemu_irq)&irq_level;
    s.keypad = (EvoKeypad *)&s;
    for (unsigned i = 0; i < ARRAY_SIZE(masks); i++) {
        uint32_t other = 0xa5a5017f & ~masks[i];

        s.on_wake_cause_mask = masks[i];
        s.control_value[cause] = other;
        s.control_value[control] = 0x100;
        s.secctl_experiment_value[power] = 0x10;
        s.on_wake_level = false;
        expected_cause = other | masks[i];
        irq_calls = 0;
        evo_on_wake(&s, 0, 1);
        assert(irq_calls == 1 && irq_level == 1);
        s.control_value[cause] = expected_cause = 0;
        evo_on_wake(&s, 0, 1);
        assert(irq_calls == 2 && irq_level == 1);
        evo_on_wake(&s, 0, 0);
        expected_cause = masks[i];
        evo_on_wake(&s, 0, 1);
        assert(irq_calls == 4 && irq_level == 1);

        /* Even armed reset replay must not turn forced low/high into ON. */
        s.control_value[cause] = expected_cause = 0;
        evo_keypad_machine_reset(&s);
        assert(s.on_wake_level && !s.on_wake_in_reset);
        assert(irq_calls == 6 && irq_level == 1);
        evo_on_wake(&s, 0, 1);
        assert(irq_calls == 7 && irq_level == 1);
        evo_on_wake(&s, 0, 0);
        expected_cause = masks[i];
        evo_on_wake(&s, 0, 1);
        assert(irq_calls == 9 && irq_level == 1);
    }
    s.on_wake_cause_mask = 1;
    s.on_wake_power_irq = (qemu_irq)&power_calls;
    s.on_wake_level = false;
    s.control_value[cause] = 0;
    expected_cause = 1;
    evo_on_wake(&s, 0, 1);
    assert(power_calls == 1 && power_level && power_order < on_order);
    s.control_value[cause] = expected_cause = 0x80;
    evo_on_wake_irq21_update(&s);
    assert(!power_level && power_calls == 2);
    evo_on_wake(&s, 0, 1);
    assert(!power_level && power_calls == 2);
    s.control_value[cause] = expected_cause = 0;
    evo_keypad_machine_reset(&s);
    assert(!power_level && power_calls == 3 && s.on_wake_level);
    evo_on_wake(&s, 0, 0);
    expected_cause = 1;
    evo_on_wake(&s, 0, 1);
    assert(power_level && power_calls == 4 && power_order < on_order);
    s.power_wake_request = true;
    s.wfi_wake_irq = (qemu_irq)&wake_calls;
    s.on_wake_level = false;
    s.control_value[cause] = expected_cause = 0x80;
    evo_power_wake_update(&s);
    assert(!wake_level);
    expected_cause = 0x81;
    evo_on_wake(&s, 0, 1);
    assert(wake_level && wake_order < power_order && power_order < on_order);
    s.secctl_experiment_value[power] = 0x100;
    evo_power_wake_update(&s);
    assert(!wake_level);
    s.secctl_experiment_value[power] = 0x10;
    evo_power_wake_update(&s);
    assert(wake_level);
    s.control_value[control] = 0;
    evo_power_wake_update(&s);
    assert(!wake_level);
    s.control_value[control] = 0x100;
    s.control_value[cause] = expected_cause = 0;
    evo_power_wake_update(&s);
    assert(!wake_level);
    evo_keypad_machine_reset(&s);
    assert(!wake_level && s.on_wake_level);
    for (unsigned i = 0; i < ARRAY_SIZE(masks); i++) {
        s.on_wake_cause_mask = masks[i];
        s.control_value[cause] = expected_cause = ~masks[i];
        evo_power_wake_update(&s);
        assert(!wake_level);
        s.control_value[cause] = expected_cause = UINT32_MAX;
        evo_power_wake_update(&s);
        assert(wake_level);
        s.control_value[cause] = expected_cause = 0;
        evo_power_wake_update(&s);
        assert(!wake_level);
    }
    s.control_value[cause] = expected_cause = s.on_wake_cause_mask;
    evo_power_wake_update(&s);
    assert(wake_level);
    wake_calls_before_destroy = wake_calls;

    s.keypad_reset_registered = true;
    evo_keypad_machine_destroy(&s);
    assert(lifecycle == 3);
    assert(!s.wfi_wake_irq);
    assert(wake_calls == wake_calls_before_destroy);
    evo_keypad_machine_destroy(&s);
    assert(lifecycle == 3);
    memset(&s, 0, sizeof(s));
    lifecycle = 0;
    evo_keypad_machine_destroy(&s);
    assert(lifecycle == 0);
    puts("ON wake actual-source cause/IRQ/reset/teardown: PASS");
    return 0;
}

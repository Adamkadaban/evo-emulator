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

int64_t qemu_clock_get_ns(QEMUClockType type)
{
    return now;
}

bool timer_pending(const QEMUTimer *timer)
{
    return timer->expire_time >= 0;
}

uint64_t timer_expire_time_ns(const QEMUTimer *timer)
{
    return timer->expire_time;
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

int main(void)
{
    EvoFTSPI020 s = { .busy = true, .autopoll = true, .running = true,
                     .mask = 2, .status[0] = 0x26 };

    s.ready_timer.expire_time = 100;
    s.busy_deadline = 100;
    now = 99;
    nor_update_ready(&s);
    assert(s.busy && s.running && s.autopoll && !s.completion);
    assert(s.status[0] == 0x26);
    assert(timer_pending(&s.ready_timer) && !irq_calls);

    now = 100;
    nor_update_ready(&s);
    assert(!s.busy && !s.running && !s.autopoll && s.completion);
    assert(s.status[0] == 0x24);
    assert(!timer_pending(&s.ready_timer) && irq_calls == 1 && irq_level);
    now = 101;
    nor_update_ready(&s);
    assert(irq_calls == 1);

    s.status[0] |= 2;
    nor_ready(&s);
    nor_update_ready(&s);
    assert(s.status[0] == 0x26 && irq_calls == 1);

    s.busy = true;
    s.ready_timer.expire_time = 200;
    s.busy_deadline = 200;
    now = 199;
    nor_update_ready(&s);
    assert(s.busy && timer_pending(&s.ready_timer));
    assert(s.status[0] == 0x26);
    now = 201;
    nor_update_ready(&s);
    assert(!s.busy && s.completion && irq_calls == 1);
    assert(s.status[0] == 0x24);
    assert(!timer_pending(&s.ready_timer));

    s.busy = true;
    s.status[0] |= 2;
    s.autopoll = true;
    s.running = true;
    s.ready_timer.expire_time = 300;
    s.busy_deadline = 300;
    s.initial[1] = 2;
    evo_ftspi020_reset(&s);
    assert(s.busy && timer_pending(&s.ready_timer) && !s.autopoll);
    assert(s.status[0] == 0x26);
    assert(!s.completion && !irq_level);
    irq_calls = 0;
    now = 301;
    nor_update_ready(&s);
    assert(!s.busy && !s.completion && !irq_calls);
    assert(s.status[0] == 0x24);
    assert(!timer_pending(&s.ready_timer));

    s.busy = true;
    s.pending_write = true;
    s.status[0] |= 2;
    s.ready_timer.expire_time = 400;
    s.busy_deadline = 400;
    now = 400;
    nor_update_ready(&s);
    assert(s.busy && s.status[0] == 0x26 && !s.completion);
    s.pending_write = false;
    nor_update_ready(&s);
    assert(!s.busy && s.status[0] == 0x24 && !s.completion);

    puts("NOR overdue deadline and reset unit: PASS");
    return 0;
}

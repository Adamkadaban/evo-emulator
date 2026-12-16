/*
 * Actual-source local TCPCI tests with deterministic virtual time.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "evo-ftcpd210.c"

static int64_t test_now;
static bool test_irq;
static unsigned test_failures;
static unsigned test_irq_calls;

int64_t qemu_clock_get_ns(QEMUClockType type)
{
    return test_now;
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
    test_irq = level;
    test_irq_calls++;
}

void error_report(const char *format, ...)
{
    abort();
}

static MemTxResult reject(void *opaque, hwaddr address, unsigned size,
                          bool write, MemTxAttrs attrs, const char *reason)
{
    test_failures++;
    return MEMTX_ERROR;
}

static uint64_t read_register(EvoFTCPD210 *s, hwaddr offset, unsigned size)
{
    uint64_t value = UINT64_MAX;

    assert(tcpc_read(s, offset, &value, size,
                    MEMTXATTRS_UNSPECIFIED) == MEMTX_OK);
    return value;
}

static void write_register(EvoFTCPD210 *s, hwaddr offset, unsigned size,
                            uint64_t value)
{
    assert(tcpc_write(s, offset, value, size,
                     MEMTXATTRS_UNSPECIFIED) == MEMTX_OK);
}

static void advance(EvoFTCPD210 *s, int64_t delta)
{
    int64_t target = test_now + delta;
    unsigned events = 0;

    while (s->event.expire_time >= 0 && s->event.expire_time <= target) {
        assert(++events <= 8);
        test_now = s->event.expire_time;
        timer_del(&s->event);
        tcpc_initialized(s);
    }
    test_now = target;
}

static void new_local(EvoFTCPD210 *s)
{
    static const uint32_t identity[] = {
        0x4556, 0x5443, 0x0100, 0x13, 0x3012, 0x2011,
        0x0ccd, 0, 0, 0,
    };

    memset(s, 0, sizeof(*s));
    s->local = true;
    s->unsupported = reject;
    s->initialization_ns = 100;
    s->transition_ns = 20;
    s->alarm_reset[0] = 1023;
    memcpy(s->identity, identity, sizeof(identity));
    test_now = 0;
    evo_ftcpd210_reset(s);
}

static void initialize_alerts(EvoFTCPD210 *s)
{
    write_register(s, 0x15, 1, 0);
    write_register(s, 0x1f, 1, 0xff);
    write_register(s, 0x17, 1, 0);
    write_register(s, 0x21, 1, read_register(s, 0x21, 1));
    write_register(s, 0x12, 2, 0);
    write_register(s, 0x10, 2, read_register(s, 0x10, 2));
    write_register(s, 0x14, 1, 0x4c);
    write_register(s, 0x15, 1, 0x8f);
    write_register(s, 0x16, 1, 1);
    write_register(s, 0x17, 1, 0);
    write_register(s, 0x12, 2, 0x620a);
}

static void unattached(EvoFTCPD210 *s, bool sink, bool drp)
{
    write_register(s, 0x2f, 1, 0);
    write_register(s, 0x23, 1, 0x66);
    write_register(s, 0x1c, 1, 0);
    if (sink) {
        write_register(s, 0x2e, 1, 4);
    }
    write_register(s, 0x1a, 1, (sink ? 10 : 5) | (drp ? 0x40 : 0));
    write_register(s, 0x14, 1, 0x45);
    write_register(s, 0x12, 2, 0x2203);
    write_register(s, 0x10, 2, 3);
    if (!sink) {
        write_register(s, 0x2e, 1, 4);
    }
    write_register(s, 0x23, 1, 0x99);
    assert((read_register(s, 0x1d, 1) & (drp ? 0x2f : 0x3f)) ==
           (drp || !sink ? 0x20 : 0x30));
    assert(read_register(s, 0x1e, 1) == 8);
    assert(read_register(s, 0x20, 1) == 1);
    if (test_irq) {
        fprintf(stderr, "unattached sink=%d drp=%d alert=%04x mask=%04x "
                "pending=%02x,%02x,%02x,%02x\n",
                sink, drp, tcpc_half(s, 0x10), tcpc_half(s, 0x12),
                s->pending[0], s->pending[1], s->pending[2], s->pending[3]);
    }
    assert(!test_irq);
}

static void test_known_scripts(void)
{
    EvoFTCPD210 s;

    new_local(&s);
    assert(read_register(&s, 0x1e, 2) == 0x8048);
    advance(&s, 99);
    assert(read_register(&s, 0x1e, 1) == 0x48);
    advance(&s, 1);
    assert(read_register(&s, 0x1e, 1) == 8);
    for (unsigned i = 0; i < ARRAY_SIZE(identity_offsets); i++) {
        assert(read_register(&s, identity_offsets[i], i < 8 ? 2 : 1) ==
               s.identity[i]);
    }
    initialize_alerts(&s);
    assert(!test_irq);
    for (unsigned i = 0; i < 4; i++) {
        unattached(&s, i & 1, i & 2);
        advance(&s, 100000);
        assert(!(read_register(&s, 0x1d, 1) & 0xf));
        assert(read_register(&s, 0x1e, 1) == 8);
        assert(!test_irq);
    }
}

static void test_masked_falling_events(void)
{
    EvoFTCPD210 s;

    new_local(&s);
    advance(&s, 100);
    assert(read_register(&s, 0x10, 2) == 0x2202);
    write_register(&s, 0x12, 2, 2);
    assert(!test_irq);
    write_register(&s, 0x14, 1, 0x40);
    assert(test_irq);
    write_register(&s, 0x14, 1, 0);
    assert(!test_irq);
    write_register(&s, 0x14, 1, 0x40);
    assert(test_irq);
    write_register(&s, 0x10, 2, 2);
    assert(!test_irq);
    write_register(&s, 0x12, 2, 0x2000);
    write_register(&s, 0x16, 1, 1);
    assert(test_irq);
    write_register(&s, 0x10, 2, 0x2000);
    write_register(&s, 0x16, 1, 0);
    write_register(&s, 0x23, 1, 0x22);
    assert(!test_irq);
    assert(read_register(&s, 0x20, 1) == 0);
    write_register(&s, 0x16, 1, 1);
    assert(test_irq);
    write_register(&s, 0x10, 2, 0x2000);
    assert(!test_irq);
    write_register(&s, 0x23, 1, 0x33);
    assert(test_irq);
    assert(read_register(&s, 0x20, 1) == 1);
}

static void test_power_resources(void)
{
    EvoFTCPD210 s;

    new_local(&s);
    advance(&s, 100);
    initialize_alerts(&s);
    unattached(&s, false, false);
    write_register(&s, 0x23, 1, 0x77);
    assert(read_register(&s, 0x1e, 1) == 0x18);
    advance(&s, 10);
    write_register(&s, 0x23, 1, 0x77);
    advance(&s, 9);
    assert(read_register(&s, 0x70, 2) == 0);
    advance(&s, 1);
    assert(read_register(&s, 0x70, 2) == 200);
    assert(read_register(&s, 0x1e, 1) == 0x1c);
    assert(read_register(&s, 0x20, 1) == 0);
    write_register(&s, 0x23, 1, 0x66);
    advance(&s, 100);
    assert(read_register(&s, 0x70, 2) == 200);
    assert(read_register(&s, 0x1e, 1) == 0x0c);
    write_register(&s, 0x1c, 1, 4);
    advance(&s, 19);
    assert(read_register(&s, 0x70, 2) == 200);
    advance(&s, 1);
    assert(read_register(&s, 0x70, 2) == 0);
    assert(read_register(&s, 0x1c, 1) == 4);
    assert(!s.discharge_active);
    write_register(&s, 0x23, 1, 0x77);
    advance(&s, 20);
    assert(read_register(&s, 0x70, 2) == 200);
    write_register(&s, 0x23, 1, 0x66);
    write_register(&s, 0x1c, 1, 0x10);
    write_register(&s, 0x1a, 1, 10);
    write_register(&s, 0x23, 1, 0x55);
    assert(read_register(&s, 0x1e, 1) == 0x0d);
    advance(&s, 20);
    assert(read_register(&s, 0x1e, 1) == 8);
    assert(read_register(&s, 0x10, 2) & 0x800);
    write_register(&s, 0x23, 1, 0x44);
    write_register(&s, 0x1c, 1, 1);
    advance(&s, 19);
    assert(!(read_register(&s, 0x1e, 1) & 2));
    advance(&s, 1);
    assert(read_register(&s, 0x1e, 1) & 2);
    write_register(&s, 0x1c, 1, 0);
    advance(&s, 20);
    assert(!(read_register(&s, 0x1e, 1) & 2));
    assert(!(read_register(&s, 0x1d, 1) & 0xf));
}

static void test_level_alarms(void)
{
    EvoFTCPD210 s;

    new_local(&s);
    advance(&s, 100);
    initialize_alerts(&s);
    unattached(&s, false, false);
    write_register(&s, 0x12, 2, 0x180);
    write_register(&s, 0x78, 2, 1);
    assert(test_irq);
    write_register(&s, 0x10, 2, 0x100);
    assert(test_irq);
    assert(read_register(&s, 0x10, 2) & 0x100);
    write_register(&s, 0x1c, 1, 0x20);
    write_register(&s, 0x10, 2, 0x100);
    assert(!test_irq);
    write_register(&s, 0x78, 2, 0);
    write_register(&s, 0x76, 2, 199);
    write_register(&s, 0x1c, 1, 0);
    write_register(&s, 0x23, 1, 0x77);
    advance(&s, 20);
    assert(test_irq);
    write_register(&s, 0x10, 2, 0x80);
    assert(test_irq);
    write_register(&s, 0x76, 2, 200);
    write_register(&s, 0x10, 2, 0x80);
    assert(!test_irq);
    write_register(&s, 0x1c, 1, 0x40);
    assert(read_register(&s, 0x70, 2) == 0);
    assert(read_register(&s, 0x1e, 1) & 4);
}

static void test_command_cancellation(void)
{
    EvoFTCPD210 s;

    new_local(&s);
    advance(&s, 100);
    initialize_alerts(&s);
    unattached(&s, false, false);
    write_register(&s, 0x23, 1, 0x77);
    advance(&s, 19);
    write_register(&s, 0x23, 1, 0x66);
    advance(&s, 20);
    assert(s.vbus_mv == 0 && !s.source_enabled);
    write_register(&s, 0x23, 1, 0x77);
    write_register(&s, 0x1c, 1, 1);
    advance(&s, 10);
    write_register(&s, 0x1c, 1, 0);
    advance(&s, 10);
    assert(s.vbus_mv == 5000 && !s.vconn_present);
    write_register(&s, 0x23, 1, 0x66);
    write_register(&s, 0x1a, 1, 10);
    write_register(&s, 0x23, 1, 0x55);
    advance(&s, 19);
    write_register(&s, 0x23, 1, 0x44);
    advance(&s, 20);
    assert(s.vbus_mv == 5000 && !s.sink_enabled);
}

static void test_atomic_rejection_and_reset(void)
{
    EvoFTCPD210 s, before;
    unsigned calls;
    uint64_t value;
    static const struct {
        hwaddr offset;
        unsigned size;
        uint64_t value;
    } invalid[] = {
        { 0, 4, 0 },
        { 0x28, 2, 0 },
        { 0x10, 4, 0x80000002 },
        { 0x14, 4, 0x8001404c },
        { 0x18, 4, 0x00804000 },
        { 0x1c, 4, 1 },
        { 0x76, 2, 0x400 },
        { 0x2e, 2, 0x0804 },
        { 0x50, 1, 0 },
        { 0x23, 1, 0x88 },
    };

    new_local(&s);
    advance(&s, 100);
    for (unsigned i = 0; i < ARRAY_SIZE(invalid); i++) {
        memcpy(&before, &s, sizeof(before));
        calls = test_irq_calls;
        assert(tcpc_write(&s, invalid[i].offset, invalid[i].value,
                         invalid[i].size,
                         MEMTXATTRS_UNSPECIFIED) == MEMTX_ERROR);
        assert(!memcmp(&before, &s, sizeof(s)));
        assert(test_irq_calls == calls);
    }
    memcpy(&before, &s, sizeof(before));
    value = UINT64_MAX;
    assert(tcpc_read(&s, 0x20, &value, 4,
                    MEMTXATTRS_UNSPECIFIED) == MEMTX_ERROR);
    assert(value == UINT64_MAX);
    assert(!memcmp(&before, &s, sizeof(s)));
    initialize_alerts(&s);
    unattached(&s, false, false);
    write_register(&s, 0x23, 1, 0x77);
    memcpy(&before, &s, sizeof(before));
    calls = test_irq_calls;
    assert(tcpc_write(&s, 0x1c, 4, 1,
                     MEMTXATTRS_UNSPECIFIED) == MEMTX_ERROR);
    assert(!memcmp(&before, &s, sizeof(s)));
    assert(test_irq_calls == calls);
    write_register(&s, 0x1a, 1, 10);
    memcpy(&before, &s, sizeof(before));
    assert(tcpc_write(&s, 0x23, 0x55, 1,
                     MEMTXATTRS_UNSPECIFIED) == MEMTX_ERROR);
    assert(!memcmp(&before, &s, sizeof(s)));
    write_register(&s, 0x1c, 1, 1);
    advance(&s, 10);
    evo_ftcpd210_reset(&s);
    advance(&s, 20);
    assert(read_register(&s, 0x1e, 1) == 0x48);
    assert(!s.vconn_present && !s.vbus_mv && !s.source_enabled);
    advance(&s, 80);
    assert(read_register(&s, 0x1e, 1) == 8);
    assert(!test_irq);
    memcpy(&before, &s, sizeof(before));
    test_now = INT64_MAX - 1;
    assert(tcpc_write(&s, 0x12, 0, 2,
                     MEMTXATTRS_UNSPECIFIED) == MEMTX_ERROR);
    assert(!memcmp(&before, &s, sizeof(s)));
}

int main(void)
{
    test_known_scripts();
    test_masked_falling_events();
    test_power_resources();
    test_level_alarms();
    test_command_cancellation();
    test_atomic_rejection_and_reset();
    puts("TCPC local scripts/resources/transaction tests: PASS");
    return 0;
}

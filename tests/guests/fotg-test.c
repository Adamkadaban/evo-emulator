/*
 * Actual-source transactional wrapper tests; native EHCI is tested by qtest.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "evo-fotg210.h"
#include "qemu/module.h"
#include "qemu/rcu.h"
#include "qemu/timer.h"
#include "migration/blocker.h"
#include "hw/core/qdev.h"

static MemTxResult test_host_read(const AddressSpace *as, hwaddr address,
                                  MemTxAttrs attrs, void *buffer, hwaddr len);
static MemTxResult test_host_write(const AddressSpace *as, hwaddr address,
                                   MemTxAttrs attrs, const void *buffer,
                                   hwaddr len);
static void test_timer_del(QEMUTimer *timer);
static void test_timer_deinit(QEMUTimer *timer);
static void test_migrate_del(Error **blocker);
static void test_unparent(Object *object);
static void test_unrealize(DeviceState *device);
static void test_as_destroy(AddressSpace *space);
static void test_unmap(MemoryRegion *parent, MemoryRegion *child);
static EvoFOTG210 *deferred;
static void (*deferred_free)(EvoFOTG210 *);

#undef type_init
#define type_init(function)
#undef call_rcu
#define call_rcu(state, function, field) \
    do { deferred = (state); deferred_free = (function); } while (0)
#define address_space_read test_host_read
#define address_space_write test_host_write
#define address_space_destroy test_as_destroy
#define timer_del test_timer_del
#define timer_deinit test_timer_deinit
#define migrate_del_blocker test_migrate_del
#define object_unparent test_unparent
#define qdev_unrealize test_unrealize
#define memory_region_del_subregion test_unmap
#define g_free free
#include "evo-fotg210.c"

static unsigned failures;
static unsigned irq_calls;
static unsigned host_calls;
static int irq_level;
static int64_t now;
static unsigned lifecycle;
static unsigned freed_irqs;
AddressSpace address_space_memory;

static void test_timer_del(QEMUTimer *timer)
{
    assert(lifecycle++ == 0);
    assert(deferred == NULL);
    timer->expire_time = -1;
}

static void test_timer_deinit(QEMUTimer *timer)
{
    assert(lifecycle++ == 1);
    assert(!timer_pending(timer));
}

static void test_migrate_del(Error **blocker)
{
    assert(lifecycle++ == 2);
}

static void test_unmap(MemoryRegion *parent, MemoryRegion *child)
{
    assert(lifecycle++ == 3);
}

static void test_unparent(Object *object)
{
    assert(lifecycle == 4 || lifecycle == 7);
    lifecycle++;
}

static void test_as_destroy(AddressSpace *space)
{
    assert(lifecycle++ == 5);
}

static void test_unrealize(DeviceState *device)
{
    assert(lifecycle++ == 6);
}

void qemu_free_irq(qemu_irq irq)
{
    assert(lifecycle == 8);
    freed_irqs++;
}

void qemu_set_irq(qemu_irq irq, int level)
{
    irq_calls++;
    irq_level = level;
}

int64_t qemu_clock_get_ns(QEMUClockType type)
{
    return now;
}

bool timer_pending(const QEMUTimer *timer)
{
    return timer->expire_time >= 0;
}

void timer_mod(QEMUTimer *timer, int64_t expiry)
{
    timer->expire_time = expiry;
}

static MemTxResult test_host_read(const AddressSpace *as, hwaddr address,
                                  MemTxAttrs attrs, void *buffer, hwaddr len)
{
    host_calls++;
    return MEMTX_ERROR;
}

static MemTxResult test_host_write(const AddressSpace *as, hwaddr address,
                                   MemTxAttrs attrs, const void *buffer,
                                   hwaddr len)
{
    host_calls++;
    return MEMTX_ERROR;
}

static MemTxResult reject(void *opaque, hwaddr address, unsigned size,
                          bool write, MemTxAttrs attrs, const char *reason)
{
    failures++;
    return MEMTX_ERROR;
}

int main(void)
{
    EvoFOTG210 s = { .unsupported = reject, .reset_ns = 1000 };
    MemTxAttrs attrs = MEMTXATTRS_UNSPECIFIED;
    uint32_t before[ARRAY_SIZE(s.registers)];
    uint64_t value = UINT64_MAX;
    EvoFOTG210 *heap;

    s.reset_timer.expire_time = -1;
    fotg_device_reset(&s);
    REG(&s, 0x84) = 0x40;
    REG(&s, 0x144) = 1;
    memcpy(before, s.registers, sizeof(before));
    assert(fotg_write(&s, 0x84, 0x41, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0xc4, 0x10, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0x100, 0x80000010, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0x134, 0x100, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0x144, 0x81, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0x148, 0xffffffff, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0x1a0, 0x83333333, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0x1a8, 0x890f0f0f, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0xe0, 0x10000, 4, attrs) == MEMTX_ERROR);
    assert(fotg_write(&s, 0x10, 1, 4, attrs) == MEMTX_ERROR);
    assert(!fotg_host_write_reason(&s, 0x10, 0x80020));
    assert(!fotg_host_write_reason(&s, 0x10, 0x80030));
    assert(fotg_host_write_reason(&s, 0x10, 0x80021));
    assert(fotg_host_write_reason(&s, 0x10, 0x80031));
    assert(fotg_write(&s, 0x100, 0x10, 8, attrs) == MEMTX_ERROR);
    assert(!memcmp(before, s.registers, sizeof(before)));
    assert(s.reset_timer.expire_time == -1);
    assert(failures == 11 && !irq_calls && !host_calls);
    assert(fotg_read(&s, 0x150, &value, 8, attrs) == MEMTX_ERROR);
    assert(value == UINT64_MAX);
    attrs.user = true;
    assert(fotg_write(&s, 0xc4, 7, 4, attrs) == MEMTX_ERROR);
    attrs.user = false;
    attrs.unspecified = false;
    attrs.secure = false;
    s.secure_only = true;
    assert(fotg_read(&s, 0xe0, &value, 4, attrs) == MEMTX_ERROR);
    s.secure_only = false;
    assert(fotg_read(&s, 0xe0, &value, 4, attrs) == MEMTX_OK);
    assert(value == FOTG_REVISION);
    assert(fotg_read(&s, 0xe4, &value, 4, attrs) == MEMTX_OK);
    assert(((value >> 9) & 31) == FOTG_FIFOS);
    assert(((value >> 5) & 15) == FOTG_ENDPOINTS);

    REG(&s, 0xc4) = 7;
    REG(&s, 0x88) = 0x40;
    REG(&s, 0x100) = 4;
    REG(&s, 0x130) = 0;
    REG(&s, 0x134) = 0;
    fotg_host_irq(&s, 0, 1);
    assert(!irq_level);
    assert(fotg_write(&s, 0xc4, 3, 4, attrs) == MEMTX_OK);
    assert(irq_level);
    assert(fotg_write(&s, 0xc4, 0, 4, attrs) == MEMTX_OK);
    assert(fotg_write(&s, 0x84, 0x40, 4, attrs) == MEMTX_OK);
    assert(irq_level);
    fotg_host_irq(&s, 0, 0);
    assert(irq_level);
    assert(fotg_write(&s, 0x130, 1, 4, attrs) == MEMTX_OK);
    assert(!irq_level);
    assert(fotg_read(&s, 0x140, &value, 4, attrs) == MEMTX_OK);
    assert(value == 1);
    assert(fotg_write(&s, 0x130, 0, 4, attrs) == MEMTX_OK);
    assert(irq_level);
    assert(fotg_write(&s, 0x144, 1, 4, attrs) == MEMTX_OK);
    assert(!irq_level);
    REG(&s, 0x148) = 1;
    REG(&s, 0x138) = 0;
    fotg_irq(&s);
    assert(irq_level);
    assert(fotg_write(&s, 0x148, 1, 4, attrs) == MEMTX_ERROR);
    assert(REG(&s, 0x148) == 1 && irq_level);

    assert(fotg_write(&s, 0x100, 0x10, 4, attrs) == MEMTX_OK);
    assert(s.reset_timer.expire_time == 1000);
    now = 500;
    assert(fotg_write(&s, 0x100, 0x10, 4, attrs) == MEMTX_OK);
    assert(s.reset_timer.expire_time == 1000);
    assert(fotg_write(&s, 0x100, 0, 4, attrs) == MEMTX_OK);
    assert(REG(&s, 0x100) & 0x10);
    s.reset_timer.expire_time = -1;
    fotg_reset_done(&s);
    assert(REG(&s, 0x100) == 0 && !irq_level);
    now = INT64_MAX - 500;
    memcpy(before, s.registers, sizeof(before));
    assert(fotg_write(&s, 0x100, 0x10, 4, attrs) == MEMTX_ERROR);
    assert(!memcmp(before, s.registers, sizeof(before)));
    assert(s.reset_timer.expire_time == -1);
    s.destroying = true;
    value = UINT64_MAX;
    assert(fotg_read(&s, 0xe0, &value, 4, attrs) == MEMTX_ERROR);
    assert(value == UINT64_MAX && !host_calls);
    deferred = NULL;
    heap = malloc(sizeof(*heap));
    assert(heap);
    *heap = s;
    heap->mmio.container = &heap->mmio;
    heap->reset_timer.expire_time = 1000;
    evo_fotg210_destroy(heap);
    assert(lifecycle == 8 && deferred == heap && !freed_irqs);
    assert(heap->destroying && !timer_pending(&heap->reset_timer));
    deferred_free(deferred);
    assert(freed_irqs == 1);
    return 0;
}

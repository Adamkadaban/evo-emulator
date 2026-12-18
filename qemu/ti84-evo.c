/*
 * TI-84 Evo experimental BL2-entry machine.
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Physical offsets and reset vectors come from the external-flash inventory.
 * Peripheral behavior and complete power-on state are intentionally not faked.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "hw/arm/armv7m.h"
#include "hw/arm/boot.h"
#include "hw/arm/machines-qom.h"
#include "hw/char/serial-mm.h"
#include "hw/core/boards.h"
#include "hw/core/loader.h"
#include "hw/core/irq.h"
#include "hw/core/qdev-clock.h"
#include "hw/core/qdev-properties.h"
#include "hw/misc/tz-mpc.h"
#include "qemu/bswap.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "qemu/host-utils.h"
#include "qemu/notify.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "migration/blocker.h"
#include "system/address-spaces.h"
#include "system/reset.h"
#include "system/system.h"
#include "system/watchdog.h"
#include "target/arm/cpu.h"
#include "exec/cputlb.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "qobject/qnum.h"
#include "qom/object.h"
#include "evo-ftspi020.h"
#include "evo-sha256.h"
#include "evo-ftssp010.h"
#include "evo-keypad.h"
#include "evo-trng.h"
#include "evo-ftrtc011.h"
#include "evo-ftcpd210.h"
#include "evo-fotg210.h"

#define TYPE_TI84_EVO_MACHINE MACHINE_TYPE_NAME("ti84-evo")
OBJECT_DECLARE_SIMPLE_TYPE(Ti84EvoMachineState, TI84_EVO_MACHINE)

#define EVO_FLASH_SIZE (16 * MiB)
#define EVO_SRAM_BANK_SIZE (512 * KiB)
#define EVO_SRAM_BANKS 3
#define EVO_SRAM_SIZE (EVO_SRAM_BANK_SIZE * EVO_SRAM_BANKS)
#define EVO_SECURE_FLASH 0x10000000
#define EVO_SRAM_BASE 0x20000000
#define EVO_SECURE_SRAM 0x30000000
#define EVO_SYSCTRL_BASE 0x50200000
#define EVO_GPIO_BASE 0x40105000
#define EVO_TIMER_BASE 0x40101000
#define EVO_TIMER_CHANNELS 3
#define EVO_TIMER_CONTROL 12
#define EVO_TIMER_STATUS 13
#define EVO_TIMER_MASK 14
#define EVO_TIMER_MODULUS (UINT64_C(1) << 32)
#define EVO_WATCHDOG_BASE 0x50203000
#define EVO_WATCHDOG_COUNTER 0
#define EVO_WATCHDOG_LOAD 1
#define EVO_WATCHDOG_CONTROL 2
#define EVO_WATCHDOG_STATUS 3
#define EVO_CLCD_REQUESTER_ID 0xfffe

typedef struct EvoTimerChannel {
    QEMUTimer event;
    Ti84EvoMachineState *machine;
    uint64_t phase;
    int64_t timestamp;
} EvoTimerChannel;

typedef struct EvoProfileRegister {
    uint32_t offset;
    uint32_t write_mask;
} EvoProfileRegister;

/* Observed BL2 RMW fields, not a complete register specification. */
static const EvoProfileRegister evo_control_registers[] = {
    { 0x00, 0x000003c0 }, /* Startup enables and policy selector. */
    { 0x04, 0x00000001 }, /* Firmware switches PLL source, not dividers. */
    { 0x08, UINT32_MAX },
    { 0x0c, 0x00000000 }, /* Hardware identity low word. */
    { 0x10, 0x00000000 }, /* Identity high word and policy/status flags. */
    { 0x14, 0x0001ffff }, /* Field width used by helper 0xCB98. */
    { 0x18, 0x00007fff }, /* Upper field of that helper's input mask. */
    { 0x1c, 0x00007f31 }, /* Enable, ratio and multiplier; lock is read-only. */
    { 0x20, 0x001fffff },
    { 0x4c, 0x00004004 },
    { 0x50, 0x00000101 },
    { 0x60, UINT32_MAX },
    { 0x70, 0x00000060 },
    { 0x94, 0x00000100 },
    { 0xfc, 0x00000000 }, /* Revision selector used by clock getters. */
};

#define EVO_CONTROL_COUNT ARRAY_SIZE(evo_control_registers)

/* Legacy profiles expose boot outputs; extended ones add virtual GPIO IO. */
static const EvoProfileRegister evo_gpio_registers[] = {
    { 0x00, 6 }, /* Output latch. */
    { 0x08, 6 }, /* Direction. */
    { 0x18, 6 }, /* Pull enable. */
    { 0x1c, 6 }, /* Pull type. */
    { 0x04, 0 }, { 0x20, 0x1fff }, { 0x24, 0 },
    { 0x2c, 0x1fff }, { 0x34, 0x1fff },
    { 0x38, 0x1fff }, { 0x3c, 0x1fff },
};

#define EVO_GPIO_COUNT ARRAY_SIZE(evo_gpio_registers)
#define EVO_GPIO_INPUT 4
#define EVO_GPIO_ENABLE 5
#define EVO_GPIO_RAW 6
#define EVO_GPIO_MASK 7
#define EVO_GPIO_TYPE 8
#define EVO_GPIO_BOTH 9
#define EVO_GPIO_POLARITY 10
#define EVO_GPIO_PINS 0x1fff
#define EVO_USB_CHARGE_N (1u << 9)
#define EVO_BATTERY_SENSE (1u << 11)
/* Firmware samples after 327 ticks of its declared 32768-Hz timer. */
#define EVO_BATTERY_SETTLE_LIMIT_NS 9979248

static const EvoProfileRegister evo_timer_registers[] = {
    { 0x00, UINT32_MAX }, { 0x04, UINT32_MAX },
    { 0x08, UINT32_MAX }, { 0x0c, UINT32_MAX },
    { 0x10, UINT32_MAX }, { 0x14, UINT32_MAX },
    { 0x18, UINT32_MAX }, { 0x1c, UINT32_MAX },
    { 0x20, UINT32_MAX }, { 0x24, UINT32_MAX },
    { 0x28, UINT32_MAX }, { 0x2c, UINT32_MAX },
    { 0x30, 0xfff }, { 0x34, 0x1ff }, { 0x38, 0x1ff },
};

#define EVO_TIMER_COUNT ARRAY_SIZE(evo_timer_registers)

static const EvoProfileRegister evo_watchdog_registers[] = {
    { 0x00, 0 }, { 0x04, UINT32_MAX }, { 0x0c, 0x1f }, { 0x10, 1 },
};

#define EVO_WATCHDOG_COUNT ARRAY_SIZE(evo_watchdog_registers)

static const EvoProfileRegister evo_secctl_experiment_registers[] = {
    { 0x10, 1 },
    { 0x20, 0 }, { 0x28, 7 },
    { 0x60, UINT32_MAX }, { 0x64, UINT32_MAX }, { 0x68, UINT32_MAX },
    { 0x70, UINT32_MAX }, { 0x74, UINT32_MAX }, { 0x78, UINT32_MAX },
    { 0x80, 1 },
    { 0xc0, 0 },
    { 0xd4, 0x110 },
};

#define EVO_SECCTL_EXPERIMENT_COUNT ARRAY_SIZE(evo_secctl_experiment_registers)
#define EVO_SECCTL_EXPERIMENT_BUDGET 512

static bool evo_update_control_clock(Ti84EvoMachineState *s, bool propagate);
static uint32_t evo_gpio_sample(Ti84EvoMachineState *s);
static void evo_gpio_edges(Ti84EvoMachineState *s, uint32_t before);
static void evo_gpio_irq(void *opaque);
static void evo_power_wake_update(Ti84EvoMachineState *s);

struct Ti84EvoMachineState {
    MachineState parent_obj;
    ARMv7MState armv7m;
    MemoryRegion flash;
    MemoryRegion flash_alias;
    MemoryRegion sram[EVO_SRAM_BANKS];
    MemoryRegion sram_alias[EVO_SRAM_BANKS];
    TZMPC sram_mpc[EVO_SRAM_BANKS];
    TZMPC flash_mpc;
    qemu_irq mpc_irq[4];
    MemoryRegion unsupported;
    MemoryRegion mtb;
    char *mtb_profile;
    char *mtb_kind;
    uint32_t mtb_reset_value;
    uint32_t mtb_value;
    MemoryRegion secctl;
    char *secctl_profile;
    char *secctl_kind;
    uint32_t secctl_reset_value;
    uint32_t secctl_value;
    char *secctl_experiment_profile;
    char *secctl_experiment_kind;
    uint32_t secctl_experiment_reset[EVO_SECCTL_EXPERIMENT_COUNT];
    uint32_t secctl_experiment_value[EVO_SECCTL_EXPERIMENT_COUNT];
    bool secctl_experiment_known[EVO_SECCTL_EXPERIMENT_COUNT];
    unsigned secctl_experiment_operations;
    bool secctl_experiment_irq_reset_registered;
    MemoryRegion unsupported_ppb;
    Clock *cpuclk;
    MemoryRegion sysctrl;
    char *sysctrl_profile;
    char *sysctrl_kind;
    uint32_t control_reset[EVO_CONTROL_COUNT];
    uint32_t control_value[EVO_CONTROL_COUNT];
    bool control_known[EVO_CONTROL_COUNT];
    Error *control_migration_blocker;
    uint32_t profile_cpu_hz;
    bool profile_clock_known;
    MemoryRegion icache;
    bool icache_model;
    uint32_t icache_control;
    uint32_t icache_status;
    uint32_t icache_irq_enable;
    bool uart_model;
    bool itm_disabled;
    bool nonsecure_peripherals;
    bool illumination_experiment;
    MemoryRegion illumination;
    uint32_t illumination_words[2];
    unsigned illumination_operations;
    bool ptt_experiment;
    MemoryRegion ptt;
    uint32_t ptt_words[5];
    unsigned ptt_operations;
    char *clcd_dma_security;
    bool panel_presentation;
    DeviceState *clcd;
    SerialMM *uart;
    qemu_irq uart_irq;
    uint32_t uart_clock_hz;
    MemoryRegion gpio;
    char *gpio_profile;
    char *gpio_kind;
    uint32_t gpio_reset[EVO_GPIO_COUNT];
    uint32_t gpio_value[EVO_GPIO_COUNT];
    bool gpio_known[EVO_GPIO_COUNT];
    bool gpio_full;
    bool gpio_irq_reset_registered;
    uint32_t gpio_inputs;
    char *battery_profile;
    QEMUTimer battery_timer;
    bool battery_initialized;
    uint32_t battery_band;
    uint32_t battery_reference;
    uint32_t battery_settle_ns;
    uint32_t battery_source_pc;
    MemoryRegion timers;
    char *timer_profile;
    char *timer_kind;
    uint32_t timer_reset[EVO_TIMER_COUNT];
    uint32_t timer_value[EVO_TIMER_COUNT];
    bool timer_known[EVO_TIMER_COUNT];
    EvoTimerChannel timer_channel[EVO_TIMER_CHANNELS];
    uint32_t timer_apb_hz;
    bool timer_initialized;
    Notifier devices_init_done;
    bool devices_notifier_registered;
    bool timer_reset_registered;
    MemoryRegion watchdog;
    char *watchdog_profile;
    char *watchdog_kind;
    uint32_t watchdog_reset[EVO_WATCHDOG_COUNT];
    uint32_t watchdog_value[EVO_WATCHDOG_COUNT];
    bool watchdog_known[EVO_WATCHDOG_COUNT];
    EvoTimerChannel watchdog_channel;
    uint32_t watchdog_apb_hz;
    bool watchdog_initialized;
    bool watchdog_expired;
    bool watchdog_in_reset;
    bool watchdog_reset_registered;
    char *spi_profile;
    char *nor_state;
    EvoFTSPI020 *spi;
    bool spi_reset_registered;
    bool sha256_model;
    EvoSHA256 *sha256;
    bool sha256_reset_registered;
    char *ssp_profile;
    EvoFTSSP010 *ssp;
    bool ssp_reset_registered;
    char *keypad_profile;
    EvoKeypad *keypad;
    bool keypad_reset_registered;
    uint32_t on_wake_cause_mask;
    qemu_irq on_wake_irq;
    qemu_irq on_wake_target;
    bool on_wake_level;
    bool on_wake_in_reset;
    bool on_wake_irq21;
    qemu_irq on_wake_power_irq;
    bool on_wake_power_level;
    bool power_wake_request;
    qemu_irq wfi_wake_irq;
    bool power_wake_level;
    char *trng_profile;
    EvoTRNG *trng;
    char *rtc_profile;
    EvoFTRTC011 *rtc;
    bool rtc_reset_registered;
    char *tcpc_profile;
    EvoFTCPD210 *tcpc;
    bool tcpc_reset_registered;
    char *fotg_profile;
    EvoFOTG210 *fotg;
    bool fotg_reset_registered;
    bool usb_charging;
};

static MemTxResult evo_unsupported_access(Ti84EvoMachineState *s,
                                         hwaddr address, unsigned size,
                                         bool write, MemTxAttrs attrs,
                                         const char *region)
{
    fprintf(stderr,
            "EVO_UNSUPPORTED {\"region\":\"%s\",\"address\":%" PRIu64
            ",\"size\":%u,\"write\":%s,\"secure\":%s,\"pc\":%u}\n",
            region, address, size, write ? "true" : "false",
            attrs.unspecified ? "null" : attrs.secure ? "true" : "false",
            s->armv7m.cpu ? s->armv7m.cpu->env.regs[15] : 0);
    /* Stop before the guest can observe an invented value or bus response. */
    exit(EXIT_FAILURE);
}

static void evo_unwired_mpc_irq(void *opaque, int bank, int level)
{
    Ti84EvoMachineState *s = opaque;

    if (level) {
        hwaddr base = bank < EVO_SRAM_BANKS ?
            0x50204000 + bank * 0x1000 : 0x50208000;
        evo_unsupported_access(s, base, 0, false, MEMTXATTRS_UNSPECIFIED,
                               "unwired-mpc-interrupt");
    }
}

static void evo_uart_irq(void *opaque, int line, int level)
{
    Ti84EvoMachineState *s = opaque;

    if (s->armv7m.cpu) {
        qemu_set_irq(qdev_get_gpio_in(DEVICE(&s->armv7m), 17), level);
    }
}

static MemoryRegion *evo_make_mpc(Ti84EvoMachineState *s, TZMPC *mpc,
                                   MemoryRegion *backing, const char *name,
                                   hwaddr registers, int bank)
{
    object_initialize_child(OBJECT(s), name, mpc, TYPE_TZ_MPC);
    object_property_set_link(OBJECT(mpc), "downstream", OBJECT(backing),
                             &error_fatal);
    sysbus_realize(SYS_BUS_DEVICE(mpc), &error_fatal);
    sysbus_mmio_map(SYS_BUS_DEVICE(mpc), 0, registers);
    s->mpc_irq[bank] = qemu_allocate_irq(evo_unwired_mpc_irq, s, bank);
    qdev_connect_gpio_out_named(DEVICE(mpc), "irq", 0, s->mpc_irq[bank]);
    return sysbus_mmio_get_region(SYS_BUS_DEVICE(mpc), 1);
}

static MemTxResult evo_unmapped_read(void *opaque, hwaddr address,
                                     uint64_t *value, unsigned size,
                                     MemTxAttrs attrs)
{
    *value = 0;
    if (!attrs.unspecified && attrs.requester_id == EVO_CLCD_REQUESTER_ID) {
        return MEMTX_DECODE_ERROR;
    }
    return evo_unsupported_access(opaque, address, size, false, attrs,
                                  "unmapped");
}

static MemTxResult evo_unmapped_write(void *opaque, hwaddr address,
                                      uint64_t value, unsigned size,
                                      MemTxAttrs attrs)
{
    return evo_unsupported_access(opaque, address, size, true, attrs,
                                  "unmapped");
}

static MemTxResult evo_flash_read(void *opaque, hwaddr offset,
                                  uint64_t *value, unsigned size,
                                  MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    const uint8_t *bytes = memory_region_get_ram_ptr(&s->flash);
    *value = 0;
    if (offset > EVO_FLASH_SIZE || size > EVO_FLASH_SIZE - offset) {
        return evo_unsupported_access(s, offset, size, false, attrs,
                                      "flash-offset");
    }
    for (unsigned i = 0; i < size; i++) {
        *value |= (uint64_t)bytes[offset + i] << (i * 8);
    }
    return MEMTX_OK;
}

static MemTxResult evo_flash_write(void *opaque, hwaddr offset,
                                   uint64_t value, unsigned size,
                                   MemTxAttrs attrs)
{
    return evo_unsupported_access(opaque, offset, size, true, attrs,
                                  "read-only-flash-offset");
}

static const MemoryRegionOps evo_unmapped_ops = {
    .read_with_attrs = evo_unmapped_read,
    .write_with_attrs = evo_unmapped_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static MemTxResult evo_mtb_read(void *opaque, hwaddr offset,
                               uint64_t *value, unsigned size,
                               MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;

    if (!s->mtb_profile || offset != 0x18 || size != 4 ||
        (!attrs.unspecified && attrs.user)) {
        return evo_unsupported_access(s, 0xe0043000 + offset, size,
                                      false, attrs, "unmodeled-mtb");
    }
    *value = s->mtb_value;
    return MEMTX_OK;
}

static MemTxResult evo_mtb_write(void *opaque, hwaddr offset,
                                uint64_t value, unsigned size,
                                MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;

    if (!s->mtb_profile || offset != 0x18 || size != 4 ||
        (!attrs.unspecified && (!attrs.secure || attrs.user)) ||
        ((value ^ s->mtb_value) & ~2u)) {
        return evo_unsupported_access(s, 0xe0043000 + offset, size,
                                      true, attrs, "unmodeled-mtb");
    }
    s->mtb_value = value;
    return MEMTX_OK;
}

static const MemoryRegionOps evo_mtb_ops = {
    .read_with_attrs = evo_mtb_read,
    .write_with_attrs = evo_mtb_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static void evo_mtb_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    s->mtb_value = s->mtb_reset_value;
}

static char *evo_get_mtb_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->mtb_profile);
}

static void evo_set_mtb_profile(Object *object, const char *value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "MTB profile is a startup-only property");
        return;
    }
    g_free(s->mtb_profile);
    s->mtb_profile = g_strdup(value);
}

static int evo_secctl_experiment_index(Ti84EvoMachineState *s, hwaddr offset)
{
    if (s->secctl_experiment_profile) {
        for (unsigned i = 0; i < EVO_SECCTL_EXPERIMENT_COUNT; i++) {
            if (evo_secctl_experiment_registers[i].offset == offset &&
                s->secctl_experiment_known[i]) {
                return i;
            }
        }
    }
    return -1;
}

static void evo_secctl_experiment_audit(Ti84EvoMachineState *s, hwaddr offset,
                                        uint32_t value, bool write,
                                        MemTxAttrs attrs)
{
    if (s->secctl_experiment_operations >= EVO_SECCTL_EXPERIMENT_BUDGET) {
        evo_unsupported_access(s, 0x50201000 + offset, 4, write, attrs,
                               "secctl-experiment-operation-budget");
    }
    s->secctl_experiment_operations++;
    fprintf(stderr, "EVO_HYPOTHESIS {\"device\":\"security-control\","
            "\"address\":%" PRIu64 ",\"value\":%u,\"write\":%s,"
            "\"pc\":%u,\"operation\":%u,"
            "\"semantics\":\"declared-virtual-control-state\","
            "\"security_effects_modeled\":false}\n",
            0x50201000 + offset, value, write ? "true" : "false",
            s->armv7m.cpu ? s->armv7m.cpu->env.regs[15] : 0,
            s->secctl_experiment_operations);
}

static void evo_secctl_experiment_irq(void *opaque)
{
    Ti84EvoMachineState *s = opaque;
    int status = evo_secctl_experiment_index(s, 0x20);
    int mask = evo_secctl_experiment_index(s, 0x28);

    if (s->armv7m.cpu && status >= 0 && mask >= 0) {
        qemu_set_irq(qdev_get_gpio_in(DEVICE(&s->armv7m), 8),
                     !!(s->secctl_experiment_value[status] &
                        s->secctl_experiment_value[mask] & 7));
    }
}

static MemTxResult evo_secctl_read(void *opaque, hwaddr offset,
                                  uint64_t *value, unsigned size,
                                  MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    int index;

    if (size != 4 || offset == 0xd4 ||
        (!attrs.unspecified && (!attrs.secure || attrs.user))) {
        return evo_unsupported_access(s, 0x50201000 + offset, size, false,
                                      attrs, "unmodeled-secctl");
    }
    if (offset == 0x14) {
        *value = s->secctl_value;
        return MEMTX_OK;
    }
    index = evo_secctl_experiment_index(s, offset);
    if (index < 0) {
        return evo_unsupported_access(s, 0x50201000 + offset, size, false,
                                      attrs, "unmodeled-secctl");
    }
    *value = s->secctl_experiment_value[index];
    evo_secctl_experiment_audit(s, offset, *value, false, attrs);
    return MEMTX_OK;
}

static void evo_secctl_flush(CPUState *cpu, run_on_cpu_data data)
{
    tlb_flush(cpu);
}

static void evo_secctl_set_nsc(Ti84EvoMachineState *s, uint32_t value)
{
    if (s->secctl_value != value) {
        s->secctl_value = value;
        if (s->armv7m.cpu) {
            run_on_cpu(CPU(s->armv7m.cpu), evo_secctl_flush, RUN_ON_CPU_NULL);
        }
    }
}

static MemTxResult evo_secctl_write(void *opaque, hwaddr offset,
                                   uint64_t value, unsigned size,
                                   MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    int index;

    if (size != 4 ||
        (!attrs.unspecified && (!attrs.secure || attrs.user))) {
        return evo_unsupported_access(s, 0x50201000 + offset, size, true,
                                      attrs, "unmodeled-secctl");
    }
    if (offset == 0x14) {
        if (value & ~1u) {
            return evo_unsupported_access(s, 0x50201000 + offset, size, true,
                                          attrs, "unmodeled-secctl");
        }
        evo_secctl_set_nsc(s, value);
        return MEMTX_OK;
    }
    if (offset == 0x24) {
        index = evo_secctl_experiment_index(s, 0x20);
        if (index < 0 || (value & ~7u)) {
            return evo_unsupported_access(s, 0x50201000 + offset, size, true,
                                          attrs, "unmodeled-secctl");
        }
        evo_secctl_experiment_audit(s, offset, value, true, attrs);
        s->secctl_experiment_value[index] &= ~value;
        evo_secctl_experiment_irq(s);
        return MEMTX_OK;
    }
    index = evo_secctl_experiment_index(s, offset);
    if (index < 0 ||
        !evo_secctl_experiment_registers[index].write_mask ||
        ((value ^ s->secctl_experiment_value[index]) &
         ~evo_secctl_experiment_registers[index].write_mask)) {
        return evo_unsupported_access(s, 0x50201000 + offset, size, true,
                                      attrs, "unmodeled-secctl");
    }
    if (offset == 0xd4 &&
        !((value == 0x10 && s->secctl_experiment_value[index] != 0x10) ||
          (value == 0x100 && s->secctl_experiment_value[index] == 0x10))) {
        return evo_unsupported_access(s, 0x50201000 + offset, size, true,
                                      attrs, "secctl-power-command-order");
    }
    evo_secctl_experiment_audit(s, offset, value, true, attrs);
    s->secctl_experiment_value[index] = value;
    if (offset == 0xd4) {
        evo_power_wake_update(s);
    }
    if (offset == 0x28) {
        evo_secctl_experiment_irq(s);
    }
    return MEMTX_OK;
}

static const MemoryRegionOps evo_secctl_ops = {
    .read_with_attrs = evo_secctl_read,
    .write_with_attrs = evo_secctl_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static void evo_secctl_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    evo_secctl_set_nsc(s, s->secctl_reset_value);
    memcpy(s->secctl_experiment_value, s->secctl_experiment_reset,
           sizeof(s->secctl_experiment_value));
    evo_power_wake_update(s);
    evo_secctl_experiment_irq(s);
}

static char *evo_get_secctl_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->secctl_profile);
}

static void evo_set_secctl_profile(Object *object, const char *value,
                                   Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "security-control profile is a startup-only property");
        return;
    }
    g_free(s->secctl_profile);
    s->secctl_profile = g_strdup(value);
}

static char *evo_get_secctl_experiment_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->secctl_experiment_profile);
}

static void evo_set_secctl_experiment_profile(Object *object, const char *value,
                                              Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "SECCTL experiment is a startup-only property");
        return;
    }
    g_free(s->secctl_experiment_profile);
    s->secctl_experiment_profile = g_strdup(value);
}

static MemTxResult evo_ppb_read(void *opaque, hwaddr offset,
                                uint64_t *value, unsigned size,
                                MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;

    *value = 0;
    if (s->itm_disabled && offset == 0xe80 && size == 4 &&
        (attrs.unspecified || !attrs.user)) {
        return MEMTX_OK;
    }
    return evo_unsupported_access(opaque, 0xe0000000 + offset, size,
                                  false, attrs, "unmodeled-ppb");
}

static MemTxResult evo_ppb_write(void *opaque, hwaddr offset,
                                 uint64_t value, unsigned size,
                                 MemTxAttrs attrs)
{
    return evo_unsupported_access(opaque, 0xe0000000 + offset, size,
                                  true, attrs, "unmodeled-ppb");
}

static const MemoryRegionOps evo_ppb_ops = {
    .read_with_attrs = evo_ppb_read,
    .write_with_attrs = evo_ppb_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static void evo_icache_irq(Ti84EvoMachineState *s)
{
    if (s->armv7m.cpu) {
        qemu_set_irq(qdev_get_gpio_in(DEVICE(&s->armv7m), 10),
                    (s->icache_status & s->icache_irq_enable) != 0);
    }
}

static void evo_icache_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    /* SSE-200 field-table reset, not a captured TI handoff value. */
    s->icache_control = 0x40;
    s->icache_status = 0;
    s->icache_irq_enable = 0;
    evo_icache_irq(s);
}

static MemTxResult evo_icache_read(void *opaque, hwaddr offset,
                                   uint64_t *value, unsigned size,
                                   MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;

    if (size != 4 || (!attrs.unspecified && (!attrs.secure || attrs.user))) {
        return evo_unsupported_access(s, 0x50005000 + offset, size,
                                      false, attrs, "icache-access");
    }
    switch (offset) {
    case 4:
        *value = s->icache_control;
        return MEMTX_OK;
    case 0x100:
        *value = s->icache_status;
        return MEMTX_OK;
    case 0x108:
        *value = s->icache_irq_enable;
        return MEMTX_OK;
    default:
        return evo_unsupported_access(s, 0x50005000 + offset, size,
                                      false, attrs,
                                      "unmodeled-icache-register");
    }
}

static MemTxResult evo_icache_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size,
                                    MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    uint32_t old;

    if (size != 4 || (!attrs.unspecified && (!attrs.secure || attrs.user))) {
        return evo_unsupported_access(s, 0x50005000 + offset, size,
                                      true, attrs, "icache-access");
    }
    switch (offset) {
    case 4:
        if (value & ~0x7du) {
            break;
        }
        old = s->icache_control;
        s->icache_control = 0x40 | (value & 0x29);
        /*
         * This functional backend has coherent instruction fetches, not
         * simulated cache lines. Maintenance completes synchronously. FINV
         * and STATC are strobes, not persistent bits or fabricated counters.
         */
        if (value & 4) {
            s->icache_status |= 1;
        }
        if ((old ^ value) & 1) {
            s->icache_status |= value & 1 ? 4 : 2;
        }
        evo_icache_irq(s);
        return MEMTX_OK;
    case 0x104:
        if (value & ~0x3fu) {
            break;
        }
        s->icache_status &= ~value;
        evo_icache_irq(s);
        return MEMTX_OK;
    case 0x108:
        if (value & ~0x3fu) {
            break;
        }
        s->icache_irq_enable = value;
        evo_icache_irq(s);
        return MEMTX_OK;
    default:
        break;
    }
    return evo_unsupported_access(s, 0x50005000 + offset, size,
                                  true, attrs, "unmodeled-icache-write");
}

static const MemoryRegionOps evo_icache_ops = {
    .read_with_attrs = evo_icache_read,
    .write_with_attrs = evo_icache_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static bool evo_get_icache_model(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->icache_model;
}

static void evo_set_icache_model(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "instruction-cache model is a startup-only property");
        return;
    }
    s->icache_model = value;
}

static bool evo_get_itm_disabled(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->itm_disabled;
}

static void evo_set_itm_disabled(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "ITM trace configuration is a startup-only property");
        return;
    }
    s->itm_disabled = value;
}

static bool evo_get_uart_model(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->uart_model;
}

static bool evo_get_nonsecure_peripherals(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->nonsecure_peripherals;
}

static void evo_set_nonsecure_peripherals(Object *object, bool value,
                                           Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "peripheral routing is a startup-only property");
        return;
    }
    s->nonsecure_peripherals = value;
}

static bool evo_peripheral_access(Ti84EvoMachineState *s, MemTxAttrs attrs)
{
    return attrs.unspecified ||
           (!attrs.user && (attrs.secure || s->nonsecure_peripherals));
}

static bool evo_get_illumination_experiment(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->illumination_experiment;
}

static void evo_set_illumination_experiment(Object *object, bool value,
                                            Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "illumination experiment is a startup-only property");
        return;
    }
    s->illumination_experiment = value;
}

static MemTxResult evo_illumination_read(void *opaque, hwaddr offset,
                                        uint64_t *value, unsigned size,
                                        MemTxAttrs attrs)
{
    return evo_unsupported_access(opaque, 0x40104000 + offset, size, false,
                                  attrs, "illumination-readback-unknown");
}

static MemTxResult evo_illumination_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size,
                                         MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;

    if ((offset != 0 && offset != 4) || size != 4 ||
        !evo_peripheral_access(s, attrs)) {
        return evo_unsupported_access(s, 0x40104000 + offset, size, true,
                                      attrs, "illumination-access-unknown");
    }
    if (s->illumination_operations >= 512) {
        return evo_unsupported_access(s, 0x40104000 + offset, size, true,
                                      attrs, "illumination-operation-budget");
    }
    s->illumination_words[offset / 4] = value;
    s->illumination_operations++;
    fprintf(stderr, "EVO_ILLUMINATION {\"address\":%" PRIu64 ","
            "\"value\":%u,\"operation\":%u,\"pc\":%u,"
            "\"physical_effects_modeled\":false}\n",
            0x40104000 + offset, (uint32_t)value, s->illumination_operations,
            s->armv7m.cpu ? s->armv7m.cpu->env.regs[15] : 0);
    return MEMTX_OK;
}

static const MemoryRegionOps evo_illumination_ops = {
    .read_with_attrs = evo_illumination_read,
    .write_with_attrs = evo_illumination_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static bool evo_get_ptt_experiment(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->ptt_experiment;
}

static void evo_set_ptt_experiment(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "PTT experiment is a startup-only property");
        return;
    }
    s->ptt_experiment = value;
}

static MemTxResult evo_ptt_read(void *opaque, hwaddr offset, uint64_t *value,
                                unsigned size, MemTxAttrs attrs)
{
    return evo_unsupported_access(opaque, 0x50202b00 + offset, size, false,
                                  attrs, "ptt-readback-unknown");
}

static MemTxResult evo_ptt_write(void *opaque, hwaddr offset, uint64_t value,
                                 unsigned size, MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;

    if (offset > 0x10 || (offset & 3) || size != 4 ||
        (!attrs.unspecified && (!attrs.secure || attrs.user))) {
        return evo_unsupported_access(s, 0x50202b00 + offset, size, true,
                                      attrs, "ptt-access-unknown");
    }
    if (s->ptt_operations >= 512) {
        return evo_unsupported_access(s, 0x50202b00 + offset, size, true,
                                      attrs, "ptt-operation-budget");
    }
    s->ptt_words[offset / 4] = value;
    s->ptt_operations++;
    fprintf(stderr, "EVO_PTT {\"address\":%" PRIu64 ",\"value\":%u,"
            "\"operation\":%u,\"pc\":%u,\"physical_effects_modeled\":false}\n",
            0x50202b00 + offset, (uint32_t)value, s->ptt_operations,
            s->armv7m.cpu ? s->armv7m.cpu->env.regs[15] : 0);
    return MEMTX_OK;
}

static const MemoryRegionOps evo_ptt_ops = {
    .read_with_attrs = evo_ptt_read,
    .write_with_attrs = evo_ptt_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static bool evo_get_panel_presentation(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->panel_presentation;
}

static void evo_set_panel_presentation(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "panel presentation is a startup-only property");
        return;
    }
    s->panel_presentation = value;
}

static char *evo_get_clcd_dma_security(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->clcd_dma_security);
}

static void evo_set_clcd_dma_security(Object *object, const char *value,
                                      Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "CLCD DMA security is a startup-only property");
        return;
    }
    if (strcmp(value, "secure") && strcmp(value, "nonsecure")) {
        error_setg(errp, "x-clcd-dma-security must be secure or nonsecure");
        return;
    }
    g_free(s->clcd_dma_security);
    s->clcd_dma_security = g_strdup(value);
}

static void evo_set_uart_model(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "UART model is a startup-only property");
        return;
    }
    s->uart_model = value;
}

static const MemoryRegionOps evo_flash_ops = {
    .read_with_attrs = evo_flash_read,
    .write_with_attrs = evo_flash_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static int evo_profile_index(const EvoProfileRegister *registers,
                              size_t count, hwaddr offset)
{
    for (int i = 0; i < count; i++) {
        if (registers[i].offset == offset) {
            return i;
        }
    }
    return -1;
}

static int evo_control_index(hwaddr offset)
{
    return evo_profile_index(evo_control_registers, EVO_CONTROL_COUNT, offset);
}

static uint32_t evo_timer_frequency(Ti84EvoMachineState *s, int channel)
{
    return s->timer_value[EVO_TIMER_CONTROL] & (1u << (channel * 3 + 1)) ?
        32768 : s->timer_apb_hz;
}

static bool evo_timer_crossed(uint32_t from, uint32_t to, uint32_t match,
                              bool up)
{
    return up ? match > from && match <= to : match < from && match >= to;
}

static uint32_t evo_timer_advance(uint32_t *counter, uint32_t reload,
                                  const uint32_t *matches, bool up,
                                  uint64_t ticks)
{
    uint32_t from = *counter;
    uint32_t events = 0;
    uint64_t terminal = up ? EVO_TIMER_MODULUS - from : (uint64_t)from + 1;
    uint64_t period = up ? EVO_TIMER_MODULUS - reload : (uint64_t)reload + 1;

    if (!ticks) {
        return 0;
    }
    if (ticks < terminal) {
        *counter = up ? from + ticks : from - ticks;
        for (int i = 0; i < 2; i++) {
            if (evo_timer_crossed(from, *counter, matches[i], up)) {
                events |= 1u << i;
            }
        }
        return events;
    }
    events = 4;
    ticks -= terminal;
    for (int i = 0; i < 2; i++) {
        if ((up ? matches[i] > from : matches[i] < from) ||
            matches[i] == reload ||
            (ticks >= period && (up ? matches[i] >= reload :
                                      matches[i] <= reload))) {
            events |= 1u << i;
        }
    }
    ticks %= period;
    *counter = up ? reload + ticks : reload - ticks;
    for (int i = 0; i < 2; i++) {
        if (evo_timer_crossed(reload, *counter, matches[i], up)) {
            events |= 1u << i;
        }
    }
    return events;
}

static void evo_timer_update_irqs(Ti84EvoMachineState *s)
{
    if (!s->armv7m.cpu) {
        return;
    }
    for (int i = 0; i < EVO_TIMER_CHANNELS; i++) {
        uint32_t pending = (s->timer_value[EVO_TIMER_STATUS] &
                            ~s->timer_value[EVO_TIMER_MASK]) >> (i * 3);

        pending &= s->timer_value[EVO_TIMER_CONTROL] &
                   (1u << (i * 3 + 2)) ? 7 : 3;
        qemu_set_irq(qdev_get_gpio_in(DEVICE(&s->armv7m), i + 1), pending != 0);
    }
}

static uint64_t evo_counter_ticks(EvoTimerChannel *channel, uint32_t frequency,
                                  int64_t now, hwaddr base)
{
    uint64_t low, high, before;
    uint64_t elapsed;

    if (now < channel->timestamp) {
        evo_unsupported_access(channel->machine, base, 0, false,
                               MEMTXATTRS_UNSPECIFIED,
                               "counter-clock-regression");
    }
    elapsed = now - channel->timestamp;
    channel->timestamp = now;
    if (!frequency || !elapsed) {
        return 0;
    }
    mulu64(&low, &high, elapsed, frequency);
    before = low;
    low += channel->phase;
    high += low < before;
    channel->phase = divu128(&low, &high, NANOSECONDS_PER_SECOND);
    /* Supported clock rates keep the elapsed tick count in 64 bits. */
    assert(high == 0);
    return low;
}

static void evo_timer_sync(Ti84EvoMachineState *s)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint32_t control = s->timer_value[EVO_TIMER_CONTROL];

    for (int i = 0; i < EVO_TIMER_CHANNELS; i++) {
        EvoTimerChannel *channel = &s->timer_channel[i];
        uint64_t ticks;
        uint32_t events;

        ticks = evo_counter_ticks(channel,
                                  control & (1u << (i * 3)) ?
                                  evo_timer_frequency(s, i) : 0,
                                  now, EVO_TIMER_BASE + i * 0x10);
        if (control & (1u << (i * 3))) {
            events = evo_timer_advance(&s->timer_value[i * 4],
                                       s->timer_value[i * 4 + 1],
                                       &s->timer_value[i * 4 + 2],
                                       control & (1u << (9 + i)), ticks);
            s->timer_value[EVO_TIMER_STATUS] |= events << (i * 3);
        }
    }
    evo_timer_update_irqs(s);
}

static uint64_t evo_timer_match_distance(uint32_t count, uint32_t reload,
                                         uint32_t match, bool up)
{
    if (up) {
        if (match > count) {
            return (uint64_t)match - count;
        }
        if (match >= reload) {
            return EVO_TIMER_MODULUS - count + match - reload;
        }
    } else {
        if (match < count) {
            return (uint64_t)count - match;
        }
        if (match <= reload) {
            return (uint64_t)count + 1 + reload - match;
        }
    }
    return UINT64_MAX;
}

static void evo_timer_rearm(Ti84EvoMachineState *s)
{
    uint32_t control = s->timer_value[EVO_TIMER_CONTROL];

    for (int i = 0; i < EVO_TIMER_CHANNELS; i++) {
        EvoTimerChannel *channel = &s->timer_channel[i];
        uint32_t count = s->timer_value[i * 4];
        uint32_t reload = s->timer_value[i * 4 + 1];
        uint32_t pending = s->timer_value[EVO_TIMER_STATUS] >> (i * 3);
        bool up = control & (1u << (9 + i));
        uint64_t distance = UINT64_MAX;
        uint64_t duration, ticks;
        uint32_t frequency;

        timer_del(&channel->event);
        if (!(control & (1u << (i * 3)))) {
            continue;
        }
        if (!(pending & 4)) {
            distance = up ? EVO_TIMER_MODULUS - count : (uint64_t)count + 1;
        }
        for (int j = 0; j < 2; j++) {
            if (!(pending & (1u << j))) {
                ticks = evo_timer_match_distance(count, reload,
                                                 s->timer_value[i * 4 + 2 + j],
                                                 up);
                distance = MIN(distance, ticks);
            }
        }
        if (distance == UINT64_MAX) {
            continue;
        }
        frequency = evo_timer_frequency(s, i);
        duration = distance * NANOSECONDS_PER_SECOND - channel->phase;
        duration = duration / frequency + (duration % frequency != 0);
        if (duration > INT64_MAX - channel->timestamp) {
            evo_unsupported_access(s, EVO_TIMER_BASE, 0, false,
                                   MEMTXATTRS_UNSPECIFIED,
                                   "timer-deadline-overflow");
        }
        timer_mod_ns(&channel->event, channel->timestamp + duration);
    }
}

static void evo_timer_event(void *opaque)
{
    EvoTimerChannel *channel = opaque;

    evo_timer_sync(channel->machine);
    evo_timer_rearm(channel->machine);
}

static void evo_timer_set_apb(Ti84EvoMachineState *s, uint32_t frequency)
{
    evo_timer_sync(s);
    if (s->timer_apb_hz != frequency) {
        fprintf(stderr, "EVO_CLOCK_HYPOTHESIS {\"device\":\"timer\","
                "\"apb_clock_hz\":%u,\"timing_validated\":false}\n",
                frequency);
    }
    s->timer_apb_hz = frequency;
    evo_timer_rearm(s);
}

static void evo_timer_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    memcpy(s->timer_value, s->timer_reset, sizeof(s->timer_value));
    for (int i = 0; i < EVO_TIMER_CHANNELS; i++) {
        s->timer_channel[i].phase = 0;
        s->timer_channel[i].timestamp = now;
    }
    evo_timer_update_irqs(s);
    evo_timer_rearm(s);
}

static uint32_t evo_watchdog_frequency(Ti84EvoMachineState *s)
{
    return s->watchdog_value[EVO_WATCHDOG_CONTROL] & 0x10 ?
        32768 : s->watchdog_apb_hz;
}

static void evo_watchdog_irq(Ti84EvoMachineState *s)
{
    if (s->armv7m.cpu) {
        qemu_set_irq(qdev_get_gpio_in(DEVICE(&s->armv7m), 12),
                    (s->watchdog_value[EVO_WATCHDOG_CONTROL] & 4) &&
                    (s->watchdog_value[EVO_WATCHDOG_STATUS] & 1));
    }
}

static void evo_watchdog_expire(Ti84EvoMachineState *s)
{
    uint32_t control = s->watchdog_value[EVO_WATCHDOG_CONTROL];

    s->watchdog_expired = true;
    s->watchdog_value[EVO_WATCHDOG_COUNTER] = 0;
    s->watchdog_channel.phase = 0;
    s->watchdog_value[EVO_WATCHDOG_STATUS] |= 1;
    evo_watchdog_irq(s);
    fprintf(stderr, "EVO_WATCHDOG {\"expired\":true,\"interrupt\":%s,"
            "\"system_reset_requested\":%s,\"external_output\":%s,"
            "\"external_output_wired\":false}\n",
            control & 4 ? "true" : "false",
            control & 2 ? "true" : "false",
            control & 8 ? "true" : "false");
    if (control & 2) {
        watchdog_perform_action();
    } else if ((control & 8) && !(control & 4)) {
        evo_unsupported_access(s, EVO_WATCHDOG_BASE, 0, false,
                               MEMTXATTRS_UNSPECIFIED,
                               "unwired-watchdog-external-output");
    }
}

static void evo_watchdog_sync(Ti84EvoMachineState *s)
{
    bool active = (s->watchdog_value[EVO_WATCHDOG_CONTROL] & 1) &&
                  !s->watchdog_expired && !s->watchdog_in_reset;
    uint64_t ticks = evo_counter_ticks(&s->watchdog_channel,
                                       active ? evo_watchdog_frequency(s) : 0,
                                       qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
                                       EVO_WATCHDOG_BASE);

    if (active) {
        if (ticks >= s->watchdog_value[EVO_WATCHDOG_COUNTER]) {
            evo_watchdog_expire(s);
        } else {
            s->watchdog_value[EVO_WATCHDOG_COUNTER] -= ticks;
        }
    }
}

static void evo_watchdog_rearm(Ti84EvoMachineState *s)
{
    EvoTimerChannel *channel = &s->watchdog_channel;
    uint64_t duration;
    uint32_t frequency;

    timer_del(&channel->event);
    if (!(s->watchdog_value[EVO_WATCHDOG_CONTROL] & 1) ||
        s->watchdog_expired || s->watchdog_in_reset) {
        return;
    }
    frequency = evo_watchdog_frequency(s);
    duration = (uint64_t)s->watchdog_value[EVO_WATCHDOG_COUNTER] *
               NANOSECONDS_PER_SECOND;
    duration = duration > channel->phase ? duration - channel->phase : 0;
    duration = duration / frequency + (duration % frequency != 0);
    if (duration > INT64_MAX - channel->timestamp) {
        evo_unsupported_access(s, EVO_WATCHDOG_BASE, 0, false,
                               MEMTXATTRS_UNSPECIFIED,
                               "watchdog-deadline-overflow");
    }
    timer_mod_ns(&channel->event, channel->timestamp + duration);
}

static void evo_watchdog_event(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    evo_watchdog_sync(s);
    evo_watchdog_rearm(s);
}

static void evo_watchdog_set_apb(Ti84EvoMachineState *s, uint32_t frequency)
{
    evo_watchdog_sync(s);
    if (s->watchdog_apb_hz != frequency) {
        fprintf(stderr, "EVO_CLOCK_HYPOTHESIS {\"device\":\"watchdog\","
                "\"apb_clock_hz\":%u,\"timing_validated\":false}\n",
                frequency);
    }
    s->watchdog_apb_hz = frequency;
    evo_watchdog_rearm(s);
}

static void evo_watchdog_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    memcpy(s->watchdog_value, s->watchdog_reset, sizeof(s->watchdog_value));
    s->watchdog_channel.phase = 0;
    s->watchdog_channel.timestamp = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    s->watchdog_expired = false;
    s->watchdog_in_reset = false;
    evo_watchdog_irq(s);
    evo_watchdog_rearm(s);
}

static MemTxResult evo_watchdog_read(void *opaque, hwaddr offset,
                                     uint64_t *value, unsigned size,
                                     MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    int index = evo_profile_index(evo_watchdog_registers, EVO_WATCHDOG_COUNT,
                                  offset);

    if (size != 4 || index < 0 ||
        (!attrs.unspecified && (!attrs.secure || attrs.user))) {
        return evo_unsupported_access(s, EVO_WATCHDOG_BASE + offset, size,
                                      false, attrs,
                                      "unmodeled-watchdog-access");
    }
    evo_watchdog_sync(s);
    *value = s->watchdog_value[index];
    evo_watchdog_rearm(s);
    return MEMTX_OK;
}

static MemTxResult evo_watchdog_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size,
                                      MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;

    if (size != 4 ||
        (!attrs.unspecified && (!attrs.secure || attrs.user))) {
        return evo_unsupported_access(s, EVO_WATCHDOG_BASE + offset, size,
                                      true, attrs,
                                      "unmodeled-watchdog-access");
    }
    evo_watchdog_sync(s);
    switch (offset) {
    case 4:
        s->watchdog_value[EVO_WATCHDOG_LOAD] = value;
        break;
    case 8:
        if (value != 0x5ab9) {
            goto unsupported;
        }
        s->watchdog_value[EVO_WATCHDOG_COUNTER] =
            s->watchdog_value[EVO_WATCHDOG_LOAD];
        s->watchdog_channel.phase = 0;
        s->watchdog_expired = false;
        break;
    case 0xc:
        if (value & ~0x1fu) {
            goto unsupported;
        }
        if ((value & 1) && !(s->watchdog_value[EVO_WATCHDOG_CONTROL] & 1)) {
            s->watchdog_expired = false;
        }
        s->watchdog_value[EVO_WATCHDOG_CONTROL] = value;
        break;
    case 0x14:
        if (value & ~1u) {
            goto unsupported;
        }
        s->watchdog_value[EVO_WATCHDOG_STATUS] &= ~value;
        break;
    default:
        goto unsupported;
    }
    evo_watchdog_irq(s);
    evo_watchdog_rearm(s);
    return MEMTX_OK;

unsupported:
    return evo_unsupported_access(s, EVO_WATCHDOG_BASE + offset, size,
                                  true, attrs, "unmodeled-watchdog-write");
}

static const MemoryRegionOps evo_watchdog_ops = {
    .read_with_attrs = evo_watchdog_read,
    .write_with_attrs = evo_watchdog_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static char *evo_get_watchdog_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->watchdog_profile);
}

static void evo_set_watchdog_profile(Object *object, const char *value,
                                     Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "watchdog profile is a startup-only property");
        return;
    }
    g_free(s->watchdog_profile);
    s->watchdog_profile = g_strdup(value);
}

static MemTxResult evo_peripheral_unsupported(void *opaque, hwaddr address,
                                            unsigned size, bool write,
                                            MemTxAttrs attrs,
                                            const char *reason)
{
    return evo_unsupported_access(opaque, address, size, write, attrs, reason);
}

static void evo_spi_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    evo_ftspi020_reset(s->spi);
}

static char *evo_get_spi_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->spi_profile);
}

static void evo_set_spi_profile(Object *object, const char *value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "FTSPI020 profile is a startup-only property");
        return;
    }
    g_free(s->spi_profile);
    s->spi_profile = g_strdup(value);
}

static void evo_sha256_machine_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    evo_sha256_reset(s->sha256);
}

static char *evo_get_nor_state(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->nor_state);
}

static void evo_set_nor_state(Object *object, const char *value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->spi || !value[0]) {
        error_setg(errp, "NOR state requires a nonempty, "
                   "startup-only drive ID");
        return;
    }
    g_free(s->nor_state);
    s->nor_state = g_strdup(value);
}

static void evo_ssp_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    evo_ftssp010_reset(s->ssp);
}

static char *evo_get_ssp_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->ssp_profile);
}

static void evo_set_ssp_profile(Object *object, const char *value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "FTSSP010 profile is a startup-only property");
        return;
    }
    g_free(s->ssp_profile);
    s->ssp_profile = g_strdup(value);
}

static bool evo_get_sha256_model(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->sha256_model;
}

static void evo_power_wake_update(Ti84EvoMachineState *s)
{
    if (s->wfi_wake_irq) {
        uint32_t cause = s->control_value[evo_control_index(0x08)];
        uint32_t control = s->control_value[evo_control_index(0x94)];
        int power = evo_secctl_experiment_index(s, 0xd4);
        bool level = s->power_wake_request && (control & 0x100) &&
                     s->secctl_experiment_value[power] == 0x10 &&
                     (cause & s->on_wake_cause_mask);

        if (level != s->power_wake_level) {
            fprintf(stderr, "EVO_POWER_WAKE_REQUEST {\"level\":%s,"
                    "\"mask\":%u,\"cause\":%u,\"control94\":%u,"
                    "\"d4\":%u,\"pc\":%u,\"software_defined\":true,"
                    "\"physical_mapping\":false}\n",
                    level ? "true" : "false", s->on_wake_cause_mask,
                    cause, control, s->secctl_experiment_value[power],
                    s->armv7m.cpu ? s->armv7m.cpu->env.regs[15] : 0);
        }
        s->power_wake_level = level;
        qemu_set_irq(s->wfi_wake_irq, level);
    }
}

static void evo_on_wake_irq21_update(Ti84EvoMachineState *s)
{
    if (s->on_wake_power_irq) {
        uint32_t cause = s->control_value[evo_control_index(0x08)];
        bool level = !!(cause & s->on_wake_cause_mask);

        if (level != s->on_wake_power_level) {
            fprintf(stderr, "EVO_ON_WAKE_IRQ21 {\"level\":%s,"
                    "\"mask\":%u,\"cause\":%u,\"pc\":%u,"
                    "\"software_defined\":true,"
                    "\"physical_mapping\":false,"
                    "\"contract\":\"selected-cause-level\"}\n",
                    level ? "true" : "false", s->on_wake_cause_mask, cause,
                    s->armv7m.cpu ? s->armv7m.cpu->env.regs[15] : 0);
        }
        s->on_wake_power_level = level;
        qemu_set_irq(s->on_wake_power_irq, level);
    }
}

static void evo_on_wake(void *opaque, int n, int level)
{
    Ti84EvoMachineState *s = opaque;
    bool rising = level && !s->on_wake_level;

    s->on_wake_level = !!level;
    if (rising && s->on_wake_cause_mask && !s->on_wake_in_reset) {
        int cause = evo_control_index(0x08);
        int control = evo_control_index(0x94);
        int power = evo_secctl_experiment_index(s, 0xd4);
        uint32_t before = s->control_value[cause];
        bool armed = (s->control_value[control] & 0x100) &&
                     s->secctl_experiment_value[power] == 0x10;

        if (armed) {
            s->control_value[cause] |= s->on_wake_cause_mask;
            evo_power_wake_update(s);
            evo_on_wake_irq21_update(s);
        }
        fprintf(stderr, "EVO_ON_WAKE {\"event\":\"edge\",\"edge\":\"rising\","
                "\"software_defined\":true,\"physical_mapping\":false,"
                "\"mask\":%u,\"armed\":%s,\"latched\":%s,"
                "\"cause_before\":%u,\"cause_after\":%u,\"irq\":0}\n",
                s->on_wake_cause_mask, armed ? "true" : "false",
                armed ? "true" : "false", before, s->control_value[cause]);
    }
    qemu_set_irq(s->on_wake_target, level);
}

static void evo_keypad_machine_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    /* Control/SECCTL reset runs first; replaying a host hold is not an edge. */
    s->on_wake_in_reset = true;
    evo_power_wake_update(s);
    evo_on_wake_irq21_update(s);
    evo_keypad_reset(s->keypad);
    s->on_wake_in_reset = false;
}

static void evo_keypad_machine_destroy(Ti84EvoMachineState *s)
{
    s->wfi_wake_irq = NULL;
    if (s->keypad) {
        if (s->keypad_reset_registered) {
            qemu_unregister_reset(evo_keypad_machine_reset, s);
        }
        evo_keypad_destroy(s->keypad);
        s->keypad = NULL;
    }
    /* The keypad must no longer be able to call the board-owned wrapper. */
    qemu_free_irq(s->on_wake_irq);
    s->on_wake_irq = NULL;
}

static char *evo_get_on_wake_cause_mask(Object *object, Error **errp)
{
    return g_strdup_printf("%u", TI84_EVO_MACHINE(object)->on_wake_cause_mask);
}

static bool evo_get_on_wake_irq21(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->on_wake_irq21;
}

static bool evo_get_power_wake_request(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->power_wake_request;
}

static void evo_set_power_wake_request(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "power wake request is a startup-only property");
        return;
    }
    s->power_wake_request = value;
}

static void evo_set_on_wake_irq21(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "ON wake IRQ21 route is a startup-only property");
        return;
    }
    s->on_wake_irq21 = value;
}

static void evo_set_on_wake_cause_mask(Object *object, const char *value,
                                     Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);
    uint64_t mask;

    if (s->armv7m.cpu) {
        error_setg(errp, "ON wake cause mask is a startup-only property");
        return;
    }
    if (qemu_strtou64(value, NULL, 0, &mask) < 0 ||
        (mask != 0 && mask != 1 && mask != 2 && mask != 64 &&
         mask != 8 && mask != 16)) {
        error_setg(errp, "ON wake cause mask must be 0 (disabled) or one "
                   "software-defined bit: 1, 2, 64, 8, 16");
        return;
    }
    s->on_wake_cause_mask = mask;
}

static char *evo_get_keypad_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->keypad_profile);
}

static char *evo_get_trng_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->trng_profile);
}

static void evo_rtc_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    evo_ftrtc011_reset(s->rtc);
}

static char *evo_get_rtc_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->rtc_profile);
}

static void evo_set_rtc_profile(Object *object, const char *value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "RTC profile is a startup-only property");
        return;
    }
    g_free(s->rtc_profile);
    s->rtc_profile = g_strdup(value);
}

static void evo_tcpc_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    evo_ftcpd210_reset(s->tcpc);
}

static void evo_fotg_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    evo_fotg210_reset(s->fotg);
}

static char *evo_get_fotg_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->fotg_profile);
}

static char *evo_get_usb_packet(Object *object, Error **errp)
{
    return evo_fotg210_host_result(TI84_EVO_MACHINE(object)->fotg);
}

static bool evo_get_usb_charging(Object *object, Error **errp)
{
    return TI84_EVO_MACHINE(object)->usb_charging;
}

static void evo_set_usb_charging(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);
    uint32_t before = s->gpio_full ? evo_gpio_sample(s) : 0;

    s->usb_charging = value;
    if (s->gpio_full) {
        evo_gpio_edges(s, before);
    }
}

static void evo_set_usb_packet(Object *object, const char *value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);
    bool was_attached = evo_fotg210_attached(s->fotg);
    uint32_t before = s->gpio_full ? evo_gpio_sample(s) : 0;

    if (!evo_ftcpd210_supports_usb_host(s->tcpc)) {
        error_setg(errp, "USB packet ingress requires local TCPCI");
        return;
    }
    evo_fotg210_host_packet(s->fotg, value, errp);
    if (was_attached != evo_fotg210_attached(s->fotg)) {
        evo_ftcpd210_usb_host(s->tcpc, evo_fotg210_attached(s->fotg));
        if (s->gpio_full) {
            evo_gpio_edges(s, before);
        }
    }
}

static void evo_set_fotg_profile(Object *object, const char *value,
                                  Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "FOTG profile is a startup-only property");
        return;
    }
    g_free(s->fotg_profile);
    s->fotg_profile = g_strdup(value);
}

static char *evo_get_tcpc_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->tcpc_profile);
}

static void evo_set_tcpc_profile(Object *object, const char *value,
                                 Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "TCPC profile is a startup-only property");
        return;
    }
    g_free(s->tcpc_profile);
    s->tcpc_profile = g_strdup(value);
}

static void evo_set_trng_profile(Object *object, const char *value,
                                  Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "TRNG profile is a startup-only property");
        return;
    }
    g_free(s->trng_profile);
    s->trng_profile = g_strdup(value);
}

static void evo_set_keypad_profile(Object *object, const char *value,
                                   Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "keypad profile is a startup-only property");
        return;
    }
    g_free(s->keypad_profile);
    s->keypad_profile = g_strdup(value);
}

static void evo_set_sha256_model(Object *object, bool value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "SHA-256 candidate is a startup-only property");
        return;
    }
    s->sha256_model = value;
}

static void evo_devices_machine_ready(Notifier *notifier, void *data)
{
    Ti84EvoMachineState *s = container_of(notifier, Ti84EvoMachineState,
                                         devices_init_done);

    /* Register after sysbus so NVIC reset cannot erase restored IRQ levels. */
    if (s->timer_initialized) {
        qemu_register_reset(evo_timer_reset, s);
        s->timer_reset_registered = true;
    }
    if (s->watchdog_initialized) {
        qemu_register_reset(evo_watchdog_reset, s);
        s->watchdog_reset_registered = true;
    }
    if (s->spi) {
        qemu_register_reset(evo_spi_reset, s);
        s->spi_reset_registered = true;
    }
    if (s->sha256) {
        qemu_register_reset(evo_sha256_machine_reset, s);
        s->sha256_reset_registered = true;
    }
    if (s->ssp) {
        qemu_register_reset(evo_ssp_reset, s);
        s->ssp_reset_registered = true;
    }
    if (s->keypad) {
        qemu_register_reset(evo_keypad_machine_reset, s);
        s->keypad_reset_registered = true;
    }
    if (s->rtc) {
        qemu_register_reset(evo_rtc_reset, s);
        s->rtc_reset_registered = true;
    }
    if (s->tcpc) {
        qemu_register_reset(evo_tcpc_reset, s);
        s->tcpc_reset_registered = true;
    }
    if (s->fotg) {
        qemu_register_reset(evo_fotg_reset, s);
        s->fotg_reset_registered = true;
    }
    if (s->gpio_full) {
        qemu_register_reset(evo_gpio_irq, s);
        s->gpio_irq_reset_registered = true;
    }
    if (evo_secctl_experiment_index(s, 0x20) >= 0) {
        qemu_register_reset(evo_secctl_experiment_irq, s);
        s->secctl_experiment_irq_reset_registered = true;
    }
}

static MemTxResult evo_timer_read(void *opaque, hwaddr offset,
                                  uint64_t *value, unsigned size,
                                  MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    int index = evo_profile_index(evo_timer_registers, EVO_TIMER_COUNT, offset);

    if (size != 4 || index < 0 || !evo_peripheral_access(s, attrs)) {
        return evo_unsupported_access(s, EVO_TIMER_BASE + offset, size,
                                      false, attrs, "unmodeled-timer-access");
    }
    evo_timer_sync(s);
    *value = s->timer_value[index];
    evo_timer_rearm(s);
    return MEMTX_OK;
}

static MemTxResult evo_timer_write(void *opaque, hwaddr offset,
                                   uint64_t value, unsigned size,
                                   MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    int index = evo_profile_index(evo_timer_registers, EVO_TIMER_COUNT, offset);

    if (size != 4 || index < 0 || !evo_peripheral_access(s, attrs)) {
        return evo_unsupported_access(s, EVO_TIMER_BASE + offset, size,
                                      true, attrs, "unmodeled-timer-access");
    }
    evo_timer_sync(s);
    if ((index == EVO_TIMER_STATUS ? value :
         value ^ s->timer_value[index]) &
        ~evo_timer_registers[index].write_mask) {
        return evo_unsupported_access(s, EVO_TIMER_BASE + offset, size,
                                      true, attrs, "unmodeled-timer-write");
    }
    if (index == EVO_TIMER_STATUS) {
        s->timer_value[index] &= ~value;
    } else {
        s->timer_value[index] = value;
    }
    if (index < EVO_TIMER_CONTROL && index % 4 == 0) {
        s->timer_channel[index / 4].phase = 0;
    }
    evo_timer_update_irqs(s);
    evo_timer_rearm(s);
    return MEMTX_OK;
}

static const MemoryRegionOps evo_timer_ops = {
    .read_with_attrs = evo_timer_read,
    .write_with_attrs = evo_timer_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static char *evo_get_timer_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->timer_profile);
}

static void evo_set_timer_profile(Object *object, const char *value,
                                  Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "timer profile is a startup-only property");
        return;
    }
    g_free(s->timer_profile);
    s->timer_profile = g_strdup(value);
}

static uint32_t evo_gpio_sample(Ti84EvoMachineState *s)
{
    uint32_t inputs = s->gpio_inputs;

    /*
     * OS 7.0 reports charging when virtual pad 9 is low. Keep the external
     * pad levels intact so unplugging releases only the USB contribution.
     */
    if (s->usb_charging && evo_fotg210_attached(s->fotg)) {
        inputs &= ~EVO_USB_CHARGE_N;
    }
    return (s->gpio_value[0] & s->gpio_value[1]) |
           (inputs & ~s->gpio_value[1]);
}

static uint32_t evo_gpio_raw(Ti84EvoMachineState *s)
{
    return s->gpio_value[EVO_GPIO_RAW] |
           ((evo_gpio_sample(s) ^ s->gpio_value[EVO_GPIO_POLARITY]) &
            s->gpio_value[EVO_GPIO_TYPE] & s->gpio_value[EVO_GPIO_ENABLE]);
}

static uint32_t evo_gpio_masked(Ti84EvoMachineState *s)
{
    return evo_gpio_raw(s) & s->gpio_value[EVO_GPIO_ENABLE] &
           ~s->gpio_value[EVO_GPIO_MASK] & EVO_GPIO_PINS;
}

static void evo_gpio_irq(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    if (s->gpio_full && s->armv7m.cpu) {
        qemu_set_irq(qdev_get_gpio_in(DEVICE(&s->armv7m), 24),
                     evo_gpio_masked(s) != 0);
    }
}

static void evo_gpio_edges(Ti84EvoMachineState *s, uint32_t before)
{
    uint32_t after = evo_gpio_sample(s);
    uint32_t changed = before ^ after;
    uint32_t selected = s->gpio_value[EVO_GPIO_BOTH] |
                        (after & ~s->gpio_value[EVO_GPIO_POLARITY]) |
                        (before & s->gpio_value[EVO_GPIO_POLARITY]);

    s->gpio_value[EVO_GPIO_RAW] |= changed & selected &
        ~s->gpio_value[EVO_GPIO_TYPE] & s->gpio_value[EVO_GPIO_ENABLE] &
        EVO_GPIO_PINS;
    evo_gpio_irq(s);
}

static uint32_t evo_battery_reference(Ti84EvoMachineState *s)
{
    uint32_t pads = evo_gpio_sample(s);

    return (((pads >> 5) & 1) << 2) | (((pads >> 7) & 1) << 1) |
           ((pads >> 12) & 1);
}

static void evo_battery_log(Ti84EvoMachineState *s, const char *event)
{
    fprintf(stderr, "EVO_BATTERY {\"event\":\"%s\",\"band\":%u,"
            "\"reference\":%u,\"sense\":%u,\"source_pc\":%u,"
            "\"virtual_ns\":%" PRId64 ",\"hardware_verified\":false}\n",
            event, s->battery_band, s->battery_reference,
            !!(s->gpio_inputs & EVO_BATTERY_SENSE), s->battery_source_pc,
            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
}

static void evo_battery_settle(void *opaque)
{
    Ti84EvoMachineState *s = opaque;
    uint32_t before = evo_gpio_sample(s);
    uint32_t level = s->battery_reference >= s->battery_band ?
                     EVO_BATTERY_SENSE : 0;

    if ((s->gpio_inputs & EVO_BATTERY_SENSE) != level) {
        s->gpio_inputs = (s->gpio_inputs & ~EVO_BATTERY_SENSE) | level;
        evo_gpio_edges(s, before);
        evo_battery_log(s, "settled");
    }
}

static void evo_battery_update(Ti84EvoMachineState *s, bool force,
                               const char *event, uint32_t source_pc)
{
    uint32_t reference;
    bool target, sense;

    if (!s->battery_initialized) {
        return;
    }
    reference = evo_battery_reference(s);
    if (!force && reference == s->battery_reference) {
        return;
    }
    s->battery_reference = reference;
    s->battery_source_pc = source_pc;
    timer_del(&s->battery_timer);
    target = reference >= s->battery_band;
    sense = !!(s->gpio_inputs & EVO_BATTERY_SENSE);
    if (target != sense) {
        timer_mod(&s->battery_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                  s->battery_settle_ns);
    }
    evo_battery_log(s, event);
}

static void evo_gpio_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    memcpy(s->gpio_value, s->gpio_reset, sizeof(s->gpio_value));
    evo_battery_update(s, true, "reset", 0);
    evo_gpio_irq(s);
}

static MemTxResult evo_gpio_read(void *opaque, hwaddr offset,
                                 uint64_t *value, unsigned size,
                                 MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    int index = evo_profile_index(evo_gpio_registers, EVO_GPIO_COUNT, offset);

    if (!evo_peripheral_access(s, attrs)) {
        return evo_unsupported_access(s, EVO_GPIO_BASE + offset, size,
                                      false, attrs, "unverified-gpio-access");
    }
    if (s->gpio_full && size == 4) {
        if (offset == 4) {
            *value = evo_gpio_sample(s);
            return MEMTX_OK;
        }
        if (offset == 0x24 || offset == 0x28) {
            *value = offset == 0x24 ? evo_gpio_raw(s) : evo_gpio_masked(s);
            return MEMTX_OK;
        }
    }
    if (size != 4 || index < 0 || !s->gpio_known[index]) {
        return evo_unsupported_access(s, EVO_GPIO_BASE + offset, size,
                                      false, attrs, "unknown-gpio-state");
    }
    *value = s->gpio_value[index];
    return MEMTX_OK;
}

static MemTxResult evo_gpio_write(void *opaque, hwaddr offset,
                                  uint64_t value, unsigned size,
                                  MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    uint32_t before = s->gpio_full ? evo_gpio_sample(s) : 0;
    bool set = offset == 0x10;
    bool clear = offset == 0x14;
    int index = evo_profile_index(evo_gpio_registers, EVO_GPIO_COUNT,
                                   set || clear ? 0 : offset);

    if (!evo_peripheral_access(s, attrs)) {
        return evo_unsupported_access(s, EVO_GPIO_BASE + offset, size,
                                      true, attrs, "unverified-gpio-access");
    }
    if (s->gpio_full && offset == 0x30 && size == 4) {
        if (value & ~EVO_GPIO_PINS) {
            return evo_unsupported_access(s, EVO_GPIO_BASE + offset, size,
                                         true, attrs, "unmodeled-gpio-pin");
        }
        s->gpio_value[EVO_GPIO_RAW] &= ~value;
        evo_gpio_irq(s);
        return MEMTX_OK;
    }
    if (size != 4 || index < 0 || !s->gpio_known[index]) {
        return evo_unsupported_access(s, EVO_GPIO_BASE + offset, size,
                                      true, attrs, "unknown-gpio-state");
    }
    if (!evo_gpio_registers[index].write_mask ||
        ((set || clear ? value : value ^ s->gpio_value[index]) &
         ~(s->gpio_full ? EVO_GPIO_PINS :
           evo_gpio_registers[index].write_mask))) {
        return evo_unsupported_access(s, EVO_GPIO_BASE + offset, size,
                                      true, attrs, "unmodeled-gpio-pin");
    }
    if (s->battery_initialized && offset == 8 &&
        (value & EVO_BATTERY_SENSE)) {
        return evo_unsupported_access(s, EVO_GPIO_BASE + offset, size,
                                     true, attrs,
                                     "battery-sense-must-be-input");
    }
    if (set) {
        s->gpio_value[index] |= value;
    } else if (clear) {
        s->gpio_value[index] &= ~value;
    } else {
        s->gpio_value[index] = value;
    }
    if (s->gpio_full) {
        evo_gpio_edges(s, before);
        evo_battery_update(s, false, "reference-pads",
                           s->armv7m.cpu ? s->armv7m.cpu->env.regs[15] : 0);
    }
    return MEMTX_OK;
}

static const MemoryRegionOps evo_gpio_ops = {
    .read_with_attrs = evo_gpio_read,
    .write_with_attrs = evo_gpio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static char *evo_get_gpio_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->gpio_profile);
}

static void evo_set_gpio_profile(Object *object, const char *value,
                                 Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "GPIO profile is a startup-only property");
        return;
    }
    g_free(s->gpio_profile);
    s->gpio_profile = g_strdup(value);
}

static char *evo_get_gpio_inputs(Object *object, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (!s->gpio_full) {
        error_setg(errp, "GPIO inputs require an extended explicit profile");
        return NULL;
    }
    return g_strdup_printf("0x%08x", s->gpio_inputs);
}

static void evo_set_gpio_inputs(Object *object, const char *value, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);
    uint64_t levels;
    uint32_t before;

    if (!s->gpio_full || !s->armv7m.cpu) {
        error_setg(errp, "GPIO inputs require an initialized extended profile");
        return;
    }
    if (qemu_strtou64(value, NULL, 0, &levels) < 0 ||
        (levels & ~EVO_GPIO_PINS)) {
        error_setg(errp, "GPIO input levels must be a 13-bit unsigned value");
        return;
    }
    if (s->battery_initialized &&
        ((levels ^ s->gpio_inputs) & EVO_BATTERY_SENSE)) {
        error_setg(errp, "GPIO11 is owned by the virtual battery comparator");
        return;
    }
    before = evo_gpio_sample(s);
    s->gpio_inputs = levels;
    evo_gpio_edges(s, before);
    evo_battery_update(s, false, "external-reference-pads", 0);
    fprintf(stderr, "EVO_GPIO_INPUT {\"virtual_levels\":%u,"
            "\"physical_values_verified\":false}\n", s->gpio_inputs);
}

static char *evo_get_battery_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->battery_profile);
}

static void evo_set_battery_profile(Object *object, const char *value,
                                   Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->battery_initialized || s->armv7m.cpu) {
        error_setg(errp, "battery profile is a startup-only property");
        return;
    }
    g_free(s->battery_profile);
    s->battery_profile = g_strdup(value);
}

static char *evo_get_battery_band(Object *object, Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (!s->battery_initialized) {
        error_setg(errp, "battery band requires an explicit battery profile");
        return NULL;
    }
    return g_strdup_printf("%u", s->battery_band);
}

static void evo_set_battery_band(Object *object, const char *value,
                                Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);
    uint64_t band;

    if (!s->battery_initialized || !s->armv7m.cpu) {
        error_setg(errp, "battery band requires an initialized "
                   "battery profile");
        return;
    }
    if (qemu_strtou64(value, NULL, 0, &band) < 0 || band > 7) {
        error_setg(errp, "battery band must be an unsigned integer 0..7");
        return;
    }
    if (band != s->battery_band) {
        s->battery_band = band;
        evo_battery_update(s, true, "host-band", 0);
    }
}

static uint32_t evo_battery_profile_number(QDict *root, const char *key,
                                         uint32_t maximum)
{
    QNum *number = qobject_to(QNum, qdict_get(root, key));
    uint64_t value;

    if (!number || !qnum_get_try_uint(number, &value) || value > maximum) {
        error_report("battery profile requires integer %s in 0..%u",
                    key, maximum);
        exit(1);
    }
    return value;
}

static void evo_battery_init(Ti84EvoMachineState *s)
{
    g_autofree char *text = NULL;
    gsize length;
    QObject *object;
    QDict *root;
    uint32_t sense;

    if (!s->gpio_full) {
        error_report("battery comparator requires a complete GPIO profile");
        exit(1);
    }
    if (!g_file_test(s->battery_profile, G_FILE_TEST_IS_REGULAR) ||
        get_image_size(s->battery_profile, &error_fatal) > 4096 ||
        !g_file_get_contents(s->battery_profile, &text, &length, NULL) ||
        length > 4096 || strlen(text) != length) {
        error_report("battery profile must be regular JSON <=4096 bytes");
        exit(1);
    }
    object = qobject_from_json(text, &error_fatal);
    root = qobject_to(QDict, object);
    if (!root || qdict_size(root) != 6 ||
        g_strcmp0(qdict_get_try_str(root, "kind"), "synthetic-hypothesis") ||
        g_strcmp0(qdict_get_try_str(root, "curve"), "reference-ge-band") ||
        g_strcmp0(qdict_get_try_str(root, "reset"),
                 "preserve-band-and-sense")) {
        error_report("battery profile requires an explicit virtual curve "
                    "and preserve-band-and-sense reset policy");
        exit(1);
    }
    s->battery_band = evo_battery_profile_number(root, "band", 7);
    s->battery_settle_ns = evo_battery_profile_number(root, "settle-ns",
                                       EVO_BATTERY_SETTLE_LIMIT_NS - 1);
    sense = evo_battery_profile_number(root, "initial-sense", 1);
    qobject_unref(object);
    if (!s->battery_settle_ns ||
        (s->gpio_reset[1] & EVO_BATTERY_SENSE) ||
        !!(s->gpio_inputs & EVO_BATTERY_SENSE) != sense) {
        error_report("battery requires positive settling, GPIO11 input "
                    "and matching explicit GPIO cold sense");
        exit(1);
    }
    timer_init_ns(&s->battery_timer, QEMU_CLOCK_VIRTUAL, evo_battery_settle, s);
    s->battery_initialized = true;
    evo_battery_update(s, true, "cold-profile", 0);
    fprintf(stderr, "EVO_MODEL {\"device\":\"battery-comparator\","
            "\"curve\":\"reference-ge-band\",\"settle_ns\":%u,"
            "\"source\":\"effective-GPIO-pads\",\"input\":11,"
            "\"hardware_verified\":false,\"voltage_units\":false}\n",
            s->battery_settle_ns);
}

static MemTxResult evo_control_read(void *opaque, hwaddr offset,
                                    uint64_t *value, unsigned size,
                                    MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    int index = evo_control_index(offset);

    if (!attrs.unspecified && !attrs.secure) {
        return evo_unsupported_access(s, EVO_SYSCTRL_BASE + offset, size,
                                       false, attrs,
                                       "nonsecure-sysctrl-access");
    }
    if (size != 4 || index < 0 || !s->control_known[index]) {
        return evo_unsupported_access(s, EVO_SYSCTRL_BASE + offset, size,
                                       false, attrs, "unknown-sysctrl-state");
    }
    *value = s->control_value[index];
    return MEMTX_OK;
}

static MemTxResult evo_control_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size,
                                     MemTxAttrs attrs)
{
    Ti84EvoMachineState *s = opaque;
    int index = evo_control_index(offset);

    if (!attrs.unspecified && !attrs.secure) {
        return evo_unsupported_access(s, EVO_SYSCTRL_BASE + offset, size,
                                       true, attrs, "nonsecure-sysctrl-access");
    }
    if (size != 4 || index < 0 || !s->control_known[index] ||
        evo_control_registers[index].write_mask == 0 ||
        ((value ^ s->control_value[index]) &
         ~(evo_control_registers[index].write_mask |
           (offset == 0x1c ? 2u : 0u)))) {
        return evo_unsupported_access(s, EVO_SYSCTRL_BASE + offset, size,
                                       true, attrs, "unmodeled-sysctrl-write");
    }
    if ((offset == 0x08 || offset == 0x60) && value) {
        return evo_unsupported_access(s, EVO_SYSCTRL_BASE + offset, size,
                                       true, attrs,
                                       "sysctrl-status-clear-only");
    }
    if (offset == 0x1c) {
        /*
         * Functional (not cycle-accurate) PLL completion. Firmware writes
         * enable/multiplier, then polls read-only bit 1. Initial lock state
         * is never invented: this transition occurs only on a guest write.
         */
        value &= ~2u;
        if (value & 1) {
            if (((value >> 8) & 0x7f) == 0) {
                return evo_unsupported_access(s, EVO_SYSCTRL_BASE + offset,
                    size, true, attrs, "invalid-pll-multiplier");
            }
            value |= 2;
        }
    }
    s->control_value[index] = value;
    if (offset == 0x08 || offset == 0x94) {
        evo_power_wake_update(s);
    }
    if (offset == 0x08) {
        evo_on_wake_irq21_update(s);
    }
    if (offset == 4 || offset == 0x1c) {
        int config = evo_control_index(4);
        int revision = evo_control_index(0xfc);
        int pll = evo_control_index(0x1c);

        if (s->control_known[config] && s->control_known[revision] &&
            (s->control_value[revision] & 0xffff0000) == 0x00110000 &&
            (s->control_value[config] & 1) && s->control_known[pll] &&
            (s->control_value[pll] & 3) != 3) {
            return evo_unsupported_access(s, EVO_SYSCTRL_BASE + offset, size,
                                           true, attrs, "pll-source-unlocked");
        }
        if (!evo_update_control_clock(s, true)) {
            return evo_unsupported_access(s, EVO_SYSCTRL_BASE + offset, size,
                                           true, attrs, "unknown-clock-state");
        }
    }
    return MEMTX_OK;
}

static const MemoryRegionOps evo_control_ops = {
    .read_with_attrs = evo_control_read,
    .write_with_attrs = evo_control_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static void evo_control_reset(void *opaque)
{
    Ti84EvoMachineState *s = opaque;

    if (s->watchdog_initialized) {
        s->watchdog_in_reset = true;
        timer_del(&s->watchdog_channel.event);
    }
    memcpy(s->control_value, s->control_reset, sizeof(s->control_value));
    evo_power_wake_update(s);
    evo_on_wake_irq21_update(s);
    if (s->cpuclk) {
        evo_update_control_clock(s, true);
    }
}

static bool evo_update_control_clock(Ti84EvoMachineState *s, bool propagate)
{
    int config = evo_control_index(4);
    int revision = evo_control_index(0xfc);
    int pll = evo_control_index(0x1c);
    uint64_t frequency = 48000000;
    uint32_t select;

    if (!s->control_known[config] || !s->control_known[revision]) {
        goto unknown;
    }
    select = s->control_value[config];
    if ((s->control_value[revision] & 0xffff0000) == 0x00110000 &&
        (select & 1)) {
        uint32_t value;

        if (!s->control_known[pll]) {
            goto unknown;
        }
        value = s->control_value[pll];
        frequency = ((value >> 8) & 0x7f) * UINT64_C(12000000) /
                    (32 >> ((value >> 4) & 3));
    }
    frequency >>= (select >> 8) & 7;
    if (!frequency || frequency > UINT32_MAX) {
        error_report("system-control profile implies an invalid CPU clock");
        exit(1);
    }
    s->profile_cpu_hz = frequency;
    s->profile_clock_known = true;
    if (s->timer_initialized) {
        evo_timer_set_apb(s, frequency >> ((select >> 16) & 7));
    }
    if (s->watchdog_initialized) {
        evo_watchdog_set_apb(s, frequency >> ((select >> 16) & 7));
    }
    if (propagate && s->cpuclk) {
        clock_update_hz(s->cpuclk, frequency);
    }
    fprintf(stderr, "EVO_CLOCK_HYPOTHESIS {\"firmware_cpu_hz\":%" PRIu64
            ",\"configured_qemu_cpu_hz\":%" PRIu64 ","
            "\"source\":\"profile-derived\","
            "\"timing_validated\":false}\n", frequency, frequency);
    return true;

unknown:
    s->profile_clock_known = false;
    s->profile_cpu_hz = 0;
    if (propagate && s->cpuclk) {
        clock_update_hz(s->cpuclk, 100000000);
    }
    return false;
}

static char *evo_load_profile(const char *path, uint32_t base,
                              const EvoProfileRegister *table, size_t count,
                              uint32_t *reset, bool *known)
{
    g_autofree char *text = NULL;
    gsize length;
    g_autoptr(GError) ioerror = NULL;
    QObject *object;
    QDict *root, *registers;
    const char *kind;
    char *result;
    const QDictEntry *entry;

    if (!g_file_test(path, G_FILE_TEST_IS_REGULAR) ||
        get_image_size(path, &error_fatal) > 8192 ||
        !g_file_get_contents(path, &text, &length, &ioerror) ||
        length > 8192 || strlen(text) != length) {
        error_report("register profile must be a regular JSON file "
                     "of at most 8192 bytes");
        exit(1);
    }
    object = qobject_from_json(text, &error_fatal);
    root = qobject_to(QDict, object);
    kind = root ? qdict_get_try_str(root, "kind") : NULL;
    registers = root ? qobject_to(QDict, qdict_get(root, "registers")) : NULL;
    if (!root || qdict_size(root) != 2 ||
        !kind ||
        (strcmp(kind, "hardware-capture") &&
         strcmp(kind, "synthetic-hypothesis")) ||
        !registers ||
        !qdict_size(registers) || qdict_size(registers) > count) {
        error_report("profile requires kind hardware-capture or "
                     "synthetic-hypothesis and a nonempty registers object");
        exit(1);
    }
    for (entry = qdict_first(registers); entry;
         entry = qdict_next(registers, entry)) {
        QNum *number = qobject_to(QNum, qdict_entry_value(entry));
        uint64_t value;
        bool matched = false;

        for (int i = 0; i < count; i++) {
            char key[11];
            snprintf(key, sizeof(key), "0x%08x",
                     base + table[i].offset);
            if (!strcmp(key, qdict_entry_key(entry))) {
                if (!number || !qnum_get_try_uint(number, &value) ||
                    value > UINT32_MAX) {
                    error_report("profile values must be unsigned 32-bit "
                                 "integers");
                    exit(1);
                }
                reset[i] = value;
                known[i] = true;
                matched = true;
                break;
            }
        }
        if (!matched) {
            error_report("profile contains an unrecognized register");
            exit(1);
        }
    }
    result = g_strdup(kind);
    qobject_unref(object);
    return result;
}

static void evo_load_control_profile(Ti84EvoMachineState *s)
{
    s->sysctrl_kind = evo_load_profile(s->sysctrl_profile, EVO_SYSCTRL_BASE,
                                      evo_control_registers, EVO_CONTROL_COUNT,
                                      s->control_reset, s->control_known);
    evo_control_reset(s);
    fprintf(stderr, "EVO_PROFILE {\"device\":\"system-control\","
            "\"kind\":\"%s\","
            "\"hardware_values_verified\":false}\n", s->sysctrl_kind);
    evo_update_control_clock(s, false);
}

static char *evo_get_control_profile(Object *object, Error **errp)
{
    return g_strdup(TI84_EVO_MACHINE(object)->sysctrl_profile);
}

static void evo_set_control_profile(Object *object, const char *value,
                                    Error **errp)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->armv7m.cpu) {
        error_setg(errp, "system-control profile is a startup-only property");
        return;
    }
    g_free(s->sysctrl_profile);
    s->sysctrl_profile = g_strdup(value);
}

static void evo_idau_check(IDAUInterface *ii, uint32_t address, int *region,
                           bool *exempt, bool *ns, bool *nsc)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(ii);

    /*
     * Secure aliases cannot become plain NonSecure. Secure flash permits
     * SAU-selected NSC gateways; RAM does not. Other addresses remain
     * SAU-controlled, including the Secure low BL2 window at SAU reset.
     * An explicit SECCTL profile additionally gates flash NSC capability.
     * Full peripheral attribution remains unknown.
     */
    bool secure_alias = (address >= EVO_SECURE_FLASH &&
                         address < EVO_SECURE_FLASH + EVO_FLASH_SIZE) ||
                        (address >= EVO_SECURE_SRAM &&
                         address < EVO_SECURE_SRAM + EVO_SRAM_SIZE);
    *region = address >> 28;
    *exempt = false;
    *ns = !secure_alias;
    /* The firmware SAU configures SG veneers in this flash window. */
    *nsc = address >= EVO_SECURE_FLASH &&
           address < EVO_SECURE_FLASH + EVO_FLASH_SIZE &&
           (!s->secctl_profile || (s->secctl_value & 1));
}

static void evo_init(MachineState *machine)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(machine);
    MemoryRegion *memory = get_system_memory();
    MemoryRegion *upstream;
    uint8_t *bytes;
    uint32_t vector, reset, stack, image_size;
    int64_t size;

    if (s->power_wake_request && !s->on_wake_cause_mask) {
        error_report("x-power-wake-request requires nonzero "
                     "x-on-wake-cause-mask and its explicit profiles");
        exit(1);
    }
    if (s->on_wake_irq21 && !s->on_wake_cause_mask) {
        error_report("x-on-wake-irq21 requires nonzero x-on-wake-cause-mask");
        exit(1);
    }
    if (s->nor_state && !s->spi_profile) {
        error_report("x-nor-state requires an explicit x-spi-profile");
        exit(1);
    }
    if (s->fotg_profile && machine_usb(machine)) {
        error_report("disconnected FOTG profile does not permit legacy USB "
                     "devices; omit usb=on");
        exit(1);
    }
    if (s->panel_presentation && (!s->clcd_dma_security || !s->ssp_profile)) {
        error_report("panel presentation requires CLCD DMA and SSP profiles");
        exit(1);
    }
    if (!machine->firmware || machine->kernel_filename) {
        error_report("ti84-evo requires -bios <full 16-MiB flash>; "
                     "-kernel and OTA package inputs are not supported");
        exit(1);
    }
    if (!g_file_test(machine->firmware, G_FILE_TEST_IS_REGULAR)) {
        error_report("Evo flash must be an existing regular file");
        exit(1);
    }
    size = get_image_size(machine->firmware, &error_fatal);
    if (size != EVO_FLASH_SIZE) {
        error_report("ti84-evo requires exactly 16 MiB of physical flash");
        exit(1);
    }
    memory_region_init_io(&s->unsupported, OBJECT(machine), &evo_unmapped_ops,
                           s, "evo.unsupported", UINT64_C(1) << 32);
    memory_region_add_subregion_overlap(memory, 0, &s->unsupported, -100);
    if (s->sysctrl_profile) {
        evo_load_control_profile(s);
        memory_region_init_io(&s->sysctrl, OBJECT(machine), &evo_control_ops,
                              s, "evo.system-control", 0x1000);
        memory_region_add_subregion(memory, EVO_SYSCTRL_BASE, &s->sysctrl);
        qemu_register_reset(evo_control_reset, s);
    }
    if (s->mtb_profile) {
        static const EvoProfileRegister registers[] = { { 0x18, 2 } };
        bool known = false;

        s->mtb_kind = evo_load_profile(s->mtb_profile, 0xe0043000, registers,
                                      ARRAY_SIZE(registers),
                                      &s->mtb_reset_value, &known);
        if (!known || (s->mtb_reset_value & 0x1d)) {
            error_report("MTB control profile requires explicit SECURE "
                         "with threshold disabled and reserved bits clear");
            exit(1);
        }
        evo_mtb_reset(s);
        qemu_register_reset(evo_mtb_reset, s);
        fprintf(stderr, "EVO_PROFILE {\"device\":\"mtb-control\","
                "\"kind\":\"%s\",\"hardware_values_verified\":false}\n",
                s->mtb_kind);
        fprintf(stderr, "EVO_MODEL {\"device\":\"mtb-control\","
                "\"contract\":\"SECURE-register-only\","
                "\"trace_engine_modeled\":false,\"trace_RAM_mapped\":false,"
                "\"RAM_attribution_enforced\":false,"
                "\"hardware_verified\":false}\n");
    }
    if (s->secctl_experiment_profile) {
        int power;

        if (!s->secctl_profile) {
            error_report("SECCTL experiment requires a separate "
                         "NSCCFG profile");
            exit(1);
        }
        s->secctl_experiment_kind = evo_load_profile(
            s->secctl_experiment_profile, 0x50201000,
            evo_secctl_experiment_registers, EVO_SECCTL_EXPERIMENT_COUNT,
            s->secctl_experiment_reset, s->secctl_experiment_known);
        if (strcmp(s->secctl_experiment_kind, "synthetic-hypothesis")) {
            error_report("SECCTL experiment requires synthetic-hypothesis");
            exit(1);
        }
        if ((evo_secctl_experiment_index(s, 0x20) >= 0) !=
            (evo_secctl_experiment_index(s, 0x28) >= 0)) {
            error_report("SECCTL experiment requires status and mask together");
            exit(1);
        }
        power = evo_secctl_experiment_index(s, 0xd4);
        if (power >= 0 && s->secctl_experiment_reset[power] != 0) {
            error_report("SECCTL power command experiment requires initial "
                         "sequence state zero, not a hardware readback value");
            exit(1);
        }
        fprintf(stderr, "EVO_PROFILE {\"device\":\"secctl-experiment\","
                "\"kind\":\"synthetic-hypothesis\","
                "\"hardware_values_verified\":false}\n");
        fprintf(stderr, "EVO_MODEL {\"device\":\"secctl-experiment\","
                "\"contract\":\"bounded-control-state-experiment\","
                "\"security_effects_modeled\":false,"
                "\"ppc_fault_sources_modeled\":false,"
                "\"ppc_status_irq8_hypothesis\":%s,"
                "\"key_source_selector_supplied\":%s,"
                "\"power_command_sequence_hypothesis\":%s,"
                "\"power_effects_modeled\":false,"
                "\"key_material_injected_by_experiment\":false,"
                "\"hardware_acceptance_eligible\":false,"
                "\"operation_budget\":%u}\n",
                evo_secctl_experiment_index(s, 0x20) >= 0 ? "true" : "false",
                evo_secctl_experiment_index(s, 0xc0) >= 0 ? "true" : "false",
                power >= 0 ? "true" : "false",
                EVO_SECCTL_EXPERIMENT_BUDGET);
    }
    if (s->secctl_profile) {
        static const EvoProfileRegister registers[] = { { 0x14, 1 } };
        bool known = false;

        s->secctl_kind = evo_load_profile(s->secctl_profile, 0x50201000,
                                         registers, ARRAY_SIZE(registers),
                                         &s->secctl_reset_value, &known);
        if (!known || (s->secctl_reset_value & ~1u)) {
            error_report("SECCTL profile requires explicit NSCCFG; "
                         "only flash NSC bit 0 is supported");
            exit(1);
        }
        evo_secctl_reset(s);
        qemu_register_reset(evo_secctl_reset, s);
        memory_region_init_io(&s->secctl, OBJECT(machine), &evo_secctl_ops,
                              s, "evo.secctl-candidate", 0x1000);
        memory_region_add_subregion(memory, 0x50201000, &s->secctl);
        fprintf(stderr, "EVO_PROFILE {\"device\":\"security-control\","
                "\"kind\":\"%s\",\"hardware_values_verified\":false}\n",
                s->secctl_kind);
        fprintf(stderr, "EVO_MODEL {\"device\":\"security-control\","
                "\"contract\":\"NSCCFG-flash-gate\","
                "\"flash_nsc_gate_enforced\":true,"
                "\"ppc_msc_modeled\":false,\"hardware_verified\":false}\n");
    }
    if (s->on_wake_cause_mask) {
        int cause = evo_control_index(0x08);
        int control = evo_control_index(0x94);
        int power = evo_secctl_experiment_index(s, 0xd4);

        if (!s->keypad_profile || !s->sysctrl_profile ||
            !s->control_known[cause] || s->control_reset[cause] ||
            !s->control_known[control] || (s->control_reset[control] & 0x100) ||
            power < 0 || s->secctl_experiment_reset[power]) {
            error_report("ON wake cause requires an explicit keypad profile, "
                         "SYSCTRL08 initially zero, SYSCTRL94 bit8 initially "
                         "clear, and SECCTL experiment D4 initially zero");
            exit(1);
        }
        fprintf(stderr, "EVO_ON_WAKE {\"event\":\"configured\","
                "\"software_defined\":true,\"physical_mapping\":false,"
                "\"mask\":%u,\"irq\":0,\"irq21_route\":%s,"
                "\"irq0_only_conditional\":%s}\n", s->on_wake_cause_mask,
                s->on_wake_irq21 ? "true" : "false",
                s->on_wake_irq21 || s->power_wake_request ? "false" : "true");
        fprintf(stderr, "EVO_MODEL {\"device\":\"power-wake-request\","
                "\"enabled\":%s,\"contract\":\"selected-cause-and-sleep-request\","
                "\"cpu_input\":\"wfi-wake-request\",\"software_defined\":true,"
                "\"physical_mapping\":false,\"irq21_enabled_separately\":%s}\n",
                s->power_wake_request ? "true" : "false",
                s->on_wake_irq21 ? "true" : "false");
    }
    if (s->icache_model) {
        evo_icache_reset(s);
        memory_region_init_io(&s->icache, OBJECT(machine), &evo_icache_ops,
                              s, "evo.icache-candidate", 0x1000);
        memory_region_add_subregion(memory, 0x50005000, &s->icache);
        qemu_register_reset(evo_icache_reset, s);
        fprintf(stderr, "EVO_MODEL {\"device\":\"instruction-cache\","
                "\"contract\":\"SSE-200-compatible-candidate\","
                "\"reset_control\":64,\"hardware_verified\":false}\n");
    }
    if (s->gpio_profile) {
        s->gpio_kind = evo_load_profile(s->gpio_profile, EVO_GPIO_BASE,
                                       evo_gpio_registers, EVO_GPIO_COUNT,
                                       s->gpio_reset, s->gpio_known);
        for (unsigned i = EVO_GPIO_INPUT; i < EVO_GPIO_COUNT; i++) {
            s->gpio_full |= s->gpio_known[i];
        }
        if (s->gpio_full) {
            for (unsigned i = 0; i < EVO_GPIO_COUNT; i++) {
                if (!s->gpio_known[i] || (s->gpio_reset[i] & ~EVO_GPIO_PINS)) {
                    error_report("extended GPIO profile requires all 11 "
                                 "registers and only logical pins 0..12");
                    exit(1);
                }
            }
            s->gpio_inputs = s->gpio_reset[EVO_GPIO_INPUT];
        }
        evo_gpio_reset(s);
        memory_region_init_io(&s->gpio, OBJECT(machine), &evo_gpio_ops,
                               s, "evo.gpio-candidate", 0x1000);
        memory_region_add_subregion(memory, EVO_GPIO_BASE, &s->gpio);
        qemu_register_reset(evo_gpio_reset, s);
        fprintf(stderr, "EVO_PROFILE {\"device\":\"gpio\",\"kind\":\"%s\","
                "\"hardware_values_verified\":false}\n", s->gpio_kind);
        fprintf(stderr, "EVO_MODEL {\"device\":\"gpio\","
                "\"contract\":\"%s\","
                "\"output_pins_mask\":%u,\"hardware_verified\":false,"
                "\"irq_wired\":%s,\"irq\":24,"
                "\"external_inputs\":\"%s\"}\n",
                s->gpio_full ? "FTGPIO010-compatible-virtual-IO" :
                               "FTGPIO010-compatible-output-candidate",
                s->gpio_full ? EVO_GPIO_PINS : 6,
                s->gpio_full ? "true" : "false",
                s->gpio_full ? "explicit-virtual-levels" : "unmodeled");
    }
    if (s->battery_profile) {
        evo_battery_init(s);
    }
    if (s->uart_model) {
        uint32_t revision;

        if (!s->profile_clock_known) {
            error_report("experimental UART requires a resolved clock profile");
            exit(1);
        }
        revision = s->control_value[evo_control_index(0xfc)];
        s->uart_clock_hz = (revision & 0xffff0000) == 0x00110000 ?
            24000000 : 48000000;
        s->uart_irq = qemu_allocate_irq(evo_uart_irq, s, 0);
        s->uart = serial_mm_init(memory, 0x40106000, 2, s->uart_irq,
                                 s->uart_clock_hz / 16, serial_hd(0),
                                 DEVICE_LITTLE_ENDIAN);
        fprintf(stderr, "EVO_MODEL {\"device\":\"uart\","
                "\"contract\":\"16550-compatible-candidate\","
                "\"input_clock_hz\":%u,\"hardware_verified\":false,"
                "\"clock_source\":\"revision-selected-fixed\","
                "\"irq_wired\":true,\"irq\":17}\n", s->uart_clock_hz);
    }
    if (s->timer_profile) {
        if (!s->profile_clock_known) {
            error_report("timer candidate requires a resolved clock profile");
            exit(1);
        }
        s->timer_kind = evo_load_profile(s->timer_profile, EVO_TIMER_BASE,
                                        evo_timer_registers, EVO_TIMER_COUNT,
                                        s->timer_reset, s->timer_known);
        for (int i = 0; i < EVO_TIMER_COUNT; i++) {
            if (!s->timer_known[i]) {
                error_report("timer profile must provide all 15 registers");
                exit(1);
            }
            if (s->timer_reset[i] & ~evo_timer_registers[i].write_mask) {
                error_report("timer profile contains unmodeled reset bits");
                exit(1);
            }
        }
        for (int i = 0; i < EVO_TIMER_CHANNELS; i++) {
            s->timer_channel[i].machine = s;
            timer_init_ns(&s->timer_channel[i].event, QEMU_CLOCK_VIRTUAL,
                           evo_timer_event, &s->timer_channel[i]);
        }
        s->timer_apb_hz = s->profile_cpu_hz >>
            ((s->control_value[evo_control_index(4)] >> 16) & 7);
        s->timer_initialized = true;
        evo_timer_reset(s);
        memory_region_init_io(&s->timers, OBJECT(machine), &evo_timer_ops,
                               s, "evo.timer-candidate", 0x1000);
        memory_region_add_subregion(memory, EVO_TIMER_BASE, &s->timers);
        fprintf(stderr, "EVO_PROFILE {\"device\":\"timer\",\"kind\":\"%s\","
                "\"hardware_values_verified\":false}\n", s->timer_kind);
        fprintf(stderr, "EVO_MODEL {\"device\":\"timer\","
                "\"contract\":\"FTTMR010-compatible-candidate\","
                "\"initial_apb_clock_hz\":%u,"
                "\"external_clock_hz\":32768,"
                "\"external_clock_source\":\"software-intent-hypothesis\","
                "\"terminal_edge\":\"underflow-overflow-reload\","
                "\"hardware_verified\":false,\"irqs\":[1,2,3]}\n",
                s->timer_apb_hz);
    }
    if (s->watchdog_profile) {
        if (!s->profile_clock_known) {
            error_report("watchdog candidate requires a resolved "
                         "clock profile");
            exit(1);
        }
        s->watchdog_kind = evo_load_profile(s->watchdog_profile,
                                           EVO_WATCHDOG_BASE,
                                           evo_watchdog_registers,
                                           EVO_WATCHDOG_COUNT,
                                           s->watchdog_reset,
                                           s->watchdog_known);
        for (int i = 0; i < EVO_WATCHDOG_COUNT; i++) {
            if (!s->watchdog_known[i]) {
                error_report("watchdog profile must provide all 4 registers");
                exit(1);
            }
        }
        if ((s->watchdog_reset[EVO_WATCHDOG_CONTROL] & ~0x1fu) ||
            (s->watchdog_reset[EVO_WATCHDOG_STATUS] & ~1u)) {
            error_report("watchdog profile contains unmodeled reset bits");
            exit(1);
        }
        s->watchdog_channel.machine = s;
        timer_init_ns(&s->watchdog_channel.event, QEMU_CLOCK_VIRTUAL,
                       evo_watchdog_event, s);
        s->watchdog_apb_hz = s->profile_cpu_hz >>
            ((s->control_value[evo_control_index(4)] >> 16) & 7);
        s->watchdog_initialized = true;
        evo_watchdog_reset(s);
        memory_region_init_io(&s->watchdog, OBJECT(machine), &evo_watchdog_ops,
                               s, "evo.watchdog-candidate", 0x1000);
        memory_region_add_subregion(memory, EVO_WATCHDOG_BASE, &s->watchdog);
        fprintf(stderr, "EVO_PROFILE {\"device\":\"watchdog\",\"kind\":\"%s\","
                "\"hardware_values_verified\":false}\n", s->watchdog_kind);
        fprintf(stderr, "EVO_MODEL {\"device\":\"watchdog\","
                "\"contract\":\"FTWDT010-compatible-candidate\","
                "\"initial_apb_clock_hz\":%u,\"external_clock_hz\":32768,"
                "\"external_clock_source\":\"software-intent-hypothesis\","
                "\"terminal_edge\":\"decrement-to-zero\","
                "\"hardware_verified\":false,\"irq\":12,"
                "\"external_output_wired\":false}\n", s->watchdog_apb_hz);
    }
    if (s->timer_initialized || s->watchdog_initialized || s->spi_profile ||
        s->sha256_model || s->secctl_experiment_profile || s->ssp_profile ||
        s->keypad_profile || s->gpio_full || s->rtc_profile ||
        s->tcpc_profile || s->fotg_profile) {
        s->devices_init_done.notify = evo_devices_machine_ready;
        qemu_add_machine_init_done_notifier(&s->devices_init_done);
        s->devices_notifier_registered = true;
    }
    if (s->sysctrl_profile || s->icache_model || s->uart_model ||
        s->gpio_profile || s->timer_profile || s->watchdog_profile ||
        s->spi_profile || s->mtb_profile || s->secctl_profile ||
        s->sha256_model || s->clcd_dma_security || s->nonsecure_peripherals ||
        s->ssp_profile || s->illumination_experiment || s->keypad_profile ||
        s->trng_profile || s->ptt_experiment || s->rtc_profile || s->itm_disabled) {
        error_setg(&s->control_migration_blocker,
                   "experimental Evo device state cannot be migrated");
        migrate_add_blocker(&s->control_migration_blocker, &error_fatal);
    }
    if (s->itm_disabled) {
        fprintf(stderr, "EVO_MODEL {\"device\":\"itm\","
                "\"contract\":\"explicit-disabled-TCR-read-only\","
                "\"tcr\":0,\"trace_output_modeled\":false,"
                "\"physical_debug_configuration_verified\":false}\n");
    }
    if (s->nonsecure_peripherals) {
        fprintf(stderr, "EVO_MODEL {\"device\":\"peripheral-routing\","
                "\"contract\":\"explicit-privileged-NS-access-hypothesis\","
                "\"gpio_base\":%u,\"timer_base\":%u,"
                "\"illumination_routing_enabled\":%s,"
                "\"ppc_enforcement_modeled\":false,"
                "\"hardware_acceptance_eligible\":false}\n",
                EVO_GPIO_BASE, EVO_TIMER_BASE,
                s->illumination_experiment ? "true" : "false");
    }
    if (s->illumination_experiment) {
        memory_region_init_io(&s->illumination, OBJECT(machine),
                              &evo_illumination_ops, s,
                              "evo.illumination-experiment", 0x1000);
        memory_region_add_subregion(memory, 0x40104000, &s->illumination);
        fprintf(stderr, "EVO_MODEL {\"device\":\"illumination-experiment\","
                "\"contract\":\"observed-word-writes-only\","
                "\"readback_modeled\":false,\"physical_effects_modeled\":false,"
                "\"hardware_acceptance_eligible\":false,"
                "\"operation_budget\":512}\n");
    }
    if (s->ptt_experiment) {
        memory_region_init_io(&s->ptt, OBJECT(machine), &evo_ptt_ops, s,
                              "evo.ptt-experiment", 0x20);
        memory_region_add_subregion(memory, 0x50202b00, &s->ptt);
        fprintf(stderr, "EVO_MODEL {\"device\":\"ptt-experiment\","
                "\"contract\":\"observed-word-writes-only\","
                "\"readback_modeled\":false,\"physical_effects_modeled\":false,"
                "\"hardware_acceptance_eligible\":false,"
                "\"operation_budget\":512}\n");
    }

    memory_region_init_rom_device(&s->flash, NULL, &evo_flash_ops,
                                  s, "evo.flash", EVO_FLASH_SIZE, &error_fatal);
    bytes = memory_region_get_ram_ptr(&s->flash);
    {
        g_autofree char *file = NULL;
        gsize length;
        g_autoptr(GError) error = NULL;
        if (!g_file_get_contents(machine->firmware, &file, &length, &error) ||
            length != EVO_FLASH_SIZE) {
            error_report("could not read Evo flash metadata");
            exit(1);
        }
        memcpy(bytes, file, length);
    }
    if (s->spi_profile) {
        s->spi = evo_ftspi020_create(OBJECT(machine), memory, &s->flash,
                    s->spi_profile, s->nor_state,
                    evo_peripheral_unsupported, s);
    }
    /* Select the handoff from working NOR, never saved seed vectors. */
    if (ldl_le_p(bytes) != 0x96f3b83d) {
        error_report("flash offset zero does not contain a MCUboot header");
        exit(1);
    }
    vector = lduw_le_p(bytes + 8);
    image_size = ldl_le_p(bytes + 12);
    if (vector < 32 || vector > 4096 || (vector & 127) ||
        image_size < 64 || image_size > EVO_FLASH_SIZE - vector) {
        error_report("invalid BL2 header/vector extent");
        exit(1);
    }
    stack = ldl_le_p(bytes + vector);
    reset = ldl_le_p(bytes + vector + 4);
    if ((stack & 7) || stack <= EVO_SECURE_SRAM ||
        stack > EVO_SECURE_SRAM + EVO_SRAM_SIZE ||
        !(reset & 1) || (reset & ~1u) < vector ||
        (reset & ~1u) >= vector + image_size) {
        error_report("BL2 vectors are outside the supported handoff map");
        exit(1);
    }

    upstream = evo_make_mpc(s, &s->flash_mpc, &s->flash, "flash-mpc",
                            0x50208000, 3);
    memory_region_add_subregion(memory, 0, upstream);
    memory_region_init_alias(&s->flash_alias, OBJECT(machine),
                             "evo.flash.secure", upstream, 0, EVO_FLASH_SIZE);
    memory_region_add_subregion(memory, EVO_SECURE_FLASH, &s->flash_alias);
    for (int i = 0; i < EVO_SRAM_BANKS; i++) {
        g_autofree char *ram_name = g_strdup_printf("evo.sram%d", i);
        g_autofree char *alias_name = g_strdup_printf("evo.sram%d.secure", i);
        g_autofree char *mpc_name = g_strdup_printf("sram%d-mpc", i);

        memory_region_init_ram(&s->sram[i], NULL, ram_name,
                                EVO_SRAM_BANK_SIZE, &error_fatal);
        upstream = evo_make_mpc(s, &s->sram_mpc[i], &s->sram[i], mpc_name,
                                0x50204000 + i * 0x1000, i);
        memory_region_add_subregion(memory,
                                     EVO_SRAM_BASE + i * EVO_SRAM_BANK_SIZE,
                                     upstream);
        memory_region_init_alias(&s->sram_alias[i], OBJECT(machine), alias_name,
                                  upstream, 0, EVO_SRAM_BANK_SIZE);
        memory_region_add_subregion(memory,
                                     EVO_SECURE_SRAM + i * EVO_SRAM_BANK_SIZE,
                                     &s->sram_alias[i]);
    }

    s->cpuclk = clock_new(OBJECT(machine), "cpuclk");
    clock_set_hz(s->cpuclk, s->profile_clock_known ?
                  s->profile_cpu_hz : 100000000);
    object_initialize_child(OBJECT(machine), "armv7m", &s->armv7m, TYPE_ARMV7M);
    qdev_prop_set_string(DEVICE(&s->armv7m), "cpu-type", machine->cpu_type);
    qdev_prop_set_uint32(DEVICE(&s->armv7m), "num-irq", 480);
    qdev_prop_set_uint8(DEVICE(&s->armv7m), "num-prio-bits", 4);
    qdev_prop_set_uint32(DEVICE(&s->armv7m), "init-svtor", vector);
    object_property_set_link(OBJECT(&s->armv7m), "memory", OBJECT(memory),
                              &error_fatal);
    object_property_set_link(OBJECT(&s->armv7m), "idau", OBJECT(machine),
                              &error_fatal);
    qdev_connect_clock_in(DEVICE(&s->armv7m), "cpuclk", s->cpuclk);
    sysbus_realize(SYS_BUS_DEVICE(&s->armv7m), &error_fatal);
    if (s->clcd_dma_security) {
        DeviceState *clcd = qdev_new("pl111");

        s->clcd = clcd;
        object_property_add_child(OBJECT(machine), "clcd", OBJECT(clcd));
        object_property_set_link(OBJECT(clcd), "framebuffer-memory",
                                 OBJECT(memory), &error_fatal);
        qdev_prop_set_bit(clcd, "x-attributed-dma", true);
        qdev_prop_set_bit(clcd, "x-panel-presentation", s->panel_presentation);
        qdev_prop_set_bit(clcd, "x-dma-secure",
                         !strcmp(s->clcd_dma_security, "secure"));
        qdev_prop_set_uint16(clcd, "x-dma-requester-id", EVO_CLCD_REQUESTER_ID);
        sysbus_realize_and_unref(SYS_BUS_DEVICE(clcd), &error_fatal);
        sysbus_mmio_map(SYS_BUS_DEVICE(clcd), 0, 0x40004000);
        sysbus_connect_irq(SYS_BUS_DEVICE(clcd), 0,
                           qdev_get_gpio_in(DEVICE(&s->armv7m), 14));
        fprintf(stderr, "EVO_MODEL {\"device\":\"clcd\","
                "\"contract\":\"pl111-attributed-dma-candidate\","
                "\"dma_security\":\"%s\",\"dma_attribute_verified\":false,"
                "\"dma_requester_id\":65534,"
                "\"requester_id_role\":\"virtual-diagnostic-tag\","
                "\"hardware_verified\":false,\"reset_verified\":false,"
                "\"ipid_verified\":false,\"irq\":14,"
                "\"geometry\":\"%s\","
                "\"virtual_refresh_hz\":60,\"timing_verified\":false,"
                "\"panel_commands_modeled\":%s,"
                "\"physical_panel_wiring\":\"unverified\","
                "\"console_role\":\"%s\","
                "\"ui_acceptance\":false,"
                "\"secctl80_modeled\":false}\n", s->clcd_dma_security,
                s->panel_presentation ? "firmware-and-virtual-MADCTL-MV" :
                                        "firmware-registers-no-rotation",
                s->panel_presentation ? "true" : "false",
                s->panel_presentation ? "virtual-panel-presentation" :
                                        "controller-framebuffer-diagnostic");
    }
    if (s->spi) {
        evo_ftspi020_connect_irq(s->spi,
                                qdev_get_gpio_in(DEVICE(&s->armv7m), 22));
    }
    if (s->sha256_model) {
        s->sha256 = evo_sha256_create(OBJECT(machine), memory,
                                     evo_peripheral_unsupported, s);
    }
    if (s->ssp_profile) {
        qemu_irq mv = NULL, enabled = NULL;

        if (s->panel_presentation) {
            mv = qdev_get_gpio_in_named(s->clcd, "panel", 0);
            enabled = qdev_get_gpio_in_named(s->clcd, "panel", 1);
        }
        s->ssp = evo_ftssp010_create(OBJECT(machine), memory, s->ssp_profile,
                                     mv, enabled,
                                     evo_peripheral_unsupported, s);
    }
    if (s->keypad_profile) {
        qemu_irq on = qdev_get_gpio_in(DEVICE(&s->armv7m), 0);

        if (s->power_wake_request) {
            s->wfi_wake_irq = qdev_get_gpio_in_named(
                DEVICE(&s->armv7m), "wfi-wake-request", 0);
            evo_power_wake_update(s);
        }
        if (s->on_wake_cause_mask) {
            s->on_wake_target = on;
            s->on_wake_irq = qemu_allocate_irq(evo_on_wake, s, 0);
            on = s->on_wake_irq;
        }
        if (s->on_wake_irq21) {
            s->on_wake_power_irq = qdev_get_gpio_in(DEVICE(&s->armv7m), 21);
            evo_on_wake_irq21_update(s);
        }
        s->keypad = evo_keypad_create(OBJECT(machine), memory,
                                     s->keypad_profile,
                                     qdev_get_gpio_in(DEVICE(&s->armv7m), 13),
                                     on,
                                     evo_peripheral_unsupported, s);
    }
    if (s->trng_profile) {
        s->trng = evo_trng_create(OBJECT(machine), memory, s->trng_profile,
                                 evo_peripheral_unsupported, s);
    }
    if (s->rtc_profile) {
        s->rtc = evo_ftrtc011_create(OBJECT(machine), memory, s->rtc_profile,
                                   qdev_get_gpio_in(DEVICE(&s->armv7m), 15),
                                   evo_peripheral_unsupported, s);
    }
    if (s->tcpc_profile) {
        s->tcpc = evo_ftcpd210_create(OBJECT(machine), memory, s->tcpc_profile,
                                    qdev_get_gpio_in(DEVICE(&s->armv7m), 28),
                                    evo_peripheral_unsupported, s);
    }
    if (s->fotg_profile) {
        s->fotg = evo_fotg210_create(OBJECT(machine), memory, s->fotg_profile,
                                   qdev_get_gpio_in(DEVICE(&s->armv7m), 16),
                                   evo_peripheral_unsupported, s);
    }
    /*
     * Added after ARMv7M's same-priority default region, below actual CPU
     * devices. Unknown debug/trace registers must not silently return zero.
     */
    memory_region_init_io(&s->unsupported_ppb, OBJECT(machine), &evo_ppb_ops,
                           s, "evo.unsupported-ppb", 0x100000);
    memory_region_add_subregion_overlap(&s->armv7m.container, 0xe0000000,
                                        &s->unsupported_ppb, -1);
    /*
     * MTB_SECURE controls attribution of trace RAM, whose extent is unknown.
     * Do not let the ARMv7M default PPB region silently treat it as RAZ/WI.
     */
    memory_region_init_io(&s->mtb, OBJECT(machine), &evo_mtb_ops,
                           s, "evo.mtb", 0x1000);
    memory_region_add_subregion_overlap(&s->armv7m.container, 0xe0043000,
                                        &s->mtb, 1);
    armv7m_load_kernel(s->armv7m.cpu, NULL, 0, 0);
}

static void evo_class_init(ObjectClass *oc, const void *data)
{
    MachineClass *mc = MACHINE_CLASS(oc);
    IDAUInterfaceClass *ic = IDAU_INTERFACE_CLASS(oc);
    static const char * const cpu_types[] = {
        ARM_CPU_TYPE_NAME("cortex-m33"), NULL,
    };

    mc->desc = "TI-84 Evo experimental BL2 handoff (incomplete hardware)";
    mc->init = evo_init;
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("cortex-m33");
    mc->valid_cpu_types = cpu_types;
    mc->max_cpus = 1;
    mc->ignore_memory_transaction_failures = false;
    ic->check = evo_idau_check;
    object_class_property_add_str(oc, "x-sysctrl-profile",
                                  evo_get_control_profile,
                                  evo_set_control_profile);
    object_class_property_set_description(oc, "x-sysctrl-profile",
        "Experimental explicit system-control handoff values; not "
        "hardware-validated and never used by default");
    object_class_property_add_str(oc, "x-mtb-profile", evo_get_mtb_profile,
                                  evo_set_mtb_profile);
    object_class_property_set_description(oc, "x-mtb-profile",
        "Explicit MTB_SECURE register-only experiment; no trace RAM "
        "mapping, partition enforcement, identity or trace engine");
    object_class_property_add_str(oc, "x-secctl-profile",
                                  evo_get_secctl_profile,
                                  evo_set_secctl_profile);
    object_class_property_set_description(oc, "x-secctl-profile",
        "Explicit NSCCFG state and flash NSC gate; other SECCTL interfaces "
        "remain unsupported");
    object_class_property_add_str(oc, "x-secctl-experiment-profile",
                                  evo_get_secctl_experiment_profile,
                                  evo_set_secctl_experiment_profile);
    object_class_property_set_description(oc, "x-secctl-experiment-profile",
        "Diagnostic-only explicit register storage; unknown security effects "
        "are NOT modeled; every access audited and operation count bounded");
    object_class_property_add_bool(oc, "x-icache", evo_get_icache_model,
                                   evo_set_icache_model);
    object_class_property_set_description(oc, "x-icache",
        "Opt-in functional SSE-200 cache-control candidate at 0x50005000; "
        "not a hardware-verified TI integration");
    object_class_property_add_bool(oc, "x-uart", evo_get_uart_model,
                                   evo_set_uart_model);
    object_class_property_set_description(oc, "x-uart",
        "Opt-in 16550-compatible UART candidate at 0x40106000; "
        "requires explicit clock profile, firmware descriptor IRQ 17");
    object_class_property_add_bool(oc, "x-itm-disabled", evo_get_itm_disabled,
                                   evo_set_itm_disabled);
    object_class_property_set_description(oc, "x-itm-disabled",
        "Explicit inactive ITM trace: privileged word reads of TCR return zero; "
        "all writes and other ITM/debug registers remain unsupported");
    object_class_property_add_bool(oc, "x-nonsecure-peripherals",
                                   evo_get_nonsecure_peripherals,
                                   evo_set_nonsecure_peripherals);
    object_class_property_set_description(oc, "x-nonsecure-peripherals",
        "Explicit diagnostic hypothesis permitting privileged NonSecure "
        "access to modeled GPIO/timer; does not infer PPC port wiring");
    object_class_property_add_bool(oc, "x-illumination-experiment",
                                   evo_get_illumination_experiment,
                                   evo_set_illumination_experiment);
    object_class_property_set_description(oc, "x-illumination-experiment",
        "Diagnostic word-write storage for 0x40104000/+4; no readback or "
        "physical illumination waveform is inferred");
    object_class_property_add_bool(oc, "x-ptt-experiment",
                                   evo_get_ptt_experiment,
                                   evo_set_ptt_experiment);
    object_class_property_set_description(oc, "x-ptt-experiment",
        "Diagnostic PTT-pattern word-write storage at 0x50202B00; "
        "physical pattern effects are not modeled");
    object_class_property_add_str(oc, "x-clcd-dma-security",
                                 evo_get_clcd_dma_security,
                                 evo_set_clcd_dma_security);
    object_class_property_set_description(oc, "x-clcd-dma-security",
        "Opt-in PL111 at 0x40004000, IRQ 14; explicitly choose secure or "
        "nonsecure DMA through MPCs; TI master attribution is unverified");
    object_class_property_add_bool(oc, "x-panel-presentation",
                                  evo_get_panel_presentation,
                                  evo_set_panel_presentation);
    object_class_property_set_description(oc, "x-panel-presentation",
        "Explicit virtual SSP-to-PL111 MADCTL axis exchange and display power; "
        "physical panel wiring and color interpretation remain unverified");
    object_class_property_add_str(oc, "x-gpio-profile", evo_get_gpio_profile,
                                  evo_set_gpio_profile);
    object_class_property_set_description(oc, "x-gpio-profile",
        "Explicit FTGPIO010 state; extended profiles supply virtual "
        "input levels and IRQ24 state; physical wiring remains unverified");
    object_class_property_add_str(oc, "x-gpio-input-levels",
                                  evo_get_gpio_inputs, evo_set_gpio_inputs);
    object_class_property_add_str(oc, "x-battery-profile",
                                  evo_get_battery_profile,
                                  evo_set_battery_profile);
    object_class_property_set_description(oc, "x-battery-profile",
        "Optional virtual threshold comparator; explicit band, settling, "
        "cold GPIO11 sense and reset policy; not physical voltage");
    object_class_property_add_str(oc, "x-battery-band",
                                  evo_get_battery_band, evo_set_battery_band);
    object_class_property_set_description(oc, "x-battery-band",
        "Runtime virtual threshold band 0..7 as a string; no guest state writes");
    object_class_property_set_description(oc, "x-gpio-input-levels",
        "Runtime virtual input-pad levels for an extended GPIO profile; "
        "logical bits are not physical ASIC pins");
    object_class_property_add_str(oc, "x-timer-profile", evo_get_timer_profile,
                                  evo_set_timer_profile);
    object_class_property_set_description(oc, "x-timer-profile",
        "Explicit complete initial state for the FTTMR010 timer candidate; "
        "32,768-Hz external clock is a software-intent hypothesis");
    object_class_property_add_str(oc, "x-watchdog-profile",
                                  evo_get_watchdog_profile,
                                  evo_set_watchdog_profile);
    object_class_property_set_description(oc, "x-watchdog-profile",
        "Explicit initial state for the secure FTWDT010 watchdog candidate; "
        "32,768-Hz external clock is a software-intent hypothesis");
    object_class_property_add_str(oc, "x-spi-profile",
                                  evo_get_spi_profile, evo_set_spi_profile);
    object_class_property_set_description(oc, "x-spi-profile",
        "Explicit FTSPI020 state and optional virtual W25Q128JV-DTR; "
        "no inferred physical identity or security bytes");
    object_class_property_add_str(oc, "x-nor-state",
                                  evo_get_nor_state, evo_set_nor_state);
    object_class_property_set_description(oc, "x-nor-state",
        "Optional private seed-bound NOR state drive/node ID; per-command FUA, "
        "power-cycle volatile bits before BL2; absent means volatile");
    object_class_property_add_bool(oc, "x-sha256", evo_get_sha256_model,
                                   evo_set_sha256_model);
    object_class_property_set_description(oc, "x-sha256",
        "Opt-in BL2-observed SHA-256 raw block engine at 0x50002000; "
        "fixed 1000-ns virtual latency is not hardware-verified");
    object_class_property_add_str(oc, "x-ssp-profile",
                                  evo_get_ssp_profile, evo_set_ssp_profile);
    object_class_property_set_description(oc, "x-ssp-profile",
        "Explicit finite FTSSP010/virtual panel identity and fixed clock; "
        "no verified physical panel or GPIO/CLCD wiring");
    object_class_property_add_str(oc, "x-keypad-profile",
                                  evo_get_keypad_profile,
                                  evo_set_keypad_profile);
    object_class_property_set_description(oc, "x-keypad-profile",
        "Explicit virtual 8x8 keypad/ON clock, reset, W1C and access policy");
    object_class_property_add_str(oc, "x-on-wake-cause-mask",
                                  evo_get_on_wake_cause_mask,
                                  evo_set_on_wake_cause_mask);
    object_class_property_set_description(oc, "x-on-wake-cause-mask",
        "Startup-only SOFTWARE-DEFINED ON rise to SYSCTRL08: 0 disables; "
        "one of 1,2,64,8,16 requires explicit disarmed suspend profiles; "
        "no physical source-bit mapping");
    object_class_property_add_bool(oc, "x-on-wake-irq21",
                                   evo_get_on_wake_irq21,
                                   evo_set_on_wake_irq21);
    object_class_property_set_description(oc, "x-on-wake-irq21",
        "Default-off LOCAL virtual selected-cause level to IRQ21; requires "
        "nonzero x-on-wake-cause-mask; no physical interrupt mapping");
    object_class_property_add_bool(oc, "x-power-wake-request",
                                   evo_get_power_wake_request,
                                   evo_set_power_wake_request);
    object_class_property_set_description(oc, "x-power-wake-request",
        "Default-off LOCAL non-exception WFI wake request from armed "
        "SYSCTRL94/D4 and the selected ON cause; requires explicit profiles");
    object_class_property_add_str(oc, "x-trng-profile",
                                  evo_get_trng_profile, evo_set_trng_profile);
    object_class_property_set_description(oc, "x-trng-profile",
        "Virtual entropy at 0x5010A000, not physical capture or identity/HUK; "
        "fixed virtual timing and quiet unwired IRQ");
    object_class_property_add_str(oc, "x-rtc-profile",
                                  evo_get_rtc_profile, evo_set_rtc_profile);
    object_class_property_set_description(oc, "x-rtc-profile",
        "Explicit virtual FTRTC011 RTC and IRQ15; no physical timing claim");
    object_class_property_add_str(oc, "x-tcpc-profile",
                                  evo_get_tcpc_profile, evo_set_tcpc_profile);
    object_class_property_set_description(oc, "x-tcpc-profile",
        "Original pre-identity or local-software TCPCI startup profile, IRQ28; "
        "no external peer or packet transfers");
    object_class_property_add_str(oc, "x-fotg-profile",
                                  evo_get_fotg_profile, evo_set_fotg_profile);
    object_class_property_add_str(oc, "x-usb-host-packet",
                                  evo_get_usb_packet, evo_set_usb_packet);
    object_property_set_default_bool(
        object_class_property_add_bool(oc, "x-usb-charging",
                                       evo_get_usb_charging, evo_set_usb_charging),
        true);
    object_class_property_set_description(oc, "x-usb-charging",
        "An attached virtual USB host pulls logical GPIO9 low for charging");
    object_class_property_set_description(oc, "x-fotg-profile",
        "Explicit disconnected FOTG210 initialization slice and IRQ16; "
        "synthetic revision/resources, native EHCI, no transfers");
}

static void evo_finalize(Object *object)
{
    Ti84EvoMachineState *s = TI84_EVO_MACHINE(object);

    if (s->secctl_experiment_irq_reset_registered) {
        qemu_unregister_reset(evo_secctl_experiment_irq, s);
    }
    if (s->gpio_irq_reset_registered) {
        qemu_unregister_reset(evo_gpio_irq, s);
    }
    if (s->mtb_kind) {
        qemu_unregister_reset(evo_mtb_reset, s);
    }
    if (s->secctl_kind) {
        qemu_unregister_reset(evo_secctl_reset, s);
    }
    if (s->sysctrl_kind) {
        qemu_unregister_reset(evo_control_reset, s);
    }
    evo_keypad_machine_destroy(s);
    g_free(s->sysctrl_profile);
    g_free(s->sysctrl_kind);
    g_free(s->mtb_profile);
    g_free(s->mtb_kind);
    g_free(s->secctl_profile);
    g_free(s->secctl_kind);
    g_free(s->secctl_experiment_profile);
    g_free(s->secctl_experiment_kind);
    g_free(s->clcd_dma_security);
    g_free(s->gpio_profile);
    g_free(s->gpio_kind);
    g_free(s->battery_profile);
    if (s->battery_initialized) {
        timer_del(&s->battery_timer);
        timer_deinit(&s->battery_timer);
        qemu_unregister_reset(evo_gpio_reset, s);
    }
    g_free(s->timer_profile);
    g_free(s->timer_kind);
    g_free(s->watchdog_profile);
    g_free(s->watchdog_kind);
    g_free(s->spi_profile);
    g_free(s->nor_state);
    g_free(s->ssp_profile);
    g_free(s->keypad_profile);
    g_free(s->trng_profile);
    g_free(s->rtc_profile);
    g_free(s->tcpc_profile);
    g_free(s->fotg_profile);
    if (s->fotg) {
        if (s->fotg_reset_registered) {
            qemu_unregister_reset(evo_fotg_reset, s);
        }
        evo_fotg210_destroy(s->fotg);
    }
    if (s->tcpc) {
        if (s->tcpc_reset_registered) {
            qemu_unregister_reset(evo_tcpc_reset, s);
        }
        evo_ftcpd210_destroy(s->tcpc);
    }
    if (s->rtc) {
        if (s->rtc_reset_registered) {
            qemu_unregister_reset(evo_rtc_reset, s);
        }
        evo_ftrtc011_destroy(s->rtc);
    }
    if (s->trng) {
        evo_trng_destroy(s->trng);
    }
    if (s->ssp) {
        if (s->ssp_reset_registered) {
            qemu_unregister_reset(evo_ssp_reset, s);
        }
        evo_ftssp010_destroy(s->ssp);
    }
    if (s->spi) {
        if (s->spi_reset_registered) {
            qemu_unregister_reset(evo_spi_reset, s);
        }
        evo_ftspi020_destroy(s->spi);
    }
    if (s->sha256) {
        if (s->sha256_reset_registered) {
            qemu_unregister_reset(evo_sha256_machine_reset, s);
        }
        evo_sha256_destroy(s->sha256);
    }
    if (s->devices_notifier_registered) {
        qemu_remove_machine_init_done_notifier(&s->devices_init_done);
    }
    if (s->timer_initialized) {
        if (s->timer_reset_registered) {
            qemu_unregister_reset(evo_timer_reset, s);
        }
        for (int i = 0; i < EVO_TIMER_CHANNELS; i++) {
            timer_del(&s->timer_channel[i].event);
            timer_deinit(&s->timer_channel[i].event);
        }
    }
    if (s->watchdog_initialized) {
        if (s->watchdog_reset_registered) {
            qemu_unregister_reset(evo_watchdog_reset, s);
        }
        timer_del(&s->watchdog_channel.event);
        timer_deinit(&s->watchdog_channel.event);
    }
    if (s->control_migration_blocker) {
        migrate_del_blocker(&s->control_migration_blocker);
    }
}

static const TypeInfo evo_type = {
    .name = TYPE_TI84_EVO_MACHINE,
    .parent = TYPE_MACHINE,
    .instance_size = sizeof(Ti84EvoMachineState),
    .class_init = evo_class_init,
    .instance_finalize = evo_finalize,
    .interfaces = (const InterfaceInfo[]) {
        { TYPE_IDAU_INTERFACE },
        { TYPE_TARGET_ARM_MACHINE },
        { }
    },
};

static void evo_register_types(void)
{
    type_register_static(&evo_type);
}

type_init(evo_register_types)

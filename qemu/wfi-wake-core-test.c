/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "accel/tcg/cpu-loop.h"
#include "cpu.h"
#include "internals.h"
#include <setjmp.h>

static jmp_buf halt_exit;
static unsigned kicks;
static bool inject_after_check;

static bool actual_wake_requested(ARMCPU *cpu);
static void test_helper_wfi(CPUARMState *env, uint32_t insn_len);

Object *object_dynamic_cast_assert(Object *object, const char *typename,
                                   const char *file, int line,
                                   const char *function)
{
    return object;
}

void cpu_exit(CPUState *cpu)
{
    qatomic_store_release(&cpu->exit_request, true);
    kicks++;
}

void timer_del(QEMUTimer *timer)
{
    abort();
}

#define arm_cpu_wfi_wake_requested actual_wake_requested
#include "wfi-core-functions.inc"
#undef arm_cpu_wfi_wake_requested

bool cpu_has_work(CPUState *cpu)
{
    return arm_cpu_has_work(cpu);
}

static bool checked_wake_request(ARMCPU *cpu)
{
    bool level = actual_wake_requested(cpu);

    if (inject_after_check) {
        arm_cpu_set_wfi_wake_request(cpu, 0, 1);
    }
    return level;
}

static int check_wfx_trap(CPUARMState *env, bool is_wfe, uint32_t *excp)
{
    assert(arm_feature(env, ARM_FEATURE_M));
    return 0;
}

G_NORETURN void cpu_loop_exit(CPUState *cpu)
{
    longjmp(halt_exit, 1);
}

G_NORETURN void raise_exception(CPUARMState *env, uint32_t excp,
                               uint64_t syndrome, uint32_t target_el)
{
    abort();
}

#undef HELPER
#define HELPER(name) test_helper_##name
#define arm_cpu_wfi_wake_requested checked_wake_request
#include "wfi-helper-function.inc"

int main(void)
{
    ARMCPU *cpu = calloc(1, sizeof(*cpu));
    CPUState *cs = &cpu->parent_obj;

    assert(cpu);
    cpu->env.features = 1ULL << ARM_FEATURE_M;
    cpu->power_state = PSCI_ON;
    cpu->env.regs[15] = 0x1234;
    if (setjmp(halt_exit) == 0) {
        test_helper_wfi(&cpu->env, 2);
        abort();
    }
    assert(cs->halted && !cpu_has_work(cs) && kicks == 0);
    cs->halted = false;
    cpu->env.halt_reason = NOT_HALTED;
    inject_after_check = true;
    if (setjmp(halt_exit) == 0) {
        test_helper_wfi(&cpu->env, 2);
        abort();
    }
    assert(cs->halted && cpu->env.halt_reason == HALT_WFI);
    assert(kicks == 1 && cpu_has_work(cs));
    assert(arm_cpu_exec_halt(cs));
    assert(cpu->env.halt_reason == NOT_HALTED && actual_wake_requested(cpu));
    assert(cpu->env.regs[15] == 0x1234 && cs->interrupt_request == 0);
    inject_after_check = false;
    cs->halted = false;
    test_helper_wfi(&cpu->env, 2);
    assert(!cs->halted && kicks == 1);
    cpu->env.halt_reason = HALT_WFE;
    assert(!cpu_has_work(cs));
    cpu->power_state = PSCI_OFF;
    cpu->env.halt_reason = HALT_PSCI;
    assert(!cpu_has_work(cs));
    free(cpu);
    puts("Actual-source WFI check-to-halt interleaving: PASS");
    return 0;
}

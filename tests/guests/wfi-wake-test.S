/* SPDX-License-Identifier: GPL-2.0-or-later */
.syntax unified
.cpu cortex-m33
.thumb
.text
.global _start
_start:
    ldr r5, =0x30001000
    movs r0, #0
    str r0, [r5]
    str r0, [r5, #4]
    str r0, [r5, #8]
    str r0, [r5, #12]
    str r0, [r5, #16]
    clrex
.ifdef SLEEP_EXIT
    ldr r1, =0xe000ed10
    movs r0, #2
    str r0, [r1]
    svc #0
.endif
.ifdef MASK_GLOBAL
    cpsid i
.endif
.ifdef BOARD_WAKE
    ldr r6, =0xe000e100
    ldr r0, =0x00200000
.ifdef IRQ0_ENABLED
    orr r0, r0, #1
.endif
    str r0, [r6]
    ldr r7, =0x50200008
    ldr r0, =0x100
    str r0, [r7, #0x8c]
    ldr r1, =0x502010d4
    movs r0, #0x10
    str r0, [r1]
    ldr r4, [r7]
.endif
    movs r0, #1
    str r0, [r5]
.ifdef SPIN_ON
.global input_spin
input_spin:
    ldr r0, [r6, #0x100]
    tst r0, #1
    beq input_spin
.endif
.global wait_instruction
.thumb_func
wait_instruction:
.ifdef BOARD_WAKE
    cmp r4, #0
    it eq
    wfieq
    str r4, [r5, #4]
    ldr r0, [r7]
    str r0, [r5, #16]
    movs r0, #2
    str r0, [r5]
done:
    b done
.else
.ifdef USE_WFE
    wfe
.else
    wfi
.endif
    ldr r0, [r5]
    adds r0, #1
    str r0, [r5]
    b wait_instruction
.endif
.ltorg

.org 0x100
.global irq21
.thumb_func
irq21:
    ldr r0, =0xe000e180
    ldr r1, =0x00200000
    str r1, [r0, #0x100]
    str r1, [r0]
    dsb
    isb
    ldr r0, =0x30001008
    ldr r1, [r0]
    adds r1, #1
    str r1, [r0]
    bx lr
.ltorg

.org 0x140
.global irq0
.thumb_func
irq0:
    ldr r0, =0xe000e180
    movs r1, #1
    str r1, [r0, #0x100]
    str r1, [r0]
    dsb
    isb
    ldr r0, =0x3000100c
    ldr r1, [r0]
    adds r1, #1
    str r1, [r0]
    bx lr
.ltorg

.org 0x180
.global svc_handler
.thumb_func
svc_handler:
    ldr r0, =0x30001008
    ldr r1, [r0]
    adds r1, #1
    str r1, [r0]
    bx lr
.ltorg

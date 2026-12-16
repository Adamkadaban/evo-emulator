/* SPDX-License-Identifier: GPL-2.0-or-later */
.syntax unified
.cpu cortex-m33
.thumb
.text
.global _start
_start:
    ldr r4, =0x30001000
    movs r0, #0
    str r0, [r4, #8]
    ldr r5, =0xe000e100
    movs r0, #1
    str r0, [r5, #0x80]
    ldr r0, =0x00200000
    str r0, [r5]
    ldr r6, =0x50200008
    ldr r0, =0x100
    str r0, [r6, #0x8c]
    ldr r1, =0x502010d4
    movs r0, #0x10
    str r0, [r1]
    movs r0, #1
    str r0, [r4]
    dsb
.global first_wfi
first_wfi:
    wfi
    ldr r0, [r6]
    str r0, [r4, #4]
    movs r0, #2
    str r0, [r4]
wait_release:
    movs r0, #1
    str r0, [r5, #0x180]
    ldr r0, [r5, #0x100]
    tst r0, #1
    bne wait_release
    movs r0, #0
    str r0, [r6]
    ldr r0, =0x00200000
    str r0, [r5, #0x180]
    str r0, [r5]
    movs r0, #3
    str r0, [r4]
    dsb
.global second_wfi
second_wfi:
    wfi
    ldr r0, [r6]
    str r0, [r4, #12]
    movs r0, #0
    str r0, [r6]
    movs r0, #4
    str r0, [r4]
halt:
    b halt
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

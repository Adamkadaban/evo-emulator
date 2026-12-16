/* SPDX-License-Identifier: GPL-2.0-or-later */
.syntax unified
.thumb
.cpu cortex-m33
.text
.global _start
_start:
    ldr r0, =0xe000ed08
    movs r1, #0x100
    str r1, [r0]
    ldr r0, =0xe000e014
    ldr r1, =0xffffff
    str r1, [r0]
    movs r1, #0
    str r1, [r0, #4]
    movs r1, #5
    str r1, [r0, #-4]
    ldr r0, =0x30001000
    movs r1, #0
    str r1, [r0]
    ldr r0, =0x40105000
    movw r1, #0x10a0
    str r1, [r0, #8]
    movs r1, #0
    str r1, [r0]
    movw r1, #0x800
    str r1, [r0, #0x3c]
    str r1, [r0, #0x30]
    str r1, [r0, #0x20]
    ldr r0, =0xe000e100
    mov.w r1, #0x1000000
    str r1, [r0]
    ldr r0, =0x30001008
    movs r1, #1
    str r1, [r0]
    cpsie i
1:  wfi
    b 1b
.ltorg
.org 0x100
.global gpio_irq
gpio_irq:
    push {r4, r5, r6, lr}
    ldr r4, =0x40105000
    movs r0, #0
    str r0, [r4, #0x20]
    movw r0, #0x800
    str r0, [r4, #0x30]
    ldr r1, [r4, #4]
    tst r1, #0x800
    bne 4f
    ldr r5, =0x30001000
    ldr r6, [r5]
    adds r6, #1
    cmp r6, #7
    it hi
    movhi r6, #7
    str r6, [r5]
    movw r0, #0x10a0
    str r0, [r4]
    ldr r0, =0xe000e018
    ldr r1, [r0]
    ldr r2, =2000000
2:  ldr r3, [r0]
    subs r3, r1, r3
    bic r3, r3, #0xff000000
    cmp r3, r2
    blo 2b
    and r0, r6, #4
    lsls r0, #3
    and r1, r6, #2
    orr r0, r0, r1, lsl #6
    and r1, r6, #1
    orr r0, r0, r1, lsl #12
    str r0, [r4]
4:  movw r0, #0x800
    str r0, [r4, #0x30]
    str r0, [r4, #0x20]
    pop {r4, r5, r6, pc}

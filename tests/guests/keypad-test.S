/* SPDX-License-Identifier: GPL-2.0-or-later */
.syntax unified
.thumb
.cpu cortex-m33
.section .text
.global _start
_start:
    ldr r0, =0xe000ed08
    movs r1, #0x100
    str r1, [r0]
    ldr r0, =0x30001000
    movs r1, #0
    str r1, [r0]
    str r1, [r0, #4]
    ldr r0, =0x40103000
    movs r1, #2
    str r1, [r0, #12]
    ldr r1, =0x5b680c33
    str r1, [r0]
    ldr r0, =0xe000e100
    movw r1, #0x2000
    str r1, [r0]
    cpsie i
1:  wfi
    b 1b
.org 0x100
.global scan_irq
scan_irq:
    push {r4, lr}
    ldr r0, =0x40103000
    ldr r1, [r0, #8]
    str r1, [r0, #8]
    ldr r2, =0x30001000
    tst r1, #2
    beq 2f
    movs r3, #0
    str r3, [r2]
    movs r3, #3
    str r3, [r0, #12]
2:  tst r1, #1
    beq 4f
    ldr r3, [r2]
    adds r3, #1
    str r3, [r2]
    cmp r3, #6
    bne 4f
    movs r3, #2
    str r3, [r0, #12]
    ldrh r3, [r0, #30]
    str r3, [r2, #4]
4:  pop {r4, pc}

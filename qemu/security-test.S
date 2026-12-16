/* Synthetic ARMv8-M regression guest, not calculator firmware. */
/* SPDX-License-Identifier: MIT */
.syntax unified
.cpu cortex-m33
.thumb
.section .text
.global _start

_start:
.if UNPRIVILEGED_PROBE
    movs r0, #1
    msr control, r0
    isb
    ldr r0, =CONTROL_ADDRESS
.if CONTROL_WRITE
    movs r1, #0
    str r1, [r0]
.else
    ldr r1, [r0]
.endif
.endif
    cpsid i
    ldr r0, =0xe000ed24
    ldr r1, [r0]
    orr r1, r1, #(1 << 19)
    str r1, [r0]
    ldr r0, =0x50204028
.if IRQ_PROBE
    movs r1, #1
.else
    movs r1, #0
.endif
    str r1, [r0]

    /* Read each MPC's geometry from Secure guest context, not qtest. */
    ldr r4, =0x50204000
    ldr r5, =0x30003010
    movs r6, #3
4:
    ldr r2, [r4, #0x14]
    str r2, [r5], #4
    ldr r2, [r4, #0x10]
    str r2, [r5], #4
    add r4, r4, #0x1000
    subs r6, #1
    bne 4b

    /* Make one flash block at 0x8000 NonSecure, keeping reset/SG Secure. */
    ldr r0, =0x50208000
    movs r1, #0
    str r1, [r0, #0x28]
    ldr r2, [r0, #0x14]
    ldr r3, =0x30003030
    str r2, [r3]
    adds r2, #5
    ldr r3, =0x8000
    lsrs r3, r3, r2
    lsrs r1, r3, #5
    str r1, [r0, #0x18]
    and r3, r3, #31
    movs r1, #1
    lsls r1, r1, r3
    str r1, [r0, #0x1c]

    /* Bank 1 belongs to NonSecure software; bank 0 remains Secure. */
    ldr r0, =0x50205000
    movs r1, #0
    str r1, [r0, #0x28]
    ldr r2, [r0, #0x10]
    movs r3, #0
    mvns r3, r3
1:
    str r1, [r0, #0x18]
    str r3, [r0, #0x1c]
    adds r1, #1
    cmp r1, r2
    bls 1b

    ldr r0, =0xe000edd0
    movs r1, #0
    str r1, [r0, #8]
    ldr r1, =0x8000
    str r1, [r0, #0xc]
    ldr r1, =0x8fe1
    str r1, [r0, #0x10]
    movs r1, #1
    str r1, [r0, #8]
.if MPC_PROBE
    ldr r1, =0x20000000
.else
    ldr r1, =0x20080000
.endif
    str r1, [r0, #0xc]
    ldr r1, =0x200fffe1
    str r1, [r0, #0x10]
.if CONTROL_PROBE
    movs r1, #3
    str r1, [r0, #8]
    ldr r1, =(CONTROL_ADDRESS & ~0xfff)
    str r1, [r0, #0xc]
    ldr r1, =((CONTROL_ADDRESS & ~0xfff) + 0xfe1)
    str r1, [r0, #0x10]
.endif
.if NSC_ALLOWED
    movs r1, #2
    str r1, [r0, #8]
    ldr r1, =0x10000400
    str r1, [r0, #0xc]
    ldr r1, =0x10000403
    str r1, [r0, #0x10]
.endif
    movs r1, #1
    str r1, [r0]
    dsb
    isb
    ldr r0, =0x200ff000
    msr msp_ns, r0
    cpsie i
    /* BXNS uses bit 0 for security state, not the ordinary Thumb bit. */
    ldr r0, =0x8000
    bxns r0
.ltorg

.org 0x200
gateway:
    sg
    ldr r0, =0x30003000
.if CONTROL_PROBE
    str r2, [r0, #0x40]
.endif
.if MPC_PROBE
    str r2, [r0, #0x40]
    ldr r1, =0x50204020
    ldr r1, [r1]
    str r1, [r0, #0x44]
    ldr r1, =0x30080000
    ldr r1, [r1]
    str r1, [r0, #0x48]
    ldr r1, =0x50205020
    ldr r1, [r1]
    str r1, [r0, #0x4c]
.endif
    movs r1, #42
    str r1, [r0]
.if NSC_GUEST_REVOKE
    ldr r4, =0x30003050
    ldr r5, [r4]
    adds r5, #1
    str r5, [r4]
    cmp r5, #2
    bne 8f
    ldr r4, =0x50201014
    movs r5, #0
    str r5, [r4]
    dsb
    isb
8:
.endif
    bxns lr
.ltorg

.org 0x400
fault:
    ldr r0, =0x30003000
    ldr r1, =0xe000ede4
    ldr r1, [r1]
    str r1, [r0, #4]
    ldr r1, =0xe000ed28
    ldr r1, [r1]
    str r1, [r0, #8]
    tst lr, #64
    beq 5f
    tst lr, #4
    bne 6f
    mrs r1, msp
    b 9f
6:
    mrs r1, psp
    b 9f
5:
    tst lr, #4
    bne 7f
    mrs r1, msp_ns
    b 9f
7:
    mrs r1, psp_ns
9:
    ldr r1, [r1, #24]
    str r1, [r0, #12]
    ldr r1, =0xbad
    str r1, [r0]
2:
    b 2b
.ltorg

.org 0x7e00
nonsecure:
.if CONTROL_PROBE
    ldr r0, =CONTROL_ADDRESS
.if CONTROL_WRITE
    movs r2, #0
    str r2, [r0]
.else
    ldr r2, [r0]
.endif
.endif
.if MPC_PROBE
    ldr r0, =0x20000000
    ldr r2, [r0]
    ldr r0, =0x20080000
    ldr r1, =0xcafebabe
    str r1, [r0]
.endif
    ldr r3, =0x10000401
gateway_loop:
    blx r3
3:
.if NSC_LOOP
    b gateway_loop
.else
    b 3b
.endif
.ltorg

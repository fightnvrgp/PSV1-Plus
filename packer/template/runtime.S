.syntax unified
.thumb
.arch armv7-r

.section .entry, "ax", %progbits
.balign 4
.global psv1_init
.thumb_func
psv1_init:
    push {r4, lr}
    ldr r4, stock_init_addr
    blx r4

    /* Preserve r0-r3, ip, lr and APSR around post-init hook */
    push {r0, r1, r2, r3, ip, lr}
    mrs r4, apsr
    bl psv1_post_init
    msr apsr_nzcvq, r4
    pop {r0, r1, r2, r3, ip, lr}

    pop {r4, pc}

.balign 4
stock_init_addr:
    .word 0xE0100287

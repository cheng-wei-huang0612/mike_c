// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cesare Huang
// EvolveMul Cortex-A76 kernels. Source archive hashes are listed per function.
// p = 633 * 2^308 - 1, R = 2^320. Coefficients use 5 little-endian 64-bit limbs.
// Inputs and outputs are canonical Montgomery residues in [0, p).
// Fp2 stores the real part followed by the imaginary part with i^2 = -1.
// x0 = out, x1 = a, x2 = b (multiplication only). Buffers are 8-byte aligned
// and may have identical starting addresses or be disjoint.

#include <mike_namespace.h>

#if defined(__APPLE__)
#define CDECL_(x) _##x
#define CDECL(x) CDECL_(x)
#else
#define CDECL(x) x
#endif

#if defined(__linux__) && defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif

.text

// gf/633t2p308m1/fp/montmul/ucano_ucano/single/opt/__6.opt.93170a7e61e6b0a1.s
// SHA-256 93170a7e61e6b0a135c6804ecf93fe7f7e0cfe2c1d8d6bea629ae2627074c05e
// Stack frame: 112 bytes.
.p2align 4
.global CDECL(fp_mul)
#if defined(__ELF__)
.type CDECL(fp_mul), %function
#endif
CDECL(fp_mul):
    sub sp, sp, #112
    stp d8, d9, [sp, #0]
    stp d10, d11, [sp, #16]
    stp d12, d13, [sp, #32]
    stp d14, d15, [sp, #48]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    mvni v7.4S, #224, lsl #24
    ldr d12, [x1, #0]
    ldr d23, [x1, #7]
    mvni v10.4S, #224, lsl #24
    ldr d14, [x1, #14]
    ldr d29, [x2, #7]
    movi v18.16B, #0
    movz x8, #2532, lsl #16
    ldr d4, [x1, #21]
    ldr d3, [x1, #29]
    dup v19.2S, w8
    movz x8, #633
    ldr d6, [x1, #32]
    ldr d0, [x2, #0]
    movz x4, #55408, lsl #48
    ushr v23.2D, v23.2D, #2
    ldr d22, [x2, #14]
    ldr d21, [x2, #21]
    ushr v29.2D, v29.2D, #2
    ldr d2, [x2, #29]
    ldr d24, [x2, #32]
    zip1 v12.2D, v12.2D, v23.2D
    ushr v23.2D, v14.2D, #4
    ushr v14.2D, v4.2D, #6
    zip1 v29.2D, v0.2D, v29.2D
    ushr v4.2D, v12.2D, #29
    zip1 v23.2D, v23.2D, v14.2D
    ushr v14.2D, v29.2D, #29
    trn1 v12.4S, v12.4S, v4.4S
    ushr v4.2D, v6.2D, #34
    ushr v6.2D, v23.2D, #29
    trn1 v14.4S, v29.4S, v14.4S
    and v12.16B, v12.16B, v7.16B
    zip1 v29.2D, v3.2D, v4.2D
    trn1 v23.4S, v23.4S, v6.4S
    and v14.16B, v14.16B, v10.16B
    ushr v4.2D, v29.2D, #29
    ext v3.16B, v18.16B, v12.16B, #12
    and v23.16B, v23.16B, v7.16B
    umull v6.2D, v12.2S, v14.S[0]
    trn1 v29.4S, v29.4S, v4.4S
    umull2 v4.2D, v12.4S, v14.S[0]
    ushr v0.2D, v22.2D, #4
    umull v22.2D, v23.2S, v14.S[0]
    and v7.16B, v29.16B, v7.16B
    umlal v6.2D, v3.2S, v14.S[1]
    ushr v29.2D, v21.2D, #6
    umull2 v21.2D, v23.4S, v14.S[0]
    ushr v24.2D, v24.2D, #34
    umull v16.2D, v7.2S, v14.S[0]
    ext v30.16B, v12.16B, v23.16B, #4
    umull2 v15.2D, v7.4S, v14.S[0]
    zip1 v29.2D, v0.2D, v29.2D
    umull2 v0.2D, v7.4S, v14.S[2]
    zip1 v2.2D, v2.2D, v24.2D
    umlal v4.2D, v30.2S, v14.S[1]
    ushr v24.2D, v29.2D, #29
    umlal v4.2D, v12.2S, v14.S[2]
    ushr v17.2D, v2.2D, #29
    umlal v4.2D, v3.2S, v14.S[3]
    trn1 v29.4S, v29.4S, v24.4S
    umlal2 v22.2D, v30.4S, v14.S[1]
    ext v24.16B, v23.16B, v7.16B, #4
    umlal2 v22.2D, v12.4S, v14.S[2]
    and v29.16B, v29.16B, v10.16B
    umlal v22.2D, v30.2S, v14.S[3]
    trn1 v2.4S, v2.4S, v17.4S
    umlal v21.2D, v24.2S, v14.S[1]
    ext v18.16B, v7.16B, v18.16B, #4
    umlal v22.2D, v12.2S, v29.S[0]
    and v10.16B, v2.16B, v10.16B
    umlal v22.2D, v3.2S, v29.S[1]
    umov x17, v6.d[0]
    umlal v21.2D, v23.2S, v14.S[2]
    umov x6, v6.d[1]
    umlal2 v21.2D, v30.4S, v14.S[3]
    and x11, x17, #0x1fffffff
    umov x16, v4.d[0]
    umlal2 v21.2D, v12.4S, v29.S[0]
    add x17, x6, x17, lsr   #29
    umov x6, v4.d[1]
    umlal v21.2D, v30.2S, v29.S[1]
    umlal v21.2D, v12.2S, v29.S[2]
    umov x5, v22.d[0]
    bfi x11, x17, #32, #29
    lsr x17, x17, #29
    umlal v21.2D, v3.2S, v29.S[3]
    umov x15, v22.d[1]
    str x11, [sp, #64]
    add x17, x16, x17
    umlal2 v16.2D, v24.4S, v14.S[1]
    add x6, x6, x17, lsr   #29
    and x17, x17, #0x1fffffff
    umlal2 v16.2D, v23.4S, v14.S[2]
    umlal v16.2D, v24.2S, v14.S[3]
    bfi x17, x6, #32, #29
    lsr x6, x6, #29
    umov x11, v21.d[0]
    umlal v16.2D, v23.2S, v29.S[0]
    str x17, [sp, #72]
    add x17, x5, x6
    umov x6, v21.d[1]
    umlal2 v16.2D, v30.4S, v29.S[1]
    add x16, x15, x17, lsr   #29
    and x17, x17, #0x1fffffff
    umlal2 v16.2D, v12.4S, v29.S[2]
    ldr d4, [sp, #64]
    umlal v16.2D, v30.2S, v29.S[3]
    bfi x17, x16, #32, #29
    lsr x16, x16, #29
    umlal v16.2D, v12.2S, v10.S[0]
    str x17, [sp, #80]
    add x17, x11, x16
    umlal v16.2D, v3.2S, v10.S[1]
    ldr d3, [sp, #72]
    add x6, x6, x17, lsr   #29
    and x17, x17, #0x1fffffff
    umlal v15.2D, v18.2S, v14.S[1]
    umlal v15.2D, v7.2S, v14.S[2]
    bfi x17, x6, #32, #29
    lsr x6, x6, #29
    umlal2 v15.2D, v24.4S, v14.S[3]
    str x17, [sp, #88]
    umlal2 v15.2D, v23.4S, v29.S[0]
    umov x17, v16.d[0]
    ldr d6, [sp, #80]
    umlal v15.2D, v24.2S, v29.S[1]
    umov x11, v16.d[1]
    umlal v15.2D, v23.2S, v29.S[2]
    add x17, x17, x6
    umlal2 v15.2D, v30.4S, v29.S[3]
    add x6, x11, x17, lsr   #29
    and x17, x17, #0x1fffffff
    umlal2 v15.2D, v12.4S, v10.S[0]
    ldr d22, [sp, #88]
    umlal v15.2D, v30.2S, v10.S[1]
    bfi x17, x6, #32, #29
    lsr x6, x6, #29
    umlal v15.2D, v12.2S, v10.S[2]
    str x17, [sp, #96]
    umlal v15.2D, v4.2S, v19.2S
    umlal v0.2D, v18.2S, v14.S[3]
    umlal v0.2D, v7.2S, v29.S[0]
    umlal2 v0.2D, v24.4S, v29.S[1]
    ldr d14, [sp, #96]
    umov x17, v15.d[0]
    umlal2 v0.2D, v23.4S, v29.S[2]
    umov x11, v15.d[1]
    umlal v0.2D, v24.2S, v29.S[3]
    add x17, x17, x6
    umlal v0.2D, v23.2S, v10.S[0]
    add x6, x11, #0x1
    umlal2 v0.2D, v30.4S, v10.S[1]
    add x11, x17, x6, lsl   #29
    umlal2 v0.2D, v12.4S, v10.S[2]
    add x17, x6, x17, lsr   #29
    umull2 v12.2D, v7.4S, v29.S[0]
    lsl x6, x11, #34
    lsr x11, x11, #30
    umlal v0.2D, v3.2S, v19.2S
    lsr x17, x17, #29
    umull2 v4.2D, v7.4S, v29.S[2]
    eor x6, x6, #0x8000000000000000
    umlal v12.2D, v18.2S, v29.S[1]
    asr x6, x6, #34
    umlal v12.2D, v7.2S, v29.S[2]
    mul x8, x6, x8
    umlal2 v12.2D, v24.4S, v29.S[3]
    umov x6, v0.d[0]
    umlal2 v12.2D, v23.4S, v10.S[0]
    umov x16, v0.d[1]
    umlal v12.2D, v24.2S, v10.S[1]
    add x17, x6, x17
    umlal v12.2D, v23.2S, v10.S[2]
    add x6, x17, x16, lsl   #29
    add x17, x16, x17, lsr   #29
    umlal v12.2D, v6.2S, v19.2S
    bfi x11, x6, #28, #36
    lsr x6, x6, #36
    umlal v4.2D, v18.2S, v29.S[3]
    lsr x17, x17, #29
    umlal v4.2D, v7.2S, v10.S[0]
    umlal2 v4.2D, v24.4S, v10.S[1]
    umov x16, v12.d[0]
    umlal2 v4.2D, v23.4S, v10.S[2]
    umov x5, v12.d[1]
    umull2 v12.2D, v7.4S, v10.S[0]
    add x17, x16, x17
    umlal v4.2D, v22.2S, v19.2S
    add x16, x17, x5, lsl   #29
    umull2 v23.2D, v7.4S, v10.S[2]
    add x17, x5, x17, lsr   #29
    umlal v12.2D, v18.2S, v10.S[1]
    bfi x6, x16, #22, #42
    lsr x16, x16, #42
    umlal v12.2D, v7.2S, v10.S[2]
    lsr x17, x17, #29
    umov x5, v4.d[0]
    umlal v12.2D, v14.2S, v19.2S
    umov x15, v4.d[1]
    add x17, x5, x17
    umov x5, v23.d[0]
    add x7, x15, x17, lsr   #29
    add x17, x17, x15, lsl   #29
    umov x15, v12.d[0]
    lsr x7, x7, #29
    umov x9, v12.d[1]
    bfi x16, x17, #16, #48
    lsr x17, x17, #48
    add x15, x15, x7
    add x7, x9, x15, lsr   #29
    add x15, x15, x9, lsl   #29
    lsr x7, x7, #29
    bfi x17, x15, #10, #54
    lsr x15, x15, #54
    add x5, x5, x7
    bfi x15, x5, #4, #60
    add x8, x15, x8, lsl   #22
    and x4, x4, x8, asr   #63
    lsr x3, x8, #63
    subs x11, x11, x3
    sbcs x6, x6, xzr
    stp x11, x6, [x0, #0]
    sbcs x6, x16, xzr
    sbcs x17, x17, xzr
    stp x6, x17, [x0, #16]
    sbc x8, x8, x4
    str x8, [x0, #32]
    ldp d8, d9, [sp, #0]
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    add sp, sp, #112
    ret
#if defined(__ELF__)
.size CDECL(fp_mul), .-CDECL(fp_mul)
#endif

// gf/633t2p308m1/fp/montsqr/ucano_ucano/single/opt/__9.opt.cf114a121b69c526.s
// SHA-256 cf114a121b69c52616f5788c500198a5eeaae6caa183f76eacf008ec1a8850c4
// Stack frame: 112 bytes.
.p2align 4
.global CDECL(fp_sqr)
#if defined(__ELF__)
.type CDECL(fp_sqr), %function
#endif
CDECL(fp_sqr):
    sub sp, sp, #112
    stp d8, d9, [sp, #0]
    stp d10, d11, [sp, #16]
    stp d12, d13, [sp, #32]
    stp d14, d15, [sp, #48]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    ldr d2, [x1, #7]
    mvni v0.4S, #224, lsl #24
    ldr d4, [x1, #32]
    ldr d3, [x1, #21]
    ldr d1, [x1, #0]
    ushr v2.2D, v2.2D, #2
    ushr v3.2D, v3.2D, #6
    zip1 v1.2D, v1.2D, v2.2D
    ushr v4.2D, v4.2D, #34
    ushr v2.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v2.4S
    ldr d2, [x1, #14]
    ushr v2.2D, v2.2D, #4
    zip1 v2.2D, v2.2D, v3.2D
    ushr v3.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v3.4S
    ldr d3, [x1, #29]
    and v2.16B, v2.16B, v0.16B
    zip1 v3.2D, v3.2D, v4.2D
    ushr v4.2D, v3.2D, #29
    and v1.16B, v1.16B, v0.16B
    trn1 v3.4S, v3.4S, v4.4S
    shl v4.4S, v2.4S, #1
    and v0.16B, v3.16B, v0.16B
    shl v3.4S, v1.4S, #1
    shl v5.4S, v0.4S, #1
    movi v6.16B, #0
    ext v7.16B, v1.16B, v2.16B, #4
    ext v8.16B, v2.16B, v0.16B, #4
    ext v6.16B, v0.16B, v6.16B, #4
    mov x5, #0x100000000
    dup v9.2D, x5
    movz x5, #2532, lsl #16
    dup v10.2S, w5
    ushl v11.4S, v1.4S, v9.4S
    ushl v12.4S, v7.4S, v9.4S
    umull v13.2D, v11.2S, v1.S[0]
    umull2 v14.2D, v1.4S, v3.S[0]
    umov x5, v13.d[0]
    umov x6, v13.d[1]
    umlal v14.2D, v12.2S, v1.S[1]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    umull v13.2D, v2.2S, v3.S[0]
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #64]
    umov x5, v14.d[0]
    umlal2 v13.2D, v7.4S, v3.S[1]
    umlal2 v13.2D, v11.4S, v1.S[2]
    add x5, x5, x6
    umov x6, v14.d[1]
    umull2 v14.2D, v2.4S, v3.S[0]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    umlal v14.2D, v8.2S, v3.S[1]
    bfi x5, x6, #32, #29
    umlal v14.2D, v2.2S, v3.S[2]
    lsr x6, x6, #29
    str x5, [sp, #72]
    umlal2 v14.2D, v12.4S, v1.S[3]
    umov x5, v13.d[0]
    add x5, x5, x6
    umov x6, v13.d[1]
    add x6, x6, x5, lsr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #80]
    umov x5, v14.d[0]
    add x5, x5, x6
    umov x6, v14.d[1]
    add x6, x6, x5, lsr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    umull v7.2D, v0.2S, v3.S[0]
    ushl v1.4S, v2.4S, v9.4S
    str x5, [sp, #88]
    umull2 v11.2D, v0.4S, v3.S[0]
    umull2 v12.2D, v0.4S, v3.S[2]
    umlal2 v7.2D, v8.4S, v3.S[1]
    umlal2 v7.2D, v2.4S, v3.S[2]
    umlal v7.2D, v8.2S, v3.S[3]
    umlal v7.2D, v1.2S, v2.S[0]
    umlal v11.2D, v6.2S, v3.S[1]
    umlal v12.2D, v6.2S, v3.S[3]
    umlal v11.2D, v0.2S, v3.S[2]
    umov x5, v7.d[0]
    umlal v12.2D, v0.2S, v4.S[0]
    umlal2 v11.2D, v8.4S, v3.S[3]
    add x5, x5, x6
    umov x6, v7.d[1]
    ushl v7.4S, v8.4S, v9.4S
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #96]
    umlal2 v12.2D, v8.4S, v4.S[1]
    umlal2 v11.2D, v2.4S, v4.S[0]
    umlal2 v12.2D, v1.4S, v2.S[2]
    umlal v11.2D, v7.2S, v2.S[1]
    ldr d1, [sp, #64]
    umlal v11.2D, v1.2S, v10.2S
    umov x5, v11.d[0]
    add x5, x5, x6
    umov x6, v11.d[1]
    add x7, x5, x6, lsl     #29
    add x5, x6, x5, lsr     #29
    lsr x5, x5, #29
    lsl x6, x7, #34
    umull2 v3.2D, v0.4S, v4.S[0]
    lsr x7, x7, #30
    ldr d1, [sp, #72]
    umull2 v8.2D, v0.4S, v4.S[2]
    umlal v3.2D, v6.2S, v4.S[1]
    umlal v12.2D, v1.2S, v10.2S
    ushl v1.4S, v0.4S, v9.4S
    umlal v3.2D, v0.2S, v4.S[2]
    umlal2 v3.2D, v7.4S, v2.S[3]
    ldr d2, [sp, #80]
    umlal v8.2D, v6.2S, v4.S[3]
    umov x8, v12.d[0]
    umlal v8.2D, v1.2S, v0.S[0]
    add x5, x8, x5
    umov x8, v12.d[1]
    umlal v3.2D, v2.2S, v10.2S
    add x9, x5, x8, lsl       #29
    add x5, x8, x5, lsr       #29
    lsr x8, x9, #36
    bfi x7, x9, #28, #36
    umov x9, v3.d[0]
    lsr x5, x5, #29
    add x5, x9, x5
    umov x9, v3.d[1]
    add x10, x5, x9, lsl     #29
    add x5, x9, x5, lsr     #29
    lsr x5, x5, #29
    bfi x8, x10, #22, #42
    lsr x9, x10, #42
    ldr d2, [sp, #88]
    umlal v8.2D, v2.2S, v10.2S
    umov x10, v8.d[0]
    add x5, x10, x5
    umov x10, v8.d[1]
    add x11, x5, x10, lsl     #29
    add x5, x10, x5, lsr     #29
    lsr x5, x5, #29
    movz x4, #65535
    lsr x10, x11, #48
    ushl v2.4S, v6.4S, v9.4S
    umull2 v3.2D, v0.4S, v5.S[0]
    bfi x9, x11, #16, #48
    umull2 v1.2D, v1.4S, v0.S[2]
    movk x4, #65535, lsl #16
    movk x4, #65535, lsl #32
    umlal v3.2D, v2.2S, v0.S[1]
    ldr d0, [sp, #96]
    umlal v3.2D, v0.2S, v10.2S
    umov x11, v3.d[0]
    add x5, x11, x5
    umov x11, v3.d[1]
    add x12, x5, x11, lsl       #29
    add x5, x11, x5, lsr       #29
    bfi x10, x12, #10, #54
    lsr x11, x12, #54
    umov x12, v1.d[0]
    lsr x5, x5, #29
    add x5, x12, x5
    movz x12, #40512, lsl #16
    bfi x11, x5, #4, #60
    asr x5, x6, #34
    madd x5, x5, x12, x11
    movk x4, #10127, lsl #48
    and x4, x4, x5, asr     #63
    asr x3, x5, #63
    adds x6, x6, x6
    adcs x6, x7, x3
    adcs x7, x8, x3
    stp x6, x7, [x0, #0]
    adcs x6, x9, x3
    adcs x7, x10, x3
    stp x6, x7, [x0, #16]
    adc x5, x5, x4
    str x5, [x0, #32]
    ldp d8, d9, [sp, #0]
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    add sp, sp, #112
    ret
#if defined(__ELF__)
.size CDECL(fp_sqr), .-CDECL(fp_sqr)
#endif

// gf/633t2p308m1/fp2/montmul/ucano_ucano/single/opt/__10.opt.b3b26d9ec7cd0dbd.s
// SHA-256 b3b26d9ec7cd0dbdec4bdb11c10de47623d9841cbf54ab9c7c7a4e4ea8a18d91
// Stack frame: 512 bytes.
.p2align 4
.global CDECL(fp2_mul)
#if defined(__ELF__)
.type CDECL(fp2_mul), %function
#endif
CDECL(fp2_mul):
    sub sp, sp, #512

// Save the left imaginary coefficient and both signed left combinations.
    mvni v0.4S, #224, lsl #24
    ldr d1, [x1, #0]
    ldr d2, [x1, #7]
    ushr v2.2D, v2.2D, #2
    zip1 v1.2D, v1.2D, v2.2D
    ushr v2.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v2.4S
    and v1.16B, v1.16B, v0.16B
    ldr d2, [x1, #14]
    ldr d3, [x1, #21]
    ushr v2.2D, v2.2D, #4
    ushr v3.2D, v3.2D, #6
    zip1 v2.2D, v2.2D, v3.2D
    ldr d4, [x1, #32]
    ushr v3.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v3.4S
    ldr d3, [x1, #29]
    ushr v4.2D, v4.2D, #34
    and v2.16B, v2.16B, v0.16B
    zip1 v3.2D, v3.2D, v4.2D
    ushr v4.2D, v3.2D, #29
    trn1 v3.4S, v3.4S, v4.4S
    and v0.16B, v3.16B, v0.16B
    mvni v3.4S, #224, lsl #24
    ldr d4, [x1, #40]
    ldr d5, [x1, #47]
    ldr d6, [x1, #61]
    ushr v5.2D, v5.2D, #2
    zip1 v4.2D, v4.2D, v5.2D
    ushr v5.2D, v4.2D, #29
    trn1 v4.4S, v4.4S, v5.4S
    ldr d5, [x1, #54]
    and v4.16B, v4.16B, v3.16B
    ushr v5.2D, v5.2D, #4
    ushr v6.2D, v6.2D, #6
    zip1 v5.2D, v5.2D, v6.2D
    ushr v6.2D, v5.2D, #29
    trn1 v5.4S, v5.4S, v6.4S
    ldr d6, [x1, #69]
    ldr d7, [x1, #72]
    and v5.16B, v5.16B, v3.16B
    ushr v7.2D, v7.2D, #34
    zip1 v6.2D, v6.2D, v7.2D
    ushr v7.2D, v6.2D, #29
    trn1 v6.4S, v6.4S, v7.4S
    and v3.16B, v6.16B, v3.16B
    str q4, [sp, #272]
    sub v6.4S, v1.4S, v4.4S
    str q6, [sp, #176]
    add v1.4S, v1.4S, v4.4S
    str q5, [sp, #288]
    str q3, [sp, #304]
    str q1, [sp, #224]
    sub v1.4S, v2.4S, v5.4S
    str q1, [sp, #192]
    add v1.4S, v2.4S, v5.4S
    str q1, [sp, #240]
    sub v1.4S, v0.4S, v3.4S
    str q1, [sp, #208]
    add v0.4S, v0.4S, v3.4S
    str q0, [sp, #256]

// Prepare live operands and compute uncarried coefficients of a1 times b0 minus b1.
    ldr d6, [x2, #21]
    ldr d2, [x2, #7]
    mvni v0.4S, #224, lsl #24
    ldr d27, [x2, #14]
    ldr d1, [x2, #0]
    ldr d3, [x2, #29]
    ldr d4, [x2, #32]
    ushr v2.2D, v2.2D, #2
    ushr v27.2D, v27.2D, #4
    ushr v21.2D, v6.2D, #6
    zip1 v1.2D, v1.2D, v2.2D
    ushr v4.2D, v4.2D, #34
    ushr v2.2D, v1.2D, #29
    zip1 v5.2D, v27.2D, v21.2D
    trn1 v1.4S, v1.4S, v2.4S
    ushr v27.2D, v5.2D, #29
    and v1.16B, v1.16B, v0.16B
    trn1 v2.4S, v5.4S, v27.4S
    and v2.16B, v2.16B, v0.16B
    zip1 v3.2D, v3.2D, v4.2D
    ushr v4.2D, v3.2D, #29
    trn1 v3.4S, v3.4S, v4.4S
    and v0.16B, v3.16B, v0.16B
    mvni v3.4S, #224, lsl #24
    ldr d4, [x2, #40]
    ldr d7, [x2, #72]
    str q1, [sp, #320]
    ldr d5, [x2, #47]
    ldr d27, [x2, #69]
    ldr d6, [x2, #61]
    ldr d19, [x2, #54]
    ushr v5.2D, v5.2D, #2
    ushr v6.2D, v6.2D, #6
    zip1 v4.2D, v4.2D, v5.2D
    ushr v19.2D, v19.2D, #4
    ushr v7.2D, v7.2D, #34
    zip1 v19.2D, v19.2D, v6.2D
    ushr v5.2D, v4.2D, #29
    ushr v6.2D, v19.2D, #29
    trn1 v4.4S, v4.4S, v5.4S
    trn1 v5.4S, v19.4S, v6.4S
    zip1 v6.2D, v27.2D, v7.2D
    and v4.16B, v4.16B, v3.16B
    and v5.16B, v5.16B, v3.16B
    ushr v7.2D, v6.2D, #29
    trn1 v6.4S, v6.4S, v7.4S
    and v3.16B, v6.16B, v3.16B
    str q4, [sp, #368]
    sub v1.4S, v1.4S, v4.4S
    str q2, [sp, #336]
    str q5, [sp, #384]
    str q0, [sp, #352]
    ldr q4, [sp, #272]
    sub v2.4S, v2.4S, v5.4S
    ldr q5, [sp, #288]
    movi v17.16B, #0
    ldr q6, [sp, #304]
    str q3, [sp, #400]
    sub v0.4S, v0.4S, v3.4S
    ext v7.16B, v17.16B, v4.16B, #12
    smull v27.2D, v4.2S, v1.S[0]
    ext v16.16B, v4.16B, v5.16B, #4
    ext v3.16B, v6.16B, v17.16B, #4
    ext v17.16B, v5.16B, v6.16B, #4
    smull2 v18.2D, v4.4S, v1.S[0]
    smlal v27.2D, v7.2S, v1.S[1]
    smlal v18.2D, v16.2S, v1.S[1]
    smlal v18.2D, v4.2S, v1.S[2]
    str q27, [sp, #0]
    smlal v18.2D, v7.2S, v1.S[3]
    str q18, [sp, #16]
    smull v18.2D, v5.2S, v1.S[0]
    smlal2 v18.2D, v16.4S, v1.S[1]
    smlal2 v18.2D, v4.4S, v1.S[2]
    smlal v18.2D, v16.2S, v1.S[3]
    smlal v18.2D, v4.2S, v2.S[0]
    smlal v18.2D, v7.2S, v2.S[1]
    smull2 v27.2D, v5.4S, v1.S[0]
    str q18, [sp, #32]
    smull v18.2D, v6.2S, v1.S[0]
    smlal v27.2D, v17.2S, v1.S[1]
    smlal v27.2D, v5.2S, v1.S[2]
    smlal2 v27.2D, v16.4S, v1.S[3]
    smlal2 v27.2D, v4.4S, v2.S[0]
    smlal v27.2D, v16.2S, v2.S[1]
    smlal v27.2D, v4.2S, v2.S[2]
    smlal v27.2D, v7.2S, v2.S[3]
    smlal2 v18.2D, v17.4S, v1.S[1]
    smlal2 v18.2D, v5.4S, v1.S[2]
    smlal v18.2D, v17.2S, v1.S[3]
    str q27, [sp, #48]
    smlal v18.2D, v5.2S, v2.S[0]
    smlal2 v18.2D, v16.4S, v2.S[1]
    smlal2 v18.2D, v4.4S, v2.S[2]
    smlal v18.2D, v16.2S, v2.S[3]
    smlal v18.2D, v4.2S, v0.S[0]
    smlal v18.2D, v7.2S, v0.S[1]
    smull2 v7.2D, v6.4S, v1.S[0]
    str q18, [sp, #64]
    smlal v7.2D, v3.2S, v1.S[1]
    smlal v7.2D, v6.2S, v1.S[2]
    smlal2 v7.2D, v17.4S, v1.S[3]
    smlal2 v7.2D, v5.4S, v2.S[0]
    smlal v7.2D, v17.2S, v2.S[1]
    smlal v7.2D, v5.2S, v2.S[2]
    smlal2 v7.2D, v16.4S, v2.S[3]
    smlal2 v7.2D, v4.4S, v0.S[0]
    smlal v7.2D, v16.2S, v0.S[1]
    smlal v7.2D, v4.2S, v0.S[2]
    str q7, [sp, #80]
    smull2 v7.2D, v6.4S, v1.S[2]
    smlal v7.2D, v3.2S, v1.S[3]
    smull2 v1.2D, v6.4S, v2.S[0]
    smlal v7.2D, v6.2S, v2.S[0]
    smlal2 v7.2D, v17.4S, v2.S[1]
    smlal2 v7.2D, v5.4S, v2.S[2]
    smlal v1.2D, v3.2S, v2.S[1]
    smlal v1.2D, v6.2S, v2.S[2]
    smlal2 v1.2D, v17.4S, v2.S[3]
    smlal2 v1.2D, v5.4S, v0.S[0]
    smlal v1.2D, v17.2S, v0.S[1]
    smlal v1.2D, v5.2S, v0.S[2]
    smlal v7.2D, v17.2S, v2.S[3]
    smlal v7.2D, v5.2S, v0.S[0]
    smlal2 v7.2D, v16.4S, v0.S[1]
    str q1, [sp, #112]
    smull2 v1.2D, v6.4S, v2.S[2]
    smlal2 v7.2D, v4.4S, v0.S[2]
    smull2 v19.2D, v6.4S, v0.S[0]
    smull2 v27.2D, v6.4S, v0.S[2]
    smlal v1.2D, v3.2S, v2.S[3]
    smlal v1.2D, v6.2S, v0.S[0]
    str q7, [sp, #96]
    smlal2 v1.2D, v17.4S, v0.S[1]
    smlal2 v1.2D, v5.4S, v0.S[2]
    str q27, [sp, #160]
    smlal v19.2D, v3.2S, v0.S[1]
    smlal v19.2D, v6.2S, v0.S[2]
    str q1, [sp, #128]
    str q19, [sp, #144]

// Carry and reduce the signed real product within one region.
    ldr q5, [sp, #336]
    ldr q1, [sp, #176]
    movz x5, #2532, lsl #16
    movi v0.16B, #0
    ldr q4, [sp, #320]
    dup v18.2S, w5
    mov x6, #0
    ldr q19, [sp, #0]
    ldr q3, [sp, #208]
    ldr q2, [sp, #192]
    ldr q6, [sp, #352]
    ext v7.16B, v0.16B, v1.16B, #12
    smlal v19.2D, v1.2S, v4.S[0]
    ext v16.16B, v1.16B, v2.16B, #4
    smlal v19.2D, v7.2S, v4.S[1]
    ext v17.16B, v2.16B, v3.16B, #4
    ext v0.16B, v3.16B, v0.16B, #4
    umov x7, v19.d[0]
    add x6, x7, x6
    umov x7, v19.d[1]
    ldr q19, [sp, #16]
    add x7, x7, x6, asr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    smlal2 v19.2D, v1.4S, v4.S[0]
    asr x7, x7, #29
    str x6, [sp, #464]
    smlal v19.2D, v16.2S, v4.S[1]
    smlal v19.2D, v1.2S, v4.S[2]
    smlal v19.2D, v7.2S, v4.S[3]
    umov x6, v19.d[0]
    add x6, x6, x7
    umov x7, v19.d[1]
    add x7, x7, x6, asr     #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    asr x7, x7, #29
    str x6, [sp, #472]
    ldr q19, [sp, #32]
    smlal v19.2D, v2.2S, v4.S[0]
    smlal2 v19.2D, v16.4S, v4.S[1]
    smlal2 v19.2D, v1.4S, v4.S[2]
    smlal v19.2D, v16.2S, v4.S[3]
    smlal v19.2D, v1.2S, v5.S[0]
    smlal v19.2D, v7.2S, v5.S[1]
    umov x6, v19.d[0]
    add x6, x6, x7
    umov x7, v19.d[1]
    ldr q19, [sp, #48]
    add x7, x7, x6, asr       #29
    and x6, x6, #0x1fffffff
    smlal2 v19.2D, v2.4S, v4.S[0]
    bfi x6, x7, #32, #29
    str x6, [sp, #480]
    smlal v19.2D, v17.2S, v4.S[1]
    asr x7, x7, #29
    smlal v19.2D, v2.2S, v4.S[2]
    smlal2 v19.2D, v16.4S, v4.S[3]
    smlal2 v19.2D, v1.4S, v5.S[0]
    smlal v19.2D, v16.2S, v5.S[1]
    smlal v19.2D, v1.2S, v5.S[2]
    smlal v19.2D, v7.2S, v5.S[3]
    umov x6, v19.d[0]
    add x6, x6, x7
    umov x7, v19.d[1]
    add x7, x7, x6, asr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    asr x7, x7, #29
    str x6, [sp, #488]
    ldr q19, [sp, #64]
    smlal v19.2D, v3.2S, v4.S[0]
    smlal2 v19.2D, v17.4S, v4.S[1]
    smlal2 v19.2D, v2.4S, v4.S[2]
    smlal v19.2D, v17.2S, v4.S[3]
    smlal v19.2D, v2.2S, v5.S[0]
    smlal2 v19.2D, v16.4S, v5.S[1]
    smlal2 v19.2D, v1.4S, v5.S[2]
    smlal v19.2D, v16.2S, v5.S[3]
    smlal v19.2D, v1.2S, v6.S[0]
    smlal v19.2D, v7.2S, v6.S[1]
    umov x6, v19.d[0]
    add x6, x6, x7
    umov x7, v19.d[1]
    ldr d19, [sp, #464]
    ldr q7, [sp, #80]
    add x7, x7, x6, asr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    asr x7, x7, #29
    smlal2 v7.2D, v3.4S, v4.S[0]
    str x6, [sp, #496]
    smlal v7.2D, v0.2S, v4.S[1]
    smlal v7.2D, v3.2S, v4.S[2]
    smlal2 v7.2D, v17.4S, v4.S[3]
    smlal2 v7.2D, v2.4S, v5.S[0]
    smlal v7.2D, v17.2S, v5.S[1]
    smlal v7.2D, v2.2S, v5.S[2]
    smlal2 v7.2D, v16.4S, v5.S[3]
    smlal2 v7.2D, v1.4S, v6.S[0]
    smlal v7.2D, v16.2S, v6.S[1]
    smlal v7.2D, v1.2S, v6.S[2]
    umlal v7.2D, v19.2S, v18.2S
    umov x6, v7.d[0]
    add x6, x6, x7
    umov x7, v7.d[1]
    add x7, x7, #0x1
    add x7, x7, x6, asr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #29, #29
    asr x7, x7, #29
    lsl x8, x6, #34
    lsr x6, x6, #30
    ldr q7, [sp, #96]
    smlal2 v7.2D, v3.4S, v4.S[2]
    smlal v7.2D, v0.2S, v4.S[3]
    smlal v7.2D, v3.2S, v5.S[0]
    smlal2 v7.2D, v17.4S, v5.S[1]
    smlal2 v7.2D, v2.4S, v5.S[2]
    smlal v7.2D, v17.2S, v5.S[3]
    smlal v7.2D, v2.2S, v6.S[0]
    smlal2 v7.2D, v16.4S, v6.S[1]
    smlal2 v7.2D, v1.4S, v6.S[2]
    ldr d1, [sp, #472]
    umlal v7.2D, v1.2S, v18.2S
    ldr d4, [sp, #480]
    ldr q1, [sp, #112]
    umov x9, v7.d[0]
    smlal2 v1.2D, v3.4S, v5.S[0]
    smlal v1.2D, v0.2S, v5.S[1]
    add x7, x9, x7
    umov x9, v7.d[1]
    smlal v1.2D, v3.2S, v5.S[2]
    smlal2 v1.2D, v17.4S, v5.S[3]
    add x9, x9, x7, asr       #29
    and x7, x7, #0x1fffffff
    smlal2 v1.2D, v2.4S, v6.S[0]
    smlal v1.2D, v17.2S, v6.S[1]
    bfi x7, x9, #29, #29
    asr x9, x9, #29
    smlal v1.2D, v2.2S, v6.S[2]
    bfi x6, x7, #28, #36
    lsr x7, x7, #36
    umlal v1.2D, v4.2S, v18.2S
    umov x10, v1.d[0]
    add x9, x10, x9
    umov x10, v1.d[1]
    add x10, x10, x9, asr       #29
    and x9, x9, #0x1fffffff
    bfi x9, x10, #29, #29
    asr x10, x10, #29
    bfi x7, x9, #22, #42
    lsr x9, x9, #42
    ldr q1, [sp, #128]
    smlal2 v1.2D, v3.4S, v5.S[2]
    smlal v1.2D, v0.2S, v5.S[3]
    smlal v1.2D, v3.2S, v6.S[0]
    smlal2 v1.2D, v17.4S, v6.S[1]
    smlal2 v1.2D, v2.4S, v6.S[2]
    ldr d2, [sp, #488]
    umlal v1.2D, v2.2S, v18.2S
    umov x11, v1.d[0]
    add x10, x11, x10
    umov x11, v1.d[1]
    add x11, x11, x10, asr     #29
    and x10, x10, #0x1fffffff
    bfi x10, x11, #29, #29
    asr x11, x11, #29
    ldr q1, [sp, #144]
    eor x8, x8, #0x8000000000000000
    bfi x9, x10, #16, #48
    lsr x10, x10, #48
    asr x8, x8, #34
    mul x5, x8, x5
    smlal2 v1.2D, v3.4S, v6.S[0]
    smlal v1.2D, v0.2S, v6.S[1]
    ldr d0, [sp, #496]
    smlal v1.2D, v3.2S, v6.S[2]
    umlal v1.2D, v0.2S, v18.2S
    ldr q0, [sp, #160]
    smlal2 v0.2D, v3.4S, v6.S[2]
    umov x12, v1.d[0]
    add x11, x12, x11
    umov x12, v1.d[1]
    add x12, x12, x11, asr       #29
    and x11, x11, #0x1fffffff
    umov x13, v0.d[0]
    bfi x11, x12, #29, #29
    asr x12, x12, #29
    add x12, x13, x12
    bfi x10, x11, #10, #54
    lsr x11, x11, #54
    bfi x11, x12, #4, #60
    add x5, x11, x5, lsl     #4
    movz x4, #55408, lsl #48
    and x4, x4, x5, asr     #63
    lsr x3, x5, #63
    subs x6, x6, x3
    str x6, [x0, #0]
    sbcs x6, x7, xzr
    str x6, [x0, #8]
    sbcs x6, x9, xzr
    str x6, [x0, #16]
    sbcs x6, x10, xzr
    str x6, [x0, #24]
    sbc x5, x5, x4
    str x5, [x0, #32]

// Carry and reduce the nonnegative imaginary product within one region.
    ldr q5, [sp, #384]
    ldr q1, [sp, #224]
    movz x5, #2532, lsl #16
    movi v0.16B, #0
    ldr q4, [sp, #368]
    dup v18.2S, w5
    mov x6, #0
    ldr q19, [sp, #0]
    ldr q3, [sp, #256]
    ldr q2, [sp, #240]
    ldr q6, [sp, #400]
    ext v7.16B, v0.16B, v1.16B, #12
    smlal v19.2D, v1.2S, v4.S[0]
    ext v16.16B, v1.16B, v2.16B, #4
    smlal v19.2D, v7.2S, v4.S[1]
    ext v17.16B, v2.16B, v3.16B, #4
    ext v0.16B, v3.16B, v0.16B, #4
    umov x7, v19.d[0]
    add x6, x7, x6
    umov x7, v19.d[1]
    ldr q19, [sp, #16]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    smlal2 v19.2D, v1.4S, v4.S[0]
    lsr x7, x7, #29
    str x6, [sp, #464]
    smlal v19.2D, v16.2S, v4.S[1]
    smlal v19.2D, v1.2S, v4.S[2]
    smlal v19.2D, v7.2S, v4.S[3]
    umov x6, v19.d[0]
    add x6, x6, x7
    umov x7, v19.d[1]
    add x7, x7, x6, lsr     #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #472]
    ldr q19, [sp, #32]
    smlal v19.2D, v2.2S, v4.S[0]
    smlal2 v19.2D, v16.4S, v4.S[1]
    smlal2 v19.2D, v1.4S, v4.S[2]
    smlal v19.2D, v16.2S, v4.S[3]
    smlal v19.2D, v1.2S, v5.S[0]
    smlal v19.2D, v7.2S, v5.S[1]
    umov x6, v19.d[0]
    add x6, x6, x7
    umov x7, v19.d[1]
    ldr q19, [sp, #48]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    smlal2 v19.2D, v2.4S, v4.S[0]
    bfi x6, x7, #32, #29
    str x6, [sp, #480]
    smlal v19.2D, v17.2S, v4.S[1]
    lsr x7, x7, #29
    smlal v19.2D, v2.2S, v4.S[2]
    smlal2 v19.2D, v16.4S, v4.S[3]
    smlal2 v19.2D, v1.4S, v5.S[0]
    smlal v19.2D, v16.2S, v5.S[1]
    smlal v19.2D, v1.2S, v5.S[2]
    smlal v19.2D, v7.2S, v5.S[3]
    umov x6, v19.d[0]
    add x6, x6, x7
    umov x7, v19.d[1]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #488]
    ldr q19, [sp, #64]
    smlal v19.2D, v3.2S, v4.S[0]
    smlal2 v19.2D, v17.4S, v4.S[1]
    smlal2 v19.2D, v2.4S, v4.S[2]
    smlal v19.2D, v17.2S, v4.S[3]
    smlal v19.2D, v2.2S, v5.S[0]
    smlal2 v19.2D, v16.4S, v5.S[1]
    smlal2 v19.2D, v1.4S, v5.S[2]
    smlal v19.2D, v16.2S, v5.S[3]
    smlal v19.2D, v1.2S, v6.S[0]
    smlal v19.2D, v7.2S, v6.S[1]
    umov x6, v19.d[0]
    add x6, x6, x7
    umov x7, v19.d[1]
    ldr d19, [sp, #464]
    ldr q7, [sp, #80]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    smlal2 v7.2D, v3.4S, v4.S[0]
    str x6, [sp, #496]
    smlal v7.2D, v0.2S, v4.S[1]
    smlal v7.2D, v3.2S, v4.S[2]
    smlal2 v7.2D, v17.4S, v4.S[3]
    smlal2 v7.2D, v2.4S, v5.S[0]
    smlal v7.2D, v17.2S, v5.S[1]
    smlal v7.2D, v2.2S, v5.S[2]
    smlal2 v7.2D, v16.4S, v5.S[3]
    smlal2 v7.2D, v1.4S, v6.S[0]
    smlal v7.2D, v16.2S, v6.S[1]
    smlal v7.2D, v1.2S, v6.S[2]
    umlal v7.2D, v19.2S, v18.2S
    umov x6, v7.d[0]
    add x6, x6, x7
    umov x7, v7.d[1]
    add x7, x7, #0x1
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #29, #29
    lsr x7, x7, #29
    lsl x8, x6, #34
    lsr x6, x6, #30
    ldr q7, [sp, #96]
    smlal2 v7.2D, v3.4S, v4.S[2]
    smlal v7.2D, v0.2S, v4.S[3]
    smlal v7.2D, v3.2S, v5.S[0]
    smlal2 v7.2D, v17.4S, v5.S[1]
    smlal2 v7.2D, v2.4S, v5.S[2]
    smlal v7.2D, v17.2S, v5.S[3]
    smlal v7.2D, v2.2S, v6.S[0]
    smlal2 v7.2D, v16.4S, v6.S[1]
    smlal2 v7.2D, v1.4S, v6.S[2]
    ldr d1, [sp, #472]
    umlal v7.2D, v1.2S, v18.2S
    ldr d4, [sp, #480]
    ldr q1, [sp, #112]
    umov x9, v7.d[0]
    smlal2 v1.2D, v3.4S, v5.S[0]
    smlal v1.2D, v0.2S, v5.S[1]
    add x7, x9, x7
    umov x9, v7.d[1]
    smlal v1.2D, v3.2S, v5.S[2]
    smlal2 v1.2D, v17.4S, v5.S[3]
    add x9, x9, x7, lsr       #29
    and x7, x7, #0x1fffffff
    smlal2 v1.2D, v2.4S, v6.S[0]
    smlal v1.2D, v17.2S, v6.S[1]
    bfi x7, x9, #29, #29
    lsr x9, x9, #29
    smlal v1.2D, v2.2S, v6.S[2]
    bfi x6, x7, #28, #36
    lsr x7, x7, #36
    umlal v1.2D, v4.2S, v18.2S
    umov x10, v1.d[0]
    add x9, x10, x9
    umov x10, v1.d[1]
    add x10, x10, x9, lsr       #29
    and x9, x9, #0x1fffffff
    bfi x9, x10, #29, #29
    lsr x10, x10, #29
    bfi x7, x9, #22, #42
    lsr x9, x9, #42
    ldr q1, [sp, #128]
    smlal2 v1.2D, v3.4S, v5.S[2]
    smlal v1.2D, v0.2S, v5.S[3]
    smlal v1.2D, v3.2S, v6.S[0]
    smlal2 v1.2D, v17.4S, v6.S[1]
    smlal2 v1.2D, v2.4S, v6.S[2]
    ldr d2, [sp, #488]
    umlal v1.2D, v2.2S, v18.2S
    umov x11, v1.d[0]
    add x10, x11, x10
    umov x11, v1.d[1]
    add x11, x11, x10, lsr     #29
    and x10, x10, #0x1fffffff
    bfi x10, x11, #29, #29
    lsr x11, x11, #29
    ldr q1, [sp, #144]
    eor x8, x8, #0x8000000000000000
    bfi x9, x10, #16, #48
    lsr x10, x10, #48
    asr x8, x8, #34
    mul x5, x8, x5
    smlal2 v1.2D, v3.4S, v6.S[0]
    smlal v1.2D, v0.2S, v6.S[1]
    ldr d0, [sp, #496]
    smlal v1.2D, v3.2S, v6.S[2]
    umlal v1.2D, v0.2S, v18.2S
    ldr q0, [sp, #160]
    smlal2 v0.2D, v3.4S, v6.S[2]
    umov x12, v1.d[0]
    add x11, x12, x11
    umov x12, v1.d[1]
    add x12, x12, x11, lsr       #29
    and x11, x11, #0x1fffffff
    umov x13, v0.d[0]
    bfi x11, x12, #29, #29
    lsr x12, x12, #29
    add x12, x13, x12
    bfi x10, x11, #10, #54
    lsr x11, x11, #54
    bfi x11, x12, #4, #60
    add x5, x11, x5, lsl     #4
    movz x4, #55408, lsl #48
    and x4, x4, x5, asr     #63
    lsr x3, x5, #63
    subs x6, x6, x3
    str x6, [x0, #40]
    sbcs x6, x7, xzr
    str x6, [x0, #48]
    sbcs x6, x9, xzr
    str x6, [x0, #56]
    sbcs x6, x10, xzr
    str x6, [x0, #64]
    sbc x5, x5, x4
    str x5, [x0, #72]
    add sp, sp, #512
    ret
#if defined(__ELF__)
.size CDECL(fp2_mul), .-CDECL(fp2_mul)
#endif

// gf/633t2p308m1/fp2/montsqr/ucano_ucano/single/opt/__10.opt.6d1d49e2113c4854.s
// SHA-256 6d1d49e2113c4854aeb42adaeffb73c8a100126d31c28cf6c4f80a52c79419e5
// Stack frame: 144 bytes.
.p2align 4
.global CDECL(fp2_sqr)
#if defined(__ELF__)
.type CDECL(fp2_sqr), %function
#endif
CDECL(fp2_sqr):
    sub sp, sp, #144
    stp d8, d9, [sp, #0]
    stp d10, d11, [sp, #16]
    stp d12, d13, [sp, #32]
    stp d14, d15, [sp, #48]

// Convolve and fold both components of the square in separate SIMD lanes.
    ldr q1, [x1, #0]
    ldr q4, [x1, #40]
    mvni v0.4S, #224, lsl #24
    ldp x5, x6, [x1, #24]
    ldr q3, [x1, #16]
    ldr q6, [x1, #56]
    ext v5.16B, v4.16B, v4.16B, #7
    ext v2.16B, v1.16B, v1.16B, #7
    extr x5, x6, x5, #40
    ubfx x6, x6, #34, #29
    ushr v2.2D, v2.2D, #2
    ushr v5.2D, v5.2D, #2
    and x7, x5, #0x1fffffff
    zip1 v2.2D, v1.2D, v2.2D
    ubfx x5, x5, #29, #29
    ext v1.16B, v1.16B, v3.16B, #14
    zip1 v5.2D, v4.2D, v5.2D
    ext v4.16B, v4.16B, v6.16B, #14
    orr x5, x7, x5, lsl       #32
    ext v3.16B, v1.16B, v1.16B, #7
    ushr v1.2D, v1.2D, #4
    ext v6.16B, v4.16B, v4.16B, #7
    ushr v4.2D, v4.2D, #4
    ushr v3.2D, v3.2D, #6
    ushr v6.2D, v6.2D, #6
    zip1 v1.2D, v1.2D, v3.2D
    ushr v3.2D, v2.2D, #29
    zip1 v4.2D, v4.2D, v6.2D
    ushr v6.2D, v5.2D, #29
    trn1 v2.4S, v2.4S, v3.4S
    ushr v3.2D, v1.2D, #29
    trn1 v5.4S, v5.4S, v6.4S
    ushr v6.2D, v4.2D, #29
    trn1 v1.4S, v1.4S, v3.4S
    mvni v3.4S, #224, lsl #24
    trn1 v4.4S, v4.4S, v6.4S
    and v2.16B, v2.16B, v0.16B
    and v0.16B, v1.16B, v0.16B
    fmov d1, x5
    and v5.16B, v5.16B, v3.16B
    and v3.16B, v4.16B, v3.16B
    ins v1.d[1], x6
    ldp x5, x6, [x1, #64]
    extr x5, x6, x5, #40
    and x7, x5, #0x1fffffff
    ubfx x5, x5, #29, #29
    orr x5, x7, x5, lsl     #32
    ubfx x6, x6, #34, #29
    fmov d4, x5
    ins v4.d[1], x6
    sub v6.4S, v2.4S, v5.4S
    shl v7.4S, v2.4S, #1
    add v2.4S, v2.4S, v5.4S
    sub v8.4S, v0.4S, v3.4S
    shl v9.4S, v0.4S, #1
    add v0.4S, v0.4S, v3.4S
    sub v10.4S, v1.4S, v4.4S
    shl v11.4S, v1.4S, #1
    add v1.4S, v1.4S, v4.4S
    movz x5, #2532, lsl #16
    movz x6, #1
    dup v12.4S, w5
    movi v13.16B, #0
    ins v13.d[0], x6
    mvni v14.4S, #224, lsl #24
    zip1 v15.4S, v6.4S, v7.4S
    zip2 v6.4S, v6.4S, v7.4S
    zip1 v7.4S, v8.4S, v9.4S
    zip2 v8.4S, v8.4S, v9.4S
    zip1 v9.4S, v10.4S, v11.4S
    zip2 v10.4S, v10.4S, v11.4S
    zip1 v11.4S, v2.4S, v5.4S
    zip2 v2.4S, v2.4S, v5.4S
    zip1 v5.4S, v0.4S, v3.4S
    zip2 v0.4S, v0.4S, v3.4S
    zip1 v3.4S, v1.4S, v4.4S
    ext v20.16B, v11.16B, v11.16B, #8
    smull v19.2D, v15.2S, v11.2S
    zip2 v1.4S, v1.4S, v4.4S
    ext v16.16B, v5.16B, v5.16B, #8
    smull2 v21.2D, v15.4S, v20.4S
    ext v4.16B, v2.16B, v2.16B, #8
    ext v18.16B, v3.16B, v3.16B, #8
    ext v17.16B, v0.16B, v0.16B, #8
    smlal v21.2D, v15.2S, v20.2S
    ext v20.16B, v11.16B, v11.16B, #8
    ssra v21.2D, v19.2D, #29
    uzp1 v19.4S, v19.4S, v21.4S
    and v19.16B, v19.16B, v14.16B
    str q19, [sp, #64]
    smull v19.2D, v6.2S, v11.2S
    smlal2 v19.2D, v15.4S, v11.4S
    smlal v19.2D, v15.2S, v2.2S
    ssra v19.2D, v21.2D, #29
    smull2 v21.2D, v6.4S, v20.4S
    smlal v21.2D, v6.2S, v20.2S
    ext v20.16B, v11.16B, v11.16B, #8
    smlal2 v21.2D, v15.4S, v4.4S
    smlal v21.2D, v15.2S, v4.2S
    ssra v21.2D, v19.2D, #29
    uzp1 v19.4S, v19.4S, v21.4S
    and v19.16B, v19.16B, v14.16B
    str q19, [sp, #80]
    smull v19.2D, v7.2S, v11.2S
    smlal2 v19.2D, v6.4S, v11.4S
    smlal v19.2D, v6.2S, v2.2S
    smlal2 v19.2D, v15.4S, v2.4S
    smlal v19.2D, v15.2S, v5.2S
    ssra v19.2D, v21.2D, #29
    smull2 v21.2D, v7.4S, v20.4S
    smlal v21.2D, v7.2S, v20.2S
    smlal2 v21.2D, v6.4S, v4.4S
    smlal v21.2D, v6.2S, v4.2S
    smlal2 v21.2D, v15.4S, v16.4S
    smlal v21.2D, v15.2S, v16.2S
    ssra v21.2D, v19.2D, #29
    uzp1 v19.4S, v19.4S, v21.4S
    and v19.16B, v19.16B, v14.16B
    str q19, [sp, #96]
    smull v19.2D, v8.2S, v11.2S
    smlal2 v19.2D, v7.4S, v11.4S
    smlal v19.2D, v7.2S, v2.2S
    smlal2 v19.2D, v6.4S, v2.4S
    smlal v19.2D, v6.2S, v5.2S
    smlal2 v19.2D, v15.4S, v5.4S
    smlal v19.2D, v15.2S, v0.2S
    ssra v19.2D, v21.2D, #29
    ext v20.16B, v11.16B, v11.16B, #8
    smull2 v21.2D, v8.4S, v20.4S
    smlal v21.2D, v8.2S, v20.2S
    smlal2 v21.2D, v7.4S, v4.4S
    ext v20.16B, v11.16B, v11.16B, #8
    smlal v21.2D, v7.2S, v4.2S
    smlal2 v21.2D, v6.4S, v16.4S
    smlal v21.2D, v6.2S, v16.2S
    smlal2 v21.2D, v15.4S, v17.4S
    smlal v21.2D, v15.2S, v17.2S
    ssra v21.2D, v19.2D, #29
    uzp1 v19.4S, v19.4S, v21.4S
    and v19.16B, v19.16B, v14.16B
    str q19, [sp, #112]
    smull v19.2D, v9.2S, v11.2S
    smlal2 v19.2D, v8.4S, v11.4S
    smlal v19.2D, v8.2S, v2.2S
    smlal2 v19.2D, v7.4S, v2.4S
    smlal v19.2D, v7.2S, v5.2S
    smlal2 v19.2D, v6.4S, v5.4S
    smlal v19.2D, v6.2S, v0.2S
    smlal2 v19.2D, v15.4S, v0.4S
    smlal v19.2D, v15.2S, v3.2S
    ssra v19.2D, v21.2D, #29
    smull2 v21.2D, v9.4S, v20.4S
    smlal v21.2D, v9.2S, v20.2S
    smlal2 v21.2D, v8.4S, v4.4S
    smlal v21.2D, v8.2S, v4.2S
    smlal2 v21.2D, v7.4S, v16.4S
    smlal v21.2D, v7.2S, v16.2S
    smlal2 v21.2D, v6.4S, v17.4S
    smlal v21.2D, v6.2S, v17.2S
    smlal2 v21.2D, v15.4S, v18.4S
    smlal v21.2D, v15.2S, v18.2S
    ssra v21.2D, v19.2D, #29
    uzp1 v19.4S, v19.4S, v21.4S
    and v14.16B, v19.16B, v14.16B
    smull v19.2D, v10.2S, v11.2S
    str q14, [sp, #128]
    ldr q14, [sp, #64]
    smlal2 v19.2D, v9.4S, v11.4S
    smlal v19.2D, v9.2S, v2.2S
    smlal2 v19.2D, v8.4S, v2.4S
    smlal v19.2D, v8.2S, v5.2S
    smlal2 v19.2D, v7.4S, v5.4S
    smlal v19.2D, v7.2S, v0.2S
    smlal2 v19.2D, v6.4S, v0.4S
    smlal v19.2D, v6.2S, v3.2S
    smlal2 v19.2D, v15.4S, v3.4S
    smlal v19.2D, v15.2S, v1.2S
    smlal v19.2D, v14.2S, v12.2S
    ssra v19.2D, v21.2D, #29
    shl v20.2D, v19.2D, #34
    ext v11.16B, v11.16B, v11.16B, #8
    smull v11.2D, v10.2S, v11.2S
    smlal2 v11.2D, v9.4S, v4.4S
    smlal v11.2D, v9.2S, v4.2S
    smlal2 v11.2D, v8.4S, v16.4S
    smlal v11.2D, v8.2S, v16.2S
    smlal2 v11.2D, v7.4S, v17.4S
    smlal v11.2D, v7.2S, v17.2S
    smlal2 v11.2D, v6.4S, v18.4S
    smlal v11.2D, v6.2S, v18.2S
    ext v21.16B, v1.16B, v1.16B, #8
    smlal2 v11.2D, v15.4S, v21.4S
    smlal2 v11.2D, v14.4S, v12.4S
    add v11.2D, v11.2D, v13.2D
    ssra v11.2D, v19.2D, #29
    sli v20.2D, v11.2D, #63
    smull v15.2D, v10.2S, v2.2S
    ushr v13.2D, v11.2D, #1
    ldr q14, [sp, #80]
    orr v13.16B, v13.16B, v13.16B
    smlal2 v15.2D, v9.4S, v2.4S
    smlal v15.2D, v9.2S, v5.2S
    smlal2 v15.2D, v8.4S, v5.4S
    smull v2.2D, v10.2S, v4.2S
    ext v4.16B, v1.16B, v1.16B, #8
    smlal v15.2D, v8.2S, v0.2S
    smlal2 v15.2D, v7.4S, v0.4S
    smlal v15.2D, v7.2S, v3.2S
    smlal2 v2.2D, v9.4S, v16.4S
    smlal v2.2D, v9.2S, v16.2S
    smlal2 v15.2D, v6.4S, v3.4S
    smlal v15.2D, v6.2S, v1.2S
    smlal v15.2D, v14.2S, v12.2S
    smlal2 v2.2D, v8.4S, v17.4S
    smlal v2.2D, v8.2S, v17.2S
    smlal2 v2.2D, v7.4S, v18.4S
    ssra v15.2D, v11.2D, #29
    smull v11.2D, v10.2S, v5.2S
    smlal v2.2D, v7.2S, v18.2S
    smlal2 v2.2D, v6.4S, v4.4S
    ldr q6, [sp, #96]
    smlal2 v2.2D, v14.4S, v12.4S
    sli v13.2D, v15.2D, #28
    smlal2 v11.2D, v9.4S, v5.4S
    smlal v11.2D, v9.2S, v0.2S
    smlal2 v11.2D, v8.4S, v0.4S
    ssra v2.2D, v15.2D, #29
    smlal v11.2D, v8.2S, v3.2S
    smlal2 v11.2D, v7.4S, v3.4S
    smlal v11.2D, v7.2S, v1.2S
    smlal v11.2D, v6.2S, v12.2S
    sli v13.2D, v2.2D, #57
    ushr v4.2D, v2.2D, #7
    ssra v11.2D, v2.2D, #29
    smull v2.2D, v10.2S, v16.2S
    sli v4.2D, v11.2D, #22
    smlal2 v2.2D, v9.4S, v17.4S
    smlal v2.2D, v9.2S, v17.2S
    smlal2 v2.2D, v8.4S, v18.4S
    smlal v2.2D, v8.2S, v18.2S
    ext v5.16B, v1.16B, v1.16B, #8
    smlal2 v2.2D, v7.4S, v5.4S
    smlal2 v2.2D, v6.4S, v12.4S
    ssra v2.2D, v11.2D, #29
    sli v4.2D, v2.2D, #51
    ushr v5.2D, v2.2D, #13
    ldr q6, [sp, #112]
    smull v7.2D, v10.2S, v0.2S
    smlal2 v7.2D, v9.4S, v0.4S
    smlal v7.2D, v9.2S, v3.2S
    smlal2 v7.2D, v8.4S, v3.4S
    smlal v7.2D, v8.2S, v1.2S
    smlal v7.2D, v6.2S, v12.2S
    ssra v7.2D, v2.2D, #29
    sli v5.2D, v7.2D, #16
    smull v0.2D, v10.2S, v17.2S
    smlal2 v0.2D, v9.4S, v18.4S
    smlal v0.2D, v9.2S, v18.2S
    ext v2.16B, v1.16B, v1.16B, #8
    smlal2 v0.2D, v8.4S, v2.4S
    smlal2 v0.2D, v6.4S, v12.4S
    ssra v0.2D, v7.2D, #29
    smull v7.2D, v10.2S, v3.2S
    ldr q6, [sp, #128]
    movz x4, #55408, lsl #48
    umov x7, v4.d[0]
    umov x5, v20.d[0]
    umov x6, v13.d[0]
    smlal2 v7.2D, v9.4S, v3.4S
    ushr v2.2D, v0.2D, #19
    eor x5, x5, #0x8000000000000000
    asr x5, x5, #34
    sli v5.2D, v0.2D, #45
    smlal v7.2D, v9.2S, v1.2S
    smlal v7.2D, v6.2S, v12.2S
    ext v3.16B, v1.16B, v1.16B, #8
    smull v1.2D, v10.2S, v1.2S
    umov x8, v5.d[0]
    ssra v7.2D, v0.2D, #29
    smull v0.2D, v10.2S, v18.2S
    smlal2 v0.2D, v9.4S, v3.4S
    sli v2.2D, v7.2D, #10
    smlal2 v0.2D, v6.4S, v12.4S
    ssra v0.2D, v7.2D, #29
    ssra v1.2D, v0.2D, #29
    sli v2.2D, v0.2D, #39
    ushr v3.2D, v0.2D, #25
    umov x9, v2.d[0]
    sli v3.2D, v1.2D, #4
    umov x10, v3.d[0]
    movz x11, #40512, lsl #16
    madd x5, x5, x11, x10
    and x4, x4, x5, asr       #63
    lsr x3, x5, #63
    subs x6, x6, x3
    sbcs x7, x7, xzr
    stp x6, x7, [x0, #0]
    sbcs x6, x8, xzr
    sbcs x7, x9, xzr
    stp x6, x7, [x0, #16]
    sbc x5, x5, x4
    umov x6, v13.d[1]
    str x5, [x0, #32]
    umov x5, v20.d[1]
    umov x7, v4.d[1]
    umov x8, v5.d[1]
    umov x9, v2.d[1]
    umov x10, v3.d[1]
    asr x11, x5, #34
    movz x12, #40512, lsl #16
    madd x10, x11, x12, x10
    movz x4, #65535
    movk x4, #65535, lsl #16
    movk x4, #65535, lsl #32
    movk x4, #10127, lsl #48
    and x4, x4, x10, asr     #63
    asr x3, x10, #63
    adds x5, x5, x5
    adcs x5, x6, x3
    adcs x6, x7, x3
    stp x5, x6, [x0, #40]
    adcs x5, x8, x3
    adcs x6, x9, x3
    stp x5, x6, [x0, #56]
    adc x5, x10, x4
    str x5, [x0, #72]
    ldp d8, d9, [sp, #0]
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    add sp, sp, #144
    ret
#if defined(__ELF__)
.size CDECL(fp2_sqr), .-CDECL(fp2_sqr)
#endif

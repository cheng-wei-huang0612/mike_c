// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cesare Huang
// EvolveMul Cortex-A76 kernels. Source archive hashes are listed per function.
// p = 117 * 2^374 - 1, R = 2^384. Coefficients use 6 little-endian 64-bit limbs.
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

// gf/117t2p374m1/fp/montmul/ucano_ucano/single/opt/__6.opt.72cbfffe3c798e65.s
// SHA-256 72cbfffe3c798e650fc0a28c7f44bccf75cec8c666b92f6e8b7f4b8ead3d9335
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
    ldr q5, [x2, #0]
    movi v19.16B, #0
    movi v23.16B, #0
    ldr q26, [x1, #16]
    ldr q22, [x1, #32]
    movi v3.16B, #0
    mvni v0.4S, #192, lsl #24
    ldr q11, [x1, #0]
    ldr q14, [x2, #32]
    mvni v4.4S, #192, lsl #24
    ldr q18, [x2, #16]
    ext v6.16B, v5.16B, v5.16B, #7
    ext v24.16B, v11.16B, v26.16B, #15
    ext v2.16B, v11.16B, v11.16B, #7
    ext v7.16B, v18.16B, v14.16B, #14
    ushr v6.2D, v6.2D, #4
    ushr v29.2D, v2.2D, #4
    ext v17.16B, v24.16B, v24.16B, #7
    zip1 v6.2D, v5.2D, v6.2D
    ext v26.16B, v26.16B, v22.16B, #14
    ushr v1.2D, v17.2D, #4
    zip1 v2.2D, v11.2D, v29.2D
    ushr v10.2D, v6.2D, #30
    ext v13.16B, v26.16B, v26.16B, #7
    ext v11.16B, v22.16B, v19.16B, #13
    ushr v12.2D, v2.2D, #30
    ushr v17.2D, v13.2D, #4
    trn1 v2.4S, v2.4S, v12.4S
    movz x5, #16384
    ext v22.16B, v11.16B, v11.16B, #7
    trn1 v6.4S, v6.4S, v10.4S
    zip1 v1.2D, v24.2D, v1.2D
    movk x5, #29, lsl #16
    and v2.16B, v2.16B, v0.16B
    dup v12.2S, w5
    ushr v22.2D, v22.2D, #4
    and v6.16B, v6.16B, v4.16B
    ushr v15.2D, v1.2D, #30
    zip1 v11.2D, v11.2D, v22.2D
    ext v22.16B, v14.16B, v3.16B, #13
    umull v13.2D, v2.2S, v6.S[0]
    trn1 v1.4S, v1.4S, v15.4S
    ushr v25.2D, v11.2D, #30
    ext v3.16B, v22.16B, v22.16B, #7
    and v1.16B, v1.16B, v0.16B
    ext v5.16B, v5.16B, v18.16B, #15
    trn1 v18.4S, v11.4S, v25.4S
    ushr v3.2D, v3.2D, #4
    ext v9.16B, v2.16B, v1.16B, #4
    ext v24.16B, v7.16B, v7.16B, #7
    zip1 v10.2D, v22.2D, v3.2D
    ext v8.16B, v5.16B, v5.16B, #7
    ushr v3.2D, v24.2D, #4
    zip1 v17.2D, v26.2D, v17.2D
    umull2 v14.2D, v2.4S, v6.S[0]
    ushr v19.2D, v8.2D, #4
    zip1 v7.2D, v7.2D, v3.2D
    ushr v22.2D, v17.2D, #30
    ext v8.16B, v23.16B, v2.16B, #12
    umlal v14.2D, v9.2S, v6.S[1]
    ushr v26.2D, v7.2D, #30
    trn1 v11.4S, v17.4S, v22.4S
    umlal v13.2D, v8.2S, v6.S[1]
    trn1 v7.4S, v7.4S, v26.4S
    ushr v15.2D, v10.2D, #30
    and v3.16B, v11.16B, v0.16B
    umlal v14.2D, v2.2S, v6.S[2]
    and v0.16B, v18.16B, v0.16B
    umlal v14.2D, v8.2S, v6.S[3]
    umov x5, v13.d[0]
    zip1 v5.2D, v5.2D, v19.2D
    umov x6, v13.d[1]
    umull v13.2D, v1.2S, v6.S[0]
    trn1 v19.4S, v10.4S, v15.4S
    and x13, x5, #0x3fffffff
    ushr v17.2D, v5.2D, #30
    add x12, x6, x5, lsr           #30
    and v7.16B, v7.16B, v4.16B
    umov x9, v14.d[0]
    umlal2 v13.2D, v9.4S, v6.S[1]
    trn1 v5.4S, v5.4S, v17.4S
    bfi x13, x12, #32, #30
    lsr x7, x12, #30
    umull2 v18.2D, v1.4S, v6.S[0]
    ext v10.16B, v1.16B, v3.16B, #4
    str x13, [sp, #64]
    add x12, x9, x7
    umlal2 v13.2D, v2.4S, v6.S[2]
    and v5.16B, v5.16B, v4.16B
    and x5, x12, #0x3fffffff
    umlal v13.2D, v9.2S, v6.S[3]
    and v4.16B, v19.16B, v4.16B
    umlal v18.2D, v10.2S, v6.S[1]
    umlal v18.2D, v1.2S, v6.S[2]
    umov x14, v14.d[1]
    ext v11.16B, v3.16B, v0.16B, #4
    umlal v13.2D, v2.2S, v5.S[0]
    add x6, x14, x12, lsr             #30
    umlal v13.2D, v8.2S, v5.S[1]
    umlal2 v18.2D, v9.4S, v6.S[3]
    lsr x13, x6, #30
    bfi x5, x6, #32, #30
    umlal2 v18.2D, v2.4S, v5.S[0]
    str x5, [sp, #72]
    umlal v18.2D, v9.2S, v5.S[1]
    umov x5, v13.d[0]
    umlal v18.2D, v2.2S, v5.S[2]
    umov x6, v13.d[1]
    umull v13.2D, v3.2S, v6.S[0]
    add x12, x5, x13
    and x5, x12, #0x3fffffff
    umull2 v14.2D, v3.4S, v6.S[0]
    add x13, x6, x12, lsr             #30
    umlal v18.2D, v8.2S, v5.S[3]
    umlal2 v13.2D, v10.4S, v6.S[1]
    lsr x6, x13, #30
    umlal2 v13.2D, v1.4S, v6.S[2]
    bfi x5, x13, #32, #30
    str x5, [sp, #80]
    umlal v13.2D, v10.2S, v6.S[3]
    umlal v13.2D, v1.2S, v5.S[0]
    umov x5, v18.d[0]
    umlal2 v13.2D, v9.4S, v5.S[1]
    umov x13, v18.d[1]
    umlal2 v13.2D, v2.4S, v5.S[2]
    add x5, x5, x6
    umlal v13.2D, v9.2S, v5.S[3]
    add x13, x13, x5, lsr           #30
    and x5, x5, #0x3fffffff
    umlal v13.2D, v2.2S, v7.S[0]
    umlal v13.2D, v8.2S, v7.S[1]
    lsr x6, x13, #30
    bfi x5, x13, #32, #30
    umlal v14.2D, v11.2S, v6.S[1]
    str x5, [sp, #88]
    umlal v14.2D, v3.2S, v6.S[2]
    ldr d17, [sp, #64]
    umov x9, v13.d[0]
    umlal2 v14.2D, v10.4S, v6.S[3]
    umov x13, v13.d[1]
    umlal2 v14.2D, v1.4S, v5.S[0]
    add x5, x9, x6
    umlal v14.2D, v10.2S, v5.S[1]
    add x6, x13, x5, lsr           #30
    and x13, x5, #0x3fffffff
    umlal v14.2D, v1.2S, v5.S[2]
    umlal2 v14.2D, v9.4S, v5.S[3]
    bfi x13, x6, #32, #30
    umlal2 v14.2D, v2.4S, v7.S[0]
    lsr x6, x6, #30
    str x13, [sp, #96]
    ldr d18, [sp, #72]
    umlal v14.2D, v9.2S, v7.S[1]
    umlal v14.2D, v2.2S, v7.S[2]
    umlal v14.2D, v8.2S, v7.S[3]
    umull v8.2D, v0.2S, v6.S[0]
    umull v13.2D, v0.2S, v6.S[2]
    umov x5, v14.d[0]
    umlal2 v8.2D, v11.4S, v6.S[1]
    umov x13, v14.d[1]
    umlal2 v8.2D, v3.4S, v6.S[2]
    add x5, x5, x6
    umlal v8.2D, v11.2S, v6.S[3]
    add x6, x13, x5, lsr             #30
    and x5, x5, #0x3fffffff
    umlal v8.2D, v3.2S, v5.S[0]
    umlal2 v8.2D, v10.4S, v5.S[1]
    bfi x5, x6, #32, #30
    str x5, [sp, #104]
    lsr x13, x6, #30
    umlal2 v8.2D, v1.4S, v5.S[2]
    umlal v8.2D, v10.2S, v5.S[3]
    umlal v8.2D, v1.2S, v7.S[0]
    umlal2 v8.2D, v9.4S, v7.S[1]
    umlal2 v8.2D, v2.4S, v7.S[2]
    umlal v8.2D, v9.2S, v7.S[3]
    umlal v8.2D, v2.2S, v4.S[0]
    umlal v8.2D, v17.2S, v12.2S
    ldr d17, [sp, #80]
    umlal2 v13.2D, v11.4S, v6.S[3]
    umlal2 v13.2D, v3.4S, v5.S[0]
    umlal v13.2D, v11.2S, v5.S[1]
    umov x5, v8.d[0]
    umlal v13.2D, v3.2S, v5.S[2]
    umlal2 v13.2D, v10.4S, v5.S[3]
    umov x6, v8.d[1]
    add x5, x5, #0x800000
    add x7, x5, x13
    umlal2 v13.2D, v1.4S, v7.S[0]
    umlal v13.2D, v10.2S, v7.S[1]
    add x13, x7, x6, lsl             #30
    add x5, x6, x7, lsr             #30
    umlal v13.2D, v1.2S, v7.S[2]
    mov x6, x13
    umlal2 v13.2D, v9.4S, v7.S[3]
    lsr x5, x5, #30
    umlal2 v13.2D, v2.4S, v4.S[0]
    umull v2.2D, v0.2S, v5.S[0]
    umlal v13.2D, v18.2S, v12.2S
    ldr d18, [sp, #96]
    umull v6.2D, v0.2S, v5.S[2]
    umlal2 v2.2D, v11.4S, v5.S[1]
    umlal2 v2.2D, v3.4S, v5.S[2]
    umov x7, v13.d[0]
    umlal v2.2D, v11.2S, v5.S[3]
    umov x13, v13.d[1]
    umlal v2.2D, v3.2S, v7.S[0]
    umlal2 v2.2D, v10.4S, v7.S[1]
    add x12, x7, x5
    add x8, x12, x13, lsl         #30
    umlal2 v2.2D, v1.4S, v7.S[2]
    add x5, x13, x12, lsr         #30
    umlal v2.2D, v10.2S, v7.S[3]
    lsr x7, x8, #4
    bfi x6, x8, #60, #4
    lsr x5, x5, #30
    umlal v2.2D, v1.2S, v4.S[0]
    ldr d21, [sp, #88]
    umlal v2.2D, v17.2S, v12.2S
    ldr d17, [sp, #104]
    movz x16, #117
    eor x14, x6, #0x800000
    sbfx x17, x14, #0, #24
    umlal2 v6.2D, v11.4S, v5.S[3]
    mul x12, x17, x16
    umlal2 v6.2D, v3.4S, v7.S[0]
    umlal v6.2D, v11.2S, v7.S[1]
    umlal v6.2D, v3.2S, v7.S[2]
    umov x13, v2.d[0]
    umov x8, v2.d[1]
    umlal2 v6.2D, v10.4S, v7.S[3]
    add x5, x13, x5
    umlal2 v6.2D, v1.4S, v4.S[0]
    add x9, x5, x8, lsl           #30
    umull v1.2D, v0.2S, v7.S[0]
    add x5, x8, x5, lsr         #30
    umlal v6.2D, v21.2S, v12.2S
    bfi x7, x9, #56, #8
    lsr x8, x9, #8
    umull v2.2D, v0.2S, v7.S[2]
    lsr x5, x5, #30
    extr x6, x7, x6, #24
    movz x4, #58048, lsl #48
    umov x13, v6.d[0]
    umlal2 v1.2D, v11.4S, v7.S[1]
    umov x9, v6.d[1]
    umlal2 v1.2D, v3.4S, v7.S[2]
    add x13, x13, x5
    umlal v1.2D, v11.2S, v7.S[3]
    add x10, x13, x9, lsl           #30
    umlal v1.2D, v3.2S, v4.S[0]
    umlal v1.2D, v18.2S, v12.2S
    add x5, x9, x13, lsr             #30
    umlal2 v2.2D, v11.4S, v7.S[3]
    bfi x8, x10, #52, #12
    extr x7, x8, x7, #24
    umlal2 v2.2D, v3.4S, v4.S[0]
    lsr x9, x10, #12
    umlal v2.2D, v17.2S, v12.2S
    lsr x5, x5, #30
    umull v0.2D, v0.2S, v4.S[0]
    umov x16, v1.d[0]
    umov x13, v1.d[1]
    add x17, x16, x5
    umov x16, v2.d[1]
    add x10, x13, x17, lsr         #30
    umov x5, v2.d[0]
    add x11, x17, x13, lsl             #30
    lsr x14, x10, #30
    umov x15, v0.d[0]
    add x5, x5, x14
    lsr x10, x11, #16
    add x13, x16, x5, lsr             #30
    add x17, x5, x16, lsl             #30
    lsr x5, x13, #30
    bfi x9, x11, #48, #16
    add x5, x15, x5
    lsr x11, x17, #20
    bfi x10, x17, #44, #20
    bfi x11, x5, #40, #24
    extr x17, x11, x10, #24
    lsr x5, x5, #24
    extr x5, x5, x11, #24
    extr x8, x9, x8, #24
    extr x9, x10, x9, #24
    add x5, x5, x12, lsl         #30
    and x4, x4, x5, asr         #63
    lsr x3, x5, #63
    subs x6, x6, x3
    sbcs x7, x7, xzr
    stp x6, x7, [x0, #0]
    sbcs x6, x8, xzr
    sbcs x7, x9, xzr
    stp x6, x7, [x0, #16]
    sbcs x6, x17, xzr
    sbc x5, x5, x4
    stp x6, x5, [x0, #32]
    ldp d8, d9, [sp, #0]
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    add sp, sp, #112
    ret
#if defined(__ELF__)
.size CDECL(fp_mul), .-CDECL(fp_mul)
#endif

// gf/117t2p374m1/fp/montsqr/ucano_ucano/single/opt/__10.opt.a7eff09af24aaa2e.s
// SHA-256 a7eff09af24aaa2ef391e5cb4bb86f5443a4280af1108239057a3a13a2b3cf43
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
    ldr d19, [x1, #37]
    movz x6, #117
    ldr d4, [x1, #7]
    movz x5, #16384
    ldr d24, [x1, #22]
    movk x5, #29, lsl #16
    dup v17.2S, w5
    mvni v11.4S, #192, lsl #24
    ldr d13, [x1, #40]
    ldr d20, [x1, #0]
    mov x12, #0x100000000
    ldr d21, [x1, #30]
    ushr v6.2D, v4.2D, #4
    dup v0.2D, x12
    movz x4, #58048, lsl #48
    ushr v19.2D, v19.2D, #4
    ldr d4, [x1, #15]
    zip1 v6.2D, v20.2D, v6.2D
    ushr v24.2D, v24.2D, #4
    zip1 v19.2D, v21.2D, v19.2D
    ushr v18.2D, v13.2D, #40
    ushr v13.2D, v6.2D, #30
    zip1 v4.2D, v4.2D, v24.2D
    ushr v24.2D, v19.2D, #30
    trn1 v6.4S, v6.4S, v13.4S
    ushl v13.4S, v18.4S, v0.4S
    trn1 v21.4S, v19.4S, v24.4S
    ushr v24.2D, v4.2D, #30
    and v7.16B, v6.16B, v11.16B
    umull v19.2D, v13.2S, v18.S[0]
    and v29.16B, v21.16B, v11.16B
    trn1 v24.4S, v4.4S, v24.4S
    shl v25.4S, v7.4S, #1
    and v12.16B, v24.16B, v11.16B
    ushl v28.4S, v7.4S, v0.4S
    umov x16, v19.d[0]
    umull v13.2D, v29.2S, v25.S[0]
    umull v4.2D, v28.2S, v7.S[0]
    ext v10.16B, v12.16B, v29.16B, #4
    ext v20.16B, v7.16B, v12.16B, #4
    umull v19.2D, v12.2S, v25.S[0]
    ushl v24.4S, v10.4S, v0.4S
    umlal2 v13.2D, v10.4S, v25.S[1]
    umlal2 v13.2D, v12.4S, v25.S[2]
    ushl v21.4S, v20.4S, v0.4S
    umlal2 v19.2D, v20.4S, v25.S[1]
    umov x15, v4.d[0]
    umlal2 v19.2D, v28.4S, v7.S[2]
    umov x5, v4.d[1]
    umull2 v2.2D, v7.4S, v25.S[0]
    and x12, x15, #0x3fffffff
    ushl v6.4S, v12.4S, v0.4S
    ext v11.16B, v29.16B, v18.16B, #4
    add x5, x5, x15, lsr   #30
    umlal v13.2D, v10.2S, v25.S[3]
    umlal v13.2D, v6.2S, v12.S[0]
    shl v15.4S, v12.4S, #1
    bfi x12, x5, #32, #30
    lsr x13, x5, #30
    umull2 v20.2D, v29.4S, v25.S[0]
    str x12, [sp, #64]
    umlal v2.2D, v21.2S, v7.S[1]
    umov x9, v19.d[1]
    umov x12, v19.d[0]
    umull2 v4.2D, v12.4S, v25.S[0]
    umov x7, v13.d[1]
    umlal v20.2D, v11.2S, v25.S[1]
    umov x5, v13.d[0]
    umlal v20.2D, v29.2S, v25.S[2]
    umov x17, v2.d[0]
    umlal v4.2D, v10.2S, v25.S[1]
    ldr d19, [sp, #64]
    umlal v4.2D, v12.2S, v25.S[2]
    umov x15, v2.d[1]
    umlal2 v4.2D, v21.4S, v7.S[3]
    add x17, x17, x13
    umlal2 v20.2D, v10.4S, v25.S[3]
    add x15, x15, x17, lsr   #30
    and x10, x17, #0x3fffffff
    umlal2 v20.2D, v12.4S, v15.S[0]
    bfi x10, x15, #32, #30
    lsr x17, x15, #30
    umull v21.2D, v18.2S, v25.S[0]
    umov x15, v4.d[0]
    umlal v20.2D, v24.2S, v12.S[1]
    str x10, [sp, #72]
    add x10, x12, x17
    add x12, x9, x10, lsr   #30
    umov x17, v4.d[1]
    umull v4.2D, v18.2S, v25.S[2]
    and x9, x10, #0x3fffffff
    umlal2 v21.2D, v11.4S, v25.S[1]
    umlal2 v21.2D, v29.4S, v25.S[2]
    lsr x10, x12, #30
    bfi x9, x12, #32, #30
    ldr d13, [sp, #72]
    umov x12, v20.d[0]
    umlal v21.2D, v11.2S, v25.S[3]
    add x10, x15, x10
    umov x15, v20.d[1]
    umlal v21.2D, v29.2S, v15.S[0]
    str x9, [sp, #80]
    add x9, x17, x10, lsr   #30
    umlal2 v21.2D, v10.4S, v15.S[1]
    and x10, x10, #0x3fffffff
    umlal2 v21.2D, v6.4S, v12.S[2]
    lsr x17, x9, #30
    bfi x10, x9, #32, #30
    str x10, [sp, #88]
    add x17, x5, x17
    umlal v21.2D, v19.2S, v17.2S
    umlal2 v4.2D, v11.4S, v25.S[3]
    ldr d30, [sp, #80]
    add x5, x7, x17, lsr   #30
    and x17, x17, #0x3fffffff
    umlal2 v4.2D, v29.4S, v15.S[0]
    bfi x17, x5, #32, #30
    lsr x7, x5, #30
    umlal v4.2D, v11.2S, v15.S[1]
    umov x5, v21.d[0]
    str x17, [sp, #96]
    add x7, x12, x7
    umlal v4.2D, v29.2S, v15.S[2]
    umov x12, v21.d[1]
    add x17, x15, x7, lsr   #30
    and x7, x7, #0x3fffffff
    umlal2 v4.2D, v24.4S, v12.S[3]
    add x5, x5, #0x800000
    umlal v4.2D, v13.2S, v17.2S
    shl v21.4S, v29.4S, #1
    lsr x15, x17, #30
    bfi x7, x17, #32, #30
    umull v10.2D, v18.2S, v15.S[0]
    add x5, x5, x15
    str x7, [sp, #104]
    umull v24.2D, v18.2S, v21.S[0]
    ushl v6.4S, v11.4S, v0.4S
    add x10, x12, x5, lsr   #30
    ldr d19, [sp, #96]
    umull v2.2D, v18.2S, v15.S[2]
    ushl v0.4S, v29.4S, v0.4S
    add x17, x5, x12, lsl   #30
    umov x15, v4.d[0]
    umlal2 v10.2D, v11.4S, v15.S[1]
    lsr x7, x10, #30
    umov x5, v4.d[1]
    umlal2 v10.2D, v29.4S, v15.S[2]
    ldr d13, [sp, #104]
    lsl x12, x17, #40
    add x7, x15, x7
    umlal v10.2D, v11.2S, v15.S[3]
    lsr x14, x17, #24
    eor x12, x12, #0x8000000000000000
    add x15, x7, x5, lsl   #30
    umlal v10.2D, v0.2S, v29.S[0]
    add x5, x5, x7, lsr   #30
    umlal v10.2D, v30.2S, v17.2S
    ldr d4, [sp, #88]
    shl v20.4S, v29.4S, #1
    lsr x13, x15, #28
    bfi x14, x15, #36, #28
    asr x12, x12, #40
    umlal2 v2.2D, v11.4S, v15.S[3]
    mul x12, x12, x6
    lsr x5, x5, #30
    umlal2 v2.2D, v29.4S, v20.S[0]
    umlal v2.2D, v6.2S, v29.S[1]
    umov x7, v10.d[0]
    umlal v2.2D, v4.2S, v17.2S
    umlal2 v24.2D, v11.4S, v21.S[1]
    umov x15, v10.d[1]
    umlal2 v24.2D, v0.4S, v29.S[2]
    add x7, x7, x5
    shl v21.4S, v29.4S, #1
    umlal v24.2D, v19.2S, v17.2S
    add x5, x15, x7, lsr   #30
    add x17, x7, x15, lsl   #30
    umov x15, v2.d[0]
    umull v21.2D, v18.2S, v21.S[2]
    lsr x7, x5, #30
    umov x5, v2.d[1]
    lsr x9, x17, #32
    bfi x13, x17, #32, #32
    add x17, x15, x7
    add x7, x5, x17, lsr   #30
    umov x15, v24.d[0]
    umlal2 v21.2D, v6.4S, v29.S[3]
    add x17, x17, x5, lsl   #30
    umov x5, v24.d[1]
    umlal v21.2D, v13.2S, v17.2S
    lsr x7, x7, #30
    lsr x10, x17, #36
    bfi x9, x17, #28, #36
    add x7, x15, x7
    add x15, x5, x7, lsr   #30
    add x17, x7, x5, lsl   #30
    umov x5, v21.d[0]
    lsr x7, x15, #30
    umov x15, v21.d[1]
    bfi x10, x17, #24, #40
    lsr x17, x17, #40
    add x7, x5, x7
    add x5, x15, x7, lsr   #30
    add x15, x7, x15, lsl   #30
    lsr x5, x5, #30
    bfi x17, x15, #20, #44
    add x16, x16, x5
    lsr x5, x15, #44
    bfi x5, x16, #16, #48
    add x7, x5, x12, lsl   #30
    lsr x3, x7, #63
    and x4, x4, x7, asr   #63
    subs x5, x14, x3
    sbcs x12, x13, xzr
    sbcs x16, x9, xzr
    stp x5, x12, [x0, #0]
    sbcs x12, x10, xzr
    stp x16, x12, [x0, #16]
    sbcs x12, x17, xzr
    sbc x16, x7, x4
    stp x12, x16, [x0, #32]
    ldp d8, d9, [sp, #0]
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    add sp, sp, #112
    ret
#if defined(__ELF__)
.size CDECL(fp_sqr), .-CDECL(fp_sqr)
#endif

// gf/117t2p374m1/fp2/montmul/ucano_ucano/single/opt/__10.opt.28d45276d2bd2de0.s
// SHA-256 28d45276d2bd2de0738f122bb4cd770a77e5c3797a20a014f9c769728091ef75
// Stack frame: 736 bytes.
.p2align 4
.global CDECL(fp2_mul)
#if defined(__ELF__)
.type CDECL(fp2_mul), %function
#endif
CDECL(fp2_mul):
    sub sp, sp, #736
    stp d8, d9, [sp, #0]
    stp d10, d11, [sp, #16]
    stp d12, d13, [sp, #32]
    stp d14, d15, [sp, #48]

// Save the left imaginary coefficient and both signed left combinations.
    movz x16, #256
    mov x7, #0xfffffffc00000000
    movk x16, #770, lsl #16
    dup v29.2D, x7
    mov x7, #0x0707070707070707
    movk x16, #1027, lsl #32
    movk x16, #1541, lsl #48
    add x7, x16, x7
    fmov d31, x16
    ins v31.d[1], x7
    mvni v23.4S, #240, lsl #24
    ldr q14, [x1, #0]
    tbl v24.16B, {v14.16B}, v31.16B
    ushl v24.4S, v24.4S, v29.4S
    and v18.16B, v24.16B, v23.16B
    movi v24.16B, #14
    add v27.16B, v31.16B, v24.16B
    ldr q15, [x1, #16]
    movi v24.16B, #2
    ldr q16, [x1, #32]
    sub v24.16B, v27.16B, v24.16B
    tbl v24.16b, {v15.16b, v16.16b}, v24.16b
    ushl v24.4S, v24.4S, v29.4S
    and v22.16B, v24.16B, v23.16B
    tbl v24.16b, {v14.16b, v15.16b}, v27.16b
    ushl v24.4S, v24.4S, v29.4S
    and v2.16B, v24.16B, v23.16B
    ldr x7, [x1, #40]
    ubfx x16, x7, #16, #28
    lsr x7, x7, #44
    bfi x16, x7, #32, #18
    movi v19.16B, #0
    ins v19.d[0], x16
    mvni v23.4S, #240, lsl #24
    ldr q14, [x1, #48]
    movi v24.16B, #14
    ldr q15, [x1, #64]
    add v27.16B, v31.16B, v24.16B
    tbl v24.16B, {v14.16B}, v31.16B
    ushl v24.4S, v24.4S, v29.4S
    and v20.16B, v24.16B, v23.16B
    tbl v24.16b, {v14.16b, v15.16b}, v27.16b
    ushl v24.4S, v24.4S, v29.4S
    and v14.16B, v24.16B, v23.16B
    movi v24.16B, #2
    sub v24.16B, v27.16B, v24.16B
    ldr q16, [x1, #80]
    tbl v24.16b, {v15.16b, v16.16b}, v24.16b
    ushl v24.4S, v24.4S, v29.4S
    and v23.16B, v24.16B, v23.16B
    ldr x7, [x1, #88]
    movi v27.16B, #0
    str q20, [sp, #416]
    sub v24.4S, v18.4S, v20.4S
    str q24, [sp, #288]
    add v24.4S, v18.4S, v20.4S
    ubfx x6, x7, #16, #28
    lsr x7, x7, #44
    bfi x6, x7, #32, #18
    ins v27.d[0], x6
    str q24, [sp, #352]
    str q14, [sp, #432]
    sub v24.4S, v2.4S, v14.4S
    str q24, [sp, #304]
    add v24.4S, v2.4S, v14.4S
    str q24, [sp, #368]
    str q23, [sp, #448]
    sub v24.4S, v22.4S, v23.4S
    str q27, [sp, #464]
    str q24, [sp, #320]
    add v24.4S, v22.4S, v23.4S
    str q24, [sp, #384]
    sub v24.4S, v19.4S, v27.4S
    str q24, [sp, #336]
    add v24.4S, v19.4S, v27.4S
    str q24, [sp, #400]

// Save the two right coefficients and their signed difference.
    movz x16, #256
    mov x7, #0xfffffffc00000000
    movk x16, #770, lsl #16
    dup v29.2D, x7
    mov x7, #0x0707070707070707
    movk x16, #1027, lsl #32
    movk x16, #1541, lsl #48
    add x7, x16, x7
    fmov d31, x16
    ins v31.d[1], x7
    mvni v23.4S, #240, lsl #24
    ldr q14, [x2, #0]
    tbl v24.16B, {v14.16B}, v31.16B
    ushl v24.4S, v24.4S, v29.4S
    and v18.16B, v24.16B, v23.16B
    movi v24.16B, #14
    add v27.16B, v31.16B, v24.16B
    ldr q16, [x2, #32]
    ldr q15, [x2, #16]
    tbl v24.16b, {v14.16b, v15.16b}, v27.16b
    ushl v24.4S, v24.4S, v29.4S
    and v2.16B, v24.16B, v23.16B
    movi v24.16B, #2
    sub v24.16B, v27.16B, v24.16B
    tbl v24.16b, {v15.16b, v16.16b}, v24.16b
    ushl v24.4S, v24.4S, v29.4S
    and v22.16B, v24.16B, v23.16B
    ldr x7, [x2, #40]
    ubfx x16, x7, #16, #28
    lsr x7, x7, #44
    bfi x16, x7, #32, #18
    movi v19.16B, #0
    movi v24.16B, #14
    ldr q14, [x2, #48]
    ldr q15, [x2, #64]
    mvni v23.4S, #240, lsl #24
    add v27.16B, v31.16B, v24.16B
    ins v19.d[0], x16
    tbl v24.16B, {v14.16B}, v31.16B
    ushl v24.4S, v24.4S, v29.4S
    and v20.16B, v24.16B, v23.16B
    tbl v24.16b, {v14.16b, v15.16b}, v27.16b
    ushl v24.4S, v24.4S, v29.4S
    and v14.16B, v24.16B, v23.16B
    movi v24.16B, #2
    sub v24.16B, v27.16B, v24.16B
    ldr q16, [x2, #80]
    tbl v24.16b, {v15.16b, v16.16b}, v24.16b
    ushl v24.4S, v24.4S, v29.4S
    str q18, [sp, #480]
    ldr x7, [x2, #88]
    movi v27.16B, #0
    and v23.16B, v24.16B, v23.16B
    ubfx x6, x7, #16, #28
    lsr x7, x7, #44
    bfi x6, x7, #32, #18
    ins v27.d[0], x6
    str q20, [sp, #544]
    sub v24.4S, v18.4S, v20.4S
    str q24, [sp, #608]
    str q2, [sp, #496]
    str q14, [sp, #560]
    sub v24.4S, v2.4S, v14.4S
    str q24, [sp, #624]
    str q22, [sp, #512]
    sub v24.4S, v22.4S, v23.4S
    str q19, [sp, #528]
    str q27, [sp, #592]
    str q24, [sp, #640]
    sub v24.4S, v19.4S, v27.4S
    str q23, [sp, #576]
    str q24, [sp, #656]

// Keep the uncarried coefficients of a1 times the signed difference b0 minus b1.
    ldr q5, [sp, #608]
    ldr q1, [sp, #416]
    movi v0.16B, #0
    ldr q4, [sp, #464]
    ldr q3, [sp, #448]
    ldr q2, [sp, #432]
    ldr q7, [sp, #640]
    ldr q8, [sp, #656]
    ext v9.16B, v0.16B, v1.16B, #12
    ldr q6, [sp, #624]
    smull v13.2D, v1.2S, v5.S[0]
    ext v0.16B, v4.16B, v0.16B, #4
    ext v12.16B, v3.16B, v4.16B, #4
    ext v11.16B, v2.16B, v3.16B, #4
    ext v10.16B, v1.16B, v2.16B, #4
    smlal v13.2D, v9.2S, v5.S[1]
    str q13, [sp, #64]
    smull2 v13.2D, v1.4S, v5.S[0]
    smlal v13.2D, v10.2S, v5.S[1]
    smlal v13.2D, v1.2S, v5.S[2]
    smlal v13.2D, v9.2S, v5.S[3]
    str q13, [sp, #80]
    smull v13.2D, v2.2S, v5.S[0]
    smlal2 v13.2D, v10.4S, v5.S[1]
    smlal2 v13.2D, v1.4S, v5.S[2]
    smlal v13.2D, v10.2S, v5.S[3]
    smlal v13.2D, v1.2S, v6.S[0]
    smlal v13.2D, v9.2S, v6.S[1]
    str q13, [sp, #96]
    smull2 v13.2D, v2.4S, v5.S[0]
    smlal v13.2D, v11.2S, v5.S[1]
    smlal v13.2D, v2.2S, v5.S[2]
    smlal2 v13.2D, v10.4S, v5.S[3]
    smlal2 v13.2D, v1.4S, v6.S[0]
    smlal v13.2D, v10.2S, v6.S[1]
    smlal v13.2D, v1.2S, v6.S[2]
    smlal v13.2D, v9.2S, v6.S[3]
    str q13, [sp, #112]
    smull v13.2D, v3.2S, v5.S[0]
    smlal2 v13.2D, v11.4S, v5.S[1]
    smlal2 v13.2D, v2.4S, v5.S[2]
    smlal v13.2D, v11.2S, v5.S[3]
    smlal v13.2D, v2.2S, v6.S[0]
    smlal2 v13.2D, v10.4S, v6.S[1]
    smlal2 v13.2D, v1.4S, v6.S[2]
    smlal v13.2D, v10.2S, v6.S[3]
    smlal v13.2D, v1.2S, v7.S[0]
    smlal v13.2D, v9.2S, v7.S[1]
    str q13, [sp, #128]
    smull2 v13.2D, v3.4S, v5.S[0]
    smlal v13.2D, v12.2S, v5.S[1]
    smlal v13.2D, v3.2S, v5.S[2]
    smlal2 v13.2D, v11.4S, v5.S[3]
    smlal2 v13.2D, v2.4S, v6.S[0]
    smlal v13.2D, v11.2S, v6.S[1]
    smlal v13.2D, v2.2S, v6.S[2]
    smlal2 v13.2D, v10.4S, v6.S[3]
    smlal2 v13.2D, v1.4S, v7.S[0]
    smlal v13.2D, v10.2S, v7.S[1]
    smlal v13.2D, v1.2S, v7.S[2]
    smlal v13.2D, v9.2S, v7.S[3]
    str q13, [sp, #144]
    smull v13.2D, v4.2S, v5.S[0]
    smlal2 v13.2D, v12.4S, v5.S[1]
    smlal2 v13.2D, v3.4S, v5.S[2]
    smlal v13.2D, v12.2S, v5.S[3]
    smlal v13.2D, v3.2S, v6.S[0]
    smlal2 v13.2D, v11.4S, v6.S[1]
    smlal2 v13.2D, v2.4S, v6.S[2]
    smlal v13.2D, v11.2S, v6.S[3]
    smlal v13.2D, v2.2S, v7.S[0]
    smlal2 v13.2D, v10.4S, v7.S[1]
    smlal2 v13.2D, v1.4S, v7.S[2]
    smlal v13.2D, v10.2S, v7.S[3]
    smlal v13.2D, v1.2S, v8.S[0]
    smlal v13.2D, v9.2S, v8.S[1]
    smull v9.2D, v0.2S, v5.S[1]
    str q13, [sp, #160]
    smlal v9.2D, v4.2S, v5.S[2]
    smlal2 v9.2D, v12.4S, v5.S[3]
    smlal2 v9.2D, v3.4S, v6.S[0]
    smlal v9.2D, v12.2S, v6.S[1]
    smlal v9.2D, v3.2S, v6.S[2]
    smlal2 v9.2D, v11.4S, v6.S[3]
    smlal2 v9.2D, v2.4S, v7.S[0]
    smlal v9.2D, v11.2S, v7.S[1]
    smlal v9.2D, v2.2S, v7.S[2]
    smlal2 v9.2D, v10.4S, v7.S[3]
    smlal2 v9.2D, v1.4S, v8.S[0]
    smlal v9.2D, v10.2S, v8.S[1]
    smull v1.2D, v0.2S, v5.S[3]
    str q9, [sp, #176]
    smlal v1.2D, v4.2S, v6.S[0]
    smlal2 v1.2D, v12.4S, v6.S[1]
    smlal2 v1.2D, v3.4S, v6.S[2]
    smlal v1.2D, v12.2S, v6.S[3]
    smlal v1.2D, v3.2S, v7.S[0]
    smlal2 v1.2D, v11.4S, v7.S[1]
    smlal2 v1.2D, v2.4S, v7.S[2]
    smlal v1.2D, v11.2S, v7.S[3]
    smlal v1.2D, v2.2S, v8.S[0]
    smlal2 v1.2D, v10.4S, v8.S[1]
    str q1, [sp, #192]
    smull v1.2D, v0.2S, v6.S[1]
    smlal v1.2D, v4.2S, v6.S[2]
    smlal2 v1.2D, v12.4S, v6.S[3]
    smlal2 v1.2D, v3.4S, v7.S[0]
    smlal v1.2D, v12.2S, v7.S[1]
    smlal v1.2D, v3.2S, v7.S[2]
    smlal2 v1.2D, v11.4S, v7.S[3]
    smlal2 v1.2D, v2.4S, v8.S[0]
    smlal v1.2D, v11.2S, v8.S[1]
    str q1, [sp, #208]
    smull v1.2D, v0.2S, v6.S[3]
    smlal v1.2D, v4.2S, v7.S[0]
    smlal2 v1.2D, v12.4S, v7.S[1]
    smlal2 v1.2D, v3.4S, v7.S[2]
    smlal v1.2D, v12.2S, v7.S[3]
    smlal v1.2D, v3.2S, v8.S[0]
    smlal2 v1.2D, v11.4S, v8.S[1]
    str q1, [sp, #224]
    smull v1.2D, v0.2S, v7.S[1]
    smlal v1.2D, v4.2S, v7.S[2]
    smlal2 v1.2D, v12.4S, v7.S[3]
    smlal2 v1.2D, v3.4S, v8.S[0]
    smlal v1.2D, v12.2S, v8.S[1]
    str q1, [sp, #240]
    smull v1.2D, v0.2S, v7.S[3]
    smlal v1.2D, v4.2S, v8.S[0]
    smlal2 v1.2D, v12.4S, v8.S[1]
    smull v0.2D, v0.2S, v8.S[1]
    str q1, [sp, #256]
    str q0, [sp, #272]

// Carry and reduce the signed real product within one region.
    mov x6, #0
    ldr q1, [sp, #288]
    ldr q7, [sp, #512]
    movz x5, #7488, lsl #32
    ldr q14, [sp, #64]
    ldr q5, [sp, #480]
    movz x5, #54272
    movi v0.16B, #0
    ldr q15, [sp, #80]
    ldr q6, [sp, #496]
    movk x5, #1, lsl #16
    ldr q2, [sp, #304]
    dup v13.2S, w5
    mov x5, #0
    ldr q3, [sp, #320]
    ext v9.16B, v0.16B, v1.16B, #12
    ldr q4, [sp, #336]
    smlal v14.2D, v1.2S, v5.S[0]
    ldr q8, [sp, #528]
    smlal v14.2D, v9.2S, v5.S[1]
    smlal2 v15.2D, v1.4S, v5.S[0]
    ext v10.16B, v1.16B, v2.16B, #4
    ext v11.16B, v2.16B, v3.16B, #4
    ext v0.16B, v4.16B, v0.16B, #4
    smlal v15.2D, v10.2S, v5.S[1]
    smlal v15.2D, v1.2S, v5.S[2]
    umov x7, v14.d[0]
    smlal v15.2D, v9.2S, v5.S[3]
    add x5, x7, x5
    umov x7, v14.d[1]
    ext v12.16B, v3.16B, v4.16B, #4
    bfi x6, x5, #32, #28
    add x7, x7, x5, asr       #28
    str x6, [sp, #672]
    and x5, x7, #0xfffffff
    asr x6, x7, #28
    umov x7, v15.d[0]
    add x6, x7, x6
    umov x7, v15.d[1]
    add x7, x7, x6, asr     #28
    bfi x5, x6, #32, #28
    str x5, [sp, #680]
    and x5, x7, #0xfffffff
    asr x6, x7, #28
    ldr q14, [sp, #96]
    smlal v14.2D, v2.2S, v5.S[0]
    smlal2 v14.2D, v10.4S, v5.S[1]
    smlal2 v14.2D, v1.4S, v5.S[2]
    smlal v14.2D, v10.2S, v5.S[3]
    smlal v14.2D, v1.2S, v6.S[0]
    smlal v14.2D, v9.2S, v6.S[1]
    ldr q15, [sp, #112]
    smlal2 v15.2D, v2.4S, v5.S[0]
    smlal v15.2D, v11.2S, v5.S[1]
    smlal v15.2D, v2.2S, v5.S[2]
    smlal2 v15.2D, v10.4S, v5.S[3]
    smlal2 v15.2D, v1.4S, v6.S[0]
    smlal v15.2D, v10.2S, v6.S[1]
    umov x7, v14.d[0]
    smlal v15.2D, v1.2S, v6.S[2]
    smlal v15.2D, v9.2S, v6.S[3]
    add x6, x7, x6
    umov x7, v14.d[1]
    ldr q14, [sp, #128]
    bfi x5, x6, #32, #28
    add x7, x7, x6, asr       #28
    str x5, [sp, #688]
    asr x6, x7, #28
    and x5, x7, #0xfffffff
    umov x7, v15.d[0]
    smlal v14.2D, v3.2S, v5.S[0]
    smlal2 v14.2D, v11.4S, v5.S[1]
    add x6, x7, x6
    umov x7, v15.d[1]
    smlal2 v14.2D, v2.4S, v5.S[2]
    ldr q15, [sp, #144]
    bfi x5, x6, #32, #28
    smlal v14.2D, v11.2S, v5.S[3]
    add x7, x7, x6, asr       #28
    str x5, [sp, #696]
    smlal v14.2D, v2.2S, v6.S[0]
    smlal2 v14.2D, v10.4S, v6.S[1]
    and x5, x7, #0xfffffff
    smlal2 v14.2D, v1.4S, v6.S[2]
    asr x6, x7, #28
    smlal v14.2D, v10.2S, v6.S[3]
    smlal v14.2D, v1.2S, v7.S[0]
    smlal v14.2D, v9.2S, v7.S[1]
    smlal2 v15.2D, v3.4S, v5.S[0]
    smlal v15.2D, v12.2S, v5.S[1]
    smlal v15.2D, v3.2S, v5.S[2]
    smlal2 v15.2D, v11.4S, v5.S[3]
    smlal2 v15.2D, v2.4S, v6.S[0]
    smlal v15.2D, v11.2S, v6.S[1]
    smlal v15.2D, v2.2S, v6.S[2]
    smlal2 v15.2D, v10.4S, v6.S[3]
    smlal2 v15.2D, v1.4S, v7.S[0]
    smlal v15.2D, v10.2S, v7.S[1]
    smlal v15.2D, v1.2S, v7.S[2]
    smlal v15.2D, v9.2S, v7.S[3]
    umov x7, v14.d[0]
    add x6, x7, x6
    umov x7, v14.d[1]
    add x7, x7, x6, asr     #28
    bfi x5, x6, #32, #28
    str x5, [sp, #704]
    and x5, x7, #0xfffffff
    asr x6, x7, #28
    umov x7, v15.d[0]
    add x6, x7, x6
    umov x7, v15.d[1]
    add x7, x7, x6, asr     #28
    bfi x5, x6, #32, #28
    str x5, [sp, #712]
    and x5, x7, #0xfffffff
    asr x6, x7, #28
    ldr q14, [sp, #160]
    smlal v14.2D, v4.2S, v5.S[0]
    smlal2 v14.2D, v12.4S, v5.S[1]
    smlal2 v14.2D, v3.4S, v5.S[2]
    smlal v14.2D, v12.2S, v5.S[3]
    str x5, [sp, #720]
    smlal v14.2D, v3.2S, v6.S[0]
    smlal2 v14.2D, v11.4S, v6.S[1]
    smlal2 v14.2D, v2.4S, v6.S[2]
    smlal v14.2D, v11.2S, v6.S[3]
    smlal v14.2D, v2.2S, v7.S[0]
    smlal2 v14.2D, v10.4S, v7.S[1]
    smlal2 v14.2D, v1.4S, v7.S[2]
    smlal v14.2D, v10.2S, v7.S[3]
    smlal v14.2D, v1.2S, v8.S[0]
    smlal v14.2D, v9.2S, v8.S[1]
    ldr q9, [sp, #176]
    smlal v9.2D, v0.2S, v5.S[1]
    smlal v9.2D, v4.2S, v5.S[2]
    smlal2 v9.2D, v12.4S, v5.S[3]
    smlal2 v9.2D, v3.4S, v6.S[0]
    smlal v9.2D, v12.2S, v6.S[1]
    smlal v9.2D, v3.2S, v6.S[2]
    smlal2 v9.2D, v11.4S, v6.S[3]
    smlal2 v9.2D, v2.4S, v7.S[0]
    smlal v9.2D, v11.2S, v7.S[1]
    smlal v9.2D, v2.2S, v7.S[2]
    smlal2 v9.2D, v10.4S, v7.S[3]
    smlal2 v9.2D, v1.4S, v8.S[0]
    ldr d1, [sp, #672]
    smlal v9.2D, v10.2S, v8.S[1]
    umlal v14.2D, v1.2S, v13.2S
    umov x5, v14.d[0]
    add x5, x5, x6
    umov x6, v14.d[1]
    add x6, x6, #0x80000
    add x6, x6, x5, asr       #28
    and x5, x5, #0xfffffff
    bfi x5, x6, #28, #28
    asr x6, x6, #28
    lsl x7, x5, #16
    lsr x5, x5, #48
    ldr d1, [sp, #680]
    umlal v9.2D, v1.2S, v13.2S
    umov x8, v9.d[0]
    add x6, x8, x6
    umov x8, v9.d[1]
    add x8, x8, x6, asr     #28
    and x6, x6, #0xfffffff
    bfi x6, x8, #28, #28
    asr x8, x8, #28
    bfi x5, x6, #8, #56
    ldr q1, [sp, #192]
    smlal v1.2D, v0.2S, v5.S[3]
    smlal v1.2D, v4.2S, v6.S[0]
    smlal2 v1.2D, v12.4S, v6.S[1]
    smlal2 v1.2D, v3.4S, v6.S[2]
    ldr q5, [sp, #208]
    smlal v1.2D, v12.2S, v6.S[3]
    smlal v1.2D, v3.2S, v7.S[0]
    smlal2 v1.2D, v11.4S, v7.S[1]
    smlal2 v1.2D, v2.4S, v7.S[2]
    smlal v1.2D, v11.2S, v7.S[3]
    smlal v1.2D, v2.2S, v8.S[0]
    smlal v5.2D, v0.2S, v6.S[1]
    smlal v5.2D, v4.2S, v6.S[2]
    smlal2 v5.2D, v12.4S, v6.S[3]
    smlal2 v5.2D, v3.4S, v7.S[0]
    smlal v5.2D, v12.2S, v7.S[1]
    smlal v5.2D, v3.2S, v7.S[2]
    smlal2 v5.2D, v11.4S, v7.S[3]
    smlal2 v5.2D, v2.4S, v8.S[0]
    ldr d2, [sp, #688]
    smlal v5.2D, v11.2S, v8.S[1]
    smlal2 v1.2D, v10.4S, v8.S[1]
    umlal v1.2D, v2.2S, v13.2S
    umov x6, v1.d[0]
    add x6, x6, x8
    umov x8, v1.d[1]
    ldr d1, [sp, #696]
    add x8, x8, x6, asr       #28
    and x6, x6, #0xfffffff
    umlal v5.2D, v1.2S, v13.2S
    bfi x6, x8, #28, #28
    asr x8, x8, #28
    mov x6, x6
    umov x9, v5.d[0]
    add x8, x9, x8
    umov x9, v5.d[1]
    add x9, x9, x8, asr       #28
    and x8, x8, #0xfffffff
    bfi x8, x9, #28, #28
    asr x9, x9, #28
    bfi x6, x8, #56, #8
    lsr x8, x8, #8
    ldr q1, [sp, #224]
    smlal v1.2D, v0.2S, v6.S[3]
    smlal v1.2D, v4.2S, v7.S[0]
    smlal2 v1.2D, v12.4S, v7.S[1]
    smlal2 v1.2D, v3.4S, v7.S[2]
    smlal v1.2D, v12.2S, v7.S[3]
    smlal v1.2D, v3.2S, v8.S[0]
    smlal2 v1.2D, v11.4S, v8.S[1]
    ldr q2, [sp, #240]
    smlal v2.2D, v0.2S, v7.S[1]
    smlal v2.2D, v4.2S, v7.S[2]
    smlal2 v2.2D, v12.4S, v7.S[3]
    smlal2 v2.2D, v3.4S, v8.S[0]
    smlal v2.2D, v12.2S, v8.S[1]
    ldr d3, [sp, #704]
    umlal v1.2D, v3.2S, v13.2S
    umov x10, v1.d[0]
    add x9, x10, x9
    umov x10, v1.d[1]
    ldr d1, [sp, #712]
    add x10, x10, x9, asr       #28
    and x9, x9, #0xfffffff
    eor x7, x7, #0x8000000000000000
    asr x7, x7, #16
    bfi x9, x10, #28, #28
    asr x10, x10, #28
    bfi x8, x9, #48, #16
    lsr x9, x9, #16
    umlal v2.2D, v1.2S, v13.2S
    ldr q1, [sp, #256]
    smlal v1.2D, v0.2S, v7.S[3]
    umov x11, v2.d[0]
    smlal v1.2D, v4.2S, v8.S[0]
    add x10, x11, x10
    smlal2 v1.2D, v12.4S, v8.S[1]
    umov x11, v2.d[1]
    ldr q2, [sp, #272]
    add x11, x11, x10, asr       #28
    and x10, x10, #0xfffffff
    smlal v2.2D, v0.2S, v8.S[1]
    bfi x10, x11, #28, #28
    asr x11, x11, #28
    ldr d0, [sp, #720]
    bfi x9, x10, #40, #24
    umov x13, v2.d[0]
    umlal v1.2D, v0.2S, v13.2S
    umov x12, v1.d[0]
    add x11, x12, x11
    umov x12, v1.d[1]
    add x12, x12, x11, asr       #28
    and x11, x11, #0xfffffff
    bfi x11, x12, #28, #28
    asr x12, x12, #28
    lsr x10, x10, #24
    add x12, x13, x12
    bfi x10, x11, #32, #32
    lsr x11, x11, #32
    bfi x11, x12, #24, #40
    add x12, x7, x7, lsl     #1
    add x7, x7, x12, lsl     #2
    add x7, x7, x7, lsl     #3
    add x7, x11, x7, lsl     #6
    movz x4, #58048, lsl #48
    and x4, x4, x7, asr     #63
    lsr x3, x7, #63
    subs x5, x5, x3
    str x5, [x0, #0]
    sbcs x5, x6, xzr
    str x5, [x0, #8]
    sbcs x5, x8, xzr
    str x5, [x0, #16]
    sbcs x5, x9, xzr
    str x5, [x0, #24]
    sbcs x5, x10, xzr
    str x5, [x0, #32]
    sbc x5, x7, x4
    str x5, [x0, #40]

// Carry and reduce the nonnegative imaginary product within one region.
    mov x6, #0
    ldr q1, [sp, #352]
    ldr q7, [sp, #576]
    movz x5, #7488, lsl #32
    ldr q14, [sp, #64]
    ldr q5, [sp, #544]
    movz x5, #54272
    movi v0.16B, #0
    ldr q15, [sp, #80]
    ldr q6, [sp, #560]
    movk x5, #1, lsl #16
    ldr q2, [sp, #368]
    dup v13.2S, w5
    mov x5, #0
    ldr q3, [sp, #384]
    ext v9.16B, v0.16B, v1.16B, #12
    ldr q4, [sp, #400]
    smlal v14.2D, v1.2S, v5.S[0]
    ldr q8, [sp, #592]
    smlal v14.2D, v9.2S, v5.S[1]
    smlal2 v15.2D, v1.4S, v5.S[0]
    ext v10.16B, v1.16B, v2.16B, #4
    ext v11.16B, v2.16B, v3.16B, #4
    ext v0.16B, v4.16B, v0.16B, #4
    smlal v15.2D, v10.2S, v5.S[1]
    smlal v15.2D, v1.2S, v5.S[2]
    umov x7, v14.d[0]
    smlal v15.2D, v9.2S, v5.S[3]
    add x5, x7, x5
    umov x7, v14.d[1]
    ext v12.16B, v3.16B, v4.16B, #4
    bfi x6, x5, #32, #28
    add x7, x7, x5, lsr       #28
    str x6, [sp, #672]
    and x5, x7, #0xfffffff
    lsr x6, x7, #28
    umov x7, v15.d[0]
    add x6, x7, x6
    umov x7, v15.d[1]
    add x7, x7, x6, lsr     #28
    bfi x5, x6, #32, #28
    str x5, [sp, #680]
    and x5, x7, #0xfffffff
    lsr x6, x7, #28
    ldr q14, [sp, #96]
    smlal v14.2D, v2.2S, v5.S[0]
    smlal2 v14.2D, v10.4S, v5.S[1]
    smlal2 v14.2D, v1.4S, v5.S[2]
    smlal v14.2D, v10.2S, v5.S[3]
    smlal v14.2D, v1.2S, v6.S[0]
    smlal v14.2D, v9.2S, v6.S[1]
    ldr q15, [sp, #112]
    smlal2 v15.2D, v2.4S, v5.S[0]
    smlal v15.2D, v11.2S, v5.S[1]
    smlal v15.2D, v2.2S, v5.S[2]
    smlal2 v15.2D, v10.4S, v5.S[3]
    smlal2 v15.2D, v1.4S, v6.S[0]
    smlal v15.2D, v10.2S, v6.S[1]
    umov x7, v14.d[0]
    smlal v15.2D, v1.2S, v6.S[2]
    smlal v15.2D, v9.2S, v6.S[3]
    add x6, x7, x6
    umov x7, v14.d[1]
    ldr q14, [sp, #128]
    bfi x5, x6, #32, #28
    add x7, x7, x6, lsr       #28
    str x5, [sp, #688]
    lsr x6, x7, #28
    and x5, x7, #0xfffffff
    umov x7, v15.d[0]
    smlal v14.2D, v3.2S, v5.S[0]
    smlal2 v14.2D, v11.4S, v5.S[1]
    add x6, x7, x6
    umov x7, v15.d[1]
    smlal2 v14.2D, v2.4S, v5.S[2]
    ldr q15, [sp, #144]
    bfi x5, x6, #32, #28
    smlal v14.2D, v11.2S, v5.S[3]
    add x7, x7, x6, lsr       #28
    str x5, [sp, #696]
    smlal v14.2D, v2.2S, v6.S[0]
    smlal2 v14.2D, v10.4S, v6.S[1]
    and x5, x7, #0xfffffff
    smlal2 v14.2D, v1.4S, v6.S[2]
    lsr x6, x7, #28
    smlal v14.2D, v10.2S, v6.S[3]
    smlal v14.2D, v1.2S, v7.S[0]
    smlal v14.2D, v9.2S, v7.S[1]
    smlal2 v15.2D, v3.4S, v5.S[0]
    smlal v15.2D, v12.2S, v5.S[1]
    smlal v15.2D, v3.2S, v5.S[2]
    smlal2 v15.2D, v11.4S, v5.S[3]
    smlal2 v15.2D, v2.4S, v6.S[0]
    smlal v15.2D, v11.2S, v6.S[1]
    smlal v15.2D, v2.2S, v6.S[2]
    smlal2 v15.2D, v10.4S, v6.S[3]
    smlal2 v15.2D, v1.4S, v7.S[0]
    smlal v15.2D, v10.2S, v7.S[1]
    smlal v15.2D, v1.2S, v7.S[2]
    smlal v15.2D, v9.2S, v7.S[3]
    umov x7, v14.d[0]
    add x6, x7, x6
    umov x7, v14.d[1]
    add x7, x7, x6, lsr     #28
    bfi x5, x6, #32, #28
    str x5, [sp, #704]
    and x5, x7, #0xfffffff
    lsr x6, x7, #28
    umov x7, v15.d[0]
    add x6, x7, x6
    umov x7, v15.d[1]
    add x7, x7, x6, lsr     #28
    bfi x5, x6, #32, #28
    str x5, [sp, #712]
    and x5, x7, #0xfffffff
    lsr x6, x7, #28
    ldr q14, [sp, #160]
    smlal v14.2D, v4.2S, v5.S[0]
    smlal2 v14.2D, v12.4S, v5.S[1]
    smlal2 v14.2D, v3.4S, v5.S[2]
    smlal v14.2D, v12.2S, v5.S[3]
    str x5, [sp, #720]
    smlal v14.2D, v3.2S, v6.S[0]
    smlal2 v14.2D, v11.4S, v6.S[1]
    smlal2 v14.2D, v2.4S, v6.S[2]
    smlal v14.2D, v11.2S, v6.S[3]
    smlal v14.2D, v2.2S, v7.S[0]
    smlal2 v14.2D, v10.4S, v7.S[1]
    smlal2 v14.2D, v1.4S, v7.S[2]
    smlal v14.2D, v10.2S, v7.S[3]
    smlal v14.2D, v1.2S, v8.S[0]
    smlal v14.2D, v9.2S, v8.S[1]
    ldr q9, [sp, #176]
    smlal v9.2D, v0.2S, v5.S[1]
    smlal v9.2D, v4.2S, v5.S[2]
    smlal2 v9.2D, v12.4S, v5.S[3]
    smlal2 v9.2D, v3.4S, v6.S[0]
    smlal v9.2D, v12.2S, v6.S[1]
    smlal v9.2D, v3.2S, v6.S[2]
    smlal2 v9.2D, v11.4S, v6.S[3]
    smlal2 v9.2D, v2.4S, v7.S[0]
    smlal v9.2D, v11.2S, v7.S[1]
    smlal v9.2D, v2.2S, v7.S[2]
    smlal2 v9.2D, v10.4S, v7.S[3]
    smlal2 v9.2D, v1.4S, v8.S[0]
    ldr d1, [sp, #672]
    smlal v9.2D, v10.2S, v8.S[1]
    umlal v14.2D, v1.2S, v13.2S
    umov x5, v14.d[0]
    add x5, x5, x6
    umov x6, v14.d[1]
    add x6, x6, #0x80000
    add x6, x6, x5, lsr       #28
    and x5, x5, #0xfffffff
    bfi x5, x6, #28, #28
    lsr x6, x6, #28
    lsl x7, x5, #16
    lsr x5, x5, #48
    ldr d1, [sp, #680]
    umlal v9.2D, v1.2S, v13.2S
    umov x8, v9.d[0]
    add x6, x8, x6
    umov x8, v9.d[1]
    add x8, x8, x6, lsr     #28
    and x6, x6, #0xfffffff
    bfi x6, x8, #28, #28
    lsr x8, x8, #28
    bfi x5, x6, #8, #56
    ldr q1, [sp, #192]
    smlal v1.2D, v0.2S, v5.S[3]
    smlal v1.2D, v4.2S, v6.S[0]
    smlal2 v1.2D, v12.4S, v6.S[1]
    smlal2 v1.2D, v3.4S, v6.S[2]
    ldr q5, [sp, #208]
    smlal v1.2D, v12.2S, v6.S[3]
    smlal v1.2D, v3.2S, v7.S[0]
    smlal2 v1.2D, v11.4S, v7.S[1]
    smlal2 v1.2D, v2.4S, v7.S[2]
    smlal v1.2D, v11.2S, v7.S[3]
    smlal v1.2D, v2.2S, v8.S[0]
    smlal v5.2D, v0.2S, v6.S[1]
    smlal v5.2D, v4.2S, v6.S[2]
    smlal2 v5.2D, v12.4S, v6.S[3]
    smlal2 v5.2D, v3.4S, v7.S[0]
    smlal v5.2D, v12.2S, v7.S[1]
    smlal v5.2D, v3.2S, v7.S[2]
    smlal2 v5.2D, v11.4S, v7.S[3]
    smlal2 v5.2D, v2.4S, v8.S[0]
    ldr d2, [sp, #688]
    smlal v5.2D, v11.2S, v8.S[1]
    smlal2 v1.2D, v10.4S, v8.S[1]
    umlal v1.2D, v2.2S, v13.2S
    umov x6, v1.d[0]
    add x6, x6, x8
    umov x8, v1.d[1]
    ldr d1, [sp, #696]
    add x8, x8, x6, lsr       #28
    and x6, x6, #0xfffffff
    umlal v5.2D, v1.2S, v13.2S
    bfi x6, x8, #28, #28
    lsr x8, x8, #28
    mov x6, x6
    umov x9, v5.d[0]
    add x8, x9, x8
    umov x9, v5.d[1]
    add x9, x9, x8, lsr       #28
    and x8, x8, #0xfffffff
    bfi x8, x9, #28, #28
    lsr x9, x9, #28
    bfi x6, x8, #56, #8
    lsr x8, x8, #8
    ldr q1, [sp, #224]
    smlal v1.2D, v0.2S, v6.S[3]
    smlal v1.2D, v4.2S, v7.S[0]
    smlal2 v1.2D, v12.4S, v7.S[1]
    smlal2 v1.2D, v3.4S, v7.S[2]
    smlal v1.2D, v12.2S, v7.S[3]
    smlal v1.2D, v3.2S, v8.S[0]
    smlal2 v1.2D, v11.4S, v8.S[1]
    ldr q2, [sp, #240]
    smlal v2.2D, v0.2S, v7.S[1]
    smlal v2.2D, v4.2S, v7.S[2]
    smlal2 v2.2D, v12.4S, v7.S[3]
    smlal2 v2.2D, v3.4S, v8.S[0]
    smlal v2.2D, v12.2S, v8.S[1]
    ldr d3, [sp, #704]
    umlal v1.2D, v3.2S, v13.2S
    umov x10, v1.d[0]
    add x9, x10, x9
    umov x10, v1.d[1]
    ldr d1, [sp, #712]
    add x10, x10, x9, lsr       #28
    and x9, x9, #0xfffffff
    eor x7, x7, #0x8000000000000000
    asr x7, x7, #16
    bfi x9, x10, #28, #28
    lsr x10, x10, #28
    bfi x8, x9, #48, #16
    lsr x9, x9, #16
    umlal v2.2D, v1.2S, v13.2S
    ldr q1, [sp, #256]
    smlal v1.2D, v0.2S, v7.S[3]
    umov x11, v2.d[0]
    smlal v1.2D, v4.2S, v8.S[0]
    add x10, x11, x10
    smlal2 v1.2D, v12.4S, v8.S[1]
    umov x11, v2.d[1]
    ldr q2, [sp, #272]
    add x11, x11, x10, lsr       #28
    and x10, x10, #0xfffffff
    smlal v2.2D, v0.2S, v8.S[1]
    bfi x10, x11, #28, #28
    lsr x11, x11, #28
    ldr d0, [sp, #720]
    bfi x9, x10, #40, #24
    umov x13, v2.d[0]
    umlal v1.2D, v0.2S, v13.2S
    umov x12, v1.d[0]
    add x11, x12, x11
    umov x12, v1.d[1]
    add x12, x12, x11, lsr       #28
    and x11, x11, #0xfffffff
    bfi x11, x12, #28, #28
    lsr x12, x12, #28
    lsr x10, x10, #24
    add x12, x13, x12
    bfi x10, x11, #32, #32
    lsr x11, x11, #32
    bfi x11, x12, #24, #40
    add x12, x7, x7, lsl     #1
    add x7, x7, x12, lsl     #2
    add x7, x7, x7, lsl     #3
    add x7, x11, x7, lsl     #6
    movz x4, #58048, lsl #48
    and x4, x4, x7, asr     #63
    lsr x3, x7, #63
    subs x5, x5, x3
    str x5, [x0, #48]
    sbcs x5, x6, xzr
    str x5, [x0, #56]
    sbcs x5, x8, xzr
    str x5, [x0, #64]
    sbcs x5, x9, xzr
    str x5, [x0, #72]
    sbcs x5, x10, xzr
    str x5, [x0, #80]
    sbc x5, x7, x4
    str x5, [x0, #88]
    ldp d8, d9, [sp, #0]
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    add sp, sp, #736
    ret
#if defined(__ELF__)
.size CDECL(fp2_mul), .-CDECL(fp2_mul)
#endif

// gf/117t2p374m1/fp2/montsqr/ucano_ucano/single/opt/__6.opt.0dafacf7a9a45ee9.s
// SHA-256 0dafacf7a9a45ee9f30e2a4a9a4d37d6422bc01fe20b1ebf21c73ac7853a267b
// Stack frame: 480 bytes.
.p2align 4
.global CDECL(fp2_sqr)
#if defined(__ELF__)
.type CDECL(fp2_sqr), %function
#endif
CDECL(fp2_sqr):
    sub sp, sp, #480
    stp d8, d9, [sp, #0]
    stp d10, d11, [sp, #16]
    stp d12, d13, [sp, #32]
    stp d14, d15, [sp, #48]

// Unpack both coefficients once for the three square convolutions.
    movi v0.16B, #255
    ldr d1, [x1, #0]
    ldr d2, [x1, #7]
    ushr v0.4S, v0.4S, #4
    zip1 v1.2D, v1.2D, v2.2D
    ushr v2.2D, v1.2D, #28
    trn1 v1.4S, v1.4S, v2.4S
    ldr d2, [x1, #14]
    and v1.16B, v1.16B, v0.16B
    ldr d3, [x1, #21]
    zip1 v2.2D, v2.2D, v3.2D
    ushr v3.2D, v2.2D, #28
    trn1 v2.4S, v2.4S, v3.4S
    and v2.16B, v2.16B, v0.16B
    ldr d3, [x1, #28]
    ldr d4, [x1, #35]
    zip1 v3.2D, v3.2D, v4.2D
    ushr v4.2D, v3.2D, #28
    trn1 v3.4S, v3.4S, v4.4S
    ldr q4, [x1, #32]
    and v3.16B, v3.16B, v0.16B
    movi v5.16B, #0
    ext v4.16B, v4.16B, v5.16B, #10
    ext v5.16B, v4.16B, v4.16B, #7
    zip1 v4.2D, v4.2D, v5.2D
    ushr v5.2D, v4.2D, #28
    trn1 v4.4S, v4.4S, v5.4S
    str q1, [sp, #288]
    str q2, [sp, #304]
    str q3, [sp, #320]
    and v0.16B, v4.16B, v0.16B
    str q0, [sp, #336]
    movi v0.16B, #255
    ushr v0.4S, v0.4S, #4
    ldr d1, [x1, #48]
    ldr d2, [x1, #55]
    zip1 v1.2D, v1.2D, v2.2D
    ushr v2.2D, v1.2D, #28
    trn1 v1.4S, v1.4S, v2.4S
    ldr d2, [x1, #62]
    ldr d3, [x1, #69]
    and v1.16B, v1.16B, v0.16B
    zip1 v2.2D, v2.2D, v3.2D
    ushr v3.2D, v2.2D, #28
    trn1 v2.4S, v2.4S, v3.4S
    ldr d3, [x1, #76]
    and v2.16B, v2.16B, v0.16B
    ldr d4, [x1, #83]
    zip1 v3.2D, v3.2D, v4.2D
    ushr v4.2D, v3.2D, #28
    trn1 v3.4S, v3.4S, v4.4S
    and v3.16B, v3.16B, v0.16B
    ldr q4, [x1, #80]
    movi v5.16B, #0
    ext v4.16B, v4.16B, v5.16B, #10
    ext v5.16B, v4.16B, v4.16B, #7
    zip1 v4.2D, v4.2D, v5.2D
    ushr v5.2D, v4.2D, #28
    trn1 v4.4S, v4.4S, v5.4S
    and v0.16B, v4.16B, v0.16B
    str q1, [sp, #352]
    str q2, [sp, #368]
    str q3, [sp, #384]
    str q0, [sp, #400]

// Save the real input square as uncarried coefficient pairs.
    ldr q0, [sp, #288]
    ldr q3, [sp, #336]
    ldr q2, [sp, #320]
    ldr q1, [sp, #304]
    shl v7.4S, v3.4S, #1
    movi v7.16B, #0
    shl v6.4S, v2.4S, #1
    ext v8.16B, v0.16B, v1.16B, #4
    shl v5.4S, v1.4S, #1
    ext v9.16B, v1.16B, v2.16B, #4
    shl v4.4S, v0.4S, #1
    ext v10.16B, v2.16B, v3.16B, #4
    ext v7.16B, v3.16B, v7.16B, #4
    mov x5, #0x100000000
    dup v11.2D, x5
    ushl v12.4S, v0.4S, v11.4S
    umull v13.2D, v12.2S, v0.S[0]
    str q13, [sp, #64]
    umull2 v13.2D, v0.4S, v4.S[0]
    ushl v14.4S, v8.4S, v11.4S
    umlal v13.2D, v14.2S, v0.S[1]
    str q13, [sp, #80]
    umull v13.2D, v1.2S, v4.S[0]
    umlal2 v13.2D, v8.4S, v4.S[1]
    umull2 v8.2D, v1.4S, v4.S[0]
    umlal2 v13.2D, v12.4S, v0.S[2]
    umlal v8.2D, v9.2S, v4.S[1]
    umlal v8.2D, v1.2S, v4.S[2]
    umlal2 v8.2D, v14.4S, v0.S[3]
    str q13, [sp, #96]
    str q8, [sp, #112]
    umull v0.2D, v2.2S, v4.S[0]
    umlal2 v0.2D, v9.4S, v4.S[1]
    umlal2 v0.2D, v1.4S, v4.S[2]
    umlal v0.2D, v9.2S, v4.S[3]
    ushl v8.4S, v1.4S, v11.4S
    umlal v0.2D, v8.2S, v1.S[0]
    str q0, [sp, #128]
    umull2 v0.2D, v2.4S, v4.S[0]
    ushl v12.4S, v9.4S, v11.4S
    umlal v0.2D, v10.2S, v4.S[1]
    umlal v0.2D, v2.2S, v4.S[2]
    umlal2 v0.2D, v9.4S, v4.S[3]
    umlal2 v0.2D, v1.4S, v5.S[0]
    umlal v0.2D, v12.2S, v1.S[1]
    str q0, [sp, #144]
    umull v0.2D, v3.2S, v4.S[0]
    umlal2 v0.2D, v10.4S, v4.S[1]
    umlal2 v0.2D, v2.4S, v4.S[2]
    umlal v0.2D, v10.2S, v4.S[3]
    umlal v0.2D, v2.2S, v5.S[0]
    umlal2 v0.2D, v9.4S, v5.S[1]
    umlal2 v0.2D, v8.4S, v1.S[2]
    str q0, [sp, #160]
    umull v0.2D, v7.2S, v4.S[1]
    umlal v0.2D, v3.2S, v4.S[2]
    umlal2 v0.2D, v10.4S, v4.S[3]
    umlal2 v0.2D, v2.4S, v5.S[0]
    umlal v0.2D, v10.2S, v5.S[1]
    umlal v0.2D, v2.2S, v5.S[2]
    umlal2 v0.2D, v12.4S, v1.S[3]
    ushl v1.4S, v2.4S, v11.4S
    str q0, [sp, #176]
    umull v0.2D, v7.2S, v4.S[3]
    umlal v0.2D, v3.2S, v5.S[0]
    umlal2 v0.2D, v10.4S, v5.S[1]
    umlal2 v0.2D, v2.4S, v5.S[2]
    umlal v0.2D, v10.2S, v5.S[3]
    umlal v0.2D, v1.2S, v2.S[0]
    str q0, [sp, #192]
    umull v0.2D, v7.2S, v5.S[1]
    umlal v0.2D, v3.2S, v5.S[2]
    umlal2 v0.2D, v10.4S, v5.S[3]
    umlal2 v0.2D, v2.4S, v6.S[0]
    ushl v4.4S, v10.4S, v11.4S
    umlal v0.2D, v4.2S, v2.S[1]
    str q0, [sp, #208]
    umull v0.2D, v7.2S, v5.S[3]
    umlal v0.2D, v3.2S, v6.S[0]
    umlal2 v0.2D, v10.4S, v6.S[1]
    umlal2 v0.2D, v1.4S, v2.S[2]
    str q0, [sp, #224]
    umull v0.2D, v7.2S, v6.S[1]
    umlal v0.2D, v3.2S, v6.S[2]
    umlal2 v0.2D, v4.4S, v2.S[3]
    str q0, [sp, #240]
    umull v0.2D, v7.2S, v6.S[3]
    ushl v1.4S, v3.4S, v11.4S
    umlal v0.2D, v1.2S, v3.S[0]
    str q0, [sp, #256]
    ushl v0.4S, v7.4S, v11.4S
    umull v0.2D, v0.2S, v3.S[1]
    str q0, [sp, #272]

// Carry the signed difference of the two input squares.
    ldr q15, [sp, #64]
    mov x5, #0x100000000
    ldr q0, [sp, #352]
    ldr q17, [sp, #80]
    dup v11.2D, x5
    ldr q1, [sp, #368]
    movz x5, #54272
    ldr q3, [sp, #400]
    movk x5, #1, lsl #16
    dup v12.2S, w5
    mov x5, #0
    ldr q2, [sp, #384]
    ushl v13.4S, v0.4S, v11.4S
    shl v4.4S, v0.4S, #1
    ext v8.16B, v0.16B, v1.16B, #4
    shl v7.4S, v3.4S, #1
    umull v14.2D, v13.2S, v0.S[0]
    ext v9.16B, v1.16B, v2.16B, #4
    movi v7.16B, #0
    ext v10.16B, v2.16B, v3.16B, #4
    shl v6.4S, v2.4S, #1
    ext v7.16B, v3.16B, v7.16B, #4
    shl v5.4S, v1.4S, #1
    add v16.2D, v15.2D, v14.2D
    sub v14.2D, v15.2D, v14.2D
    umull2 v15.2D, v0.4S, v4.S[0]
    str q16, [sp, #64]
    ushl v16.4S, v8.4S, v11.4S
    umlal v15.2D, v16.2S, v0.S[1]
    add v18.2D, v17.2D, v15.2D
    sub v15.2D, v17.2D, v15.2D
    umull v17.2D, v1.2S, v4.S[0]
    str q18, [sp, #80]
    umlal2 v17.2D, v8.4S, v4.S[1]
    ldr q8, [sp, #96]
    umlal2 v17.2D, v13.4S, v0.S[2]
    add v13.2D, v8.2D, v17.2D
    str q13, [sp, #96]
    sub v8.2D, v8.2D, v17.2D
    umull2 v13.2D, v1.4S, v4.S[0]
    umlal v13.2D, v9.2S, v4.S[1]
    umlal v13.2D, v1.2S, v4.S[2]
    umlal2 v13.2D, v16.4S, v0.S[3]
    ldr q0, [sp, #112]
    add v16.2D, v0.2D, v13.2D
    str q16, [sp, #112]
    sub v0.2D, v0.2D, v13.2D
    umov x6, v14.d[0]
    umov x7, v14.d[1]
    add x7, x7, x6, asr     #28
    bfi x5, x6, #32, #28
    str x5, [sp, #416]
    and x5, x7, #0xfffffff
    asr x6, x7, #28
    umov x7, v15.d[0]
    add x6, x7, x6
    umov x7, v15.d[1]
    add x7, x7, x6, asr       #28
    ldr q13, [sp, #128]
    bfi x5, x6, #32, #28
    str x5, [sp, #424]
    and x5, x7, #0xfffffff
    asr x6, x7, #28
    umov x7, v8.d[0]
    add x6, x7, x6
    umov x7, v8.d[1]
    bfi x5, x6, #32, #28
    add x7, x7, x6, asr       #28
    str x5, [sp, #432]
    and x5, x7, #0xfffffff
    asr x6, x7, #28
    umov x7, v0.d[0]
    add x6, x7, x6
    umov x7, v0.d[1]
    umull v0.2D, v2.2S, v4.S[0]
    bfi x5, x6, #32, #28
    add x7, x7, x6, asr       #28
    str x5, [sp, #440]
    umlal2 v0.2D, v9.4S, v4.S[1]
    umlal2 v0.2D, v1.4S, v4.S[2]
    and x5, x7, #0xfffffff
    ushl v8.4S, v1.4S, v11.4S
    umlal v0.2D, v9.2S, v4.S[3]
    asr x6, x7, #28
    umlal v0.2D, v8.2S, v1.S[0]
    add v14.2D, v13.2D, v0.2D
    sub v0.2D, v13.2D, v0.2D
    umull2 v13.2D, v2.4S, v4.S[0]
    str q14, [sp, #128]
    ushl v14.4S, v9.4S, v11.4S
    umlal v13.2D, v10.2S, v4.S[1]
    umlal v13.2D, v2.2S, v4.S[2]
    umlal2 v13.2D, v9.4S, v4.S[3]
    umlal2 v13.2D, v1.4S, v5.S[0]
    umlal v13.2D, v14.2S, v1.S[1]
    ldr q15, [sp, #144]
    add v16.2D, v15.2D, v13.2D
    str q16, [sp, #144]
    sub v13.2D, v15.2D, v13.2D
    umull v15.2D, v3.2S, v4.S[0]
    umlal2 v15.2D, v10.4S, v4.S[1]
    umlal2 v15.2D, v2.4S, v4.S[2]
    umlal v15.2D, v10.2S, v4.S[3]
    umlal v15.2D, v2.2S, v5.S[0]
    umlal2 v15.2D, v9.4S, v5.S[1]
    umlal2 v15.2D, v8.4S, v1.S[2]
    ldr q8, [sp, #160]
    add v9.2D, v8.2D, v15.2D
    str q9, [sp, #160]
    sub v8.2D, v8.2D, v15.2D
    umov x7, v0.d[0]
    add x6, x7, x6
    umov x7, v0.d[1]
    add x7, x7, x6, asr       #28
    bfi x5, x6, #32, #28
    ldr d0, [sp, #416]
    str x5, [sp, #448]
    and x5, x7, #0xfffffff
    asr x6, x7, #28
    umov x7, v13.d[0]
    umlal v8.2D, v0.2S, v12.2S
    add x6, x7, x6
    umov x7, v13.d[1]
    bfi x5, x6, #32, #28
    umull v0.2D, v7.2S, v4.S[1]
    str x5, [sp, #456]
    add x7, x7, x6, asr       #28
    asr x6, x7, #28
    umlal v0.2D, v3.2S, v4.S[2]
    and x5, x7, #0xfffffff
    umlal2 v0.2D, v10.4S, v4.S[3]
    str x5, [sp, #464]
    umov x5, v8.d[0]
    umlal2 v0.2D, v2.4S, v5.S[0]
    umlal v0.2D, v10.2S, v5.S[1]
    add x5, x5, x6
    umlal v0.2D, v2.2S, v5.S[2]
    umov x6, v8.d[1]
    umlal2 v0.2D, v14.4S, v1.S[3]
    ldr q1, [sp, #176]
    add x6, x6, #0x80000
    add x6, x6, x5, asr       #28
    and x5, x5, #0xfffffff
    bfi x5, x6, #28, #28
    add v8.2D, v1.2D, v0.2D
    sub v0.2D, v1.2D, v0.2D
    asr x6, x6, #28
    lsl x7, x5, #16
    lsr x5, x5, #48
    str q8, [sp, #176]
    umull v1.2D, v7.2S, v4.S[3]
    umlal v1.2D, v3.2S, v5.S[0]
    umlal2 v1.2D, v10.4S, v5.S[1]
    umlal2 v1.2D, v2.4S, v5.S[2]
    umlal v1.2D, v10.2S, v5.S[3]
    ushl v4.4S, v2.4S, v11.4S
    umlal v1.2D, v4.2S, v2.S[0]
    ldr q8, [sp, #192]
    add v9.2D, v8.2D, v1.2D
    str q9, [sp, #192]
    sub v1.2D, v8.2D, v1.2D
    umull v8.2D, v7.2S, v5.S[1]
    umlal v8.2D, v3.2S, v5.S[2]
    umlal2 v8.2D, v10.4S, v5.S[3]
    umlal2 v8.2D, v2.4S, v6.S[0]
    ushl v9.4S, v10.4S, v11.4S
    umlal v8.2D, v9.2S, v2.S[1]
    ldr q13, [sp, #208]
    add v14.2D, v13.2D, v8.2D
    str q14, [sp, #208]
    sub v8.2D, v13.2D, v8.2D
    ldr d13, [sp, #424]
    umlal v0.2D, v13.2S, v12.2S
    umov x8, v0.d[0]
    add x6, x8, x6
    umov x8, v0.d[1]
    ldr d0, [sp, #432]
    add x8, x8, x6, asr       #28
    and x6, x6, #0xfffffff
    umlal v1.2D, v0.2S, v12.2S
    bfi x6, x8, #28, #28
    ldr d0, [sp, #440]
    bfi x5, x6, #8, #56
    asr x8, x8, #28
    umlal v8.2D, v0.2S, v12.2S
    umov x6, v1.d[0]
    umull v0.2D, v7.2S, v5.S[3]
    add x6, x6, x8
    umov x8, v1.d[1]
    ldr q1, [sp, #224]
    add x8, x8, x6, asr       #28
    and x6, x6, #0xfffffff
    umov x9, v8.d[0]
    umlal v0.2D, v3.2S, v6.S[0]
    umlal2 v0.2D, v10.4S, v6.S[1]
    bfi x6, x8, #28, #28
    umlal2 v0.2D, v4.4S, v2.S[2]
    asr x8, x8, #28
    add x8, x9, x8
    mov x6, x6
    umov x9, v8.d[1]
    add x9, x9, x8, asr       #28
    and x8, x8, #0xfffffff
    add v4.2D, v1.2D, v0.2D
    bfi x8, x9, #28, #28
    asr x9, x9, #28
    bfi x6, x8, #56, #8
    lsr x8, x8, #8
    str q4, [sp, #224]
    sub v0.2D, v1.2D, v0.2D
    umull v1.2D, v7.2S, v6.S[1]
    umlal v1.2D, v3.2S, v6.S[2]
    umlal2 v1.2D, v9.4S, v2.S[3]
    ldr q2, [sp, #240]
    add v4.2D, v2.2D, v1.2D
    str q4, [sp, #240]
    sub v1.2D, v2.2D, v1.2D
    umull v2.2D, v7.2S, v6.S[3]
    ushl v4.4S, v3.4S, v11.4S
    umlal v2.2D, v4.2S, v3.S[0]
    ldr q4, [sp, #256]
    add v5.2D, v4.2D, v2.2D
    str q5, [sp, #256]
    sub v2.2D, v4.2D, v2.2D
    ushl v4.4S, v7.4S, v11.4S
    umull v3.2D, v4.2S, v3.S[1]
    ldr d4, [sp, #448]
    umlal v0.2D, v4.2S, v12.2S
    ldr q4, [sp, #272]
    add v5.2D, v4.2D, v3.2D
    umov x10, v0.d[0]
    sub v3.2D, v4.2D, v3.2D
    add x9, x10, x9
    str q5, [sp, #272]
    umov x10, v0.d[1]
    ldr d0, [sp, #456]
    umov x13, v3.d[0]
    add x10, x10, x9, asr       #28
    and x9, x9, #0xfffffff
    bfi x9, x10, #28, #28
    asr x10, x10, #28
    umlal v1.2D, v0.2S, v12.2S
    ldr d0, [sp, #464]
    bfi x8, x9, #48, #16
    lsr x9, x9, #16
    umlal v2.2D, v0.2S, v12.2S
    umov x11, v1.d[0]
    add x10, x11, x10
    umov x11, v1.d[1]
    add x11, x11, x10, asr       #28
    and x10, x10, #0xfffffff
    umov x12, v2.d[0]
    bfi x10, x11, #28, #28
    asr x11, x11, #28
    add x11, x12, x11
    bfi x9, x10, #40, #24
    lsr x10, x10, #24
    umov x12, v2.d[1]
    add x12, x12, x11, asr       #28
    and x11, x11, #0xfffffff
    bfi x11, x12, #28, #28
    asr x12, x12, #28
    bfi x10, x11, #32, #32
    lsr x11, x11, #32
    add x12, x13, x12
    bfi x11, x12, #24, #40
    eor x7, x7, #0x8000000000000000
    asr x7, x7, #16
    movz x12, #117
    mul x7, x7, x12
    add x7, x11, x7, lsl     #6
    movz x4, #58048, lsl #48
    and x4, x4, x7, asr     #63
    lsr x3, x7, #63
    subs x5, x5, x3
    sbcs x6, x6, xzr
    stp x5, x6, [x0, #0]
    sbcs x5, x8, xzr
    sbcs x6, x9, xzr
    stp x5, x6, [x0, #16]
    sbcs x5, x10, xzr
    sbc x6, x7, x4
    stp x5, x6, [x0, #32]

// Square the uncarried input sum and cancel the two individual squares.
    ldr q4, [sp, #352]
    ldr q0, [sp, #288]
    movz x5, #54272
    movk x5, #1, lsl #16
    ldr q5, [sp, #368]
    ldr q1, [sp, #304]
    dup v12.2S, w5
    mov x5, #0x100000000
    ldr q3, [sp, #336]
    ldr q7, [sp, #400]
    dup v11.2D, x5
    mov x5, #0
    ldr q6, [sp, #384]
    add v0.4S, v0.4S, v4.4S
    ldr q2, [sp, #320]
    ldr q15, [sp, #64]
    add v1.4S, v1.4S, v5.4S
    ldr q17, [sp, #80]
    add v3.4S, v3.4S, v7.4S
    ushl v13.4S, v0.4S, v11.4S
    ext v8.16B, v0.16B, v1.16B, #4
    shl v5.4S, v1.4S, #1
    add v2.4S, v2.4S, v6.4S
    umull v14.2D, v13.2S, v0.S[0]
    ushl v16.4S, v8.4S, v11.4S
    ext v10.16B, v2.16B, v3.16B, #4
    shl v4.4S, v0.4S, #1
    ext v9.16B, v1.16B, v2.16B, #4
    shl v7.4S, v3.4S, #1
    sub v14.2D, v14.2D, v15.2D
    umull2 v15.2D, v0.4S, v4.S[0]
    movi v7.16B, #0
    shl v6.4S, v2.4S, #1
    ext v7.16B, v3.16B, v7.16B, #4
    umlal v15.2D, v16.2S, v0.S[1]
    sub v15.2D, v15.2D, v17.2D
    umull v17.2D, v1.2S, v4.S[0]
    umlal2 v17.2D, v8.4S, v4.S[1]
    umlal2 v17.2D, v13.4S, v0.S[2]
    ldr q8, [sp, #96]
    sub v8.2D, v17.2D, v8.2D
    umull2 v13.2D, v1.4S, v4.S[0]
    umlal v13.2D, v9.2S, v4.S[1]
    umlal v13.2D, v1.2S, v4.S[2]
    umlal2 v13.2D, v16.4S, v0.S[3]
    ldr q0, [sp, #112]
    sub v0.2D, v13.2D, v0.2D
    umov x6, v14.d[0]
    umov x7, v14.d[1]
    add x7, x7, x6, lsr     #28
    bfi x5, x6, #32, #28
    str x5, [sp, #416]
    and x5, x7, #0xfffffff
    lsr x6, x7, #28
    umov x7, v15.d[0]
    ldr q13, [sp, #128]
    add x6, x7, x6
    umov x7, v15.d[1]
    bfi x5, x6, #32, #28
    str x5, [sp, #424]
    add x7, x7, x6, lsr       #28
    and x5, x7, #0xfffffff
    lsr x6, x7, #28
    umov x7, v8.d[0]
    add x6, x7, x6
    umov x7, v8.d[1]
    ushl v8.4S, v1.4S, v11.4S
    bfi x5, x6, #32, #28
    str x5, [sp, #432]
    add x7, x7, x6, lsr       #28
    and x5, x7, #0xfffffff
    lsr x6, x7, #28
    umov x7, v0.d[0]
    add x6, x7, x6
    umov x7, v0.d[1]
    umull v0.2D, v2.2S, v4.S[0]
    bfi x5, x6, #32, #28
    add x7, x7, x6, lsr       #28
    str x5, [sp, #440]
    umlal2 v0.2D, v9.4S, v4.S[1]
    and x5, x7, #0xfffffff
    lsr x6, x7, #28
    umlal2 v0.2D, v1.4S, v4.S[2]
    umlal v0.2D, v9.2S, v4.S[3]
    umlal v0.2D, v8.2S, v1.S[0]
    sub v0.2D, v0.2D, v13.2D
    umull2 v13.2D, v2.4S, v4.S[0]
    umlal v13.2D, v10.2S, v4.S[1]
    umlal v13.2D, v2.2S, v4.S[2]
    umlal2 v13.2D, v9.4S, v4.S[3]
    umlal2 v13.2D, v1.4S, v5.S[0]
    ushl v14.4S, v9.4S, v11.4S
    umlal v13.2D, v14.2S, v1.S[1]
    ldr q15, [sp, #144]
    sub v13.2D, v13.2D, v15.2D
    ldr d15, [sp, #416]
    umull v15.2D, v15.2S, v12.2S
    umlal v15.2D, v3.2S, v4.S[0]
    umlal2 v15.2D, v10.4S, v4.S[1]
    umlal2 v15.2D, v2.4S, v4.S[2]
    umlal v15.2D, v10.2S, v4.S[3]
    umlal v15.2D, v2.2S, v5.S[0]
    umlal2 v15.2D, v9.4S, v5.S[1]
    umlal2 v15.2D, v8.4S, v1.S[2]
    ldr q8, [sp, #160]
    sub v8.2D, v15.2D, v8.2D
    umov x7, v0.d[0]
    add x6, x7, x6
    umov x7, v0.d[1]
    ldr d0, [sp, #424]
    bfi x5, x6, #32, #28
    add x7, x7, x6, lsr       #28
    str x5, [sp, #448]
    lsr x6, x7, #28
    and x5, x7, #0xfffffff
    umov x7, v13.d[0]
    umull v0.2D, v0.2S, v12.2S
    add x6, x7, x6
    umov x7, v13.d[1]
    umlal v0.2D, v7.2S, v4.S[1]
    bfi x5, x6, #32, #28
    str x5, [sp, #456]
    add x7, x7, x6, lsr       #28
    umlal v0.2D, v3.2S, v4.S[2]
    umlal2 v0.2D, v10.4S, v4.S[3]
    lsr x6, x7, #28
    and x5, x7, #0xfffffff
    umlal2 v0.2D, v2.4S, v5.S[0]
    umlal v0.2D, v10.2S, v5.S[1]
    str x5, [sp, #464]
    umov x5, v8.d[0]
    add x5, x5, x6
    umov x6, v8.d[1]
    add x6, x6, #0x80000
    add x6, x6, x5, lsr       #28
    and x5, x5, #0xfffffff
    bfi x5, x6, #28, #28
    lsr x6, x6, #28
    lsl x7, x5, #16
    lsr x5, x5, #48
    umlal v0.2D, v2.2S, v5.S[2]
    umlal2 v0.2D, v14.4S, v1.S[3]
    ldr q1, [sp, #176]
    sub v0.2D, v0.2D, v1.2D
    ldr d1, [sp, #432]
    umull v1.2D, v1.2S, v12.2S
    umlal v1.2D, v7.2S, v4.S[3]
    umlal v1.2D, v3.2S, v5.S[0]
    umlal2 v1.2D, v10.4S, v5.S[1]
    umlal2 v1.2D, v2.4S, v5.S[2]
    umlal v1.2D, v10.2S, v5.S[3]
    ushl v4.4S, v2.4S, v11.4S
    umlal v1.2D, v4.2S, v2.S[0]
    ldr q8, [sp, #192]
    sub v1.2D, v1.2D, v8.2D
    ldr d8, [sp, #440]
    umull v8.2D, v8.2S, v12.2S
    umlal v8.2D, v7.2S, v5.S[1]
    umov x8, v0.d[0]
    umlal v8.2D, v3.2S, v5.S[2]
    ldr q13, [sp, #208]
    ushl v9.4S, v10.4S, v11.4S
    umlal2 v8.2D, v10.4S, v5.S[3]
    add x6, x8, x6
    umov x8, v0.d[1]
    umlal2 v8.2D, v2.4S, v6.S[0]
    ldr d0, [sp, #448]
    umlal v8.2D, v9.2S, v2.S[1]
    add x8, x8, x6, lsr       #28
    and x6, x6, #0xfffffff
    bfi x6, x8, #28, #28
    lsr x8, x8, #28
    umull v0.2D, v0.2S, v12.2S
    bfi x5, x6, #8, #56
    umov x6, v1.d[0]
    sub v8.2D, v8.2D, v13.2D
    add x6, x6, x8
    umlal v0.2D, v7.2S, v5.S[3]
    umov x8, v1.d[1]
    umov x9, v8.d[0]
    add x8, x8, x6, lsr       #28
    and x6, x6, #0xfffffff
    bfi x6, x8, #28, #28
    lsr x8, x8, #28
    add x8, x9, x8
    umov x9, v8.d[1]
    mov x6, x6
    add x9, x9, x8, lsr       #28
    and x8, x8, #0xfffffff
    bfi x8, x9, #28, #28
    lsr x9, x9, #28
    bfi x6, x8, #56, #8
    lsr x8, x8, #8
    umlal v0.2D, v3.2S, v6.S[0]
    umlal2 v0.2D, v10.4S, v6.S[1]
    umlal2 v0.2D, v4.4S, v2.S[2]
    ldr q1, [sp, #224]
    sub v0.2D, v0.2D, v1.2D
    ldr d1, [sp, #456]
    umull v1.2D, v1.2S, v12.2S
    umlal v1.2D, v7.2S, v6.S[1]
    umlal v1.2D, v3.2S, v6.S[2]
    umlal2 v1.2D, v9.4S, v2.S[3]
    ldr q2, [sp, #240]
    sub v1.2D, v1.2D, v2.2D
    ldr d2, [sp, #464]
    umull v2.2D, v2.2S, v12.2S
    umlal v2.2D, v7.2S, v6.S[3]
    ushl v4.4S, v3.4S, v11.4S
    umlal v2.2D, v4.2S, v3.S[0]
    ldr q4, [sp, #256]
    umov x10, v0.d[0]
    umov x11, v1.d[0]
    add x9, x10, x9
    umov x10, v0.d[1]
    sub v2.2D, v2.2D, v4.2D
    add x10, x10, x9, lsr       #28
    and x9, x9, #0xfffffff
    ushl v4.4S, v7.4S, v11.4S
    bfi x9, x10, #28, #28
    umov x12, v2.d[0]
    lsr x10, x10, #28
    umull v3.2D, v4.2S, v3.S[1]
    add x10, x11, x10
    ldr q4, [sp, #272]
    umov x11, v1.d[1]
    bfi x8, x9, #48, #16
    lsr x9, x9, #16
    add x11, x11, x10, lsr       #28
    and x10, x10, #0xfffffff
    bfi x10, x11, #28, #28
    lsr x11, x11, #28
    sub v3.2D, v3.2D, v4.2D
    add x11, x12, x11
    bfi x9, x10, #40, #24
    umov x12, v2.d[1]
    umov x13, v3.d[0]
    lsr x10, x10, #24
    add x12, x12, x11, lsr       #28
    and x11, x11, #0xfffffff
    bfi x11, x12, #28, #28
    lsr x12, x12, #28
    bfi x10, x11, #32, #32
    lsr x11, x11, #32
    add x12, x13, x12
    bfi x11, x12, #24, #40
    eor x7, x7, #0x8000000000000000
    asr x7, x7, #16
    movz x12, #117
    mul x7, x7, x12
    add x7, x11, x7, lsl     #6
    movz x4, #58048, lsl #48
    and x4, x4, x7, asr     #63
    lsr x3, x7, #63
    subs x5, x5, x3
    sbcs x6, x6, xzr
    stp x5, x6, [x0, #48]
    sbcs x5, x8, xzr
    sbcs x6, x9, xzr
    stp x5, x6, [x0, #64]
    sbcs x5, x10, xzr
    sbc x6, x7, x4
    stp x5, x6, [x0, #80]
    ldp d8, d9, [sp, #0]
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    add sp, sp, #480
    ret
#if defined(__ELF__)
.size CDECL(fp2_sqr), .-CDECL(fp2_sqr)
#endif

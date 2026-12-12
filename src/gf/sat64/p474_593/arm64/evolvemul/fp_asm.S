// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cesare Huang
// EvolveMul Cortex-A76 kernels. Source archive hashes are listed per function.
// p = 593 * 2^474 - 1, R = 2^512. Coefficients use 8 little-endian 64-bit limbs.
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

// gf/593t2p474m1/fp/montmul/ucano_ucano/single/opt/__7.opt.71930a6eeb474296.s
// SHA-256 71930a6eeb474296c1542747477155f562b84b92829a9e3c6e89878d72ffb5e4
// Stack frame: 176 bytes.
.p2align 4
.global CDECL(fp_mul)
#if defined(__ELF__)
.type CDECL(fp_mul), %function
#endif
CDECL(fp_mul):
    sub sp, sp, #176
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    mvni v0.4S, #224, lsl #24
    ldr q2, [x1, #16]
    ldr q1, [x1, #0]
    ldr q7, [x2, #16]
    ext v3.16B, v1.16B, v2.16B, #7
    ushr v3.2D, v3.2D, #2
    zip1 v3.2D, v1.2D, v3.2D
    ext v1.16B, v1.16B, v2.16B, #14
    ushr v4.2D, v3.2D, #29
    ushr v1.2D, v1.2D, #4
    trn1 v3.4S, v3.4S, v4.4S
    ldr q4, [x1, #32]
    ext v5.16B, v2.16B, v4.16B, #5
    ext v2.16B, v2.16B, v4.16B, #13
    ushr v5.2D, v5.2D, #6
    zip1 v1.2D, v1.2D, v5.2D
    ldr q5, [x1, #48]
    ext v6.16B, v4.16B, v5.16B, #4
    ext v4.16B, v4.16B, v5.16B, #11
    ushr v6.2D, v6.2D, #2
    ushr v4.2D, v4.2D, #4
    zip1 v2.2D, v2.2D, v6.2D
    movi v6.16B, #0
    ext v5.16B, v5.16B, v6.16B, #2
    ushr v6.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v6.4S
    ushr v5.2D, v5.2D, #6
    ldr q6, [x2, #0]
    zip1 v4.2D, v4.2D, v5.2D
    ushr v5.2D, v1.2D, #29
    ext v8.16B, v6.16B, v7.16B, #7
    and v2.16B, v2.16B, v0.16B
    trn1 v1.4S, v1.4S, v5.4S
    ushr v5.2D, v4.2D, #29
    ushr v8.2D, v8.2D, #2
    trn1 v4.4S, v4.4S, v5.4S
    and v1.16B, v1.16B, v0.16B
    zip1 v8.2D, v6.2D, v8.2D
    and v3.16B, v3.16B, v0.16B
    and v0.16B, v4.16B, v0.16B
    ldr d4, [x1, #56]
    ushr v9.2D, v8.2D, #29
    mvni v5.4S, #224, lsl #24
    trn1 v8.4S, v8.4S, v9.4S
    ushr v4.2D, v4.2D, #16
    ldr q9, [x2, #32]
    and v8.16B, v8.16B, v5.16B
    ext v6.16B, v6.16B, v7.16B, #14
    ext v10.16B, v7.16B, v9.16B, #5
    ushr v6.2D, v6.2D, #4
    ushr v10.2D, v10.2D, #6
    zip1 v6.2D, v6.2D, v10.2D
    ushr v10.2D, v6.2D, #29
    trn1 v6.4S, v6.4S, v10.4S
    and v6.16B, v6.16B, v5.16B
    ext v7.16B, v7.16B, v9.16B, #13
    ldr q10, [x2, #48]
    ext v11.16B, v9.16B, v10.16B, #4
    ushr v11.2D, v11.2D, #2
    zip1 v7.2D, v7.2D, v11.2D
    ushr v11.2D, v7.2D, #29
    trn1 v7.4S, v7.4S, v11.4S
    and v7.16B, v7.16B, v5.16B
    ext v9.16B, v9.16B, v10.16B, #11
    movi v11.16B, #0
    ext v10.16B, v10.16B, v11.16B, #2
    ushr v9.2D, v9.2D, #4
    ushr v10.2D, v10.2D, #6
    zip1 v9.2D, v9.2D, v10.2D
    ushr v10.2D, v9.2D, #29
    trn1 v9.4S, v9.4S, v10.4S
    and v5.16B, v9.16B, v5.16B
    ldr d9, [x2, #56]
    ushr v9.2D, v9.2D, #16
    movi v10.16B, #0
    ext v10.16B, v10.16B, v3.16B, #12
    ext v11.16B, v3.16B, v1.16B, #4
    ext v12.16B, v1.16B, v2.16B, #4
    ext v13.16B, v2.16B, v0.16B, #4
    ext v14.16B, v0.16B, v4.16B, #4
    movz x5, #17408
    movk x5, #9, lsl #16
    dup v15.2S, w5
    umull v16.2D, v3.2S, v8.S[0]
    umull2 v17.2D, v3.4S, v8.S[0]
    umull v18.2D, v1.2S, v8.S[0]
    umlal v16.2D, v10.2S, v8.S[1]
    umlal v17.2D, v11.2S, v8.S[1]
    umlal2 v18.2D, v11.4S, v8.S[1]
    umlal2 v18.2D, v3.4S, v8.S[2]
    umov x6, v16.d[1]
    umlal v17.2D, v3.2S, v8.S[2]
    umov x5, v16.d[0]
    umull2 v16.2D, v1.4S, v8.S[0]
    umlal v17.2D, v10.2S, v8.S[3]
    umlal v18.2D, v11.2S, v8.S[3]
    add x6, x6, x5, lsr         #29
    umlal v16.2D, v12.2S, v8.S[1]
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    umlal v16.2D, v1.2S, v8.S[2]
    str x5, [sp, #112]
    lsr x6, x6, #29
    umov x5, v17.d[0]
    umlal v18.2D, v3.2S, v6.S[0]
    add x5, x5, x6
    umlal2 v16.2D, v11.4S, v8.S[3]
    umov x6, v17.d[1]
    umlal2 v16.2D, v3.4S, v6.S[0]
    umlal v16.2D, v11.2S, v6.S[1]
    add x6, x6, x5, lsr             #29
    and x5, x5, #0x1fffffff
    umull v17.2D, v2.2S, v8.S[0]
    umlal v16.2D, v3.2S, v6.S[2]
    bfi x5, x6, #32, #29
    str x5, [sp, #120]
    umlal v18.2D, v10.2S, v6.S[1]
    lsr x6, x6, #29
    umlal2 v17.2D, v12.4S, v8.S[1]
    umlal2 v17.2D, v1.4S, v8.S[2]
    umlal v17.2D, v12.2S, v8.S[3]
    umlal v17.2D, v1.2S, v6.S[0]
    umov x5, v18.d[0]
    umlal2 v17.2D, v11.4S, v6.S[1]
    umlal2 v17.2D, v3.4S, v6.S[2]
    umlal v17.2D, v11.2S, v6.S[3]
    add x5, x5, x6
    umlal v17.2D, v3.2S, v7.S[0]
    umov x6, v18.d[1]
    umull2 v18.2D, v2.4S, v8.S[0]
    add x6, x6, x5, lsr             #29
    and x5, x5, #0x1fffffff
    umlal v17.2D, v10.2S, v7.S[1]
    umlal v16.2D, v10.2S, v6.S[3]
    bfi x5, x6, #32, #29
    umlal v18.2D, v13.2S, v8.S[1]
    lsr x6, x6, #29
    str x5, [sp, #128]
    umlal v18.2D, v2.2S, v8.S[2]
    umlal2 v18.2D, v12.4S, v8.S[3]
    umlal2 v18.2D, v1.4S, v6.S[0]
    umlal v18.2D, v12.2S, v6.S[1]
    umlal v18.2D, v1.2S, v6.S[2]
    umlal2 v18.2D, v11.4S, v6.S[3]
    umlal2 v18.2D, v3.4S, v7.S[0]
    umlal v18.2D, v11.2S, v7.S[1]
    umlal v18.2D, v3.2S, v7.S[2]
    umlal v18.2D, v10.2S, v7.S[3]
    umov x5, v16.d[0]
    add x5, x5, x6
    umov x6, v16.d[1]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #136]
    umov x5, v17.d[0]
    add x5, x5, x6
    umov x6, v17.d[1]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #144]
    umov x5, v18.d[0]
    add x5, x5, x6
    umov x6, v18.d[1]
    umull v16.2D, v0.2S, v8.S[0]
    umull2 v17.2D, v0.4S, v8.S[0]
    add x6, x6, x5, lsr         #29
    and x5, x5, #0x1fffffff
    umlal2 v16.2D, v13.4S, v8.S[1]
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    umlal2 v16.2D, v2.4S, v8.S[2]
    str x5, [sp, #152]
    umlal v16.2D, v13.2S, v8.S[3]
    umlal v16.2D, v2.2S, v6.S[0]
    umlal2 v16.2D, v12.4S, v6.S[1]
    umlal2 v16.2D, v1.4S, v6.S[2]
    umlal v16.2D, v12.2S, v6.S[3]
    umlal v16.2D, v1.2S, v7.S[0]
    umlal2 v16.2D, v11.4S, v7.S[1]
    umlal2 v16.2D, v3.4S, v7.S[2]
    umlal v16.2D, v11.2S, v7.S[3]
    umlal v16.2D, v3.2S, v5.S[0]
    umlal v16.2D, v10.2S, v5.S[1]
    umlal v17.2D, v14.2S, v8.S[1]
    umlal v17.2D, v0.2S, v8.S[2]
    umlal2 v17.2D, v13.4S, v8.S[3]
    umlal2 v17.2D, v2.4S, v6.S[0]
    umlal v17.2D, v13.2S, v6.S[1]
    umlal v17.2D, v2.2S, v6.S[2]
    umlal2 v17.2D, v12.4S, v6.S[3]
    umlal2 v17.2D, v1.4S, v7.S[0]
    umlal v17.2D, v12.2S, v7.S[1]
    umlal v17.2D, v1.2S, v7.S[2]
    umlal2 v17.2D, v11.4S, v7.S[3]
    umlal2 v17.2D, v3.4S, v5.S[0]
    umov x5, v16.d[0]
    umlal v17.2D, v11.2S, v5.S[1]
    umlal v17.2D, v3.2S, v5.S[2]
    umlal v17.2D, v10.2S, v5.S[3]
    add x5, x5, x6
    umov x6, v16.d[1]
    ldr d16, [sp, #112]
    umull v10.2D, v4.2S, v8.S[0]
    add x6, x6, x5, lsr           #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    umlal2 v10.2D, v14.4S, v8.S[1]
    str x5, [sp, #160]
    umlal2 v10.2D, v0.4S, v8.S[2]
    umov x5, v17.d[0]
    umlal v10.2D, v14.2S, v8.S[3]
    add x5, x5, x6
    umlal v10.2D, v0.2S, v6.S[0]
    umov x6, v17.d[1]
    umlal2 v10.2D, v13.4S, v6.S[1]
    add x6, x6, x5, lsr           #29
    and x5, x5, #0x1fffffff
    umlal2 v10.2D, v2.4S, v6.S[2]
    umlal v10.2D, v13.2S, v6.S[3]
    bfi x5, x6, #32, #29
    umlal v10.2D, v2.2S, v7.S[0]
    str x5, [sp, #168]
    lsr x6, x6, #29
    umlal2 v10.2D, v12.4S, v7.S[1]
    umlal2 v10.2D, v1.4S, v7.S[2]
    umlal v10.2D, v12.2S, v7.S[3]
    umlal v10.2D, v1.2S, v5.S[0]
    umlal2 v10.2D, v11.4S, v5.S[1]
    umlal2 v10.2D, v3.4S, v5.S[2]
    umlal v10.2D, v11.2S, v5.S[3]
    umlal v10.2D, v3.2S, v9.S[0]
    umlal v10.2D, v16.2S, v15.2S
    umov x5, v10.d[0]
    add x5, x5, x6
    umov x6, v10.d[1]
    umull v10.2D, v4.2S, v8.S[2]
    add x6, x6, #0x40000
    add x7, x5, x6, lsl           #29
    add x5, x6, x5, lsr           #29
    lsl x6, x7, #16
    lsr x5, x5, #29
    lsr x7, x7, #48
    umlal2 v10.2D, v14.4S, v8.S[3]
    umlal2 v10.2D, v0.4S, v6.S[0]
    umlal v10.2D, v14.2S, v6.S[1]
    umlal v10.2D, v0.2S, v6.S[2]
    umlal2 v10.2D, v13.4S, v6.S[3]
    umlal2 v10.2D, v2.4S, v7.S[0]
    umlal v10.2D, v13.2S, v7.S[1]
    umlal v10.2D, v2.2S, v7.S[2]
    umlal2 v10.2D, v12.4S, v7.S[3]
    umlal2 v10.2D, v1.4S, v5.S[0]
    umlal v10.2D, v12.2S, v5.S[1]
    umlal v10.2D, v1.2S, v5.S[2]
    umlal2 v10.2D, v11.4S, v5.S[3]
    umull v8.2D, v4.2S, v6.S[2]
    umlal2 v10.2D, v3.4S, v9.S[0]
    umull v3.2D, v4.2S, v6.S[0]
    umlal2 v8.2D, v14.4S, v6.S[3]
    umlal2 v8.2D, v0.4S, v7.S[0]
    umlal2 v3.2D, v14.4S, v6.S[1]
    umlal2 v3.2D, v0.4S, v6.S[2]
    umlal v3.2D, v14.2S, v6.S[3]
    umlal v8.2D, v14.2S, v7.S[1]
    umlal v8.2D, v0.2S, v7.S[2]
    umlal2 v8.2D, v13.4S, v7.S[3]
    umlal2 v8.2D, v2.4S, v5.S[0]
    umlal v8.2D, v13.2S, v5.S[1]
    umlal v8.2D, v2.2S, v5.S[2]
    umlal2 v8.2D, v12.4S, v5.S[3]
    umlal2 v8.2D, v1.4S, v9.S[0]
    umlal v3.2D, v0.2S, v7.S[0]
    umlal2 v3.2D, v13.4S, v7.S[1]
    umlal2 v3.2D, v2.4S, v7.S[2]
    umlal v3.2D, v13.2S, v7.S[3]
    umlal v3.2D, v2.2S, v5.S[0]
    umlal2 v3.2D, v12.4S, v5.S[1]
    umlal2 v3.2D, v1.4S, v5.S[2]
    umlal v3.2D, v12.2S, v5.S[3]
    umlal v3.2D, v1.2S, v9.S[0]
    ldr d1, [sp, #120]
    umlal v10.2D, v1.2S, v15.2S
    ldr d1, [sp, #128]
    umov x8, v10.d[0]
    umlal v3.2D, v1.2S, v15.2S
    add x5, x8, x5
    umov x8, v10.d[1]
    add x9, x5, x8, lsl         #29
    add x5, x8, x5, lsr         #29
    bfi x7, x9, #10, #54
    lsr x8, x9, #54
    lsr x5, x5, #29
    umov x9, v3.d[0]
    add x5, x9, x5
    ldr d1, [sp, #136]
    umov x9, v3.d[1]
    ldr d6, [sp, #144]
    umull v3.2D, v4.2S, v7.S[2]
    add x10, x5, x9, lsl           #29
    add x5, x9, x5, lsr           #29
    umlal2 v3.2D, v14.4S, v7.S[3]
    bfi x8, x10, #4, #58
    umlal v8.2D, v1.2S, v15.2S
    lsr x5, x5, #29
    umull v1.2D, v4.2S, v7.S[0]
    umlal2 v3.2D, v0.4S, v5.S[0]
    umlal v3.2D, v14.2S, v5.S[1]
    umov x9, v8.d[0]
    umlal2 v1.2D, v14.4S, v7.S[1]
    umlal2 v1.2D, v0.4S, v7.S[2]
    umlal v1.2D, v14.2S, v7.S[3]
    umlal v1.2D, v0.2S, v5.S[0]
    umlal2 v1.2D, v13.4S, v5.S[1]
    add x5, x9, x5
    umov x9, v8.d[1]
    umlal2 v1.2D, v2.4S, v5.S[2]
    add x10, x5, x9, lsl           #29
    umlal v1.2D, v13.2S, v5.S[3]
    add x5, x9, x5, lsr           #29
    umlal v1.2D, v2.2S, v9.S[0]
    umlal v1.2D, v6.2S, v15.2S
    lsr x9, x10, #2
    umlal v3.2D, v0.2S, v5.S[2]
    bfi x8, x10, #62, #2
    umlal2 v3.2D, v13.4S, v5.S[3]
    umlal2 v3.2D, v2.4S, v9.S[0]
    umull v2.2D, v4.2S, v5.S[0]
    umov x10, v1.d[0]
    lsr x5, x5, #29
    add x5, x10, x5
    umov x10, v1.d[1]
    ldr d1, [sp, #152]
    umlal2 v2.2D, v14.4S, v5.S[1]
    add x11, x5, x10, lsl             #29
    umlal2 v2.2D, v0.4S, v5.S[2]
    add x5, x10, x5, lsr             #29
    umlal v2.2D, v14.2S, v5.S[3]
    lsr x10, x11, #8
    umlal v2.2D, v0.2S, v9.S[0]
    umlal v3.2D, v1.2S, v15.2S
    bfi x9, x11, #56, #8
    ldr d1, [sp, #160]
    lsr x5, x5, #29
    umlal v2.2D, v1.2S, v15.2S
    umov x11, v3.d[0]
    umull v1.2D, v4.2S, v5.S[2]
    add x5, x11, x5
    umov x11, v3.d[1]
    add x12, x5, x11, lsl         #29
    add x5, x11, x5, lsr         #29
    lsr x11, x12, #14
    bfi x10, x12, #50, #14
    umov x12, v2.d[0]
    lsr x5, x5, #29
    add x5, x12, x5
    umov x12, v2.d[1]
    ldr d2, [sp, #168]
    add x13, x5, x12, lsl         #29
    umlal2 v1.2D, v14.4S, v5.S[3]
    add x5, x12, x5, lsr         #29
    umlal2 v1.2D, v0.4S, v9.S[0]
    bfi x11, x13, #44, #20
    lsr x12, x13, #20
    umlal v1.2D, v2.2S, v15.2S
    lsr x5, x5, #29
    umull v0.2D, v4.2S, v9.S[0]
    umov x13, v1.d[0]
    add x5, x13, x5
    umov x13, v1.d[1]
    add x14, x5, x13, lsl         #29
    add x5, x13, x5, lsr         #29
    bfi x12, x14, #38, #26
    lsr x5, x5, #29
    lsr x13, x14, #26
    umov x14, v0.d[0]
    add x5, x14, x5
    bfi x13, x5, #32, #32
    lsr x5, x5, #32
    subs x14, x7, #1
    sbcs x15, x8, xzr
    sbcs x16, x9, xzr
    sbcs x17, x10, xzr
    cset x19, cc
    eor x6, x6, #0x8000000000000000
    asr x6, x6, #16
    add x20, x6, x6, lsl       #3
    add x20, x6, x20, lsl       #2
    add x6, x6, x20, lsl       #4
    asr x20, x6, #22
    adds x6, x13, x6, lsl       #42
    adc x5, x5, x20
    movz x4, #48128, lsl #16
    movk x4, #65526, lsl #32
    movk x4, #65535, lsl #48
    lsr x3, x5, #63
    and x4, x4, x5, asr           #63
    and x13, x19, x3
    cmp x3, #0
    csel x7, x14, x7, ne
    csel x8, x15, x8, ne
    csel x9, x16, x9, ne
    stp x7, x8, [x0, #0]
    csel x10, x17, x10, ne
    subs x7, x11, x13
    stp x9, x10, [x0, #16]
    sbcs x8, x12, xzr
    stp x7, x8, [x0, #32]
    sbcs x6, x6, xzr
    sbc x5, x5, x4
    stp x6, x5, [x0, #48]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #176
    ret
#if defined(__ELF__)
.size CDECL(fp_mul), .-CDECL(fp_mul)
#endif

// gf/593t2p474m1/fp/montsqr/ucano_ucano/single/opt/__10.opt.1e2480f9c38f585b.s
// SHA-256 1e2480f9c38f585bc21dbd2d7218e5dabe87b85148961094920d66ca2cb85625
// Stack frame: 176 bytes.
.p2align 4
.global CDECL(fp_sqr)
#if defined(__ELF__)
.type CDECL(fp_sqr), %function
#endif
CDECL(fp_sqr):
    sub sp, sp, #176
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    movi v23.16B, #0
    mvni v13.4S, #224, lsl #24
    ldr d29, [x1, #50]
    ldr d2, [x1, #36]
    ldr d8, [x1, #43]
    ldr d10, [x1, #14]
    ext v17.16B, v23.16B, v23.16B, #1
    ldr d20, [x1, #21]
    ldr d26, [x1, #29]
    ldr q7, [x1, #48]
    ldr d5, [x1, #7]
    ushr v2.2D, v2.2D, #2
    ushr v6.2D, v10.2D, #4
    zip1 v18.2D, v26.2D, v2.2D
    ldr d2, [x1, #0]
    ushr v20.2D, v20.2D, #6
    ushr v1.2D, v17.2D, #2
    ext v25.16B, v7.16B, v23.16B, #10
    zip1 v21.2D, v6.2D, v20.2D
    ushr v10.2D, v18.2D, #29
    zip1 v6.2D, v25.2D, v1.2D
    ushr v28.2D, v5.2D, #2
    ushr v16.2D, v29.2D, #6
    trn1 v3.4S, v18.4S, v10.4S
    ushr v10.2D, v8.2D, #4
    zip1 v25.2D, v2.2D, v28.2D
    and v3.16B, v3.16B, v13.16B
    ushr v2.2D, v21.2D, #29
    zip1 v26.2D, v10.2D, v16.2D
    ushr v11.2D, v25.2D, #29
    trn1 v2.4S, v21.4S, v2.4S
    ushr v27.2D, v6.2D, #29
    trn1 v25.4S, v25.4S, v11.4S
    ushr v29.2D, v26.2D, #29
    trn1 v16.4S, v6.4S, v27.4S
    and v2.16B, v2.16B, v13.16B
    trn1 v26.4S, v26.4S, v29.4S
    and v1.16B, v25.16B, v13.16B
    and v0.16B, v16.16B, v13.16B
    shl v6.4S, v2.4S, #1
    shl v5.4S, v1.4S, #1
    and v4.16B, v26.16B, v13.16B
    shl v7.4S, v3.4S, #1
    shl v8.4S, v4.4S, #1
    ext v9.16B, v1.16B, v2.16B, #4
    ext v10.16B, v2.16B, v3.16B, #4
    ext v11.16B, v3.16B, v4.16B, #4
    ext v12.16B, v4.16B, v0.16B, #4
    mov x5, #0x100000000
    dup v13.2D, x5
    movz x5, #17408
    movk x5, #9, lsl #16
    dup v14.2S, w5
    ushl v15.4S, v1.4S, v13.4S
    umull v16.2D, v15.2S, v1.S[0]
    umull2 v17.2D, v1.4S, v5.S[0]
    ushl v18.4S, v9.4S, v13.4S
    umlal v17.2D, v18.2S, v1.S[1]
    umov x5, v16.d[0]
    umov x6, v16.d[1]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #112]
    umov x5, v17.d[0]
    umull v16.2D, v2.2S, v5.S[0]
    add x5, x5, x6
    umov x6, v17.d[1]
    umlal2 v16.2D, v9.4S, v5.S[1]
    umlal2 v16.2D, v15.4S, v1.S[2]
    add x6, x6, x5, lsr         #29
    and x5, x5, #0x1fffffff
    lsr x8, x6, #29
    bfi x5, x6, #32, #29
    ushl v9.4S, v2.4S, v13.4S
    umull2 v20.2D, v2.4S, v5.S[0]
    umull2 v15.2D, v3.4S, v5.S[0]
    umov x16, v16.d[1]
    str x5, [sp, #120]
    umull v26.2D, v3.2S, v5.S[0]
    umov x19, v16.d[0]
    umlal v20.2D, v10.2S, v5.S[1]
    ushl v16.4S, v10.4S, v13.4S
    add x19, x19, x8
    umlal v20.2D, v2.2S, v5.S[2]
    umlal2 v20.2D, v18.4S, v1.S[3]
    add x16, x16, x19, lsr             #29
    and x5, x19, #0x1fffffff
    umlal2 v26.2D, v10.4S, v5.S[1]
    umlal2 v26.2D, v2.4S, v5.S[2]
    lsr x6, x16, #29
    bfi x5, x16, #32, #29
    umlal v26.2D, v10.2S, v5.S[3]
    str x5, [sp, #128]
    umlal v26.2D, v9.2S, v2.S[0]
    umov x5, v20.d[0]
    umlal v15.2D, v11.2S, v5.S[1]
    umov x16, v20.d[1]
    add x5, x5, x6
    umlal v15.2D, v3.2S, v5.S[2]
    add x6, x16, x5, lsr             #29
    and x8, x5, #0x1fffffff
    umlal2 v15.2D, v10.4S, v5.S[3]
    umov x16, v26.d[0]
    umlal2 v15.2D, v2.4S, v6.S[0]
    bfi x8, x6, #32, #29
    umlal v15.2D, v16.2S, v2.S[1]
    umov x19, v26.d[1]
    lsr x6, x6, #29
    str x8, [sp, #136]
    add x16, x16, x6
    and x5, x16, #0x1fffffff
    add x6, x19, x16, lsr           #29
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #144]
    umov x5, v15.d[0]
    add x5, x5, x6
    umov x6, v15.d[1]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #152]
    umull v1.2D, v4.2S, v5.S[0]
    umlal2 v1.2D, v11.4S, v5.S[1]
    umlal2 v1.2D, v3.4S, v5.S[2]
    umlal v1.2D, v11.2S, v5.S[3]
    umlal v1.2D, v3.2S, v6.S[0]
    umlal2 v1.2D, v10.4S, v6.S[1]
    umlal2 v1.2D, v9.4S, v2.S[2]
    umull2 v9.2D, v4.4S, v5.S[0]
    umlal v9.2D, v12.2S, v5.S[1]
    umov x5, v1.d[0]
    umlal v9.2D, v4.2S, v5.S[2]
    add x5, x5, x6
    umov x6, v1.d[1]
    umlal2 v9.2D, v11.4S, v5.S[3]
    ldr d1, [sp, #112]
    umlal2 v9.2D, v3.4S, v6.S[0]
    add x6, x6, x5, lsr         #29
    umlal v9.2D, v11.2S, v6.S[1]
    and x5, x5, #0x1fffffff
    umlal v9.2D, v3.2S, v6.S[2]
    bfi x5, x6, #32, #29
    ldr d10, [sp, #120]
    lsr x23, x6, #29
    str x5, [sp, #160]
    umull v1.2D, v1.2S, v14.2S
    umlal2 v9.2D, v16.4S, v2.S[3]
    ushl v2.4S, v3.4S, v13.4S
    umlal v1.2D, v0.2S, v5.S[0]
    umlal2 v1.2D, v12.4S, v5.S[1]
    umov x5, v9.d[0]
    umlal2 v1.2D, v4.4S, v5.S[2]
    umov x6, v9.d[1]
    umull v9.2D, v10.2S, v14.2S
    umlal v1.2D, v12.2S, v5.S[3]
    add x16, x5, x23
    add x19, x6, x16, lsr             #29
    and x5, x16, #0x1fffffff
    umlal v1.2D, v4.2S, v6.S[0]
    umlal2 v1.2D, v11.4S, v6.S[1]
    bfi x5, x19, #32, #29
    lsr x6, x19, #29
    umlal2 v1.2D, v3.4S, v6.S[2]
    str x5, [sp, #168]
    umlal v1.2D, v11.2S, v6.S[3]
    umlal v1.2D, v2.2S, v3.S[0]
    umlal v9.2D, v0.2S, v5.S[2]
    umlal2 v9.2D, v12.4S, v5.S[3]
    ushl v5.4S, v11.4S, v13.4S
    umlal2 v9.2D, v4.4S, v6.S[0]
    umlal v9.2D, v12.2S, v6.S[1]
    umov x5, v1.d[0]
    umov x12, v1.d[1]
    umlal v9.2D, v4.2S, v6.S[2]
    add x5, x5, x6
    umlal2 v9.2D, v11.4S, v6.S[3]
    add x19, x12, #0x40000
    umlal2 v9.2D, v3.4S, v7.S[0]
    add x16, x19, x5, lsr           #29
    umlal v9.2D, v5.2S, v3.S[1]
    add x19, x5, x19, lsl           #29
    lsr x5, x16, #29
    lsr x7, x19, #48
    lsl x6, x19, #16
    umov x8, v9.d[0]
    add x5, x8, x5
    umov x8, v9.d[1]
    add x9, x5, x8, lsl         #29
    ldr d1, [sp, #128]
    add x5, x8, x5, lsr         #29
    lsr x8, x9, #54
    bfi x7, x9, #10, #54
    lsr x5, x5, #29
    umull v1.2D, v1.2S, v14.2S
    umlal v1.2D, v0.2S, v6.S[0]
    umlal2 v1.2D, v12.4S, v6.S[1]
    umlal2 v1.2D, v4.4S, v6.S[2]
    umlal v1.2D, v12.2S, v6.S[3]
    umlal v1.2D, v4.2S, v7.S[0]
    umlal2 v1.2D, v11.4S, v7.S[1]
    umlal2 v1.2D, v2.4S, v3.S[2]
    ldr d2, [sp, #136]
    umull v2.2D, v2.2S, v14.2S
    umov x9, v1.d[0]
    add x5, x9, x5
    umov x9, v1.d[1]
    ldr d1, [sp, #144]
    umlal v2.2D, v0.2S, v6.S[2]
    umlal2 v2.2D, v12.4S, v6.S[3]
    add x10, x5, x9, lsl         #29
    add x5, x9, x5, lsr         #29
    umlal2 v2.2D, v4.4S, v7.S[0]
    bfi x8, x10, #4, #58
    umlal v2.2D, v12.2S, v7.S[1]
    lsr x5, x5, #29
    umlal v2.2D, v4.2S, v7.S[2]
    ldr d6, [sp, #152]
    eor x6, x6, #0x8000000000000000
    umlal2 v2.2D, v5.4S, v3.S[3]
    ushl v5.4S, v12.4S, v13.4S
    asr x6, x6, #16
    umull v10.2D, v1.2S, v14.2S
    ldr d1, [sp, #160]
    add x14, x6, x6, lsl             #3
    umull v3.2D, v6.2S, v14.2S
    umov x9, v2.d[0]
    umlal v10.2D, v0.2S, v7.S[0]
    umov x16, v2.d[1]
    umlal2 v10.2D, v12.4S, v7.S[1]
    ushl v2.4S, v4.4S, v13.4S
    umlal2 v10.2D, v4.4S, v7.S[2]
    add x17, x9, x5
    add x10, x17, x16, lsl             #29
    umlal v10.2D, v12.2S, v7.S[3]
    add x5, x16, x17, lsr             #29
    umlal v10.2D, v2.2S, v4.S[0]
    bfi x8, x10, #62, #2
    lsr x9, x10, #2
    umlal v3.2D, v0.2S, v7.S[2]
    lsr x5, x5, #29
    umlal2 v3.2D, v12.4S, v7.S[3]
    umlal2 v3.2D, v4.4S, v8.S[0]
    umov x16, v10.d[0]
    umlal v3.2D, v5.2S, v4.S[1]
    umov x10, v10.d[1]
    add x12, x16, x5
    add x5, x10, x12, lsr           #29
    add x19, x12, x10, lsl           #29
    umov x11, v3.d[0]
    umov x16, v3.d[1]
    lsr x5, x5, #29
    add x13, x11, x5
    bfi x9, x19, #56, #8
    add x12, x13, x16, lsl             #29
    lsr x10, x19, #8
    add x5, x16, x13, lsr             #29
    bfi x10, x12, #50, #14
    lsr x11, x12, #14
    add x14, x6, x14, lsl         #2
    lsr x5, x5, #29
    add x6, x6, x14, lsl         #4
    umull v1.2D, v1.2S, v14.2S
    umlal v1.2D, v0.2S, v8.S[0]
    umlal2 v1.2D, v12.4S, v8.S[1]
    umlal2 v1.2D, v2.4S, v4.S[2]
    ldr d2, [sp, #168]
    umov x12, v1.d[0]
    umull v2.2D, v2.2S, v14.2S
    add x5, x12, x5
    umov x12, v1.d[1]
    umlal v2.2D, v0.2S, v8.S[2]
    ushl v1.4S, v0.4S, v13.4S
    add x13, x5, x12, lsl         #29
    umlal2 v2.2D, v5.4S, v4.S[3]
    umull v0.2D, v1.2S, v0.S[0]
    add x5, x12, x5, lsr         #29
    bfi x11, x13, #44, #20
    lsr x5, x5, #29
    lsr x12, x13, #20
    umov x13, v2.d[0]
    add x5, x13, x5
    umov x13, v2.d[1]
    add x14, x5, x13, lsl         #29
    add x5, x13, x5, lsr         #29
    bfi x12, x14, #38, #26
    lsr x13, x14, #26
    umov x14, v0.d[0]
    lsr x5, x5, #29
    add x5, x14, x5
    bfi x13, x5, #32, #32
    lsr x5, x5, #32
    asr x14, x6, #22
    adds x6, x13, x6, lsl             #42
    movz x4, #48128, lsl #16
    orr x13, x7, x8
    movk x4, #65526, lsl #32
    adc x5, x5, x14
    movk x4, #65535, lsl #48
    cmp x13, #0
    and x4, x4, x5, asr           #63
    lsr x3, x5, #63
    csel x13, x3, xzr, eq
    subs x7, x7, x3
    sbc x8, x8, xzr
    subs x16, x9, x13
    stp x7, x8, [x0, #0]
    sbcs x8, x10, xzr
    stp x16, x8, [x0, #16]
    sbcs x7, x11, xzr
    sbcs x8, x12, xzr
    stp x7, x8, [x0, #32]
    sbcs x6, x6, xzr
    sbc x5, x5, x4
    stp x6, x5, [x0, #48]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #176
    ret
#if defined(__ELF__)
.size CDECL(fp_sqr), .-CDECL(fp_sqr)
#endif

// gf/593t2p474m1/fp2/montmul/ucano_ucano/single/opt/__10.opt.875f450a8bb8934c.s
// SHA-256 875f450a8bb8934ce55e879bdc858085f0012df2568ee4530797b77f479a3593
// Stack frame: 928 bytes.
.p2align 4
.global CDECL(fp2_mul)
#if defined(__ELF__)
.type CDECL(fp2_mul), %function
#endif
CDECL(fp2_mul):
    sub sp, sp, #928
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Prepare live operands and compute uncarried coefficients of a1 times b0 minus b1.
    mov x13, #-6
    ldr d3, [x1, #0]
    ldr d10, [x1, #7]
    mov x5, #-2
    movi v1.16B, #252
    movi v0.16B, #0
    ldr d23, [x1, #36]
    ldr d12, [x1, #29]
    mvni v24.4S, #224, lsl #24
    mvni v7.4S, #224, lsl #24
    ldr d14, [x1, #50]
    ldr d28, [x1, #43]
    ldr d8, [x1, #64]
    ldr d13, [x1, #14]
    ins v0.d[1], x5
    zip1 v3.2D, v3.2D, v10.2D
    ldr d10, [x1, #21]
    zip1 v5.2D, v12.2D, v23.2D
    ldr d9, [x1, #71]
    zip1 v18.2D, v28.2D, v14.2D
    ushl v3.2D, v3.2D, v0.2D
    ushl v5.2D, v5.2D, v0.2D
    ins v1.d[1], x13
    ushr v23.2D, v3.2D, #29
    zip1 v8.2D, v8.2D, v9.2D
    ushl v26.2D, v18.2D, v1.2D
    zip1 v28.2D, v13.2D, v10.2D
    ushr v12.2D, v5.2D, #29
    ushr v10.2D, v26.2D, #29
    trn1 v3.4S, v3.4S, v23.4S
    ushl v8.2D, v8.2D, v0.2D
    trn1 v5.4S, v5.4S, v12.4S
    trn1 v21.4S, v26.4S, v10.4S
    ldr d26, [x1, #56]
    ushl v28.2D, v28.2D, v1.2D
    and v5.16B, v5.16B, v24.16B
    ushr v9.2D, v8.2D, #29
    and v2.16B, v21.16B, v24.16B
    ushr v12.2D, v28.2D, #29
    trn1 v8.4S, v8.4S, v9.4S
    and v3.16B, v3.16B, v24.16B
    trn1 v4.4S, v28.4S, v12.4S
    and v8.16B, v8.16B, v7.16B
    ushr v6.2D, v26.2D, #16
    and v4.16B, v4.16B, v24.16B
    ldr d9, [x1, #78]
    ldr d10, [x1, #85]
    zip1 v9.2D, v9.2D, v10.2D
    ushl v9.2D, v9.2D, v1.2D
    ushr v10.2D, v9.2D, #29
    trn1 v9.4S, v9.4S, v10.4S
    and v9.16B, v9.16B, v7.16B
    ldr d10, [x1, #93]
    ldr d11, [x1, #100]
    zip1 v10.2D, v10.2D, v11.2D
    ushl v10.2D, v10.2D, v0.2D
    ushr v11.2D, v10.2D, #29
    trn1 v10.4S, v10.4S, v11.4S
    and v10.16B, v10.16B, v7.16B
    ldr d11, [x1, #107]
    ldr d12, [x1, #114]
    zip1 v11.2D, v11.2D, v12.2D
    ushl v11.2D, v11.2D, v1.2D
    ushr v12.2D, v11.2D, #29
    trn1 v11.4S, v11.4S, v12.4S
    and v7.16B, v11.16B, v7.16B
    ldr d11, [x1, #120]
    ushr v11.2D, v11.2D, #16
    sub v12.4S, v3.4S, v8.4S
    add v3.4S, v3.4S, v8.4S
    str q3, [sp, #464]
    sub v3.4S, v2.4S, v7.4S
    add v2.4S, v2.4S, v7.4S
    str q12, [sp, #384]
    ldr d12, [x2, #50]
    str q2, [sp, #512]
    add v2.4S, v6.4S, v11.4S
    str q3, [sp, #432]
    mvni v31.4S, #224, lsl #24
    add v3.4S, v5.4S, v10.4S
    ldr d16, [x2, #21]
    ldr d25, [x2, #14]
    sub v13.4S, v5.4S, v10.4S
    ldr d24, [x2, #36]
    ldr d18, [x2, #29]
    sub v5.4S, v4.4S, v9.4S
    ldr d22, [x2, #56]
    add v21.4S, v4.4S, v9.4S
    sub v26.4S, v6.4S, v11.4S
    ldr d29, [x2, #43]
    str q5, [sp, #400]
    str q13, [sp, #416]
    ldr d19, [x2, #0]
    ldr d4, [x2, #7]
    str q26, [sp, #448]
    zip1 v20.2D, v25.2D, v16.2D
    ldr d23, [x2, #71]
    ldr d30, [x2, #64]
    zip1 v16.2D, v18.2D, v24.2D
    str q21, [sp, #480]
    ushl v27.2D, v20.2D, v1.2D
    zip1 v24.2D, v29.2D, v12.2D
    str q2, [sp, #528]
    ushl v5.2D, v16.2D, v0.2D
    zip1 v14.2D, v19.2D, v4.2D
    str q3, [sp, #496]
    ushr v15.2D, v27.2D, #29
    mvni v12.4S, #224, lsl #24
    zip1 v13.2D, v30.2D, v23.2D
    ushl v3.2D, v14.2D, v0.2D
    ushl v26.2D, v24.2D, v1.2D
    trn1 v4.4S, v27.4S, v15.4S
    ushr v28.2D, v3.2D, #29
    and v4.16B, v4.16B, v31.16B
    ushr v25.2D, v26.2D, #29
    trn1 v3.4S, v3.4S, v28.4S
    ushr v23.2D, v5.2D, #29
    trn1 v24.4S, v26.4S, v25.4S
    ushr v6.2D, v22.2D, #16
    trn1 v5.4S, v5.4S, v23.4S
    and v3.16B, v3.16B, v31.16B
    and v2.16B, v24.16B, v31.16B
    ushl v13.2D, v13.2D, v0.2D
    and v5.16B, v5.16B, v31.16B
    ushr v14.2D, v13.2D, #29
    trn1 v13.4S, v13.4S, v14.4S
    and v13.16B, v13.16B, v12.16B
    ldr d14, [x2, #78]
    ldr d15, [x2, #85]
    zip1 v14.2D, v14.2D, v15.2D
    ushl v14.2D, v14.2D, v1.2D
    ushr v15.2D, v14.2D, #29
    trn1 v14.4S, v14.4S, v15.4S
    and v14.16B, v14.16B, v12.16B
    ldr d15, [x2, #93]
    ldr d16, [x2, #100]
    str q14, [sp, #720]
    str q4, [sp, #640]
    sub v4.4S, v4.4S, v14.4S
    zip1 v15.2D, v15.2D, v16.2D
    ext v14.16B, v7.16B, v11.16B, #4
    str q2, [sp, #672]
    str q13, [sp, #704]
    ldr d16, [x2, #114]
    ushl v0.2D, v15.2D, v0.2D
    ldr d15, [x2, #107]
    str q3, [sp, #624]
    sub v3.4S, v3.4S, v13.4S
    ext v13.16B, v10.16B, v7.16B, #4
    str q6, [sp, #688]
    str q5, [sp, #656]
    zip1 v15.2D, v15.2D, v16.2D
    ushl v1.2D, v15.2D, v1.2D
    ushr v15.2D, v0.2D, #29
    trn1 v0.4S, v0.4S, v15.4S
    ushr v15.2D, v1.2D, #29
    and v0.16B, v0.16B, v12.16B
    trn1 v1.4S, v1.4S, v15.4S
    smull2 v29.2D, v8.4S, v3.S[0]
    ldr d26, [x2, #120]
    str q0, [sp, #736]
    smull v15.2D, v10.2S, v3.S[0]
    movi v22.16B, #0
    and v1.16B, v1.16B, v12.16B
    smull v23.2D, v9.2S, v3.S[0]
    ext v12.16B, v9.16B, v10.16B, #4
    smull2 v27.2D, v9.4S, v3.S[0]
    str q1, [sp, #752]
    ushr v26.2D, v26.2D, #16
    smull v28.2D, v8.2S, v3.S[0]
    sub v1.4S, v2.4S, v1.4S
    smlal2 v15.2D, v12.4S, v3.S[1]
    sub v2.4S, v6.4S, v26.4S
    smlal2 v15.2D, v9.4S, v3.S[2]
    str q26, [sp, #768]
    smlal v27.2D, v12.2S, v3.S[1]
    ext v6.16B, v8.16B, v9.16B, #4
    sub v0.4S, v5.4S, v0.4S
    smlal v27.2D, v9.2S, v3.S[2]
    ext v5.16B, v22.16B, v8.16B, #12
    smlal2 v27.2D, v6.4S, v3.S[3]
    smlal2 v27.2D, v8.4S, v4.S[0]
    smlal v27.2D, v6.2S, v4.S[1]
    smlal v27.2D, v8.2S, v4.S[2]
    smlal v27.2D, v5.2S, v4.S[3]
    smlal v28.2D, v5.2S, v3.S[1]
    smlal2 v23.2D, v6.4S, v3.S[1]
    smlal2 v23.2D, v8.4S, v3.S[2]
    str q27, [sp, #160]
    smlal v23.2D, v6.2S, v3.S[3]
    str q28, [sp, #112]
    smlal v23.2D, v8.2S, v4.S[0]
    smlal v23.2D, v5.2S, v4.S[1]
    smlal v29.2D, v6.2S, v3.S[1]
    smlal v29.2D, v8.2S, v3.S[2]
    smlal v29.2D, v5.2S, v3.S[3]
    str q23, [sp, #144]
    smlal v15.2D, v12.2S, v3.S[3]
    smlal v15.2D, v9.2S, v4.S[0]
    smlal2 v15.2D, v6.4S, v4.S[1]
    str q29, [sp, #128]
    smlal2 v15.2D, v8.4S, v4.S[2]
    smlal v15.2D, v6.2S, v4.S[3]
    smlal v15.2D, v8.2S, v0.S[0]
    smlal v15.2D, v5.2S, v0.S[1]
    str q15, [sp, #176]
    smull2 v15.2D, v10.4S, v3.S[0]
    smlal v15.2D, v13.2S, v3.S[1]
    smlal v15.2D, v10.2S, v3.S[2]
    smlal2 v15.2D, v12.4S, v3.S[3]
    smlal2 v15.2D, v9.4S, v4.S[0]
    smlal v15.2D, v12.2S, v4.S[1]
    smlal v15.2D, v9.2S, v4.S[2]
    smlal2 v15.2D, v6.4S, v4.S[3]
    smlal2 v15.2D, v8.4S, v0.S[0]
    smlal v15.2D, v6.2S, v0.S[1]
    smlal v15.2D, v8.2S, v0.S[2]
    smlal v15.2D, v5.2S, v0.S[3]
    str q15, [sp, #192]
    smull v15.2D, v7.2S, v3.S[0]
    smlal2 v15.2D, v13.4S, v3.S[1]
    smlal2 v15.2D, v10.4S, v3.S[2]
    smlal v15.2D, v13.2S, v3.S[3]
    smlal v15.2D, v10.2S, v4.S[0]
    smlal2 v15.2D, v12.4S, v4.S[1]
    smlal2 v15.2D, v9.4S, v4.S[2]
    smlal v15.2D, v12.2S, v4.S[3]
    smlal v15.2D, v9.2S, v0.S[0]
    smlal2 v15.2D, v6.4S, v0.S[1]
    smlal2 v15.2D, v8.4S, v0.S[2]
    smlal v15.2D, v6.2S, v0.S[3]
    smlal v15.2D, v8.2S, v1.S[0]
    smlal v15.2D, v5.2S, v1.S[1]
    str q15, [sp, #208]
    smull2 v15.2D, v7.4S, v3.S[0]
    smlal v15.2D, v14.2S, v3.S[1]
    smlal v15.2D, v7.2S, v3.S[2]
    smlal2 v15.2D, v13.4S, v3.S[3]
    smlal2 v15.2D, v10.4S, v4.S[0]
    smlal v15.2D, v13.2S, v4.S[1]
    smlal v15.2D, v10.2S, v4.S[2]
    smlal2 v15.2D, v12.4S, v4.S[3]
    smlal2 v15.2D, v9.4S, v0.S[0]
    smlal v15.2D, v12.2S, v0.S[1]
    smull v28.2D, v11.2S, v3.S[0]
    smlal v15.2D, v9.2S, v0.S[2]
    smlal2 v15.2D, v6.4S, v0.S[3]
    smlal2 v15.2D, v8.4S, v1.S[0]
    smlal2 v28.2D, v14.4S, v3.S[1]
    smlal2 v28.2D, v7.4S, v3.S[2]
    smlal v28.2D, v14.2S, v3.S[3]
    smlal v28.2D, v7.2S, v4.S[0]
    smlal2 v28.2D, v13.4S, v4.S[1]
    smlal2 v28.2D, v10.4S, v4.S[2]
    smlal v28.2D, v13.2S, v4.S[3]
    smlal v28.2D, v10.2S, v0.S[0]
    smlal2 v28.2D, v12.4S, v0.S[1]
    smlal2 v28.2D, v9.4S, v0.S[2]
    smlal v28.2D, v12.2S, v0.S[3]
    smlal v28.2D, v9.2S, v1.S[0]
    smlal v15.2D, v6.2S, v1.S[1]
    smlal v15.2D, v8.2S, v1.S[2]
    smlal v15.2D, v5.2S, v1.S[3]
    smull v5.2D, v11.2S, v3.S[2]
    smlal2 v28.2D, v6.4S, v1.S[1]
    smlal2 v28.2D, v8.4S, v1.S[2]
    str q15, [sp, #224]
    smlal v28.2D, v6.2S, v1.S[3]
    smlal2 v5.2D, v14.4S, v3.S[3]
    smull v3.2D, v11.2S, v4.S[0]
    smlal2 v5.2D, v7.4S, v4.S[0]
    smlal v5.2D, v14.2S, v4.S[1]
    smlal v5.2D, v7.2S, v4.S[2]
    smlal2 v5.2D, v13.4S, v4.S[3]
    smlal2 v5.2D, v10.4S, v0.S[0]
    smlal v28.2D, v8.2S, v2.S[0]
    smlal2 v3.2D, v14.4S, v4.S[1]
    smlal2 v3.2D, v7.4S, v4.S[2]
    smlal v3.2D, v14.2S, v4.S[3]
    str q28, [sp, #240]
    smlal v3.2D, v7.2S, v0.S[0]
    smlal2 v3.2D, v13.4S, v0.S[1]
    smlal2 v3.2D, v10.4S, v0.S[2]
    smlal v3.2D, v13.2S, v0.S[3]
    smlal v3.2D, v10.2S, v1.S[0]
    smlal2 v3.2D, v12.4S, v1.S[1]
    smlal2 v3.2D, v9.4S, v1.S[2]
    smlal v3.2D, v12.2S, v1.S[3]
    smlal v3.2D, v9.2S, v2.S[0]
    smlal v5.2D, v13.2S, v0.S[1]
    smlal v5.2D, v10.2S, v0.S[2]
    smlal2 v5.2D, v12.4S, v0.S[3]
    str q3, [sp, #272]
    smull v3.2D, v11.2S, v4.S[2]
    smlal2 v5.2D, v9.4S, v1.S[0]
    smlal v5.2D, v12.2S, v1.S[1]
    smlal v5.2D, v9.2S, v1.S[2]
    smlal2 v3.2D, v14.4S, v4.S[3]
    smlal2 v3.2D, v7.4S, v0.S[0]
    smlal v3.2D, v14.2S, v0.S[1]
    smlal v3.2D, v7.2S, v0.S[2]
    smlal2 v3.2D, v13.4S, v0.S[3]
    smlal2 v3.2D, v10.4S, v1.S[0]
    smlal v3.2D, v13.2S, v1.S[1]
    smlal v3.2D, v10.2S, v1.S[2]
    smlal2 v3.2D, v12.4S, v1.S[3]
    smlal2 v3.2D, v9.4S, v2.S[0]
    smlal2 v5.2D, v6.4S, v1.S[3]
    smlal2 v5.2D, v8.4S, v2.S[0]
    str q3, [sp, #288]
    smull v3.2D, v11.2S, v0.S[0]
    str q5, [sp, #256]
    smlal2 v3.2D, v14.4S, v0.S[1]
    smlal2 v3.2D, v7.4S, v0.S[2]
    smull v28.2D, v11.2S, v1.S[0]
    smlal v3.2D, v14.2S, v0.S[3]
    smlal v3.2D, v7.2S, v1.S[0]
    smlal2 v3.2D, v13.4S, v1.S[1]
    smlal2 v28.2D, v14.4S, v1.S[1]
    smlal2 v28.2D, v7.4S, v1.S[2]
    smlal v28.2D, v14.2S, v1.S[3]
    smlal v28.2D, v7.2S, v2.S[0]
    smull v26.2D, v11.2S, v2.S[0]
    smull v23.2D, v11.2S, v0.S[2]
    smull v12.2D, v11.2S, v1.S[2]
    str q28, [sp, #336]
    smlal2 v3.2D, v10.4S, v1.S[2]
    str q26, [sp, #368]
    smlal v3.2D, v13.2S, v1.S[3]
    smlal2 v23.2D, v14.4S, v0.S[3]
    smlal2 v23.2D, v7.4S, v1.S[0]
    smlal v23.2D, v14.2S, v1.S[1]
    smlal v23.2D, v7.2S, v1.S[2]
    smlal2 v23.2D, v13.4S, v1.S[3]
    smlal2 v23.2D, v10.4S, v2.S[0]
    smlal2 v12.2D, v14.4S, v1.S[3]
    smlal2 v12.2D, v7.4S, v2.S[0]
    smlal v3.2D, v10.2S, v2.S[0]
    str q23, [sp, #320]
    str q12, [sp, #352]
    str q3, [sp, #304]

// Carry and reduce the signed real product within one region.
    ldr q8, [sp, #656]
    ldr q1, [sp, #384]
    movi v0.16B, #0
    movz x5, #17408
    ldr q6, [sp, #624]
    movk x5, #9, lsl #16
    ldr q16, [sp, #112]
    ldr q9, [sp, #672]
    dup v15.2S, w5
    mov x5, #0
    ldr q2, [sp, #400]
    ldr q10, [sp, #688]
    ldr q17, [sp, #128]
    ldr q4, [sp, #432]
    ext v0.16B, v0.16B, v1.16B, #12
    ldr q3, [sp, #416]
    smlal v16.2D, v1.2S, v6.S[0]
    ldr q5, [sp, #448]
    ext v11.16B, v1.16B, v2.16B, #4
    smlal v16.2D, v0.2S, v6.S[1]
    ldr q7, [sp, #640]
    smlal2 v17.2D, v1.4S, v6.S[0]
    smlal v17.2D, v11.2S, v6.S[1]
    ext v12.16B, v2.16B, v3.16B, #4
    smlal v17.2D, v1.2S, v6.S[2]
    smlal v17.2D, v0.2S, v6.S[3]
    umov x6, v16.d[0]
    ext v13.16B, v3.16B, v4.16B, #4
    add x5, x6, x5
    umov x6, v16.d[1]
    ldr q16, [sp, #144]
    ext v14.16B, v4.16B, v5.16B, #4
    add x6, x6, x5, asr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    smlal v16.2D, v2.2S, v6.S[0]
    asr x6, x6, #29
    str x5, [sp, #864]
    smlal2 v16.2D, v11.4S, v6.S[1]
    umov x5, v17.d[0]
    smlal2 v16.2D, v1.4S, v6.S[2]
    add x5, x5, x6
    umov x6, v17.d[1]
    smlal v16.2D, v11.2S, v6.S[3]
    add x6, x6, x5, asr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    asr x6, x6, #29
    str x5, [sp, #872]
    smlal v16.2D, v1.2S, v7.S[0]
    smlal v16.2D, v0.2S, v7.S[1]
    ldr q17, [sp, #160]
    smlal2 v17.2D, v2.4S, v6.S[0]
    smlal v17.2D, v12.2S, v6.S[1]
    smlal v17.2D, v2.2S, v6.S[2]
    smlal2 v17.2D, v11.4S, v6.S[3]
    smlal2 v17.2D, v1.4S, v7.S[0]
    smlal v17.2D, v11.2S, v7.S[1]
    smlal v17.2D, v1.2S, v7.S[2]
    smlal v17.2D, v0.2S, v7.S[3]
    umov x5, v16.d[0]
    add x5, x5, x6
    umov x6, v16.d[1]
    add x6, x6, x5, asr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    asr x6, x6, #29
    str x5, [sp, #880]
    umov x5, v17.d[0]
    add x5, x5, x6
    umov x6, v17.d[1]
    add x6, x6, x5, asr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    asr x6, x6, #29
    str x5, [sp, #888]
    ldr q16, [sp, #176]
    ldr q17, [sp, #192]
    smlal v16.2D, v3.2S, v6.S[0]
    smlal2 v16.2D, v12.4S, v6.S[1]
    smlal2 v16.2D, v2.4S, v6.S[2]
    smlal v16.2D, v12.2S, v6.S[3]
    smlal v16.2D, v2.2S, v7.S[0]
    smlal2 v16.2D, v11.4S, v7.S[1]
    smlal2 v16.2D, v1.4S, v7.S[2]
    smlal v16.2D, v11.2S, v7.S[3]
    smlal v16.2D, v1.2S, v8.S[0]
    smlal v16.2D, v0.2S, v8.S[1]
    smlal2 v17.2D, v3.4S, v6.S[0]
    smlal v17.2D, v13.2S, v6.S[1]
    smlal v17.2D, v3.2S, v6.S[2]
    umov x5, v16.d[0]
    smlal2 v17.2D, v12.4S, v6.S[3]
    smlal2 v17.2D, v2.4S, v7.S[0]
    add x5, x5, x6
    smlal v17.2D, v12.2S, v7.S[1]
    umov x6, v16.d[1]
    ldr q16, [sp, #208]
    smlal v17.2D, v2.2S, v7.S[2]
    smlal2 v17.2D, v11.4S, v7.S[3]
    add x6, x6, x5, asr       #29
    and x5, x5, #0x1fffffff
    smlal2 v17.2D, v1.4S, v8.S[0]
    smlal v17.2D, v11.2S, v8.S[1]
    bfi x5, x6, #32, #29
    smlal v17.2D, v1.2S, v8.S[2]
    asr x6, x6, #29
    str x5, [sp, #896]
    smlal v17.2D, v0.2S, v8.S[3]
    smlal v16.2D, v4.2S, v6.S[0]
    smlal2 v16.2D, v13.4S, v6.S[1]
    smlal2 v16.2D, v3.4S, v6.S[2]
    umov x5, v17.d[0]
    smlal v16.2D, v13.2S, v6.S[3]
    smlal v16.2D, v3.2S, v7.S[0]
    add x5, x5, x6
    umov x6, v17.d[1]
    smlal2 v16.2D, v12.4S, v7.S[1]
    smlal2 v16.2D, v2.4S, v7.S[2]
    add x6, x6, x5, asr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    asr x6, x6, #29
    str x5, [sp, #904]
    smlal v16.2D, v12.2S, v7.S[3]
    smlal v16.2D, v2.2S, v8.S[0]
    smlal2 v16.2D, v11.4S, v8.S[1]
    smlal2 v16.2D, v1.4S, v8.S[2]
    smlal v16.2D, v11.2S, v8.S[3]
    smlal v16.2D, v1.2S, v9.S[0]
    smlal v16.2D, v0.2S, v9.S[1]
    ldr q17, [sp, #224]
    smlal2 v17.2D, v4.4S, v6.S[0]
    smlal v17.2D, v14.2S, v6.S[1]
    smlal v17.2D, v4.2S, v6.S[2]
    smlal2 v17.2D, v13.4S, v6.S[3]
    smlal2 v17.2D, v3.4S, v7.S[0]
    smlal v17.2D, v13.2S, v7.S[1]
    smlal v17.2D, v3.2S, v7.S[2]
    smlal2 v17.2D, v12.4S, v7.S[3]
    smlal2 v17.2D, v2.4S, v8.S[0]
    smlal v17.2D, v12.2S, v8.S[1]
    smlal v17.2D, v2.2S, v8.S[2]
    smlal2 v17.2D, v11.4S, v8.S[3]
    smlal2 v17.2D, v1.4S, v9.S[0]
    smlal v17.2D, v11.2S, v9.S[1]
    smlal v17.2D, v1.2S, v9.S[2]
    smlal v17.2D, v0.2S, v9.S[3]
    umov x5, v16.d[0]
    ldr q0, [sp, #240]
    add x5, x5, x6
    umov x6, v16.d[1]
    add x6, x6, x5, asr       #29
    smlal v0.2D, v5.2S, v6.S[0]
    and x5, x5, #0x1fffffff
    smlal2 v0.2D, v14.4S, v6.S[1]
    bfi x5, x6, #32, #29
    smlal2 v0.2D, v4.4S, v6.S[2]
    str x5, [sp, #912]
    asr x6, x6, #29
    umov x5, v17.d[0]
    smlal v0.2D, v14.2S, v6.S[3]
    smlal v0.2D, v4.2S, v7.S[0]
    ldr q16, [sp, #256]
    smlal2 v0.2D, v13.4S, v7.S[1]
    add x5, x5, x6
    umov x6, v17.d[1]
    smlal2 v0.2D, v3.4S, v7.S[2]
    smlal v0.2D, v13.2S, v7.S[3]
    add x6, x6, x5, asr       #29
    and x5, x5, #0x1fffffff
    smlal v0.2D, v3.2S, v8.S[0]
    smlal2 v0.2D, v12.4S, v8.S[1]
    bfi x5, x6, #32, #29
    smlal2 v0.2D, v2.4S, v8.S[2]
    asr x6, x6, #29
    str x5, [sp, #920]
    smlal v0.2D, v12.2S, v8.S[3]
    smlal v0.2D, v2.2S, v9.S[0]
    smlal2 v0.2D, v11.4S, v9.S[1]
    smlal2 v0.2D, v1.4S, v9.S[2]
    smlal v0.2D, v11.2S, v9.S[3]
    smlal v0.2D, v1.2S, v10.S[0]
    smlal v16.2D, v5.2S, v6.S[2]
    smlal2 v16.2D, v14.4S, v6.S[3]
    smlal2 v16.2D, v4.4S, v7.S[0]
    smlal v16.2D, v14.2S, v7.S[1]
    smlal v16.2D, v4.2S, v7.S[2]
    smlal2 v16.2D, v13.4S, v7.S[3]
    smlal2 v16.2D, v3.4S, v8.S[0]
    smlal v16.2D, v13.2S, v8.S[1]
    smlal v16.2D, v3.2S, v8.S[2]
    smlal2 v16.2D, v12.4S, v8.S[3]
    smlal2 v16.2D, v2.4S, v9.S[0]
    smlal v16.2D, v12.2S, v9.S[1]
    smlal v16.2D, v2.2S, v9.S[2]
    smlal2 v16.2D, v11.4S, v9.S[3]
    smlal2 v16.2D, v1.4S, v10.S[0]
    ldr d1, [sp, #864]
    umlal v0.2D, v1.2S, v15.2S
    umov x5, v0.d[0]
    add x5, x5, x6
    umov x6, v0.d[1]
    add x6, x6, #0x40000
    add x6, x6, x5, asr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #29, #29
    asr x6, x6, #29
    lsl x7, x5, #16
    lsr x5, x5, #48
    ldr d0, [sp, #872]
    umlal v16.2D, v0.2S, v15.2S
    umov x8, v16.d[0]
    add x6, x8, x6
    umov x8, v16.d[1]
    add x8, x8, x6, asr     #29
    and x6, x6, #0x1fffffff
    bfi x6, x8, #29, #29
    asr x8, x8, #29
    bfi x5, x6, #10, #54
    lsr x6, x6, #54
    ldr q0, [sp, #272]
    smlal v0.2D, v5.2S, v7.S[0]
    smlal2 v0.2D, v14.4S, v7.S[1]
    ldr q1, [sp, #288]
    smlal2 v0.2D, v4.4S, v7.S[2]
    smlal v0.2D, v14.2S, v7.S[3]
    smlal v0.2D, v4.2S, v8.S[0]
    smlal2 v0.2D, v13.4S, v8.S[1]
    smlal2 v0.2D, v3.4S, v8.S[2]
    smlal v0.2D, v13.2S, v8.S[3]
    smlal v0.2D, v3.2S, v9.S[0]
    smlal2 v0.2D, v12.4S, v9.S[1]
    smlal2 v0.2D, v2.4S, v9.S[2]
    smlal v1.2D, v5.2S, v7.S[2]
    smlal2 v1.2D, v14.4S, v7.S[3]
    smlal2 v1.2D, v4.4S, v8.S[0]
    smlal v1.2D, v14.2S, v8.S[1]
    smlal v1.2D, v4.2S, v8.S[2]
    smlal2 v1.2D, v13.4S, v8.S[3]
    smlal2 v1.2D, v3.4S, v9.S[0]
    smlal v1.2D, v13.2S, v9.S[1]
    smlal v1.2D, v3.2S, v9.S[2]
    smlal2 v1.2D, v12.4S, v9.S[3]
    smlal2 v1.2D, v2.4S, v10.S[0]
    smlal v0.2D, v12.2S, v9.S[3]
    smlal v0.2D, v2.2S, v10.S[0]
    ldr d2, [sp, #880]
    umlal v0.2D, v2.2S, v15.2S
    umov x9, v0.d[0]
    add x8, x9, x8
    umov x9, v0.d[1]
    ldr d0, [sp, #888]
    add x9, x9, x8, asr       #29
    and x8, x8, #0x1fffffff
    bfi x8, x9, #29, #29
    umlal v1.2D, v0.2S, v15.2S
    asr x9, x9, #29
    ldr q0, [sp, #304]
    bfi x6, x8, #4, #58
    umov x8, v1.d[0]
    smlal v0.2D, v5.2S, v8.S[0]
    smlal2 v0.2D, v14.4S, v8.S[1]
    add x8, x8, x9
    umov x9, v1.d[1]
    smlal2 v0.2D, v4.4S, v8.S[2]
    add x9, x9, x8, asr       #29
    and x8, x8, #0x1fffffff
    bfi x8, x9, #29, #29
    asr x9, x9, #29
    bfi x6, x8, #62, #2
    lsr x8, x8, #2
    smlal v0.2D, v14.2S, v8.S[3]
    smlal v0.2D, v4.2S, v9.S[0]
    smlal2 v0.2D, v13.4S, v9.S[1]
    smlal2 v0.2D, v3.4S, v9.S[2]
    smlal v0.2D, v13.2S, v9.S[3]
    smlal v0.2D, v3.2S, v10.S[0]
    ldr q1, [sp, #320]
    smlal v1.2D, v5.2S, v8.S[2]
    smlal2 v1.2D, v14.4S, v8.S[3]
    smlal2 v1.2D, v4.4S, v9.S[0]
    smlal v1.2D, v14.2S, v9.S[1]
    smlal v1.2D, v4.2S, v9.S[2]
    smlal2 v1.2D, v13.4S, v9.S[3]
    smlal2 v1.2D, v3.4S, v10.S[0]
    ldr d2, [sp, #896]
    umlal v0.2D, v2.2S, v15.2S
    umov x10, v0.d[0]
    add x9, x10, x9
    umov x10, v0.d[1]
    add x10, x10, x9, asr     #29
    and x9, x9, #0x1fffffff
    bfi x9, x10, #29, #29
    asr x10, x10, #29
    bfi x8, x9, #56, #8
    lsr x9, x9, #8
    ldr d0, [sp, #904]
    ldr d2, [sp, #912]
    umlal v1.2D, v0.2S, v15.2S
    ldr q0, [sp, #336]
    umov x11, v1.d[0]
    smlal v0.2D, v5.2S, v9.S[0]
    smlal2 v0.2D, v14.4S, v9.S[1]
    add x10, x11, x10
    umov x11, v1.d[1]
    ldr q1, [sp, #352]
    smlal2 v0.2D, v4.4S, v9.S[2]
    smlal v0.2D, v14.2S, v9.S[3]
    add x11, x11, x10, asr       #29
    and x10, x10, #0x1fffffff
    smlal v0.2D, v4.2S, v10.S[0]
    umlal v0.2D, v2.2S, v15.2S
    bfi x10, x11, #29, #29
    asr x11, x11, #29
    smlal v1.2D, v5.2S, v9.S[2]
    bfi x9, x10, #50, #14
    smlal2 v1.2D, v14.4S, v9.S[3]
    smlal2 v1.2D, v4.4S, v10.S[0]
    lsr x10, x10, #14
    umov x12, v0.d[0]
    add x11, x12, x11
    umov x12, v0.d[1]
    ldr d0, [sp, #920]
    add x12, x12, x11, asr       #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    umlal v1.2D, v0.2S, v15.2S
    ldr q0, [sp, #368]
    asr x12, x12, #29
    bfi x10, x11, #44, #20
    lsr x11, x11, #20
    umov x13, v1.d[0]
    smlal v0.2D, v5.2S, v10.S[0]
    add x12, x13, x12
    umov x13, v1.d[1]
    add x13, x13, x12, asr       #29
    and x12, x12, #0x1fffffff
    umov x14, v0.d[0]
    bfi x12, x13, #29, #29
    asr x13, x13, #29
    bfi x11, x12, #38, #26
    lsr x12, x12, #26
    add x13, x14, x13
    bfi x12, x13, #32, #32
    asr x13, x13, #32
    eor x7, x7, #0x8000000000000000
    asr x7, x7, #16
    add x14, x7, x7, lsl     #3
    add x14, x7, x14, lsl     #2
    add x7, x7, x14, lsl     #4
    asr x14, x7, #22
    adds x7, x12, x7, lsl     #42
    adc x12, x13, x14
    movz x4, #48128, lsl #16
    movk x4, #65526, lsl #32
    movk x4, #65535, lsl #48
    and x4, x4, x12, asr     #63
    lsr x3, x12, #63
    subs x5, x5, x3
    sbcs x6, x6, xzr
    stp x5, x6, [x0, #0]
    sbcs x5, x8, xzr
    sbcs x6, x9, xzr
    stp x5, x6, [x0, #16]
    sbcs x5, x10, xzr
    sbcs x6, x11, xzr
    stp x5, x6, [x0, #32]
    sbcs x5, x7, xzr
    sbc x6, x12, x4
    stp x5, x6, [x0, #48]

// Carry and reduce the nonnegative imaginary product within one region.
    ldr q8, [sp, #736]
    ldr q1, [sp, #464]
    movi v0.16B, #0
    movz x5, #17408
    ldr q6, [sp, #704]
    movk x5, #9, lsl #16
    ldr q16, [sp, #112]
    ldr q9, [sp, #752]
    dup v15.2S, w5
    mov x5, #0
    ldr q2, [sp, #480]
    ldr q10, [sp, #768]
    ldr q17, [sp, #128]
    ldr q4, [sp, #512]
    ext v0.16B, v0.16B, v1.16B, #12
    ldr q3, [sp, #496]
    smlal v16.2D, v1.2S, v6.S[0]
    ldr q5, [sp, #528]
    ext v11.16B, v1.16B, v2.16B, #4
    smlal v16.2D, v0.2S, v6.S[1]
    ldr q7, [sp, #720]
    smlal2 v17.2D, v1.4S, v6.S[0]
    smlal v17.2D, v11.2S, v6.S[1]
    ext v12.16B, v2.16B, v3.16B, #4
    smlal v17.2D, v1.2S, v6.S[2]
    smlal v17.2D, v0.2S, v6.S[3]
    umov x6, v16.d[0]
    ext v13.16B, v3.16B, v4.16B, #4
    add x5, x6, x5
    umov x6, v16.d[1]
    ldr q16, [sp, #144]
    ext v14.16B, v4.16B, v5.16B, #4
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    smlal v16.2D, v2.2S, v6.S[0]
    lsr x6, x6, #29
    str x5, [sp, #864]
    smlal2 v16.2D, v11.4S, v6.S[1]
    umov x5, v17.d[0]
    smlal2 v16.2D, v1.4S, v6.S[2]
    add x5, x5, x6
    umov x6, v17.d[1]
    smlal v16.2D, v11.2S, v6.S[3]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #872]
    smlal v16.2D, v1.2S, v7.S[0]
    smlal v16.2D, v0.2S, v7.S[1]
    ldr q17, [sp, #160]
    smlal2 v17.2D, v2.4S, v6.S[0]
    smlal v17.2D, v12.2S, v6.S[1]
    smlal v17.2D, v2.2S, v6.S[2]
    smlal2 v17.2D, v11.4S, v6.S[3]
    smlal2 v17.2D, v1.4S, v7.S[0]
    smlal v17.2D, v11.2S, v7.S[1]
    smlal v17.2D, v1.2S, v7.S[2]
    smlal v17.2D, v0.2S, v7.S[3]
    umov x5, v16.d[0]
    add x5, x5, x6
    umov x6, v16.d[1]
    add x6, x6, x5, lsr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #880]
    umov x5, v17.d[0]
    add x5, x5, x6
    umov x6, v17.d[1]
    add x6, x6, x5, lsr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #888]
    ldr q16, [sp, #176]
    ldr q17, [sp, #192]
    smlal v16.2D, v3.2S, v6.S[0]
    smlal2 v16.2D, v12.4S, v6.S[1]
    smlal2 v16.2D, v2.4S, v6.S[2]
    smlal v16.2D, v12.2S, v6.S[3]
    smlal v16.2D, v2.2S, v7.S[0]
    smlal2 v16.2D, v11.4S, v7.S[1]
    smlal2 v16.2D, v1.4S, v7.S[2]
    smlal v16.2D, v11.2S, v7.S[3]
    smlal v16.2D, v1.2S, v8.S[0]
    smlal v16.2D, v0.2S, v8.S[1]
    smlal2 v17.2D, v3.4S, v6.S[0]
    smlal v17.2D, v13.2S, v6.S[1]
    smlal v17.2D, v3.2S, v6.S[2]
    umov x5, v16.d[0]
    smlal2 v17.2D, v12.4S, v6.S[3]
    smlal2 v17.2D, v2.4S, v7.S[0]
    add x5, x5, x6
    smlal v17.2D, v12.2S, v7.S[1]
    umov x6, v16.d[1]
    ldr q16, [sp, #208]
    smlal v17.2D, v2.2S, v7.S[2]
    smlal2 v17.2D, v11.4S, v7.S[3]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    smlal2 v17.2D, v1.4S, v8.S[0]
    smlal v17.2D, v11.2S, v8.S[1]
    bfi x5, x6, #32, #29
    smlal v17.2D, v1.2S, v8.S[2]
    lsr x6, x6, #29
    str x5, [sp, #896]
    smlal v17.2D, v0.2S, v8.S[3]
    smlal v16.2D, v4.2S, v6.S[0]
    smlal2 v16.2D, v13.4S, v6.S[1]
    smlal2 v16.2D, v3.4S, v6.S[2]
    umov x5, v17.d[0]
    smlal v16.2D, v13.2S, v6.S[3]
    smlal v16.2D, v3.2S, v7.S[0]
    add x5, x5, x6
    umov x6, v17.d[1]
    smlal2 v16.2D, v12.4S, v7.S[1]
    smlal2 v16.2D, v2.4S, v7.S[2]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #904]
    smlal v16.2D, v12.2S, v7.S[3]
    smlal v16.2D, v2.2S, v8.S[0]
    smlal2 v16.2D, v11.4S, v8.S[1]
    smlal2 v16.2D, v1.4S, v8.S[2]
    smlal v16.2D, v11.2S, v8.S[3]
    smlal v16.2D, v1.2S, v9.S[0]
    smlal v16.2D, v0.2S, v9.S[1]
    ldr q17, [sp, #224]
    smlal2 v17.2D, v4.4S, v6.S[0]
    smlal v17.2D, v14.2S, v6.S[1]
    smlal v17.2D, v4.2S, v6.S[2]
    smlal2 v17.2D, v13.4S, v6.S[3]
    smlal2 v17.2D, v3.4S, v7.S[0]
    smlal v17.2D, v13.2S, v7.S[1]
    smlal v17.2D, v3.2S, v7.S[2]
    smlal2 v17.2D, v12.4S, v7.S[3]
    smlal2 v17.2D, v2.4S, v8.S[0]
    smlal v17.2D, v12.2S, v8.S[1]
    smlal v17.2D, v2.2S, v8.S[2]
    smlal2 v17.2D, v11.4S, v8.S[3]
    smlal2 v17.2D, v1.4S, v9.S[0]
    smlal v17.2D, v11.2S, v9.S[1]
    smlal v17.2D, v1.2S, v9.S[2]
    smlal v17.2D, v0.2S, v9.S[3]
    umov x5, v16.d[0]
    ldr q0, [sp, #240]
    add x5, x5, x6
    umov x6, v16.d[1]
    add x6, x6, x5, lsr       #29
    smlal v0.2D, v5.2S, v6.S[0]
    and x5, x5, #0x1fffffff
    smlal2 v0.2D, v14.4S, v6.S[1]
    bfi x5, x6, #32, #29
    smlal2 v0.2D, v4.4S, v6.S[2]
    str x5, [sp, #912]
    lsr x6, x6, #29
    umov x5, v17.d[0]
    smlal v0.2D, v14.2S, v6.S[3]
    smlal v0.2D, v4.2S, v7.S[0]
    ldr q16, [sp, #256]
    smlal2 v0.2D, v13.4S, v7.S[1]
    add x5, x5, x6
    umov x6, v17.d[1]
    smlal2 v0.2D, v3.4S, v7.S[2]
    smlal v0.2D, v13.2S, v7.S[3]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    smlal v0.2D, v3.2S, v8.S[0]
    smlal2 v0.2D, v12.4S, v8.S[1]
    bfi x5, x6, #32, #29
    smlal2 v0.2D, v2.4S, v8.S[2]
    lsr x6, x6, #29
    str x5, [sp, #920]
    smlal v0.2D, v12.2S, v8.S[3]
    smlal v0.2D, v2.2S, v9.S[0]
    smlal2 v0.2D, v11.4S, v9.S[1]
    smlal2 v0.2D, v1.4S, v9.S[2]
    smlal v0.2D, v11.2S, v9.S[3]
    smlal v0.2D, v1.2S, v10.S[0]
    smlal v16.2D, v5.2S, v6.S[2]
    smlal2 v16.2D, v14.4S, v6.S[3]
    smlal2 v16.2D, v4.4S, v7.S[0]
    smlal v16.2D, v14.2S, v7.S[1]
    smlal v16.2D, v4.2S, v7.S[2]
    smlal2 v16.2D, v13.4S, v7.S[3]
    smlal2 v16.2D, v3.4S, v8.S[0]
    smlal v16.2D, v13.2S, v8.S[1]
    smlal v16.2D, v3.2S, v8.S[2]
    smlal2 v16.2D, v12.4S, v8.S[3]
    smlal2 v16.2D, v2.4S, v9.S[0]
    smlal v16.2D, v12.2S, v9.S[1]
    smlal v16.2D, v2.2S, v9.S[2]
    smlal2 v16.2D, v11.4S, v9.S[3]
    smlal2 v16.2D, v1.4S, v10.S[0]
    ldr d1, [sp, #864]
    umlal v0.2D, v1.2S, v15.2S
    umov x5, v0.d[0]
    add x5, x5, x6
    umov x6, v0.d[1]
    add x6, x6, #0x40000
    add x6, x6, x5, lsr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #29, #29
    lsr x6, x6, #29
    lsl x7, x5, #16
    lsr x5, x5, #48
    ldr d0, [sp, #872]
    umlal v16.2D, v0.2S, v15.2S
    umov x8, v16.d[0]
    add x6, x8, x6
    umov x8, v16.d[1]
    add x8, x8, x6, lsr     #29
    and x6, x6, #0x1fffffff
    bfi x6, x8, #29, #29
    lsr x8, x8, #29
    bfi x5, x6, #10, #54
    lsr x6, x6, #54
    ldr q0, [sp, #272]
    smlal v0.2D, v5.2S, v7.S[0]
    smlal2 v0.2D, v14.4S, v7.S[1]
    ldr q1, [sp, #288]
    smlal2 v0.2D, v4.4S, v7.S[2]
    smlal v0.2D, v14.2S, v7.S[3]
    smlal v0.2D, v4.2S, v8.S[0]
    smlal2 v0.2D, v13.4S, v8.S[1]
    smlal2 v0.2D, v3.4S, v8.S[2]
    smlal v0.2D, v13.2S, v8.S[3]
    smlal v0.2D, v3.2S, v9.S[0]
    smlal2 v0.2D, v12.4S, v9.S[1]
    smlal2 v0.2D, v2.4S, v9.S[2]
    smlal v1.2D, v5.2S, v7.S[2]
    smlal2 v1.2D, v14.4S, v7.S[3]
    smlal2 v1.2D, v4.4S, v8.S[0]
    smlal v1.2D, v14.2S, v8.S[1]
    smlal v1.2D, v4.2S, v8.S[2]
    smlal2 v1.2D, v13.4S, v8.S[3]
    smlal2 v1.2D, v3.4S, v9.S[0]
    smlal v1.2D, v13.2S, v9.S[1]
    smlal v1.2D, v3.2S, v9.S[2]
    smlal2 v1.2D, v12.4S, v9.S[3]
    smlal2 v1.2D, v2.4S, v10.S[0]
    smlal v0.2D, v12.2S, v9.S[3]
    smlal v0.2D, v2.2S, v10.S[0]
    ldr d2, [sp, #880]
    umlal v0.2D, v2.2S, v15.2S
    umov x9, v0.d[0]
    add x8, x9, x8
    umov x9, v0.d[1]
    ldr d0, [sp, #888]
    add x9, x9, x8, lsr       #29
    and x8, x8, #0x1fffffff
    bfi x8, x9, #29, #29
    umlal v1.2D, v0.2S, v15.2S
    lsr x9, x9, #29
    ldr q0, [sp, #304]
    bfi x6, x8, #4, #58
    umov x8, v1.d[0]
    smlal v0.2D, v5.2S, v8.S[0]
    smlal2 v0.2D, v14.4S, v8.S[1]
    add x8, x8, x9
    umov x9, v1.d[1]
    smlal2 v0.2D, v4.4S, v8.S[2]
    add x9, x9, x8, lsr       #29
    and x8, x8, #0x1fffffff
    bfi x8, x9, #29, #29
    lsr x9, x9, #29
    bfi x6, x8, #62, #2
    lsr x8, x8, #2
    smlal v0.2D, v14.2S, v8.S[3]
    smlal v0.2D, v4.2S, v9.S[0]
    smlal2 v0.2D, v13.4S, v9.S[1]
    smlal2 v0.2D, v3.4S, v9.S[2]
    smlal v0.2D, v13.2S, v9.S[3]
    smlal v0.2D, v3.2S, v10.S[0]
    ldr q1, [sp, #320]
    smlal v1.2D, v5.2S, v8.S[2]
    smlal2 v1.2D, v14.4S, v8.S[3]
    smlal2 v1.2D, v4.4S, v9.S[0]
    smlal v1.2D, v14.2S, v9.S[1]
    smlal v1.2D, v4.2S, v9.S[2]
    smlal2 v1.2D, v13.4S, v9.S[3]
    smlal2 v1.2D, v3.4S, v10.S[0]
    ldr d2, [sp, #896]
    umlal v0.2D, v2.2S, v15.2S
    umov x10, v0.d[0]
    add x9, x10, x9
    umov x10, v0.d[1]
    add x10, x10, x9, lsr     #29
    and x9, x9, #0x1fffffff
    bfi x9, x10, #29, #29
    lsr x10, x10, #29
    bfi x8, x9, #56, #8
    lsr x9, x9, #8
    ldr d0, [sp, #904]
    ldr d2, [sp, #912]
    umlal v1.2D, v0.2S, v15.2S
    ldr q0, [sp, #336]
    umov x11, v1.d[0]
    smlal v0.2D, v5.2S, v9.S[0]
    smlal2 v0.2D, v14.4S, v9.S[1]
    add x10, x11, x10
    umov x11, v1.d[1]
    ldr q1, [sp, #352]
    smlal2 v0.2D, v4.4S, v9.S[2]
    smlal v0.2D, v14.2S, v9.S[3]
    add x11, x11, x10, lsr       #29
    and x10, x10, #0x1fffffff
    smlal v0.2D, v4.2S, v10.S[0]
    umlal v0.2D, v2.2S, v15.2S
    bfi x10, x11, #29, #29
    smlal v1.2D, v5.2S, v9.S[2]
    bfi x9, x10, #50, #14
    lsr x10, x10, #14
    smlal2 v1.2D, v14.4S, v9.S[3]
    smlal2 v1.2D, v4.4S, v10.S[0]
    lsr x11, x11, #29
    umov x12, v0.d[0]
    add x11, x12, x11
    umov x12, v0.d[1]
    ldr d0, [sp, #920]
    add x12, x12, x11, lsr       #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    umlal v1.2D, v0.2S, v15.2S
    ldr q0, [sp, #368]
    lsr x12, x12, #29
    bfi x10, x11, #44, #20
    lsr x11, x11, #20
    umov x13, v1.d[0]
    smlal v0.2D, v5.2S, v10.S[0]
    add x12, x13, x12
    umov x13, v1.d[1]
    add x13, x13, x12, lsr       #29
    and x12, x12, #0x1fffffff
    umov x14, v0.d[0]
    bfi x12, x13, #29, #29
    lsr x13, x13, #29
    bfi x11, x12, #38, #26
    add x13, x14, x13
    lsr x12, x12, #26
    bfi x12, x13, #32, #32
    lsr x13, x13, #32
    eor x7, x7, #0x8000000000000000
    asr x7, x7, #16
    add x14, x7, x7, lsl     #3
    add x14, x7, x14, lsl     #2
    add x7, x7, x14, lsl     #4
    asr x14, x7, #22
    adds x7, x12, x7, lsl     #42
    adc x12, x13, x14
    movz x4, #48128, lsl #16
    movk x4, #65526, lsl #32
    movk x4, #65535, lsl #48
    and x4, x4, x12, asr     #63
    lsr x3, x12, #63
    subs x5, x5, x3
    sbcs x6, x6, xzr
    stp x5, x6, [x0, #64]
    sbcs x5, x8, xzr
    sbcs x6, x9, xzr
    stp x5, x6, [x0, #80]
    sbcs x5, x10, xzr
    sbcs x6, x11, xzr
    stp x5, x6, [x0, #96]
    sbcs x5, x7, xzr
    sbc x6, x12, x4
    stp x5, x6, [x0, #112]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #928
    ret
#if defined(__ELF__)
.size CDECL(fp2_mul), .-CDECL(fp2_mul)
#endif

// gf/593t2p474m1/fp2/montsqr/ucano_ucano/single/opt/__6.opt.9ee2faa3cc11fbfe.s
// SHA-256 9ee2faa3cc11fbfe93a51d87f892934259e91cc7c27eb8835de999c8efa19383
// Stack frame: 560 bytes.
.p2align 4
.global CDECL(fp2_sqr)
#if defined(__ELF__)
.type CDECL(fp2_sqr), %function
#endif
CDECL(fp2_sqr):
    sub sp, sp, #560
    stp d8, d9, [sp, #0]
    stp d10, d11, [sp, #16]
    stp d12, d13, [sp, #32]
    stp d14, d15, [sp, #48]

// Unpack both coefficients once for the three square convolutions.
    ldr q3, [x1, #16]
    ldr q7, [x1, #0]
    movi v0.16B, #255
    ldr q4, [x1, #32]
    ldr q5, [x1, #48]
    ushr v0.4S, v0.4S, #3
    ext v1.16B, v7.16B, v3.16B, #14
    ext v2.16B, v7.16B, v7.16B, #7
    ext v28.16B, v1.16B, v1.16B, #7
    ushr v2.2D, v2.2D, #2
    ext v3.16B, v3.16B, v4.16B, #13
    ushr v1.2D, v1.2D, #4
    ushr v28.2D, v28.2D, #6
    zip1 v2.2D, v7.2D, v2.2D
    ext v4.16B, v4.16B, v5.16B, #11
    zip1 v1.2D, v1.2D, v28.2D
    ushr v28.2D, v2.2D, #29
    ext v7.16B, v4.16B, v4.16B, #7
    ext v27.16B, v3.16B, v3.16B, #7
    trn1 v2.4S, v2.4S, v28.4S
    ushr v28.2D, v1.2D, #29
    ushr v27.2D, v27.2D, #2
    movi v6.16B, #0
    ext v5.16B, v5.16B, v6.16B, #10
    ushr v4.2D, v4.2D, #4
    zip1 v3.2D, v3.2D, v27.2D
    trn1 v1.4S, v1.4S, v28.4S
    and v2.16B, v2.16B, v0.16B
    ushr v7.2D, v7.2D, #6
    and v1.16B, v1.16B, v0.16B
    ushr v28.2D, v3.2D, #29
    trn1 v27.4S, v3.4S, v28.4S
    str q1, [sp, #352]
    str q2, [sp, #336]
    zip1 v4.2D, v4.2D, v7.2D
    movi v28.16B, #255
    ldr q1, [x1, #64]
    ldr q3, [x1, #80]
    ext v6.16B, v5.16B, v5.16B, #7
    and v7.16B, v27.16B, v0.16B
    ushr v27.2D, v4.2D, #29
    ushr v6.2D, v6.2D, #2
    ext v2.16B, v1.16B, v1.16B, #7
    str q7, [sp, #368]
    trn1 v4.4S, v4.4S, v27.4S
    zip1 v5.2D, v5.2D, v6.2D
    and v7.16B, v4.16B, v0.16B
    ldr q4, [x1, #96]
    ushr v6.2D, v5.2D, #29
    ushr v2.2D, v2.2D, #2
    str q7, [sp, #384]
    trn1 v5.4S, v5.4S, v6.4S
    zip1 v2.2D, v1.2D, v2.2D
    ext v1.16B, v1.16B, v3.16B, #14
    and v7.16B, v5.16B, v0.16B
    ushr v0.4S, v28.4S, #3
    ldr q5, [x1, #112]
    ext v28.16B, v1.16B, v1.16B, #7
    ushr v12.2D, v2.2D, #29
    str q7, [sp, #400]
    ext v3.16B, v3.16B, v4.16B, #13
    ushr v29.2D, v1.2D, #4
    ext v30.16B, v3.16B, v3.16B, #7
    ushr v27.2D, v28.2D, #6
    trn1 v2.4S, v2.4S, v12.4S
    ushr v7.2D, v30.2D, #2
    ext v4.16B, v4.16B, v5.16B, #11
    and v2.16B, v2.16B, v0.16B
    zip1 v1.2D, v29.2D, v27.2D
    ext v6.16B, v4.16B, v4.16B, #7
    movi v28.16B, #0
    str q2, [sp, #416]
    ushr v27.2D, v1.2D, #29
    zip1 v3.2D, v3.2D, v7.2D
    ext v5.16B, v5.16B, v28.16B, #10
    ushr v6.2D, v6.2D, #6
    trn1 v1.4S, v1.4S, v27.4S
    ext v28.16B, v5.16B, v5.16B, #7
    ushr v7.2D, v3.2D, #29
    and v1.16B, v1.16B, v0.16B
    ushr v4.2D, v4.2D, #4
    ushr v28.2D, v28.2D, #2
    trn1 v3.4S, v3.4S, v7.4S
    str q1, [sp, #432]
    zip1 v4.2D, v4.2D, v6.2D
    zip1 v5.2D, v5.2D, v28.2D
    and v3.16B, v3.16B, v0.16B
    ushr v28.2D, v4.2D, #29
    str q3, [sp, #448]
    ushr v6.2D, v5.2D, #29
    trn1 v4.4S, v4.4S, v28.4S
    trn1 v5.4S, v5.4S, v6.4S
    and v4.16B, v4.16B, v0.16B
    and v0.16B, v5.16B, v0.16B
    str q4, [sp, #464]
    str q0, [sp, #480]

// Save the real input square as uncarried coefficient pairs.
    ldr q18, [sp, #368]
    ldr q19, [sp, #336]
    mov x15, #0x100000000
    dup v10.2D, x15
    ldr q9, [sp, #384]
    ldr q14, [sp, #352]
    ldr q26, [sp, #400]
    shl v22.4S, v19.4S, #1
    ext v27.16B, v18.16B, v9.16B, #4
    ext v5.16B, v14.16B, v18.16B, #4
    umull v4.2D, v26.2S, v22.S[0]
    ext v30.16B, v9.16B, v26.16B, #4
    umull2 v28.2D, v9.4S, v22.S[0]
    ushl v8.4S, v18.4S, v10.4S
    umull v21.2D, v14.2S, v22.S[0]
    ushl v1.4S, v9.4S, v10.4S
    umlal2 v4.2D, v30.4S, v22.S[1]
    shl v6.4S, v18.4S, #1
    umlal2 v4.2D, v9.4S, v22.S[2]
    shl v2.4S, v14.4S, #1
    umlal v4.2D, v30.2S, v22.S[3]
    ushl v20.4S, v14.4S, v10.4S
    umlal v4.2D, v9.2S, v2.S[0]
    shl v29.4S, v9.4S, #1
    umlal2 v4.2D, v27.4S, v2.S[1]
    ext v3.16B, v19.16B, v14.16B, #4
    umlal2 v4.2D, v18.4S, v2.S[2]
    ushl v12.4S, v19.4S, v10.4S
    umlal v4.2D, v27.2S, v2.S[3]
    ushl v15.4S, v27.4S, v10.4S
    umlal v4.2D, v8.2S, v18.S[0]
    ushl v23.4S, v5.4S, v10.4S
    ushl v24.4S, v3.4S, v10.4S
    umull v11.2D, v9.2S, v22.S[0]
    umull v16.2D, v18.2S, v22.S[0]
    umlal2 v21.2D, v3.4S, v22.S[1]
    str q4, [sp, #192]
    umlal2 v21.2D, v12.4S, v19.S[2]
    ushl v4.4S, v26.4S, v10.4S
    umull v31.2D, v26.2S, v2.S[2]
    umull v17.2D, v12.2S, v19.S[0]
    umull v7.2D, v26.2S, v22.S[2]
    str q21, [sp, #96]
    umull2 v0.2D, v18.4S, v22.S[0]
    umull v21.2D, v26.2S, v6.S[0]
    str q17, [sp, #64]
    umlal2 v7.2D, v30.4S, v22.S[3]
    umlal2 v31.2D, v30.4S, v2.S[3]
    umlal2 v21.2D, v30.4S, v6.S[1]
    umlal2 v21.2D, v9.4S, v6.S[2]
    umlal v21.2D, v30.2S, v6.S[3]
    umlal v21.2D, v1.2S, v9.S[0]
    umlal2 v31.2D, v9.4S, v6.S[0]
    umlal v31.2D, v30.2S, v6.S[1]
    umlal v31.2D, v9.2S, v6.S[2]
    str q21, [sp, #256]
    umlal2 v31.2D, v15.4S, v18.S[3]
    umull v25.2D, v26.2S, v29.S[0]
    umull v13.2D, v26.2S, v29.S[2]
    umlal v28.2D, v30.2S, v22.S[1]
    str q31, [sp, #240]
    umlal v28.2D, v9.2S, v22.S[2]
    umlal2 v28.2D, v27.4S, v22.S[3]
    umlal2 v28.2D, v18.4S, v2.S[0]
    umlal v28.2D, v27.2S, v2.S[1]
    umlal v28.2D, v18.2S, v2.S[2]
    umlal2 v28.2D, v23.4S, v14.S[3]
    umlal2 v25.2D, v30.4S, v29.S[1]
    umlal2 v25.2D, v1.4S, v9.S[2]
    umlal2 v11.2D, v27.4S, v22.S[1]
    str q28, [sp, #176]
    umlal2 v11.2D, v18.4S, v22.S[2]
    umlal v11.2D, v27.2S, v22.S[3]
    str q25, [sp, #288]
    umlal v11.2D, v18.2S, v2.S[0]
    umlal2 v11.2D, v5.4S, v2.S[1]
    umlal2 v11.2D, v20.4S, v14.S[2]
    umlal2 v16.2D, v5.4S, v22.S[1]
    umlal2 v16.2D, v14.4S, v22.S[2]
    umlal v16.2D, v5.2S, v22.S[3]
    str q11, [sp, #160]
    umlal v16.2D, v20.2S, v14.S[0]
    umull v11.2D, v26.2S, v6.S[2]
    umull v17.2D, v26.2S, v2.S[0]
    umlal v0.2D, v27.2S, v22.S[1]
    str q16, [sp, #128]
    umull v16.2D, v4.2S, v26.S[0]
    umull2 v4.2D, v14.4S, v22.S[0]
    umlal2 v11.2D, v30.4S, v6.S[3]
    umlal2 v11.2D, v9.4S, v29.S[0]
    umlal v4.2D, v5.2S, v22.S[1]
    str q16, [sp, #320]
    umlal v4.2D, v14.2S, v22.S[2]
    umlal2 v4.2D, v24.4S, v19.S[3]
    umlal v0.2D, v18.2S, v22.S[2]
    umlal2 v0.2D, v5.4S, v22.S[3]
    umlal2 v0.2D, v14.4S, v2.S[0]
    str q4, [sp, #112]
    umull2 v4.2D, v19.4S, v22.S[0]
    umlal v0.2D, v23.2S, v14.S[1]
    umlal2 v7.2D, v9.4S, v2.S[0]
    umlal v4.2D, v24.2S, v19.S[1]
    umlal v7.2D, v30.2S, v2.S[1]
    str q0, [sp, #144]
    umlal v7.2D, v9.2S, v2.S[2]
    umlal2 v7.2D, v27.4S, v2.S[3]
    str q4, [sp, #80]
    umlal2 v7.2D, v18.4S, v6.S[0]
    umlal v7.2D, v15.2S, v18.S[1]
    umlal2 v17.2D, v30.4S, v2.S[1]
    umlal2 v17.2D, v9.4S, v2.S[2]
    umlal v17.2D, v30.2S, v2.S[3]
    str q7, [sp, #208]
    ushl v7.4S, v30.4S, v10.4S
    umlal v17.2D, v9.2S, v6.S[0]
    umlal2 v17.2D, v27.4S, v6.S[1]
    umlal2 v13.2D, v7.4S, v9.S[3]
    umlal v11.2D, v7.2S, v9.S[1]
    umlal2 v17.2D, v8.4S, v18.S[2]
    str q13, [sp, #304]
    str q11, [sp, #272]
    str q17, [sp, #224]

// Carry the signed difference of the two input squares.
    ldr q2, [sp, #448]
    ldr q0, [sp, #416]
    mov x5, #0x100000000
    movz x9, #17408
    ldr q19, [sp, #80]
    movk x9, #9, lsl #16
    ldr q1, [sp, #432]
    dup v13.2D, x5
    ldr q31, [sp, #112]
    dup v14.2S, w9
    ldr q23, [sp, #128]
    ldr q28, [sp, #96]
    ldr q3, [sp, #464]
    ushl v15.4S, v0.4S, v13.4S
    ldr q4, [sp, #480]
    ldr q8, [sp, #64]
    shl v5.4S, v0.4S, #1
    ext v29.16B, v0.16B, v1.16B, #4
    ushl v9.4S, v1.4S, v13.4S
    umull v21.2D, v15.2S, v0.S[0]
    umull2 v26.2D, v1.4S, v5.S[0]
    ext v10.16B, v1.16B, v2.16B, #4
    ext v12.16B, v3.16B, v4.16B, #4
    umull2 v7.2D, v0.4S, v5.S[0]
    umull v16.2D, v1.2S, v5.S[0]
    ushl v18.4S, v29.4S, v13.4S
    sub v22.2D, v8.2D, v21.2D
    add v27.2D, v8.2D, v21.2D
    ext v11.16B, v2.16B, v3.16B, #4
    ldr q17, [sp, #144]
    str q27, [sp, #64]
    umlal v7.2D, v18.2S, v0.S[1]
    umov x13, v22.d[0]
    umlal2 v16.2D, v29.4S, v5.S[1]
    umov x6, v22.d[1]
    ldr q27, [sp, #160]
    shl v8.4S, v3.4S, #1
    umlal2 v16.2D, v15.4S, v0.S[2]
    and x9, x13, #0x1fffffff
    add x7, x6, x13, asr                 #29
    umlal v26.2D, v10.2S, v5.S[1]
    shl v6.4S, v1.4S, #1
    sub v29.2D, v19.2D, v7.2D
    umlal v26.2D, v1.2S, v5.S[2]
    asr x6, x7, #29
    umlal2 v26.2D, v18.4S, v0.S[3]
    bfi x9, x7, #32, #29
    add v20.2D, v19.2D, v7.2D
    add v15.2D, v28.2D, v16.2D
    str x9, [sp, #496]
    umov x5, v29.d[0]
    umov x17, v29.d[1]
    str q20, [sp, #80]
    umull v0.2D, v2.2S, v5.S[0]
    str q15, [sp, #96]
    add x8, x5, x6
    sub v22.2D, v28.2D, v16.2D
    sub v29.2D, v31.2D, v26.2D
    umov x6, v22.d[1]
    umull2 v28.2D, v2.4S, v5.S[0]
    and x15, x8, #0x1fffffff
    add x9, x17, x8, asr               #29
    umov x16, v22.d[0]
    umlal2 v0.2D, v10.4S, v5.S[1]
    bfi x15, x9, #32, #29
    asr x12, x9, #29
    umlal2 v0.2D, v1.4S, v5.S[2]
    umov x14, v29.d[0]
    add x5, x16, x12
    umov x9, v29.d[1]
    str x15, [sp, #504]
    umull v29.2D, v3.2S, v5.S[0]
    and x8, x5, #0x1fffffff
    shl v7.4S, v2.4S, #1
    add x11, x6, x5, asr                 #29
    umlal v0.2D, v10.2S, v5.S[3]
    ushl v16.4S, v10.4S, v13.4S
    umlal v0.2D, v9.2S, v1.S[0]
    asr x6, x11, #29
    add v31.2D, v31.2D, v26.2D
    umlal2 v29.2D, v11.4S, v5.S[1]
    bfi x8, x11, #32, #29
    add x16, x14, x6
    str x8, [sp, #512]
    umlal2 v29.2D, v2.4S, v5.S[2]
    and x12, x16, #0x1fffffff
    add x11, x9, x16, asr               #29
    str q31, [sp, #112]
    asr x9, x11, #29
    bfi x12, x11, #32, #29
    umlal v28.2D, v11.2S, v5.S[1]
    str x12, [sp, #520]
    add v24.2D, v23.2D, v0.2D
    umlal v28.2D, v2.2S, v5.S[2]
    sub v15.2D, v23.2D, v0.2D
    umlal2 v28.2D, v10.4S, v5.S[3]
    str q24, [sp, #128]
    umlal2 v28.2D, v1.4S, v6.S[0]
    umlal v28.2D, v16.2S, v1.S[1]
    umov x5, v15.d[0]
    umov x6, v15.d[1]
    umlal v29.2D, v11.2S, v5.S[3]
    add x16, x5, x9
    umlal v29.2D, v2.2S, v6.S[0]
    and x5, x16, #0x1fffffff
    add x9, x6, x16, asr                 #29
    umlal2 v29.2D, v10.4S, v6.S[1]
    umlal2 v29.2D, v9.4S, v1.S[2]
    sub v15.2D, v17.2D, v28.2D
    umull2 v9.2D, v3.4S, v5.S[0]
    bfi x5, x9, #32, #29
    add v18.2D, v17.2D, v28.2D
    ldr d28, [sp, #504]
    str x5, [sp, #528]
    umull v0.2D, v4.2S, v5.S[0]
    asr x6, x9, #29
    ldr q25, [sp, #240]
    str q18, [sp, #144]
    umov x5, v15.d[0]
    umlal v9.2D, v12.2S, v5.S[1]
    ldr q22, [sp, #224]
    ldr q24, [sp, #176]
    umov x15, v15.d[1]
    umlal v9.2D, v3.2S, v5.S[2]
    add x9, x5, x6
    umlal2 v9.2D, v11.4S, v5.S[3]
    sub v31.2D, v27.2D, v29.2D
    and x5, x9, #0x1fffffff
    add x6, x15, x9, asr                 #29
    umlal2 v9.2D, v2.4S, v6.S[0]
    umov x12, v31.d[0]
    umlal v9.2D, v11.2S, v6.S[1]
    bfi x5, x6, #32, #29
    asr x10, x6, #29
    umov x16, v31.d[1]
    umlal v9.2D, v2.2S, v6.S[2]
    umlal2 v9.2D, v16.4S, v1.S[3]
    ushl v1.4S, v2.4S, v13.4S
    str x5, [sp, #536]
    add x12, x12, x10
    and x5, x12, #0x1fffffff
    add x9, x16, x12, asr           #29
    umull v31.2D, v4.2S, v5.S[2]
    umlal2 v0.2D, v12.4S, v5.S[1]
    asr x6, x9, #29
    bfi x5, x9, #32, #29
    add v27.2D, v27.2D, v29.2D
    str x5, [sp, #544]
    ldr q19, [sp, #192]
    umlal2 v0.2D, v3.4S, v5.S[2]
    umlal v0.2D, v12.2S, v5.S[3]
    sub v17.2D, v24.2D, v9.2D
    ldr d10, [sp, #520]
    ldr d29, [sp, #496]
    umlal v0.2D, v3.2S, v6.S[0]
    str q27, [sp, #160]
    add v24.2D, v24.2D, v9.2D
    umov x13, v17.d[0]
    umlal2 v0.2D, v11.4S, v6.S[1]
    umlal2 v0.2D, v2.4S, v6.S[2]
    umov x9, v17.d[1]
    str q24, [sp, #176]
    add x13, x13, x6
    umlal v0.2D, v11.2S, v6.S[3]
    umlal v0.2D, v1.2S, v2.S[0]
    add x6, x9, x13, asr                 #29
    and x5, x13, #0x1fffffff
    umlal2 v31.2D, v12.4S, v5.S[3]
    ushl v5.4S, v11.4S, v13.4S
    asr x9, x6, #29
    bfi x5, x6, #32, #29
    umlal2 v31.2D, v3.4S, v6.S[0]
    str x5, [sp, #552]
    umlal v31.2D, v12.2S, v6.S[1]
    sub v24.2D, v19.2D, v0.2D
    umlal v31.2D, v3.2S, v6.S[2]
    ldr d27, [sp, #528]
    ldr q17, [sp, #208]
    add v16.2D, v19.2D, v0.2D
    umlal2 v31.2D, v11.4S, v6.S[3]
    umlal2 v31.2D, v2.4S, v7.S[0]
    str q16, [sp, #192]
    umlal v31.2D, v5.2S, v2.S[1]
    umlal v24.2D, v29.2S, v14.2S
    umull v29.2D, v4.2S, v6.S[2]
    umull v0.2D, v4.2S, v6.S[0]
    sub v9.2D, v17.2D, v31.2D
    add v15.2D, v17.2D, v31.2D
    ldr d31, [sp, #512]
    umov x6, v24.d[1]
    umlal2 v29.2D, v12.4S, v6.S[3]
    str q15, [sp, #208]
    umlal v9.2D, v28.2S, v14.2S
    umov x5, v24.d[0]
    ldr d28, [sp, #536]
    add x6, x6, #0x40000
    umlal2 v29.2D, v3.4S, v7.S[0]
    add x5, x5, x9
    umlal v29.2D, v12.2S, v7.S[1]
    add x16, x6, x5, asr             #29
    and x15, x5, #0x1fffffff
    umlal v29.2D, v3.2S, v7.S[2]
    umov x7, v9.d[0]
    umlal2 v29.2D, v5.4S, v2.S[3]
    asr x6, x16, #29
    umlal2 v0.2D, v12.4S, v6.S[1]
    ldr q16, [sp, #256]
    umov x9, v9.d[1]
    sub v24.2D, v25.2D, v29.2D
    add x6, x7, x6
    umlal2 v0.2D, v3.4S, v6.S[2]
    and x12, x6, #0x1fffffff
    umlal v0.2D, v12.2S, v6.S[3]
    ldr q6, [sp, #272]
    add x11, x9, x6, asr                 #29
    ushl v5.4S, v12.4S, v13.4S
    umlal v0.2D, v3.2S, v7.S[0]
    bfi x15, x16, #29, #29
    asr x7, x11, #29
    bfi x12, x11, #29, #29
    umlal2 v0.2D, v11.4S, v7.S[1]
    mov x5, x15
    orr x5, x5, x12, lsl               #58
    lsr x6, x12, #6
    umlal2 v0.2D, v1.4S, v2.S[2]
    ushl v1.4S, v3.4S, v13.4S
    umlal v24.2D, v10.2S, v14.2S
    add v23.2D, v25.2D, v29.2D
    umull v30.2D, v4.2S, v7.S[0]
    umull v29.2D, v4.2S, v7.S[2]
    str q23, [sp, #240]
    sub v20.2D, v22.2D, v0.2D
    umull v11.2D, v4.2S, v8.S[0]
    add v9.2D, v22.2D, v0.2D
    umlal2 v30.2D, v12.4S, v7.S[1]
    ldr q2, [sp, #304]
    eor x14, x5, #0x800000000000
    umov x16, v24.d[1]
    umlal v20.2D, v31.2S, v14.2S
    umov x9, v24.d[0]
    umlal2 v30.2D, v3.4S, v7.S[2]
    str q9, [sp, #224]
    umlal v30.2D, v12.2S, v7.S[3]
    umlal v30.2D, v1.2S, v3.S[0]
    umov x8, v20.d[0]
    umlal2 v29.2D, v12.4S, v7.S[3]
    umlal2 v11.2D, v12.4S, v8.S[1]
    ushl v7.4S, v4.4S, v13.4S
    umov x15, v20.d[1]
    umlal2 v29.2D, v3.4S, v8.S[0]
    add x7, x8, x7
    and x12, x7, #0x1fffffff
    ldr d31, [sp, #544]
    sub v0.2D, v16.2D, v30.2D
    umlal v29.2D, v5.2S, v3.S[1]
    add x15, x15, x7, asr                 #29
    umull v25.2D, v4.2S, v8.S[2]
    umlal v0.2D, v27.2S, v14.2S
    ldr q27, [sp, #288]
    asr x8, x15, #29
    umlal2 v11.2D, v1.4S, v3.S[2]
    add v23.2D, v16.2D, v30.2D
    bfi x12, x15, #29, #29
    add v18.2D, v6.2D, v29.2D
    add x17, x9, x8
    sub v29.2D, v6.2D, v29.2D
    lsr x7, x12, #12
    orr x6, x6, x12, lsl                 #52
    umov x11, v0.d[0]
    add x9, x16, x17, asr               #29
    str q18, [sp, #272]
    sbfx x12, x14, #0, #48
    umlal v29.2D, v28.2S, v14.2S
    and x8, x17, #0x1fffffff
    bfi x8, x9, #29, #29
    umov x10, v0.d[1]
    umull v0.2D, v7.2S, v4.S[0]
    asr x9, x9, #29
    orr x7, x7, x8, lsl                   #46
    add x9, x11, x9
    lsr x17, x8, #18
    umlal2 v25.2D, v5.4S, v3.S[3]
    add x13, x10, x9, asr               #29
    ldr d12, [sp, #552]
    add v24.2D, v27.2D, v11.2D
    movz x4, #48128, lsl #16
    movk x4, #65526, lsl #32
    sub v18.2D, v27.2D, v11.2D
    ldr q28, [sp, #320]
    umov x16, v29.d[0]
    str q24, [sp, #288]
    umov x11, v29.d[1]
    umlal v18.2D, v31.2S, v14.2S
    asr x10, x13, #29
    and x15, x9, #0x1fffffff
    add v3.2D, v2.2D, v25.2D
    bfi x15, x13, #29, #29
    add x10, x16, x10
    sub v27.2D, v28.2D, v0.2D
    orr x8, x17, x15, lsl               #40
    movz x17, #593
    sub v1.2D, v2.2D, v25.2D
    add x11, x11, x10, asr                   #29
    umov x13, v27.d[0]
    mul x14, x12, x17
    lsr x9, x15, #24
    and x16, x10, #0x1fffffff
    bfi x16, x11, #29, #29
    umov x10, v18.d[0]
    asr x11, x11, #29
    umlal v1.2D, v12.2S, v14.2S
    orr x12, x9, x16, lsl                 #34
    str q3, [sp, #304]
    str q23, [sp, #256]
    umov x15, v18.d[1]
    add x9, x10, x11
    add v10.2D, v28.2D, v0.2D
    movk x4, #65535, lsl #48
    add x15, x15, x9, asr               #29
    and x11, x9, #0x1fffffff
    extr x9, x6, x5, #48
    bfi x11, x15, #29, #29
    umov x10, v1.d[0]
    str q10, [sp, #320]
    lsr x17, x16, #30
    asr x16, x15, #29
    umov x5, v1.d[1]
    add x16, x10, x16
    extr x15, x12, x8, #48
    orr x10, x17, x11, lsl                   #28
    add x17, x5, x16, asr                 #29
    and x5, x16, #0x1fffffff
    extr x16, x10, x12, #48
    asr x12, x17, #29
    bfi x5, x17, #29, #29
    lsr x17, x11, #36
    lsr x11, x5, #42
    orr x5, x17, x5, lsl                 #22
    add x17, x13, x12
    orr x13, x11, x17, lsl                 #16
    extr x12, x13, x5, #48
    asr x11, x17, #63
    mov x11, x11
    extr x11, x11, x13, #48
    adds x12, x12, x14, lsl           #42
    asr x13, x14, #22
    adc x17, x11, x13
    extr x14, x7, x6, #48
    extr x6, x8, x7, #48
    lsr x3, x17, #63
    subs x13, x9, x3
    and x4, x4, x17, asr           #63
    sbcs x8, x14, xzr
    extr x11, x5, x10, #48
    stp x13, x8, [x0, #0]
    sbcs x9, x6, xzr
    sbcs x14, x15, xzr
    stp x9, x14, [x0, #16]
    sbcs x6, x16, xzr
    sbcs x16, x11, xzr
    sbcs x7, x12, xzr
    stp x6, x16, [x0, #32]
    sbc x5, x17, x4
    stp x7, x5, [x0, #48]

// Square the uncarried input sum and cancel the two individual squares.
    ldr q0, [sp, #336]
    ldr q5, [sp, #416]
    mov x5, #0x100000000
    ldr q16, [sp, #64]
    ldr q7, [sp, #448]
    dup v12.2D, x5
    movz x5, #17408
    ldr q4, [sp, #400]
    movk x5, #9, lsl #16
    ldr q6, [sp, #432]
    dup v13.2S, w5
    ldr q9, [sp, #480]
    ldr q3, [sp, #384]
    add v0.4S, v0.4S, v5.4S
    ldr q1, [sp, #352]
    ldr q8, [sp, #464]
    ushl v14.4S, v0.4S, v12.4S
    add v4.4S, v4.4S, v9.4S
    ldr q2, [sp, #368]
    shl v5.4S, v0.4S, #1
    umull v15.2D, v14.2S, v0.S[0]
    add v1.4S, v1.4S, v6.4S
    add v3.4S, v3.4S, v8.4S
    add v2.4S, v2.4S, v7.4S
    ext v17.16B, v0.16B, v1.16B, #4
    sub v15.2D, v15.2D, v16.2D
    umull2 v16.2D, v0.4S, v5.S[0]
    ext v10.16B, v2.16B, v3.16B, #4
    ushl v18.4S, v17.4S, v12.4S
    umov x5, v15.d[0]
    ext v11.16B, v3.16B, v4.16B, #4
    umov x6, v15.d[1]
    umlal v16.2D, v18.2S, v0.S[1]
    ldr q18, [sp, #80]
    ext v9.16B, v1.16B, v2.16B, #4
    shl v7.4S, v2.4S, #1
    add x6, x6, x5, lsr       #29
    shl v6.4S, v1.4S, #1
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    sub v16.2D, v16.2D, v18.2D
    str x5, [sp, #496]
    shl v8.4S, v3.4S, #1
    umov x5, v16.d[0]
    add x5, x5, x6
    umov x6, v16.d[1]
    add x6, x6, x5, lsr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #504]
    umull v15.2D, v1.2S, v5.S[0]
    umlal2 v15.2D, v17.4S, v5.S[1]
    umlal2 v15.2D, v14.4S, v0.S[2]
    ldr q14, [sp, #96]
    sub v14.2D, v15.2D, v14.2D
    umull2 v15.2D, v1.4S, v5.S[0]
    umlal v15.2D, v9.2S, v5.S[1]
    umlal v15.2D, v1.2S, v5.S[2]
    ushl v16.4S, v17.4S, v12.4S
    umlal2 v15.2D, v16.4S, v0.S[3]
    ldr q0, [sp, #112]
    sub v0.2D, v15.2D, v0.2D
    umov x5, v14.d[0]
    add x5, x5, x6
    umov x6, v14.d[1]
    add x6, x6, x5, lsr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #512]
    umov x5, v0.d[0]
    ldr q17, [sp, #144]
    add x5, x5, x6
    umov x6, v0.d[1]
    umull v0.2D, v2.2S, v5.S[0]
    ushl v14.4S, v1.4S, v12.4S
    ldr q15, [sp, #128]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    umlal2 v0.2D, v9.4S, v5.S[1]
    ushl v16.4S, v9.4S, v12.4S
    bfi x5, x6, #32, #29
    umlal2 v0.2D, v1.4S, v5.S[2]
    str x5, [sp, #520]
    lsr x6, x6, #29
    umlal v0.2D, v9.2S, v5.S[3]
    umlal v0.2D, v14.2S, v1.S[0]
    sub v0.2D, v0.2D, v15.2D
    umull2 v15.2D, v2.4S, v5.S[0]
    umov x5, v0.d[0]
    umlal v15.2D, v10.2S, v5.S[1]
    add x5, x5, x6
    umlal v15.2D, v2.2S, v5.S[2]
    umov x6, v0.d[1]
    umlal2 v15.2D, v9.4S, v5.S[3]
    umlal2 v15.2D, v1.4S, v6.S[0]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    umlal v15.2D, v16.2S, v1.S[1]
    bfi x5, x6, #32, #29
    umull v0.2D, v3.2S, v5.S[0]
    lsr x6, x6, #29
    str x5, [sp, #528]
    sub v15.2D, v15.2D, v17.2D
    umlal2 v0.2D, v10.4S, v5.S[1]
    umlal2 v0.2D, v2.4S, v5.S[2]
    umov x5, v15.d[0]
    add x5, x5, x6
    umov x6, v15.d[1]
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #536]
    umlal v0.2D, v10.2S, v5.S[3]
    umlal v0.2D, v2.2S, v6.S[0]
    umlal2 v0.2D, v9.4S, v6.S[1]
    umlal2 v0.2D, v14.4S, v1.S[2]
    ldr q9, [sp, #160]
    sub v0.2D, v0.2D, v9.2D
    umull2 v9.2D, v3.4S, v5.S[0]
    umlal v9.2D, v11.2S, v5.S[1]
    umlal v9.2D, v3.2S, v5.S[2]
    umlal2 v9.2D, v10.4S, v5.S[3]
    umlal2 v9.2D, v2.4S, v6.S[0]
    umlal v9.2D, v10.2S, v6.S[1]
    umlal v9.2D, v2.2S, v6.S[2]
    umlal2 v9.2D, v16.4S, v1.S[3]
    ldr q1, [sp, #176]
    sub v1.2D, v9.2D, v1.2D
    umov x5, v0.d[0]
    add x5, x5, x6
    umov x6, v0.d[1]
    add x6, x6, x5, lsr     #29
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #544]
    umov x5, v1.d[0]
    add x5, x5, x6
    umov x6, v1.d[1]
    umull v0.2D, v4.2S, v5.S[0]
    ushl v1.4S, v2.4S, v12.4S
    add x6, x6, x5, lsr       #29
    ldr q9, [sp, #192]
    ldr d14, [sp, #496]
    and x5, x5, #0x1fffffff
    bfi x5, x6, #32, #29
    lsr x6, x6, #29
    str x5, [sp, #552]
    umlal2 v0.2D, v11.4S, v5.S[1]
    umlal2 v0.2D, v3.4S, v5.S[2]
    umlal v0.2D, v11.2S, v5.S[3]
    umlal v0.2D, v3.2S, v6.S[0]
    umlal2 v0.2D, v10.4S, v6.S[1]
    umlal2 v0.2D, v2.4S, v6.S[2]
    umlal v0.2D, v10.2S, v6.S[3]
    umlal v0.2D, v1.2S, v2.S[0]
    sub v0.2D, v0.2D, v9.2D
    umull v9.2D, v4.2S, v5.S[2]
    umlal v0.2D, v14.2S, v13.2S
    ldr q14, [sp, #208]
    umlal2 v9.2D, v11.4S, v5.S[3]
    ushl v5.4S, v10.4S, v12.4S
    umlal2 v9.2D, v3.4S, v6.S[0]
    umlal v9.2D, v11.2S, v6.S[1]
    umlal v9.2D, v3.2S, v6.S[2]
    umov x5, v0.d[0]
    umlal2 v9.2D, v10.4S, v6.S[3]
    add x5, x5, x6
    umov x6, v0.d[1]
    ldr d0, [sp, #504]
    umlal2 v9.2D, v2.4S, v7.S[0]
    umlal v9.2D, v5.2S, v2.S[1]
    add x6, x6, #0x40000
    add x6, x6, x5, lsr       #29
    and x5, x5, #0x1fffffff
    sub v9.2D, v9.2D, v14.2D
    bfi x5, x6, #29, #29
    mov x5, x5
    umlal v9.2D, v0.2S, v13.2S
    umov x7, v9.d[0]
    lsr x6, x6, #29
    add x6, x7, x6
    umov x7, v9.d[1]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #29, #29
    lsr x7, x7, #29
    orr x5, x5, x6, lsl     #58
    lsr x6, x6, #6
    umull v0.2D, v4.2S, v6.S[0]
    umlal2 v0.2D, v11.4S, v6.S[1]
    umlal2 v0.2D, v3.4S, v6.S[2]
    umlal v0.2D, v11.2S, v6.S[3]
    umlal v0.2D, v3.2S, v7.S[0]
    umlal2 v0.2D, v10.4S, v7.S[1]
    umlal2 v0.2D, v1.4S, v2.S[2]
    ldr q1, [sp, #224]
    sub v0.2D, v0.2D, v1.2D
    umull v1.2D, v4.2S, v6.S[2]
    umlal2 v1.2D, v11.4S, v6.S[3]
    umlal2 v1.2D, v3.4S, v7.S[0]
    umlal v1.2D, v11.2S, v7.S[1]
    umlal v1.2D, v3.2S, v7.S[2]
    umlal2 v1.2D, v5.4S, v2.S[3]
    ldr q2, [sp, #240]
    sub v1.2D, v1.2D, v2.2D
    ldr d2, [sp, #512]
    umlal v0.2D, v2.2S, v13.2S
    umov x8, v0.d[0]
    add x7, x8, x7
    umov x8, v0.d[1]
    ldr d0, [sp, #520]
    ldr d6, [sp, #528]
    ushl v5.4S, v11.4S, v12.4S
    add x8, x8, x7, lsr       #29
    and x7, x7, #0x1fffffff
    bfi x7, x8, #29, #29
    lsr x8, x8, #29
    umlal v1.2D, v0.2S, v13.2S
    orr x6, x6, x7, lsl       #52
    lsr x7, x7, #12
    umull v0.2D, v4.2S, v7.S[0]
    umov x9, v1.d[0]
    umlal2 v0.2D, v11.4S, v7.S[1]
    umlal2 v0.2D, v3.4S, v7.S[2]
    add x8, x9, x8
    umov x9, v1.d[1]
    umlal v0.2D, v11.2S, v7.S[3]
    ushl v1.4S, v3.4S, v12.4S
    add x9, x9, x8, lsr       #29
    and x8, x8, #0x1fffffff
    umlal v0.2D, v1.2S, v3.S[0]
    ldr q2, [sp, #256]
    bfi x8, x9, #29, #29
    lsr x9, x9, #29
    orr x7, x7, x8, lsl       #46
    lsr x8, x8, #18
    sub v0.2D, v0.2D, v2.2D
    umull v2.2D, v4.2S, v7.S[2]
    umlal v0.2D, v6.2S, v13.2S
    ldr q6, [sp, #272]
    umlal2 v2.2D, v11.4S, v7.S[3]
    umlal2 v2.2D, v3.4S, v8.S[0]
    umlal v2.2D, v5.2S, v3.S[1]
    umov x10, v0.d[0]
    add x9, x10, x9
    umov x10, v0.d[1]
    sub v2.2D, v2.2D, v6.2D
    add x10, x10, x9, lsr       #29
    and x9, x9, #0x1fffffff
    bfi x9, x10, #29, #29
    lsr x10, x10, #29
    orr x8, x8, x9, lsl       #40
    lsr x9, x9, #24
    ldr d0, [sp, #536]
    umlal v2.2D, v0.2S, v13.2S
    umov x11, v2.d[0]
    add x10, x11, x10
    umov x11, v2.d[1]
    add x11, x11, x10, lsr     #29
    and x10, x10, #0x1fffffff
    bfi x10, x11, #29, #29
    lsr x11, x11, #29
    orr x9, x9, x10, lsl     #34
    lsr x10, x10, #30
    umull v0.2D, v4.2S, v8.S[0]
    umlal2 v0.2D, v11.4S, v8.S[1]
    umlal2 v0.2D, v1.4S, v3.S[2]
    ldr q1, [sp, #288]
    sub v0.2D, v0.2D, v1.2D
    umull v1.2D, v4.2S, v8.S[2]
    umlal2 v1.2D, v5.4S, v3.S[3]
    ldr q2, [sp, #304]
    sub v1.2D, v1.2D, v2.2D
    ldr d2, [sp, #544]
    umlal v0.2D, v2.2S, v13.2S
    umov x12, v0.d[0]
    add x11, x12, x11
    umov x12, v0.d[1]
    add x12, x12, x11, lsr     #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    orr x10, x10, x11, lsl       #28
    lsr x11, x11, #36
    ldr d0, [sp, #552]
    movz x15, #593
    movz x4, #48128, lsl #16
    lsr x12, x12, #29
    movk x4, #65526, lsl #32
    movk x4, #65535, lsl #48
    umlal v1.2D, v0.2S, v13.2S
    ushl v0.4S, v4.4S, v12.4S
    umull v0.2D, v0.2S, v4.S[0]
    umov x13, v1.d[0]
    add x12, x13, x12
    umov x13, v1.d[1]
    ldr q1, [sp, #320]
    add x13, x13, x12, lsr       #29
    and x12, x12, #0x1fffffff
    bfi x12, x13, #29, #29
    sub v0.2D, v0.2D, v1.2D
    lsr x13, x13, #29
    orr x11, x11, x12, lsl       #22
    lsr x12, x12, #42
    umov x14, v0.d[0]
    add x13, x14, x13
    eor x14, x5, #0x800000000000
    orr x12, x12, x13, lsl       #16
    sbfx x14, x14, #0, #48
    mul x14, x14, x15
    mov x13, #0
    extr x13, x13, x12, #48
    extr x12, x12, x11, #48
    extr x5, x6, x5, #48
    asr x15, x14, #22
    extr x6, x7, x6, #48
    adds x12, x12, x14, lsl       #42
    adc x13, x13, x15
    lsr x3, x13, #63
    subs x5, x5, x3
    sbcs x6, x6, xzr
    stp x5, x6, [x0, #64]
    and x4, x4, x13, asr       #63
    extr x5, x8, x7, #48
    extr x6, x9, x8, #48
    sbcs x5, x5, xzr
    sbcs x6, x6, xzr
    stp x5, x6, [x0, #80]
    extr x5, x10, x9, #48
    sbcs x5, x5, xzr
    extr x6, x11, x10, #48
    sbcs x6, x6, xzr
    stp x5, x6, [x0, #96]
    sbcs x5, x12, xzr
    sbc x6, x13, x4
    stp x5, x6, [x0, #112]
    ldp d8, d9, [sp, #0]
    ldp d10, d11, [sp, #16]
    ldp d12, d13, [sp, #32]
    ldp d14, d15, [sp, #48]
    add sp, sp, #560
    ret
#if defined(__ELF__)
.size CDECL(fp2_sqr), .-CDECL(fp2_sqr)
#endif

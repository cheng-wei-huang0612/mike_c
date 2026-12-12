// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cesare Huang
// EvolveMul Cortex-A76 kernels. Source archive hashes are listed per function.
// p = 77 * 2^566 - 1, R = 2^576. Coefficients use 9 little-endian 64-bit limbs.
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

// gf/77t2p566m1/fp/montmul/ucano_ucano/single/opt/__3.opt.5663cc304eb60642.s
// SHA-256 5663cc304eb60642fbcf7c8706a4afe7d862d58d19ab3a1da8f1e86a24059f62
// Stack frame: 192 bytes.
.p2align 4
.global CDECL(fp_mul)
#if defined(__ELF__)
.type CDECL(fp_mul), %function
#endif
CDECL(fp_mul):
    sub sp, sp, #192
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    movi v2.16B, #255
    ldr q10, [x1, #16]
    mov x6, #0
    ldr q22, [x1, #0]
    ldr q21, [x1, #32]
    movi v18.16B, #255
    ldr q6, [x2, #0]
    ldr q8, [x2, #16]
    ushr v5.4S, v2.4S, #3
    ldr x5, [x1, #64]
    ushr v0.4S, v18.4S, #3
    ldr q23, [x1, #48]
    ext v1.16B, v22.16B, v10.16B, #14
    ext v2.16B, v22.16B, v22.16B, #7
    ext v26.16B, v10.16B, v21.16B, #13
    ext v7.16B, v6.16B, v6.16B, #7
    ext v20.16B, v6.16B, v8.16B, #14
    ushr v16.2D, v2.2D, #2
    ext v4.16B, v26.16B, v26.16B, #7
    ushr v7.2D, v7.2D, #2
    zip1 v16.2D, v22.2D, v16.2D
    fmov d13, x5
    ext v31.16B, v21.16B, v23.16B, #11
    ext v29.16B, v1.16B, v1.16B, #7
    ushr v2.2D, v4.2D, #2
    ext v30.16B, v31.16B, v31.16B, #7
    ushr v21.2D, v16.2D, #29
    zip1 v3.2D, v26.2D, v2.2D
    ushr v12.2D, v20.2D, #4
    trn1 v2.4S, v16.4S, v21.4S
    ushr v16.2D, v1.2D, #4
    ins v13.d[1], x6
    ushr v24.2D, v30.2D, #6
    ushr v19.2D, v31.2D, #4
    ext v14.16B, v23.16B, v13.16B, #10
    ushr v23.2D, v29.2D, #6
    ext v9.16B, v20.16B, v20.16B, #7
    ushr v10.2D, v3.2D, #29
    and v2.16B, v2.16B, v0.16B
    zip1 v18.2D, v19.2D, v24.2D
    ext v24.16B, v14.16B, v14.16B, #7
    ushr v28.2D, v9.2D, #6
    zip1 v7.2D, v6.2D, v7.2D
    ushr v17.2D, v18.2D, #29
    ushr v13.2D, v24.2D, #2
    zip1 v1.2D, v16.2D, v23.2D
    zip1 v31.2D, v12.2D, v28.2D
    ushr v16.2D, v7.2D, #29
    zip1 v13.2D, v14.2D, v13.2D
    ushr v29.2D, v1.2D, #29
    trn1 v4.4S, v18.4S, v17.4S
    trn1 v3.4S, v3.4S, v10.4S
    trn1 v7.4S, v7.4S, v16.4S
    ushr v17.2D, v31.2D, #29
    trn1 v1.4S, v1.4S, v29.4S
    ushr v9.2D, v13.2D, #29
    trn1 v19.4S, v31.4S, v17.4S
    and v4.16B, v4.16B, v0.16B
    and v1.16B, v1.16B, v0.16B
    trn1 v21.4S, v13.4S, v9.4S
    and v3.16B, v3.16B, v0.16B
    and v6.16B, v19.16B, v5.16B
    and v7.16B, v7.16B, v5.16B
    and v0.16B, v21.16B, v0.16B
    movz x17, #32768
    ldr x5, [x2, #64]
    movi v19.16B, #0
    umull v10.2D, v2.2S, v7.S[0]
    ext v14.16B, v3.16B, v4.16B, #4
    ext v15.16B, v4.16B, v0.16B, #4
    ldr q26, [x2, #48]
    ldr q21, [x2, #32]
    ext v11.16B, v19.16B, v2.16B, #12
    mov x22, #0
    mov x15, #0
    umull2 v18.2D, v2.4S, v7.S[0]
    umull v17.2D, v1.2S, v7.S[0]
    mov x11, #0
    ext v12.16B, v2.16B, v1.16B, #4
    ext v13.16B, v1.16B, v3.16B, #4
    fmov d27, x5
    movk x17, #38, lsl #16
    umlal v10.2D, v11.2S, v7.S[1]
    ext v9.16B, v21.16B, v26.16B, #11
    umlal v18.2D, v12.2S, v7.S[1]
    ext v8.16B, v8.16B, v21.16B, #13
    umlal v18.2D, v2.2S, v7.S[2]
    umlal v18.2D, v11.2S, v7.S[3]
    ext v16.16B, v9.16B, v9.16B, #7
    ins v27.d[1], x22
    umov x5, v10.d[0]
    umov x23, v10.d[1]
    ext v22.16B, v8.16B, v8.16B, #7
    ext v25.16B, v26.16B, v27.16B, #10
    ushr v21.2D, v16.2D, #6
    add x5, x5, x15
    dup v16.2S, w17
    add x17, x23, x5, lsr       #29
    bfi x11, x5, #32, #29
    umlal2 v17.2D, v12.4S, v7.S[1]
    ushr v22.2D, v22.2D, #2
    str x11, [sp, #112]
    ext v31.16B, v25.16B, v25.16B, #7
    umov x13, v18.d[0]
    lsr x11, x17, #29
    and x7, x17, #0x1fffffff
    zip1 v8.2D, v8.2D, v22.2D
    ushr v9.2D, v9.2D, #4
    add x23, x13, x11
    ushr v31.2D, v31.2D, #2
    zip1 v9.2D, v9.2D, v21.2D
    umov x15, v18.d[1]
    bfi x7, x23, #32, #29
    str x7, [sp, #120]
    zip1 v20.2D, v25.2D, v31.2D
    ushr v31.2D, v8.2D, #29
    add x16, x15, x23, lsr       #29
    ushr v30.2D, v9.2D, #29
    ushr v26.2D, v20.2D, #29
    trn1 v8.4S, v8.4S, v31.4S
    and x5, x16, #0x1fffffff
    lsr x6, x16, #29
    trn1 v27.4S, v20.4S, v26.4S
    trn1 v9.4S, v9.4S, v30.4S
    ext v10.16B, v0.16B, v19.16B, #4
    and v8.16B, v8.16B, v5.16B
    and v9.16B, v9.16B, v5.16B
    umlal2 v17.2D, v2.4S, v7.S[2]
    and v5.16B, v27.16B, v5.16B
    umlal v17.2D, v12.2S, v7.S[3]
    umlal v17.2D, v2.2S, v6.S[0]
    umlal v17.2D, v11.2S, v6.S[1]
    umull2 v28.2D, v1.4S, v7.S[0]
    umull v26.2D, v3.2S, v7.S[0]
    umull2 v18.2D, v3.4S, v7.S[0]
    umov x7, v17.d[0]
    umlal v28.2D, v13.2S, v7.S[1]
    umlal2 v26.2D, v13.4S, v7.S[1]
    umov x23, v17.d[1]
    umlal2 v26.2D, v1.4S, v7.S[2]
    add x6, x7, x6
    add x7, x23, x6, lsr       #29
    bfi x5, x6, #32, #29
    umlal v26.2D, v13.2S, v7.S[3]
    umlal v26.2D, v1.2S, v6.S[0]
    str x5, [sp, #128]
    umlal2 v26.2D, v12.4S, v6.S[1]
    lsr x6, x7, #29
    and x5, x7, #0x1fffffff
    umlal2 v26.2D, v2.4S, v6.S[2]
    umlal v26.2D, v12.2S, v6.S[3]
    umlal v26.2D, v2.2S, v8.S[0]
    umlal v26.2D, v11.2S, v8.S[1]
    umlal v28.2D, v1.2S, v7.S[2]
    umlal2 v28.2D, v12.4S, v7.S[3]
    umlal2 v28.2D, v2.4S, v6.S[0]
    umov x23, v26.d[0]
    umlal v28.2D, v12.2S, v6.S[1]
    umlal v28.2D, v2.2S, v6.S[2]
    umlal v28.2D, v11.2S, v6.S[3]
    umlal v18.2D, v14.2S, v7.S[1]
    umlal v18.2D, v3.2S, v7.S[2]
    umlal2 v18.2D, v13.4S, v7.S[3]
    umlal2 v18.2D, v1.4S, v6.S[0]
    umov x7, v28.d[0]
    umlal v18.2D, v13.2S, v6.S[1]
    umlal v18.2D, v1.2S, v6.S[2]
    add x6, x7, x6
    umov x7, v28.d[1]
    bfi x5, x6, #32, #29
    umlal2 v18.2D, v12.4S, v6.S[3]
    str x5, [sp, #136]
    add x7, x7, x6, lsr       #29
    umlal2 v18.2D, v2.4S, v8.S[0]
    umlal v18.2D, v12.2S, v8.S[1]
    lsr x6, x7, #29
    and x5, x7, #0x1fffffff
    umov x7, v26.d[1]
    umlal v18.2D, v2.2S, v8.S[2]
    add x6, x23, x6
    umlal v18.2D, v11.2S, v8.S[3]
    add x7, x7, x6, lsr       #29
    bfi x5, x6, #32, #29
    str x5, [sp, #144]
    and x5, x7, #0x1fffffff
    lsr x6, x7, #29
    umov x10, v18.d[0]
    umov x16, v18.d[1]
    add x6, x10, x6
    add x7, x16, x6, lsr       #29
    bfi x5, x6, #32, #29
    str x5, [sp, #152]
    and x5, x7, #0x1fffffff
    lsr x6, x7, #29
    umull v26.2D, v4.2S, v7.S[0]
    umull2 v18.2D, v4.4S, v7.S[0]
    umull v17.2D, v0.2S, v7.S[0]
    umlal2 v26.2D, v14.4S, v7.S[1]
    umlal2 v26.2D, v3.4S, v7.S[2]
    umlal v26.2D, v14.2S, v7.S[3]
    umlal v26.2D, v3.2S, v6.S[0]
    umlal2 v26.2D, v13.4S, v6.S[1]
    umlal2 v26.2D, v1.4S, v6.S[2]
    umlal v26.2D, v13.2S, v6.S[3]
    umlal v26.2D, v1.2S, v8.S[0]
    umlal2 v26.2D, v12.4S, v8.S[1]
    umlal2 v26.2D, v2.4S, v8.S[2]
    umlal v26.2D, v12.2S, v8.S[3]
    umlal v26.2D, v2.2S, v9.S[0]
    umlal v26.2D, v11.2S, v9.S[1]
    umlal v18.2D, v15.2S, v7.S[1]
    umlal v18.2D, v4.2S, v7.S[2]
    umlal2 v18.2D, v14.4S, v7.S[3]
    umov x7, v26.d[0]
    umlal2 v18.2D, v3.4S, v6.S[0]
    umlal v18.2D, v14.2S, v6.S[1]
    umov x23, v26.d[1]
    add x6, x7, x6
    umlal v18.2D, v3.2S, v6.S[2]
    add x7, x23, x6, lsr       #29
    umlal2 v18.2D, v13.4S, v6.S[3]
    bfi x5, x6, #32, #29
    str x5, [sp, #160]
    umlal2 v18.2D, v1.4S, v8.S[0]
    and x5, x7, #0x1fffffff
    umlal v18.2D, v13.2S, v8.S[1]
    umlal v18.2D, v1.2S, v8.S[2]
    lsr x6, x7, #29
    umlal2 v18.2D, v12.4S, v8.S[3]
    umlal2 v18.2D, v2.4S, v9.S[0]
    umlal v18.2D, v12.2S, v9.S[1]
    umlal v18.2D, v2.2S, v9.S[2]
    umlal v18.2D, v11.2S, v9.S[3]
    umlal2 v17.2D, v15.4S, v7.S[1]
    umlal2 v17.2D, v4.4S, v7.S[2]
    umlal v17.2D, v15.2S, v7.S[3]
    umov x7, v18.d[0]
    umlal v17.2D, v4.2S, v6.S[0]
    umlal2 v17.2D, v14.4S, v6.S[1]
    add x6, x7, x6
    umov x7, v18.d[1]
    umlal2 v17.2D, v3.4S, v6.S[2]
    bfi x5, x6, #32, #29
    umlal v17.2D, v14.2S, v6.S[3]
    add x7, x7, x6, lsr       #29
    str x5, [sp, #168]
    umlal v17.2D, v3.2S, v8.S[0]
    umlal2 v17.2D, v13.4S, v8.S[1]
    and x5, x7, #0x1fffffff
    umlal2 v17.2D, v1.4S, v8.S[2]
    lsr x6, x7, #29
    umlal v17.2D, v13.2S, v8.S[3]
    umlal v17.2D, v1.2S, v9.S[0]
    umlal2 v17.2D, v12.4S, v9.S[1]
    umlal2 v17.2D, v2.4S, v9.S[2]
    umlal v17.2D, v12.2S, v9.S[3]
    ldr d26, [sp, #112]
    umull2 v18.2D, v0.4S, v7.S[0]
    umlal v17.2D, v2.2S, v5.S[0]
    umlal v17.2D, v11.2S, v5.S[1]
    umlal v18.2D, v10.2S, v7.S[1]
    umlal v18.2D, v0.2S, v7.S[2]
    umlal2 v18.2D, v15.4S, v7.S[3]
    umlal2 v18.2D, v4.4S, v6.S[0]
    umov x7, v17.d[0]
    umlal v18.2D, v15.2S, v6.S[1]
    umov x23, v17.d[1]
    umlal v18.2D, v4.2S, v6.S[2]
    add x6, x7, x6
    umlal2 v18.2D, v14.4S, v6.S[3]
    add x7, x23, x6, lsr       #29
    bfi x5, x6, #32, #29
    umlal2 v18.2D, v3.4S, v8.S[0]
    str x5, [sp, #176]
    lsr x6, x7, #29
    and x11, x7, #0x1fffffff
    umlal v18.2D, v14.2S, v8.S[1]
    umlal v18.2D, v3.2S, v8.S[2]
    umlal2 v18.2D, v13.4S, v8.S[3]
    umlal2 v18.2D, v1.4S, v9.S[0]
    umlal v18.2D, v13.2S, v9.S[1]
    umlal v18.2D, v1.2S, v9.S[2]
    umlal2 v18.2D, v12.4S, v9.S[3]
    umlal2 v18.2D, v2.4S, v5.S[0]
    umlal v18.2D, v12.2S, v5.S[1]
    umlal v18.2D, v2.2S, v5.S[2]
    umlal v18.2D, v11.2S, v5.S[3]
    umull2 v11.2D, v10.4S, v7.S[1]
    umlal v18.2D, v26.2S, v16.2S
    umlal2 v11.2D, v0.4S, v7.S[2]
    umlal v11.2D, v10.2S, v7.S[3]
    umov x7, v18.d[0]
    umlal v11.2D, v0.2S, v6.S[0]
    umov x5, v18.d[1]
    umlal2 v11.2D, v15.4S, v6.S[1]
    add x6, x7, x6
    umlal2 v11.2D, v4.4S, v6.S[2]
    add x23, x5, x6, lsr       #29
    bfi x11, x6, #32, #29
    umlal v11.2D, v15.2S, v6.S[3]
    str x11, [sp, #184]
    umlal v11.2D, v4.2S, v8.S[0]
    and x6, x23, #0x1fffffff
    lsr x5, x23, #29
    umlal2 v11.2D, v14.4S, v8.S[1]
    umlal2 v11.2D, v3.4S, v8.S[2]
    umlal v11.2D, v14.2S, v8.S[3]
    umlal v11.2D, v3.2S, v9.S[0]
    umlal2 v11.2D, v13.4S, v9.S[1]
    umlal2 v11.2D, v1.4S, v9.S[2]
    umlal v11.2D, v13.2S, v9.S[3]
    umlal v11.2D, v1.2S, v5.S[0]
    umlal2 v11.2D, v12.4S, v5.S[1]
    umlal2 v11.2D, v2.4S, v5.S[2]
    umull2 v2.2D, v10.4S, v7.S[3]
    umlal v11.2D, v12.2S, v5.S[3]
    umlal2 v2.2D, v0.4S, v6.S[0]
    umlal v2.2D, v10.2S, v6.S[1]
    umlal v2.2D, v0.2S, v6.S[2]
    ldr d7, [sp, #120]
    ldr d22, [sp, #128]
    umlal2 v2.2D, v15.4S, v6.S[3]
    ldr d26, [sp, #136]
    umlal2 v2.2D, v4.4S, v8.S[0]
    umlal v2.2D, v15.2S, v8.S[1]
    umlal v2.2D, v4.2S, v8.S[2]
    umlal2 v2.2D, v14.4S, v8.S[3]
    umlal2 v2.2D, v3.4S, v9.S[0]
    umlal v2.2D, v14.2S, v9.S[1]
    umlal v2.2D, v3.2S, v9.S[2]
    umlal2 v2.2D, v13.4S, v9.S[3]
    umlal2 v2.2D, v1.4S, v5.S[0]
    umlal v2.2D, v13.2S, v5.S[1]
    umlal v2.2D, v1.2S, v5.S[2]
    umlal2 v2.2D, v12.4S, v5.S[3]
    umlal v2.2D, v22.2S, v16.2S
    umlal v11.2D, v7.2S, v16.2S
    umov x11, v2.d[0]
    umov x8, v2.d[1]
    umull2 v2.2D, v10.4S, v6.S[1]
    umov x7, v11.d[0]
    umov x14, v11.d[1]
    add x20, x7, x5
    umlal2 v2.2D, v0.4S, v6.S[2]
    add x16, x14, x20, lsr       #29
    umlal v2.2D, v10.2S, v6.S[3]
    umlal v2.2D, v0.2S, v8.S[0]
    lsr x9, x16, #29
    umlal2 v2.2D, v15.4S, v8.S[1]
    add x22, x11, x9
    umlal2 v2.2D, v4.4S, v8.S[2]
    add x7, x8, x22, lsr       #29
    umlal v2.2D, v15.2S, v8.S[3]
    add x9, x22, x8, lsl       #29
    umlal v2.2D, v4.2S, v9.S[0]
    lsr x5, x7, #29
    add x8, x20, x14, lsl       #29
    umlal2 v2.2D, v14.4S, v9.S[1]
    umlal2 v2.2D, v3.4S, v9.S[2]
    bfi x6, x8, #29, #35
    lsr x7, x8, #35
    lsr x8, x9, #41
    umlal v2.2D, v14.2S, v9.S[3]
    bfi x7, x9, #23, #41
    umlal v2.2D, v3.2S, v5.S[0]
    umlal2 v2.2D, v13.4S, v5.S[1]
    umlal2 v2.2D, v1.4S, v5.S[2]
    umull2 v1.2D, v10.4S, v6.S[3]
    umlal v2.2D, v13.2S, v5.S[3]
    umlal v2.2D, v26.2S, v16.2S
    umlal2 v1.2D, v0.4S, v8.S[0]
    umlal v1.2D, v10.2S, v8.S[1]
    umlal v1.2D, v0.2S, v8.S[2]
    umov x9, v2.d[0]
    umlal2 v1.2D, v15.4S, v8.S[3]
    umlal2 v1.2D, v4.4S, v9.S[0]
    umlal v1.2D, v15.2S, v9.S[1]
    umlal v1.2D, v4.2S, v9.S[2]
    umlal2 v1.2D, v14.4S, v9.S[3]
    umlal2 v1.2D, v3.4S, v5.S[0]
    umlal v1.2D, v14.2S, v5.S[1]
    umlal v1.2D, v3.2S, v5.S[2]
    umull2 v12.2D, v10.4S, v8.S[3]
    ldr d22, [sp, #152]
    umov x23, v2.d[1]
    ldr d2, [sp, #144]
    umlal2 v1.2D, v13.4S, v5.S[3]
    add x11, x9, x5
    ldr d26, [sp, #160]
    add x5, x23, x11, lsr       #29
    umull2 v6.2D, v10.4S, v8.S[1]
    add x10, x11, x23, lsl       #29
    umlal2 v12.2D, v0.4S, v9.S[0]
    lsr x5, x5, #29
    umlal v1.2D, v2.2S, v16.2S
    bfi x8, x10, #17, #47
    lsr x9, x10, #47
    umlal2 v6.2D, v0.4S, v8.S[2]
    umlal v6.2D, v10.2S, v8.S[3]
    umlal v6.2D, v0.2S, v9.S[0]
    umov x10, v1.d[0]
    umlal2 v6.2D, v15.4S, v9.S[1]
    umov x23, v1.d[1]
    umlal2 v6.2D, v4.4S, v9.S[2]
    add x5, x10, x5
    umlal v6.2D, v15.2S, v9.S[3]
    add x11, x5, x23, lsl       #29
    umlal v6.2D, v4.2S, v5.S[0]
    add x5, x23, x5, lsr       #29
    umlal2 v6.2D, v14.4S, v5.S[1]
    umlal2 v6.2D, v3.4S, v5.S[2]
    bfi x9, x11, #11, #53
    lsr x10, x11, #53
    lsr x5, x5, #29
    umlal v6.2D, v14.2S, v5.S[3]
    umlal v6.2D, v22.2S, v16.2S
    umlal v12.2D, v10.2S, v9.S[1]
    umlal v12.2D, v0.2S, v9.S[2]
    umlal2 v12.2D, v15.4S, v9.S[3]
    umlal2 v12.2D, v4.4S, v5.S[0]
    umov x23, v6.d[0]
    umov x17, v6.d[1]
    umlal v12.2D, v15.2S, v5.S[1]
    add x5, x23, x5
    umlal v12.2D, v4.2S, v5.S[2]
    add x12, x5, x17, lsl       #29
    umlal2 v12.2D, v14.4S, v5.S[3]
    add x5, x17, x5, lsr       #29
    umlal v12.2D, v26.2S, v16.2S
    bfi x10, x12, #5, #58
    umull2 v1.2D, v10.4S, v9.S[1]
    umlal2 v1.2D, v0.4S, v9.S[2]
    umov x22, v12.d[0]
    umov x11, v12.d[1]
    umlal v1.2D, v10.2S, v9.S[3]
    lsr x5, x5, #29
    add x5, x22, x5
    umlal v1.2D, v0.2S, v5.S[0]
    umlal2 v1.2D, v15.4S, v5.S[1]
    add x12, x5, x11, lsl       #29
    umlal2 v1.2D, v4.4S, v5.S[2]
    add x23, x11, x5, lsr       #29
    umlal v1.2D, v15.2S, v5.S[3]
    bfi x10, x12, #63, #1
    lsr x5, x23, #29
    lsr x11, x12, #1
    umull2 v2.2D, v10.4S, v9.S[3]
    and x23, x6, #0x1ffffff
    ldr d3, [sp, #168]
    extr x6, x7, x6, #25
    extr x7, x8, x7, #25
    ldr d26, [sp, #184]
    ldr d31, [sp, #176]
    umull2 v22.2D, v10.4S, v5.S[3]
    extr x8, x9, x8, #25
    umull2 v6.2D, v10.4S, v5.S[1]
    movz x16, #77
    mul x21, x23, x16
    umlal2 v2.2D, v0.4S, v5.S[0]
    extr x9, x10, x9, #25
    umlal v1.2D, v3.2S, v16.2S
    and x3, x6, x7
    umov x23, v22.d[0]
    and x3, x3, x8
    umlal v2.2D, v10.2S, v5.S[1]
    umlal v2.2D, v0.2S, v5.S[2]
    and x3, x3, x9
    umlal2 v2.2D, v15.4S, v5.S[3]
    umlal v2.2D, v31.2S, v16.2S
    umov x15, v1.d[0]
    umlal2 v6.2D, v0.4S, v5.S[2]
    umov x12, v1.d[1]
    umlal v6.2D, v10.2S, v5.S[3]
    add x5, x15, x5
    umlal v6.2D, v26.2S, v16.2S
    add x22, x12, x5, lsr       #29
    umov x13, v2.d[0]
    add x5, x5, x12, lsl       #29
    umov x19, v2.d[1]
    lsr x22, x22, #29
    bfi x11, x5, #57, #7
    lsr x24, x5, #7
    add x16, x13, x22
    umov x17, v6.d[0]
    add x5, x19, x16, lsr       #29
    add x12, x16, x19, lsl       #29
    umov x14, v6.d[1]
    lsr x5, x5, #29
    extr x10, x11, x10, #25
    lsr x20, x12, #13
    add x5, x17, x5
    bfi x24, x12, #51, #13
    add x19, x14, x5, lsr       #29
    add x15, x5, x14, lsl       #29
    and x3, x3, x10
    extr x11, x24, x11, #25
    lsr x16, x19, #29
    bfi x20, x15, #45, #19
    lsr x14, x15, #19
    add x23, x23, x16
    extr x12, x20, x24, #25
    bfi x14, x23, #39, #25
    extr x13, x14, x20, #25
    lsr x20, x23, #25
    extr x5, x20, x14, #25
    and x3, x3, x11
    and x3, x3, x12
    and x3, x3, x13
    add x5, x5, x21, lsl       #29
    adds x3, x3, #1
    movz x3, #4928, lsl #48
    adc x4, x5, xzr
    subs x4, x4, x3
    csel x5, x4, x5, cs
    adcs x6, x6, xzr
    str x6, [x0, #0]
    adcs x6, x7, xzr
    str x6, [x0, #8]
    adcs x6, x8, xzr
    str x6, [x0, #16]
    adcs x6, x9, xzr
    str x6, [x0, #24]
    adcs x6, x10, xzr
    str x6, [x0, #32]
    adcs x6, x11, xzr
    str x6, [x0, #40]
    adcs x6, x12, xzr
    str x6, [x0, #48]
    adc x6, x13, xzr
    str x6, [x0, #56]
    str x5, [x0, #64]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #192
    ret
#if defined(__ELF__)
.size CDECL(fp_mul), .-CDECL(fp_mul)
#endif

// gf/77t2p566m1/fp/montsqr/ucano_ucano/single/opt/__6.opt.1157ee43b54808d6.s
// SHA-256 1157ee43b54808d66acc8202d864b983f9ca272d31378e40e697dd1bd038b2b5
// Stack frame: 192 bytes.
.p2align 4
.global CDECL(fp_sqr)
#if defined(__ELF__)
.type CDECL(fp_sqr), %function
#endif
CDECL(fp_sqr):
    sub sp, sp, #192
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    movz x5, #4928
    mvni v0.4S, #240, lsl #24
    ldr q2, [x1, #16]
    ldr q1, [x1, #0]
    dup v17.2S, w5
    mov x5, #0x100000000
    dup v16.2D, x5
    ext v3.16B, v1.16B, v2.16B, #7
    zip1 v3.2D, v1.2D, v3.2D
    ext v1.16B, v1.16B, v2.16B, #14
    ushr v4.2D, v3.2D, #28
    trn1 v3.4S, v3.4S, v4.4S
    and v3.16B, v3.16B, v0.16B
    ldr q4, [x1, #32]
    ushl v18.4S, v3.4S, v16.4S
    ext v5.16B, v2.16B, v4.16B, #5
    ext v2.16B, v2.16B, v4.16B, #12
    zip1 v1.2D, v1.2D, v5.2D
    ushr v5.2D, v1.2D, #28
    trn1 v1.4S, v1.4S, v5.4S
    ldr q5, [x1, #48]
    and v1.16B, v1.16B, v0.16B
    ext v6.16B, v4.16B, v5.16B, #3
    ext v4.16B, v4.16B, v5.16B, #10
    zip1 v2.2D, v2.2D, v6.2D
    ldr d6, [x1, #64]
    ext v7.16B, v5.16B, v6.16B, #1
    zip1 v4.2D, v4.2D, v7.2D
    ext v7.16B, v5.16B, v6.16B, #8
    ext v5.16B, v5.16B, v6.16B, #15
    ushr v6.2D, v2.2D, #28
    zip1 v5.2D, v7.2D, v5.2D
    ushr v7.2D, v4.2D, #28
    trn1 v2.4S, v2.4S, v6.4S
    ushr v6.2D, v5.2D, #28
    trn1 v4.4S, v4.4S, v7.4S
    and v2.16B, v2.16B, v0.16B
    trn1 v5.4S, v5.4S, v6.4S
    shl v6.4S, v3.4S, #1
    and v4.16B, v4.16B, v0.16B
    shl v8.4S, v2.4S, #1
    and v0.16B, v5.16B, v0.16B
    ldr d5, [x1, #64]
    shl v9.4S, v4.4S, #1
    ext v14.16B, v4.16B, v0.16B, #4
    ext v12.16B, v1.16B, v2.16B, #4
    shl v7.4S, v1.4S, #1
    ushr v5.2D, v5.2D, #48
    shl v10.4S, v0.4S, #1
    ext v11.16B, v3.16B, v1.16B, #4
    ext v15.16B, v0.16B, v5.16B, #4
    ext v13.16B, v2.16B, v4.16B, #4
    umull v19.2D, v18.2S, v3.S[0]
    umull2 v20.2D, v3.4S, v6.S[0]
    ushl v21.4S, v11.4S, v16.4S
    umlal v20.2D, v21.2S, v3.S[1]
    umov x5, v19.d[0]
    umov x6, v19.d[1]
    add x6, x6, x5, lsr       #28
    and x5, x5, #0xfffffff
    bfi x5, x6, #32, #28
    lsr x6, x6, #28
    str x5, [sp, #112]
    umov x5, v20.d[0]
    add x5, x5, x6
    umov x6, v20.d[1]
    add x6, x6, x5, lsr       #28
    and x5, x5, #0xfffffff
    bfi x5, x6, #32, #28
    lsr x6, x6, #28
    str x5, [sp, #120]
    umull v19.2D, v1.2S, v6.S[0]
    umlal2 v19.2D, v11.4S, v6.S[1]
    umlal2 v19.2D, v18.4S, v3.S[2]
    umull2 v11.2D, v1.4S, v6.S[0]
    umlal v11.2D, v12.2S, v6.S[1]
    umlal v11.2D, v1.2S, v6.S[2]
    umlal2 v11.2D, v21.4S, v3.S[3]
    umov x5, v19.d[0]
    add x5, x5, x6
    umov x6, v19.d[1]
    ushl v19.4S, v12.4S, v16.4S
    add x6, x6, x5, lsr         #28
    umull v3.2D, v2.2S, v6.S[0]
    and x5, x5, #0xfffffff
    umull2 v18.2D, v2.4S, v6.S[0]
    bfi x5, x6, #32, #28
    str x5, [sp, #128]
    lsr x6, x6, #28
    umov x5, v11.d[0]
    umlal2 v3.2D, v12.4S, v6.S[1]
    umlal2 v3.2D, v1.4S, v6.S[2]
    add x5, x5, x6
    umov x6, v11.d[1]
    umlal v3.2D, v12.2S, v6.S[3]
    ushl v11.4S, v1.4S, v16.4S
    umlal v18.2D, v13.2S, v6.S[1]
    add x6, x6, x5, lsr         #28
    and x5, x5, #0xfffffff
    umlal v18.2D, v2.2S, v6.S[2]
    umlal v3.2D, v11.2S, v1.S[0]
    bfi x5, x6, #32, #28
    umlal2 v18.2D, v12.4S, v6.S[3]
    lsr x6, x6, #28
    str x5, [sp, #136]
    umov x5, v3.d[0]
    umlal2 v18.2D, v1.4S, v7.S[0]
    umlal v18.2D, v19.2S, v1.S[1]
    add x5, x5, x6
    umov x6, v3.d[1]
    umull v3.2D, v4.2S, v6.S[0]
    add x6, x6, x5, lsr             #28
    and x5, x5, #0xfffffff
    umlal2 v3.2D, v13.4S, v6.S[1]
    bfi x5, x6, #32, #28
    umlal2 v3.2D, v2.4S, v6.S[2]
    lsr x6, x6, #28
    str x5, [sp, #144]
    umov x5, v18.d[0]
    umlal v3.2D, v13.2S, v6.S[3]
    umlal v3.2D, v2.2S, v7.S[0]
    add x5, x5, x6
    umov x6, v18.d[1]
    umlal2 v3.2D, v12.4S, v7.S[1]
    umlal2 v3.2D, v11.4S, v1.S[2]
    add x6, x6, x5, lsr             #28
    and x5, x5, #0xfffffff
    umull2 v11.2D, v4.4S, v6.S[0]
    bfi x5, x6, #32, #28
    lsr x6, x6, #28
    str x5, [sp, #152]
    umlal v11.2D, v14.2S, v6.S[1]
    umov x5, v3.d[0]
    umlal v11.2D, v4.2S, v6.S[2]
    umlal2 v11.2D, v13.4S, v6.S[3]
    add x5, x5, x6
    umov x6, v3.d[1]
    umlal2 v11.2D, v2.4S, v7.S[0]
    umlal v11.2D, v13.2S, v7.S[1]
    add x6, x6, x5, lsr           #28
    and x5, x5, #0xfffffff
    umlal v11.2D, v2.2S, v7.S[2]
    umlal2 v11.2D, v19.4S, v1.S[3]
    bfi x5, x6, #32, #28
    lsr x6, x6, #28
    str x5, [sp, #160]
    umov x5, v11.d[0]
    add x5, x5, x6
    umov x6, v11.d[1]
    add x6, x6, x5, lsr           #28
    and x5, x5, #0xfffffff
    bfi x5, x6, #32, #28
    lsr x6, x6, #28
    str x5, [sp, #168]
    umull v1.2D, v0.2S, v6.S[0]
    ushl v12.4S, v13.4S, v16.4S
    umlal2 v1.2D, v14.4S, v6.S[1]
    ushl v3.4S, v2.4S, v16.4S
    umlal2 v1.2D, v4.4S, v6.S[2]
    umlal v1.2D, v14.2S, v6.S[3]
    umlal v1.2D, v4.2S, v7.S[0]
    umlal2 v1.2D, v13.4S, v7.S[1]
    umlal2 v1.2D, v2.4S, v7.S[2]
    umlal v1.2D, v13.2S, v7.S[3]
    umlal v1.2D, v3.2S, v2.S[0]
    umull2 v11.2D, v0.4S, v6.S[0]
    umov x5, v1.d[0]
    umlal v11.2D, v15.2S, v6.S[1]
    umlal v11.2D, v0.2S, v6.S[2]
    add x5, x5, x6
    umov x6, v1.d[1]
    ldr d1, [sp, #112]
    umlal2 v11.2D, v14.4S, v6.S[3]
    umlal2 v11.2D, v4.4S, v7.S[0]
    add x6, x6, x5, lsr         #28
    and x5, x5, #0xfffffff
    umlal v11.2D, v14.2S, v7.S[1]
    umlal v11.2D, v4.2S, v7.S[2]
    bfi x5, x6, #32, #28
    umlal2 v11.2D, v13.4S, v7.S[3]
    str x5, [sp, #176]
    lsr x6, x6, #28
    umull v1.2D, v1.2S, v17.2S
    umlal2 v11.2D, v2.4S, v8.S[0]
    umlal v11.2D, v12.2S, v2.S[1]
    umlal v1.2D, v5.2S, v6.S[0]
    umlal2 v1.2D, v15.4S, v6.S[1]
    umlal2 v1.2D, v0.4S, v6.S[2]
    umov x5, v11.d[0]
    umlal v1.2D, v15.2S, v6.S[3]
    umlal v1.2D, v0.2S, v7.S[0]
    add x5, x5, x6
    umov x6, v11.d[1]
    umlal2 v1.2D, v14.4S, v7.S[1]
    umlal2 v1.2D, v4.4S, v7.S[2]
    add x6, x6, x5, lsr         #28
    and x5, x5, #0xfffffff
    umlal v1.2D, v14.2S, v7.S[3]
    umlal v1.2D, v4.2S, v8.S[0]
    bfi x5, x6, #32, #28
    umlal2 v1.2D, v13.4S, v8.S[1]
    lsr x6, x6, #28
    str x5, [sp, #184]
    umlal2 v1.2D, v3.4S, v2.S[2]
    ldr d3, [sp, #120]
    umull v3.2D, v3.2S, v17.2S
    umov x5, v1.d[0]
    add x5, x5, #0x8000
    umlal v3.2D, v5.2S, v6.S[2]
    add x5, x5, x6
    umov x6, v1.d[1]
    ldr d1, [sp, #128]
    umlal2 v3.2D, v15.4S, v6.S[3]
    ushl v6.4S, v14.4S, v16.4S
    umlal2 v3.2D, v0.4S, v7.S[0]
    add x7, x5, x6, lsl           #28
    umlal v3.2D, v15.2S, v7.S[1]
    add x5, x6, x5, lsr           #28
    umlal v3.2D, v0.2S, v7.S[2]
    lsl x6, x7, #48
    umlal2 v3.2D, v14.4S, v7.S[3]
    lsr x5, x5, #28
    umlal2 v3.2D, v4.4S, v8.S[0]
    lsr x7, x7, #16
    umlal v3.2D, v14.2S, v8.S[1]
    umlal v3.2D, v4.2S, v8.S[2]
    umlal2 v3.2D, v12.4S, v2.S[3]
    ushl v2.4S, v4.4S, v16.4S
    umull v1.2D, v1.2S, v17.2S
    umov x8, v3.d[0]
    umlal v1.2D, v5.2S, v7.S[0]
    umlal2 v1.2D, v15.4S, v7.S[1]
    add x5, x8, x5
    umov x8, v3.d[1]
    ldr d3, [sp, #136]
    umlal2 v1.2D, v0.4S, v7.S[2]
    umlal v1.2D, v15.2S, v7.S[3]
    add x9, x5, x8, lsl           #28
    umlal v1.2D, v0.2S, v8.S[0]
    add x5, x8, x5, lsr           #28
    umlal2 v1.2D, v14.4S, v8.S[1]
    bfi x7, x9, #40, #24
    umull v3.2D, v3.2S, v17.2S
    lsr x5, x5, #28
    umlal2 v1.2D, v4.4S, v8.S[2]
    lsr x8, x9, #24
    umlal v1.2D, v14.2S, v8.S[3]
    umlal v1.2D, v2.2S, v4.S[0]
    umlal v3.2D, v5.2S, v7.S[2]
    umlal2 v3.2D, v15.4S, v7.S[3]
    umlal2 v3.2D, v0.4S, v8.S[0]
    umov x9, v1.d[0]
    umlal v3.2D, v15.2S, v8.S[1]
    umlal v3.2D, v0.2S, v8.S[2]
    add x5, x9, x5
    umov x9, v1.d[1]
    umlal2 v3.2D, v14.4S, v8.S[3]
    ldr d1, [sp, #144]
    umlal2 v3.2D, v4.4S, v9.S[0]
    umlal v3.2D, v6.2S, v4.S[1]
    add x10, x5, x9, lsl         #28
    add x5, x9, x5, lsr         #28
    bfi x8, x10, #32, #32
    lsr x9, x10, #32
    umull v1.2D, v1.2S, v17.2S
    lsr x5, x5, #28
    umov x10, v3.d[0]
    umlal v1.2D, v5.2S, v8.S[0]
    add x5, x10, x5
    umov x10, v3.d[1]
    umlal2 v1.2D, v15.4S, v8.S[1]
    umlal2 v1.2D, v0.4S, v8.S[2]
    add x11, x5, x10, lsl         #28
    umlal v1.2D, v15.2S, v8.S[3]
    add x5, x10, x5, lsr         #28
    umlal v1.2D, v0.2S, v9.S[0]
    lsr x10, x11, #40
    bfi x9, x11, #24, #40
    umlal2 v1.2D, v14.4S, v9.S[1]
    lsr x5, x5, #28
    umlal2 v1.2D, v2.4S, v4.S[2]
    ldr d2, [sp, #152]
    umull v2.2D, v2.2S, v17.2S
    umlal v2.2D, v5.2S, v8.S[2]
    umlal2 v2.2D, v15.4S, v8.S[3]
    umlal2 v2.2D, v0.4S, v9.S[0]
    umlal v2.2D, v15.2S, v9.S[1]
    umlal v2.2D, v0.2S, v9.S[2]
    umlal2 v2.2D, v6.4S, v4.S[3]
    umov x11, v1.d[0]
    add x5, x11, x5
    umov x11, v1.d[1]
    add x12, x5, x11, lsl       #28
    add x5, x11, x5, lsr       #28
    lsr x5, x5, #28
    bfi x10, x12, #16, #48
    lsr x11, x12, #48
    umov x12, v2.d[0]
    add x5, x12, x5
    umov x12, v2.d[1]
    add x13, x5, x12, lsl       #28
    add x5, x12, x5, lsr       #28
    lsr x5, x5, #28
    bfi x11, x13, #8, #56
    ldr d1, [sp, #160]
    ushl v4.4S, v15.4S, v16.4S
    ushl v2.4S, v0.4S, v16.4S
    ldr d3, [sp, #168]
    umull v1.2D, v1.2S, v17.2S
    umull v3.2D, v3.2S, v17.2S
    umlal v1.2D, v5.2S, v9.S[0]
    umlal2 v1.2D, v15.4S, v9.S[1]
    umlal2 v1.2D, v0.4S, v9.S[2]
    umlal v1.2D, v15.2S, v9.S[3]
    umlal v1.2D, v2.2S, v0.S[0]
    umlal v3.2D, v5.2S, v9.S[2]
    umlal2 v3.2D, v15.4S, v9.S[3]
    umlal2 v3.2D, v0.4S, v10.S[0]
    umov x12, v1.d[0]
    umlal v3.2D, v4.2S, v0.S[1]
    add x5, x12, x5
    umov x12, v1.d[1]
    ldr d1, [sp, #176]
    add x13, x5, x12, lsl             #28
    add x5, x12, x5, lsr             #28
    mov x12, x13
    umull v1.2D, v1.2S, v17.2S
    umov x13, v3.d[0]
    lsr x5, x5, #28
    add x5, x13, x5
    umov x13, v3.d[1]
    umlal v1.2D, v5.2S, v10.S[0]
    umlal2 v1.2D, v15.4S, v10.S[1]
    add x14, x5, x13, lsl             #28
    umlal2 v1.2D, v2.4S, v0.S[2]
    ldr d2, [sp, #184]
    add x5, x13, x5, lsr             #28
    bfi x12, x14, #56, #8
    lsr x13, x14, #8
    lsr x5, x5, #28
    umull v2.2D, v2.2S, v17.2S
    umov x14, v1.d[0]
    add x5, x14, x5
    umov x14, v1.d[1]
    umlal v2.2D, v5.2S, v10.S[2]
    add x15, x5, x14, lsl             #28
    umlal2 v2.2D, v4.4S, v0.S[3]
    ushl v0.4S, v5.4S, v16.4S
    add x5, x14, x5, lsr             #28
    bfi x13, x15, #48, #16
    umull v0.2D, v0.2S, v5.S[0]
    lsr x14, x15, #16
    lsr x5, x5, #28
    umov x15, v2.d[0]
    add x5, x15, x5
    umov x15, v2.d[1]
    add x16, x5, x15, lsl         #28
    add x5, x15, x5, lsr         #28
    bfi x14, x16, #40, #24
    lsr x5, x5, #28
    lsr x15, x16, #24
    umov x16, v0.d[0]
    add x5, x16, x5
    bfi x15, x5, #32, #32
    eor x5, x6, #0x8000000000000000
    asr x5, x5, #48
    add x6, x5, x5, lsl       #1
    add x6, x6, x5, lsl       #4
    add x5, x5, x6, lsl       #2
    add x5, x15, x5, lsl       #38
    movz x4, #60608, lsl #48
    and x4, x4, x5, asr       #63
    lsr x3, x5, #63
    subs x6, x7, x3
    sbcs x7, x8, xzr
    stp x6, x7, [x0, #0]
    sbcs x6, x9, xzr
    sbcs x7, x10, xzr
    stp x6, x7, [x0, #16]
    sbcs x6, x11, xzr
    sbcs x7, x12, xzr
    stp x6, x7, [x0, #32]
    sbcs x6, x13, xzr
    sbcs x7, x14, xzr
    stp x6, x7, [x0, #48]
    sbc x5, x5, x4
    str x5, [x0, #64]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #192
    ret
#if defined(__ELF__)
.size CDECL(fp_sqr), .-CDECL(fp_sqr)
#endif

// gf/77t2p566m1/fp2/montmul/ucano_ucano/single/opt/__7.opt.364f05acc6a60b17.s
// SHA-256 364f05acc6a60b17b814c76f03120a64dbf8c7987baddf0497c72e0b46aaedd5
// Stack frame: 992 bytes.
.p2align 4
.global CDECL(fp2_mul)
#if defined(__ELF__)
.type CDECL(fp2_mul), %function
#endif
CDECL(fp2_mul):
    sub sp, sp, #992
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Save the left imaginary coefficient and both signed left combinations.
    ldr q2, [x1, #16]
    ldr q8, [x1, #0]
    mvni v0.4S, #224, lsl #24
    ldr q4, [x1, #32]
    ext v3.16B, v8.16B, v2.16B, #7
    ext v1.16B, v8.16B, v2.16B, #14
    ushr v3.2D, v3.2D, #2
    ext v5.16B, v2.16B, v4.16B, #5
    zip1 v3.2D, v8.2D, v3.2D
    ushr v1.2D, v1.2D, #4
    ushr v8.2D, v3.2D, #29
    ushr v5.2D, v5.2D, #6
    trn1 v3.4S, v3.4S, v8.4S
    zip1 v1.2D, v1.2D, v5.2D
    and v3.16B, v3.16B, v0.16B
    ushr v5.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v5.4S
    ext v2.16B, v2.16B, v4.16B, #13
    ldr q5, [x1, #48]
    and v1.16B, v1.16B, v0.16B
    ldr d6, [x1, #64]
    ext v8.16B, v4.16B, v5.16B, #4
    ext v4.16B, v4.16B, v5.16B, #11
    ushr v8.2D, v8.2D, #2
    ushr v4.2D, v4.2D, #4
    zip1 v2.2D, v2.2D, v8.2D
    ext v7.16B, v5.16B, v6.16B, #2
    ushr v8.2D, v2.2D, #29
    ushr v7.2D, v7.2D, #6
    trn1 v2.4S, v2.4S, v8.4S
    and v2.16B, v2.16B, v0.16B
    zip1 v4.2D, v4.2D, v7.2D
    movi v7.16B, #0
    ext v8.16B, v6.16B, v7.16B, #1
    ldr q7, [x1, #88]
    ushr v27.2D, v4.2D, #29
    ext v9.16B, v5.16B, v6.16B, #10
    ldr q6, [x1, #72]
    mvni v5.4S, #224, lsl #24
    trn1 v4.4S, v4.4S, v27.4S
    ushr v8.2D, v8.2D, #2
    zip1 v27.2D, v9.2D, v8.2D
    and v4.16B, v4.16B, v0.16B
    ushr v8.2D, v27.2D, #29
    trn1 v27.4S, v27.4S, v8.4S
    ext v8.16B, v6.16B, v7.16B, #7
    and v0.16B, v27.16B, v0.16B
    ushr v8.2D, v8.2D, #2
    zip1 v8.2D, v6.2D, v8.2D
    ext v6.16B, v6.16B, v7.16B, #14
    ushr v9.2D, v8.2D, #29
    ldr q31, [x1, #104]
    ldr q10, [x1, #120]
    ushr v6.2D, v6.2D, #4
    trn1 v8.4S, v8.4S, v9.4S
    and v8.16B, v8.16B, v5.16B
    ext v27.16B, v7.16B, v31.16B, #5
    ext v7.16B, v7.16B, v31.16B, #13
    ushr v27.2D, v27.2D, #6
    ext v11.16B, v31.16B, v10.16B, #4
    zip1 v6.2D, v6.2D, v27.2D
    ext v9.16B, v31.16B, v10.16B, #11
    ushr v27.2D, v6.2D, #29
    trn1 v6.4S, v6.4S, v27.4S
    and v6.16B, v6.16B, v5.16B
    ushr v11.2D, v11.2D, #2
    ushr v9.2D, v9.2D, #4
    zip1 v7.2D, v7.2D, v11.2D
    ldr d11, [x1, #136]
    str q6, [sp, #608]
    movi v12.16B, #0
    ushr v27.2D, v7.2D, #29
    trn1 v7.4S, v7.4S, v27.4S
    ext v27.16B, v10.16B, v11.16B, #2
    ext v10.16B, v10.16B, v11.16B, #10
    and v7.16B, v7.16B, v5.16B
    ushr v27.2D, v27.2D, #6
    zip1 v9.2D, v9.2D, v27.2D
    ushr v27.2D, v9.2D, #29
    trn1 v9.4S, v9.4S, v27.4S
    and v9.16B, v9.16B, v5.16B
    str q8, [sp, #592]
    ext v11.16B, v11.16B, v12.16B, #1
    ushr v11.2D, v11.2D, #2
    add v27.4S, v1.4S, v6.4S
    str q9, [sp, #640]
    sub v31.4S, v1.4S, v6.4S
    str q7, [sp, #624]
    zip1 v10.2D, v10.2D, v11.2D
    str q27, [sp, #528]
    str q31, [sp, #448]
    sub v31.4S, v3.4S, v8.4S
    ushr v11.2D, v10.2D, #29
    add v3.4S, v3.4S, v8.4S
    str q31, [sp, #432]
    trn1 v10.4S, v10.4S, v11.4S
    str q3, [sp, #512]
    and v5.16B, v10.16B, v5.16B
    sub v1.4S, v4.4S, v9.4S
    str q5, [sp, #656]
    sub v31.4S, v2.4S, v7.4S
    add v27.4S, v0.4S, v5.4S
    str q1, [sp, #480]
    sub v8.4S, v0.4S, v5.4S
    add v11.4S, v2.4S, v7.4S
    str q31, [sp, #464]
    str q27, [sp, #576]
    add v2.4S, v4.4S, v9.4S
    str q11, [sp, #544]
    str q8, [sp, #496]
    str q2, [sp, #560]

// Save the two right coefficients and their signed difference.
    mvni v0.4S, #224, lsl #24
    ldr q1, [x2, #0]
    ldr q2, [x2, #16]
    ldr q4, [x2, #32]
    ext v3.16B, v1.16B, v2.16B, #7
    ext v5.16B, v2.16B, v4.16B, #5
    ushr v3.2D, v3.2D, #2
    ushr v5.2D, v5.2D, #6
    zip1 v3.2D, v1.2D, v3.2D
    ext v1.16B, v1.16B, v2.16B, #14
    ushr v8.2D, v3.2D, #29
    ushr v1.2D, v1.2D, #4
    trn1 v3.4S, v3.4S, v8.4S
    and v3.16B, v3.16B, v0.16B
    zip1 v1.2D, v1.2D, v5.2D
    ushr v5.2D, v1.2D, #29
    ext v2.16B, v2.16B, v4.16B, #13
    trn1 v1.4S, v1.4S, v5.4S
    ldr q5, [x2, #48]
    ldr d6, [x2, #64]
    and v1.16B, v1.16B, v0.16B
    ext v8.16B, v4.16B, v5.16B, #4
    ext v4.16B, v4.16B, v5.16B, #11
    ushr v8.2D, v8.2D, #2
    ext v7.16B, v5.16B, v6.16B, #2
    zip1 v2.2D, v2.2D, v8.2D
    ushr v4.2D, v4.2D, #4
    ushr v8.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v8.4S
    and v2.16B, v2.16B, v0.16B
    ushr v7.2D, v7.2D, #6
    ext v5.16B, v5.16B, v6.16B, #10
    zip1 v4.2D, v4.2D, v7.2D
    movi v8.16B, #0
    ldr q7, [x2, #88]
    ext v27.16B, v6.16B, v8.16B, #1
    ldr q6, [x2, #72]
    ushr v8.2D, v4.2D, #29
    trn1 v4.4S, v4.4S, v8.4S
    ushr v8.2D, v27.2D, #2
    zip1 v5.2D, v5.2D, v8.2D
    and v4.16B, v4.16B, v0.16B
    ushr v8.2D, v5.2D, #29
    trn1 v5.4S, v5.4S, v8.4S
    and v0.16B, v5.16B, v0.16B
    mvni v5.4S, #224, lsl #24
    ext v8.16B, v6.16B, v7.16B, #7
    ushr v8.2D, v8.2D, #2
    ldr q10, [x2, #120]
    ext v31.16B, v6.16B, v7.16B, #14
    zip1 v8.2D, v6.2D, v8.2D
    ldr q9, [x2, #104]
    ushr v27.2D, v8.2D, #29
    ushr v6.2D, v31.2D, #4
    trn1 v8.4S, v8.4S, v27.4S
    ext v27.16B, v7.16B, v9.16B, #5
    ext v7.16B, v7.16B, v9.16B, #13
    and v8.16B, v8.16B, v5.16B
    ushr v27.2D, v27.2D, #6
    zip1 v6.2D, v6.2D, v27.2D
    ushr v27.2D, v6.2D, #29
    trn1 v6.4S, v6.4S, v27.4S
    and v6.16B, v6.16B, v5.16B
    ext v11.16B, v9.16B, v10.16B, #4
    ext v31.16B, v9.16B, v10.16B, #11
    str q3, [sp, #672]
    ushr v27.2D, v11.2D, #2
    ldr d11, [x2, #136]
    movi v12.16B, #0
    str q8, [sp, #752]
    zip1 v7.2D, v7.2D, v27.2D
    ushr v31.2D, v31.2D, #4
    ushr v9.2D, v7.2D, #29
    ext v27.16B, v10.16B, v11.16B, #2
    trn1 v7.4S, v7.4S, v9.4S
    ushr v27.2D, v27.2D, #6
    and v7.16B, v7.16B, v5.16B
    zip1 v9.2D, v31.2D, v27.2D
    ext v10.16B, v10.16B, v11.16B, #10
    ext v11.16B, v11.16B, v12.16B, #1
    sub v3.4S, v3.4S, v8.4S
    ushr v11.2D, v11.2D, #2
    str q1, [sp, #688]
    sub v1.4S, v1.4S, v6.4S
    str q7, [sp, #784]
    ushr v12.2D, v9.2D, #29
    zip1 v10.2D, v10.2D, v11.2D
    str q3, [sp, #832]
    trn1 v9.4S, v9.4S, v12.4S
    ushr v11.2D, v10.2D, #29
    and v9.16B, v9.16B, v5.16B
    trn1 v10.4S, v10.4S, v11.4S
    str q9, [sp, #800]
    and v5.16B, v10.16B, v5.16B
    str q1, [sp, #848]
    str q6, [sp, #768]
    sub v27.4S, v2.4S, v7.4S
    str q2, [sp, #704]
    sub v8.4S, v0.4S, v5.4S
    str q5, [sp, #816]
    str q0, [sp, #736]
    sub v1.4S, v4.4S, v9.4S
    str q27, [sp, #864]
    str q4, [sp, #720]
    str q1, [sp, #880]
    str q8, [sp, #896]

// Keep the uncarried coefficients of a1 times the signed difference b0 minus b1.
    ldr q6, [sp, #832]
    ldr q1, [sp, #592]
    movi v0.16B, #0
    ldr q8, [sp, #864]
    ldr q2, [sp, #608]
    ldr q5, [sp, #656]
    ldr q4, [sp, #640]
    smull2 v23.2D, v1.4S, v6.S[0]
    ext v11.16B, v0.16B, v1.16B, #12
    ldr q7, [sp, #848]
    smull2 v16.2D, v2.4S, v6.S[0]
    ldr q3, [sp, #624]
    ext v12.16B, v1.16B, v2.16B, #4
    smull v18.2D, v2.2S, v6.S[0]
    ext v0.16B, v5.16B, v0.16B, #4
    ldr q10, [sp, #896]
    ldr q9, [sp, #880]
    smull v24.2D, v1.2S, v6.S[0]
    ext v15.16B, v4.16B, v5.16B, #4
    smlal v23.2D, v12.2S, v6.S[1]
    ext v13.16B, v2.16B, v3.16B, #4
    smlal v23.2D, v1.2S, v6.S[2]
    ext v14.16B, v3.16B, v4.16B, #4
    smlal v24.2D, v11.2S, v6.S[1]
    smlal v23.2D, v11.2S, v6.S[3]
    smlal2 v18.2D, v12.4S, v6.S[1]
    smlal2 v18.2D, v1.4S, v6.S[2]
    str q24, [sp, #112]
    smlal v18.2D, v12.2S, v6.S[3]
    str q23, [sp, #128]
    smlal v18.2D, v1.2S, v7.S[0]
    smlal v18.2D, v11.2S, v7.S[1]
    str q18, [sp, #144]
    smlal v16.2D, v13.2S, v6.S[1]
    smlal v16.2D, v2.2S, v6.S[2]
    smlal2 v16.2D, v12.4S, v6.S[3]
    smlal2 v16.2D, v1.4S, v7.S[0]
    smull v23.2D, v3.2S, v6.S[0]
    smull2 v18.2D, v3.4S, v6.S[0]
    smlal v16.2D, v12.2S, v7.S[1]
    smlal v16.2D, v1.2S, v7.S[2]
    smlal2 v23.2D, v13.4S, v6.S[1]
    smlal2 v23.2D, v2.4S, v6.S[2]
    smlal v23.2D, v13.2S, v6.S[3]
    smlal v23.2D, v2.2S, v7.S[0]
    smlal2 v23.2D, v12.4S, v7.S[1]
    smlal2 v23.2D, v1.4S, v7.S[2]
    smlal v23.2D, v12.2S, v7.S[3]
    smlal v23.2D, v1.2S, v8.S[0]
    smlal v16.2D, v11.2S, v7.S[3]
    smlal v18.2D, v14.2S, v6.S[1]
    smlal v18.2D, v3.2S, v6.S[2]
    smlal2 v18.2D, v13.4S, v6.S[3]
    str q16, [sp, #160]
    smlal2 v18.2D, v2.4S, v7.S[0]
    smlal v18.2D, v13.2S, v7.S[1]
    smlal v18.2D, v2.2S, v7.S[2]
    smlal2 v18.2D, v12.4S, v7.S[3]
    smlal2 v18.2D, v1.4S, v8.S[0]
    smlal v18.2D, v12.2S, v8.S[1]
    smull v16.2D, v4.2S, v6.S[0]
    smlal v18.2D, v1.2S, v8.S[2]
    smlal v18.2D, v11.2S, v8.S[3]
    smlal v23.2D, v11.2S, v8.S[1]
    smlal2 v16.2D, v14.4S, v6.S[1]
    smlal2 v16.2D, v3.4S, v6.S[2]
    str q18, [sp, #192]
    smlal v16.2D, v14.2S, v6.S[3]
    str q23, [sp, #176]
    smlal v16.2D, v3.2S, v7.S[0]
    smlal2 v16.2D, v13.4S, v7.S[1]
    smlal2 v16.2D, v2.4S, v7.S[2]
    smlal v16.2D, v13.2S, v7.S[3]
    smlal v16.2D, v2.2S, v8.S[0]
    smlal2 v16.2D, v12.4S, v8.S[1]
    smull2 v18.2D, v4.4S, v6.S[0]
    smlal2 v16.2D, v1.4S, v8.S[2]
    smlal v16.2D, v12.2S, v8.S[3]
    smlal v16.2D, v1.2S, v9.S[0]
    smlal v18.2D, v15.2S, v6.S[1]
    smlal v18.2D, v4.2S, v6.S[2]
    smlal2 v18.2D, v14.4S, v6.S[3]
    smlal2 v18.2D, v3.4S, v7.S[0]
    smlal v18.2D, v14.2S, v7.S[1]
    smlal v18.2D, v3.2S, v7.S[2]
    smlal2 v18.2D, v13.4S, v7.S[3]
    smlal2 v18.2D, v2.4S, v8.S[0]
    smlal v18.2D, v13.2S, v8.S[1]
    smlal v16.2D, v11.2S, v9.S[1]
    smlal v18.2D, v2.2S, v8.S[2]
    smlal2 v18.2D, v12.4S, v8.S[3]
    smlal2 v18.2D, v1.4S, v9.S[0]
    str q16, [sp, #208]
    smull v16.2D, v5.2S, v6.S[0]
    smlal v18.2D, v12.2S, v9.S[1]
    smlal v18.2D, v1.2S, v9.S[2]
    smlal v18.2D, v11.2S, v9.S[3]
    smlal2 v16.2D, v15.4S, v6.S[1]
    smlal2 v16.2D, v4.4S, v6.S[2]
    smlal v16.2D, v15.2S, v6.S[3]
    str q18, [sp, #224]
    smlal v16.2D, v4.2S, v7.S[0]
    smlal2 v16.2D, v14.4S, v7.S[1]
    smlal2 v16.2D, v3.4S, v7.S[2]
    smlal v16.2D, v14.2S, v7.S[3]
    smlal v16.2D, v3.2S, v8.S[0]
    smlal2 v16.2D, v13.4S, v8.S[1]
    smlal2 v16.2D, v2.4S, v8.S[2]
    smlal v16.2D, v13.2S, v8.S[3]
    smlal v16.2D, v2.2S, v9.S[0]
    smlal2 v16.2D, v12.4S, v9.S[1]
    smlal2 v16.2D, v1.4S, v9.S[2]
    smull2 v20.2D, v5.4S, v6.S[0]
    smlal v16.2D, v12.2S, v9.S[3]
    smlal v16.2D, v1.2S, v10.S[0]
    smlal v16.2D, v11.2S, v10.S[1]
    smlal v20.2D, v0.2S, v6.S[1]
    smlal v20.2D, v5.2S, v6.S[2]
    smlal2 v20.2D, v15.4S, v6.S[3]
    str q16, [sp, #240]
    smlal2 v20.2D, v4.4S, v7.S[0]
    smlal v20.2D, v15.2S, v7.S[1]
    smlal v20.2D, v4.2S, v7.S[2]
    smlal2 v20.2D, v14.4S, v7.S[3]
    smlal2 v20.2D, v3.4S, v8.S[0]
    smlal v20.2D, v14.2S, v8.S[1]
    smlal v20.2D, v3.2S, v8.S[2]
    smlal2 v20.2D, v13.4S, v8.S[3]
    smlal2 v20.2D, v2.4S, v9.S[0]
    smlal v20.2D, v13.2S, v9.S[1]
    smlal v20.2D, v2.2S, v9.S[2]
    smlal2 v20.2D, v12.4S, v9.S[3]
    smlal2 v20.2D, v1.4S, v10.S[0]
    smlal v20.2D, v12.2S, v10.S[1]
    smlal v20.2D, v1.2S, v10.S[2]
    smlal v20.2D, v11.2S, v10.S[3]
    smull2 v11.2D, v0.4S, v6.S[1]
    str q20, [sp, #256]
    smlal2 v11.2D, v5.4S, v6.S[2]
    smlal v11.2D, v0.2S, v6.S[3]
    smlal v11.2D, v5.2S, v7.S[0]
    smlal2 v11.2D, v15.4S, v7.S[1]
    smlal2 v11.2D, v4.4S, v7.S[2]
    smlal v11.2D, v15.2S, v7.S[3]
    smlal v11.2D, v4.2S, v8.S[0]
    smlal2 v11.2D, v14.4S, v8.S[1]
    smlal2 v11.2D, v3.4S, v8.S[2]
    smlal v11.2D, v14.2S, v8.S[3]
    smull2 v18.2D, v0.4S, v6.S[3]
    smlal v11.2D, v3.2S, v9.S[0]
    smlal2 v11.2D, v13.4S, v9.S[1]
    smlal2 v11.2D, v2.4S, v9.S[2]
    smlal2 v18.2D, v5.4S, v7.S[0]
    smlal v18.2D, v0.2S, v7.S[1]
    smlal v18.2D, v5.2S, v7.S[2]
    smlal2 v18.2D, v15.4S, v7.S[3]
    smlal2 v18.2D, v4.4S, v8.S[0]
    smlal v18.2D, v15.2S, v8.S[1]
    smlal v18.2D, v4.2S, v8.S[2]
    smlal2 v18.2D, v14.4S, v8.S[3]
    smlal2 v18.2D, v3.4S, v9.S[0]
    smlal v18.2D, v14.2S, v9.S[1]
    smlal v18.2D, v3.2S, v9.S[2]
    smlal2 v18.2D, v13.4S, v9.S[3]
    smlal2 v18.2D, v2.4S, v10.S[0]
    smlal v18.2D, v13.2S, v10.S[1]
    smlal v11.2D, v13.2S, v9.S[3]
    smlal v11.2D, v2.2S, v10.S[0]
    smlal2 v11.2D, v12.4S, v10.S[1]
    smlal2 v11.2D, v1.4S, v10.S[2]
    smull2 v1.2D, v0.4S, v7.S[1]
    smlal v18.2D, v2.2S, v10.S[2]
    smlal2 v18.2D, v12.4S, v10.S[3]
    smlal v11.2D, v12.2S, v10.S[3]
    smlal2 v1.2D, v5.4S, v7.S[2]
    smlal v1.2D, v0.2S, v7.S[3]
    str q18, [sp, #288]
    smlal v1.2D, v5.2S, v8.S[0]
    str q11, [sp, #272]
    smlal2 v1.2D, v15.4S, v8.S[1]
    smlal2 v1.2D, v4.4S, v8.S[2]
    smlal v1.2D, v15.2S, v8.S[3]
    smlal v1.2D, v4.2S, v9.S[0]
    smlal2 v1.2D, v14.4S, v9.S[1]
    smlal2 v1.2D, v3.4S, v9.S[2]
    smull2 v23.2D, v0.4S, v7.S[3]
    smull2 v18.2D, v0.4S, v8.S[1]
    smlal v1.2D, v14.2S, v9.S[3]
    smlal v1.2D, v3.2S, v10.S[0]
    smlal2 v23.2D, v5.4S, v8.S[0]
    smlal v23.2D, v0.2S, v8.S[1]
    smlal v23.2D, v5.2S, v8.S[2]
    smlal2 v23.2D, v15.4S, v8.S[3]
    smlal2 v23.2D, v4.4S, v9.S[0]
    smlal v23.2D, v15.2S, v9.S[1]
    smlal v23.2D, v4.2S, v9.S[2]
    smlal2 v23.2D, v14.4S, v9.S[3]
    smlal2 v23.2D, v3.4S, v10.S[0]
    smlal v23.2D, v14.2S, v10.S[1]
    smlal v23.2D, v3.2S, v10.S[2]
    smlal2 v23.2D, v13.4S, v10.S[3]
    smlal2 v1.2D, v13.4S, v10.S[1]
    smlal2 v1.2D, v2.4S, v10.S[2]
    smlal v1.2D, v13.2S, v10.S[3]
    str q23, [sp, #320]
    smlal2 v18.2D, v5.4S, v8.S[2]
    smlal v18.2D, v0.2S, v8.S[3]
    smlal v18.2D, v5.2S, v9.S[0]
    str q1, [sp, #304]
    smlal2 v18.2D, v15.4S, v9.S[1]
    smlal2 v18.2D, v4.4S, v9.S[2]
    smlal v18.2D, v15.2S, v9.S[3]
    smlal v18.2D, v4.2S, v10.S[0]
    smlal2 v18.2D, v14.4S, v10.S[1]
    smlal2 v18.2D, v3.4S, v10.S[2]
    smlal v18.2D, v14.2S, v10.S[3]
    smull2 v1.2D, v0.4S, v8.S[3]
    str q18, [sp, #336]
    smlal2 v1.2D, v5.4S, v9.S[0]
    smlal v1.2D, v0.2S, v9.S[1]
    smlal v1.2D, v5.2S, v9.S[2]
    smlal2 v1.2D, v15.4S, v9.S[3]
    smull2 v26.2D, v0.4S, v9.S[1]
    smull2 v18.2D, v0.4S, v10.S[3]
    smull2 v29.2D, v0.4S, v9.S[3]
    smull2 v23.2D, v0.4S, v10.S[1]
    smlal2 v26.2D, v5.4S, v9.S[2]
    str q18, [sp, #416]
    smlal v26.2D, v0.2S, v9.S[3]
    smlal v26.2D, v5.2S, v10.S[0]
    smlal2 v26.2D, v15.4S, v10.S[1]
    smlal2 v26.2D, v4.4S, v10.S[2]
    smlal v26.2D, v15.2S, v10.S[3]
    smlal2 v29.2D, v5.4S, v10.S[0]
    smlal v29.2D, v0.2S, v10.S[1]
    smlal v29.2D, v5.2S, v10.S[2]
    str q26, [sp, #368]
    smlal2 v23.2D, v5.4S, v10.S[2]
    smlal v23.2D, v0.2S, v10.S[3]
    smlal2 v1.2D, v4.4S, v10.S[0]
    smlal v1.2D, v15.2S, v10.S[1]
    smlal2 v29.2D, v15.4S, v10.S[3]
    smlal v1.2D, v4.2S, v10.S[2]
    str q23, [sp, #400]
    smlal2 v1.2D, v14.4S, v10.S[3]
    str q29, [sp, #384]
    str q1, [sp, #352]

// Carry and reduce the signed real product within one region.
    ldr q1, [sp, #432]
    ldr q13, [sp, #112]
    movi v24.16B, #0
    movz x6, #32768
    ldr q4, [sp, #480]
    ldr q6, [sp, #672]
    mov x22, #0
    movz x5, #53248, lsl #32
    ldr q9, [sp, #720]
    ldr q2, [sp, #448]
    movk x5, #4, lsl #48
    ldr q8, [sp, #704]
    ldr q27, [sp, #128]
    movk x6, #38, lsl #16
    ext v11.16B, v24.16B, v1.16B, #12
    ldr q7, [sp, #688]
    dup v16.2S, w6
    smlal v13.2D, v1.2S, v6.S[0]
    ldr q3, [sp, #464]
    smlal v13.2D, v11.2S, v6.S[1]
    ldr q10, [sp, #736]
    ext v12.16B, v1.16B, v2.16B, #4
    smlal2 v27.2D, v1.4S, v6.S[0]
    ldr q17, [sp, #144]
    ldr q5, [sp, #496]
    smlal v27.2D, v12.2S, v6.S[1]
    ext v14.16B, v3.16B, v4.16B, #4
    smlal v27.2D, v1.2S, v6.S[2]
    umov x8, v13.d[0]
    smlal v27.2D, v11.2S, v6.S[3]
    umov x23, v13.d[1]
    smlal v17.2D, v2.2S, v6.S[0]
    add x6, x8, x22
    smlal2 v17.2D, v12.4S, v6.S[1]
    ext v0.16B, v5.16B, v24.16B, #4
    mov x7, #0
    add x23, x23, x6, asr             #29
    bfi x7, x6, #32, #29
    ext v13.16B, v2.16B, v3.16B, #4
    ext v15.16B, v4.16B, v5.16B, #4
    str x7, [sp, #912]
    umov x17, v27.d[0]
    asr x7, x23, #29
    and x6, x23, #0x1fffffff
    umov x8, v27.d[1]
    add x7, x17, x7
    bfi x6, x7, #32, #29
    add x8, x8, x7, asr             #29
    str x6, [sp, #920]
    smlal2 v17.2D, v1.4S, v6.S[2]
    smlal v17.2D, v12.2S, v6.S[3]
    smlal v17.2D, v1.2S, v7.S[0]
    smlal v17.2D, v11.2S, v7.S[1]
    asr x7, x8, #29
    and x6, x8, #0x1fffffff
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #160]
    bfi x6, x7, #32, #29
    str x6, [sp, #928]
    add x8, x8, x7, asr         #29
    smlal2 v17.2D, v2.4S, v6.S[0]
    asr x7, x8, #29
    and x6, x8, #0x1fffffff
    smlal v17.2D, v13.2S, v6.S[1]
    smlal v17.2D, v2.2S, v6.S[2]
    smlal2 v17.2D, v12.4S, v6.S[3]
    smlal2 v17.2D, v1.4S, v7.S[0]
    smlal v17.2D, v12.2S, v7.S[1]
    smlal v17.2D, v1.2S, v7.S[2]
    smlal v17.2D, v11.2S, v7.S[3]
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #176]
    bfi x6, x7, #32, #29
    str x6, [sp, #936]
    add x8, x8, x7, asr         #29
    and x6, x8, #0x1fffffff
    smlal v17.2D, v3.2S, v6.S[0]
    asr x7, x8, #29
    smlal2 v17.2D, v13.4S, v6.S[1]
    smlal2 v17.2D, v2.4S, v6.S[2]
    smlal v17.2D, v13.2S, v6.S[3]
    smlal v17.2D, v2.2S, v7.S[0]
    smlal2 v17.2D, v12.4S, v7.S[1]
    smlal2 v17.2D, v1.4S, v7.S[2]
    smlal v17.2D, v12.2S, v7.S[3]
    smlal v17.2D, v1.2S, v8.S[0]
    smlal v17.2D, v11.2S, v8.S[1]
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #192]
    bfi x6, x7, #32, #29
    add x8, x8, x7, asr         #29
    str x6, [sp, #944]
    and x6, x8, #0x1fffffff
    smlal2 v17.2D, v3.4S, v6.S[0]
    smlal v17.2D, v14.2S, v6.S[1]
    smlal v17.2D, v3.2S, v6.S[2]
    smlal2 v17.2D, v13.4S, v6.S[3]
    smlal2 v17.2D, v2.4S, v7.S[0]
    smlal v17.2D, v13.2S, v7.S[1]
    smlal v17.2D, v2.2S, v7.S[2]
    smlal2 v17.2D, v12.4S, v7.S[3]
    smlal2 v17.2D, v1.4S, v8.S[0]
    smlal v17.2D, v12.2S, v8.S[1]
    smlal v17.2D, v1.2S, v8.S[2]
    smlal v17.2D, v11.2S, v8.S[3]
    asr x7, x8, #29
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #208]
    add x8, x8, x7, asr         #29
    bfi x6, x7, #32, #29
    str x6, [sp, #952]
    asr x7, x8, #29
    and x6, x8, #0x1fffffff
    smlal v17.2D, v4.2S, v6.S[0]
    smlal2 v17.2D, v14.4S, v6.S[1]
    smlal2 v17.2D, v3.4S, v6.S[2]
    smlal v17.2D, v14.2S, v6.S[3]
    smlal v17.2D, v3.2S, v7.S[0]
    smlal2 v17.2D, v13.4S, v7.S[1]
    smlal2 v17.2D, v2.4S, v7.S[2]
    smlal v17.2D, v13.2S, v7.S[3]
    smlal v17.2D, v2.2S, v8.S[0]
    smlal2 v17.2D, v12.4S, v8.S[1]
    smlal2 v17.2D, v1.4S, v8.S[2]
    smlal v17.2D, v12.2S, v8.S[3]
    smlal v17.2D, v1.2S, v9.S[0]
    smlal v17.2D, v11.2S, v9.S[1]
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #224]
    bfi x6, x7, #32, #29
    add x8, x8, x7, asr         #29
    str x6, [sp, #960]
    and x6, x8, #0x1fffffff
    smlal2 v17.2D, v4.4S, v6.S[0]
    asr x7, x8, #29
    smlal v17.2D, v15.2S, v6.S[1]
    smlal v17.2D, v4.2S, v6.S[2]
    smlal2 v17.2D, v14.4S, v6.S[3]
    smlal2 v17.2D, v3.4S, v7.S[0]
    ldr q26, [sp, #240]
    smlal v17.2D, v14.2S, v7.S[1]
    smlal v17.2D, v3.2S, v7.S[2]
    smlal2 v17.2D, v13.4S, v7.S[3]
    smlal2 v17.2D, v2.4S, v8.S[0]
    smlal v17.2D, v13.2S, v8.S[1]
    smlal v17.2D, v2.2S, v8.S[2]
    smlal2 v17.2D, v12.4S, v8.S[3]
    smlal2 v17.2D, v1.4S, v9.S[0]
    smlal v17.2D, v12.2S, v9.S[1]
    smlal v17.2D, v1.2S, v9.S[2]
    smlal v17.2D, v11.2S, v9.S[3]
    smlal v26.2D, v5.2S, v6.S[0]
    smlal2 v26.2D, v15.4S, v6.S[1]
    smlal2 v26.2D, v4.4S, v6.S[2]
    smlal v26.2D, v15.2S, v6.S[3]
    umov x8, v17.d[0]
    umov x14, v17.d[1]
    smlal v26.2D, v4.2S, v7.S[0]
    ldr q17, [sp, #256]
    add x7, x8, x7
    smlal2 v26.2D, v14.4S, v7.S[1]
    add x8, x14, x7, asr             #29
    bfi x6, x7, #32, #29
    smlal2 v26.2D, v3.4S, v7.S[2]
    str x6, [sp, #968]
    smlal v26.2D, v14.2S, v7.S[3]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    smlal v26.2D, v3.2S, v8.S[0]
    smlal2 v26.2D, v13.4S, v8.S[1]
    smlal2 v26.2D, v2.4S, v8.S[2]
    smlal v26.2D, v13.2S, v8.S[3]
    smlal v26.2D, v2.2S, v9.S[0]
    smlal2 v26.2D, v12.4S, v9.S[1]
    smlal2 v26.2D, v1.4S, v9.S[2]
    smlal v26.2D, v12.2S, v9.S[3]
    smlal v26.2D, v1.2S, v10.S[0]
    smlal v26.2D, v11.2S, v10.S[1]
    smlal2 v17.2D, v5.4S, v6.S[0]
    umov x8, v26.d[0]
    umov x23, v26.d[1]
    add x7, x8, x7
    add x8, x23, x7, asr             #29
    bfi x6, x7, #32, #29
    str x6, [sp, #976]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    smlal v17.2D, v0.2S, v6.S[1]
    str x6, [sp, #984]
    smlal v17.2D, v5.2S, v6.S[2]
    movz x8, #256, lsl #16
    smlal2 v17.2D, v15.4S, v6.S[3]
    smlal2 v17.2D, v4.4S, v7.S[0]
    smlal v17.2D, v15.2S, v7.S[1]
    smlal v17.2D, v4.2S, v7.S[2]
    smlal2 v17.2D, v14.4S, v7.S[3]
    smlal2 v17.2D, v3.4S, v8.S[0]
    smlal v17.2D, v14.2S, v8.S[1]
    smlal v17.2D, v3.2S, v8.S[2]
    smlal2 v17.2D, v13.4S, v8.S[3]
    smlal2 v17.2D, v2.4S, v9.S[0]
    smlal v17.2D, v13.2S, v9.S[1]
    smlal v17.2D, v2.2S, v9.S[2]
    smlal2 v17.2D, v12.4S, v9.S[3]
    smlal2 v17.2D, v1.4S, v10.S[0]
    smlal v17.2D, v12.2S, v10.S[1]
    smlal v17.2D, v1.2S, v10.S[2]
    smlal v17.2D, v11.2S, v10.S[3]
    ldr d11, [sp, #912]
    umlal v17.2D, v11.2S, v16.2S
    ldr q11, [sp, #272]
    umov x6, v17.d[0]
    add x6, x6, x7
    umov x7, v17.d[1]
    add x7, x7, x8
    add x7, x7, x6, asr         #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #29, #29
    asr x7, x7, #29
    smlal2 v11.2D, v0.4S, v6.S[1]
    mov x6, x6
    smlal2 v11.2D, v5.4S, v6.S[2]
    smlal v11.2D, v0.2S, v6.S[3]
    smlal v11.2D, v5.2S, v7.S[0]
    smlal2 v11.2D, v15.4S, v7.S[1]
    smlal2 v11.2D, v4.4S, v7.S[2]
    smlal v11.2D, v15.2S, v7.S[3]
    smlal v11.2D, v4.2S, v8.S[0]
    smlal2 v11.2D, v14.4S, v8.S[1]
    smlal2 v11.2D, v3.4S, v8.S[2]
    smlal v11.2D, v14.2S, v8.S[3]
    smlal v11.2D, v3.2S, v9.S[0]
    smlal2 v11.2D, v13.4S, v9.S[1]
    smlal2 v11.2D, v2.4S, v9.S[2]
    smlal v11.2D, v13.2S, v9.S[3]
    smlal v11.2D, v2.2S, v10.S[0]
    smlal2 v11.2D, v12.4S, v10.S[1]
    smlal2 v11.2D, v1.4S, v10.S[2]
    ldr d1, [sp, #920]
    smlal v11.2D, v12.2S, v10.S[3]
    umlal v11.2D, v1.2S, v16.2S
    ldr q1, [sp, #288]
    smlal2 v1.2D, v0.4S, v6.S[3]
    ldr d6, [sp, #928]
    umov x8, v11.d[0]
    smlal2 v1.2D, v5.4S, v7.S[0]
    add x7, x8, x7
    umov x8, v11.d[1]
    smlal v1.2D, v0.2S, v7.S[1]
    smlal v1.2D, v5.2S, v7.S[2]
    add x8, x8, x7, asr         #29
    and x7, x7, #0x1fffffff
    smlal2 v1.2D, v15.4S, v7.S[3]
    smlal2 v1.2D, v4.4S, v8.S[0]
    bfi x7, x8, #29, #29
    smlal v1.2D, v15.2S, v8.S[1]
    asr x8, x8, #29
    orr x6, x6, x7, lsl         #58
    smlal v1.2D, v4.2S, v8.S[2]
    smlal2 v1.2D, v14.4S, v8.S[3]
    lsr x7, x7, #6
    smlal2 v1.2D, v3.4S, v9.S[0]
    smlal v1.2D, v14.2S, v9.S[1]
    smlal v1.2D, v3.2S, v9.S[2]
    smlal2 v1.2D, v13.4S, v9.S[3]
    smlal2 v1.2D, v2.4S, v10.S[0]
    smlal v1.2D, v13.2S, v10.S[1]
    smlal v1.2D, v2.2S, v10.S[2]
    smlal2 v1.2D, v12.4S, v10.S[3]
    umlal v1.2D, v6.2S, v16.2S
    umov x9, v1.d[0]
    add x8, x9, x8
    umov x9, v1.d[1]
    add x9, x9, x8, asr         #29
    and x8, x8, #0x1fffffff
    bfi x8, x9, #29, #29
    asr x9, x9, #29
    orr x7, x7, x8, lsl         #52
    lsr x8, x8, #12
    ldr q1, [sp, #304]
    smlal2 v1.2D, v0.4S, v7.S[1]
    smlal2 v1.2D, v5.4S, v7.S[2]
    smlal v1.2D, v0.2S, v7.S[3]
    smlal v1.2D, v5.2S, v8.S[0]
    smlal2 v1.2D, v15.4S, v8.S[1]
    smlal2 v1.2D, v4.4S, v8.S[2]
    ldr q11, [sp, #320]
    ldr d12, [sp, #944]
    smlal v1.2D, v15.2S, v8.S[3]
    ldr d27, [sp, #936]
    smlal v1.2D, v4.2S, v9.S[0]
    smlal2 v1.2D, v14.4S, v9.S[1]
    smlal2 v1.2D, v3.4S, v9.S[2]
    smlal v1.2D, v14.2S, v9.S[3]
    smlal v1.2D, v3.2S, v10.S[0]
    smlal2 v1.2D, v13.4S, v10.S[1]
    smlal2 v1.2D, v2.4S, v10.S[2]
    smlal v1.2D, v13.2S, v10.S[3]
    ldr d2, [sp, #952]
    umlal v1.2D, v27.2S, v16.2S
    smlal2 v11.2D, v0.4S, v7.S[3]
    smlal2 v11.2D, v5.4S, v8.S[0]
    smlal v11.2D, v0.2S, v8.S[1]
    umov x10, v1.d[0]
    smlal v11.2D, v5.2S, v8.S[2]
    umov x19, v1.d[1]
    ldr q1, [sp, #336]
    smlal2 v11.2D, v15.4S, v8.S[3]
    add x23, x10, x9
    smlal2 v11.2D, v4.4S, v9.S[0]
    and x9, x23, #0x1fffffff
    add x23, x19, x23, asr             #29
    smlal v11.2D, v15.2S, v9.S[1]
    smlal v11.2D, v4.2S, v9.S[2]
    asr x10, x23, #29
    smlal2 v11.2D, v14.4S, v9.S[3]
    bfi x9, x23, #29, #29
    lsr x19, x9, #18
    smlal2 v11.2D, v3.4S, v10.S[0]
    smlal v11.2D, v14.2S, v10.S[1]
    orr x8, x8, x9, lsl             #46
    smlal v11.2D, v3.2S, v10.S[2]
    smlal2 v11.2D, v13.4S, v10.S[3]
    umlal v11.2D, v12.2S, v16.2S
    smlal2 v1.2D, v0.4S, v8.S[1]
    smlal2 v1.2D, v5.4S, v8.S[2]
    smlal v1.2D, v0.2S, v8.S[3]
    umov x23, v11.d[0]
    umov x11, v11.d[1]
    add x23, x23, x10
    and x10, x23, #0x1fffffff
    add x23, x11, x23, asr             #29
    asr x11, x23, #29
    bfi x10, x23, #29, #29
    orr x9, x19, x10, lsl             #40
    lsr x10, x10, #24
    smlal v1.2D, v5.2S, v9.S[0]
    smlal2 v1.2D, v15.4S, v9.S[1]
    smlal2 v1.2D, v4.4S, v9.S[2]
    smlal v1.2D, v15.2S, v9.S[3]
    smlal v1.2D, v4.2S, v10.S[0]
    smlal2 v1.2D, v14.4S, v10.S[1]
    smlal2 v1.2D, v3.4S, v10.S[2]
    smlal v1.2D, v14.2S, v10.S[3]
    umlal v1.2D, v2.2S, v16.2S
    ldr d2, [sp, #960]
    umov x12, v1.d[0]
    add x11, x12, x11
    umov x12, v1.d[1]
    ldr q1, [sp, #352]
    add x12, x12, x11, asr         #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    smlal2 v1.2D, v0.4S, v8.S[3]
    asr x12, x12, #29
    orr x10, x10, x11, lsl         #34
    lsr x11, x11, #30
    smlal2 v1.2D, v5.4S, v9.S[0]
    smlal v1.2D, v0.2S, v9.S[1]
    smlal v1.2D, v5.2S, v9.S[2]
    smlal2 v1.2D, v15.4S, v9.S[3]
    smlal2 v1.2D, v4.4S, v10.S[0]
    smlal v1.2D, v15.2S, v10.S[1]
    smlal v1.2D, v4.2S, v10.S[2]
    smlal2 v1.2D, v14.4S, v10.S[3]
    umlal v1.2D, v2.2S, v16.2S
    ldr d2, [sp, #968]
    umov x13, v1.d[0]
    add x12, x13, x12
    umov x13, v1.d[1]
    ldr q1, [sp, #368]
    add x13, x13, x12, asr         #29
    and x12, x12, #0x1fffffff
    bfi x12, x13, #29, #29
    smlal2 v1.2D, v0.4S, v9.S[1]
    orr x11, x11, x12, lsl         #28
    smlal2 v1.2D, v5.4S, v9.S[2]
    lsr x12, x12, #36
    smlal v1.2D, v0.2S, v9.S[3]
    smlal v1.2D, v5.2S, v10.S[0]
    smlal2 v1.2D, v15.4S, v10.S[1]
    smlal2 v1.2D, v4.4S, v10.S[2]
    smlal v1.2D, v15.2S, v10.S[3]
    umlal v1.2D, v2.2S, v16.2S
    umov x14, v1.d[0]
    asr x13, x13, #29
    add x13, x14, x13
    umov x14, v1.d[1]
    add x14, x14, x13, asr         #29
    and x13, x13, #0x1fffffff
    bfi x13, x14, #29, #29
    asr x14, x14, #29
    eor x16, x6, #0x20000000000000
    extr x6, x7, x6, #54
    ldr d2, [sp, #976]
    ldr q1, [sp, #384]
    extr x7, x8, x7, #54
    sbfx x16, x16, #0, #54
    extr x8, x9, x8, #54
    extr x9, x10, x9, #54
    orr x12, x12, x13, lsl         #22
    extr x10, x11, x10, #54
    lsr x13, x13, #42
    smlal2 v1.2D, v0.4S, v9.S[3]
    mul x17, x16, x5
    smlal2 v1.2D, v5.4S, v10.S[0]
    extr x11, x12, x11, #54
    smlal v1.2D, v0.2S, v10.S[1]
    movz x4, #60608, lsl #48
    smlal v1.2D, v5.2S, v10.S[2]
    smlal2 v1.2D, v15.4S, v10.S[3]
    smulh x5, x16, x5
    umlal v1.2D, v2.2S, v16.2S
    ldr d2, [sp, #984]
    extr x5, x5, x17, #44
    umov x15, v1.d[0]
    add x14, x15, x14
    umov x15, v1.d[1]
    ldr q1, [sp, #400]
    add x15, x15, x14, asr         #29
    and x14, x14, #0x1fffffff
    bfi x14, x15, #29, #29
    smlal2 v1.2D, v0.4S, v10.S[1]
    asr x15, x15, #29
    orr x13, x13, x14, lsl         #16
    extr x12, x13, x12, #54
    smlal2 v1.2D, v5.4S, v10.S[2]
    smlal v1.2D, v0.2S, v10.S[3]
    lsr x14, x14, #48
    umlal v1.2D, v2.2S, v16.2S
    umov x16, v1.d[0]
    add x15, x16, x15
    umov x16, v1.d[1]
    ldr q1, [sp, #416]
    add x16, x16, x15, asr         #29
    and x15, x15, #0x1fffffff
    smlal2 v1.2D, v0.4S, v10.S[3]
    asr x19, x16, #29
    bfi x15, x16, #29, #29
    orr x14, x14, x15, lsl             #10
    extr x13, x14, x13, #54
    lsr x15, x15, #54
    umov x23, v1.d[0]
    adds x13, x13, x17, lsl             #20
    add x16, x23, x19
    orr x15, x15, x16, lsl             #4
    extr x14, x15, x14, #54
    adc x5, x14, x5
    and x4, x4, x5, asr             #63
    lsr x3, x5, #63
    subs x6, x6, x3
    str x6, [x0, #0]
    sbcs x6, x7, xzr
    str x6, [x0, #8]
    sbcs x6, x8, xzr
    str x6, [x0, #16]
    sbcs x6, x9, xzr
    str x6, [x0, #24]
    sbcs x6, x10, xzr
    str x6, [x0, #32]
    sbcs x6, x11, xzr
    str x6, [x0, #40]
    sbcs x6, x12, xzr
    str x6, [x0, #48]
    sbcs x6, x13, xzr
    str x6, [x0, #56]
    sbc x5, x5, x4
    str x5, [x0, #64]

// Carry and reduce the nonnegative imaginary product within one region.
    ldr q27, [sp, #128]
    movi v0.16B, #0
    movz x6, #32768
    ldr q1, [sp, #512]
    ldr q6, [sp, #752]
    movk x6, #38, lsl #16
    ldr q13, [sp, #112]
    movz x5, #53248, lsl #32
    ldr q3, [sp, #544]
    movk x5, #4, lsl #48
    dup v16.2S, w6
    ldr q2, [sp, #528]
    ldr q9, [sp, #800]
    ldr q5, [sp, #576]
    mov x7, #0
    ext v11.16B, v0.16B, v1.16B, #12
    ldr q7, [sp, #768]
    ldr q17, [sp, #144]
    smlal v13.2D, v1.2S, v6.S[0]
    ldr q8, [sp, #784]
    smlal v13.2D, v11.2S, v6.S[1]
    ldr q4, [sp, #560]
    ext v12.16B, v1.16B, v2.16B, #4
    ext v0.16B, v5.16B, v0.16B, #4
    smlal2 v27.2D, v1.4S, v6.S[0]
    ldr q10, [sp, #816]
    mov x6, #0
    smlal v27.2D, v12.2S, v6.S[1]
    smlal v27.2D, v1.2S, v6.S[2]
    umov x8, v13.d[0]
    smlal v27.2D, v11.2S, v6.S[3]
    umov x23, v13.d[1]
    ext v13.16B, v2.16B, v3.16B, #4
    add x6, x8, x6
    ext v15.16B, v4.16B, v5.16B, #4
    smlal v17.2D, v2.2S, v6.S[0]
    bfi x7, x6, #32, #29
    ext v14.16B, v3.16B, v4.16B, #4
    add x8, x23, x6, lsr             #29
    str x7, [sp, #912]
    umov x23, v27.d[0]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    umov x8, v27.d[1]
    add x7, x23, x7
    add x8, x8, x7, lsr             #29
    bfi x6, x7, #32, #29
    str x6, [sp, #920]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    smlal2 v17.2D, v12.4S, v6.S[1]
    smlal2 v17.2D, v1.4S, v6.S[2]
    smlal v17.2D, v12.2S, v6.S[3]
    smlal v17.2D, v1.2S, v7.S[0]
    smlal v17.2D, v11.2S, v7.S[1]
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #160]
    bfi x6, x7, #32, #29
    str x6, [sp, #928]
    add x8, x8, x7, lsr         #29
    smlal2 v17.2D, v2.4S, v6.S[0]
    lsr x7, x8, #29
    and x6, x8, #0x1fffffff
    smlal v17.2D, v13.2S, v6.S[1]
    smlal v17.2D, v2.2S, v6.S[2]
    smlal2 v17.2D, v12.4S, v6.S[3]
    smlal2 v17.2D, v1.4S, v7.S[0]
    smlal v17.2D, v12.2S, v7.S[1]
    smlal v17.2D, v1.2S, v7.S[2]
    smlal v17.2D, v11.2S, v7.S[3]
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #176]
    bfi x6, x7, #32, #29
    str x6, [sp, #936]
    add x8, x8, x7, lsr         #29
    and x6, x8, #0x1fffffff
    smlal v17.2D, v3.2S, v6.S[0]
    lsr x7, x8, #29
    smlal2 v17.2D, v13.4S, v6.S[1]
    smlal2 v17.2D, v2.4S, v6.S[2]
    smlal v17.2D, v13.2S, v6.S[3]
    smlal v17.2D, v2.2S, v7.S[0]
    smlal2 v17.2D, v12.4S, v7.S[1]
    smlal2 v17.2D, v1.4S, v7.S[2]
    smlal v17.2D, v12.2S, v7.S[3]
    smlal v17.2D, v1.2S, v8.S[0]
    smlal v17.2D, v11.2S, v8.S[1]
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #192]
    bfi x6, x7, #32, #29
    add x8, x8, x7, lsr         #29
    str x6, [sp, #944]
    and x6, x8, #0x1fffffff
    smlal2 v17.2D, v3.4S, v6.S[0]
    smlal v17.2D, v14.2S, v6.S[1]
    smlal v17.2D, v3.2S, v6.S[2]
    smlal2 v17.2D, v13.4S, v6.S[3]
    smlal2 v17.2D, v2.4S, v7.S[0]
    smlal v17.2D, v13.2S, v7.S[1]
    smlal v17.2D, v2.2S, v7.S[2]
    smlal2 v17.2D, v12.4S, v7.S[3]
    smlal2 v17.2D, v1.4S, v8.S[0]
    smlal v17.2D, v12.2S, v8.S[1]
    smlal v17.2D, v1.2S, v8.S[2]
    smlal v17.2D, v11.2S, v8.S[3]
    lsr x7, x8, #29
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #208]
    add x8, x8, x7, lsr         #29
    bfi x6, x7, #32, #29
    str x6, [sp, #952]
    lsr x7, x8, #29
    and x6, x8, #0x1fffffff
    smlal v17.2D, v4.2S, v6.S[0]
    smlal2 v17.2D, v14.4S, v6.S[1]
    smlal2 v17.2D, v3.4S, v6.S[2]
    smlal v17.2D, v14.2S, v6.S[3]
    smlal v17.2D, v3.2S, v7.S[0]
    smlal2 v17.2D, v13.4S, v7.S[1]
    smlal2 v17.2D, v2.4S, v7.S[2]
    smlal v17.2D, v13.2S, v7.S[3]
    smlal v17.2D, v2.2S, v8.S[0]
    smlal2 v17.2D, v12.4S, v8.S[1]
    smlal2 v17.2D, v1.4S, v8.S[2]
    smlal v17.2D, v12.2S, v8.S[3]
    smlal v17.2D, v1.2S, v9.S[0]
    smlal v17.2D, v11.2S, v9.S[1]
    umov x8, v17.d[0]
    add x7, x8, x7
    umov x8, v17.d[1]
    ldr q17, [sp, #224]
    bfi x6, x7, #32, #29
    add x8, x8, x7, lsr         #29
    str x6, [sp, #960]
    and x6, x8, #0x1fffffff
    smlal2 v17.2D, v4.4S, v6.S[0]
    lsr x7, x8, #29
    smlal v17.2D, v15.2S, v6.S[1]
    smlal v17.2D, v4.2S, v6.S[2]
    smlal2 v17.2D, v14.4S, v6.S[3]
    smlal2 v17.2D, v3.4S, v7.S[0]
    ldr q26, [sp, #240]
    smlal v17.2D, v14.2S, v7.S[1]
    smlal v17.2D, v3.2S, v7.S[2]
    smlal2 v17.2D, v13.4S, v7.S[3]
    smlal2 v17.2D, v2.4S, v8.S[0]
    smlal v17.2D, v13.2S, v8.S[1]
    smlal v17.2D, v2.2S, v8.S[2]
    smlal2 v17.2D, v12.4S, v8.S[3]
    smlal2 v17.2D, v1.4S, v9.S[0]
    smlal v17.2D, v12.2S, v9.S[1]
    smlal v17.2D, v1.2S, v9.S[2]
    smlal v17.2D, v11.2S, v9.S[3]
    smlal v26.2D, v5.2S, v6.S[0]
    smlal2 v26.2D, v15.4S, v6.S[1]
    smlal2 v26.2D, v4.4S, v6.S[2]
    smlal v26.2D, v15.2S, v6.S[3]
    umov x8, v17.d[0]
    umov x14, v17.d[1]
    smlal v26.2D, v4.2S, v7.S[0]
    ldr q17, [sp, #256]
    add x7, x8, x7
    smlal2 v26.2D, v14.4S, v7.S[1]
    add x8, x14, x7, lsr             #29
    bfi x6, x7, #32, #29
    smlal2 v26.2D, v3.4S, v7.S[2]
    str x6, [sp, #968]
    smlal v26.2D, v14.2S, v7.S[3]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    smlal v26.2D, v3.2S, v8.S[0]
    smlal2 v26.2D, v13.4S, v8.S[1]
    smlal2 v26.2D, v2.4S, v8.S[2]
    smlal v26.2D, v13.2S, v8.S[3]
    smlal v26.2D, v2.2S, v9.S[0]
    smlal2 v26.2D, v12.4S, v9.S[1]
    smlal2 v26.2D, v1.4S, v9.S[2]
    smlal v26.2D, v12.2S, v9.S[3]
    smlal v26.2D, v1.2S, v10.S[0]
    smlal v26.2D, v11.2S, v10.S[1]
    smlal2 v17.2D, v5.4S, v6.S[0]
    umov x8, v26.d[0]
    umov x23, v26.d[1]
    add x7, x8, x7
    add x8, x23, x7, lsr             #29
    bfi x6, x7, #32, #29
    str x6, [sp, #976]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    smlal v17.2D, v0.2S, v6.S[1]
    str x6, [sp, #984]
    smlal v17.2D, v5.2S, v6.S[2]
    movz x8, #256, lsl #16
    smlal2 v17.2D, v15.4S, v6.S[3]
    smlal2 v17.2D, v4.4S, v7.S[0]
    smlal v17.2D, v15.2S, v7.S[1]
    smlal v17.2D, v4.2S, v7.S[2]
    smlal2 v17.2D, v14.4S, v7.S[3]
    smlal2 v17.2D, v3.4S, v8.S[0]
    smlal v17.2D, v14.2S, v8.S[1]
    smlal v17.2D, v3.2S, v8.S[2]
    smlal2 v17.2D, v13.4S, v8.S[3]
    smlal2 v17.2D, v2.4S, v9.S[0]
    smlal v17.2D, v13.2S, v9.S[1]
    smlal v17.2D, v2.2S, v9.S[2]
    smlal2 v17.2D, v12.4S, v9.S[3]
    smlal2 v17.2D, v1.4S, v10.S[0]
    smlal v17.2D, v12.2S, v10.S[1]
    smlal v17.2D, v1.2S, v10.S[2]
    smlal v17.2D, v11.2S, v10.S[3]
    ldr d11, [sp, #912]
    umlal v17.2D, v11.2S, v16.2S
    ldr q11, [sp, #272]
    umov x6, v17.d[0]
    add x6, x6, x7
    umov x7, v17.d[1]
    add x7, x7, x8
    add x7, x7, x6, lsr         #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #29, #29
    lsr x7, x7, #29
    smlal2 v11.2D, v0.4S, v6.S[1]
    mov x6, x6
    smlal2 v11.2D, v5.4S, v6.S[2]
    smlal v11.2D, v0.2S, v6.S[3]
    smlal v11.2D, v5.2S, v7.S[0]
    smlal2 v11.2D, v15.4S, v7.S[1]
    smlal2 v11.2D, v4.4S, v7.S[2]
    smlal v11.2D, v15.2S, v7.S[3]
    smlal v11.2D, v4.2S, v8.S[0]
    smlal2 v11.2D, v14.4S, v8.S[1]
    smlal2 v11.2D, v3.4S, v8.S[2]
    smlal v11.2D, v14.2S, v8.S[3]
    smlal v11.2D, v3.2S, v9.S[0]
    smlal2 v11.2D, v13.4S, v9.S[1]
    smlal2 v11.2D, v2.4S, v9.S[2]
    smlal v11.2D, v13.2S, v9.S[3]
    smlal v11.2D, v2.2S, v10.S[0]
    smlal2 v11.2D, v12.4S, v10.S[1]
    smlal2 v11.2D, v1.4S, v10.S[2]
    ldr d1, [sp, #920]
    smlal v11.2D, v12.2S, v10.S[3]
    umlal v11.2D, v1.2S, v16.2S
    ldr q1, [sp, #288]
    smlal2 v1.2D, v0.4S, v6.S[3]
    ldr d6, [sp, #928]
    umov x8, v11.d[0]
    smlal2 v1.2D, v5.4S, v7.S[0]
    add x7, x8, x7
    umov x8, v11.d[1]
    smlal v1.2D, v0.2S, v7.S[1]
    smlal v1.2D, v5.2S, v7.S[2]
    add x8, x8, x7, lsr         #29
    and x7, x7, #0x1fffffff
    smlal2 v1.2D, v15.4S, v7.S[3]
    smlal2 v1.2D, v4.4S, v8.S[0]
    bfi x7, x8, #29, #29
    smlal v1.2D, v15.2S, v8.S[1]
    lsr x8, x8, #29
    orr x6, x6, x7, lsl         #58
    smlal v1.2D, v4.2S, v8.S[2]
    smlal2 v1.2D, v14.4S, v8.S[3]
    lsr x7, x7, #6
    smlal2 v1.2D, v3.4S, v9.S[0]
    smlal v1.2D, v14.2S, v9.S[1]
    smlal v1.2D, v3.2S, v9.S[2]
    smlal2 v1.2D, v13.4S, v9.S[3]
    smlal2 v1.2D, v2.4S, v10.S[0]
    smlal v1.2D, v13.2S, v10.S[1]
    smlal v1.2D, v2.2S, v10.S[2]
    smlal2 v1.2D, v12.4S, v10.S[3]
    umlal v1.2D, v6.2S, v16.2S
    umov x9, v1.d[0]
    add x8, x9, x8
    umov x9, v1.d[1]
    add x9, x9, x8, lsr         #29
    and x8, x8, #0x1fffffff
    bfi x8, x9, #29, #29
    lsr x9, x9, #29
    orr x7, x7, x8, lsl         #52
    lsr x8, x8, #12
    ldr q1, [sp, #304]
    smlal2 v1.2D, v0.4S, v7.S[1]
    smlal2 v1.2D, v5.4S, v7.S[2]
    smlal v1.2D, v0.2S, v7.S[3]
    smlal v1.2D, v5.2S, v8.S[0]
    smlal2 v1.2D, v15.4S, v8.S[1]
    smlal2 v1.2D, v4.4S, v8.S[2]
    ldr q11, [sp, #320]
    ldr d12, [sp, #944]
    smlal v1.2D, v15.2S, v8.S[3]
    ldr d27, [sp, #936]
    smlal v1.2D, v4.2S, v9.S[0]
    smlal2 v1.2D, v14.4S, v9.S[1]
    smlal2 v1.2D, v3.4S, v9.S[2]
    smlal v1.2D, v14.2S, v9.S[3]
    smlal v1.2D, v3.2S, v10.S[0]
    smlal2 v1.2D, v13.4S, v10.S[1]
    smlal2 v1.2D, v2.4S, v10.S[2]
    smlal v1.2D, v13.2S, v10.S[3]
    ldr d2, [sp, #952]
    umlal v1.2D, v27.2S, v16.2S
    smlal2 v11.2D, v0.4S, v7.S[3]
    smlal2 v11.2D, v5.4S, v8.S[0]
    smlal v11.2D, v0.2S, v8.S[1]
    umov x10, v1.d[0]
    smlal v11.2D, v5.2S, v8.S[2]
    umov x19, v1.d[1]
    ldr q1, [sp, #336]
    smlal2 v11.2D, v15.4S, v8.S[3]
    add x23, x10, x9
    smlal2 v11.2D, v4.4S, v9.S[0]
    and x9, x23, #0x1fffffff
    add x23, x19, x23, lsr             #29
    smlal v11.2D, v15.2S, v9.S[1]
    smlal v11.2D, v4.2S, v9.S[2]
    lsr x10, x23, #29
    smlal2 v11.2D, v14.4S, v9.S[3]
    bfi x9, x23, #29, #29
    lsr x19, x9, #18
    smlal2 v11.2D, v3.4S, v10.S[0]
    smlal v11.2D, v14.2S, v10.S[1]
    orr x8, x8, x9, lsl             #46
    smlal v11.2D, v3.2S, v10.S[2]
    smlal2 v11.2D, v13.4S, v10.S[3]
    umlal v11.2D, v12.2S, v16.2S
    smlal2 v1.2D, v0.4S, v8.S[1]
    smlal2 v1.2D, v5.4S, v8.S[2]
    smlal v1.2D, v0.2S, v8.S[3]
    umov x23, v11.d[0]
    umov x11, v11.d[1]
    add x23, x23, x10
    and x10, x23, #0x1fffffff
    add x23, x11, x23, lsr             #29
    lsr x11, x23, #29
    bfi x10, x23, #29, #29
    orr x9, x19, x10, lsl             #40
    lsr x10, x10, #24
    smlal v1.2D, v5.2S, v9.S[0]
    smlal2 v1.2D, v15.4S, v9.S[1]
    smlal2 v1.2D, v4.4S, v9.S[2]
    smlal v1.2D, v15.2S, v9.S[3]
    smlal v1.2D, v4.2S, v10.S[0]
    smlal2 v1.2D, v14.4S, v10.S[1]
    smlal2 v1.2D, v3.4S, v10.S[2]
    smlal v1.2D, v14.2S, v10.S[3]
    umlal v1.2D, v2.2S, v16.2S
    ldr d2, [sp, #960]
    umov x12, v1.d[0]
    add x11, x12, x11
    umov x12, v1.d[1]
    ldr q1, [sp, #352]
    add x12, x12, x11, lsr         #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    smlal2 v1.2D, v0.4S, v8.S[3]
    lsr x12, x12, #29
    orr x10, x10, x11, lsl         #34
    lsr x11, x11, #30
    smlal2 v1.2D, v5.4S, v9.S[0]
    smlal v1.2D, v0.2S, v9.S[1]
    smlal v1.2D, v5.2S, v9.S[2]
    smlal2 v1.2D, v15.4S, v9.S[3]
    smlal2 v1.2D, v4.4S, v10.S[0]
    smlal v1.2D, v15.2S, v10.S[1]
    smlal v1.2D, v4.2S, v10.S[2]
    smlal2 v1.2D, v14.4S, v10.S[3]
    umlal v1.2D, v2.2S, v16.2S
    ldr d2, [sp, #968]
    umov x13, v1.d[0]
    add x12, x13, x12
    umov x13, v1.d[1]
    ldr q1, [sp, #368]
    add x13, x13, x12, lsr         #29
    and x12, x12, #0x1fffffff
    bfi x12, x13, #29, #29
    smlal2 v1.2D, v0.4S, v9.S[1]
    orr x11, x11, x12, lsl         #28
    smlal2 v1.2D, v5.4S, v9.S[2]
    lsr x12, x12, #36
    smlal v1.2D, v0.2S, v9.S[3]
    smlal v1.2D, v5.2S, v10.S[0]
    smlal2 v1.2D, v15.4S, v10.S[1]
    smlal2 v1.2D, v4.4S, v10.S[2]
    smlal v1.2D, v15.2S, v10.S[3]
    umlal v1.2D, v2.2S, v16.2S
    umov x14, v1.d[0]
    lsr x13, x13, #29
    add x13, x14, x13
    umov x14, v1.d[1]
    add x14, x14, x13, lsr         #29
    and x13, x13, #0x1fffffff
    bfi x13, x14, #29, #29
    lsr x14, x14, #29
    eor x16, x6, #0x20000000000000
    extr x6, x7, x6, #54
    ldr d2, [sp, #976]
    ldr q1, [sp, #384]
    extr x7, x8, x7, #54
    sbfx x16, x16, #0, #54
    extr x8, x9, x8, #54
    extr x9, x10, x9, #54
    orr x12, x12, x13, lsl         #22
    extr x10, x11, x10, #54
    lsr x13, x13, #42
    smlal2 v1.2D, v0.4S, v9.S[3]
    mul x17, x16, x5
    smlal2 v1.2D, v5.4S, v10.S[0]
    extr x11, x12, x11, #54
    smlal v1.2D, v0.2S, v10.S[1]
    movz x4, #60608, lsl #48
    smlal v1.2D, v5.2S, v10.S[2]
    smlal2 v1.2D, v15.4S, v10.S[3]
    smulh x5, x16, x5
    umlal v1.2D, v2.2S, v16.2S
    ldr d2, [sp, #984]
    extr x5, x5, x17, #44
    umov x15, v1.d[0]
    add x14, x15, x14
    umov x15, v1.d[1]
    ldr q1, [sp, #400]
    add x15, x15, x14, lsr         #29
    and x14, x14, #0x1fffffff
    bfi x14, x15, #29, #29
    smlal2 v1.2D, v0.4S, v10.S[1]
    lsr x15, x15, #29
    orr x13, x13, x14, lsl         #16
    extr x12, x13, x12, #54
    smlal2 v1.2D, v5.4S, v10.S[2]
    smlal v1.2D, v0.2S, v10.S[3]
    lsr x14, x14, #48
    umlal v1.2D, v2.2S, v16.2S
    umov x16, v1.d[0]
    add x15, x16, x15
    umov x16, v1.d[1]
    ldr q1, [sp, #416]
    add x16, x16, x15, lsr         #29
    and x15, x15, #0x1fffffff
    smlal2 v1.2D, v0.4S, v10.S[3]
    lsr x19, x16, #29
    bfi x15, x16, #29, #29
    orr x14, x14, x15, lsl             #10
    extr x13, x14, x13, #54
    lsr x15, x15, #54
    umov x23, v1.d[0]
    adds x13, x13, x17, lsl             #20
    add x16, x23, x19
    orr x15, x15, x16, lsl             #4
    extr x14, x15, x14, #54
    adc x5, x14, x5
    and x4, x4, x5, asr             #63
    lsr x3, x5, #63
    subs x6, x6, x3
    str x6, [x0, #72]
    sbcs x6, x7, xzr
    str x6, [x0, #80]
    sbcs x6, x8, xzr
    str x6, [x0, #88]
    sbcs x6, x9, xzr
    str x6, [x0, #96]
    sbcs x6, x10, xzr
    str x6, [x0, #104]
    sbcs x6, x11, xzr
    str x6, [x0, #112]
    sbcs x6, x12, xzr
    str x6, [x0, #120]
    sbcs x6, x13, xzr
    str x6, [x0, #128]
    sbc x5, x5, x4
    str x5, [x0, #136]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #992
    ret
#if defined(__ELF__)
.size CDECL(fp2_mul), .-CDECL(fp2_mul)
#endif

// gf/77t2p566m1/fp2/montsqr/ucano_ucano/single/opt/__5.opt.91e2cdddcba86aec.s
// SHA-256 91e2cdddcba86aec5b16a07a19d60fe2fa0157d1bfd5c6e4593f07de7224f116
// Stack frame: 672 bytes.
.p2align 4
.global CDECL(fp2_sqr)
#if defined(__ELF__)
.type CDECL(fp2_sqr), %function
#endif
CDECL(fp2_sqr):
    sub sp, sp, #672
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Unpack both coefficients once for the three square convolutions.
    mvni v0.4S, #224, lsl #24
    ldr q1, [x1, #0]
    ldr q2, [x1, #16]
    ext v3.16B, v1.16B, v2.16B, #7
    ushr v3.2D, v3.2D, #2
    zip1 v3.2D, v1.2D, v3.2D
    ext v1.16B, v1.16B, v2.16B, #14
    ushr v4.2D, v3.2D, #29
    ushr v1.2D, v1.2D, #4
    trn1 v3.4S, v3.4S, v4.4S
    ldr q4, [x1, #32]
    and v3.16B, v3.16B, v0.16B
    ext v5.16B, v2.16B, v4.16B, #5
    ext v2.16B, v2.16B, v4.16B, #13
    ushr v5.2D, v5.2D, #6
    zip1 v1.2D, v1.2D, v5.2D
    ushr v5.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v5.4S
    ldr q5, [x1, #48]
    and v1.16B, v1.16B, v0.16B
    ext v6.16B, v4.16B, v5.16B, #4
    ushr v6.2D, v6.2D, #2
    zip1 v2.2D, v2.2D, v6.2D
    ushr v6.2D, v2.2D, #29
    ext v4.16B, v4.16B, v5.16B, #11
    trn1 v2.4S, v2.4S, v6.4S
    ldr d6, [x1, #64]
    ushr v4.2D, v4.2D, #4
    and v2.16B, v2.16B, v0.16B
    ext v7.16B, v5.16B, v6.16B, #2
    ext v5.16B, v5.16B, v6.16B, #10
    ushr v7.2D, v7.2D, #6
    zip1 v4.2D, v4.2D, v7.2D
    ushr v7.2D, v4.2D, #29
    trn1 v4.4S, v4.4S, v7.4S
    and v4.16B, v4.16B, v0.16B
    movi v7.16B, #0
    str q3, [sp, #432]
    ext v6.16B, v6.16B, v7.16B, #1
    str q1, [sp, #448]
    str q2, [sp, #464]
    str q4, [sp, #480]
    ushr v6.2D, v6.2D, #2
    zip1 v5.2D, v5.2D, v6.2D
    ushr v6.2D, v5.2D, #29
    trn1 v5.4S, v5.4S, v6.4S
    and v0.16B, v5.16B, v0.16B
    ldr q1, [x1, #72]
    ldr q2, [x1, #88]
    str q0, [sp, #496]
    mvni v0.4S, #224, lsl #24
    ext v3.16B, v1.16B, v2.16B, #7
    ushr v3.2D, v3.2D, #2
    zip1 v3.2D, v1.2D, v3.2D
    ext v1.16B, v1.16B, v2.16B, #14
    ushr v4.2D, v3.2D, #29
    trn1 v3.4S, v3.4S, v4.4S
    ldr q4, [x1, #104]
    and v3.16B, v3.16B, v0.16B
    ext v5.16B, v2.16B, v4.16B, #5
    ushr v1.2D, v1.2D, #4
    ext v2.16B, v2.16B, v4.16B, #13
    ushr v5.2D, v5.2D, #6
    zip1 v1.2D, v1.2D, v5.2D
    ushr v5.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v5.4S
    ldr q5, [x1, #120]
    and v1.16B, v1.16B, v0.16B
    ext v6.16B, v4.16B, v5.16B, #4
    ushr v6.2D, v6.2D, #2
    ext v4.16B, v4.16B, v5.16B, #11
    zip1 v2.2D, v2.2D, v6.2D
    ushr v4.2D, v4.2D, #4
    ushr v6.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v6.4S
    ldr d6, [x1, #136]
    and v2.16B, v2.16B, v0.16B
    ext v7.16B, v5.16B, v6.16B, #2
    ushr v7.2D, v7.2D, #6
    zip1 v4.2D, v4.2D, v7.2D
    ushr v7.2D, v4.2D, #29
    trn1 v4.4S, v4.4S, v7.4S
    str q1, [sp, #528]
    str q3, [sp, #512]
    movi v7.16B, #0
    ext v5.16B, v5.16B, v6.16B, #10
    ext v6.16B, v6.16B, v7.16B, #1
    and v4.16B, v4.16B, v0.16B
    ushr v6.2D, v6.2D, #2
    zip1 v5.2D, v5.2D, v6.2D
    ushr v6.2D, v5.2D, #29
    trn1 v5.4S, v5.4S, v6.4S
    and v0.16B, v5.16B, v0.16B
    str q2, [sp, #544]
    str q4, [sp, #560]
    str q0, [sp, #576]

// Save the real input square as uncarried coefficient pairs.
    ldr q0, [sp, #432]
    mov x5, #0x100000000
    ldr q2, [sp, #464]
    movi v10.16B, #0
    ldr q1, [sp, #448]
    dup v15.2D, x5
    ldr q3, [sp, #480]
    ldr q4, [sp, #496]
    shl v5.4S, v0.4S, #1
    ext v12.16B, v1.16B, v2.16B, #4
    ext v19.16B, v0.16B, v1.16B, #4
    umull2 v25.2D, v2.4S, v5.S[0]
    shl v8.4S, v3.4S, #1
    ext v10.16B, v4.16B, v10.16B, #4
    shl v9.4S, v4.4S, #1
    umull2 v22.2D, v0.4S, v5.S[0]
    ushl v27.4S, v0.4S, v15.4S
    umull v23.2D, v1.2S, v5.S[0]
    ushl v18.4S, v19.4S, v15.4S
    shl v6.4S, v1.4S, #1
    umull v16.2D, v27.2S, v0.S[0]
    shl v7.4S, v2.4S, #1
    umlal2 v23.2D, v19.4S, v5.S[1]
    str q16, [sp, #112]
    ushl v11.4S, v1.4S, v15.4S
    umlal2 v23.2D, v27.4S, v0.S[2]
    ushl v17.4S, v12.4S, v15.4S
    umull2 v26.2D, v1.4S, v5.S[0]
    ext v14.16B, v3.16B, v4.16B, #4
    umlal v22.2D, v18.2S, v0.S[1]
    ext v13.16B, v2.16B, v3.16B, #4
    umull v16.2D, v2.2S, v5.S[0]
    str q23, [sp, #144]
    umlal v26.2D, v12.2S, v5.S[1]
    str q22, [sp, #128]
    umlal v26.2D, v1.2S, v5.S[2]
    umlal2 v26.2D, v18.4S, v0.S[3]
    umlal2 v16.2D, v12.4S, v5.S[1]
    umlal2 v16.2D, v1.4S, v5.S[2]
    umlal v16.2D, v12.2S, v5.S[3]
    str q26, [sp, #160]
    umlal v25.2D, v13.2S, v5.S[1]
    umull2 v0.2D, v3.4S, v5.S[0]
    umlal v16.2D, v11.2S, v1.S[0]
    str q16, [sp, #176]
    umlal v25.2D, v2.2S, v5.S[2]
    umlal2 v25.2D, v12.4S, v5.S[3]
    umlal2 v25.2D, v1.4S, v6.S[0]
    umlal v25.2D, v17.2S, v1.S[1]
    umull v16.2D, v4.2S, v5.S[0]
    umull v26.2D, v3.2S, v5.S[0]
    umlal v0.2D, v14.2S, v5.S[1]
    umlal v0.2D, v3.2S, v5.S[2]
    str q25, [sp, #192]
    umlal2 v26.2D, v13.4S, v5.S[1]
    umlal2 v0.2D, v13.4S, v5.S[3]
    umlal2 v0.2D, v2.4S, v6.S[0]
    umlal v0.2D, v13.2S, v6.S[1]
    umlal v0.2D, v2.2S, v6.S[2]
    umlal2 v0.2D, v17.4S, v1.S[3]
    umlal2 v26.2D, v2.4S, v5.S[2]
    umlal v26.2D, v13.2S, v5.S[3]
    umlal v26.2D, v2.2S, v6.S[0]
    str q0, [sp, #224]
    umull2 v0.2D, v4.4S, v5.S[0]
    umlal2 v26.2D, v12.4S, v6.S[1]
    umlal2 v26.2D, v11.4S, v1.S[2]
    ushl v1.4S, v2.4S, v15.4S
    umlal v0.2D, v10.2S, v5.S[1]
    ushl v11.4S, v13.4S, v15.4S
    umlal2 v16.2D, v14.4S, v5.S[1]
    umlal v0.2D, v4.2S, v5.S[2]
    str q26, [sp, #208]
    umlal2 v16.2D, v3.4S, v5.S[2]
    umlal v16.2D, v14.2S, v5.S[3]
    umlal v16.2D, v3.2S, v6.S[0]
    umlal2 v16.2D, v13.4S, v6.S[1]
    umlal2 v16.2D, v2.4S, v6.S[2]
    umlal v16.2D, v13.2S, v6.S[3]
    umlal v16.2D, v1.2S, v2.S[0]
    umull2 v26.2D, v10.4S, v5.S[1]
    umlal2 v0.2D, v14.4S, v5.S[3]
    umlal2 v0.2D, v3.4S, v6.S[0]
    str q16, [sp, #240]
    umull2 v16.2D, v10.4S, v5.S[3]
    umlal v0.2D, v14.2S, v6.S[1]
    umlal v0.2D, v3.2S, v6.S[2]
    umlal2 v0.2D, v13.4S, v6.S[3]
    umlal2 v0.2D, v2.4S, v7.S[0]
    umlal v0.2D, v11.2S, v2.S[1]
    umlal2 v26.2D, v4.4S, v5.S[2]
    umlal2 v16.2D, v4.4S, v6.S[0]
    umlal v26.2D, v10.2S, v5.S[3]
    str q0, [sp, #256]
    umlal v26.2D, v4.2S, v6.S[0]
    umull2 v0.2D, v10.4S, v6.S[1]
    umlal2 v26.2D, v14.4S, v6.S[1]
    umlal2 v26.2D, v3.4S, v6.S[2]
    umlal v26.2D, v14.2S, v6.S[3]
    umlal v26.2D, v3.2S, v7.S[0]
    umlal2 v26.2D, v13.4S, v7.S[1]
    umlal2 v26.2D, v1.4S, v2.S[2]
    ushl v1.4S, v3.4S, v15.4S
    umlal2 v0.2D, v4.4S, v6.S[2]
    umlal v0.2D, v10.2S, v6.S[3]
    umlal v0.2D, v4.2S, v7.S[0]
    str q26, [sp, #272]
    umlal v16.2D, v10.2S, v6.S[1]
    umlal v16.2D, v4.2S, v6.S[2]
    umlal2 v16.2D, v14.4S, v6.S[3]
    umlal2 v16.2D, v3.4S, v7.S[0]
    umlal v16.2D, v14.2S, v7.S[1]
    umlal v16.2D, v3.2S, v7.S[2]
    umlal2 v16.2D, v11.4S, v2.S[3]
    ushl v2.4S, v14.4S, v15.4S
    umull2 v11.2D, v10.4S, v8.S[1]
    umull2 v23.2D, v10.4S, v7.S[3]
    umull2 v5.2D, v10.4S, v7.S[1]
    str q16, [sp, #288]
    umlal2 v0.2D, v14.4S, v7.S[1]
    umlal2 v0.2D, v3.4S, v7.S[2]
    umull2 v16.2D, v10.4S, v6.S[3]
    ushl v26.4S, v10.4S, v15.4S
    umlal v0.2D, v14.2S, v7.S[3]
    ushl v18.4S, v4.4S, v15.4S
    umlal v0.2D, v1.2S, v3.S[0]
    umlal2 v11.2D, v4.4S, v8.S[2]
    umlal v11.2D, v10.2S, v8.S[3]
    umlal2 v5.2D, v4.4S, v7.S[2]
    str q0, [sp, #304]
    umlal v5.2D, v10.2S, v7.S[3]
    umlal v5.2D, v4.2S, v8.S[0]
    umlal2 v5.2D, v14.4S, v8.S[1]
    umlal2 v5.2D, v1.4S, v3.S[2]
    umlal2 v16.2D, v4.4S, v7.S[0]
    umull2 v25.2D, v26.4S, v4.S[3]
    umull2 v15.2D, v10.4S, v9.S[1]
    str q5, [sp, #336]
    umlal v11.2D, v18.2S, v4.S[0]
    umlal2 v23.2D, v4.4S, v8.S[0]
    umlal v23.2D, v10.2S, v8.S[1]
    str q25, [sp, #416]
    umlal v23.2D, v4.2S, v8.S[2]
    umlal2 v23.2D, v2.4S, v3.S[3]
    umlal2 v15.2D, v18.4S, v4.S[2]
    str q11, [sp, #368]
    str q23, [sp, #352]
    umlal v16.2D, v10.2S, v7.S[1]
    umull2 v5.2D, v10.4S, v8.S[3]
    umlal v16.2D, v4.2S, v7.S[2]
    str q15, [sp, #400]
    umlal2 v16.2D, v14.4S, v7.S[3]
    umlal2 v16.2D, v3.4S, v8.S[0]
    umlal v16.2D, v2.2S, v3.S[1]
    umlal2 v5.2D, v4.4S, v9.S[0]
    umlal v5.2D, v26.2S, v4.S[1]
    str q16, [sp, #320]
    str q5, [sp, #384]

// Carry the signed difference of the two input squares.
    ldr q0, [sp, #512]
    ldr q23, [sp, #144]
    movz x23, #53248, lsl #32
    mov x5, #0x100000000
    dup v15.2D, x5
    ldr q21, [sp, #128]
    movk x23, #4, lsl #48
    ldr q1, [sp, #528]
    ldr q29, [sp, #160]
    ldr q24, [sp, #112]
    movz x5, #32768
    movi v10.16B, #0
    movk x5, #38, lsl #16
    ldr q2, [sp, #544]
    ldr q20, [sp, #192]
    shl v5.4S, v0.4S, #1
    dup v16.2S, w5
    ldr q31, [sp, #176]
    ldr q3, [sp, #560]
    ushl v17.4S, v0.4S, v15.4S
    ext v27.16B, v0.16B, v1.16B, #4
    mov x9, #0
    ldr q4, [sp, #576]
    shl v6.4S, v1.4S, #1
    umull2 v28.2D, v0.4S, v5.S[0]
    umull v19.2D, v17.2S, v0.S[0]
    ushl v25.4S, v27.4S, v15.4S
    umull v22.2D, v1.2S, v5.S[0]
    ext v13.16B, v2.16B, v3.16B, #4
    umlal v28.2D, v25.2S, v0.S[1]
    shl v8.4S, v3.4S, #1
    shl v9.4S, v4.4S, #1
    umull2 v11.2D, v1.4S, v5.S[0]
    umlal2 v22.2D, v27.4S, v5.S[1]
    ext v12.16B, v1.16B, v2.16B, #4
    shl v7.4S, v2.4S, #1
    sub v30.2D, v24.2D, v19.2D
    ext v14.16B, v3.16B, v4.16B, #4
    umull v27.2D, v2.2S, v5.S[0]
    umov x6, v30.d[0]
    umlal v11.2D, v12.2S, v5.S[1]
    umov x7, v30.d[1]
    umlal v11.2D, v1.2S, v5.S[2]
    bfi x9, x6, #32, #29
    umlal2 v22.2D, v17.4S, v0.S[2]
    sub v26.2D, v21.2D, v28.2D
    umlal2 v11.2D, v25.4S, v0.S[3]
    ldr q25, [sp, #224]
    add x23, x7, x6, asr                 #29
    ushl v17.4S, v1.4S, v15.4S
    str x9, [sp, #592]
    umov x5, v26.d[0]
    umlal2 v27.2D, v12.4S, v5.S[1]
    and x13, x23, #0x1fffffff
    asr x6, x23, #29
    umov x22, v26.d[1]
    umlal2 v27.2D, v1.4S, v5.S[2]
    add x10, x5, x6
    sub v0.2D, v23.2D, v22.2D
    umlal v27.2D, v12.2S, v5.S[3]
    add x5, x22, x10, asr           #29
    bfi x13, x10, #32, #29
    add v26.2D, v29.2D, v11.2D
    umlal v27.2D, v17.2S, v1.S[0]
    str x13, [sp, #600]
    umov x13, v0.d[0]
    umull2 v18.2D, v2.4S, v5.S[0]
    str q26, [sp, #160]
    umov x15, v0.d[1]
    add v26.2D, v24.2D, v19.2D
    asr x6, x5, #29
    and x22, x5, #0x1fffffff
    add x6, x13, x6
    sub v0.2D, v29.2D, v11.2D
    umlal v18.2D, v13.2S, v5.S[1]
    add x5, x15, x6, asr                 #29
    bfi x22, x6, #32, #29
    umlal v18.2D, v2.2S, v5.S[2]
    ushl v19.4S, v12.4S, v15.4S
    str x22, [sp, #608]
    str q26, [sp, #112]
    umov x7, v0.d[0]
    umlal2 v18.2D, v12.4S, v5.S[3]
    umov x22, v0.d[1]
    and x15, x5, #0x1fffffff
    umlal2 v18.2D, v1.4S, v6.S[0]
    asr x6, x5, #29
    add x6, x7, x6
    umlal v18.2D, v19.2S, v1.S[1]
    ldr q11, [sp, #256]
    sub v24.2D, v31.2D, v27.2D
    add x7, x22, x6, asr           #29
    add v26.2D, v21.2D, v28.2D
    add v21.2D, v31.2D, v27.2D
    bfi x15, x6, #32, #29
    str x15, [sp, #616]
    ldr q28, [sp, #240]
    umull2 v27.2D, v3.4S, v5.S[0]
    umov x13, v24.d[0]
    umov x5, v24.d[1]
    umull v24.2D, v4.2S, v5.S[0]
    and x23, x7, #0x1fffffff
    asr x6, x7, #29
    add x6, x13, x6
    add v22.2D, v23.2D, v22.2D
    str q26, [sp, #128]
    bfi x23, x6, #32, #29
    add x22, x5, x6, asr                 #29
    sub v29.2D, v20.2D, v18.2D
    umull v0.2D, v3.2S, v5.S[0]
    ext v10.16B, v4.16B, v10.16B, #4
    ldr q26, [sp, #208]
    str q21, [sp, #176]
    umlal v27.2D, v14.2S, v5.S[1]
    and x5, x22, #0x1fffffff
    asr x6, x22, #29
    umlal v27.2D, v3.2S, v5.S[2]
    umov x13, v29.d[0]
    str q22, [sp, #144]
    umov x7, v29.d[1]
    str x23, [sp, #624]
    umlal2 v0.2D, v13.4S, v5.S[1]
    add x6, x13, x6
    add v23.2D, v20.2D, v18.2D
    umlal2 v0.2D, v2.4S, v5.S[2]
    bfi x5, x6, #32, #29
    umlal v0.2D, v13.2S, v5.S[3]
    add x7, x7, x6, asr             #29
    umlal v0.2D, v2.2S, v6.S[0]
    str q23, [sp, #192]
    str x5, [sp, #632]
    umlal2 v0.2D, v12.4S, v6.S[1]
    ushl v12.4S, v2.4S, v15.4S
    and x5, x7, #0x1fffffff
    asr x6, x7, #29
    umlal2 v0.2D, v17.4S, v1.S[2]
    umlal2 v27.2D, v13.4S, v5.S[3]
    umlal2 v27.2D, v2.4S, v6.S[0]
    umlal v27.2D, v13.2S, v6.S[1]
    umlal v27.2D, v2.2S, v6.S[2]
    sub v31.2D, v26.2D, v0.2D
    umlal2 v27.2D, v19.4S, v1.S[3]
    movz x7, #256, lsl #16
    umov x14, v31.d[0]
    umov x8, v31.d[1]
    umlal2 v24.2D, v14.4S, v5.S[1]
    add x6, x14, x6
    umlal2 v24.2D, v3.4S, v5.S[2]
    ushl v1.4S, v13.4S, v15.4S
    add v19.2D, v26.2D, v0.2D
    ldr d26, [sp, #600]
    add x14, x8, x6, asr           #29
    umlal v24.2D, v14.2S, v5.S[3]
    sub v18.2D, v25.2D, v27.2D
    bfi x5, x6, #32, #29
    umlal v24.2D, v3.2S, v6.S[0]
    asr x6, x14, #29
    and x22, x14, #0x1fffffff
    str x5, [sp, #640]
    umlal2 v24.2D, v13.4S, v6.S[1]
    umov x19, v18.d[0]
    str q19, [sp, #208]
    umlal2 v24.2D, v2.4S, v6.S[2]
    umov x13, v18.d[1]
    umlal v24.2D, v13.2S, v6.S[3]
    add x6, x19, x6
    add v21.2D, v25.2D, v27.2D
    ldr q25, [sp, #288]
    umlal v24.2D, v12.2S, v2.S[0]
    add x15, x13, x6, asr             #29
    ldr q27, [sp, #272]
    umull2 v0.2D, v4.4S, v5.S[0]
    bfi x22, x6, #32, #29
    str x22, [sp, #648]
    str q21, [sp, #224]
    umull2 v22.2D, v10.4S, v5.S[1]
    asr x6, x15, #29
    umull2 v19.2D, v10.4S, v5.S[3]
    sub v30.2D, v28.2D, v24.2D
    ldr d18, [sp, #608]
    umlal v0.2D, v10.2S, v5.S[1]
    add v31.2D, v28.2D, v24.2D
    ldr q28, [sp, #320]
    umlal v0.2D, v4.2S, v5.S[2]
    umov x23, v30.d[0]
    str q31, [sp, #240]
    umov x11, v30.d[1]
    ldr d30, [sp, #592]
    umlal2 v0.2D, v14.4S, v5.S[3]
    umlal2 v0.2D, v3.4S, v6.S[0]
    add x6, x23, x6
    and x5, x15, #0x1fffffff
    add x20, x11, x6, asr                 #29
    umlal v0.2D, v14.2S, v6.S[1]
    bfi x5, x6, #32, #29
    umlal v0.2D, v3.2S, v6.S[2]
    str x5, [sp, #656]
    and x5, x20, #0x1fffffff
    asr x6, x20, #29
    umlal2 v0.2D, v13.4S, v6.S[3]
    str x5, [sp, #664]
    umlal2 v0.2D, v2.4S, v7.S[0]
    umlal v0.2D, v1.2S, v2.S[1]
    umlal2 v22.2D, v4.4S, v5.S[2]
    umlal v22.2D, v10.2S, v5.S[3]
    ushl v5.4S, v14.4S, v15.4S
    umlal v22.2D, v4.2S, v6.S[0]
    umlal2 v22.2D, v14.4S, v6.S[1]
    add v17.2D, v11.2D, v0.2D
    sub v24.2D, v11.2D, v0.2D
    umlal2 v22.2D, v3.4S, v6.S[2]
    str q17, [sp, #256]
    umlal v24.2D, v30.2S, v16.2S
    ushl v31.4S, v3.4S, v15.4S
    umlal v22.2D, v14.2S, v6.S[3]
    umlal v22.2D, v3.2S, v7.S[0]
    umlal2 v22.2D, v13.4S, v7.S[1]
    umov x5, v24.d[0]
    umlal2 v22.2D, v12.4S, v2.S[2]
    umov x23, v24.d[1]
    ldr q24, [sp, #304]
    umlal2 v19.2D, v4.4S, v6.S[0]
    umlal v19.2D, v10.2S, v6.S[1]
    add x13, x5, x6
    add x23, x23, x7
    and x5, x13, #0x1fffffff
    umlal v19.2D, v4.2S, v6.S[2]
    add x6, x23, x13, asr           #29
    umlal2 v19.2D, v14.4S, v6.S[3]
    add v13.2D, v27.2D, v22.2D
    sub v21.2D, v27.2D, v22.2D
    ldr d22, [sp, #624]
    umlal2 v19.2D, v3.4S, v7.S[0]
    bfi x5, x6, #29, #29
    asr x6, x6, #29
    str q13, [sp, #272]
    umlal v19.2D, v14.2S, v7.S[1]
    mov x5, x5
    umlal v19.2D, v3.2S, v7.S[2]
    umlal2 v19.2D, v1.4S, v2.S[3]
    umull2 v27.2D, v10.4S, v6.S[3]
    umull2 v0.2D, v10.4S, v6.S[1]
    umlal v21.2D, v26.2S, v16.2S
    ldr d26, [sp, #632]
    sub v1.2D, v25.2D, v19.2D
    add v2.2D, v25.2D, v19.2D
    umlal2 v0.2D, v4.4S, v6.S[2]
    str q2, [sp, #288]
    ldr q25, [sp, #336]
    umov x17, v21.d[0]
    umlal2 v27.2D, v4.4S, v7.S[0]
    umov x22, v21.d[1]
    umlal v27.2D, v10.2S, v7.S[1]
    umlal v27.2D, v4.2S, v7.S[2]
    ushl v2.4S, v4.4S, v15.4S
    add x6, x17, x6
    umlal v0.2D, v10.2S, v6.S[3]
    ldr q6, [sp, #384]
    add x7, x22, x6, asr                 #29
    and x11, x6, #0x1fffffff
    umlal v0.2D, v4.2S, v7.S[0]
    asr x19, x7, #29
    bfi x11, x7, #29, #29
    umlal2 v0.2D, v14.4S, v7.S[1]
    orr x5, x5, x11, lsl             #58
    lsr x22, x11, #6
    umlal2 v0.2D, v3.4S, v7.S[2]
    umlal v0.2D, v14.2S, v7.S[3]
    umlal v0.2D, v31.2S, v3.S[0]
    umlal v1.2D, v18.2S, v16.2S
    ldr d18, [sp, #616]
    umlal2 v27.2D, v14.4S, v7.S[3]
    umlal2 v27.2D, v3.4S, v8.S[0]
    umlal v27.2D, v5.2S, v3.S[1]
    sub v19.2D, v24.2D, v0.2D
    umov x12, v1.d[0]
    umull2 v13.2D, v10.4S, v7.S[1]
    umlal v19.2D, v18.2S, v16.2S
    umov x8, v1.d[1]
    ldr q1, [sp, #352]
    add v24.2D, v24.2D, v0.2D
    add x19, x12, x19
    add x15, x8, x19, asr               #29
    and x23, x19, #0x1fffffff
    umov x9, v19.d[1]
    umlal2 v13.2D, v4.4S, v7.S[2]
    umlal v13.2D, v10.2S, v7.S[3]
    umov x13, v19.d[0]
    str q24, [sp, #304]
    ldr d24, [sp, #648]
    umull2 v12.2D, v10.4S, v7.S[3]
    ldr q7, [sp, #400]
    bfi x23, x15, #29, #29
    asr x8, x15, #29
    orr x6, x22, x23, lsl               #52
    lsr x7, x23, #12
    add x8, x13, x8
    umlal v13.2D, v4.2S, v8.S[0]
    add x13, x9, x8, asr             #29
    and x15, x8, #0x1fffffff
    umlal2 v13.2D, v14.4S, v8.S[1]
    sub v23.2D, v28.2D, v27.2D
    add v11.2D, v28.2D, v27.2D
    umlal2 v13.2D, v31.4S, v3.S[2]
    umlal v23.2D, v22.2S, v16.2S
    ldr d22, [sp, #656]
    asr x9, x13, #29
    bfi x15, x13, #29, #29
    lsr x8, x15, #18
    orr x7, x7, x15, lsl           #46
    str q11, [sp, #320]
    umlal2 v12.2D, v4.4S, v8.S[0]
    umlal v12.2D, v10.2S, v8.S[1]
    sub v19.2D, v25.2D, v13.2D
    umlal v12.2D, v4.2S, v8.S[2]
    umov x22, v23.d[0]
    umlal2 v12.2D, v5.4S, v3.S[3]
    ldr q3, [sp, #368]
    add v11.2D, v25.2D, v13.2D
    eor x17, x5, #0x20000000000000
    extr x20, x6, x5, #54
    umull2 v20.2D, v10.4S, v8.S[3]
    add v31.2D, v1.2D, v12.2D
    ldr q25, [sp, #416]
    ldr d5, [sp, #640]
    umlal v19.2D, v26.2S, v16.2S
    str q11, [sp, #336]
    ushl v15.4S, v10.4S, v15.4S
    umull2 v18.2D, v10.4S, v8.S[1]
    add x9, x22, x9
    str q31, [sp, #352]
    and x13, x9, #0x1fffffff
    umov x10, v23.d[1]
    umlal2 v20.2D, v4.4S, v9.S[0]
    sub v0.2D, v1.2D, v12.2D
    umlal v20.2D, v15.2S, v4.S[1]
    umov x11, v19.d[1]
    add x22, x10, x9, asr               #29
    umlal2 v18.2D, v4.4S, v8.S[2]
    umlal v0.2D, v5.2S, v16.2S
    umov x23, v19.d[0]
    umlal v18.2D, v10.2S, v8.S[3]
    asr x10, x22, #29
    sub v19.2D, v6.2D, v20.2D
    bfi x13, x22, #29, #29
    umlal v18.2D, v2.2S, v4.S[0]
    add x23, x23, x10
    add v8.2D, v6.2D, v20.2D
    umull2 v26.2D, v10.4S, v9.S[1]
    and x14, x23, #0x1fffffff
    add x16, x11, x23, asr             #29
    umov x23, v0.d[0]
    umlal v19.2D, v22.2S, v16.2S
    umlal2 v26.2D, v2.4S, v4.S[2]
    bfi x14, x16, #29, #29
    lsr x9, x13, #24
    sub v1.2D, v3.2D, v18.2D
    umov x12, v0.d[1]
    orr x8, x8, x13, lsl               #40
    asr x11, x16, #29
    orr x9, x9, x14, lsl               #34
    extr x19, x9, x8, #54
    umlal v1.2D, v24.2S, v16.2S
    add x23, x23, x11
    ldr d24, [sp, #664]
    str q8, [sp, #384]
    sbfx x5, x17, #0, #54
    movz x17, #77
    add x12, x12, x23, asr                 #29
    sub v0.2D, v7.2D, v26.2D
    add v2.2D, v7.2D, v26.2D
    mul x17, x5, x17
    and x11, x23, #0x1fffffff
    asr x23, x12, #29
    umov x5, v19.d[1]
    bfi x11, x12, #29, #29
    umull2 v27.2D, v15.4S, v4.S[3]
    lsr x21, x11, #36
    umlal v0.2D, v24.2S, v16.2S
    extr x8, x8, x7, #54
    umov x24, v1.d[0]
    str q2, [sp, #400]
    lsr x10, x14, #30
    umov x13, v1.d[1]
    add x12, x24, x23
    umov x15, v19.d[0]
    add v2.2D, v25.2D, v27.2D
    add x13, x13, x12, asr             #29
    str q2, [sp, #416]
    and x22, x12, #0x1fffffff
    asr x16, x13, #29
    sub v31.2D, v25.2D, v27.2D
    umov x14, v0.d[1]
    bfi x22, x13, #29, #29
    add x13, x15, x16
    orr x10, x10, x11, lsl               #28
    umov x16, v31.d[0]
    add x5, x5, x13, asr                 #29
    and x24, x13, #0x1fffffff
    lsr x12, x22, #42
    orr x22, x21, x22, lsl               #22
    extr x11, x10, x9, #54
    umov x23, v0.d[0]
    add v15.2D, v3.2D, v18.2D
    bfi x24, x5, #29, #29
    asr x5, x5, #29
    lsr x13, x24, #48
    str q15, [sp, #368]
    add x23, x23, x5
    and x21, x23, #0x1fffffff
    orr x12, x12, x24, lsl             #16
    add x15, x14, x23, asr             #29
    extr x24, x12, x22, #54
    bfi x21, x15, #29, #29
    asr x15, x15, #29
    movz x4, #60608, lsl #48
    lsr x5, x21, #54
    add x15, x16, x15
    orr x13, x13, x21, lsl           #10
    orr x14, x5, x15, lsl           #4
    extr x14, x14, x13, #54
    extr x23, x13, x12, #54
    extr x22, x22, x10, #54
    extr x9, x7, x6, #54
    add x14, x14, x17
    and x4, x4, x14, asr                 #63
    lsr x3, x14, #63
    subs x5, x20, x3
    sbcs x6, x9, xzr
    stp x5, x6, [x0, #0]
    sbcs x8, x8, xzr
    sbcs x6, x19, xzr
    stp x8, x6, [x0, #16]
    sbcs x5, x11, xzr
    sbcs x6, x22, xzr
    stp x5, x6, [x0, #32]
    sbcs x5, x24, xzr
    sbcs x6, x23, xzr
    stp x5, x6, [x0, #48]
    sbc x5, x14, x4
    str x5, [x0, #64]

// Square the uncarried input sum and cancel the two individual squares.
    ldr q27, [sp, #512]
    mov x5, #0
    movi v14.16B, #0
    ldr q19, [sp, #432]
    ldr q21, [sp, #448]
    ldr q31, [sp, #528]
    mov x23, #0x100000000
    movz x15, #32768
    ldr q26, [sp, #464]
    dup v15.2D, x23
    ldr q28, [sp, #544]
    movk x15, #38, lsl #16
    ldr q22, [sp, #128]
    ldr q3, [sp, #480]
    dup v16.2S, w15
    movz x14, #53248, lsl #32
    ldr q7, [sp, #112]
    ldr q9, [sp, #576]
    movk x14, #4, lsl #48
    add v0.4S, v19.4S, v27.4S
    add v1.4S, v21.4S, v31.4S
    ldr q24, [sp, #144]
    ldr q8, [sp, #560]
    ushl v11.4S, v0.4S, v15.4S
    ldr q21, [sp, #160]
    add v2.4S, v26.4S, v28.4S
    ext v18.16B, v0.16B, v1.16B, #4
    ldr q25, [sp, #496]
    shl v5.4S, v0.4S, #1
    ushl v17.4S, v1.4S, v15.4S
    umull v19.2D, v11.2S, v0.S[0]
    umull v31.2D, v2.2S, v5.S[0]
    ext v12.16B, v1.16B, v2.16B, #4
    shl v6.4S, v1.4S, #1
    ldr q26, [sp, #240]
    ldr q27, [sp, #224]
    umull2 v29.2D, v0.4S, v5.S[0]
    sub v28.2D, v19.2D, v7.2D
    ldr q7, [sp, #176]
    ushl v20.4S, v18.4S, v15.4S
    add v4.4S, v25.4S, v9.4S
    umull v25.2D, v1.2S, v5.S[0]
    umlal v29.2D, v20.2S, v0.S[1]
    umov x13, v28.d[0]
    ext v10.16B, v4.16B, v14.16B, #4
    umull2 v23.2D, v1.4S, v5.S[0]
    bfi x5, x13, #32, #29
    umov x20, v28.d[1]
    umlal2 v25.2D, v18.4S, v5.S[1]
    umlal2 v25.2D, v11.4S, v0.S[2]
    ldr q11, [sp, #208]
    str x5, [sp, #592]
    add v3.4S, v3.4S, v8.4S
    sub v19.2D, v29.2D, v22.2D
    add x23, x20, x13, lsr                 #29
    umull2 v18.2D, v2.4S, v5.S[0]
    ext v13.16B, v2.16B, v3.16B, #4
    umlal v23.2D, v12.2S, v5.S[1]
    and x5, x23, #0x1fffffff
    lsr x6, x23, #29
    umov x7, v19.d[0]
    umlal v23.2D, v1.2S, v5.S[2]
    umlal2 v23.2D, v20.4S, v0.S[3]
    umov x15, v19.d[1]
    umlal v18.2D, v13.2S, v5.S[1]
    add x6, x7, x6
    shl v8.4S, v3.4S, #1
    sub v25.2D, v25.2D, v24.2D
    ldr d24, [sp, #592]
    add x13, x15, x6, lsr             #29
    ext v14.16B, v3.16B, v4.16B, #4
    ldr q20, [sp, #192]
    bfi x5, x6, #32, #29
    umlal2 v31.2D, v12.4S, v5.S[1]
    lsr x6, x13, #29
    and x22, x13, #0x1fffffff
    umov x21, v25.d[0]
    umlal2 v31.2D, v1.4S, v5.S[2]
    str x5, [sp, #600]
    umov x23, v25.d[1]
    umlal v31.2D, v12.2S, v5.S[3]
    add x6, x21, x6
    sub v0.2D, v23.2D, v21.2D
    umlal v31.2D, v17.2S, v1.S[0]
    shl v9.4S, v4.4S, #1
    add x16, x23, x6, lsr                 #29
    bfi x22, x6, #32, #29
    umlal v18.2D, v2.2S, v5.S[2]
    umlal2 v18.2D, v12.4S, v5.S[3]
    str x22, [sp, #608]
    umov x21, v0.d[0]
    and x5, x16, #0x1fffffff
    umov x7, v0.d[1]
    umull v0.2D, v3.2S, v5.S[0]
    lsr x6, x16, #29
    umull v25.2D, v4.2S, v5.S[0]
    sub v7.2D, v31.2D, v7.2D
    add x6, x21, x6
    add x7, x7, x6, lsr           #29
    bfi x5, x6, #32, #29
    ushl v21.4S, v12.4S, v15.4S
    umull2 v22.2D, v3.4S, v5.S[0]
    ldr q19, [sp, #272]
    str x5, [sp, #616]
    ldr q29, [sp, #256]
    umlal2 v18.2D, v1.4S, v6.S[0]
    umov x22, v7.d[0]
    umov x23, v7.d[1]
    and x13, x7, #0x1fffffff
    lsr x6, x7, #29
    umlal v18.2D, v21.2S, v1.S[1]
    shl v7.4S, v2.4S, #1
    umlal v22.2D, v14.2S, v5.S[1]
    add x6, x22, x6
    add x7, x23, x6, lsr                 #29
    bfi x13, x6, #32, #29
    umlal v22.2D, v3.2S, v5.S[2]
    str x13, [sp, #624]
    umlal2 v22.2D, v13.4S, v5.S[3]
    sub v20.2D, v18.2D, v20.2D
    and x13, x7, #0x1fffffff
    lsr x6, x7, #29
    umlal2 v22.2D, v2.4S, v6.S[0]
    ldr d18, [sp, #600]
    umlal v22.2D, v13.2S, v6.S[1]
    umov x23, v20.d[0]
    umlal v22.2D, v2.2S, v6.S[2]
    umov x5, v20.d[1]
    umlal2 v22.2D, v21.4S, v1.S[3]
    add x6, x23, x6
    umlal2 v0.2D, v13.4S, v5.S[1]
    add x7, x5, x6, lsr             #29
    umlal2 v0.2D, v2.4S, v5.S[2]
    lsr x15, x7, #29
    bfi x13, x6, #32, #29
    sub v23.2D, v22.2D, v27.2D
    str x13, [sp, #632]
    movz x22, #256, lsl #16
    ldr d27, [sp, #616]
    umlal v0.2D, v13.2S, v5.S[3]
    umlal v0.2D, v2.2S, v6.S[0]
    ldr d22, [sp, #608]
    umov x23, v23.d[0]
    and x5, x7, #0x1fffffff
    umlal2 v0.2D, v12.4S, v6.S[1]
    umov x11, v23.d[1]
    umlal2 v0.2D, v17.4S, v1.S[2]
    ushl v1.4S, v13.4S, v15.4S
    umlal2 v25.2D, v14.4S, v5.S[1]
    ushl v12.4S, v2.4S, v15.4S
    umlal2 v25.2D, v3.4S, v5.S[2]
    umlal v25.2D, v14.2S, v5.S[3]
    sub v11.2D, v0.2D, v11.2D
    umull v0.2D, v24.2S, v16.2S
    ldr q24, [sp, #288]
    umlal v25.2D, v3.2S, v6.S[0]
    umov x7, v11.d[0]
    umlal2 v25.2D, v13.4S, v6.S[1]
    umov x21, v11.d[1]
    umlal2 v25.2D, v2.4S, v6.S[2]
    add x6, x7, x15
    umlal v25.2D, v13.2S, v6.S[3]
    add x7, x21, x6, lsr           #29
    umlal v25.2D, v12.2S, v2.S[0]
    bfi x5, x6, #32, #29
    lsr x6, x7, #29
    umull v11.2D, v18.2S, v16.2S
    and x15, x7, #0x1fffffff
    str x5, [sp, #640]
    umlal2 v0.2D, v4.4S, v5.S[0]
    add x6, x23, x6
    add x13, x11, x6, lsr               #29
    sub v28.2D, v25.2D, v26.2D
    bfi x15, x6, #32, #29
    umlal v0.2D, v10.2S, v5.S[1]
    str x15, [sp, #648]
    umlal v0.2D, v4.2S, v5.S[2]
    lsr x23, x13, #29
    and x13, x13, #0x1fffffff
    umov x7, v28.d[1]
    umlal2 v0.2D, v14.4S, v5.S[3]
    umov x5, v28.d[0]
    umlal2 v11.2D, v10.4S, v5.S[1]
    umlal2 v11.2D, v4.4S, v5.S[2]
    umlal v11.2D, v10.2S, v5.S[3]
    add x6, x5, x23
    umlal2 v0.2D, v3.4S, v6.S[0]
    add x7, x7, x6, lsr               #29
    ldr d25, [sp, #632]
    ldr q26, [sp, #304]
    umlal v0.2D, v14.2S, v6.S[1]
    bfi x13, x6, #32, #29
    str x13, [sp, #656]
    umull v22.2D, v22.2S, v16.2S
    lsr x6, x7, #29
    and x5, x7, #0x1fffffff
    umlal v11.2D, v4.2S, v6.S[0]
    str x5, [sp, #664]
    ldr d18, [sp, #624]
    umlal2 v11.2D, v14.4S, v6.S[1]
    umlal2 v11.2D, v3.4S, v6.S[2]
    umlal v11.2D, v14.2S, v6.S[3]
    umlal v11.2D, v3.2S, v7.S[0]
    umlal2 v11.2D, v13.4S, v7.S[1]
    umlal2 v11.2D, v12.4S, v2.S[2]
    umlal v0.2D, v3.2S, v6.S[2]
    umlal2 v0.2D, v13.4S, v6.S[3]
    umlal2 v0.2D, v2.4S, v7.S[0]
    sub v11.2D, v11.2D, v19.2D
    ldr q19, [sp, #320]
    umlal v0.2D, v1.2S, v2.S[1]
    umlal2 v22.2D, v10.4S, v5.S[3]
    ushl v5.4S, v14.4S, v15.4S
    umlal2 v22.2D, v4.4S, v6.S[0]
    umov x7, v11.d[1]
    umlal v22.2D, v10.2S, v6.S[1]
    umov x21, v11.d[0]
    umlal v22.2D, v4.2S, v6.S[2]
    sub v0.2D, v0.2D, v29.2D
    umlal2 v22.2D, v14.4S, v6.S[3]
    umlal2 v22.2D, v3.4S, v7.S[0]
    umov x23, v0.d[0]
    umlal v22.2D, v14.2S, v7.S[1]
    umov x13, v0.d[1]
    umlal v22.2D, v3.2S, v7.S[2]
    add x5, x13, x22
    umlal2 v22.2D, v1.4S, v2.S[3]
    ushl v1.4S, v3.4S, v15.4S
    add x15, x23, x6
    umull v0.2D, v27.2S, v16.2S
    sub v28.2D, v22.2D, v24.2D
    ldr d27, [sp, #640]
    add x17, x5, x15, lsr             #29
    umlal2 v0.2D, v10.4S, v6.S[1]
    umlal2 v0.2D, v4.4S, v6.S[2]
    ldr q24, [sp, #336]
    and x5, x15, #0x1fffffff
    lsr x6, x17, #29
    bfi x5, x17, #29, #29
    umov x23, v28.d[0]
    umlal v0.2D, v10.2S, v6.S[3]
    add x6, x21, x6
    mov x10, x5
    umov x8, v28.d[1]
    umlal v0.2D, v4.2S, v7.S[0]
    add x7, x7, x6, lsr                 #29
    umlal2 v0.2D, v14.4S, v7.S[1]
    and x22, x6, #0x1fffffff
    umlal2 v0.2D, v3.4S, v7.S[2]
    umlal v0.2D, v14.2S, v7.S[3]
    lsr x15, x7, #29
    bfi x22, x7, #29, #29
    lsr x6, x22, #6
    orr x5, x10, x22, lsl               #58
    add x13, x23, x15
    umlal v0.2D, v1.2S, v3.S[0]
    and x23, x13, #0x1fffffff
    umull v2.2D, v18.2S, v16.2S
    add x13, x8, x13, lsr             #29
    umull v22.2D, v25.2S, v16.2S
    ldr q25, [sp, #368]
    lsr x8, x13, #29
    bfi x23, x13, #29, #29
    orr x6, x6, x23, lsl               #52
    lsr x7, x23, #12
    sub v0.2D, v0.2D, v26.2D
    umlal2 v2.2D, v10.4S, v6.S[3]
    umlal2 v2.2D, v4.4S, v7.S[0]
    eor x15, x5, #0x20000000000000
    ldr q6, [sp, #384]
    ldr q13, [sp, #400]
    umov x13, v0.d[0]
    umlal v2.2D, v10.2S, v7.S[1]
    ldr q18, [sp, #416]
    ldr d21, [sp, #648]
    umlal v2.2D, v4.2S, v7.S[2]
    umov x9, v0.d[1]
    ldr d11, [sp, #656]
    umlal2 v2.2D, v14.4S, v7.S[3]
    ushl v12.4S, v10.4S, v15.4S
    add x14, x13, x8
    add x23, x9, x14, lsr               #29
    and x8, x14, #0x1fffffff
    umlal2 v2.2D, v3.4S, v8.S[0]
    umlal v2.2D, v5.2S, v3.S[1]
    lsr x9, x23, #29
    umlal2 v22.2D, v10.4S, v7.S[1]
    bfi x8, x23, #29, #29
    lsr x24, x8, #18
    orr x7, x7, x8, lsl           #46
    umlal2 v22.2D, v4.4S, v7.S[2]
    umlal v22.2D, v10.2S, v7.S[3]
    sub v26.2D, v2.2D, v19.2D
    umlal v22.2D, v4.2S, v8.S[0]
    ushl v2.4S, v4.4S, v15.4S
    umlal2 v22.2D, v14.4S, v8.S[1]
    sbfx x15, x15, #0, #54
    umlal2 v22.2D, v1.4S, v3.S[2]
    ldr q1, [sp, #352]
    umov x17, v26.d[0]
    umull v19.2D, v27.2S, v16.2S
    extr x5, x6, x5, #54
    ldr d23, [sp, #664]
    umov x10, v26.d[1]
    umull2 v26.2D, v12.4S, v4.S[3]
    add x9, x17, x9
    movz x23, #77
    add x13, x10, x9, lsr               #29
    and x17, x9, #0x1fffffff
    umull v15.2D, v21.2S, v16.2S
    sub v24.2D, v22.2D, v24.2D
    umlal2 v19.2D, v10.4S, v7.S[3]
    bfi x17, x13, #29, #29
    lsr x10, x13, #29
    umlal2 v19.2D, v4.4S, v8.S[0]
    orr x8, x24, x17, lsl               #40
    extr x24, x7, x6, #54
    umov x11, v24.d[0]
    umlal v19.2D, v10.2S, v8.S[1]
    umov x13, v24.d[1]
    lsr x9, x17, #24
    umlal v19.2D, v4.2S, v8.S[2]
    add x10, x11, x10
    umlal2 v19.2D, v5.4S, v3.S[3]
    sub v27.2D, v26.2D, v18.2D
    add x22, x13, x10, lsr               #29
    and x13, x10, #0x1fffffff
    umull v22.2D, v11.2S, v16.2S
    umov x16, v27.d[0]
    mul x10, x15, x23
    sub v19.2D, v19.2D, v1.2D
    bfi x13, x22, #29, #29
    umlal2 v15.2D, v10.4S, v8.S[1]
    lsr x23, x13, #30
    extr x7, x8, x7, #54
    umlal2 v15.2D, v4.4S, v8.S[2]
    orr x9, x9, x13, lsl               #34
    extr x8, x9, x8, #54
    umlal v15.2D, v10.2S, v8.S[3]
    umov x12, v19.d[0]
    umov x15, v19.d[1]
    lsr x11, x22, #29
    umlal v15.2D, v2.2S, v4.S[0]
    umlal2 v22.2D, v10.4S, v8.S[3]
    add x11, x12, x11
    and x13, x11, #0x1fffffff
    add x22, x15, x11, lsr                 #29
    umull v0.2D, v23.2S, v16.2S
    umlal2 v22.2D, v4.4S, v9.S[0]
    lsr x12, x22, #29
    bfi x13, x22, #29, #29
    umlal v22.2D, v12.2S, v4.S[1]
    sub v1.2D, v15.2D, v25.2D
    lsr x11, x13, #36
    umlal2 v0.2D, v10.4S, v9.S[1]
    orr x19, x23, x13, lsl             #28
    extr x20, x19, x9, #54
    umlal2 v0.2D, v2.4S, v4.S[2]
    umov x6, v1.d[0]
    umov x17, v1.d[1]
    add x21, x6, x12
    sub v3.2D, v22.2D, v6.2D
    add x17, x17, x21, lsr               #29
    and x6, x21, #0x1fffffff
    sub v0.2D, v0.2D, v13.2D
    umov x23, v3.d[0]
    umov x14, v3.d[1]
    lsr x13, x17, #29
    umov x22, v0.d[1]
    bfi x6, x17, #29, #29
    orr x11, x11, x6, lsl               #22
    umov x21, v0.d[0]
    lsr x12, x6, #42
    add x23, x23, x13
    and x17, x23, #0x1fffffff
    add x13, x14, x23, lsr                 #29
    movz x4, #60608, lsl #48
    lsr x14, x13, #29
    bfi x17, x13, #29, #29
    add x14, x21, x14
    extr x19, x11, x19, #54
    add x22, x22, x14, lsr                 #29
    lsr x13, x17, #48
    and x21, x14, #0x1fffffff
    bfi x21, x22, #29, #29
    lsr x14, x22, #29
    orr x13, x13, x21, lsl             #10
    add x23, x16, x14
    lsr x14, x21, #54
    orr x14, x14, x23, lsl             #4
    extr x15, x14, x13, #54
    orr x12, x12, x17, lsl               #16
    extr x17, x12, x11, #54
    extr x12, x13, x12, #54
    add x14, x15, x10
    lsr x3, x14, #63
    and x4, x4, x14, asr           #63
    subs x5, x5, x3
    sbcs x6, x24, xzr
    stp x5, x6, [x0, #72]
    sbcs x5, x7, xzr
    sbcs x6, x8, xzr
    stp x5, x6, [x0, #88]
    sbcs x5, x20, xzr
    sbcs x6, x19, xzr
    stp x5, x6, [x0, #104]
    sbcs x5, x17, xzr
    sbcs x6, x12, xzr
    stp x5, x6, [x0, #120]
    sbc x5, x14, x4
    str x5, [x0, #136]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #672
    ret
#if defined(__ELF__)
.size CDECL(fp2_sqr), .-CDECL(fp2_sqr)
#endif

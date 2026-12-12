// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cesare Huang
// EvolveMul Cortex-A76 kernels. Source archive hashes are listed per function.
// p = 317 * 2^628 - 1, R = 2^640. Coefficients use 10 little-endian 64-bit limbs.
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

// gf/317t2p628m1/fp/montmul/ucano_ucano/single/opt/__4.opt.508d5afc6bae872a.s
// SHA-256 508d5afc6bae872a0c872faf60e315742af5c48e4f2562c7a3903efeef1dea86
// Stack frame: 560 bytes.
.p2align 4
.global CDECL(fp_mul)
#if defined(__ELF__)
.type CDECL(fp_mul), %function
#endif
CDECL(fp_mul):
    sub sp, sp, #560
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    ldr q18, [x2, #0]
    movi v1.16B, #255
    ldr q14, [x2, #16]
    movi v27.16B, #255
    ldr q16, [x1, #32]
    movi v0.16B, #0
    mov x14, #0
    ldr q3, [x1, #16]
    ushr v15.4S, v27.4S, #3
    mov x8, #0
    ldr q17, [x2, #32]
    ldr q2, [x1, #0]
    ushr v24.4S, v1.4S, #3
    ext v6.16B, v18.16B, v18.16B, #7
    ext v29.16B, v18.16B, v14.16B, #14
    ext v4.16B, v3.16B, v16.16B, #13
    ushr v6.2D, v6.2D, #2
    ext v8.16B, v29.16B, v29.16B, #7
    ext v5.16B, v4.16B, v4.16B, #7
    ushr v29.2D, v29.2D, #4
    ushr v8.2D, v8.2D, #6
    zip1 v6.2D, v18.2D, v6.2D
    ushr v13.2D, v5.2D, #2
    ext v18.16B, v2.16B, v2.16B, #7
    zip1 v29.2D, v29.2D, v8.2D
    ushr v7.2D, v6.2D, #29
    ext v25.16B, v2.16B, v3.16B, #14
    ushr v3.2D, v18.2D, #2
    trn1 v19.4S, v6.4S, v7.4S
    ushr v8.2D, v29.2D, #29
    zip1 v3.2D, v2.2D, v3.2D
    ext v7.16B, v14.16B, v17.16B, #13
    trn1 v18.4S, v29.4S, v8.4S
    ushr v29.2D, v25.2D, #4
    zip1 v14.2D, v4.2D, v13.2D
    ushr v17.2D, v3.2D, #29
    ext v5.16B, v25.16B, v25.16B, #7
    ext v8.16B, v7.16B, v7.16B, #7
    trn1 v3.4S, v3.4S, v17.4S
    ushr v17.2D, v14.2D, #29
    and v6.16B, v19.16B, v15.16B
    ushr v8.2D, v8.2D, #2
    ushr v27.2D, v5.2D, #6
    and v3.16B, v3.16B, v24.16B
    zip1 v2.2D, v29.2D, v27.2D
    trn1 v31.4S, v14.4S, v17.4S
    zip1 v14.2D, v7.2D, v8.2D
    ext v7.16B, v0.16B, v3.16B, #12
    ushr v29.2D, v2.2D, #29
    smull v11.2D, v3.2S, v6.S[0]
    and v1.16B, v31.16B, v24.16B
    ushr v8.2D, v14.2D, #29
    trn1 v2.4S, v2.4S, v29.4S
    and v5.16B, v18.16B, v15.16B
    trn1 v14.4S, v14.4S, v8.4S
    smlal v11.2D, v7.2S, v6.S[1]
    and v2.16B, v2.16B, v24.16B
    ins v1.d[1], x8
    and v4.16B, v14.16B, v15.16B
    ext v8.16B, v3.16B, v2.16B, #4
    ext v10.16B, v1.16B, v0.16B, #4
    ins v4.d[1], x14
    ext v9.16B, v2.16B, v1.16B, #4
    str q11, [sp, #112]
    smull2 v11.2D, v3.4S, v6.S[0]
    smlal v11.2D, v8.2S, v6.S[1]
    smlal v11.2D, v3.2S, v6.S[2]
    smlal v11.2D, v7.2S, v6.S[3]
    str q11, [sp, #128]
    smull v11.2D, v2.2S, v6.S[0]
    smlal2 v11.2D, v8.4S, v6.S[1]
    smlal2 v11.2D, v3.4S, v6.S[2]
    smlal v11.2D, v8.2S, v6.S[3]
    smlal v11.2D, v3.2S, v5.S[0]
    smlal v11.2D, v7.2S, v5.S[1]
    str q11, [sp, #144]
    smull2 v11.2D, v2.4S, v6.S[0]
    smlal v11.2D, v9.2S, v6.S[1]
    smlal v11.2D, v2.2S, v6.S[2]
    smlal2 v11.2D, v8.4S, v6.S[3]
    smlal2 v11.2D, v3.4S, v5.S[0]
    movi v18.16B, #255
    ldr q17, [x1, #32]
    smull v23.2D, v10.2S, v5.S[1]
    ldr q14, [x1, #48]
    smull v15.2D, v10.2S, v5.S[3]
    smull v24.2D, v10.2S, v6.S[1]
    smlal v23.2D, v1.2S, v5.S[2]
    ext v17.16B, v17.16B, v14.16B, #4
    smlal2 v23.2D, v9.4S, v5.S[3]
    smlal2 v23.2D, v2.4S, v4.S[0]
    smlal v23.2D, v9.2S, v4.S[1]
    ext v25.16B, v17.16B, v17.16B, #7
    ushr v29.2D, v17.2D, #2
    smull v21.2D, v10.2S, v6.S[3]
    smull v27.2D, v10.2S, v4.S[1]
    ldr q10, [x1, #64]
    ushr v17.2D, v25.2D, #4
    smull v13.2D, v1.2S, v6.S[0]
    zip1 v25.2D, v29.2D, v17.2D
    smlal v21.2D, v1.2S, v5.S[0]
    str q23, [sp, #224]
    smlal2 v21.2D, v9.4S, v5.S[1]
    str q27, [sp, #256]
    ushr v17.2D, v25.2D, #29
    smlal2 v21.2D, v2.4S, v5.S[2]
    smlal v21.2D, v9.2S, v5.S[3]
    trn1 v30.4S, v25.4S, v17.4S
    smlal v21.2D, v2.2S, v4.S[0]
    smlal2 v21.2D, v8.4S, v4.S[1]
    smlal2 v13.2D, v9.4S, v6.S[1]
    smlal2 v13.2D, v2.4S, v6.S[2]
    smlal v13.2D, v9.2S, v6.S[3]
    str q21, [sp, #208]
    smlal v15.2D, v1.2S, v4.S[0]
    smlal2 v15.2D, v9.4S, v4.S[1]
    smlal v11.2D, v8.2S, v5.S[1]
    smlal v11.2D, v3.2S, v5.S[2]
    smlal v24.2D, v1.2S, v6.S[2]
    str q15, [sp, #240]
    smlal v11.2D, v7.2S, v5.S[3]
    smlal2 v24.2D, v9.4S, v6.S[3]
    smlal2 v24.2D, v2.4S, v5.S[0]
    smlal v24.2D, v9.2S, v5.S[1]
    ext v9.16B, v14.16B, v10.16B, #2
    smlal v24.2D, v2.2S, v5.S[2]
    str q11, [sp, #160]
    ext v11.16B, v9.16B, v9.16B, #8
    smlal v13.2D, v2.2S, v5.S[0]
    ushr v9.2D, v9.2D, #6
    smlal2 v13.2D, v8.4S, v5.S[1]
    smlal2 v24.2D, v8.4S, v5.S[3]
    zip1 v9.2D, v9.2D, v11.2D
    smlal2 v24.2D, v3.4S, v4.S[0]
    smlal v24.2D, v8.2S, v4.S[1]
    smlal2 v13.2D, v3.4S, v5.S[2]
    ushr v11.2D, v9.2D, #29
    smlal v13.2D, v8.2S, v5.S[3]
    smlal v13.2D, v3.2S, v4.S[0]
    trn1 v9.4S, v9.4S, v11.4S
    smlal v13.2D, v7.2S, v4.S[1]
    str q24, [sp, #192]
    ushr v7.4S, v18.4S, #3
    and v8.16B, v30.16B, v7.16B
    str q13, [sp, #176]
    and v9.16B, v9.16B, v7.16B
    movi v11.16B, #0
    ext v10.16B, v10.16B, v11.16B, #1
    ext v11.16B, v10.16B, v10.16B, #7
    ushr v10.2D, v10.2D, #2
    ushr v11.2D, v11.2D, #4
    zip1 v10.2D, v10.2D, v11.2D
    ushr v11.2D, v10.2D, #29
    trn1 v10.4S, v10.4S, v11.4S
    and v7.16B, v10.16B, v7.16B
    movi v10.16B, #255
    ushr v10.4S, v10.4S, #3
    ldr q11, [x2, #32]
    ldr q12, [x2, #48]
    ext v11.16B, v11.16B, v12.16B, #4
    ext v13.16B, v11.16B, v11.16B, #7
    ushr v11.2D, v11.2D, #2
    ushr v25.2D, v13.2D, #4
    ext v13.16B, v0.16B, v8.16B, #12
    ldr q18, [x2, #64]
    ext v16.16B, v7.16B, v0.16B, #4
    ext v14.16B, v8.16B, v9.16B, #4
    zip1 v11.2D, v11.2D, v25.2D
    movi v17.16B, #0
    ext v15.16B, v9.16B, v7.16B, #4
    ushr v29.2D, v11.2D, #29
    ext v12.16B, v12.16B, v18.16B, #2
    ext v17.16B, v18.16B, v17.16B, #1
    ushr v25.2D, v12.2D, #6
    trn1 v11.4S, v11.4S, v29.4S
    ushr v29.2D, v17.2D, #2
    ext v21.16B, v12.16B, v12.16B, #8
    ext v17.16B, v17.16B, v17.16B, #7
    and v11.16B, v11.16B, v10.16B
    zip1 v12.2D, v25.2D, v21.2D
    smull2 v20.2D, v9.4S, v11.S[0]
    ushr v17.2D, v17.2D, #4
    smull v21.2D, v7.2S, v11.S[0]
    ushr v18.2D, v12.2D, #29
    zip1 v17.2D, v29.2D, v17.2D
    smull2 v22.2D, v7.4S, v11.S[0]
    trn1 v12.4S, v12.4S, v18.4S
    smull v19.2D, v9.2S, v11.S[0]
    smlal v20.2D, v15.2S, v11.S[1]
    ushr v31.2D, v17.2D, #29
    and v12.16B, v12.16B, v10.16B
    smlal v20.2D, v9.2S, v11.S[2]
    smlal2 v20.2D, v14.4S, v11.S[3]
    trn1 v25.4S, v17.4S, v31.4S
    smlal2 v20.2D, v8.4S, v12.S[0]
    smlal v20.2D, v14.2S, v12.S[1]
    and v10.16B, v25.16B, v10.16B
    smlal2 v19.2D, v14.4S, v11.S[1]
    smlal2 v19.2D, v8.4S, v11.S[2]
    smlal v19.2D, v14.2S, v11.S[3]
    smlal v19.2D, v8.2S, v12.S[0]
    smlal2 v21.2D, v15.4S, v11.S[1]
    smlal2 v21.2D, v9.4S, v11.S[2]
    ldr q27, [sp, #112]
    movz x11, #2536, lsl #16
    sub v4.4S, v10.4S, v4.4S
    smlal v22.2D, v16.2S, v11.S[1]
    smlal v22.2D, v7.2S, v11.S[2]
    smlal2 v22.2D, v15.4S, v11.S[3]
    smlal2 v22.2D, v9.4S, v12.S[0]
    smlal v22.2D, v15.2S, v12.S[1]
    smlal v22.2D, v9.2S, v12.S[2]
    smlal2 v22.2D, v14.4S, v12.S[3]
    smlal2 v22.2D, v8.4S, v10.S[0]
    smlal v22.2D, v14.2S, v10.S[1]
    smlal v22.2D, v8.2S, v10.S[2]
    smlal v22.2D, v13.2S, v10.S[3]
    smlal v20.2D, v8.2S, v12.S[2]
    smlal v20.2D, v13.2S, v12.S[3]
    smlal v21.2D, v15.2S, v11.S[3]
    smlal v19.2D, v13.2S, v12.S[1]
    smlal v21.2D, v9.2S, v12.S[0]
    smull v17.2D, v8.2S, v11.S[0]
    smull2 v18.2D, v8.4S, v11.S[0]
    smlal2 v21.2D, v14.4S, v12.S[1]
    smlal v17.2D, v13.2S, v11.S[1]
    smlal2 v21.2D, v8.4S, v12.S[2]
    smlal v18.2D, v14.2S, v11.S[1]
    smlal v18.2D, v8.2S, v11.S[2]
    smlal v18.2D, v13.2S, v11.S[3]
    smlal v21.2D, v14.2S, v12.S[3]
    smlal v21.2D, v8.2S, v10.S[0]
    smlal v21.2D, v13.2S, v10.S[1]
    smull2 v13.2D, v16.4S, v11.S[1]
    smull2 v24.2D, v16.4S, v10.S[1]
    smlal2 v13.2D, v7.4S, v11.S[2]
    smlal v13.2D, v16.2S, v11.S[3]
    smlal v13.2D, v7.2S, v12.S[0]
    smlal2 v13.2D, v15.4S, v12.S[1]
    smlal2 v13.2D, v9.4S, v12.S[2]
    smlal v13.2D, v15.2S, v12.S[3]
    smlal v13.2D, v9.2S, v10.S[0]
    smlal2 v13.2D, v14.4S, v10.S[1]
    smlal2 v13.2D, v8.4S, v10.S[2]
    smlal v13.2D, v14.2S, v10.S[3]
    str q13, [sp, #368]
    smull2 v13.2D, v16.4S, v11.S[3]
    sub v5.4S, v12.4S, v5.4S
    smull2 v30.2D, v16.4S, v10.S[3]
    mov x20, #0
    movz x5, #317, lsl #48
    sub v2.4S, v9.4S, v2.4S
    smull2 v23.2D, v16.4S, v12.S[1]
    ldr q29, [sp, #128]
    mov x7, #0
    sub v6.4S, v11.4S, v6.4S
    ldr q11, [sp, #144]
    smull2 v26.2D, v16.4S, v12.S[3]
    umov x8, v27.d[0]
    smlal2 v24.2D, v7.4S, v10.S[2]
    str q30, [sp, #448]
    umov x14, v27.d[1]
    smlal v24.2D, v16.2S, v10.S[3]
    add x6, x8, x20
    sub v3.4S, v8.4S, v3.4S
    smlal2 v23.2D, v7.4S, v12.S[2]
    add x8, x14, x6, lsr         #29
    sub v1.4S, v7.4S, v1.4S
    bfi x7, x6, #32, #29
    smlal v23.2D, v16.2S, v12.S[3]
    str x7, [sp, #464]
    umov x12, v29.d[0]
    smlal v23.2D, v7.2S, v10.S[0]
    str q24, [sp, #432]
    smlal2 v23.2D, v15.4S, v10.S[1]
    umov x16, v29.d[1]
    lsr x7, x8, #29
    add x7, x12, x7
    smlal2 v23.2D, v9.4S, v10.S[2]
    ext v8.16B, v3.16B, v2.16B, #4
    and x6, x8, #0x1fffffff
    add x8, x16, x7, lsr         #29
    bfi x6, x7, #32, #29
    smlal v23.2D, v15.2S, v10.S[3]
    str x6, [sp, #472]
    smlal2 v26.2D, v7.4S, v10.S[0]
    smlal v26.2D, v16.2S, v10.S[1]
    and x6, x8, #0x1fffffff
    smlal v26.2D, v7.2S, v10.S[2]
    lsr x7, x8, #29
    str q23, [sp, #400]
    smlal2 v26.2D, v15.4S, v10.S[3]
    smlal2 v13.2D, v7.4S, v12.S[0]
    smlal v13.2D, v16.2S, v12.S[1]
    smlal v13.2D, v7.2S, v12.S[2]
    ext v7.16B, v0.16B, v3.16B, #12
    str q26, [sp, #416]
    ext v0.16B, v1.16B, v0.16B, #4
    smlal2 v13.2D, v15.4S, v12.S[3]
    smlal2 v13.2D, v9.4S, v10.S[0]
    ldr q12, [sp, #160]
    smlal v13.2D, v15.2S, v10.S[1]
    smlal v13.2D, v9.2S, v10.S[2]
    ext v9.16B, v2.16B, v1.16B, #4
    umov x8, v11.d[0]
    ldr q28, [sp, #192]
    smlal2 v13.2D, v14.4S, v10.S[3]
    ldr q26, [sp, #144]
    ldr q24, [sp, #208]
    dup v10.2S, w11
    ldr q27, [sp, #128]
    smull2 v15.2D, v3.4S, v6.S[0]
    add x7, x8, x7
    umov x8, v11.d[1]
    ldr q11, [sp, #176]
    ldr q31, [sp, #224]
    ldr q14, [sp, #112]
    smull v25.2D, v3.2S, v6.S[0]
    bfi x6, x7, #32, #29
    str q13, [sp, #384]
    add x8, x8, x7, lsr           #29
    smull v13.2D, v2.2S, v6.S[0]
    str x6, [sp, #480]
    smlal v15.2D, v8.2S, v6.S[1]
    smlal v15.2D, v3.2S, v6.S[2]
    lsr x7, x8, #29
    and x6, x8, #0x1fffffff
    umov x8, v12.d[0]
    smlal v25.2D, v7.2S, v6.S[1]
    umov x14, v11.d[1]
    add x7, x8, x7
    umov x8, v12.d[1]
    smull2 v12.2D, v2.4S, v6.S[0]
    bfi x6, x7, #32, #29
    smlal v15.2D, v7.2S, v6.S[3]
    add x8, x8, x7, lsr           #29
    str x6, [sp, #488]
    sub v25.2D, v28.2D, v25.2D
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    umov x8, v11.d[0]
    ldr q11, [sp, #240]
    add x7, x8, x7
    add x8, x14, x7, lsr             #29
    bfi x6, x7, #32, #29
    str x6, [sp, #496]
    lsr x7, x8, #29
    and x6, x8, #0x1fffffff
    smlal2 v13.2D, v8.4S, v6.S[1]
    add v30.2D, v25.2D, v14.2D
    smlal2 v13.2D, v3.4S, v6.S[2]
    smlal v13.2D, v8.2S, v6.S[3]
    add v16.2D, v30.2D, v17.2D
    smlal v13.2D, v3.2S, v5.S[0]
    smlal v13.2D, v7.2S, v5.S[1]
    sub v29.2D, v24.2D, v15.2D
    umov x8, v16.d[0]
    smlal v12.2D, v9.2S, v6.S[1]
    umov x14, v16.d[1]
    add v29.2D, v29.2D, v27.2D
    smlal v12.2D, v2.2S, v6.S[2]
    add x7, x8, x7
    add x11, x14, x7, lsr         #29
    bfi x6, x7, #32, #29
    sub v30.2D, v31.2D, v13.2D
    add v29.2D, v29.2D, v18.2D
    str x6, [sp, #504]
    smlal2 v12.2D, v8.4S, v6.S[3]
    and x6, x11, #0x1fffffff
    lsr x7, x11, #29
    umov x8, v29.d[0]
    add v23.2D, v30.2D, v26.2D
    umov x23, v29.d[1]
    add v31.2D, v23.2D, v19.2D
    add x7, x8, x7
    add x8, x23, x7, lsr         #29
    bfi x6, x7, #32, #29
    str x6, [sp, #512]
    umov x10, v31.d[0]
    umov x15, v31.d[1]
    lsr x7, x8, #29
    add x7, x10, x7
    and x6, x8, #0x1fffffff
    add x8, x15, x7, lsr         #29
    bfi x6, x7, #32, #29
    str x6, [sp, #520]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    smlal2 v12.2D, v3.4S, v5.S[0]
    smlal v12.2D, v8.2S, v5.S[1]
    smlal v12.2D, v3.2S, v5.S[2]
    smlal v12.2D, v7.2S, v5.S[3]
    ldr q13, [sp, #160]
    sub v11.2D, v11.2D, v12.2D
    add v11.2D, v11.2D, v13.2D
    add v11.2D, v11.2D, v20.2D
    ldr q12, [sp, #256]
    smull v13.2D, v1.2S, v6.S[0]
    smlal2 v13.2D, v9.4S, v6.S[1]
    smlal2 v13.2D, v2.4S, v6.S[2]
    smlal v13.2D, v9.2S, v6.S[3]
    smlal v13.2D, v2.2S, v5.S[0]
    smlal2 v13.2D, v8.4S, v5.S[1]
    smlal2 v13.2D, v3.4S, v5.S[2]
    smlal v13.2D, v8.2S, v5.S[3]
    smlal v13.2D, v3.2S, v4.S[0]
    ldr d14, [sp, #464]
    ldr q23, [sp, #192]
    umov x8, v11.d[0]
    smull2 v29.2D, v1.4S, v6.S[0]
    ldr q27, [sp, #368]
    smull2 v24.2D, v0.4S, v6.S[1]
    umov x14, v11.d[1]
    ldr q15, [sp, #208]
    add x7, x8, x7
    ldr q26, [sp, #176]
    smlal v13.2D, v7.2S, v4.S[1]
    add x8, x14, x7, lsr             #29
    bfi x6, x7, #32, #29
    str x6, [sp, #528]
    smlal v29.2D, v0.2S, v6.S[1]
    lsr x7, x8, #29
    smlal v29.2D, v1.2S, v6.S[2]
    smlal2 v29.2D, v9.4S, v6.S[3]
    and x6, x8, #0x1fffffff
    sub v12.2D, v12.2D, v13.2D
    smlal2 v29.2D, v2.4S, v5.S[0]
    smlal v29.2D, v9.2S, v5.S[1]
    add v12.2D, v12.2D, v26.2D
    smlal v29.2D, v2.2S, v5.S[2]
    smlal2 v29.2D, v8.4S, v5.S[3]
    add v12.2D, v12.2D, v21.2D
    smlal2 v29.2D, v3.4S, v4.S[0]
    smlal v29.2D, v8.2S, v4.S[1]
    umov x8, v12.d[0]
    smlal v29.2D, v3.2S, v4.S[2]
    umov x14, v12.d[1]
    smlal v29.2D, v7.2S, v4.S[3]
    add x7, x8, x7
    add x8, x14, x7, lsr             #29
    bfi x6, x7, #32, #29
    smlal2 v24.2D, v1.4S, v6.S[2]
    str x6, [sp, #536]
    smlal v24.2D, v0.2S, v6.S[3]
    and x6, x8, #0x1fffffff
    smlal v24.2D, v1.2S, v5.S[0]
    sub v11.2D, v17.2D, v29.2D
    lsr x12, x8, #29
    smlal2 v24.2D, v9.4S, v5.S[1]
    str x6, [sp, #544]
    smlal2 v24.2D, v2.4S, v5.S[2]
    add v7.2D, v11.2D, v23.2D
    smlal v24.2D, v9.2S, v5.S[3]
    smlal v24.2D, v2.2S, v4.S[0]
    add v7.2D, v7.2D, v22.2D
    smlal2 v24.2D, v8.4S, v4.S[1]
    smlal2 v24.2D, v3.4S, v4.S[2]
    umlal v7.2D, v14.2S, v10.2S
    smlal v24.2D, v8.2S, v4.S[3]
    umov x6, v7.d[0]
    sub v11.2D, v18.2D, v24.2D
    umov x7, v7.d[1]
    add x6, x6, x12
    add v3.2D, v11.2D, v15.2D
    add x14, x7, x6, lsr         #29
    and x6, x6, #0x1fffffff
    add v3.2D, v3.2D, v27.2D
    lsr x7, x14, #29
    bfi x6, x14, #29, #29
    mov x6, x6
    ldr d7, [sp, #472]
    umlal v3.2D, v7.2S, v10.2S
    umov x8, v3.d[0]
    add x8, x8, #0x2
    add x7, x8, x7
    umov x8, v3.d[1]
    add x8, x8, x7, lsr       #29
    and x7, x7, #0x1fffffff
    bfi x7, x8, #29, #29
    lsr x8, x8, #29
    orr x6, x6, x7, lsl       #58
    lsr x7, x7, #6
    smull2 v3.2D, v0.4S, v6.S[3]
    smlal2 v3.2D, v1.4S, v5.S[0]
    smlal v3.2D, v0.2S, v5.S[1]
    smlal v3.2D, v1.2S, v5.S[2]
    smlal2 v3.2D, v9.4S, v5.S[3]
    ldr d30, [sp, #480]
    ldr q7, [sp, #384]
    smlal2 v3.2D, v2.4S, v4.S[0]
    smlal v3.2D, v9.2S, v4.S[1]
    ldr q27, [sp, #256]
    ldr q23, [sp, #240]
    ldr q13, [sp, #432]
    smull2 v25.2D, v0.4S, v5.S[1]
    smull2 v15.2D, v0.4S, v5.S[3]
    ldr q18, [sp, #416]
    ldr d14, [sp, #496]
    smlal v3.2D, v2.2S, v4.S[2]
    ldr q24, [sp, #400]
    smlal2 v3.2D, v8.4S, v4.S[3]
    ldr q6, [sp, #224]
    smlal2 v25.2D, v1.4S, v5.S[2]
    smlal v25.2D, v0.2S, v5.S[3]
    ldr d11, [sp, #488]
    smlal v25.2D, v1.2S, v4.S[0]
    sub v3.2D, v19.2D, v3.2D
    add v29.2D, v3.2D, v6.2D
    smlal2 v25.2D, v9.4S, v4.S[1]
    smlal2 v25.2D, v2.4S, v4.S[2]
    smlal v25.2D, v9.2S, v4.S[3]
    add v29.2D, v29.2D, v7.2D
    smlal2 v15.2D, v1.4S, v4.S[0]
    smlal v15.2D, v0.2S, v4.S[1]
    smlal v15.2D, v1.2S, v4.S[2]
    sub v25.2D, v20.2D, v25.2D
    smlal2 v15.2D, v9.4S, v4.S[3]
    umlal v29.2D, v30.2S, v10.2S
    add v3.2D, v25.2D, v23.2D
    smull2 v17.2D, v0.4S, v4.S[1]
    add v3.2D, v3.2D, v24.2D
    sub v2.2D, v21.2D, v15.2D
    umov x9, v29.d[0]
    umlal v3.2D, v11.2S, v10.2S
    add v2.2D, v2.2D, v27.2D
    smlal2 v17.2D, v1.4S, v4.S[2]
    umov x20, v29.d[1]
    add x11, x9, x8
    smlal v17.2D, v0.2S, v4.S[3]
    and x8, x11, #0x1fffffff
    add v2.2D, v2.2D, v18.2D
    add x15, x20, x11, lsr             #29
    umov x14, v3.d[0]
    umlal v2.2D, v14.2S, v10.2S
    umov x10, v3.d[1]
    lsr x9, x15, #29
    bfi x8, x15, #29, #29
    sub v17.2D, v22.2D, v17.2D
    add x21, x14, x9
    orr x7, x7, x8, lsl             #52
    add x10, x10, x21, lsr             #29
    and x14, x21, #0x1fffffff
    add v1.2D, v17.2D, v13.2D
    lsr x20, x8, #12
    umov x11, v2.d[0]
    bfi x14, x10, #29, #29
    lsr x10, x10, #29
    orr x8, x20, x14, lsl             #46
    lsr x9, x14, #18
    add x10, x11, x10
    umov x11, v2.d[1]
    add x11, x11, x10, lsr       #29
    and x10, x10, #0x1fffffff
    bfi x10, x11, #29, #29
    lsr x11, x11, #29
    orr x9, x9, x10, lsl       #40
    lsr x10, x10, #24
    ldr d2, [sp, #504]
    umlal v1.2D, v2.2S, v10.2S
    umov x12, v1.d[0]
    add x11, x12, x11
    umov x12, v1.d[1]
    add x12, x12, x11, lsr       #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    lsr x12, x12, #29
    orr x10, x10, x11, lsl       #34
    lsr x11, x11, #30
    ldr q1, [sp, #368]
    smull2 v0.2D, v0.4S, v4.S[3]
    ldr q2, [sp, #448]
    ldr q27, [sp, #384]
    ldr d29, [sp, #512]
    sub v0.2D, v1.2D, v0.2D
    ldr d17, [sp, #520]
    add v0.2D, v0.2D, v2.2D
    ldr d2, [sp, #528]
    ldr q18, [sp, #400]
    ldr q14, [sp, #416]
    umlal v0.2D, v29.2S, v10.2S
    umlal v27.2D, v17.2S, v10.2S
    ldr d29, [sp, #536]
    umlal v18.2D, v2.2S, v10.2S
    ldr d2, [sp, #544]
    umov x20, v0.d[0]
    ldr q17, [sp, #432]
    ldr q1, [sp, #448]
    umov x14, v0.d[1]
    add x12, x20, x12
    umov x20, v27.d[1]
    umlal v14.2D, v29.2S, v10.2S
    add x13, x14, x12, lsr         #29
    umov x14, v27.d[0]
    and x12, x12, #0x1fffffff
    umov x15, v18.d[0]
    bfi x12, x13, #29, #29
    lsr x13, x13, #29
    umlal v17.2D, v2.2S, v10.2S
    orr x11, x11, x12, lsl         #28
    lsr x12, x12, #36
    add x13, x14, x13
    umov x16, v14.d[0]
    add x14, x20, x13, lsr         #29
    and x13, x13, #0x1fffffff
    umov x20, v18.d[1]
    bfi x13, x14, #29, #29
    lsr x14, x14, #29
    umov x17, v17.d[0]
    orr x12, x12, x13, lsl             #22
    add x14, x15, x14
    lsr x13, x13, #42
    add x15, x20, x14, lsr             #29
    and x14, x14, #0x1fffffff
    umov x20, v14.d[1]
    bfi x14, x15, #29, #29
    lsr x15, x15, #29
    orr x13, x13, x14, lsl             #16
    add x15, x16, x15
    lsr x14, x14, #48
    add x16, x20, x15, lsr             #29
    umov x20, v17.d[1]
    and x15, x15, #0x1fffffff
    movz x4, #60464, lsl #48
    bfi x15, x16, #29, #29
    lsr x16, x16, #29
    orr x14, x14, x15, lsl             #10
    add x16, x17, x16
    eor x17, x6, #0x800000000000000
    add x23, x20, x16, lsr             #29
    lsr x15, x15, #54
    sbfx x17, x17, #0, #60
    mul x19, x17, x5
    and x16, x16, #0x1fffffff
    bfi x16, x23, #29, #29
    extr x6, x7, x6, #60
    orr x15, x15, x16, lsl             #4
    umov x16, v1.d[0]
    extr x7, x8, x7, #60
    smulh x5, x17, x5
    lsr x17, x23, #29
    add x16, x16, x17
    extr x8, x9, x8, #60
    orr x15, x15, x16, lsl           #62
    extr x9, x10, x9, #60
    lsr x16, x16, #2
    extr x10, x11, x10, #60
    extr x5, x5, x19, #56
    extr x11, x12, x11, #60
    extr x12, x13, x12, #60
    extr x13, x14, x13, #60
    extr x14, x15, x14, #60
    extr x15, x16, x15, #60
    adds x14, x14, x19, lsl         #8
    adc x5, x15, x5
    and x4, x4, x5, asr         #63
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
    sbcs x6, x14, xzr
    str x6, [x0, #64]
    sbc x5, x5, x4
    str x5, [x0, #72]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #560
    ret
#if defined(__ELF__)
.size CDECL(fp_mul), .-CDECL(fp_mul)
#endif

// gf/317t2p628m1/fp/montsqr/ucano_ucano/single/opt/__4.opt.18cdfe8cf5e3ee03.s
// SHA-256 18cdfe8cf5e3ee03c103df75ab4cc1dd263f9e97c187231a0e3731752240f1d8
// Stack frame: 208 bytes.
.p2align 4
.global CDECL(fp_sqr)
#if defined(__ELF__)
.type CDECL(fp_sqr), %function
#endif
CDECL(fp_sqr):
    sub sp, sp, #208
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    ldr q26, [x1, #48]
    movi v7.16B, #0
    movi v0.16B, #255
    ldr q31, [x1, #64]
    movi v11.16B, #0
    ldr q19, [x1, #32]
    ldr q3, [x1, #16]
    ushr v16.4S, v0.4S, #3
    ldr q1, [x1, #0]
    ext v30.16B, v26.16B, v31.16B, #10
    ext v13.16B, v31.16B, v7.16B, #8
    ext v8.16B, v3.16B, v19.16B, #13
    ext v4.16B, v19.16B, v26.16B, #11
    ext v9.16B, v13.16B, v13.16B, #7
    ushr v25.2D, v13.2D, #4
    ext v6.16B, v4.16B, v4.16B, #7
    ushr v19.2D, v4.2D, #4
    ushr v9.2D, v9.2D, #6
    ext v5.16B, v8.16B, v8.16B, #7
    ushr v14.2D, v6.2D, #6
    ext v2.16B, v1.16B, v1.16B, #7
    zip1 v9.2D, v25.2D, v9.2D
    ushr v17.2D, v5.2D, #2
    ushr v2.2D, v2.2D, #2
    zip1 v22.2D, v19.2D, v14.2D
    ushr v7.2D, v9.2D, #29
    zip1 v29.2D, v8.2D, v17.2D
    zip1 v2.2D, v1.2D, v2.2D
    ext v1.16B, v1.16B, v3.16B, #14
    trn1 v12.4S, v9.4S, v7.4S
    ushr v19.2D, v29.2D, #29
    ext v4.16B, v1.16B, v1.16B, #7
    ushr v25.2D, v1.2D, #4
    trn1 v19.4S, v29.4S, v19.4S
    ext v7.16B, v30.16B, v30.16B, #7
    and v0.16B, v12.16B, v16.16B
    ushr v4.2D, v4.2D, #6
    ushr v17.2D, v2.2D, #29
    and v3.16B, v19.16B, v16.16B
    ushr v7.2D, v7.2D, #2
    zip1 v1.2D, v25.2D, v4.2D
    trn1 v2.4S, v2.4S, v17.4S
    shl v8.4S, v3.4S, #1
    ushr v4.2D, v1.2D, #29
    zip1 v5.2D, v30.2D, v7.2D
    ushr v13.2D, v22.2D, #29
    and v2.16B, v2.16B, v16.16B
    trn1 v1.4S, v1.4S, v4.4S
    ushr v7.2D, v5.2D, #29
    shl v6.4S, v2.4S, #1
    trn1 v22.4S, v22.4S, v13.4S
    and v1.16B, v1.16B, v16.16B
    trn1 v15.4S, v5.4S, v7.4S
    and v4.16B, v22.16B, v16.16B
    shl v26.4S, v0.4S, #1
    and v5.16B, v15.16B, v16.16B
    mov x6, #0
    mov x5, #0x100000000
    dup v17.2D, x5
    ext v12.16B, v2.16B, v1.16B, #4
    umull v26.2D, v1.2S, v6.S[0]
    movz x5, #2536, lsl #16
    dup v18.2S, w5
    ext v15.16B, v4.16B, v5.16B, #4
    mov x11, #0
    umull2 v22.2D, v1.4S, v6.S[0]
    ext v13.16B, v1.16B, v3.16B, #4
    umull2 v21.2D, v2.4S, v6.S[0]
    umlal2 v26.2D, v12.4S, v6.S[1]
    ushl v19.4S, v2.4S, v17.4S
    ushl v16.4S, v12.4S, v17.4S
    umlal v22.2D, v13.2S, v6.S[1]
    ext v11.16B, v0.16B, v11.16B, #4
    umull v20.2D, v19.2S, v2.S[0]
    umlal2 v26.2D, v19.4S, v2.S[2]
    shl v7.4S, v1.4S, #1
    shl v9.4S, v4.4S, #1
    umlal v22.2D, v1.2S, v6.S[2]
    shl v10.4S, v5.4S, #1
    umlal2 v22.2D, v16.4S, v2.S[3]
    umlal v21.2D, v16.2S, v2.S[1]
    umov x7, v20.d[0]
    umov x24, v20.d[1]
    ext v14.16B, v3.16B, v4.16B, #4
    add x5, x7, x11
    umov x11, v26.d[1]
    ext v16.16B, v5.16B, v0.16B, #4
    add x17, x24, x5, lsr       #29
    umov x7, v22.d[1]
    bfi x6, x5, #32, #29
    str x6, [sp, #112]
    umov x24, v21.d[0]
    and x5, x17, #0x1fffffff
    umov x6, v21.d[1]
    lsr x17, x17, #29
    add x13, x24, x17
    umov x24, v22.d[0]
    umov x17, v26.d[0]
    add x6, x6, x13, lsr       #29
    bfi x5, x13, #32, #29
    str x5, [sp, #120]
    and x5, x6, #0x1fffffff
    lsr x6, x6, #29
    add x6, x17, x6
    bfi x5, x6, #32, #29
    add x11, x11, x6, lsr       #29
    str x5, [sp, #128]
    and x5, x11, #0x1fffffff
    lsr x6, x11, #29
    umull2 v12.2D, v4.4S, v6.S[0]
    add x6, x24, x6
    ushl v20.4S, v13.4S, v17.4S
    bfi x5, x6, #32, #29
    add x7, x7, x6, lsr         #29
    ushl v22.4S, v1.4S, v17.4S
    umull v31.2D, v4.2S, v6.S[0]
    str x5, [sp, #136]
    umull2 v19.2D, v3.4S, v6.S[0]
    lsr x6, x7, #29
    and x5, x7, #0x1fffffff
    umull v2.2D, v3.2S, v6.S[0]
    umlal2 v31.2D, v14.4S, v6.S[1]
    umlal v19.2D, v14.2S, v6.S[1]
    umlal v19.2D, v3.2S, v6.S[2]
    umlal2 v19.2D, v13.4S, v6.S[3]
    umlal2 v19.2D, v1.4S, v7.S[0]
    umlal v19.2D, v20.2S, v1.S[1]
    umlal2 v2.2D, v13.4S, v6.S[1]
    umlal2 v2.2D, v1.4S, v6.S[2]
    umlal v2.2D, v13.2S, v6.S[3]
    umov x24, v19.d[1]
    umlal v2.2D, v22.2S, v1.S[0]
    umov x21, v19.d[0]
    umlal2 v31.2D, v3.4S, v6.S[2]
    umlal v31.2D, v14.2S, v6.S[3]
    umlal v31.2D, v3.2S, v7.S[0]
    umlal2 v31.2D, v13.4S, v7.S[1]
    umov x7, v2.d[0]
    umlal2 v31.2D, v22.4S, v1.S[2]
    umov x11, v2.d[1]
    add x6, x7, x6
    umlal v12.2D, v15.2S, v6.S[1]
    umlal v12.2D, v4.2S, v6.S[2]
    add x11, x11, x6, lsr       #29
    bfi x5, x6, #32, #29
    umlal2 v12.2D, v14.4S, v6.S[3]
    str x5, [sp, #144]
    umov x7, v31.d[0]
    umlal2 v12.2D, v3.4S, v7.S[0]
    lsr x6, x11, #29
    umlal v12.2D, v14.2S, v7.S[1]
    add x6, x21, x6
    umlal v12.2D, v3.2S, v7.S[2]
    and x5, x11, #0x1fffffff
    add x11, x24, x6, lsr       #29
    umlal2 v12.2D, v20.4S, v1.S[3]
    bfi x5, x6, #32, #29
    lsr x6, x11, #29
    str x5, [sp, #152]
    umov x24, v31.d[1]
    add x6, x7, x6
    and x5, x11, #0x1fffffff
    add x7, x24, x6, lsr       #29
    umov x24, v12.d[0]
    umull2 v21.2D, v5.4S, v6.S[0]
    lsr x12, x7, #29
    bfi x5, x6, #32, #29
    str x5, [sp, #160]
    umull v2.2D, v11.2S, v6.S[1]
    ushl v22.4S, v3.4S, v17.4S
    and x11, x7, #0x1fffffff
    umull v26.2D, v5.2S, v6.S[0]
    ushl v13.4S, v14.4S, v17.4S
    add x6, x24, x12
    umull v1.2D, v0.2S, v6.S[0]
    bfi x11, x6, #32, #29
    umov x7, v12.d[1]
    str x11, [sp, #168]
    umlal v21.2D, v16.2S, v6.S[1]
    add x7, x7, x6, lsr       #29
    umlal2 v26.2D, v15.4S, v6.S[1]
    umlal2 v26.2D, v4.4S, v6.S[2]
    and x5, x7, #0x1fffffff
    umlal v26.2D, v15.2S, v6.S[3]
    umlal v26.2D, v4.2S, v7.S[0]
    lsr x6, x7, #29
    umlal2 v26.2D, v14.4S, v7.S[1]
    umlal2 v26.2D, v3.4S, v7.S[2]
    umlal v26.2D, v14.2S, v7.S[3]
    umlal v26.2D, v22.2S, v3.S[0]
    umlal v21.2D, v5.2S, v6.S[2]
    umlal2 v21.2D, v15.4S, v6.S[3]
    umlal2 v21.2D, v4.4S, v7.S[0]
    umov x24, v26.d[0]
    umlal v21.2D, v15.2S, v7.S[1]
    umov x7, v26.d[1]
    umlal v21.2D, v4.2S, v7.S[2]
    add x6, x24, x6
    umlal2 v21.2D, v14.4S, v7.S[3]
    umlal2 v21.2D, v3.4S, v8.S[0]
    add x7, x7, x6, lsr       #29
    bfi x5, x6, #32, #29
    str x5, [sp, #176]
    umlal v21.2D, v13.2S, v3.S[1]
    and x5, x7, #0x1fffffff
    lsr x6, x7, #29
    umlal2 v1.2D, v16.4S, v6.S[1]
    umlal2 v1.2D, v5.4S, v6.S[2]
    umlal v1.2D, v16.2S, v6.S[3]
    umov x24, v21.d[0]
    umlal v1.2D, v5.2S, v7.S[0]
    umov x7, v21.d[1]
    umlal2 v1.2D, v15.4S, v7.S[1]
    add x6, x24, x6
    umlal2 v1.2D, v4.4S, v7.S[2]
    add x7, x7, x6, lsr       #29
    umlal v1.2D, v15.2S, v7.S[3]
    bfi x5, x6, #32, #29
    ldr d31, [sp, #120]
    and x8, x7, #0x1fffffff
    umlal v1.2D, v4.2S, v8.S[0]
    ldr d26, [sp, #112]
    umlal2 v1.2D, v14.4S, v8.S[1]
    lsr x6, x7, #29
    str x5, [sp, #184]
    ldr d12, [sp, #128]
    umlal2 v1.2D, v22.4S, v3.S[2]
    umlal v2.2D, v0.2S, v6.S[2]
    umlal v1.2D, v26.2S, v18.2S
    umlal2 v2.2D, v16.4S, v6.S[3]
    umlal2 v2.2D, v5.4S, v7.S[0]
    umlal v2.2D, v16.2S, v7.S[1]
    umlal v2.2D, v5.2S, v7.S[2]
    umov x7, v1.d[0]
    umov x24, v1.d[1]
    umull v1.2D, v11.2S, v6.S[3]
    add x6, x7, x6
    umlal2 v2.2D, v15.4S, v7.S[3]
    ushl v6.4S, v15.4S, v17.4S
    bfi x8, x6, #32, #29
    add x5, x24, x6, lsr       #29
    umlal2 v2.2D, v4.4S, v8.S[0]
    str x8, [sp, #192]
    umlal v1.2D, v0.2S, v7.S[0]
    and x6, x5, #0x1fffffff
    lsr x5, x5, #29
    umlal2 v1.2D, v16.4S, v7.S[1]
    umlal2 v1.2D, v5.4S, v7.S[2]
    umlal v1.2D, v16.2S, v7.S[3]
    umlal v1.2D, v5.2S, v8.S[0]
    umlal2 v1.2D, v15.4S, v8.S[1]
    umlal v2.2D, v15.2S, v8.S[1]
    umlal v2.2D, v4.2S, v8.S[2]
    umlal2 v2.2D, v13.4S, v3.S[3]
    umlal v2.2D, v31.2S, v18.2S
    umull v3.2D, v11.2S, v7.S[1]
    umlal2 v1.2D, v4.4S, v8.S[2]
    umlal v1.2D, v15.2S, v8.S[3]
    umov x7, v2.d[0]
    umlal v3.2D, v0.2S, v7.S[2]
    umov x21, v2.d[1]
    umlal2 v3.2D, v16.4S, v7.S[3]
    add x5, x7, x5
    ushl v2.4S, v4.4S, v17.4S
    umlal2 v3.2D, v5.4S, v8.S[0]
    add x8, x5, x21, lsl       #29
    umlal v3.2D, v16.2S, v8.S[1]
    add x5, x21, x5, lsr       #29
    umlal v1.2D, v2.2S, v4.S[0]
    bfi x6, x8, #29, #35
    umlal v1.2D, v12.2S, v18.2S
    lsr x5, x5, #29
    umull v12.2D, v11.2S, v8.S[1]
    umov x24, v1.d[1]
    lsr x7, x8, #35
    ldr d13, [sp, #152]
    umov x13, v1.d[0]
    ldr d22, [sp, #144]
    ldr d29, [sp, #136]
    umull v26.2D, v11.2S, v7.S[3]
    umlal v3.2D, v5.2S, v8.S[2]
    add x5, x13, x5
    umlal2 v3.2D, v15.4S, v8.S[3]
    add x23, x5, x24, lsl       #29
    umlal2 v3.2D, v4.4S, v9.S[0]
    umlal v3.2D, v6.2S, v4.S[1]
    add x5, x24, x5, lsr       #29
    lsr x8, x23, #41
    bfi x7, x23, #23, #41
    umlal v3.2D, v29.2S, v18.2S
    lsr x5, x5, #29
    umlal v26.2D, v0.2S, v8.S[0]
    umlal2 v26.2D, v16.4S, v8.S[1]
    umlal2 v26.2D, v5.4S, v8.S[2]
    umlal v26.2D, v16.2S, v8.S[3]
    umov x9, v3.d[0]
    umov x19, v3.d[1]
    umlal v26.2D, v5.2S, v9.S[0]
    umlal2 v26.2D, v15.4S, v9.S[1]
    add x5, x9, x5
    add x12, x5, x19, lsl       #29
    umlal2 v26.2D, v2.4S, v4.S[2]
    add x21, x19, x5, lsr       #29
    umlal v26.2D, v22.2S, v18.2S
    bfi x8, x12, #17, #47
    lsr x9, x12, #47
    umlal v12.2D, v0.2S, v8.S[2]
    umlal2 v12.2D, v16.4S, v8.S[3]
    lsr x5, x21, #29
    umlal2 v12.2D, v5.4S, v9.S[0]
    umlal v12.2D, v16.2S, v9.S[1]
    umov x10, v26.d[0]
    umlal v12.2D, v5.2S, v9.S[2]
    add x5, x10, x5
    umov x10, v26.d[1]
    umlal2 v12.2D, v6.4S, v4.S[3]
    umlal v12.2D, v13.2S, v18.2S
    umull v1.2D, v11.2S, v8.S[3]
    add x11, x5, x10, lsl       #29
    add x14, x10, x5, lsr       #29
    bfi x9, x11, #11, #53
    umlal v1.2D, v0.2S, v9.S[0]
    umov x13, v12.d[0]
    lsr x10, x11, #53
    umlal2 v1.2D, v16.4S, v9.S[1]
    umov x11, v12.d[1]
    lsr x22, x14, #29
    ldr d12, [sp, #168]
    umull v3.2D, v11.2S, v9.S[1]
    ldr d6, [sp, #160]
    add x12, x13, x22
    add x5, x11, x12, lsr         #29
    ldr d13, [sp, #184]
    ushl v2.4S, v5.4S, v17.4S
    umlal2 v1.2D, v5.4S, v9.S[2]
    add x12, x12, x11, lsl         #29
    ldr d8, [sp, #176]
    ushl v4.4S, v16.4S, v17.4S
    umlal v1.2D, v16.2S, v9.S[3]
    lsr x5, x5, #29
    umlal v1.2D, v2.2S, v5.S[0]
    bfi x10, x12, #5, #58
    umlal v1.2D, v6.2S, v18.2S
    umull v15.2D, v11.2S, v9.S[3]
    umlal v3.2D, v0.2S, v9.S[2]
    umlal2 v3.2D, v16.4S, v9.S[3]
    umov x11, v1.d[0]
    umlal2 v3.2D, v5.4S, v10.S[0]
    umov x23, v1.d[1]
    umlal v3.2D, v4.2S, v5.S[1]
    add x21, x11, x5
    umlal v3.2D, v12.2S, v18.2S
    add x12, x21, x23, lsl       #29
    umlal v15.2D, v0.2S, v10.S[0]
    add x20, x23, x21, lsr       #29
    umlal2 v15.2D, v16.4S, v10.S[1]
    bfi x10, x12, #63, #1
    umull v22.2D, v11.2S, v10.S[1]
    lsr x11, x12, #1
    umov x19, v3.d[0]
    umlal2 v15.2D, v2.4S, v5.S[2]
    lsr x23, x20, #29
    umov x13, v3.d[1]
    umlal v15.2D, v8.2S, v18.2S
    add x17, x19, x23
    umlal v22.2D, v0.2S, v10.S[2]
    umlal2 v22.2D, v4.4S, v5.S[3]
    add x21, x17, x13, lsl       #29
    umlal v22.2D, v13.2S, v18.2S
    add x22, x13, x17, lsr       #29
    bfi x11, x21, #57, #7
    lsr x12, x21, #7
    umov x13, v15.d[0]
    umov x17, v15.d[1]
    lsr x20, x22, #29
    add x5, x13, x20
    umov x24, v22.d[0]
    add x21, x17, x5, lsr       #29
    umov x14, v22.d[1]
    add x23, x5, x17, lsl       #29
    lsr x5, x21, #29
    umull v1.2D, v11.2S, v10.S[3]
    ldr d13, [sp, #192]
    ushl v8.4S, v11.4S, v17.4S
    extr x22, x10, x9, #31
    extr x10, x11, x10, #31
    ushl v2.4S, v0.4S, v17.4S
    bfi x12, x23, #51, #13
    extr x11, x12, x11, #31
    add x19, x24, x5
    umull v12.2D, v8.2S, v0.S[1]
    add x15, x14, x19, lsr         #29
    umlal v1.2D, v2.2S, v0.S[0]
    movz x20, #317
    and x24, x6, #0x7fffffff
    extr x17, x8, x7, #31
    umlal v1.2D, v13.2S, v18.2S
    lsr x5, x15, #29
    extr x6, x7, x6, #31
    umov x16, v12.d[0]
    extr x21, x9, x8, #31
    add x19, x19, x14, lsl         #29
    lsr x13, x23, #13
    umov x15, v1.d[0]
    and x3, x6, x17
    umov x23, v1.d[1]
    bfi x13, x19, #45, #19
    extr x12, x13, x12, #31
    add x15, x15, x5
    mul x20, x24, x20
    and x3, x3, x21
    add x24, x15, x23, lsl       #29
    lsr x14, x19, #19
    and x3, x3, x22
    add x5, x23, x15, lsr       #29
    and x3, x3, x10
    bfi x14, x24, #39, #25
    extr x13, x14, x13, #31
    lsr x5, x5, #29
    and x3, x3, x11
    add x5, x16, x5
    lsr x15, x24, #25
    bfi x15, x5, #33, #31
    extr x14, x15, x14, #31
    lsr x7, x5, #31
    extr x5, x7, x15, #31
    and x3, x3, x12
    and x3, x3, x13
    add x5, x5, x20, lsl       #21
    and x3, x3, x14
    adds x3, x3, #1
    movz x3, #5072, lsl #48
    adc x4, x5, xzr
    subs x4, x4, x3
    csel x5, x4, x5, cs
    adcs x6, x6, xzr
    str x6, [x0, #0]
    adcs x7, x17, xzr
    str x7, [x0, #8]
    adcs x6, x21, xzr
    str x6, [x0, #16]
    adcs x6, x22, xzr
    str x6, [x0, #24]
    adcs x6, x10, xzr
    str x6, [x0, #32]
    adcs x6, x11, xzr
    str x6, [x0, #40]
    adcs x6, x12, xzr
    str x6, [x0, #48]
    adcs x6, x13, xzr
    str x6, [x0, #56]
    adc x6, x14, xzr
    str x6, [x0, #64]
    str x5, [x0, #72]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #208
    ret
#if defined(__ELF__)
.size CDECL(fp_sqr), .-CDECL(fp_sqr)
#endif

// gf/317t2p628m1/fp2/montmul/ucano_ucano/single/opt/__9.opt.39031e79ff93562e.s
// SHA-256 39031e79ff93562eb30bc00833a54363a793545608efa82e7956512165761194
// Stack frame: 1136 bytes.
.p2align 4
.global CDECL(fp2_mul)
#if defined(__ELF__)
.type CDECL(fp2_mul), %function
#endif
CDECL(fp2_mul):
    sub sp, sp, #1136
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Save the left imaginary coefficient and both signed left combinations.
    mvni v0.4S, #224, lsl #24
    ldr d1, [x1, #0]
    ldr d2, [x1, #7]
    ldr d3, [x1, #21]
    ushr v2.2D, v2.2D, #2
    zip1 v1.2D, v1.2D, v2.2D
    ushr v3.2D, v3.2D, #6
    ushr v2.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v2.4S
    ldr d2, [x1, #14]
    and v1.16B, v1.16B, v0.16B
    ushr v2.2D, v2.2D, #4
    zip1 v2.2D, v2.2D, v3.2D
    ushr v3.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v3.4S
    and v2.16B, v2.16B, v0.16B
    ldr d3, [x1, #29]
    ldr d4, [x1, #36]
    ushr v4.2D, v4.2D, #2
    zip1 v3.2D, v3.2D, v4.2D
    ushr v4.2D, v3.2D, #29
    trn1 v3.4S, v3.4S, v4.4S
    and v3.16B, v3.16B, v0.16B
    ldr d4, [x1, #43]
    ldr d5, [x1, #50]
    ushr v4.2D, v4.2D, #4
    ushr v5.2D, v5.2D, #6
    ldr d6, [x1, #65]
    zip1 v4.2D, v4.2D, v5.2D
    ldr x5, [x1, #72]
    ushr v5.2D, v4.2D, #29
    ushr v6.2D, v6.2D, #2
    trn1 v4.4S, v4.4S, v5.4S
    ldr d5, [x1, #58]
    ubfx x6, x5, #4, #29
    and v4.16B, v4.16B, v0.16B
    lsr x5, x5, #33
    bfi x6, x5, #32, #29
    zip1 v5.2D, v5.2D, v6.2D
    ushr v6.2D, v5.2D, #29
    trn1 v5.4S, v5.4S, v6.4S
    and v0.16B, v5.16B, v0.16B
    movi v5.16B, #0
    ins v5.d[0], x6
    mvni v6.4S, #224, lsl #24
    ldr d7, [x1, #80]
    ldr d8, [x1, #87]
    ushr v8.2D, v8.2D, #2
    zip1 v7.2D, v7.2D, v8.2D
    ushr v8.2D, v7.2D, #29
    trn1 v7.4S, v7.4S, v8.4S
    and v7.16B, v7.16B, v6.16B
    ldr d8, [x1, #94]
    ldr d9, [x1, #101]
    ldr d10, [x1, #116]
    ushr v8.2D, v8.2D, #4
    ushr v9.2D, v9.2D, #6
    ushr v10.2D, v10.2D, #2
    zip1 v8.2D, v8.2D, v9.2D
    ushr v9.2D, v8.2D, #29
    trn1 v8.4S, v8.4S, v9.4S
    ldr d9, [x1, #109]
    and v8.16B, v8.16B, v6.16B
    zip1 v9.2D, v9.2D, v10.2D
    ushr v10.2D, v9.2D, #29
    trn1 v9.4S, v9.4S, v10.4S
    ldr d10, [x1, #123]
    and v9.16B, v9.16B, v6.16B
    ldr d11, [x1, #130]
    ushr v10.2D, v10.2D, #4
    ushr v11.2D, v11.2D, #6
    zip1 v10.2D, v10.2D, v11.2D
    ushr v11.2D, v10.2D, #29
    trn1 v10.4S, v10.4S, v11.4S
    and v10.16B, v10.16B, v6.16B
    ldr d11, [x1, #138]
    ldr d12, [x1, #145]
    ushr v12.2D, v12.2D, #2
    zip1 v11.2D, v11.2D, v12.2D
    str q8, [sp, #672]
    ldr x5, [x1, #152]
    sub v12.4S, v1.4S, v7.4S
    str q7, [sp, #656]
    add v1.4S, v1.4S, v7.4S
    str q12, [sp, #464]
    ushr v12.2D, v11.2D, #29
    str q1, [sp, #560]
    trn1 v11.4S, v11.4S, v12.4S
    ubfx x6, x5, #4, #29
    lsr x5, x5, #33
    bfi x6, x5, #32, #29
    and v6.16B, v11.16B, v6.16B
    movi v11.16B, #0
    ins v11.d[0], x6
    sub v1.4S, v2.4S, v8.4S
    str q1, [sp, #480]
    add v1.4S, v2.4S, v8.4S
    str q1, [sp, #576]
    str q9, [sp, #688]
    sub v1.4S, v3.4S, v9.4S
    str q1, [sp, #496]
    add v1.4S, v3.4S, v9.4S
    str q1, [sp, #592]
    str q10, [sp, #704]
    sub v1.4S, v0.4S, v6.4S
    add v0.4S, v0.4S, v6.4S
    str q11, [sp, #736]
    str q6, [sp, #720]
    str q0, [sp, #624]
    add v0.4S, v5.4S, v11.4S
    str q1, [sp, #528]
    add v1.4S, v4.4S, v10.4S
    str q0, [sp, #640]
    sub v0.4S, v5.4S, v11.4S
    str q1, [sp, #608]
    sub v1.4S, v4.4S, v10.4S
    str q0, [sp, #544]
    str q1, [sp, #512]

// Save the two right coefficients and their signed difference.
    mvni v0.4S, #224, lsl #24
    ldr d1, [x2, #0]
    ldr d2, [x2, #7]
    ldr d3, [x2, #21]
    ushr v2.2D, v2.2D, #2
    zip1 v1.2D, v1.2D, v2.2D
    ushr v3.2D, v3.2D, #6
    ushr v2.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v2.4S
    ldr d2, [x2, #14]
    and v1.16B, v1.16B, v0.16B
    ushr v2.2D, v2.2D, #4
    zip1 v2.2D, v2.2D, v3.2D
    ushr v3.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v3.4S
    and v2.16B, v2.16B, v0.16B
    ldr d3, [x2, #29]
    ldr d4, [x2, #36]
    ushr v4.2D, v4.2D, #2
    zip1 v3.2D, v3.2D, v4.2D
    ushr v4.2D, v3.2D, #29
    trn1 v3.4S, v3.4S, v4.4S
    and v3.16B, v3.16B, v0.16B
    ldr d4, [x2, #43]
    ldr d5, [x2, #50]
    ushr v4.2D, v4.2D, #4
    ushr v5.2D, v5.2D, #6
    ldr d6, [x2, #65]
    zip1 v4.2D, v4.2D, v5.2D
    ldr x5, [x2, #72]
    ushr v5.2D, v4.2D, #29
    ushr v6.2D, v6.2D, #2
    trn1 v4.4S, v4.4S, v5.4S
    ldr d5, [x2, #58]
    ubfx x6, x5, #4, #29
    and v4.16B, v4.16B, v0.16B
    zip1 v5.2D, v5.2D, v6.2D
    ushr v6.2D, v5.2D, #29
    trn1 v5.4S, v5.4S, v6.4S
    and v0.16B, v5.16B, v0.16B
    lsr x5, x5, #33
    bfi x6, x5, #32, #29
    movi v5.16B, #0
    ins v5.d[0], x6
    mvni v6.4S, #224, lsl #24
    ldr d7, [x2, #80]
    ldr d8, [x2, #87]
    ushr v8.2D, v8.2D, #2
    zip1 v7.2D, v7.2D, v8.2D
    ushr v8.2D, v7.2D, #29
    ldr d10, [x2, #116]
    ldr d9, [x2, #101]
    trn1 v7.4S, v7.4S, v8.4S
    ldr d8, [x2, #94]
    ushr v9.2D, v9.2D, #6
    ushr v10.2D, v10.2D, #2
    ushr v8.2D, v8.2D, #4
    and v7.16B, v7.16B, v6.16B
    zip1 v8.2D, v8.2D, v9.2D
    ushr v9.2D, v8.2D, #29
    trn1 v8.4S, v8.4S, v9.4S
    ldr d9, [x2, #109]
    and v8.16B, v8.16B, v6.16B
    zip1 v9.2D, v9.2D, v10.2D
    ushr v10.2D, v9.2D, #29
    trn1 v9.4S, v9.4S, v10.4S
    and v9.16B, v9.16B, v6.16B
    ldr d10, [x2, #123]
    ldr d11, [x2, #130]
    ushr v10.2D, v10.2D, #4
    ushr v11.2D, v11.2D, #6
    zip1 v10.2D, v10.2D, v11.2D
    ushr v11.2D, v10.2D, #29
    trn1 v10.4S, v10.4S, v11.4S
    str q1, [sp, #752]
    ldr d12, [x2, #145]
    and v10.16B, v10.16B, v6.16B
    ldr x5, [x2, #152]
    ldr d11, [x2, #138]
    ushr v12.2D, v12.2D, #2
    ubfx x6, x5, #4, #29
    lsr x5, x5, #33
    bfi x6, x5, #32, #29
    zip1 v11.2D, v11.2D, v12.2D
    ushr v12.2D, v11.2D, #29
    trn1 v11.4S, v11.4S, v12.4S
    and v6.16B, v11.16B, v6.16B
    movi v11.16B, #0
    ins v11.d[0], x6
    str q7, [sp, #848]
    sub v1.4S, v1.4S, v7.4S
    str q1, [sp, #944]
    str q2, [sp, #768]
    str q8, [sp, #864]
    sub v1.4S, v2.4S, v8.4S
    str q1, [sp, #960]
    str q3, [sp, #784]
    str q9, [sp, #880]
    sub v1.4S, v3.4S, v9.4S
    str q5, [sp, #832]
    str q0, [sp, #816]
    sub v0.4S, v0.4S, v6.4S
    str q11, [sp, #928]
    str q1, [sp, #976]
    sub v1.4S, v4.4S, v10.4S
    str q10, [sp, #896]
    str q0, [sp, #1008]
    sub v0.4S, v5.4S, v11.4S
    str q4, [sp, #800]
    str q1, [sp, #992]
    str q6, [sp, #912]
    str q0, [sp, #1024]

// Keep the uncarried coefficients of a1 times the signed difference b0 minus b1.
    ldr q2, [sp, #672]
    ldr q7, [sp, #944]
    movi v13.16B, #0
    ldr q3, [sp, #688]
    ldr q1, [sp, #656]
    ldr q9, [sp, #976]
    ldr q6, [sp, #736]
    ldr q12, [sp, #1024]
    ldr q4, [sp, #704]
    smull v27.2D, v2.2S, v7.S[0]
    ext v15.16B, v2.16B, v3.16B, #4
    ldr q5, [sp, #720]
    smull2 v28.2D, v1.4S, v7.S[0]
    smull2 v19.2D, v2.4S, v7.S[0]
    ldr q10, [sp, #992]
    ext v14.16B, v1.16B, v2.16B, #4
    ldr q8, [sp, #960]
    smull v16.2D, v1.2S, v7.S[0]
    ext v0.16B, v6.16B, v13.16B, #4
    ldr q11, [sp, #1008]
    ext v13.16B, v13.16B, v1.16B, #12
    smlal2 v27.2D, v14.4S, v7.S[1]
    ext v17.16B, v4.16B, v5.16B, #4
    smlal v28.2D, v14.2S, v7.S[1]
    smlal v28.2D, v1.2S, v7.S[2]
    ext v18.16B, v5.16B, v6.16B, #4
    smlal v16.2D, v13.2S, v7.S[1]
    smlal v28.2D, v13.2S, v7.S[3]
    smlal2 v27.2D, v1.4S, v7.S[2]
    smlal v27.2D, v14.2S, v7.S[3]
    str q16, [sp, #112]
    smlal v27.2D, v1.2S, v8.S[0]
    ext v16.16B, v3.16B, v4.16B, #4
    str q28, [sp, #128]
    smlal v27.2D, v13.2S, v8.S[1]
    smlal v19.2D, v15.2S, v7.S[1]
    smlal v19.2D, v2.2S, v7.S[2]
    smlal2 v19.2D, v14.4S, v7.S[3]
    str q27, [sp, #144]
    smlal2 v19.2D, v1.4S, v8.S[0]
    smlal v19.2D, v14.2S, v8.S[1]
    smlal v19.2D, v1.2S, v8.S[2]
    smlal v19.2D, v13.2S, v8.S[3]
    str q19, [sp, #160]
    smull v24.2D, v3.2S, v7.S[0]
    smull v27.2D, v4.2S, v7.S[0]
    smull2 v28.2D, v3.4S, v7.S[0]
    smull2 v19.2D, v4.4S, v7.S[0]
    smlal2 v24.2D, v15.4S, v7.S[1]
    smlal2 v24.2D, v2.4S, v7.S[2]
    smlal v24.2D, v15.2S, v7.S[3]
    smlal v24.2D, v2.2S, v8.S[0]
    smlal2 v24.2D, v14.4S, v8.S[1]
    smlal2 v24.2D, v1.4S, v8.S[2]
    smlal v24.2D, v14.2S, v8.S[3]
    smlal v24.2D, v1.2S, v9.S[0]
    smlal v24.2D, v13.2S, v9.S[1]
    smlal2 v27.2D, v16.4S, v7.S[1]
    smlal v28.2D, v16.2S, v7.S[1]
    smlal v28.2D, v3.2S, v7.S[2]
    str q24, [sp, #176]
    smlal v19.2D, v17.2S, v7.S[1]
    smlal v19.2D, v4.2S, v7.S[2]
    smlal2 v28.2D, v15.4S, v7.S[3]
    smlal2 v28.2D, v2.4S, v8.S[0]
    smlal v28.2D, v15.2S, v8.S[1]
    smlal v28.2D, v2.2S, v8.S[2]
    smlal2 v28.2D, v14.4S, v8.S[3]
    smlal2 v28.2D, v1.4S, v9.S[0]
    smlal v28.2D, v14.2S, v9.S[1]
    smlal v28.2D, v1.2S, v9.S[2]
    smlal v28.2D, v13.2S, v9.S[3]
    smlal2 v27.2D, v3.4S, v7.S[2]
    smlal v27.2D, v16.2S, v7.S[3]
    smlal v27.2D, v3.2S, v8.S[0]
    str q28, [sp, #192]
    smlal2 v27.2D, v15.4S, v8.S[1]
    smlal2 v27.2D, v2.4S, v8.S[2]
    smlal v27.2D, v15.2S, v8.S[3]
    smlal v27.2D, v2.2S, v9.S[0]
    smlal2 v27.2D, v14.4S, v9.S[1]
    smlal2 v27.2D, v1.4S, v9.S[2]
    smlal v27.2D, v14.2S, v9.S[3]
    smlal v27.2D, v1.2S, v10.S[0]
    smlal v27.2D, v13.2S, v10.S[1]
    smlal2 v19.2D, v16.4S, v7.S[3]
    smlal2 v19.2D, v3.4S, v8.S[0]
    smlal v19.2D, v16.2S, v8.S[1]
    str q27, [sp, #208]
    smlal v19.2D, v3.2S, v8.S[2]
    smlal2 v19.2D, v15.4S, v8.S[3]
    smlal2 v19.2D, v2.4S, v9.S[0]
    smlal v19.2D, v15.2S, v9.S[1]
    smlal v19.2D, v2.2S, v9.S[2]
    smlal2 v19.2D, v14.4S, v9.S[3]
    smlal2 v19.2D, v1.4S, v10.S[0]
    smull v27.2D, v5.2S, v7.S[0]
    smlal v19.2D, v14.2S, v10.S[1]
    smlal v19.2D, v1.2S, v10.S[2]
    smlal v19.2D, v13.2S, v10.S[3]
    smlal2 v27.2D, v17.4S, v7.S[1]
    smlal2 v27.2D, v4.4S, v7.S[2]
    smlal v27.2D, v17.2S, v7.S[3]
    str q19, [sp, #224]
    smlal v27.2D, v4.2S, v8.S[0]
    smlal2 v27.2D, v16.4S, v8.S[1]
    smlal2 v27.2D, v3.4S, v8.S[2]
    smull2 v19.2D, v5.4S, v7.S[0]
    smull v24.2D, v6.2S, v7.S[0]
    smlal v27.2D, v16.2S, v8.S[3]
    smlal v27.2D, v3.2S, v9.S[0]
    smlal v19.2D, v18.2S, v7.S[1]
    smlal v19.2D, v5.2S, v7.S[2]
    smlal2 v19.2D, v17.4S, v7.S[3]
    smlal2 v19.2D, v4.4S, v8.S[0]
    smlal v19.2D, v17.2S, v8.S[1]
    smlal v19.2D, v4.2S, v8.S[2]
    smlal2 v19.2D, v16.4S, v8.S[3]
    smlal2 v19.2D, v3.4S, v9.S[0]
    smlal v19.2D, v16.2S, v9.S[1]
    smlal v19.2D, v3.2S, v9.S[2]
    smlal2 v19.2D, v15.4S, v9.S[3]
    smlal2 v19.2D, v2.4S, v10.S[0]
    smlal v19.2D, v15.2S, v10.S[1]
    smlal v19.2D, v2.2S, v10.S[2]
    smlal2 v19.2D, v14.4S, v10.S[3]
    smlal2 v19.2D, v1.4S, v11.S[0]
    smlal2 v27.2D, v15.4S, v9.S[1]
    smlal2 v27.2D, v2.4S, v9.S[2]
    smlal v27.2D, v15.2S, v9.S[3]
    smlal v27.2D, v2.2S, v10.S[0]
    smlal2 v27.2D, v14.4S, v10.S[1]
    smlal2 v27.2D, v1.4S, v10.S[2]
    smlal v27.2D, v14.2S, v10.S[3]
    smlal v27.2D, v1.2S, v11.S[0]
    smlal v27.2D, v13.2S, v11.S[1]
    smlal2 v24.2D, v18.4S, v7.S[1]
    smlal2 v24.2D, v5.4S, v7.S[2]
    smlal v24.2D, v18.2S, v7.S[3]
    str q27, [sp, #240]
    smlal v24.2D, v5.2S, v8.S[0]
    smlal2 v24.2D, v17.4S, v8.S[1]
    smlal2 v24.2D, v4.4S, v8.S[2]
    smlal v24.2D, v17.2S, v8.S[3]
    smlal v24.2D, v4.2S, v9.S[0]
    smlal2 v24.2D, v16.4S, v9.S[1]
    smlal2 v24.2D, v3.4S, v9.S[2]
    smlal v24.2D, v16.2S, v9.S[3]
    smlal v24.2D, v3.2S, v10.S[0]
    smlal2 v24.2D, v15.4S, v10.S[1]
    smlal2 v24.2D, v2.4S, v10.S[2]
    smlal v24.2D, v15.2S, v10.S[3]
    smlal v24.2D, v2.2S, v11.S[0]
    smlal2 v24.2D, v14.4S, v11.S[1]
    smlal2 v24.2D, v1.4S, v11.S[2]
    smlal v24.2D, v14.2S, v11.S[3]
    smlal v24.2D, v1.2S, v12.S[0]
    smlal v24.2D, v13.2S, v12.S[1]
    smlal v19.2D, v14.2S, v11.S[1]
    str q24, [sp, #272]
    smull v28.2D, v0.2S, v7.S[1]
    smlal v19.2D, v1.2S, v11.S[2]
    smull v23.2D, v0.2S, v7.S[3]
    smlal v28.2D, v6.2S, v7.S[2]
    smlal2 v28.2D, v18.4S, v7.S[3]
    smlal2 v28.2D, v5.4S, v8.S[0]
    smlal v28.2D, v18.2S, v8.S[1]
    smlal v28.2D, v5.2S, v8.S[2]
    smlal2 v28.2D, v17.4S, v8.S[3]
    smlal2 v28.2D, v4.4S, v9.S[0]
    smlal v28.2D, v17.2S, v9.S[1]
    smlal v28.2D, v4.2S, v9.S[2]
    smlal2 v28.2D, v16.4S, v9.S[3]
    smlal2 v28.2D, v3.4S, v10.S[0]
    smlal v28.2D, v16.2S, v10.S[1]
    smlal v28.2D, v3.2S, v10.S[2]
    smlal2 v28.2D, v15.4S, v10.S[3]
    smlal2 v28.2D, v2.4S, v11.S[0]
    smlal v28.2D, v15.2S, v11.S[1]
    smlal v28.2D, v2.2S, v11.S[2]
    smlal2 v28.2D, v14.4S, v11.S[3]
    smlal2 v28.2D, v1.4S, v12.S[0]
    smlal v28.2D, v14.2S, v12.S[1]
    smull v1.2D, v0.2S, v8.S[1]
    smlal v23.2D, v6.2S, v8.S[0]
    smlal v19.2D, v13.2S, v11.S[3]
    str q28, [sp, #288]
    smlal v1.2D, v6.2S, v8.S[2]
    smlal2 v1.2D, v18.4S, v8.S[3]
    smlal2 v1.2D, v5.4S, v9.S[0]
    str q19, [sp, #256]
    smlal v1.2D, v18.2S, v9.S[1]
    smlal v1.2D, v5.2S, v9.S[2]
    smlal2 v23.2D, v18.4S, v8.S[1]
    smlal2 v23.2D, v5.4S, v8.S[2]
    smlal v23.2D, v18.2S, v8.S[3]
    smlal v23.2D, v5.2S, v9.S[0]
    smlal2 v23.2D, v17.4S, v9.S[1]
    smlal2 v23.2D, v4.4S, v9.S[2]
    smlal v23.2D, v17.2S, v9.S[3]
    smlal v23.2D, v4.2S, v10.S[0]
    smlal2 v23.2D, v16.4S, v10.S[1]
    smlal2 v23.2D, v3.4S, v10.S[2]
    smlal v23.2D, v16.2S, v10.S[3]
    smlal v23.2D, v3.2S, v11.S[0]
    smlal2 v23.2D, v15.4S, v11.S[1]
    smlal2 v23.2D, v2.4S, v11.S[2]
    smlal v23.2D, v15.2S, v11.S[3]
    smlal v23.2D, v2.2S, v12.S[0]
    smlal2 v23.2D, v14.4S, v12.S[1]
    smlal2 v1.2D, v17.4S, v9.S[3]
    smlal2 v1.2D, v4.4S, v10.S[0]
    str q23, [sp, #304]
    smull v22.2D, v0.2S, v9.S[1]
    smull v14.2D, v0.2S, v8.S[3]
    smlal v1.2D, v17.2S, v10.S[1]
    smlal v22.2D, v6.2S, v9.S[2]
    smlal2 v22.2D, v18.4S, v9.S[3]
    smlal2 v22.2D, v5.4S, v10.S[0]
    smlal v22.2D, v18.2S, v10.S[1]
    smlal v22.2D, v5.2S, v10.S[2]
    smlal2 v22.2D, v17.4S, v10.S[3]
    smlal2 v22.2D, v4.4S, v11.S[0]
    smlal v22.2D, v17.2S, v11.S[1]
    smlal v22.2D, v4.2S, v11.S[2]
    smlal2 v22.2D, v16.4S, v11.S[3]
    smlal2 v22.2D, v3.4S, v12.S[0]
    smlal v22.2D, v16.2S, v12.S[1]
    smlal v1.2D, v4.2S, v10.S[2]
    smlal2 v1.2D, v16.4S, v10.S[3]
    smlal2 v1.2D, v3.4S, v11.S[0]
    str q22, [sp, #352]
    smlal v1.2D, v16.2S, v11.S[1]
    smlal v1.2D, v3.2S, v11.S[2]
    smlal2 v1.2D, v15.4S, v11.S[3]
    smlal2 v1.2D, v2.4S, v12.S[0]
    smlal v1.2D, v15.2S, v12.S[1]
    smlal v14.2D, v6.2S, v9.S[0]
    smlal2 v14.2D, v18.4S, v9.S[1]
    smlal2 v14.2D, v5.4S, v9.S[2]
    str q1, [sp, #320]
    smull v1.2D, v0.2S, v9.S[3]
    smlal v14.2D, v18.2S, v9.S[3]
    smlal v14.2D, v5.2S, v10.S[0]
    smlal2 v14.2D, v17.4S, v10.S[1]
    smlal2 v14.2D, v4.4S, v10.S[2]
    smlal v14.2D, v17.2S, v10.S[3]
    smlal v14.2D, v4.2S, v11.S[0]
    smlal2 v14.2D, v16.4S, v11.S[1]
    smlal2 v14.2D, v3.4S, v11.S[2]
    smlal v14.2D, v16.2S, v11.S[3]
    smlal v14.2D, v3.2S, v12.S[0]
    smlal2 v14.2D, v15.4S, v12.S[1]
    smlal v1.2D, v6.2S, v10.S[0]
    smlal2 v1.2D, v18.4S, v10.S[1]
    smlal2 v1.2D, v5.4S, v10.S[2]
    str q14, [sp, #336]
    smlal v1.2D, v18.2S, v10.S[3]
    smlal v1.2D, v5.2S, v11.S[0]
    smlal2 v1.2D, v17.4S, v11.S[1]
    smlal2 v1.2D, v4.4S, v11.S[2]
    smlal v1.2D, v17.2S, v11.S[3]
    smlal v1.2D, v4.2S, v12.S[0]
    smlal2 v1.2D, v16.4S, v12.S[1]
    str q1, [sp, #368]
    smull v1.2D, v0.2S, v10.S[1]
    smlal v1.2D, v6.2S, v10.S[2]
    smlal2 v1.2D, v18.4S, v10.S[3]
    smlal2 v1.2D, v5.4S, v11.S[0]
    smlal v1.2D, v18.2S, v11.S[1]
    smlal v1.2D, v5.2S, v11.S[2]
    smlal2 v1.2D, v17.4S, v11.S[3]
    smlal2 v1.2D, v4.4S, v12.S[0]
    smlal v1.2D, v17.2S, v12.S[1]
    smull v30.2D, v0.2S, v10.S[3]
    smull v14.2D, v0.2S, v12.S[1]
    smull v21.2D, v0.2S, v11.S[1]
    str q1, [sp, #384]
    smlal v30.2D, v6.2S, v11.S[0]
    smlal2 v30.2D, v18.4S, v11.S[1]
    smlal2 v30.2D, v5.4S, v11.S[2]
    str q14, [sp, #448]
    smlal v30.2D, v18.2S, v11.S[3]
    smlal v30.2D, v5.2S, v12.S[0]
    smlal2 v30.2D, v17.4S, v12.S[1]
    smull v14.2D, v0.2S, v11.S[3]
    smlal v21.2D, v6.2S, v11.S[2]
    smlal2 v21.2D, v18.4S, v11.S[3]
    str q30, [sp, #400]
    smlal2 v21.2D, v5.4S, v12.S[0]
    smlal v14.2D, v6.2S, v12.S[0]
    smlal v21.2D, v18.2S, v12.S[1]
    smlal2 v14.2D, v18.4S, v12.S[1]
    str q21, [sp, #416]
    str q14, [sp, #432]

// Carry and reduce the signed real product within one region.
    ldr q21, [sp, #128]
    ldr q1, [sp, #464]
    mov x6, #0
    movi v0.16B, #0
    movz x5, #317, lsl #48
    ldr q7, [sp, #752]
    mov x7, #0
    ldr q20, [sp, #112]
    ldr q2, [sp, #480]
    ldr q12, [sp, #832]
    ldr q6, [sp, #544]
    ldr q8, [sp, #768]
    ext v13.16B, v0.16B, v1.16B, #12
    ldr q5, [sp, #528]
    ldr q4, [sp, #512]
    smlal v20.2D, v1.2S, v7.S[0]
    ext v14.16B, v1.16B, v2.16B, #4
    smlal v20.2D, v13.2S, v7.S[1]
    ldr q3, [sp, #496]
    ext v0.16B, v6.16B, v0.16B, #4
    ldr q11, [sp, #816]
    smlal2 v21.2D, v1.4S, v7.S[0]
    ext v18.16B, v5.16B, v6.16B, #4
    smlal v21.2D, v14.2S, v7.S[1]
    ldr q10, [sp, #800]
    ext v17.16B, v4.16B, v5.16B, #4
    ldr q9, [sp, #784]
    smlal v21.2D, v1.2S, v7.S[2]
    ext v16.16B, v3.16B, v4.16B, #4
    umov x8, v20.d[0]
    ext v15.16B, v2.16B, v3.16B, #4
    smlal v21.2D, v13.2S, v7.S[3]
    add x6, x8, x6
    umov x8, v20.d[1]
    bfi x7, x6, #32, #29
    str x7, [sp, #1040]
    add x8, x8, x6, asr       #29
    movz x6, #2536, lsl #16
    dup v19.2S, w6
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, asr       #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1048]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    ldr q20, [sp, #144]
    smlal v20.2D, v2.2S, v7.S[0]
    smlal2 v20.2D, v14.4S, v7.S[1]
    smlal2 v20.2D, v1.4S, v7.S[2]
    smlal v20.2D, v14.2S, v7.S[3]
    smlal v20.2D, v1.2S, v8.S[0]
    smlal v20.2D, v13.2S, v8.S[1]
    ldr q21, [sp, #160]
    smlal2 v21.2D, v2.4S, v7.S[0]
    smlal v21.2D, v15.2S, v7.S[1]
    smlal v21.2D, v2.2S, v7.S[2]
    smlal2 v21.2D, v14.4S, v7.S[3]
    smlal2 v21.2D, v1.4S, v8.S[0]
    smlal v21.2D, v14.2S, v8.S[1]
    smlal v21.2D, v1.2S, v8.S[2]
    smlal v21.2D, v13.2S, v8.S[3]
    umov x8, v20.d[0]
    add x7, x8, x7
    umov x8, v20.d[1]
    add x8, x8, x7, asr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1056]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, asr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1064]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    ldr q20, [sp, #176]
    smlal v20.2D, v3.2S, v7.S[0]
    smlal2 v20.2D, v15.4S, v7.S[1]
    smlal2 v20.2D, v2.4S, v7.S[2]
    smlal v20.2D, v15.2S, v7.S[3]
    smlal v20.2D, v2.2S, v8.S[0]
    smlal2 v20.2D, v14.4S, v8.S[1]
    smlal2 v20.2D, v1.4S, v8.S[2]
    smlal v20.2D, v14.2S, v8.S[3]
    smlal v20.2D, v1.2S, v9.S[0]
    smlal v20.2D, v13.2S, v9.S[1]
    ldr q21, [sp, #192]
    smlal2 v21.2D, v3.4S, v7.S[0]
    smlal v21.2D, v16.2S, v7.S[1]
    smlal v21.2D, v3.2S, v7.S[2]
    smlal2 v21.2D, v15.4S, v7.S[3]
    smlal2 v21.2D, v2.4S, v8.S[0]
    smlal v21.2D, v15.2S, v8.S[1]
    smlal v21.2D, v2.2S, v8.S[2]
    smlal2 v21.2D, v14.4S, v8.S[3]
    smlal2 v21.2D, v1.4S, v9.S[0]
    smlal v21.2D, v14.2S, v9.S[1]
    smlal v21.2D, v1.2S, v9.S[2]
    smlal v21.2D, v13.2S, v9.S[3]
    umov x8, v20.d[0]
    add x7, x8, x7
    umov x8, v20.d[1]
    add x8, x8, x7, asr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1072]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, asr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1080]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    ldr q20, [sp, #208]
    ldr q21, [sp, #224]
    smlal v20.2D, v4.2S, v7.S[0]
    smlal2 v20.2D, v16.4S, v7.S[1]
    smlal2 v20.2D, v3.4S, v7.S[2]
    smlal v20.2D, v16.2S, v7.S[3]
    smlal v20.2D, v3.2S, v8.S[0]
    smlal2 v20.2D, v15.4S, v8.S[1]
    smlal2 v20.2D, v2.4S, v8.S[2]
    smlal v20.2D, v15.2S, v8.S[3]
    smlal v20.2D, v2.2S, v9.S[0]
    smlal2 v20.2D, v14.4S, v9.S[1]
    smlal2 v20.2D, v1.4S, v9.S[2]
    smlal v20.2D, v14.2S, v9.S[3]
    smlal v20.2D, v1.2S, v10.S[0]
    smlal v20.2D, v13.2S, v10.S[1]
    smlal2 v21.2D, v4.4S, v7.S[0]
    smlal v21.2D, v17.2S, v7.S[1]
    smlal v21.2D, v4.2S, v7.S[2]
    umov x8, v20.d[0]
    smlal2 v21.2D, v16.4S, v7.S[3]
    smlal2 v21.2D, v3.4S, v8.S[0]
    add x7, x8, x7
    smlal v21.2D, v16.2S, v8.S[1]
    umov x8, v20.d[1]
    bfi x6, x7, #32, #29
    smlal v21.2D, v3.2S, v8.S[2]
    str x6, [sp, #1088]
    smlal2 v21.2D, v15.4S, v8.S[3]
    add x8, x8, x7, asr       #29
    smlal2 v21.2D, v2.4S, v9.S[0]
    smlal v21.2D, v15.2S, v9.S[1]
    and x6, x8, #0x1fffffff
    smlal v21.2D, v2.2S, v9.S[2]
    asr x7, x8, #29
    smlal2 v21.2D, v14.4S, v9.S[3]
    smlal2 v21.2D, v1.4S, v10.S[0]
    smlal v21.2D, v14.2S, v10.S[1]
    smlal v21.2D, v1.2S, v10.S[2]
    smlal v21.2D, v13.2S, v10.S[3]
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, asr       #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1096]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    ldr q20, [sp, #240]
    smlal v20.2D, v5.2S, v7.S[0]
    smlal2 v20.2D, v17.4S, v7.S[1]
    smlal2 v20.2D, v4.4S, v7.S[2]
    smlal v20.2D, v17.2S, v7.S[3]
    smlal v20.2D, v4.2S, v8.S[0]
    smlal2 v20.2D, v16.4S, v8.S[1]
    smlal2 v20.2D, v3.4S, v8.S[2]
    smlal v20.2D, v16.2S, v8.S[3]
    smlal v20.2D, v3.2S, v9.S[0]
    smlal2 v20.2D, v15.4S, v9.S[1]
    smlal2 v20.2D, v2.4S, v9.S[2]
    smlal v20.2D, v15.2S, v9.S[3]
    smlal v20.2D, v2.2S, v10.S[0]
    smlal2 v20.2D, v14.4S, v10.S[1]
    smlal2 v20.2D, v1.4S, v10.S[2]
    smlal v20.2D, v14.2S, v10.S[3]
    smlal v20.2D, v1.2S, v11.S[0]
    smlal v20.2D, v13.2S, v11.S[1]
    ldr q21, [sp, #256]
    smlal2 v21.2D, v5.4S, v7.S[0]
    smlal v21.2D, v18.2S, v7.S[1]
    smlal v21.2D, v5.2S, v7.S[2]
    smlal2 v21.2D, v17.4S, v7.S[3]
    smlal2 v21.2D, v4.4S, v8.S[0]
    smlal v21.2D, v17.2S, v8.S[1]
    smlal v21.2D, v4.2S, v8.S[2]
    smlal2 v21.2D, v16.4S, v8.S[3]
    smlal2 v21.2D, v3.4S, v9.S[0]
    smlal v21.2D, v16.2S, v9.S[1]
    smlal v21.2D, v3.2S, v9.S[2]
    smlal2 v21.2D, v15.4S, v9.S[3]
    smlal2 v21.2D, v2.4S, v10.S[0]
    smlal v21.2D, v15.2S, v10.S[1]
    smlal v21.2D, v2.2S, v10.S[2]
    smlal2 v21.2D, v14.4S, v10.S[3]
    smlal2 v21.2D, v1.4S, v11.S[0]
    smlal v21.2D, v14.2S, v11.S[1]
    smlal v21.2D, v1.2S, v11.S[2]
    smlal v21.2D, v13.2S, v11.S[3]
    umov x8, v20.d[0]
    add x7, x8, x7
    umov x8, v20.d[1]
    add x8, x8, x7, asr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1104]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, asr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1112]
    and x6, x8, #0x1fffffff
    asr x7, x8, #29
    ldr q20, [sp, #272]
    smlal v20.2D, v6.2S, v7.S[0]
    smlal2 v20.2D, v18.4S, v7.S[1]
    smlal2 v20.2D, v5.4S, v7.S[2]
    smlal v20.2D, v18.2S, v7.S[3]
    smlal v20.2D, v5.2S, v8.S[0]
    smlal2 v20.2D, v17.4S, v8.S[1]
    smlal2 v20.2D, v4.4S, v8.S[2]
    smlal v20.2D, v17.2S, v8.S[3]
    smlal v20.2D, v4.2S, v9.S[0]
    smlal2 v20.2D, v16.4S, v9.S[1]
    smlal2 v20.2D, v3.4S, v9.S[2]
    smlal v20.2D, v16.2S, v9.S[3]
    smlal v20.2D, v3.2S, v10.S[0]
    smlal2 v20.2D, v15.4S, v10.S[1]
    str x6, [sp, #1120]
    smlal2 v20.2D, v2.4S, v10.S[2]
    smlal v20.2D, v15.2S, v10.S[3]
    smlal v20.2D, v2.2S, v11.S[0]
    smlal2 v20.2D, v14.4S, v11.S[1]
    smlal2 v20.2D, v1.4S, v11.S[2]
    smlal v20.2D, v14.2S, v11.S[3]
    smlal v20.2D, v1.2S, v12.S[0]
    smlal v20.2D, v13.2S, v12.S[1]
    ldr q13, [sp, #288]
    smlal v13.2D, v0.2S, v7.S[1]
    smlal v13.2D, v6.2S, v7.S[2]
    smlal2 v13.2D, v18.4S, v7.S[3]
    smlal2 v13.2D, v5.4S, v8.S[0]
    smlal v13.2D, v18.2S, v8.S[1]
    smlal v13.2D, v5.2S, v8.S[2]
    smlal2 v13.2D, v17.4S, v8.S[3]
    smlal2 v13.2D, v4.4S, v9.S[0]
    smlal v13.2D, v17.2S, v9.S[1]
    smlal v13.2D, v4.2S, v9.S[2]
    smlal2 v13.2D, v16.4S, v9.S[3]
    smlal2 v13.2D, v3.4S, v10.S[0]
    smlal v13.2D, v16.2S, v10.S[1]
    smlal v13.2D, v3.2S, v10.S[2]
    smlal2 v13.2D, v15.4S, v10.S[3]
    smlal2 v13.2D, v2.4S, v11.S[0]
    smlal v13.2D, v15.2S, v11.S[1]
    smlal v13.2D, v2.2S, v11.S[2]
    smlal2 v13.2D, v14.4S, v11.S[3]
    smlal2 v13.2D, v1.4S, v12.S[0]
    ldr d1, [sp, #1040]
    smlal v13.2D, v14.2S, v12.S[1]
    umlal v20.2D, v1.2S, v19.2S
    ldr d1, [sp, #1048]
    umlal v13.2D, v1.2S, v19.2S
    umov x6, v20.d[0]
    add x6, x6, x7
    umov x7, v20.d[1]
    umov x8, v13.d[0]
    add x7, x7, x6, asr       #29
    and x6, x6, #0x1fffffff
    add x8, x8, #0x2
    bfi x6, x7, #29, #29
    mov x6, x6
    asr x7, x7, #29
    add x7, x8, x7
    umov x8, v13.d[1]
    add x8, x8, x7, asr     #29
    and x7, x7, #0x1fffffff
    bfi x7, x8, #29, #29
    asr x8, x8, #29
    orr x6, x6, x7, lsl     #58
    lsr x7, x7, #6
    ldr q1, [sp, #304]
    smlal v1.2D, v0.2S, v7.S[3]
    smlal v1.2D, v6.2S, v8.S[0]
    smlal2 v1.2D, v18.4S, v8.S[1]
    smlal2 v1.2D, v5.4S, v8.S[2]
    smlal v1.2D, v18.2S, v8.S[3]
    smlal v1.2D, v5.2S, v9.S[0]
    smlal2 v1.2D, v17.4S, v9.S[1]
    smlal2 v1.2D, v4.4S, v9.S[2]
    smlal v1.2D, v17.2S, v9.S[3]
    smlal v1.2D, v4.2S, v10.S[0]
    smlal2 v1.2D, v16.4S, v10.S[1]
    smlal2 v1.2D, v3.4S, v10.S[2]
    smlal v1.2D, v16.2S, v10.S[3]
    smlal v1.2D, v3.2S, v11.S[0]
    smlal2 v1.2D, v15.4S, v11.S[1]
    smlal2 v1.2D, v2.4S, v11.S[2]
    smlal v1.2D, v15.2S, v11.S[3]
    smlal v1.2D, v2.2S, v12.S[0]
    smlal2 v1.2D, v14.4S, v12.S[1]
    ldr q7, [sp, #320]
    smlal v7.2D, v0.2S, v8.S[1]
    smlal v7.2D, v6.2S, v8.S[2]
    smlal2 v7.2D, v18.4S, v8.S[3]
    smlal2 v7.2D, v5.4S, v9.S[0]
    smlal v7.2D, v18.2S, v9.S[1]
    smlal v7.2D, v5.2S, v9.S[2]
    smlal2 v7.2D, v17.4S, v9.S[3]
    smlal2 v7.2D, v4.4S, v10.S[0]
    smlal v7.2D, v17.2S, v10.S[1]
    smlal v7.2D, v4.2S, v10.S[2]
    smlal2 v7.2D, v16.4S, v10.S[3]
    smlal2 v7.2D, v3.4S, v11.S[0]
    smlal v7.2D, v16.2S, v11.S[1]
    smlal v7.2D, v3.2S, v11.S[2]
    smlal2 v7.2D, v15.4S, v11.S[3]
    smlal2 v7.2D, v2.4S, v12.S[0]
    smlal v7.2D, v15.2S, v12.S[1]
    ldr d2, [sp, #1056]
    umlal v1.2D, v2.2S, v19.2S
    umov x9, v1.d[0]
    add x8, x9, x8
    umov x9, v1.d[1]
    add x9, x9, x8, asr     #29
    and x8, x8, #0x1fffffff
    bfi x8, x9, #29, #29
    asr x9, x9, #29
    orr x7, x7, x8, lsl     #52
    lsr x8, x8, #12
    ldr d1, [sp, #1064]
    umlal v7.2D, v1.2S, v19.2S
    umov x10, v7.d[0]
    add x9, x10, x9
    umov x10, v7.d[1]
    add x10, x10, x9, asr     #29
    and x9, x9, #0x1fffffff
    bfi x9, x10, #29, #29
    asr x10, x10, #29
    orr x8, x8, x9, lsl     #46
    lsr x9, x9, #18
    ldr q1, [sp, #336]
    smlal v1.2D, v0.2S, v8.S[3]
    smlal v1.2D, v6.2S, v9.S[0]
    smlal2 v1.2D, v18.4S, v9.S[1]
    smlal2 v1.2D, v5.4S, v9.S[2]
    smlal v1.2D, v18.2S, v9.S[3]
    smlal v1.2D, v5.2S, v10.S[0]
    ldr q2, [sp, #352]
    smlal2 v1.2D, v17.4S, v10.S[1]
    smlal2 v1.2D, v4.4S, v10.S[2]
    smlal v1.2D, v17.2S, v10.S[3]
    smlal v1.2D, v4.2S, v11.S[0]
    smlal2 v1.2D, v16.4S, v11.S[1]
    smlal2 v1.2D, v3.4S, v11.S[2]
    smlal v2.2D, v0.2S, v9.S[1]
    smlal v2.2D, v6.2S, v9.S[2]
    smlal2 v2.2D, v18.4S, v9.S[3]
    smlal2 v2.2D, v5.4S, v10.S[0]
    smlal v2.2D, v18.2S, v10.S[1]
    smlal v2.2D, v5.2S, v10.S[2]
    smlal2 v2.2D, v17.4S, v10.S[3]
    smlal2 v2.2D, v4.4S, v11.S[0]
    smlal v2.2D, v17.2S, v11.S[1]
    smlal v2.2D, v4.2S, v11.S[2]
    smlal2 v2.2D, v16.4S, v11.S[3]
    smlal2 v2.2D, v3.4S, v12.S[0]
    smlal v1.2D, v16.2S, v11.S[3]
    smlal v1.2D, v3.2S, v12.S[0]
    ldr d3, [sp, #1072]
    smlal2 v1.2D, v15.4S, v12.S[1]
    umlal v1.2D, v3.2S, v19.2S
    umov x11, v1.d[0]
    add x10, x11, x10
    umov x11, v1.d[1]
    ldr d1, [sp, #1080]
    add x11, x11, x10, asr       #29
    and x10, x10, #0x1fffffff
    smlal v2.2D, v16.2S, v12.S[1]
    umlal v2.2D, v1.2S, v19.2S
    bfi x10, x11, #29, #29
    orr x9, x9, x10, lsl       #40
    lsr x10, x10, #24
    asr x11, x11, #29
    umov x12, v2.d[0]
    add x11, x12, x11
    umov x12, v2.d[1]
    add x12, x12, x11, asr       #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    asr x12, x12, #29
    orr x10, x10, x11, lsl       #34
    lsr x11, x11, #30
    ldr q1, [sp, #368]
    smlal v1.2D, v0.2S, v9.S[3]
    smlal v1.2D, v6.2S, v10.S[0]
    smlal2 v1.2D, v18.4S, v10.S[1]
    smlal2 v1.2D, v5.4S, v10.S[2]
    smlal v1.2D, v18.2S, v10.S[3]
    smlal v1.2D, v5.2S, v11.S[0]
    smlal2 v1.2D, v17.4S, v11.S[1]
    smlal2 v1.2D, v4.4S, v11.S[2]
    smlal v1.2D, v17.2S, v11.S[3]
    smlal v1.2D, v4.2S, v12.S[0]
    smlal2 v1.2D, v16.4S, v12.S[1]
    ldr q2, [sp, #384]
    smlal v2.2D, v0.2S, v10.S[1]
    smlal v2.2D, v6.2S, v10.S[2]
    smlal2 v2.2D, v18.4S, v10.S[3]
    smlal2 v2.2D, v5.4S, v11.S[0]
    smlal v2.2D, v18.2S, v11.S[1]
    smlal v2.2D, v5.2S, v11.S[2]
    smlal2 v2.2D, v17.4S, v11.S[3]
    smlal2 v2.2D, v4.4S, v12.S[0]
    smlal v2.2D, v17.2S, v12.S[1]
    ldr d3, [sp, #1088]
    umlal v1.2D, v3.2S, v19.2S
    umov x13, v1.d[0]
    add x12, x13, x12
    umov x13, v1.d[1]
    add x13, x13, x12, asr     #29
    and x12, x12, #0x1fffffff
    bfi x12, x13, #29, #29
    asr x13, x13, #29
    orr x11, x11, x12, lsl     #28
    lsr x12, x12, #36
    ldr d1, [sp, #1096]
    umlal v2.2D, v1.2S, v19.2S
    umov x14, v2.d[0]
    add x13, x14, x13
    umov x14, v2.d[1]
    add x14, x14, x13, asr     #29
    and x13, x13, #0x1fffffff
    bfi x13, x14, #29, #29
    asr x14, x14, #29
    orr x12, x12, x13, lsl     #22
    lsr x13, x13, #42
    ldr q1, [sp, #400]
    smlal v1.2D, v0.2S, v10.S[3]
    smlal v1.2D, v6.2S, v11.S[0]
    smlal2 v1.2D, v18.4S, v11.S[1]
    smlal2 v1.2D, v5.4S, v11.S[2]
    smlal v1.2D, v18.2S, v11.S[3]
    smlal v1.2D, v5.2S, v12.S[0]
    smlal2 v1.2D, v17.4S, v12.S[1]
    ldr q2, [sp, #416]
    smlal v2.2D, v0.2S, v11.S[1]
    smlal v2.2D, v6.2S, v11.S[2]
    smlal2 v2.2D, v18.4S, v11.S[3]
    smlal2 v2.2D, v5.4S, v12.S[0]
    smlal v2.2D, v18.2S, v12.S[1]
    ldr d3, [sp, #1104]
    umlal v1.2D, v3.2S, v19.2S
    umov x15, v1.d[0]
    add x14, x15, x14
    umov x15, v1.d[1]
    add x15, x15, x14, asr     #29
    and x14, x14, #0x1fffffff
    bfi x14, x15, #29, #29
    asr x15, x15, #29
    orr x13, x13, x14, lsl     #16
    lsr x14, x14, #48
    ldr d1, [sp, #1112]
    umlal v2.2D, v1.2S, v19.2S
    umov x16, v2.d[0]
    add x15, x16, x15
    umov x16, v2.d[1]
    add x16, x16, x15, asr     #29
    eor x17, x6, #0x800000000000000
    ldr q2, [sp, #448]
    ldr q1, [sp, #432]
    extr x6, x7, x6, #60
    extr x7, x8, x7, #60
    and x15, x15, #0x1fffffff
    extr x8, x9, x8, #60
    bfi x15, x16, #29, #29
    extr x9, x10, x9, #60
    orr x14, x14, x15, lsl       #10
    extr x10, x11, x10, #60
    smlal v1.2D, v0.2S, v11.S[3]
    extr x11, x12, x11, #60
    smlal v2.2D, v0.2S, v12.S[1]
    ldr d0, [sp, #1120]
    extr x12, x13, x12, #60
    smlal v1.2D, v6.2S, v12.S[0]
    extr x13, x14, x13, #60
    sbfx x17, x17, #0, #60
    mul x19, x17, x5
    smlal2 v1.2D, v18.4S, v12.S[1]
    umlal v1.2D, v0.2S, v19.2S
    lsr x15, x15, #54
    smulh x5, x17, x5
    umov x17, v1.d[0]
    asr x16, x16, #29
    add x16, x17, x16
    extr x5, x5, x19, #56
    umov x17, v1.d[1]
    add x17, x17, x16, asr       #29
    and x16, x16, #0x1fffffff
    bfi x16, x17, #29, #29
    asr x17, x17, #29
    orr x15, x15, x16, lsl       #4
    umov x16, v2.d[0]
    add x16, x16, x17
    orr x15, x15, x16, lsl       #62
    extr x14, x15, x14, #60
    asr x16, x16, #2
    extr x15, x16, x15, #60
    adds x14, x14, x19, lsl       #8
    adc x5, x15, x5
    movz x4, #60464, lsl #48
    and x4, x4, x5, asr       #63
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
    sbcs x6, x14, xzr
    str x6, [x0, #64]
    sbc x5, x5, x4
    str x5, [x0, #72]

// Carry and reduce the nonnegative imaginary product within one region.
    ldr q21, [sp, #128]
    ldr q1, [sp, #560]
    mov x6, #0
    movi v0.16B, #0
    movz x5, #317, lsl #48
    ldr q7, [sp, #848]
    mov x7, #0
    ldr q20, [sp, #112]
    ldr q2, [sp, #576]
    ldr q12, [sp, #928]
    ldr q6, [sp, #640]
    ldr q8, [sp, #864]
    ext v13.16B, v0.16B, v1.16B, #12
    ldr q5, [sp, #624]
    ldr q4, [sp, #608]
    smlal v20.2D, v1.2S, v7.S[0]
    ext v14.16B, v1.16B, v2.16B, #4
    smlal v20.2D, v13.2S, v7.S[1]
    ldr q3, [sp, #592]
    ext v0.16B, v6.16B, v0.16B, #4
    ldr q11, [sp, #912]
    smlal2 v21.2D, v1.4S, v7.S[0]
    ext v18.16B, v5.16B, v6.16B, #4
    smlal v21.2D, v14.2S, v7.S[1]
    ldr q10, [sp, #896]
    ext v17.16B, v4.16B, v5.16B, #4
    ldr q9, [sp, #880]
    smlal v21.2D, v1.2S, v7.S[2]
    ext v16.16B, v3.16B, v4.16B, #4
    umov x8, v20.d[0]
    ext v15.16B, v2.16B, v3.16B, #4
    smlal v21.2D, v13.2S, v7.S[3]
    add x6, x8, x6
    umov x8, v20.d[1]
    bfi x7, x6, #32, #29
    str x7, [sp, #1040]
    add x8, x8, x6, lsr       #29
    movz x6, #2536, lsl #16
    dup v19.2S, w6
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, lsr       #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1048]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    ldr q20, [sp, #144]
    smlal v20.2D, v2.2S, v7.S[0]
    smlal2 v20.2D, v14.4S, v7.S[1]
    smlal2 v20.2D, v1.4S, v7.S[2]
    smlal v20.2D, v14.2S, v7.S[3]
    smlal v20.2D, v1.2S, v8.S[0]
    smlal v20.2D, v13.2S, v8.S[1]
    ldr q21, [sp, #160]
    smlal2 v21.2D, v2.4S, v7.S[0]
    smlal v21.2D, v15.2S, v7.S[1]
    smlal v21.2D, v2.2S, v7.S[2]
    smlal2 v21.2D, v14.4S, v7.S[3]
    smlal2 v21.2D, v1.4S, v8.S[0]
    smlal v21.2D, v14.2S, v8.S[1]
    smlal v21.2D, v1.2S, v8.S[2]
    smlal v21.2D, v13.2S, v8.S[3]
    umov x8, v20.d[0]
    add x7, x8, x7
    umov x8, v20.d[1]
    add x8, x8, x7, lsr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1056]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, lsr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1064]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    ldr q20, [sp, #176]
    smlal v20.2D, v3.2S, v7.S[0]
    smlal2 v20.2D, v15.4S, v7.S[1]
    smlal2 v20.2D, v2.4S, v7.S[2]
    smlal v20.2D, v15.2S, v7.S[3]
    smlal v20.2D, v2.2S, v8.S[0]
    smlal2 v20.2D, v14.4S, v8.S[1]
    smlal2 v20.2D, v1.4S, v8.S[2]
    smlal v20.2D, v14.2S, v8.S[3]
    smlal v20.2D, v1.2S, v9.S[0]
    smlal v20.2D, v13.2S, v9.S[1]
    ldr q21, [sp, #192]
    smlal2 v21.2D, v3.4S, v7.S[0]
    smlal v21.2D, v16.2S, v7.S[1]
    smlal v21.2D, v3.2S, v7.S[2]
    smlal2 v21.2D, v15.4S, v7.S[3]
    smlal2 v21.2D, v2.4S, v8.S[0]
    smlal v21.2D, v15.2S, v8.S[1]
    smlal v21.2D, v2.2S, v8.S[2]
    smlal2 v21.2D, v14.4S, v8.S[3]
    smlal2 v21.2D, v1.4S, v9.S[0]
    smlal v21.2D, v14.2S, v9.S[1]
    smlal v21.2D, v1.2S, v9.S[2]
    smlal v21.2D, v13.2S, v9.S[3]
    umov x8, v20.d[0]
    add x7, x8, x7
    umov x8, v20.d[1]
    add x8, x8, x7, lsr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1072]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, lsr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1080]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    ldr q20, [sp, #208]
    ldr q21, [sp, #224]
    smlal v20.2D, v4.2S, v7.S[0]
    smlal2 v20.2D, v16.4S, v7.S[1]
    smlal2 v20.2D, v3.4S, v7.S[2]
    smlal v20.2D, v16.2S, v7.S[3]
    smlal v20.2D, v3.2S, v8.S[0]
    smlal2 v20.2D, v15.4S, v8.S[1]
    smlal2 v20.2D, v2.4S, v8.S[2]
    smlal v20.2D, v15.2S, v8.S[3]
    smlal v20.2D, v2.2S, v9.S[0]
    smlal2 v20.2D, v14.4S, v9.S[1]
    smlal2 v20.2D, v1.4S, v9.S[2]
    smlal v20.2D, v14.2S, v9.S[3]
    smlal v20.2D, v1.2S, v10.S[0]
    smlal v20.2D, v13.2S, v10.S[1]
    smlal2 v21.2D, v4.4S, v7.S[0]
    smlal v21.2D, v17.2S, v7.S[1]
    smlal v21.2D, v4.2S, v7.S[2]
    umov x8, v20.d[0]
    smlal2 v21.2D, v16.4S, v7.S[3]
    smlal2 v21.2D, v3.4S, v8.S[0]
    add x7, x8, x7
    smlal v21.2D, v16.2S, v8.S[1]
    umov x8, v20.d[1]
    bfi x6, x7, #32, #29
    smlal v21.2D, v3.2S, v8.S[2]
    str x6, [sp, #1088]
    smlal2 v21.2D, v15.4S, v8.S[3]
    add x8, x8, x7, lsr       #29
    smlal2 v21.2D, v2.4S, v9.S[0]
    smlal v21.2D, v15.2S, v9.S[1]
    and x6, x8, #0x1fffffff
    smlal v21.2D, v2.2S, v9.S[2]
    lsr x7, x8, #29
    smlal2 v21.2D, v14.4S, v9.S[3]
    smlal2 v21.2D, v1.4S, v10.S[0]
    smlal v21.2D, v14.2S, v10.S[1]
    smlal v21.2D, v1.2S, v10.S[2]
    smlal v21.2D, v13.2S, v10.S[3]
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, lsr       #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1096]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    ldr q20, [sp, #240]
    smlal v20.2D, v5.2S, v7.S[0]
    smlal2 v20.2D, v17.4S, v7.S[1]
    smlal2 v20.2D, v4.4S, v7.S[2]
    smlal v20.2D, v17.2S, v7.S[3]
    smlal v20.2D, v4.2S, v8.S[0]
    smlal2 v20.2D, v16.4S, v8.S[1]
    smlal2 v20.2D, v3.4S, v8.S[2]
    smlal v20.2D, v16.2S, v8.S[3]
    smlal v20.2D, v3.2S, v9.S[0]
    smlal2 v20.2D, v15.4S, v9.S[1]
    smlal2 v20.2D, v2.4S, v9.S[2]
    smlal v20.2D, v15.2S, v9.S[3]
    smlal v20.2D, v2.2S, v10.S[0]
    smlal2 v20.2D, v14.4S, v10.S[1]
    smlal2 v20.2D, v1.4S, v10.S[2]
    smlal v20.2D, v14.2S, v10.S[3]
    smlal v20.2D, v1.2S, v11.S[0]
    smlal v20.2D, v13.2S, v11.S[1]
    ldr q21, [sp, #256]
    smlal2 v21.2D, v5.4S, v7.S[0]
    smlal v21.2D, v18.2S, v7.S[1]
    smlal v21.2D, v5.2S, v7.S[2]
    smlal2 v21.2D, v17.4S, v7.S[3]
    smlal2 v21.2D, v4.4S, v8.S[0]
    smlal v21.2D, v17.2S, v8.S[1]
    smlal v21.2D, v4.2S, v8.S[2]
    smlal2 v21.2D, v16.4S, v8.S[3]
    smlal2 v21.2D, v3.4S, v9.S[0]
    smlal v21.2D, v16.2S, v9.S[1]
    smlal v21.2D, v3.2S, v9.S[2]
    smlal2 v21.2D, v15.4S, v9.S[3]
    smlal2 v21.2D, v2.4S, v10.S[0]
    smlal v21.2D, v15.2S, v10.S[1]
    smlal v21.2D, v2.2S, v10.S[2]
    smlal2 v21.2D, v14.4S, v10.S[3]
    smlal2 v21.2D, v1.4S, v11.S[0]
    smlal v21.2D, v14.2S, v11.S[1]
    smlal v21.2D, v1.2S, v11.S[2]
    smlal v21.2D, v13.2S, v11.S[3]
    umov x8, v20.d[0]
    add x7, x8, x7
    umov x8, v20.d[1]
    add x8, x8, x7, lsr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1104]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    umov x8, v21.d[0]
    add x7, x8, x7
    umov x8, v21.d[1]
    add x8, x8, x7, lsr     #29
    bfi x6, x7, #32, #29
    str x6, [sp, #1112]
    and x6, x8, #0x1fffffff
    lsr x7, x8, #29
    ldr q20, [sp, #272]
    smlal v20.2D, v6.2S, v7.S[0]
    smlal2 v20.2D, v18.4S, v7.S[1]
    smlal2 v20.2D, v5.4S, v7.S[2]
    smlal v20.2D, v18.2S, v7.S[3]
    smlal v20.2D, v5.2S, v8.S[0]
    smlal2 v20.2D, v17.4S, v8.S[1]
    smlal2 v20.2D, v4.4S, v8.S[2]
    smlal v20.2D, v17.2S, v8.S[3]
    smlal v20.2D, v4.2S, v9.S[0]
    smlal2 v20.2D, v16.4S, v9.S[1]
    smlal2 v20.2D, v3.4S, v9.S[2]
    smlal v20.2D, v16.2S, v9.S[3]
    smlal v20.2D, v3.2S, v10.S[0]
    smlal2 v20.2D, v15.4S, v10.S[1]
    str x6, [sp, #1120]
    smlal2 v20.2D, v2.4S, v10.S[2]
    smlal v20.2D, v15.2S, v10.S[3]
    smlal v20.2D, v2.2S, v11.S[0]
    smlal2 v20.2D, v14.4S, v11.S[1]
    smlal2 v20.2D, v1.4S, v11.S[2]
    smlal v20.2D, v14.2S, v11.S[3]
    smlal v20.2D, v1.2S, v12.S[0]
    smlal v20.2D, v13.2S, v12.S[1]
    ldr q13, [sp, #288]
    smlal v13.2D, v0.2S, v7.S[1]
    smlal v13.2D, v6.2S, v7.S[2]
    smlal2 v13.2D, v18.4S, v7.S[3]
    smlal2 v13.2D, v5.4S, v8.S[0]
    smlal v13.2D, v18.2S, v8.S[1]
    smlal v13.2D, v5.2S, v8.S[2]
    smlal2 v13.2D, v17.4S, v8.S[3]
    smlal2 v13.2D, v4.4S, v9.S[0]
    smlal v13.2D, v17.2S, v9.S[1]
    smlal v13.2D, v4.2S, v9.S[2]
    smlal2 v13.2D, v16.4S, v9.S[3]
    smlal2 v13.2D, v3.4S, v10.S[0]
    smlal v13.2D, v16.2S, v10.S[1]
    smlal v13.2D, v3.2S, v10.S[2]
    smlal2 v13.2D, v15.4S, v10.S[3]
    smlal2 v13.2D, v2.4S, v11.S[0]
    smlal v13.2D, v15.2S, v11.S[1]
    smlal v13.2D, v2.2S, v11.S[2]
    smlal2 v13.2D, v14.4S, v11.S[3]
    smlal2 v13.2D, v1.4S, v12.S[0]
    ldr d1, [sp, #1040]
    smlal v13.2D, v14.2S, v12.S[1]
    umlal v20.2D, v1.2S, v19.2S
    ldr d1, [sp, #1048]
    umlal v13.2D, v1.2S, v19.2S
    umov x6, v20.d[0]
    add x6, x6, x7
    umov x7, v20.d[1]
    umov x8, v13.d[0]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    add x8, x8, #0x2
    bfi x6, x7, #29, #29
    mov x6, x6
    lsr x7, x7, #29
    add x7, x8, x7
    umov x8, v13.d[1]
    add x8, x8, x7, lsr     #29
    and x7, x7, #0x1fffffff
    bfi x7, x8, #29, #29
    lsr x8, x8, #29
    orr x6, x6, x7, lsl     #58
    lsr x7, x7, #6
    ldr q1, [sp, #304]
    smlal v1.2D, v0.2S, v7.S[3]
    smlal v1.2D, v6.2S, v8.S[0]
    smlal2 v1.2D, v18.4S, v8.S[1]
    smlal2 v1.2D, v5.4S, v8.S[2]
    smlal v1.2D, v18.2S, v8.S[3]
    smlal v1.2D, v5.2S, v9.S[0]
    smlal2 v1.2D, v17.4S, v9.S[1]
    smlal2 v1.2D, v4.4S, v9.S[2]
    smlal v1.2D, v17.2S, v9.S[3]
    smlal v1.2D, v4.2S, v10.S[0]
    smlal2 v1.2D, v16.4S, v10.S[1]
    smlal2 v1.2D, v3.4S, v10.S[2]
    smlal v1.2D, v16.2S, v10.S[3]
    smlal v1.2D, v3.2S, v11.S[0]
    smlal2 v1.2D, v15.4S, v11.S[1]
    smlal2 v1.2D, v2.4S, v11.S[2]
    smlal v1.2D, v15.2S, v11.S[3]
    smlal v1.2D, v2.2S, v12.S[0]
    smlal2 v1.2D, v14.4S, v12.S[1]
    ldr q7, [sp, #320]
    smlal v7.2D, v0.2S, v8.S[1]
    smlal v7.2D, v6.2S, v8.S[2]
    smlal2 v7.2D, v18.4S, v8.S[3]
    smlal2 v7.2D, v5.4S, v9.S[0]
    smlal v7.2D, v18.2S, v9.S[1]
    smlal v7.2D, v5.2S, v9.S[2]
    smlal2 v7.2D, v17.4S, v9.S[3]
    smlal2 v7.2D, v4.4S, v10.S[0]
    smlal v7.2D, v17.2S, v10.S[1]
    smlal v7.2D, v4.2S, v10.S[2]
    smlal2 v7.2D, v16.4S, v10.S[3]
    smlal2 v7.2D, v3.4S, v11.S[0]
    smlal v7.2D, v16.2S, v11.S[1]
    smlal v7.2D, v3.2S, v11.S[2]
    smlal2 v7.2D, v15.4S, v11.S[3]
    smlal2 v7.2D, v2.4S, v12.S[0]
    smlal v7.2D, v15.2S, v12.S[1]
    ldr d2, [sp, #1056]
    umlal v1.2D, v2.2S, v19.2S
    umov x9, v1.d[0]
    add x8, x9, x8
    umov x9, v1.d[1]
    add x9, x9, x8, lsr     #29
    and x8, x8, #0x1fffffff
    bfi x8, x9, #29, #29
    lsr x9, x9, #29
    orr x7, x7, x8, lsl     #52
    lsr x8, x8, #12
    ldr d1, [sp, #1064]
    umlal v7.2D, v1.2S, v19.2S
    umov x10, v7.d[0]
    add x9, x10, x9
    umov x10, v7.d[1]
    add x10, x10, x9, lsr     #29
    and x9, x9, #0x1fffffff
    bfi x9, x10, #29, #29
    lsr x10, x10, #29
    orr x8, x8, x9, lsl     #46
    lsr x9, x9, #18
    ldr q1, [sp, #336]
    smlal v1.2D, v0.2S, v8.S[3]
    smlal v1.2D, v6.2S, v9.S[0]
    smlal2 v1.2D, v18.4S, v9.S[1]
    smlal2 v1.2D, v5.4S, v9.S[2]
    smlal v1.2D, v18.2S, v9.S[3]
    smlal v1.2D, v5.2S, v10.S[0]
    ldr q2, [sp, #352]
    smlal2 v1.2D, v17.4S, v10.S[1]
    smlal2 v1.2D, v4.4S, v10.S[2]
    smlal v1.2D, v17.2S, v10.S[3]
    smlal v1.2D, v4.2S, v11.S[0]
    smlal2 v1.2D, v16.4S, v11.S[1]
    smlal2 v1.2D, v3.4S, v11.S[2]
    smlal v2.2D, v0.2S, v9.S[1]
    smlal v2.2D, v6.2S, v9.S[2]
    smlal2 v2.2D, v18.4S, v9.S[3]
    smlal2 v2.2D, v5.4S, v10.S[0]
    smlal v2.2D, v18.2S, v10.S[1]
    smlal v2.2D, v5.2S, v10.S[2]
    smlal2 v2.2D, v17.4S, v10.S[3]
    smlal2 v2.2D, v4.4S, v11.S[0]
    smlal v2.2D, v17.2S, v11.S[1]
    smlal v2.2D, v4.2S, v11.S[2]
    smlal2 v2.2D, v16.4S, v11.S[3]
    smlal2 v2.2D, v3.4S, v12.S[0]
    smlal v1.2D, v16.2S, v11.S[3]
    smlal v1.2D, v3.2S, v12.S[0]
    ldr d3, [sp, #1072]
    smlal2 v1.2D, v15.4S, v12.S[1]
    umlal v1.2D, v3.2S, v19.2S
    umov x11, v1.d[0]
    add x10, x11, x10
    umov x11, v1.d[1]
    ldr d1, [sp, #1080]
    add x11, x11, x10, lsr       #29
    and x10, x10, #0x1fffffff
    smlal v2.2D, v16.2S, v12.S[1]
    umlal v2.2D, v1.2S, v19.2S
    bfi x10, x11, #29, #29
    orr x9, x9, x10, lsl       #40
    lsr x10, x10, #24
    lsr x11, x11, #29
    umov x12, v2.d[0]
    add x11, x12, x11
    umov x12, v2.d[1]
    add x12, x12, x11, lsr       #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    lsr x12, x12, #29
    orr x10, x10, x11, lsl       #34
    lsr x11, x11, #30
    ldr q1, [sp, #368]
    smlal v1.2D, v0.2S, v9.S[3]
    smlal v1.2D, v6.2S, v10.S[0]
    smlal2 v1.2D, v18.4S, v10.S[1]
    smlal2 v1.2D, v5.4S, v10.S[2]
    smlal v1.2D, v18.2S, v10.S[3]
    smlal v1.2D, v5.2S, v11.S[0]
    smlal2 v1.2D, v17.4S, v11.S[1]
    smlal2 v1.2D, v4.4S, v11.S[2]
    smlal v1.2D, v17.2S, v11.S[3]
    smlal v1.2D, v4.2S, v12.S[0]
    smlal2 v1.2D, v16.4S, v12.S[1]
    ldr q2, [sp, #384]
    smlal v2.2D, v0.2S, v10.S[1]
    smlal v2.2D, v6.2S, v10.S[2]
    smlal2 v2.2D, v18.4S, v10.S[3]
    smlal2 v2.2D, v5.4S, v11.S[0]
    smlal v2.2D, v18.2S, v11.S[1]
    smlal v2.2D, v5.2S, v11.S[2]
    smlal2 v2.2D, v17.4S, v11.S[3]
    smlal2 v2.2D, v4.4S, v12.S[0]
    smlal v2.2D, v17.2S, v12.S[1]
    ldr d3, [sp, #1088]
    umlal v1.2D, v3.2S, v19.2S
    umov x13, v1.d[0]
    add x12, x13, x12
    umov x13, v1.d[1]
    add x13, x13, x12, lsr     #29
    and x12, x12, #0x1fffffff
    bfi x12, x13, #29, #29
    lsr x13, x13, #29
    orr x11, x11, x12, lsl     #28
    lsr x12, x12, #36
    ldr d1, [sp, #1096]
    umlal v2.2D, v1.2S, v19.2S
    umov x14, v2.d[0]
    add x13, x14, x13
    umov x14, v2.d[1]
    add x14, x14, x13, lsr     #29
    and x13, x13, #0x1fffffff
    bfi x13, x14, #29, #29
    lsr x14, x14, #29
    orr x12, x12, x13, lsl     #22
    lsr x13, x13, #42
    ldr q1, [sp, #400]
    smlal v1.2D, v0.2S, v10.S[3]
    smlal v1.2D, v6.2S, v11.S[0]
    smlal2 v1.2D, v18.4S, v11.S[1]
    smlal2 v1.2D, v5.4S, v11.S[2]
    smlal v1.2D, v18.2S, v11.S[3]
    smlal v1.2D, v5.2S, v12.S[0]
    smlal2 v1.2D, v17.4S, v12.S[1]
    ldr q2, [sp, #416]
    smlal v2.2D, v0.2S, v11.S[1]
    smlal v2.2D, v6.2S, v11.S[2]
    smlal2 v2.2D, v18.4S, v11.S[3]
    smlal2 v2.2D, v5.4S, v12.S[0]
    smlal v2.2D, v18.2S, v12.S[1]
    ldr d3, [sp, #1104]
    umlal v1.2D, v3.2S, v19.2S
    umov x15, v1.d[0]
    add x14, x15, x14
    umov x15, v1.d[1]
    add x15, x15, x14, lsr     #29
    and x14, x14, #0x1fffffff
    bfi x14, x15, #29, #29
    lsr x15, x15, #29
    orr x13, x13, x14, lsl     #16
    lsr x14, x14, #48
    ldr d1, [sp, #1112]
    umlal v2.2D, v1.2S, v19.2S
    umov x16, v2.d[0]
    add x15, x16, x15
    umov x16, v2.d[1]
    add x16, x16, x15, lsr     #29
    eor x17, x6, #0x800000000000000
    ldr q2, [sp, #448]
    ldr q1, [sp, #432]
    extr x6, x7, x6, #60
    extr x7, x8, x7, #60
    and x15, x15, #0x1fffffff
    extr x8, x9, x8, #60
    bfi x15, x16, #29, #29
    extr x9, x10, x9, #60
    orr x14, x14, x15, lsl       #10
    extr x10, x11, x10, #60
    smlal v1.2D, v0.2S, v11.S[3]
    extr x11, x12, x11, #60
    smlal v2.2D, v0.2S, v12.S[1]
    ldr d0, [sp, #1120]
    extr x12, x13, x12, #60
    smlal v1.2D, v6.2S, v12.S[0]
    extr x13, x14, x13, #60
    sbfx x17, x17, #0, #60
    mul x19, x17, x5
    smlal2 v1.2D, v18.4S, v12.S[1]
    umlal v1.2D, v0.2S, v19.2S
    lsr x15, x15, #54
    smulh x5, x17, x5
    umov x17, v1.d[0]
    lsr x16, x16, #29
    add x16, x17, x16
    extr x5, x5, x19, #56
    umov x17, v1.d[1]
    add x17, x17, x16, lsr       #29
    and x16, x16, #0x1fffffff
    bfi x16, x17, #29, #29
    lsr x17, x17, #29
    orr x15, x15, x16, lsl       #4
    umov x16, v2.d[0]
    add x16, x16, x17
    orr x15, x15, x16, lsl       #62
    extr x14, x15, x14, #60
    lsr x16, x16, #2
    extr x15, x16, x15, #60
    adds x14, x14, x19, lsl       #8
    adc x5, x15, x5
    movz x4, #60464, lsl #48
    and x4, x4, x5, asr       #63
    lsr x3, x5, #63
    subs x6, x6, x3
    str x6, [x0, #80]
    sbcs x6, x7, xzr
    str x6, [x0, #88]
    sbcs x6, x8, xzr
    str x6, [x0, #96]
    sbcs x6, x9, xzr
    str x6, [x0, #104]
    sbcs x6, x10, xzr
    str x6, [x0, #112]
    sbcs x6, x11, xzr
    str x6, [x0, #120]
    sbcs x6, x12, xzr
    str x6, [x0, #128]
    sbcs x6, x13, xzr
    str x6, [x0, #136]
    sbcs x6, x14, xzr
    str x6, [x0, #144]
    sbc x5, x5, x4
    str x5, [x0, #152]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #1136
    ret
#if defined(__ELF__)
.size CDECL(fp2_mul), .-CDECL(fp2_mul)
#endif

// gf/317t2p628m1/fp2/montsqr/ucano_ucano/single/opt/__5.opt.e986a8566c833b75.s
// SHA-256 e986a8566c833b75f7519b4e64361ff3f7246c212dd5b4aaa35604b8f9a25b4f
// Stack frame: 752 bytes.
.p2align 4
.global CDECL(fp2_sqr)
#if defined(__ELF__)
.type CDECL(fp2_sqr), %function
#endif
CDECL(fp2_sqr):
    sub sp, sp, #752
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Unpack both coefficients once for the three square convolutions.
    ldr q15, [x1, #0]
    movi v0.16B, #255
    ldr q3, [x1, #16]
    ushr v0.4S, v0.4S, #3
    ldr q5, [x1, #48]
    ext v2.16B, v15.16B, v15.16B, #7
    ext v1.16B, v15.16B, v3.16B, #14
    ext v4.16B, v1.16B, v1.16B, #7
    ushr v2.2D, v2.2D, #2
    ushr v1.2D, v1.2D, #4
    zip1 v2.2D, v15.2D, v2.2D
    ushr v4.2D, v4.2D, #6
    zip1 v1.2D, v1.2D, v4.2D
    ldr q6, [x1, #64]
    ldr q4, [x1, #32]
    ushr v15.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v15.4S
    ushr v15.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v15.4S
    ext v3.16B, v3.16B, v4.16B, #13
    ext v4.16B, v4.16B, v5.16B, #11
    and v2.16B, v2.16B, v0.16B
    and v1.16B, v1.16B, v0.16B
    ext v5.16B, v5.16B, v6.16B, #10
    ext v24.16B, v3.16B, v3.16B, #7
    ushr v27.2D, v4.2D, #4
    ext v14.16B, v4.16B, v4.16B, #7
    ext v7.16B, v5.16B, v5.16B, #7
    ushr v26.2D, v24.2D, #2
    ushr v15.2D, v14.2D, #6
    movi v24.16B, #0
    zip1 v3.2D, v3.2D, v26.2D
    zip1 v4.2D, v27.2D, v15.2D
    ext v6.16B, v6.16B, v24.16B, #8
    ushr v24.2D, v3.2D, #29
    ushr v7.2D, v7.2D, #2
    trn1 v3.4S, v3.4S, v24.4S
    str q2, [sp, #464]
    ext v24.16B, v6.16B, v6.16B, #7
    ushr v14.2D, v6.2D, #4
    zip1 v5.2D, v5.2D, v7.2D
    ushr v15.2D, v4.2D, #29
    ushr v24.2D, v24.2D, #6
    and v3.16B, v3.16B, v0.16B
    ushr v7.2D, v5.2D, #29
    trn1 v4.4S, v4.4S, v15.4S
    trn1 v5.4S, v5.4S, v7.4S
    zip1 v6.2D, v14.2D, v24.2D
    str q1, [sp, #480]
    ldr q1, [x1, #80]
    movi v15.16B, #255
    str q3, [sp, #496]
    ldr q3, [x1, #96]
    and v4.16B, v4.16B, v0.16B
    ushr v7.2D, v6.2D, #29
    and v5.16B, v5.16B, v0.16B
    str q4, [sp, #512]
    str q5, [sp, #528]
    ext v2.16B, v1.16B, v1.16B, #7
    trn1 v6.4S, v6.4S, v7.4S
    ext v14.16B, v1.16B, v3.16B, #14
    and v24.16B, v6.16B, v0.16B
    ushr v2.2D, v2.2D, #2
    ldr q5, [x1, #128]
    ushr v0.4S, v15.4S, #3
    str q24, [sp, #544]
    zip1 v2.2D, v1.2D, v2.2D
    ext v4.16B, v14.16B, v14.16B, #7
    ushr v24.2D, v2.2D, #29
    ushr v1.2D, v14.2D, #4
    trn1 v2.4S, v2.4S, v24.4S
    ushr v15.2D, v4.2D, #6
    ldr q4, [x1, #112]
    and v2.16B, v2.16B, v0.16B
    zip1 v1.2D, v1.2D, v15.2D
    ldr q6, [x1, #144]
    ushr v15.2D, v1.2D, #29
    ext v3.16B, v3.16B, v4.16B, #13
    ext v4.16B, v4.16B, v5.16B, #11
    trn1 v1.4S, v1.4S, v15.4S
    ext v15.16B, v3.16B, v3.16B, #7
    ushr v22.2D, v15.2D, #2
    ext v5.16B, v5.16B, v6.16B, #10
    ext v14.16B, v4.16B, v4.16B, #7
    ushr v24.2D, v4.2D, #4
    ext v7.16B, v5.16B, v5.16B, #7
    zip1 v3.2D, v3.2D, v22.2D
    ushr v15.2D, v14.2D, #6
    and v1.16B, v1.16B, v0.16B
    ushr v26.2D, v3.2D, #29
    zip1 v4.2D, v24.2D, v15.2D
    movi v15.16B, #0
    trn1 v3.4S, v3.4S, v26.4S
    ext v26.16B, v6.16B, v15.16B, #8
    ushr v7.2D, v7.2D, #2
    str q2, [sp, #560]
    ushr v24.2D, v4.2D, #29
    and v3.16B, v3.16B, v0.16B
    zip1 v5.2D, v5.2D, v7.2D
    ext v15.16B, v26.16B, v26.16B, #7
    ushr v6.2D, v26.2D, #4
    trn1 v4.4S, v4.4S, v24.4S
    str q3, [sp, #592]
    ushr v7.2D, v5.2D, #29
    and v4.16B, v4.16B, v0.16B
    ushr v15.2D, v15.2D, #6
    str q1, [sp, #576]
    trn1 v5.4S, v5.4S, v7.4S
    zip1 v6.2D, v6.2D, v15.2D
    str q4, [sp, #608]
    and v5.16B, v5.16B, v0.16B
    ushr v7.2D, v6.2D, #29
    str q5, [sp, #624]
    trn1 v6.4S, v6.4S, v7.4S
    and v0.16B, v6.16B, v0.16B
    str q0, [sp, #640]

// Save the real input square as uncarried coefficient pairs.
    ldr q1, [sp, #480]
    ldr q5, [sp, #544]
    movi v29.16B, #0
    mov x16, #0x100000000
    ldr q0, [sp, #464]
    dup v17.2D, x16
    ldr q2, [sp, #496]
    ldr q4, [sp, #528]
    ldr q3, [sp, #512]
    ext v11.16B, v5.16B, v29.16B, #4
    ext v12.16B, v0.16B, v1.16B, #4
    ushl v18.4S, v0.4S, v17.4S
    ext v13.16B, v1.16B, v2.16B, #4
    shl v6.4S, v0.4S, #1
    umull v19.2D, v18.2S, v0.S[0]
    shl v9.4S, v3.4S, #1
    umull2 v22.2D, v0.4S, v6.S[0]
    ext v15.16B, v3.16B, v4.16B, #4
    shl v8.4S, v2.4S, #1
    ext v14.16B, v2.16B, v3.16B, #4
    umull2 v31.2D, v1.4S, v6.S[0]
    str q19, [sp, #112]
    umull v27.2D, v1.2S, v6.S[0]
    shl v24.4S, v5.4S, #1
    umull v24.2D, v2.2S, v6.S[0]
    ext v16.16B, v4.16B, v5.16B, #4
    umlal v31.2D, v13.2S, v6.S[1]
    ushl v20.4S, v12.4S, v17.4S
    umlal v31.2D, v1.2S, v6.S[2]
    shl v10.4S, v4.4S, #1
    umlal2 v31.2D, v20.4S, v0.S[3]
    shl v7.4S, v1.4S, #1
    umlal2 v27.2D, v12.4S, v6.S[1]
    ushl v12.4S, v1.4S, v17.4S
    umlal2 v27.2D, v18.4S, v0.S[2]
    ushl v18.4S, v13.4S, v17.4S
    umlal v22.2D, v20.2S, v0.S[1]
    str q22, [sp, #128]
    str q27, [sp, #144]
    umull2 v0.2D, v2.4S, v6.S[0]
    umull v26.2D, v3.2S, v6.S[0]
    str q31, [sp, #160]
    umull2 v27.2D, v3.4S, v6.S[0]
    umlal v0.2D, v14.2S, v6.S[1]
    umlal v0.2D, v2.2S, v6.S[2]
    umlal2 v0.2D, v13.4S, v6.S[3]
    umlal2 v0.2D, v1.4S, v7.S[0]
    umlal v0.2D, v18.2S, v1.S[1]
    umlal v27.2D, v15.2S, v6.S[1]
    umlal2 v24.2D, v13.4S, v6.S[1]
    umlal2 v24.2D, v1.4S, v6.S[2]
    str q0, [sp, #192]
    umlal2 v26.2D, v14.4S, v6.S[1]
    umlal2 v26.2D, v2.4S, v6.S[2]
    umlal v26.2D, v14.2S, v6.S[3]
    umlal v24.2D, v13.2S, v6.S[3]
    umlal v24.2D, v12.2S, v1.S[0]
    umlal v27.2D, v3.2S, v6.S[2]
    umlal v26.2D, v2.2S, v7.S[0]
    umlal2 v26.2D, v13.4S, v7.S[1]
    str q24, [sp, #176]
    umlal2 v26.2D, v12.4S, v1.S[2]
    ushl v12.4S, v14.4S, v17.4S
    umlal2 v27.2D, v14.4S, v6.S[3]
    umlal2 v27.2D, v2.4S, v7.S[0]
    umlal v27.2D, v14.2S, v7.S[1]
    str q26, [sp, #208]
    umlal v27.2D, v2.2S, v7.S[2]
    umlal2 v27.2D, v18.4S, v1.S[3]
    ushl v1.4S, v2.4S, v17.4S
    umull v24.2D, v4.2S, v6.S[0]
    umull2 v26.2D, v4.4S, v6.S[0]
    umull v0.2D, v5.2S, v6.S[0]
    str q27, [sp, #224]
    umlal2 v24.2D, v15.4S, v6.S[1]
    umlal2 v24.2D, v3.4S, v6.S[2]
    umlal v24.2D, v15.2S, v6.S[3]
    umlal v24.2D, v3.2S, v7.S[0]
    umlal2 v24.2D, v14.4S, v7.S[1]
    umlal2 v24.2D, v2.4S, v7.S[2]
    umlal v24.2D, v14.2S, v7.S[3]
    umlal v24.2D, v1.2S, v2.S[0]
    umlal v26.2D, v16.2S, v6.S[1]
    umlal v26.2D, v4.2S, v6.S[2]
    umlal2 v26.2D, v15.4S, v6.S[3]
    str q24, [sp, #240]
    umlal2 v26.2D, v3.4S, v7.S[0]
    umlal v26.2D, v15.2S, v7.S[1]
    umlal v26.2D, v3.2S, v7.S[2]
    umlal2 v26.2D, v14.4S, v7.S[3]
    umlal2 v26.2D, v2.4S, v8.S[0]
    umlal v26.2D, v12.2S, v2.S[1]
    umlal2 v0.2D, v16.4S, v6.S[1]
    umlal2 v0.2D, v4.4S, v6.S[2]
    umull v21.2D, v11.2S, v6.S[3]
    str q26, [sp, #256]
    umlal v0.2D, v16.2S, v6.S[3]
    umlal v0.2D, v4.2S, v7.S[0]
    umlal2 v0.2D, v15.4S, v7.S[1]
    umlal2 v0.2D, v3.4S, v7.S[2]
    umlal v0.2D, v15.2S, v7.S[3]
    umlal v0.2D, v3.2S, v8.S[0]
    umull v19.2D, v11.2S, v6.S[1]
    umlal2 v0.2D, v14.4S, v8.S[1]
    umlal2 v0.2D, v1.4S, v2.S[2]
    ushl v1.4S, v3.4S, v17.4S
    umlal v19.2D, v5.2S, v6.S[2]
    umlal2 v19.2D, v16.4S, v6.S[3]
    umlal2 v19.2D, v4.4S, v7.S[0]
    str q0, [sp, #272]
    umlal v19.2D, v16.2S, v7.S[1]
    umlal v19.2D, v4.2S, v7.S[2]
    umlal2 v19.2D, v15.4S, v7.S[3]
    umlal2 v19.2D, v3.4S, v8.S[0]
    umlal v19.2D, v15.2S, v8.S[1]
    umlal v19.2D, v3.2S, v8.S[2]
    umlal2 v19.2D, v12.4S, v2.S[3]
    ushl v2.4S, v15.4S, v17.4S
    umull v24.2D, v11.2S, v7.S[3]
    umlal v21.2D, v5.2S, v7.S[0]
    umlal2 v21.2D, v16.4S, v7.S[1]
    str q19, [sp, #288]
    umlal2 v21.2D, v4.4S, v7.S[2]
    umull v0.2D, v11.2S, v7.S[1]
    umlal v21.2D, v16.2S, v7.S[3]
    umlal v21.2D, v4.2S, v8.S[0]
    umlal v0.2D, v5.2S, v7.S[2]
    umlal2 v0.2D, v16.4S, v7.S[3]
    umlal2 v21.2D, v15.4S, v8.S[1]
    umlal2 v21.2D, v3.4S, v8.S[2]
    umlal v21.2D, v15.2S, v8.S[3]
    umlal v21.2D, v1.2S, v3.S[0]
    umlal2 v0.2D, v4.4S, v8.S[0]
    umull v23.2D, v11.2S, v8.S[1]
    umlal v0.2D, v16.2S, v8.S[1]
    str q21, [sp, #304]
    umull v25.2D, v11.2S, v8.S[3]
    umlal v24.2D, v5.2S, v8.S[0]
    umlal2 v24.2D, v16.4S, v8.S[1]
    umlal2 v24.2D, v4.4S, v8.S[2]
    umlal v24.2D, v16.2S, v8.S[3]
    umlal v24.2D, v4.2S, v9.S[0]
    umlal2 v24.2D, v15.4S, v9.S[1]
    umlal2 v24.2D, v1.4S, v3.S[2]
    ushl v1.4S, v4.4S, v17.4S
    umlal v0.2D, v4.2S, v8.S[2]
    umlal2 v0.2D, v15.4S, v8.S[3]
    umlal2 v0.2D, v3.4S, v9.S[0]
    str q24, [sp, #336]
    umlal v0.2D, v2.2S, v3.S[1]
    umlal v23.2D, v5.2S, v8.S[2]
    str q0, [sp, #320]
    umlal2 v23.2D, v16.4S, v8.S[3]
    umlal2 v23.2D, v4.4S, v9.S[0]
    umlal v23.2D, v16.2S, v9.S[1]
    umlal v23.2D, v4.2S, v9.S[2]
    umlal2 v23.2D, v2.4S, v3.S[3]
    ushl v24.4S, v5.4S, v17.4S
    ushl v15.4S, v11.4S, v17.4S
    umlal v25.2D, v5.2S, v9.S[0]
    ushl v2.4S, v16.4S, v17.4S
    umlal2 v25.2D, v16.4S, v9.S[1]
    umull v28.2D, v11.2S, v9.S[1]
    str q23, [sp, #352]
    umlal2 v25.2D, v4.4S, v9.S[2]
    umlal v25.2D, v16.2S, v9.S[3]
    umlal v28.2D, v5.2S, v9.S[2]
    umull v0.2D, v11.2S, v9.S[3]
    umlal2 v28.2D, v16.4S, v9.S[3]
    umlal2 v28.2D, v4.4S, v10.S[0]
    umlal v28.2D, v2.2S, v4.S[1]
    umull v15.2D, v15.2S, v5.S[1]
    umlal v25.2D, v1.2S, v4.S[0]
    umull v26.2D, v11.2S, v10.S[1]
    str q28, [sp, #384]
    umull v14.2D, v11.2S, v10.S[3]
    umlal v0.2D, v5.2S, v10.S[0]
    str q15, [sp, #448]
    str q25, [sp, #368]
    umlal2 v0.2D, v16.4S, v10.S[1]
    umlal2 v0.2D, v1.4S, v4.S[2]
    umlal v26.2D, v5.2S, v10.S[2]
    umlal2 v26.2D, v2.4S, v4.S[3]
    umlal v14.2D, v24.2S, v5.S[0]
    str q0, [sp, #400]
    str q26, [sp, #416]
    str q14, [sp, #432]

// Carry the signed difference of the two input squares.
    ldr q0, [sp, #560]
    mov x6, #0
    mov x22, #0x100000000
    ldr q1, [sp, #576]
    ldr q14, [sp, #128]
    mov x23, #0
    ldr q5, [sp, #640]
    dup v17.2D, x22
    ldr q4, [sp, #624]
    ldr q18, [sp, #112]
    movi v16.16B, #0
    ldr q3, [sp, #608]
    ushl v19.4S, v0.4S, v17.4S
    ldr q24, [sp, #160]
    ext v12.16B, v0.16B, v1.16B, #4
    ext v11.16B, v5.16B, v16.16B, #4
    shl v6.4S, v0.4S, #1
    ldr q2, [sp, #592]
    ushl v22.4S, v12.4S, v17.4S
    umull v20.2D, v19.2S, v0.S[0]
    ldr q31, [sp, #144]
    ext v16.16B, v4.16B, v5.16B, #4
    umull2 v27.2D, v0.4S, v6.S[0]
    shl v10.4S, v4.4S, #1
    umull v26.2D, v1.2S, v6.S[0]
    shl v9.4S, v3.4S, #1
    umull2 v30.2D, v2.4S, v6.S[0]
    sub v25.2D, v18.2D, v20.2D
    umlal v27.2D, v22.2S, v0.S[1]
    umlal2 v26.2D, v12.4S, v6.S[1]
    shl v7.4S, v1.4S, #1
    umlal2 v26.2D, v19.4S, v0.S[2]
    umov x7, v25.d[0]
    umov x12, v25.d[1]
    add v15.2D, v14.2D, v27.2D
    sub v21.2D, v14.2D, v27.2D
    add x5, x7, x23
    ext v14.16B, v2.16B, v3.16B, #4
    add v23.2D, v18.2D, v20.2D
    bfi x6, x5, #32, #29
    add x12, x12, x5, asr         #29
    str q15, [sp, #128]
    ext v15.16B, v3.16B, v4.16B, #4
    umov x23, v21.d[0]
    movz x5, #2536, lsl #16
    asr x15, x12, #29
    str x6, [sp, #656]
    add v19.2D, v31.2D, v26.2D
    shl v8.4S, v2.4S, #1
    shl v27.4S, v5.4S, #1
    and x9, x12, #0x1fffffff
    str q23, [sp, #112]
    umull2 v23.2D, v1.4S, v6.S[0]
    umull v12.2D, v2.2S, v6.S[0]
    dup v18.2S, w5
    add x6, x23, x15
    ext v13.16B, v1.16B, v2.16B, #4
    umov x7, v21.d[1]
    str q19, [sp, #144]
    umlal v30.2D, v14.2S, v6.S[1]
    bfi x9, x6, #32, #29
    sub v26.2D, v31.2D, v26.2D
    ldr q31, [sp, #208]
    str x9, [sp, #664]
    umlal v23.2D, v13.2S, v6.S[1]
    ushl v21.4S, v13.4S, v17.4S
    ldr q27, [sp, #176]
    add x7, x7, x6, asr         #29
    umlal v23.2D, v1.2S, v6.S[2]
    umlal2 v23.2D, v22.4S, v0.S[3]
    umov x23, v26.d[0]
    ldr q29, [sp, #192]
    and x5, x7, #0x1fffffff
    umlal v30.2D, v2.2S, v6.S[2]
    asr x6, x7, #29
    umov x12, v26.d[1]
    umlal2 v30.2D, v13.4S, v6.S[3]
    add x6, x23, x6
    ushl v19.4S, v1.4S, v17.4S
    add x7, x12, x6, asr         #29
    bfi x5, x6, #32, #29
    umlal2 v12.2D, v13.4S, v6.S[1]
    str x5, [sp, #672]
    sub v0.2D, v24.2D, v23.2D
    umlal2 v12.2D, v1.4S, v6.S[2]
    asr x6, x7, #29
    add v24.2D, v24.2D, v23.2D
    and x5, x7, #0x1fffffff
    umlal2 v30.2D, v1.4S, v7.S[0]
    umlal v30.2D, v21.2S, v1.S[1]
    umov x12, v0.d[0]
    str q24, [sp, #160]
    umlal v12.2D, v13.2S, v6.S[3]
    umov x7, v0.d[1]
    add x6, x12, x6
    umlal v12.2D, v19.2S, v1.S[0]
    umull v0.2D, v3.2S, v6.S[0]
    add x7, x7, x6, asr         #29
    bfi x5, x6, #32, #29
    asr x15, x7, #29
    sub v28.2D, v27.2D, v12.2D
    umull2 v26.2D, v3.4S, v6.S[0]
    add v23.2D, v27.2D, v12.2D
    str x5, [sp, #680]
    and x20, x7, #0x1fffffff
    umull v12.2D, v4.2S, v6.S[0]
    ldr q24, [sp, #224]
    ldr q27, [sp, #256]
    umov x23, v28.d[0]
    umlal2 v0.2D, v14.4S, v6.S[1]
    str q23, [sp, #176]
    umlal2 v0.2D, v2.4S, v6.S[2]
    umov x24, v28.d[1]
    sub v20.2D, v29.2D, v30.2D
    add x6, x23, x15
    umlal2 v12.2D, v15.4S, v6.S[1]
    bfi x20, x6, #32, #29
    add x7, x24, x6, asr         #29
    add v23.2D, v29.2D, v30.2D
    umlal2 v12.2D, v3.4S, v6.S[2]
    str x20, [sp, #688]
    umlal v12.2D, v15.2S, v6.S[3]
    umov x12, v20.d[0]
    umlal v12.2D, v3.2S, v7.S[0]
    and x5, x7, #0x1fffffff
    asr x6, x7, #29
    umov x23, v20.d[1]
    add x6, x12, x6
    str q23, [sp, #192]
    umlal v0.2D, v14.2S, v6.S[3]
    bfi x5, x6, #32, #29
    add x7, x23, x6, asr         #29
    umlal v0.2D, v2.2S, v7.S[0]
    umlal2 v0.2D, v13.4S, v7.S[1]
    ushl v13.4S, v2.4S, v17.4S
    str x5, [sp, #696]
    umlal2 v0.2D, v19.4S, v1.S[2]
    and x5, x7, #0x1fffffff
    asr x6, x7, #29
    umlal v26.2D, v15.2S, v6.S[1]
    umlal v26.2D, v3.2S, v6.S[2]
    umlal2 v26.2D, v14.4S, v6.S[3]
    umlal2 v26.2D, v2.4S, v7.S[0]
    sub v22.2D, v31.2D, v0.2D
    add v19.2D, v31.2D, v0.2D
    umlal v26.2D, v14.2S, v7.S[1]
    umlal v26.2D, v2.2S, v7.S[2]
    ldr q28, [sp, #240]
    str q19, [sp, #208]
    umlal2 v26.2D, v21.4S, v1.S[3]
    umov x10, v22.d[0]
    umov x7, v22.d[1]
    ldr q22, [sp, #288]
    ldr d0, [sp, #656]
    umlal2 v12.2D, v14.4S, v7.S[1]
    umlal2 v12.2D, v2.4S, v7.S[2]
    add x6, x10, x6
    ldr q20, [sp, #272]
    ushl v1.4S, v14.4S, v17.4S
    bfi x5, x6, #32, #29
    add x7, x7, x6, asr         #29
    umull2 v31.2D, v4.4S, v6.S[0]
    sub v30.2D, v24.2D, v26.2D
    str x5, [sp, #704]
    umlal v12.2D, v14.2S, v7.S[3]
    asr x6, x7, #29
    add v26.2D, v24.2D, v26.2D
    ldr d24, [sp, #664]
    umlal v12.2D, v13.2S, v2.S[0]
    and x5, x7, #0x1fffffff
    umov x23, v30.d[0]
    umlal v31.2D, v16.2S, v6.S[1]
    str q26, [sp, #224]
    umov x12, v30.d[1]
    umlal v31.2D, v4.2S, v6.S[2]
    add x6, x23, x6
    umlal2 v31.2D, v15.4S, v6.S[3]
    add x7, x12, x6, asr         #29
    bfi x5, x6, #32, #29
    sub v19.2D, v28.2D, v12.2D
    umlal2 v31.2D, v3.4S, v7.S[0]
    add v26.2D, v28.2D, v12.2D
    str x5, [sp, #712]
    umlal v31.2D, v15.2S, v7.S[1]
    and x5, x7, #0x1fffffff
    asr x6, x7, #29
    umov x12, v19.d[0]
    umlal v31.2D, v3.2S, v7.S[2]
    str q26, [sp, #240]
    umov x7, v19.d[1]
    umlal2 v31.2D, v14.4S, v7.S[3]
    add x6, x12, x6
    umlal2 v31.2D, v2.4S, v8.S[0]
    add x7, x7, x6, asr         #29
    bfi x5, x6, #32, #29
    umlal v31.2D, v1.2S, v2.S[1]
    ldr q23, [sp, #320]
    asr x6, x7, #29
    umull v12.2D, v5.2S, v6.S[0]
    sub v29.2D, v27.2D, v31.2D
    and x24, x7, #0x1fffffff
    umull v26.2D, v11.2S, v6.S[1]
    str x5, [sp, #720]
    add v30.2D, v27.2D, v31.2D
    umov x12, v29.d[0]
    umull v19.2D, v11.2S, v6.S[3]
    umov x7, v29.d[1]
    str q30, [sp, #256]
    umlal2 v12.2D, v16.4S, v6.S[1]
    add x6, x12, x6
    umlal2 v12.2D, v4.4S, v6.S[2]
    umlal v12.2D, v16.2S, v6.S[3]
    add x7, x7, x6, asr         #29
    bfi x24, x6, #32, #29
    str x24, [sp, #728]
    umlal v12.2D, v4.2S, v7.S[0]
    and x5, x7, #0x1fffffff
    asr x6, x7, #29
    umlal2 v12.2D, v15.4S, v7.S[1]
    umlal2 v12.2D, v3.4S, v7.S[2]
    umlal v12.2D, v15.2S, v7.S[3]
    umlal v12.2D, v3.2S, v8.S[0]
    umlal2 v12.2D, v14.4S, v8.S[1]
    ldr q14, [sp, #336]
    umlal2 v12.2D, v13.4S, v2.S[2]
    umlal v26.2D, v5.2S, v6.S[2]
    umlal2 v26.2D, v16.4S, v6.S[3]
    ushl v6.4S, v15.4S, v17.4S
    umlal2 v26.2D, v4.4S, v7.S[0]
    umlal v26.2D, v16.2S, v7.S[1]
    umlal v26.2D, v4.2S, v7.S[2]
    umlal2 v26.2D, v15.4S, v7.S[3]
    add v27.2D, v20.2D, v12.2D
    umlal2 v26.2D, v3.4S, v8.S[0]
    umlal v26.2D, v15.2S, v8.S[1]
    str q27, [sp, #272]
    umlal v26.2D, v3.2S, v8.S[2]
    umlal2 v26.2D, v1.4S, v2.S[3]
    sub v2.2D, v20.2D, v12.2D
    umull v13.2D, v11.2S, v7.S[1]
    umlal v2.2D, v0.2S, v18.2S
    sub v1.2D, v22.2D, v26.2D
    add v26.2D, v22.2D, v26.2D
    umlal v1.2D, v24.2S, v18.2S
    ldr d27, [sp, #680]
    str q26, [sp, #288]
    ldr d26, [sp, #688]
    umlal v19.2D, v5.2S, v7.S[0]
    umlal2 v19.2D, v16.4S, v7.S[1]
    umov x23, v1.d[1]
    ldr d20, [sp, #672]
    ldr q29, [sp, #304]
    umull v24.2D, v11.2S, v8.S[1]
    umov x24, v1.d[0]
    umlal2 v19.2D, v4.4S, v7.S[2]
    umov x7, v2.d[0]
    umov x12, v2.d[1]
    umlal v19.2D, v16.2S, v7.S[3]
    ushl v31.4S, v3.4S, v17.4S
    add x6, x7, x6
    add x7, x24, #0x2
    umlal v19.2D, v4.2S, v8.S[0]
    bfi x5, x6, #32, #29
    add x12, x12, x6, asr           #29
    umlal2 v19.2D, v15.4S, v8.S[1]
    str x5, [sp, #736]
    umlal2 v19.2D, v3.4S, v8.S[2]
    and x6, x12, #0x1fffffff
    asr x5, x12, #29
    umlal v19.2D, v15.2S, v8.S[3]
    umlal v19.2D, v31.2S, v3.S[0]
    add x12, x7, x5
    add x5, x23, x12, asr         #29
    umull v2.2D, v11.2S, v7.S[3]
    add x8, x12, x23, lsl         #29
    umlal v13.2D, v5.2S, v7.S[2]
    umlal2 v13.2D, v16.4S, v7.S[3]
    ldr q7, [sp, #352]
    asr x5, x5, #29
    umlal2 v13.2D, v4.4S, v8.S[0]
    lsr x7, x8, #35
    bfi x6, x8, #29, #35
    sub v0.2D, v29.2D, v19.2D
    add v22.2D, v29.2D, v19.2D
    umlal v13.2D, v16.2S, v8.S[1]
    umlal v0.2D, v20.2S, v18.2S
    str q22, [sp, #304]
    umlal v13.2D, v4.2S, v8.S[2]
    umlal2 v13.2D, v15.4S, v8.S[3]
    umlal2 v13.2D, v3.4S, v9.S[0]
    umlal v13.2D, v6.2S, v3.S[1]
    umlal v2.2D, v5.2S, v8.S[0]
    umlal2 v2.2D, v16.4S, v8.S[1]
    sub v22.2D, v23.2D, v13.2D
    umlal2 v2.2D, v4.4S, v8.S[2]
    add v19.2D, v23.2D, v13.2D
    ldr d23, [sp, #704]
    umlal v2.2D, v16.2S, v8.S[3]
    umov x8, v0.d[0]
    umlal v2.2D, v4.2S, v9.S[0]
    str q19, [sp, #320]
    umov x14, v0.d[1]
    umlal2 v2.2D, v15.4S, v9.S[1]
    ldr q15, [sp, #400]
    add x5, x8, x5
    umlal2 v2.2D, v31.4S, v3.S[2]
    umlal v22.2D, v27.2S, v18.2S
    ldr d27, [sp, #696]
    add x12, x14, x5, asr         #29
    add x9, x5, x14, lsl         #29
    umlal v24.2D, v5.2S, v8.S[2]
    asr x5, x12, #29
    umlal2 v24.2D, v16.4S, v8.S[3]
    sub v19.2D, v14.2D, v2.2D
    umlal2 v24.2D, v4.4S, v9.S[0]
    lsr x8, x9, #41
    bfi x7, x9, #23, #41
    add v12.2D, v14.2D, v2.2D
    umlal v24.2D, v16.2S, v9.S[1]
    umlal v19.2D, v26.2S, v18.2S
    ldr d26, [sp, #712]
    umov x16, v22.d[0]
    str q12, [sp, #336]
    umov x23, v22.d[1]
    umlal v24.2D, v4.2S, v9.S[2]
    umlal2 v24.2D, v6.4S, v3.S[3]
    ldr q3, [sp, #368]
    add x5, x16, x5
    ushl v6.4S, v16.4S, v17.4S
    ushl v2.4S, v4.4S, v17.4S
    umull v1.2D, v11.2S, v8.S[3]
    add x12, x23, x5, asr         #29
    umov x24, v19.d[0]
    add x10, x5, x23, lsl         #29
    umull v31.2D, v11.2S, v9.S[1]
    asr x5, x12, #29
    umov x23, v19.d[1]
    add v14.2D, v7.2D, v24.2D
    bfi x8, x10, #17, #47
    add x5, x24, x5
    umlal v1.2D, v5.2S, v9.S[0]
    sub v0.2D, v7.2D, v24.2D
    add x11, x5, x23, lsl           #29
    str q14, [sp, #352]
    ldr d14, [sp, #720]
    umlal2 v1.2D, v16.4S, v9.S[1]
    umlal2 v1.2D, v4.4S, v9.S[2]
    add x12, x23, x5, asr           #29
    ldr q7, [sp, #384]
    lsr x9, x10, #47
    umlal v1.2D, v16.2S, v9.S[3]
    bfi x9, x11, #11, #53
    lsr x10, x11, #53
    umlal v1.2D, v2.2S, v4.S[0]
    asr x5, x12, #29
    umlal v0.2D, v27.2S, v18.2S
    umlal v31.2D, v5.2S, v9.S[2]
    umlal2 v31.2D, v16.4S, v9.S[3]
    add v24.2D, v3.2D, v1.2D
    umlal2 v31.2D, v4.4S, v10.S[0]
    umov x11, v0.d[0]
    umlal v31.2D, v6.2S, v4.S[1]
    str q24, [sp, #368]
    umull v24.2D, v11.2S, v9.S[3]
    sub v30.2D, v3.2D, v1.2D
    add x5, x11, x5
    umov x23, v0.d[1]
    umull v1.2D, v11.2S, v10.S[1]
    umlal v30.2D, v23.2S, v18.2S
    add x12, x23, x5, asr         #29
    sub v3.2D, v7.2D, v31.2D
    umlal v24.2D, v5.2S, v10.S[0]
    add v8.2D, v7.2D, v31.2D
    ldr q31, [sp, #416]
    umlal2 v24.2D, v16.4S, v10.S[1]
    add x24, x5, x23, lsl         #29
    umlal v3.2D, v26.2S, v18.2S
    asr x5, x12, #29
    str q8, [sp, #384]
    umlal2 v24.2D, v2.4S, v4.S[2]
    bfi x10, x24, #5, #58
    umov x11, v30.d[0]
    umull v26.2D, v11.2S, v10.S[3]
    umov x14, v30.d[1]
    umlal v1.2D, v5.2S, v10.S[2]
    add x12, x11, x5
    add x5, x14, x12, asr         #29
    umov x23, v3.d[0]
    sub v0.2D, v15.2D, v24.2D
    add v2.2D, v15.2D, v24.2D
    ldr q15, [sp, #448]
    umlal2 v1.2D, v6.4S, v4.S[3]
    ldr d7, [sp, #728]
    ushl v27.4S, v5.4S, v17.4S
    asr x5, x5, #29
    umlal v0.2D, v14.2S, v18.2S
    add x23, x23, x5
    add x24, x12, x14, lsl           #29
    ushl v24.4S, v11.4S, v17.4S
    umlal v26.2D, v27.2S, v5.S[0]
    ldr q27, [sp, #432]
    umov x12, v3.d[1]
    str q2, [sp, #400]
    umull v24.2D, v24.2S, v5.S[1]
    bfi x10, x24, #63, #1
    lsr x11, x24, #1
    ldr d14, [sp, #736]
    sub v22.2D, v31.2D, v1.2D
    add v3.2D, v31.2D, v1.2D
    add x5, x12, x23, asr           #29
    add x20, x23, x12, lsl           #29
    umov x13, v0.d[0]
    str q3, [sp, #416]
    umlal v22.2D, v7.2S, v18.2S
    sub v31.2D, v27.2D, v26.2D
    asr x5, x5, #29
    add x5, x13, x5
    umov x14, v0.d[1]
    bfi x11, x20, #57, #7
    lsr x12, x20, #7
    umlal v31.2D, v14.2S, v18.2S
    add v2.2D, v15.2D, v24.2D
    add v4.2D, v27.2D, v26.2D
    add x20, x14, x5, asr         #29
    add x13, x5, x14, lsl         #29
    str q2, [sp, #448]
    umov x23, v22.d[0]
    asr x14, x20, #29
    umov x15, v22.d[1]
    str q4, [sp, #432]
    add x14, x23, x14
    movz x17, #317
    umov x20, v31.d[0]
    eor x16, x6, #0x40000000
    sub v0.2D, v15.2D, v24.2D
    sbfx x24, x16, #0, #31
    bfi x12, x13, #51, #13
    add x5, x15, x14, asr         #29
    add x15, x14, x15, lsl         #29
    umov x23, v31.d[1]
    mul x17, x24, x17
    lsr x14, x15, #19
    asr x5, x5, #29
    umov x19, v0.d[0]
    extr x16, x9, x8, #31
    add x22, x20, x5
    add x5, x23, x22, asr             #29
    movz x4, #60464, lsl #48
    lsr x13, x13, #13
    bfi x13, x15, #45, #19
    add x22, x22, x23, lsl           #29
    extr x6, x7, x6, #31
    asr x5, x5, #29
    add x5, x19, x5
    lsr x15, x22, #25
    bfi x14, x22, #39, #25
    bfi x15, x5, #33, #31
    asr x5, x5, #31
    extr x5, x5, x15, #31
    extr x24, x11, x10, #31
    extr x9, x10, x9, #31
    add x5, x5, x17, lsl         #21
    extr x21, x8, x7, #31
    and x4, x4, x5, asr         #63
    lsr x3, x5, #63
    subs x6, x6, x3
    extr x11, x12, x11, #31
    sbcs x23, x21, xzr
    str x6, [x0, #0]
    extr x12, x13, x12, #31
    str x23, [x0, #8]
    sbcs x6, x16, xzr
    extr x13, x14, x13, #31
    str x6, [x0, #16]
    sbcs x6, x9, xzr
    str x6, [x0, #24]
    extr x22, x15, x14, #31
    sbcs x6, x24, xzr
    str x6, [x0, #32]
    sbcs x6, x11, xzr
    str x6, [x0, #40]
    sbcs x6, x12, xzr
    str x6, [x0, #48]
    sbcs x6, x13, xzr
    str x6, [x0, #56]
    sbcs x6, x22, xzr
    str x6, [x0, #64]
    sbc x5, x5, x4
    str x5, [x0, #72]

// Square the uncarried input sum and cancel the two individual squares.
    ldr q8, [sp, #592]
    ldr q5, [sp, #544]
    movi v15.16B, #0
    movz x22, #2536, lsl #16
    dup v18.2S, w22
    ldr q25, [sp, #464]
    ldr q2, [sp, #496]
    mov x5, #0x100000000
    ldr q11, [sp, #640]
    dup v17.2D, x5
    mov x12, #0
    ldr q6, [sp, #560]
    ldr q10, [sp, #624]
    ldr q26, [sp, #528]
    ldr q14, [sp, #608]
    ldr q7, [sp, #576]
    ldr q23, [sp, #128]
    add v2.4S, v2.4S, v8.4S
    ldr q1, [sp, #480]
    add v0.4S, v25.4S, v6.4S
    ldr q9, [sp, #160]
    ldr q24, [sp, #192]
    add v5.4S, v5.4S, v11.4S
    shl v8.4S, v2.4S, #1
    ldr q21, [sp, #112]
    add v4.4S, v26.4S, v10.4S
    ldr q3, [sp, #512]
    ldr q29, [sp, #144]
    ext v11.16B, v5.16B, v15.16B, #4
    ushl v19.4S, v0.4S, v17.4S
    add v1.4S, v1.4S, v7.4S
    ldr q26, [sp, #176]
    shl v6.4S, v0.4S, #1
    shl v15.4S, v5.4S, #1
    umull v20.2D, v19.2S, v0.S[0]
    umull v31.2D, v1.2S, v6.S[0]
    ext v15.16B, v0.16B, v1.16B, #4
    umull2 v12.2D, v1.4S, v6.S[0]
    shl v7.4S, v1.4S, #1
    ushl v22.4S, v15.4S, v17.4S
    add v3.4S, v3.4S, v14.4S
    sub v20.2D, v20.2D, v21.2D
    umlal2 v31.2D, v15.4S, v6.S[1]
    umlal2 v31.2D, v19.4S, v0.S[2]
    ext v15.16B, v3.16B, v4.16B, #4
    umull2 v27.2D, v0.4S, v6.S[0]
    ext v16.16B, v4.16B, v5.16B, #4
    sub v28.2D, v31.2D, v29.2D
    mov x6, #0
    ext v14.16B, v2.16B, v3.16B, #4
    ext v13.16B, v1.16B, v2.16B, #4
    ushl v19.4S, v1.4S, v17.4S
    umlal v27.2D, v22.2S, v0.S[1]
    ushl v21.4S, v13.4S, v17.4S
    umlal v12.2D, v13.2S, v6.S[1]
    umlal v12.2D, v1.2S, v6.S[2]
    umov x7, v20.d[0]
    umov x14, v20.d[1]
    umull v29.2D, v2.2S, v6.S[0]
    sub v31.2D, v27.2D, v23.2D
    umull2 v27.2D, v3.4S, v6.S[0]
    add x5, x7, x12
    shl v10.4S, v4.4S, #1
    add x9, x14, x5, lsr           #29
    bfi x6, x5, #32, #29
    umlal2 v12.2D, v22.4S, v0.S[3]
    ldr q22, [sp, #208]
    str x6, [sp, #656]
    umov x23, v31.d[0]
    umlal2 v29.2D, v13.4S, v6.S[1]
    and x5, x9, #0x1fffffff
    lsr x6, x9, #29
    umov x7, v31.d[1]
    umlal2 v29.2D, v1.4S, v6.S[2]
    umov x24, v28.d[1]
    add x6, x23, x6
    umlal v29.2D, v13.2S, v6.S[3]
    bfi x5, x6, #32, #29
    add x7, x7, x6, lsr         #29
    umov x23, v28.d[0]
    umull2 v28.2D, v2.4S, v6.S[0]
    str x5, [sp, #664]
    sub v0.2D, v12.2D, v9.2D
    umlal v29.2D, v19.2S, v1.S[0]
    lsr x6, x7, #29
    umull v12.2D, v4.2S, v6.S[0]
    umov x12, v0.d[0]
    add x6, x23, x6
    umlal v28.2D, v14.2S, v6.S[1]
    umov x21, v0.d[1]
    and x5, x7, #0x1fffffff
    umlal v28.2D, v2.2S, v6.S[2]
    sub v20.2D, v29.2D, v26.2D
    ldr q26, [sp, #256]
    add x20, x24, x6, lsr             #29
    ldr d31, [sp, #656]
    ldr q30, [sp, #224]
    bfi x5, x6, #32, #29
    umlal2 v28.2D, v13.4S, v6.S[3]
    and x23, x20, #0x1fffffff
    umov x24, v20.d[1]
    lsr x14, x20, #29
    umlal2 v28.2D, v1.4S, v7.S[0]
    umlal v28.2D, v21.2S, v1.S[1]
    add x19, x12, x14
    umov x10, v20.d[0]
    str x5, [sp, #672]
    umull v0.2D, v3.2S, v6.S[0]
    add x15, x21, x19, lsr           #29
    bfi x23, x19, #32, #29
    str x23, [sp, #680]
    umlal v27.2D, v15.2S, v6.S[1]
    and x23, x15, #0x1fffffff
    umlal v27.2D, v3.2S, v6.S[2]
    lsr x7, x15, #29
    sub v29.2D, v28.2D, v24.2D
    add x12, x10, x7
    umlal2 v27.2D, v14.4S, v6.S[3]
    ldr q24, [sp, #240]
    bfi x23, x12, #32, #29
    add x12, x24, x12, lsr         #29
    umlal2 v27.2D, v2.4S, v7.S[0]
    umov x5, v29.d[0]
    str x23, [sp, #688]
    umlal v27.2D, v14.2S, v7.S[1]
    and x23, x12, #0x1fffffff
    umov x24, v29.d[1]
    umlal v27.2D, v2.2S, v7.S[2]
    lsr x12, x12, #29
    add x12, x5, x12
    umlal2 v27.2D, v21.4S, v1.S[3]
    add x14, x24, x12, lsr         #29
    umlal2 v0.2D, v14.4S, v6.S[1]
    bfi x23, x12, #32, #29
    str x23, [sp, #696]
    umlal2 v0.2D, v2.4S, v6.S[2]
    lsr x6, x14, #29
    sub v29.2D, v27.2D, v30.2D
    umlal v0.2D, v14.2S, v6.S[3]
    and x5, x14, #0x1fffffff
    shl v9.4S, v3.4S, #1
    umlal v0.2D, v2.2S, v7.S[0]
    umlal2 v0.2D, v13.4S, v7.S[1]
    ushl v13.4S, v2.4S, v17.4S
    umlal2 v0.2D, v19.4S, v1.S[2]
    ushl v1.4S, v14.4S, v17.4S
    ldr q19, [sp, #272]
    umlal2 v12.2D, v15.4S, v6.S[1]
    umov x23, v29.d[0]
    umlal2 v12.2D, v3.4S, v6.S[2]
    umov x12, v29.d[1]
    umlal v12.2D, v15.2S, v6.S[3]
    sub v0.2D, v0.2D, v22.2D
    umlal v12.2D, v3.2S, v7.S[0]
    umlal2 v12.2D, v14.4S, v7.S[1]
    umov x7, v0.d[0]
    umull2 v27.2D, v4.4S, v6.S[0]
    umov x24, v0.d[1]
    umlal2 v12.2D, v2.4S, v7.S[2]
    umlal v12.2D, v14.2S, v7.S[3]
    add x6, x7, x6
    add x7, x24, x6, lsr         #29
    bfi x5, x6, #32, #29
    umlal v12.2D, v13.2S, v2.S[0]
    str x5, [sp, #704]
    umlal v27.2D, v16.2S, v6.S[1]
    and x5, x7, #0x1fffffff
    lsr x6, x7, #29
    umlal v27.2D, v4.2S, v6.S[2]
    umlal2 v27.2D, v15.4S, v6.S[3]
    add x6, x23, x6
    add x7, x12, x6, lsr         #29
    bfi x5, x6, #32, #29
    umlal2 v27.2D, v3.4S, v7.S[0]
    sub v12.2D, v12.2D, v24.2D
    str x5, [sp, #712]
    umlal v27.2D, v15.2S, v7.S[1]
    ldr q24, [sp, #288]
    and x5, x7, #0x1fffffff
    lsr x6, x7, #29
    umlal v27.2D, v3.2S, v7.S[2]
    umov x12, v12.d[0]
    umlal2 v27.2D, v14.4S, v7.S[3]
    ldr d22, [sp, #664]
    umull v29.2D, v31.2S, v18.2S
    umov x7, v12.d[1]
    add x6, x12, x6
    bfi x5, x6, #32, #29
    umlal2 v27.2D, v2.4S, v8.S[0]
    ldr q30, [sp, #304]
    umlal v27.2D, v1.2S, v2.S[1]
    add x7, x7, x6, lsr             #29
    str x5, [sp, #720]
    umlal v29.2D, v5.2S, v6.S[0]
    umlal2 v29.2D, v16.4S, v6.S[1]
    and x5, x7, #0x1fffffff
    lsr x6, x7, #29
    umlal2 v29.2D, v4.4S, v6.S[2]
    sub v0.2D, v27.2D, v26.2D
    umlal v29.2D, v16.2S, v6.S[3]
    ldr d26, [sp, #680]
    umlal v29.2D, v4.2S, v7.S[0]
    ushl v27.4S, v3.4S, v17.4S
    umlal2 v29.2D, v15.4S, v7.S[1]
    umov x7, v0.d[0]
    umov x12, v0.d[1]
    umlal2 v29.2D, v3.4S, v7.S[2]
    add x6, x7, x6
    umlal v29.2D, v15.2S, v7.S[3]
    add x7, x12, x6, lsr         #29
    bfi x5, x6, #32, #29
    umull v31.2D, v22.2S, v18.2S
    str x5, [sp, #728]
    umlal v29.2D, v3.2S, v8.S[0]
    and x23, x7, #0x1fffffff
    lsr x6, x7, #29
    umlal2 v29.2D, v14.4S, v8.S[1]
    ldr q14, [sp, #320]
    umlal2 v29.2D, v13.4S, v2.S[2]
    ldr d13, [sp, #688]
    umlal v31.2D, v11.2S, v6.S[1]
    umlal v31.2D, v5.2S, v6.S[2]
    umlal2 v31.2D, v16.4S, v6.S[3]
    sub v12.2D, v29.2D, v19.2D
    umlal2 v31.2D, v4.4S, v7.S[0]
    umlal v31.2D, v16.2S, v7.S[1]
    umov x7, v12.d[0]
    umlal v31.2D, v4.2S, v7.S[2]
    umov x5, v12.d[1]
    umlal2 v31.2D, v15.4S, v7.S[3]
    add x6, x7, x6
    umlal2 v31.2D, v3.4S, v8.S[0]
    bfi x23, x6, #32, #29
    add x12, x5, x6, lsr             #29
    umlal v31.2D, v15.2S, v8.S[1]
    str x23, [sp, #736]
    ldr d0, [sp, #672]
    umlal v31.2D, v3.2S, v8.S[2]
    umlal2 v31.2D, v1.4S, v2.S[3]
    lsr x5, x12, #29
    and x6, x12, #0x1fffffff
    umull v23.2D, v26.2S, v18.2S
    umull v12.2D, v13.2S, v18.2S
    umull v0.2D, v0.2S, v18.2S
    sub v1.2D, v31.2D, v24.2D
    umlal v23.2D, v11.2S, v7.S[1]
    umlal v23.2D, v5.2S, v7.S[2]
    umov x7, v1.d[0]
    umlal2 v23.2D, v16.4S, v7.S[3]
    umov x12, v1.d[1]
    umlal2 v23.2D, v4.4S, v8.S[0]
    ldr d24, [sp, #704]
    add x7, x7, #0x2
    umlal v12.2D, v11.2S, v7.S[3]
    ldr q31, [sp, #336]
    add x5, x7, x5
    ldr d26, [sp, #696]
    ushl v2.4S, v4.4S, v17.4S
    umlal v12.2D, v5.2S, v8.S[0]
    add x8, x5, x12, lsl         #29
    umlal v23.2D, v16.2S, v8.S[1]
    umlal v23.2D, v4.2S, v8.S[2]
    add x5, x12, x5, lsr         #29
    lsr x7, x8, #35
    umlal2 v23.2D, v15.4S, v8.S[3]
    umlal2 v23.2D, v3.4S, v9.S[0]
    lsr x5, x5, #29
    bfi x6, x8, #29, #35
    umlal v0.2D, v11.2S, v6.S[3]
    ushl v6.4S, v15.4S, v17.4S
    umlal v0.2D, v5.2S, v7.S[0]
    umlal v23.2D, v6.2S, v3.S[1]
    umlal2 v0.2D, v16.4S, v7.S[1]
    umlal2 v0.2D, v4.4S, v7.S[2]
    umlal v0.2D, v16.2S, v7.S[3]
    ldr q7, [sp, #384]
    ldr q19, [sp, #352]
    sub v22.2D, v23.2D, v14.2D
    ldr d14, [sp, #712]
    umlal v0.2D, v4.2S, v8.S[0]
    umov x14, v22.d[1]
    umlal2 v0.2D, v15.4S, v8.S[1]
    umov x23, v22.d[0]
    umlal2 v0.2D, v3.4S, v8.S[2]
    umlal v0.2D, v15.2S, v8.S[3]
    umlal v0.2D, v27.2S, v3.S[0]
    umull v22.2D, v26.2S, v18.2S
    ldr q26, [sp, #368]
    umlal2 v12.2D, v16.4S, v8.S[1]
    umlal2 v12.2D, v4.4S, v8.S[2]
    sub v0.2D, v0.2D, v30.2D
    umlal v12.2D, v16.2S, v8.S[3]
    umlal v12.2D, v4.2S, v9.S[0]
    umlal2 v12.2D, v15.4S, v9.S[1]
    ldr d15, [sp, #728]
    umov x8, v0.d[0]
    umov x24, v0.d[1]
    umlal2 v12.2D, v27.4S, v3.S[2]
    umlal v22.2D, v11.2S, v8.S[1]
    add x13, x8, x5
    add x5, x24, x13, lsr         #29
    umlal v22.2D, v5.2S, v8.S[2]
    add x9, x13, x24, lsl         #29
    umlal2 v22.2D, v16.4S, v8.S[3]
    sub v20.2D, v12.2D, v31.2D
    umlal2 v22.2D, v4.4S, v9.S[0]
    lsr x5, x5, #29
    bfi x7, x9, #23, #41
    lsr x8, x9, #41
    add x5, x23, x5
    umlal v22.2D, v16.2S, v9.S[1]
    umov x23, v20.d[0]
    add x24, x14, x5, lsr         #29
    umlal v22.2D, v4.2S, v9.S[2]
    umov x12, v20.d[1]
    umlal2 v22.2D, v6.4S, v3.S[3]
    add x10, x5, x14, lsl         #29
    lsr x14, x24, #29
    umull v1.2D, v24.2S, v18.2S
    lsr x9, x10, #47
    sub v27.2D, v22.2D, v19.2D
    bfi x8, x10, #17, #47
    add x24, x23, x14
    umlal v1.2D, v11.2S, v8.S[3]
    ushl v6.4S, v16.4S, v17.4S
    ldr q24, [sp, #400]
    umlal v1.2D, v5.2S, v9.S[0]
    add x5, x12, x24, lsr             #29
    add x11, x24, x12, lsl           #29
    umlal2 v1.2D, v16.4S, v9.S[1]
    ldr d8, [sp, #736]
    umov x14, v27.d[0]
    lsr x5, x5, #29
    umlal2 v1.2D, v4.4S, v9.S[2]
    umov x23, v27.d[1]
    ldr d0, [sp, #720]
    bfi x9, x11, #11, #53
    movz x17, #317
    add x5, x14, x5
    umlal v1.2D, v16.2S, v9.S[3]
    add x12, x5, x23, lsl         #29
    umull v3.2D, v14.2S, v18.2S
    add x13, x23, x5, lsr         #29
    umlal v1.2D, v2.2S, v4.S[0]
    lsr x10, x11, #53
    bfi x10, x12, #5, #58
    umull v0.2D, v0.2S, v18.2S
    lsr x5, x13, #29
    umlal v3.2D, v11.2S, v9.S[1]
    umlal v3.2D, v5.2S, v9.S[2]
    sub v12.2D, v1.2D, v26.2D
    umlal2 v3.2D, v16.4S, v9.S[3]
    umlal2 v3.2D, v4.4S, v10.S[0]
    umov x11, v12.d[0]
    umlal v3.2D, v6.2S, v4.S[1]
    umov x24, v12.d[1]
    umlal v0.2D, v11.2S, v9.S[3]
    add x23, x11, x5
    umlal v0.2D, v5.2S, v10.S[0]
    add x12, x23, x24, lsl         #29
    umull v1.2D, v15.2S, v18.2S
    add x5, x24, x23, lsr         #29
    umlal2 v0.2D, v16.4S, v10.S[1]
    sub v23.2D, v3.2D, v7.2D
    lsr x11, x12, #1
    bfi x10, x12, #63, #1
    movz x4, #60464, lsl #48
    umlal2 v0.2D, v2.4S, v4.S[2]
    umov x19, v23.d[0]
    eor x15, x6, #0x40000000
    umlal v1.2D, v11.2S, v10.S[1]
    umov x24, v23.d[1]
    sbfx x23, x15, #0, #31
    lsr x22, x5, #29
    mul x21, x23, x17
    ushl v23.4S, v11.4S, v17.4S
    umull v14.2D, v8.2S, v18.2S
    add x23, x19, x22
    ldr q15, [sp, #432]
    umlal v1.2D, v5.2S, v10.S[2]
    add x13, x23, x24, lsl           #29
    ushl v3.4S, v5.4S, v17.4S
    extr x6, x7, x6, #31
    umlal2 v1.2D, v6.4S, v4.S[3]
    ldr q2, [sp, #416]
    sub v0.2D, v0.2D, v24.2D
    lsr x12, x13, #7
    bfi x11, x13, #57, #7
    umlal v14.2D, v11.2S, v10.S[3]
    add x5, x24, x23, lsr           #29
    extr x24, x8, x7, #31
    umov x22, v0.d[0]
    ldr q25, [sp, #448]
    umlal v14.2D, v3.2S, v5.S[0]
    umov x23, v0.d[1]
    umull v24.2D, v23.2S, v5.S[1]
    lsr x5, x5, #29
    add x5, x22, x5
    sub v1.2D, v1.2D, v2.2D
    add x15, x23, x5, lsr         #29
    add x14, x5, x23, lsl         #29
    sub v2.2D, v14.2D, v15.2D
    umov x20, v1.d[0]
    umov x22, v1.d[1]
    sub v0.2D, v24.2D, v25.2D
    lsr x5, x15, #29
    lsr x13, x14, #13
    bfi x12, x14, #51, #13
    umov x19, v2.d[1]
    add x14, x20, x5
    umov x23, v0.d[0]
    add x5, x22, x14, lsr           #29
    umov x16, v2.d[0]
    extr x20, x11, x10, #31
    extr x15, x12, x11, #31
    lsr x5, x5, #29
    extr x8, x9, x8, #31
    add x5, x16, x5
    add x16, x19, x5, lsr             #29
    add x5, x5, x19, lsl             #29
    lsr x16, x16, #29
    add x7, x14, x22, lsl           #29
    add x14, x23, x16
    lsr x23, x5, #25
    bfi x23, x14, #33, #31
    lsr x22, x14, #31
    lsr x14, x7, #19
    bfi x14, x5, #39, #25
    extr x22, x22, x23, #31
    extr x23, x23, x14, #31
    bfi x13, x7, #45, #19
    extr x7, x14, x13, #31
    add x21, x22, x21, lsl         #21
    extr x17, x13, x12, #31
    and x4, x4, x21, asr         #63
    lsr x3, x21, #63
    subs x13, x6, x3
    extr x5, x10, x9, #31
    str x13, [x0, #80]
    sbcs x24, x24, xzr
    str x24, [x0, #88]
    sbcs x24, x8, xzr
    str x24, [x0, #96]
    sbcs x12, x5, xzr
    str x12, [x0, #104]
    sbcs x20, x20, xzr
    str x20, [x0, #112]
    sbcs x6, x15, xzr
    str x6, [x0, #120]
    sbcs x12, x17, xzr
    str x12, [x0, #128]
    sbcs x11, x7, xzr
    str x11, [x0, #136]
    sbcs x6, x23, xzr
    str x6, [x0, #144]
    sbc x5, x21, x4
    str x5, [x0, #152]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #752
    ret
#if defined(__ELF__)
.size CDECL(fp2_sqr), .-CDECL(fp2_sqr)
#endif

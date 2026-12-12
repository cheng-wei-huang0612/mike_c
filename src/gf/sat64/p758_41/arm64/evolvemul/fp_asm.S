// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Cesare Huang
// EvolveMul Cortex-A76 kernels. Source archive hashes are listed per function.
// p = 41 * 2^758 - 1, R = 2^768. Coefficients use 12 little-endian 64-bit limbs.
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

// gf/41t2p758m1/fp/montmul/ucano_ucano/single/opt/__5.opt.4d44f2d54fa0f685.s
// SHA-256 4d44f2d54fa0f68514f6c4e7544bed320c94c5744bb4572a42efd562c84bf11f
// Stack frame: 656 bytes.
.p2align 4
.global CDECL(fp_mul)
#if defined(__ELF__)
.type CDECL(fp_mul), %function
#endif
CDECL(fp_mul):
    sub sp, sp, #656
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    ldr q30, [x2, #0]
    ldr q8, [x2, #16]
    movi v25.16B, #255
    mov x10, #0
    ldr q11, [x1, #16]
    movi v0.16B, #0
    movi v28.16B, #255
    ldr q19, [x1, #0]
    ldr q7, [x1, #48]
    ldr q18, [x1, #32]
    ushr v5.4S, v25.4S, #3
    ushr v9.4S, v28.4S, #3
    ext v20.16B, v30.16B, v8.16B, #14
    ext v22.16B, v30.16B, v30.16B, #7
    ext v28.16B, v19.16B, v11.16B, #14
    ext v3.16B, v19.16B, v19.16B, #7
    ushr v6.2D, v20.2D, #4
    ext v1.16B, v20.16B, v20.16B, #7
    ext v16.16B, v11.16B, v18.16B, #13
    ushr v3.2D, v3.2D, #2
    ushr v24.2D, v1.2D, #6
    ext v29.16B, v18.16B, v7.16B, #11
    zip1 v3.2D, v19.2D, v3.2D
    ushr v22.2D, v22.2D, #2
    zip1 v13.2D, v6.2D, v24.2D
    ext v6.16B, v16.16B, v16.16B, #7
    ext v26.16B, v28.16B, v28.16B, #7
    ushr v11.2D, v29.2D, #4
    ushr v31.2D, v13.2D, #29
    zip1 v22.2D, v30.2D, v22.2D
    ushr v24.2D, v6.2D, #2
    ext v1.16B, v29.16B, v29.16B, #7
    trn1 v6.4S, v13.4S, v31.4S
    ushr v17.2D, v22.2D, #29
    zip1 v4.2D, v16.2D, v24.2D
    ushr v1.2D, v1.2D, #6
    ushr v2.2D, v26.2D, #6
    trn1 v7.4S, v22.4S, v17.4S
    zip1 v10.2D, v11.2D, v1.2D
    ushr v1.2D, v28.2D, #4
    and v7.16B, v7.16B, v5.16B
    ushr v30.2D, v3.2D, #29
    zip1 v2.2D, v1.2D, v2.2D
    ushr v29.2D, v10.2D, #29
    trn1 v1.4S, v10.4S, v29.4S
    ushr v12.2D, v4.2D, #29
    trn1 v3.4S, v3.4S, v30.4S
    ushr v21.2D, v2.2D, #29
    trn1 v23.4S, v4.4S, v12.4S
    and v1.16B, v1.16B, v9.16B
    trn1 v2.4S, v2.4S, v21.4S
    and v3.16B, v3.16B, v9.16B
    and v6.16B, v6.16B, v5.16B
    and v4.16B, v23.16B, v9.16B
    and v2.16B, v2.16B, v9.16B
    ins v1.d[1], x10
    ldr q9, [x2, #32]
    ext v8.16B, v8.16B, v9.16B, #13
    ext v10.16B, v8.16B, v8.16B, #7
    ushr v10.2D, v10.2D, #2
    zip1 v8.2D, v8.2D, v10.2D
    ushr v10.2D, v8.2D, #29
    trn1 v8.4S, v8.4S, v10.4S
    and v8.16B, v8.16B, v5.16B
    ldr q10, [x2, #48]
    ext v9.16B, v9.16B, v10.16B, #11
    ext v10.16B, v9.16B, v9.16B, #7
    ushr v9.2D, v9.2D, #4
    ushr v10.2D, v10.2D, #6
    zip1 v9.2D, v9.2D, v10.2D
    ushr v10.2D, v9.2D, #29
    trn1 v9.4S, v9.4S, v10.4S
    and v5.16B, v9.16B, v5.16B
    mov x5, #0
    ins v5.d[1], x5
    ext v9.16B, v0.16B, v3.16B, #12
    ext v10.16B, v3.16B, v2.16B, #4
    ext v11.16B, v2.16B, v4.16B, #4
    ext v12.16B, v4.16B, v1.16B, #4
    ext v13.16B, v1.16B, v0.16B, #4
    smull v14.2D, v3.2S, v7.S[0]
    smlal v14.2D, v9.2S, v7.S[1]
    str q14, [sp, #112]
    smull2 v14.2D, v3.4S, v7.S[0]
    smlal v14.2D, v10.2S, v7.S[1]
    smlal v14.2D, v3.2S, v7.S[2]
    smull v19.2D, v4.2S, v7.S[0]
    smlal v14.2D, v9.2S, v7.S[3]
    smull2 v29.2D, v2.4S, v7.S[0]
    smull2 v25.2D, v4.4S, v7.S[0]
    smlal2 v19.2D, v11.4S, v7.S[1]
    smlal2 v19.2D, v2.4S, v7.S[2]
    str q14, [sp, #128]
    smlal v19.2D, v11.2S, v7.S[3]
    smlal v19.2D, v2.2S, v6.S[0]
    smlal2 v19.2D, v10.4S, v6.S[1]
    smlal2 v19.2D, v3.4S, v6.S[2]
    smlal v19.2D, v10.2S, v6.S[3]
    smlal v19.2D, v3.2S, v8.S[0]
    smlal v19.2D, v9.2S, v8.S[1]
    smull v26.2D, v2.2S, v7.S[0]
    smlal v29.2D, v11.2S, v7.S[1]
    smlal v29.2D, v2.2S, v7.S[2]
    str q19, [sp, #176]
    smlal2 v29.2D, v10.4S, v7.S[3]
    smlal2 v29.2D, v3.4S, v6.S[0]
    smlal v29.2D, v10.2S, v6.S[1]
    smlal v29.2D, v3.2S, v6.S[2]
    smlal v29.2D, v9.2S, v6.S[3]
    smlal2 v26.2D, v10.4S, v7.S[1]
    smlal2 v26.2D, v3.4S, v7.S[2]
    smlal v26.2D, v10.2S, v7.S[3]
    str q29, [sp, #160]
    smlal v26.2D, v3.2S, v6.S[0]
    smlal v26.2D, v9.2S, v6.S[1]
    smlal v25.2D, v12.2S, v7.S[1]
    smlal v25.2D, v4.2S, v7.S[2]
    smlal2 v25.2D, v11.4S, v7.S[3]
    str q26, [sp, #144]
    smlal2 v25.2D, v2.4S, v6.S[0]
    smlal v25.2D, v11.2S, v6.S[1]
    smlal v25.2D, v2.2S, v6.S[2]
    smlal2 v25.2D, v10.4S, v6.S[3]
    smlal2 v25.2D, v3.4S, v8.S[0]
    smull v14.2D, v1.2S, v7.S[0]
    smlal v25.2D, v10.2S, v8.S[1]
    smlal v25.2D, v3.2S, v8.S[2]
    smlal v25.2D, v9.2S, v8.S[3]
    smlal2 v14.2D, v12.4S, v7.S[1]
    smlal2 v14.2D, v4.4S, v7.S[2]
    str q25, [sp, #192]
    smlal v14.2D, v12.2S, v7.S[3]
    smlal v14.2D, v4.2S, v6.S[0]
    smlal2 v14.2D, v11.4S, v6.S[1]
    smlal2 v14.2D, v2.4S, v6.S[2]
    smlal v14.2D, v11.2S, v6.S[3]
    smlal v14.2D, v2.2S, v8.S[0]
    smlal2 v14.2D, v10.4S, v8.S[1]
    smlal2 v14.2D, v3.4S, v8.S[2]
    smlal v14.2D, v10.2S, v8.S[3]
    smlal v14.2D, v3.2S, v5.S[0]
    smlal v14.2D, v9.2S, v5.S[1]
    smull v9.2D, v13.2S, v7.S[1]
    smull v21.2D, v13.2S, v8.S[3]
    str q14, [sp, #208]
    smlal v9.2D, v1.2S, v7.S[2]
    smlal2 v9.2D, v12.4S, v7.S[3]
    smlal2 v9.2D, v4.4S, v6.S[0]
    smlal v9.2D, v12.2S, v6.S[1]
    smlal v9.2D, v4.2S, v6.S[2]
    smlal2 v9.2D, v11.4S, v6.S[3]
    smlal2 v9.2D, v2.4S, v8.S[0]
    smlal v9.2D, v11.2S, v8.S[1]
    smlal v9.2D, v2.2S, v8.S[2]
    smlal2 v9.2D, v10.4S, v8.S[3]
    smlal2 v9.2D, v3.4S, v5.S[0]
    smlal v9.2D, v10.2S, v5.S[1]
    str q9, [sp, #224]
    smull v9.2D, v13.2S, v7.S[3]
    smlal v9.2D, v1.2S, v6.S[0]
    smlal2 v9.2D, v12.4S, v6.S[1]
    smlal2 v9.2D, v4.4S, v6.S[2]
    smlal v9.2D, v12.2S, v6.S[3]
    smlal v9.2D, v4.2S, v8.S[0]
    smlal2 v9.2D, v11.4S, v8.S[1]
    smlal2 v9.2D, v2.4S, v8.S[2]
    smlal v9.2D, v11.2S, v8.S[3]
    smlal v9.2D, v2.2S, v5.S[0]
    smlal2 v9.2D, v10.4S, v5.S[1]
    str q9, [sp, #240]
    smull v9.2D, v13.2S, v6.S[1]
    smlal v9.2D, v1.2S, v6.S[2]
    smlal2 v9.2D, v12.4S, v6.S[3]
    ldr q31, [x1, #64]
    movi v29.16B, #255
    ldr q23, [x1, #80]
    ldr q10, [x1, #48]
    smlal2 v9.2D, v4.4S, v8.S[0]
    smlal v9.2D, v12.2S, v8.S[1]
    smull v15.2D, v13.2S, v6.S[3]
    smlal v9.2D, v4.2S, v8.S[2]
    ext v20.16B, v31.16B, v23.16B, #15
    ext v24.16B, v10.16B, v31.16B, #2
    smlal2 v9.2D, v11.4S, v8.S[3]
    ushr v17.2D, v20.2D, #6
    smlal v15.2D, v1.2S, v8.S[0]
    ext v28.16B, v24.16B, v24.16B, #8
    smlal2 v15.2D, v12.4S, v8.S[1]
    smlal2 v15.2D, v4.4S, v8.S[2]
    ext v25.16B, v31.16B, v23.16B, #1
    ext v14.16B, v20.16B, v20.16B, #8
    smlal v15.2D, v12.2S, v8.S[3]
    smlal v15.2D, v4.2S, v5.S[0]
    ext v30.16B, v25.16B, v25.16B, #7
    smlal2 v15.2D, v11.4S, v5.S[1]
    ushr v22.2D, v25.2D, #2
    ushr v27.2D, v30.2D, #4
    smlal2 v9.2D, v2.4S, v5.S[0]
    smlal v9.2D, v11.2S, v5.S[1]
    zip1 v31.2D, v17.2D, v14.2D
    zip1 v20.2D, v22.2D, v27.2D
    smull v18.2D, v13.2S, v8.S[1]
    str q15, [sp, #272]
    ushr v14.2D, v31.2D, #29
    smull v25.2D, v13.2S, v5.S[1]
    smlal v21.2D, v1.2S, v5.S[0]
    ushr v10.2D, v24.2D, #6
    str q9, [sp, #256]
    ushr v9.4S, v29.4S, #3
    smlal v18.2D, v1.2S, v8.S[2]
    smlal2 v18.2D, v12.4S, v8.S[3]
    zip1 v10.2D, v10.2D, v28.2D
    str q25, [sp, #320]
    ushr v11.2D, v20.2D, #29
    smlal2 v18.2D, v4.4S, v5.S[0]
    smlal v18.2D, v12.2S, v5.S[1]
    ushr v17.2D, v10.2D, #29
    smlal2 v21.2D, v12.4S, v5.S[1]
    movi v30.16B, #0
    trn1 v10.4S, v10.4S, v17.4S
    trn1 v11.4S, v20.4S, v11.4S
    trn1 v19.4S, v31.4S, v14.4S
    ext v12.16B, v23.16B, v30.16B, #14
    str q18, [sp, #288]
    and v10.16B, v10.16B, v9.16B
    and v13.16B, v11.16B, v9.16B
    and v11.16B, v19.16B, v9.16B
    str q21, [sp, #304]
    ext v14.16B, v12.16B, v12.16B, #7
    ushr v12.2D, v12.2D, #2
    ushr v14.2D, v14.2D, #4
    zip1 v12.2D, v12.2D, v14.2D
    ushr v14.2D, v12.2D, #29
    trn1 v12.4S, v12.4S, v14.4S
    and v9.16B, v12.16B, v9.16B
    movi v12.16B, #255
    ushr v12.4S, v12.4S, #3
    ldr q14, [x2, #48]
    ldr q15, [x2, #64]
    ext v14.16B, v14.16B, v15.16B, #2
    ext v16.16B, v14.16B, v14.16B, #8
    ushr v14.2D, v14.2D, #6
    zip1 v14.2D, v14.2D, v16.2D
    ushr v16.2D, v14.2D, #29
    trn1 v14.4S, v14.4S, v16.4S
    and v14.16B, v14.16B, v12.16B
    ldr q16, [x2, #80]
    ext v17.16B, v15.16B, v16.16B, #1
    ext v18.16B, v17.16B, v17.16B, #7
    ushr v17.2D, v17.2D, #2
    ushr v18.2D, v18.2D, #4
    zip1 v17.2D, v17.2D, v18.2D
    ushr v18.2D, v17.2D, #29
    trn1 v17.4S, v17.4S, v18.4S
    and v17.16B, v17.16B, v12.16B
    ext v15.16B, v15.16B, v16.16B, #15
    ext v18.16B, v15.16B, v15.16B, #8
    ushr v15.2D, v15.2D, #6
    smull v25.2D, v11.2S, v14.S[0]
    smull v23.2D, v13.2S, v14.S[0]
    ext v19.16B, v13.16B, v11.16B, #4
    smull2 v24.2D, v13.4S, v14.S[0]
    zip1 v15.2D, v15.2D, v18.2D
    ext v20.16B, v11.16B, v9.16B, #4
    smull2 v22.2D, v10.4S, v14.S[0]
    ushr v31.2D, v15.2D, #29
    smlal2 v25.2D, v19.4S, v14.S[1]
    smlal2 v25.2D, v13.4S, v14.S[2]
    ext v18.16B, v10.16B, v13.16B, #4
    trn1 v15.4S, v15.4S, v31.4S
    smlal v25.2D, v19.2S, v14.S[3]
    smlal v25.2D, v13.2S, v17.S[0]
    movi v29.16B, #0
    smlal2 v25.2D, v18.4S, v17.S[1]
    and v15.16B, v15.16B, v12.16B
    ext v29.16B, v16.16B, v29.16B, #14
    smlal2 v25.2D, v10.4S, v17.S[2]
    smlal v25.2D, v18.2S, v17.S[3]
    ext v16.16B, v0.16B, v10.16B, #12
    smlal v25.2D, v10.2S, v15.S[0]
    ext v27.16B, v29.16B, v29.16B, #7
    smlal v22.2D, v18.2S, v14.S[1]
    ushr v29.2D, v29.2D, #2
    smlal v22.2D, v10.2S, v14.S[2]
    ushr v31.2D, v27.2D, #4
    smlal v22.2D, v16.2S, v14.S[3]
    zip1 v27.2D, v29.2D, v31.2D
    smull2 v26.2D, v11.4S, v14.S[0]
    smull v21.2D, v10.2S, v14.S[0]
    ushr v29.2D, v27.2D, #29
    smlal v24.2D, v19.2S, v14.S[1]
    smlal v24.2D, v13.2S, v14.S[2]
    trn1 v30.4S, v27.4S, v29.4S
    smlal v26.2D, v20.2S, v14.S[1]
    smlal v26.2D, v11.2S, v14.S[2]
    and v12.16B, v30.16B, v12.16B
    smlal2 v26.2D, v19.4S, v14.S[3]
    smlal2 v26.2D, v13.4S, v17.S[0]
    smlal2 v24.2D, v18.4S, v14.S[3]
    smlal2 v24.2D, v10.4S, v17.S[0]
    smlal v24.2D, v18.2S, v17.S[1]
    smlal v24.2D, v10.2S, v17.S[2]
    smlal v24.2D, v16.2S, v17.S[3]
    smlal v25.2D, v16.2S, v15.S[1]
    smlal v21.2D, v16.2S, v14.S[1]
    smlal2 v23.2D, v18.4S, v14.S[1]
    smlal2 v23.2D, v10.4S, v14.S[2]
    smlal v23.2D, v18.2S, v14.S[3]
    smlal v23.2D, v10.2S, v17.S[0]
    smlal v23.2D, v16.2S, v17.S[1]
    smlal v26.2D, v19.2S, v17.S[1]
    smlal v26.2D, v13.2S, v17.S[2]
    smlal2 v26.2D, v18.4S, v17.S[3]
    smlal2 v26.2D, v10.4S, v15.S[0]
    smlal v26.2D, v18.2S, v15.S[1]
    smlal v26.2D, v10.2S, v15.S[2]
    smlal v26.2D, v16.2S, v15.S[3]
    smull v16.2D, v9.2S, v14.S[0]
    smlal2 v16.2D, v20.4S, v14.S[1]
    smlal2 v16.2D, v11.4S, v14.S[2]
    smlal v16.2D, v20.2S, v14.S[3]
    smlal v16.2D, v11.2S, v17.S[0]
    smlal2 v16.2D, v19.4S, v17.S[1]
    smlal2 v16.2D, v13.4S, v17.S[2]
    smlal v16.2D, v19.2S, v17.S[3]
    smlal v16.2D, v13.2S, v15.S[0]
    smlal2 v16.2D, v18.4S, v15.S[1]
    smlal2 v16.2D, v10.4S, v15.S[2]
    smlal v16.2D, v18.2S, v15.S[3]
    smlal v16.2D, v10.2S, v12.S[0]
    smull v27.2D, v9.2S, v14.S[2]
    smlal2 v27.2D, v20.4S, v14.S[3]
    smlal2 v27.2D, v11.4S, v17.S[0]
    smlal v27.2D, v20.2S, v17.S[1]
    smlal v27.2D, v11.2S, v17.S[2]
    smlal2 v27.2D, v19.4S, v17.S[3]
    smlal2 v27.2D, v13.4S, v15.S[0]
    smlal v27.2D, v19.2S, v15.S[1]
    smlal v27.2D, v13.2S, v15.S[2]
    smlal2 v27.2D, v18.4S, v15.S[3]
    smlal2 v27.2D, v10.4S, v12.S[0]
    smull v18.2D, v9.2S, v17.S[0]
    smlal2 v18.2D, v20.4S, v17.S[1]
    sub v6.4S, v17.4S, v6.4S
    mov x8, #0
    movz x5, #656
    smull v31.2D, v9.2S, v15.S[2]
    smull v28.2D, v9.2S, v17.S[2]
    sub v3.4S, v10.4S, v3.4S
    smull v29.2D, v9.2S, v15.S[0]
    sub v1.4S, v9.4S, v1.4S
    smull v30.2D, v9.2S, v12.S[0]
    ext v9.16B, v0.16B, v3.16B, #12
    ext v0.16B, v1.16B, v0.16B, #4
    smlal2 v31.2D, v20.4S, v15.S[3]
    smlal2 v31.2D, v11.4S, v12.S[0]
    sub v5.4S, v12.4S, v5.4S
    sub v2.4S, v13.4S, v2.4S
    smlal2 v28.2D, v20.4S, v17.S[3]
    smlal2 v28.2D, v11.4S, v15.S[0]
    sub v4.4S, v11.4S, v4.4S
    str q30, [sp, #528]
    ldr q30, [sp, #112]
    ext v10.16B, v3.16B, v2.16B, #4
    smlal2 v29.2D, v20.4S, v15.S[1]
    str q31, [sp, #512]
    sub v8.4S, v15.4S, v8.4S
    smlal2 v29.2D, v11.4S, v15.S[2]
    smlal v29.2D, v20.2S, v15.S[3]
    sub v7.4S, v14.4S, v7.4S
    ldr q14, [sp, #128]
    smlal2 v18.2D, v11.4S, v17.S[2]
    umov x7, v30.d[0]
    smlal v18.2D, v20.2S, v17.S[3]
    ldr q17, [sp, #144]
    umov x16, v30.d[1]
    smlal v28.2D, v20.2S, v15.S[1]
    add x21, x7, x8
    umov x7, v14.d[1]
    smlal v18.2D, v11.2S, v15.S[0]
    and x14, x21, #0x1fffffff
    add x11, x16, x21, lsr           #29
    umov x6, v14.d[0]
    smlal v29.2D, v11.2S, v12.S[0]
    smlal v28.2D, v11.2S, v15.S[2]
    ext v11.16B, v2.16B, v4.16B, #4
    smlal2 v18.2D, v19.4S, v15.S[1]
    str q29, [sp, #496]
    bfi x14, x11, #32, #29
    lsr x16, x11, #29
    add x6, x6, x16
    str x14, [sp, #544]
    ldr q14, [sp, #160]
    smlal2 v18.2D, v13.4S, v15.S[2]
    add x7, x7, x6, lsr           #29
    and x6, x6, #0x1fffffff
    smlal v18.2D, v19.2S, v15.S[3]
    ldr q20, [sp, #208]
    smlal v18.2D, v13.2S, v12.S[0]
    bfi x6, x7, #32, #29
    smlal2 v28.2D, v19.4S, v15.S[3]
    ldr q15, [sp, #176]
    str x6, [sp, #552]
    lsr x7, x7, #29
    smlal2 v28.2D, v13.4S, v12.S[0]
    umov x6, v17.d[0]
    ext v12.16B, v4.16B, v1.16B, #4
    dup v13.2S, w5
    add x6, x6, x7
    umov x7, v17.d[1]
    ldr q17, [sp, #192]
    add x7, x7, x6, lsr           #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #560]
    umov x6, v14.d[0]
    add x6, x6, x7
    umov x7, v14.d[1]
    add x7, x7, x6, lsr           #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    str x6, [sp, #568]
    umov x6, v15.d[0]
    lsr x7, x7, #29
    add x6, x6, x7
    umov x7, v15.d[1]
    add x7, x7, x6, lsr           #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    umov x11, v17.d[0]
    ldr q14, [sp, #256]
    smull v31.2D, v3.2S, v7.S[0]
    umov x14, v17.d[1]
    ldr q30, [sp, #240]
    lsr x7, x7, #29
    smull2 v29.2D, v3.4S, v7.S[0]
    ldr q17, [sp, #112]
    add x7, x11, x7
    smull v15.2D, v2.2S, v7.S[0]
    str x6, [sp, #576]
    add x11, x14, x7, lsr           #29
    and x24, x7, #0x1fffffff
    ldr q19, [sp, #224]
    smlal v31.2D, v9.2S, v7.S[1]
    umov x6, v20.d[0]
    lsr x7, x11, #29
    umov x14, v20.d[1]
    bfi x24, x11, #32, #29
    smlal v29.2D, v10.2S, v7.S[1]
    str x24, [sp, #584]
    smlal v29.2D, v3.2S, v7.S[2]
    add x6, x6, x7
    sub v31.2D, v19.2D, v31.2D
    ldr q19, [sp, #128]
    add x8, x14, x6, lsr           #29
    smlal v29.2D, v9.2S, v7.S[3]
    smlal2 v15.2D, v10.4S, v7.S[1]
    and x6, x6, #0x1fffffff
    lsr x7, x8, #29
    bfi x6, x8, #32, #29
    add v31.2D, v31.2D, v17.2D
    smlal2 v15.2D, v3.4S, v7.S[2]
    smlal v15.2D, v10.2S, v7.S[3]
    str x6, [sp, #592]
    add v31.2D, v31.2D, v21.2D
    sub v30.2D, v30.2D, v29.2D
    add v17.2D, v30.2D, v19.2D
    umov x6, v31.d[0]
    umov x14, v31.d[1]
    add x6, x6, x7
    add v17.2D, v17.2D, v22.2D
    add x7, x14, x6, lsr           #29
    and x11, x6, #0x1fffffff
    umov x6, v17.d[0]
    bfi x11, x7, #32, #29
    lsr x14, x7, #29
    umov x7, v17.d[1]
    add x14, x6, x14
    str x11, [sp, #600]
    and x6, x14, #0x1fffffff
    add x7, x7, x14, lsr           #29
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #608]
    smlal v15.2D, v3.2S, v6.S[0]
    smlal v15.2D, v9.2S, v6.S[1]
    ldr q17, [sp, #144]
    sub v14.2D, v14.2D, v15.2D
    add v14.2D, v14.2D, v17.2D
    add v14.2D, v14.2D, v23.2D
    ldr q15, [sp, #272]
    smull2 v17.2D, v2.4S, v7.S[0]
    smlal v17.2D, v11.2S, v7.S[1]
    smlal v17.2D, v2.2S, v7.S[2]
    smlal2 v17.2D, v10.4S, v7.S[3]
    smlal2 v17.2D, v3.4S, v6.S[0]
    smlal v17.2D, v10.2S, v6.S[1]
    smlal v17.2D, v3.2S, v6.S[2]
    smlal v17.2D, v9.2S, v6.S[3]
    ldr q19, [sp, #160]
    sub v15.2D, v15.2D, v17.2D
    add v15.2D, v15.2D, v19.2D
    add v15.2D, v15.2D, v24.2D
    ldr q17, [sp, #288]
    smull v19.2D, v4.2S, v7.S[0]
    smlal2 v19.2D, v11.4S, v7.S[1]
    smlal2 v19.2D, v2.4S, v7.S[2]
    smlal v19.2D, v11.2S, v7.S[3]
    smlal v19.2D, v2.2S, v6.S[0]
    smlal2 v19.2D, v10.4S, v6.S[1]
    smlal2 v19.2D, v3.4S, v6.S[2]
    smlal v19.2D, v10.2S, v6.S[3]
    smlal v19.2D, v3.2S, v8.S[0]
    smlal v19.2D, v9.2S, v8.S[1]
    ldr q30, [sp, #304]
    smull2 v29.2D, v4.4S, v7.S[0]
    ldr q20, [sp, #176]
    umov x6, v14.d[0]
    sub v19.2D, v17.2D, v19.2D
    ldr q31, [sp, #192]
    umov x16, v14.d[1]
    add x21, x6, x7
    umov x11, v15.d[1]
    smull v17.2D, v1.2S, v7.S[0]
    add x7, x16, x21, lsr               #29
    and x6, x21, #0x1fffffff
    umov x14, v15.d[0]
    ldr q15, [sp, #320]
    add v19.2D, v19.2D, v20.2D
    smlal v29.2D, v12.2S, v7.S[1]
    smlal v29.2D, v4.2S, v7.S[2]
    lsr x16, x7, #29
    bfi x6, x7, #32, #29
    add v19.2D, v19.2D, v25.2D
    str x6, [sp, #616]
    add x6, x14, x16
    smlal2 v29.2D, v11.4S, v7.S[3]
    and x9, x6, #0x1fffffff
    smlal2 v29.2D, v2.4S, v6.S[0]
    add x6, x11, x6, lsr               #29
    umov x12, v19.d[0]
    smlal v29.2D, v11.2S, v6.S[1]
    lsr x7, x6, #29
    smlal v29.2D, v2.2S, v6.S[2]
    umov x21, v19.d[1]
    bfi x9, x6, #32, #29
    add x6, x12, x7
    str x9, [sp, #624]
    smlal2 v29.2D, v10.4S, v6.S[3]
    add x14, x21, x6, lsr               #29
    and x6, x6, #0x1fffffff
    smlal2 v29.2D, v3.4S, v8.S[0]
    smlal v29.2D, v10.2S, v8.S[1]
    lsr x7, x14, #29
    smlal v29.2D, v3.2S, v8.S[2]
    smlal v29.2D, v9.2S, v8.S[3]
    smlal2 v17.2D, v12.4S, v7.S[1]
    smlal2 v17.2D, v4.4S, v7.S[2]
    bfi x6, x14, #32, #29
    smlal v17.2D, v12.2S, v7.S[3]
    sub v14.2D, v30.2D, v29.2D
    str x6, [sp, #632]
    smlal v17.2D, v4.2S, v6.S[0]
    smlal2 v17.2D, v11.4S, v6.S[1]
    add v14.2D, v14.2D, v31.2D
    smlal2 v17.2D, v2.4S, v6.S[2]
    smlal v17.2D, v11.2S, v6.S[3]
    add v14.2D, v14.2D, v26.2D
    smlal v17.2D, v2.2S, v8.S[0]
    smlal2 v17.2D, v10.4S, v8.S[1]
    smlal2 v17.2D, v3.4S, v8.S[2]
    smlal v17.2D, v10.2S, v8.S[3]
    smlal v17.2D, v3.2S, v5.S[0]
    smlal v17.2D, v9.2S, v5.S[1]
    ldr q9, [sp, #208]
    sub v15.2D, v15.2D, v17.2D
    add v9.2D, v15.2D, v9.2D
    add v9.2D, v9.2D, v16.2D
    smull v15.2D, v0.2S, v7.S[1]
    smlal v15.2D, v1.2S, v7.S[2]
    smlal2 v15.2D, v12.4S, v7.S[3]
    smlal2 v15.2D, v4.4S, v6.S[0]
    smlal v15.2D, v12.2S, v6.S[1]
    smlal v15.2D, v4.2S, v6.S[2]
    smlal2 v15.2D, v11.4S, v6.S[3]
    smlal2 v15.2D, v2.4S, v8.S[0]
    smlal v15.2D, v11.2S, v8.S[1]
    smlal v15.2D, v2.2S, v8.S[2]
    smlal2 v15.2D, v10.4S, v8.S[3]
    smlal2 v15.2D, v3.4S, v5.S[0]
    smlal v15.2D, v10.2S, v5.S[1]
    ldr q3, [sp, #224]
    sub v15.2D, v21.2D, v15.2D
    add v3.2D, v15.2D, v3.2D
    add v3.2D, v3.2D, v27.2D
    umov x6, v14.d[0]
    add x6, x6, x7
    umov x7, v14.d[1]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    lsr x11, x7, #29
    ldr d17, [sp, #552]
    bfi x6, x7, #32, #29
    smull v29.2D, v0.2S, v6.S[1]
    str x6, [sp, #640]
    smull v31.2D, v0.2S, v7.S[3]
    ldr q19, [sp, #256]
    smlal v29.2D, v1.2S, v6.S[2]
    smlal2 v29.2D, v12.4S, v6.S[3]
    smlal2 v29.2D, v4.4S, v8.S[0]
    smlal v29.2D, v12.2S, v8.S[1]
    smlal v29.2D, v4.2S, v8.S[2]
    ldr d14, [sp, #544]
    smlal2 v29.2D, v11.4S, v8.S[3]
    smlal2 v29.2D, v2.4S, v5.S[0]
    smlal v29.2D, v11.2S, v5.S[1]
    smlal v31.2D, v1.2S, v6.S[0]
    umlal v9.2D, v14.2S, v13.2S
    umlal v3.2D, v17.2S, v13.2S
    sub v7.2D, v23.2D, v29.2D
    smlal2 v31.2D, v12.4S, v6.S[1]
    smlal2 v31.2D, v4.4S, v6.S[2]
    add v19.2D, v7.2D, v19.2D
    ldr q7, [sp, #240]
    smlal v31.2D, v12.2S, v6.S[3]
    umov x7, v9.d[0]
    smlal v31.2D, v4.2S, v8.S[0]
    umov x6, v9.d[1]
    smlal2 v31.2D, v11.4S, v8.S[1]
    add x10, x7, #0x2000
    umov x14, v3.d[1]
    smlal2 v31.2D, v2.4S, v8.S[2]
    umov x8, v3.d[0]
    add x7, x10, x11
    smlal v31.2D, v11.2S, v8.S[3]
    smlal v31.2D, v2.2S, v5.S[0]
    add x11, x6, x7, lsr           #29
    and x6, x7, #0x1fffffff
    add v2.2D, v19.2D, v28.2D
    smlal2 v31.2D, v10.4S, v5.S[1]
    lsr x7, x11, #29
    bfi x6, x11, #29, #29
    smull v6.2D, v0.2S, v6.S[3]
    ldr q9, [sp, #496]
    add x10, x8, x7
    smlal v6.2D, v1.2S, v8.S[0]
    ldr d3, [sp, #568]
    add x7, x14, x10, lsr               #29
    smlal2 v6.2D, v12.4S, v8.S[1]
    mov x11, x6
    smlal2 v6.2D, v4.4S, v8.S[2]
    and x6, x10, #0x1fffffff
    smlal v6.2D, v12.2S, v8.S[3]
    lsr x8, x7, #29
    bfi x6, x7, #29, #29
    lsr x7, x6, #6
    orr x6, x11, x6, lsl               #58
    umlal v2.2D, v3.2S, v13.2S
    sub v3.2D, v22.2D, v31.2D
    add v3.2D, v3.2D, v7.2D
    ldr d7, [sp, #560]
    smull v30.2D, v0.2S, v8.S[1]
    add v3.2D, v3.2D, v18.2D
    smlal v6.2D, v4.2S, v5.S[0]
    smlal2 v6.2D, v11.4S, v5.S[1]
    umlal v3.2D, v7.2S, v13.2S
    ldr q7, [sp, #272]
    sub v6.2D, v24.2D, v6.2D
    umov x9, v3.d[0]
    add v6.2D, v6.2D, v7.2D
    add x8, x9, x8
    umov x9, v3.d[1]
    ldr q3, [sp, #288]
    add v6.2D, v6.2D, v9.2D
    add x9, x9, x8, lsr           #29
    and x8, x8, #0x1fffffff
    umov x10, v2.d[0]
    bfi x8, x9, #29, #29
    lsr x9, x9, #29
    orr x7, x7, x8, lsl           #52
    lsr x8, x8, #12
    add x9, x10, x9
    umov x10, v2.d[1]
    add x10, x10, x9, lsr           #29
    and x9, x9, #0x1fffffff
    bfi x9, x10, #29, #29
    lsr x10, x10, #29
    ldr q14, [sp, #528]
    orr x8, x8, x9, lsl           #46
    smull v9.2D, v0.2S, v5.S[1]
    ldr d11, [sp, #584]
    ldr q19, [sp, #320]
    lsr x9, x9, #18
    ldr q20, [sp, #512]
    smull v31.2D, v0.2S, v8.S[3]
    ldr d2, [sp, #576]
    smlal v30.2D, v1.2S, v8.S[2]
    ldr q29, [sp, #304]
    smlal2 v30.2D, v12.4S, v8.S[3]
    smlal2 v30.2D, v4.4S, v5.S[0]
    sub v0.2D, v16.2D, v9.2D
    smlal v30.2D, v12.2S, v5.S[1]
    add v0.2D, v0.2D, v19.2D
    umlal v6.2D, v2.2S, v13.2S
    smlal v31.2D, v1.2S, v5.S[0]
    smlal2 v31.2D, v12.4S, v5.S[1]
    sub v2.2D, v25.2D, v30.2D
    umov x11, v6.d[0]
    add v2.2D, v2.2D, v3.2D
    add x10, x11, x10
    sub v3.2D, v26.2D, v31.2D
    add v2.2D, v2.2D, v20.2D
    umov x14, v6.d[1]
    umlal v2.2D, v11.2S, v13.2S
    add v1.2D, v3.2D, v29.2D
    ldr d11, [sp, #592]
    add x11, x14, x10, lsr           #29
    and x10, x10, #0x1fffffff
    add v1.2D, v1.2D, v14.2D
    bfi x10, x11, #29, #29
    umov x14, v2.d[0]
    lsr x11, x11, #29
    umlal v1.2D, v11.2S, v13.2S
    orr x9, x9, x10, lsl           #40
    umov x12, v2.d[1]
    add x11, x14, x11
    add x12, x12, x11, lsr           #29
    lsr x10, x10, #24
    umov x14, v1.d[0]
    and x16, x11, #0x1fffffff
    bfi x16, x12, #29, #29
    umov x13, v1.d[1]
    lsr x12, x12, #29
    orr x10, x10, x16, lsl           #34
    add x12, x14, x12
    add x14, x13, x12, lsr           #29
    lsr x11, x16, #30
    and x12, x12, #0x1fffffff
    bfi x12, x14, #29, #29
    lsr x13, x14, #29
    orr x11, x11, x12, lsl           #28
    lsr x12, x12, #36
    ldr d1, [sp, #600]
    umlal v0.2D, v1.2S, v13.2S
    umov x14, v0.d[0]
    add x13, x14, x13
    umov x14, v0.d[1]
    add x14, x14, x13, lsr       #29
    and x13, x13, #0x1fffffff
    bfi x13, x14, #29, #29
    lsr x14, x14, #29
    orr x12, x12, x13, lsl       #22
    lsr x13, x13, #42
    ldr d0, [sp, #608]
    umlal v27.2D, v0.2S, v13.2S
    umov x15, v27.d[0]
    add x14, x15, x14
    umov x15, v27.d[1]
    add x15, x15, x14, lsr       #29
    and x14, x14, #0x1fffffff
    bfi x14, x15, #29, #29
    lsr x15, x15, #29
    orr x13, x13, x14, lsl       #16
    lsr x14, x14, #48
    ldr d0, [sp, #616]
    umlal v18.2D, v0.2S, v13.2S
    umov x16, v18.d[0]
    add x15, x16, x15
    umov x16, v18.d[1]
    add x16, x16, x15, lsr       #29
    and x15, x15, #0x1fffffff
    eor x20, x6, #0x2000
    extr x6, x7, x6, #14
    ldr d0, [sp, #624]
    ldr q2, [sp, #528]
    extr x7, x8, x7, #14
    ldr d17, [sp, #640]
    ldr q29, [sp, #496]
    extr x8, x9, x8, #14
    ldr d3, [sp, #632]
    ldr q1, [sp, #512]
    bfi x15, x16, #29, #29
    lsr x16, x16, #29
    umlal v28.2D, v0.2S, v13.2S
    lsr x21, x15, #54
    orr x22, x14, x15, lsl               #10
    sbfx x15, x20, #0, #14
    extr x9, x10, x9, #14
    umov x20, v2.d[0]
    umlal v1.2D, v17.2S, v13.2S
    mul x5, x15, x5
    extr x10, x11, x10, #14
    umlal v29.2D, v3.2S, v13.2S
    umov x15, v28.d[0]
    extr x11, x12, x11, #14
    extr x12, x13, x12, #14
    umov x17, v28.d[1]
    add x16, x15, x16
    umov x19, v1.d[0]
    extr x13, x22, x13, #14
    umov x24, v29.d[1]
    add x17, x17, x16, lsr               #29
    and x15, x16, #0x1fffffff
    umov x23, v29.d[0]
    lsr x16, x17, #29
    umov x14, v1.d[1]
    bfi x15, x17, #29, #29
    orr x15, x21, x15, lsl               #4
    add x16, x23, x16
    add x24, x24, x16, lsr               #29
    and x23, x16, #0x1fffffff
    lsr x17, x24, #29
    bfi x23, x24, #29, #29
    orr x15, x15, x23, lsl               #62
    add x17, x19, x17
    add x19, x14, x17, lsr           #29
    and x17, x17, #0x1fffffff
    lsr x16, x23, #2
    extr x14, x15, x22, #14
    bfi x17, x19, #29, #29
    lsr x19, x19, #29
    orr x16, x16, x17, lsl           #56
    extr x15, x16, x15, #14
    add x24, x20, x19
    lsr x17, x17, #8
    orr x17, x17, x24, lsl           #50
    lsr x19, x24, #14
    extr x16, x17, x16, #14
    extr x17, x19, x17, #14
    add x5, x17, x5, lsl       #36
    movz x4, #62912, lsl #48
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
    sbcs x6, x15, xzr
    str x6, [x0, #72]
    sbcs x6, x16, xzr
    str x6, [x0, #80]
    sbc x5, x5, x4
    str x5, [x0, #88]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #656
    ret
#if defined(__ELF__)
.size CDECL(fp_mul), .-CDECL(fp_mul)
#endif

// gf/41t2p758m1/fp/montsqr/ucano_ucano/single/opt/__4.opt.0c6641d1f6635e1c.s
// SHA-256 0c6641d1f6635e1cb56fe466e3ba784c0c6f7f1e42805d6c2417edcdd23e1f1e
// Stack frame: 224 bytes.
.p2align 4
.global CDECL(fp_sqr)
#if defined(__ELF__)
.type CDECL(fp_sqr), %function
#endif
CDECL(fp_sqr):
    sub sp, sp, #224
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Fold, cancel the small power of two, and canonicalize the resident quotient.
    ldr q18, [x1, #64]
    movi v14.16B, #0
    movi v0.16B, #255
    ldr q7, [x1, #80]
    ldr q3, [x1, #16]
    ldr q11, [x1, #0]
    ushr v28.4S, v0.4S, #3
    ldr q5, [x1, #48]
    ldr q29, [x1, #32]
    ext v30.16B, v18.16B, v7.16B, #8
    ext v1.16B, v11.16B, v3.16B, #14
    ext v2.16B, v11.16B, v11.16B, #7
    ushr v6.2D, v30.2D, #4
    ext v8.16B, v30.16B, v30.16B, #7
    ext v26.16B, v5.16B, v18.16B, #10
    ext v18.16B, v7.16B, v14.16B, #7
    ushr v7.2D, v8.2D, #6
    ext v16.16B, v29.16B, v5.16B, #11
    ext v17.16B, v3.16B, v29.16B, #13
    ext v4.16B, v1.16B, v1.16B, #7
    zip1 v10.2D, v6.2D, v7.2D
    ushr v3.2D, v16.2D, #4
    ushr v15.2D, v4.2D, #6
    ext v6.16B, v16.16B, v16.16B, #7
    ext v5.16B, v17.16B, v17.16B, #7
    ushr v1.2D, v1.2D, #4
    ushr v6.2D, v6.2D, #6
    ext v8.16B, v18.16B, v18.16B, #7
    zip1 v1.2D, v1.2D, v15.2D
    ushr v5.2D, v5.2D, #2
    ushr v13.2D, v8.2D, #2
    zip1 v3.2D, v3.2D, v6.2D
    zip1 v29.2D, v17.2D, v5.2D
    ushr v4.2D, v1.2D, #29
    ushr v6.2D, v3.2D, #29
    ext v20.16B, v26.16B, v26.16B, #7
    trn1 v1.4S, v1.4S, v4.4S
    ushr v5.2D, v29.2D, #29
    ushr v8.2D, v10.2D, #29
    trn1 v3.4S, v3.4S, v6.4S
    trn1 v21.4S, v29.4S, v5.4S
    ushr v2.2D, v2.2D, #2
    and v1.16B, v1.16B, v28.16B
    and v4.16B, v3.16B, v28.16B
    ushr v17.2D, v20.2D, #2
    zip1 v2.2D, v11.2D, v2.2D
    zip1 v20.2D, v18.2D, v13.2D
    trn1 v6.4S, v10.4S, v8.4S
    ushr v3.2D, v2.2D, #29
    zip1 v5.2D, v26.2D, v17.2D
    and v6.16B, v6.16B, v28.16B
    ushr v7.2D, v20.2D, #29
    shl v10.4S, v4.4S, #1
    trn1 v2.4S, v2.4S, v3.4S
    trn1 v30.4S, v20.4S, v7.4S
    ushr v20.2D, v5.2D, #29
    and v2.16B, v2.16B, v28.16B
    shl v8.4S, v1.4S, #1
    trn1 v5.4S, v5.4S, v20.4S
    and v3.16B, v21.16B, v28.16B
    and v0.16B, v30.16B, v28.16B
    shl v7.4S, v2.4S, #1
    shl v9.4S, v3.4S, #1
    and v5.16B, v5.16B, v28.16B
    shl v11.4S, v5.4S, #1
    shl v12.4S, v6.4S, #1
    shl v13.4S, v0.4S, #1
    movi v14.16B, #0
    ext v15.16B, v2.16B, v1.16B, #4
    ext v16.16B, v1.16B, v3.16B, #4
    ext v17.16B, v3.16B, v4.16B, #4
    ext v18.16B, v4.16B, v5.16B, #4
    ext v19.16B, v5.16B, v6.16B, #4
    ext v20.16B, v6.16B, v0.16B, #4
    ext v14.16B, v0.16B, v14.16B, #4
    mov x5, #0x100000000
    dup v21.2D, x5
    movz x5, #656
    dup v22.2S, w5
    mov x6, #0
    ushl v23.4S, v2.4S, v21.4S
    umull v24.2D, v23.2S, v2.S[0]
    umull2 v25.2D, v2.4S, v7.S[0]
    ushl v26.4S, v15.4S, v21.4S
    umlal v25.2D, v26.2S, v2.S[1]
    umov x7, v24.d[0]
    add x6, x7, x6
    umull2 v27.2D, v1.4S, v7.S[0]
    and x12, x6, #0x1fffffff
    umov x7, v24.d[1]
    ushl v24.4S, v16.4S, v21.4S
    umull v31.2D, v1.2S, v7.S[0]
    add x15, x7, x6, lsr             #29
    umov x10, v25.d[0]
    umull v28.2D, v3.2S, v7.S[0]
    umlal v27.2D, v16.2S, v7.S[1]
    umov x20, v25.d[1]
    bfi x12, x15, #32, #29
    lsr x7, x15, #29
    umlal2 v31.2D, v15.4S, v7.S[1]
    ushl v15.4S, v1.4S, v21.4S
    add x7, x10, x7
    str x12, [sp, #112]
    umlal2 v31.2D, v23.4S, v2.S[2]
    umlal2 v28.2D, v16.4S, v7.S[1]
    and x6, x7, #0x1fffffff
    add x7, x20, x7, lsr             #29
    umlal2 v28.2D, v1.4S, v7.S[2]
    umlal v27.2D, v1.2S, v7.S[2]
    bfi x6, x7, #32, #29
    str x6, [sp, #120]
    umov x17, v31.d[0]
    umlal2 v27.2D, v26.4S, v2.S[3]
    lsr x20, x7, #29
    umov x7, v31.d[1]
    umull2 v30.2D, v3.4S, v7.S[0]
    umlal v28.2D, v16.2S, v7.S[3]
    add x17, x17, x20
    and x20, x17, #0x1fffffff
    add x7, x7, x17, lsr             #29
    umlal v28.2D, v15.2S, v1.S[0]
    umov x6, v27.d[0]
    umlal v30.2D, v17.2S, v7.S[1]
    lsr x11, x7, #29
    bfi x20, x7, #32, #29
    umov x12, v27.d[1]
    umlal v30.2D, v3.2S, v7.S[2]
    str x20, [sp, #128]
    umlal2 v30.2D, v16.4S, v7.S[3]
    add x6, x6, x11
    umov x17, v28.d[0]
    add x12, x12, x6, lsr         #29
    and x6, x6, #0x1fffffff
    umlal2 v30.2D, v1.4S, v8.S[0]
    umov x7, v28.d[1]
    umlal v30.2D, v24.2S, v1.S[1]
    bfi x6, x12, #32, #29
    lsr x20, x12, #29
    str x6, [sp, #136]
    add x14, x17, x20
    and x17, x14, #0x1fffffff
    add x12, x7, x14, lsr         #29
    umov x6, v30.d[0]
    umov x7, v30.d[1]
    bfi x17, x12, #32, #29
    lsr x12, x12, #29
    str x17, [sp, #144]
    add x20, x6, x12
    and x6, x20, #0x1fffffff
    add x7, x7, x20, lsr         #29
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #152]
    umull v2.2D, v4.2S, v7.S[0]
    umlal2 v2.2D, v17.4S, v7.S[1]
    umlal2 v2.2D, v3.4S, v7.S[2]
    umlal v2.2D, v17.2S, v7.S[3]
    umlal v2.2D, v3.2S, v8.S[0]
    umlal2 v2.2D, v16.4S, v8.S[1]
    umlal2 v2.2D, v15.4S, v1.S[2]
    umull2 v15.2D, v4.4S, v7.S[0]
    umlal v15.2D, v18.2S, v7.S[1]
    umlal v15.2D, v4.2S, v7.S[2]
    umlal2 v15.2D, v17.4S, v7.S[3]
    umlal2 v15.2D, v3.4S, v8.S[0]
    umlal v15.2D, v17.2S, v8.S[1]
    umlal v15.2D, v3.2S, v8.S[2]
    umlal2 v15.2D, v24.4S, v1.S[3]
    umov x6, v2.d[0]
    add x6, x6, x7
    umov x7, v2.d[1]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #160]
    umov x10, v15.d[0]
    umull v25.2D, v5.2S, v7.S[0]
    ushl v16.4S, v17.4S, v21.4S
    umull v1.2D, v6.2S, v7.S[0]
    add x6, x10, x7
    umull2 v2.2D, v6.4S, v7.S[0]
    ushl v28.4S, v3.4S, v21.4S
    umlal2 v25.2D, v18.4S, v7.S[1]
    umov x20, v15.d[1]
    umlal2 v25.2D, v4.4S, v7.S[2]
    umlal v25.2D, v18.2S, v7.S[3]
    add x8, x20, x6, lsr             #29
    and x6, x6, #0x1fffffff
    umlal v25.2D, v4.2S, v8.S[0]
    umlal2 v25.2D, v17.4S, v8.S[1]
    lsr x7, x8, #29
    umlal2 v25.2D, v3.4S, v8.S[2]
    bfi x6, x8, #32, #29
    umlal v25.2D, v17.2S, v8.S[3]
    str x6, [sp, #168]
    umlal v25.2D, v28.2S, v3.S[0]
    umull2 v15.2D, v5.4S, v7.S[0]
    umlal2 v1.2D, v19.4S, v7.S[1]
    umlal2 v1.2D, v5.4S, v7.S[2]
    umov x6, v25.d[0]
    umlal v15.2D, v19.2S, v7.S[1]
    umlal v1.2D, v19.2S, v7.S[3]
    umov x20, v25.d[1]
    add x6, x6, x7
    umlal v1.2D, v5.2S, v8.S[0]
    add x7, x20, x6, lsr             #29
    umlal v15.2D, v5.2S, v7.S[2]
    and x6, x6, #0x1fffffff
    umlal2 v15.2D, v18.4S, v7.S[3]
    lsr x20, x7, #29
    umlal2 v15.2D, v4.4S, v8.S[0]
    bfi x6, x7, #32, #29
    str x6, [sp, #176]
    umlal v15.2D, v18.2S, v8.S[1]
    umlal v15.2D, v4.2S, v8.S[2]
    umlal2 v15.2D, v17.4S, v8.S[3]
    umlal2 v15.2D, v3.4S, v9.S[0]
    umlal v15.2D, v16.2S, v3.S[1]
    umov x6, v15.d[0]
    umlal2 v1.2D, v18.4S, v8.S[1]
    umov x7, v15.d[1]
    umlal2 v1.2D, v4.4S, v8.S[2]
    umlal v1.2D, v18.2S, v8.S[3]
    add x6, x6, x20
    add x20, x7, x6, lsr         #29
    and x6, x6, #0x1fffffff
    umlal v1.2D, v4.2S, v9.S[0]
    umlal2 v1.2D, v17.4S, v9.S[1]
    lsr x7, x20, #29
    umlal2 v1.2D, v28.4S, v3.S[2]
    bfi x6, x20, #32, #29
    str x6, [sp, #184]
    umlal v2.2D, v20.2S, v7.S[1]
    umlal v2.2D, v6.2S, v7.S[2]
    umlal2 v2.2D, v19.4S, v7.S[3]
    umlal2 v2.2D, v5.4S, v8.S[0]
    umlal v2.2D, v19.2S, v8.S[1]
    umlal v2.2D, v5.2S, v8.S[2]
    umlal2 v2.2D, v18.4S, v8.S[3]
    umlal2 v2.2D, v4.4S, v9.S[0]
    umlal v2.2D, v18.2S, v9.S[1]
    umlal v2.2D, v4.2S, v9.S[2]
    umlal2 v2.2D, v16.4S, v3.S[3]
    umov x6, v1.d[0]
    add x6, x6, x7
    umov x7, v1.d[1]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #192]
    umov x6, v2.d[0]
    add x6, x6, x7
    umov x7, v2.d[1]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #200]
    umull v1.2D, v0.2S, v7.S[0]
    umlal2 v1.2D, v20.4S, v7.S[1]
    umull2 v2.2D, v0.4S, v8.S[0]
    ushl v15.4S, v18.4S, v21.4S
    ldr d17, [sp, #112]
    umull2 v28.2D, v0.4S, v7.S[0]
    ushl v25.4S, v4.4S, v21.4S
    umlal2 v1.2D, v6.4S, v7.S[2]
    umlal v1.2D, v20.2S, v7.S[3]
    umlal v1.2D, v6.2S, v8.S[0]
    umlal2 v1.2D, v19.4S, v8.S[1]
    umlal2 v1.2D, v5.4S, v8.S[2]
    umlal v1.2D, v19.2S, v8.S[3]
    umlal v1.2D, v5.2S, v9.S[0]
    umlal2 v1.2D, v18.4S, v9.S[1]
    umlal2 v1.2D, v4.4S, v9.S[2]
    umlal v1.2D, v18.2S, v9.S[3]
    umlal v1.2D, v25.2S, v4.S[0]
    umlal v28.2D, v14.2S, v7.S[1]
    umlal v28.2D, v0.2S, v7.S[2]
    umlal2 v28.2D, v20.4S, v7.S[3]
    umlal2 v28.2D, v6.4S, v8.S[0]
    umov x8, v1.d[0]
    umov x20, v1.d[1]
    umlal v28.2D, v20.2S, v8.S[1]
    add x6, x8, x7
    umlal v28.2D, v6.2S, v8.S[2]
    add x7, x20, x6, lsr             #29
    umlal2 v28.2D, v19.4S, v8.S[3]
    and x6, x6, #0x1fffffff
    umlal2 v28.2D, v5.4S, v9.S[0]
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    umlal v28.2D, v19.2S, v9.S[1]
    str x6, [sp, #208]
    umlal v28.2D, v5.2S, v9.S[2]
    umlal2 v28.2D, v18.4S, v9.S[3]
    umlal2 v28.2D, v4.4S, v10.S[0]
    umlal v28.2D, v15.2S, v4.S[1]
    umlal v28.2D, v17.2S, v22.2S
    umull2 v1.2D, v0.4S, v7.S[2]
    umlal v2.2D, v14.2S, v8.S[1]
    umlal v2.2D, v0.2S, v8.S[2]
    umlal v1.2D, v14.2S, v7.S[3]
    umlal v1.2D, v0.2S, v8.S[0]
    umov x6, v28.d[0]
    umlal2 v2.2D, v20.4S, v8.S[3]
    umlal2 v1.2D, v20.4S, v8.S[1]
    add x6, x6, #0x2000
    umlal2 v1.2D, v6.4S, v8.S[2]
    add x6, x6, x7
    umov x7, v28.d[1]
    umlal v1.2D, v20.2S, v8.S[3]
    umlal v1.2D, v6.2S, v9.S[0]
    add x7, x7, x6, lsr         #29
    umlal2 v2.2D, v6.4S, v9.S[0]
    and x6, x6, #0x1fffffff
    umlal2 v1.2D, v19.4S, v9.S[1]
    bfi x6, x7, #29, #29
    umlal2 v1.2D, v5.4S, v9.S[2]
    umlal v1.2D, v19.2S, v9.S[3]
    lsr x7, x7, #29
    mov x6, x6
    umlal v1.2D, v5.2S, v10.S[0]
    umlal2 v1.2D, v18.4S, v10.S[1]
    umlal2 v1.2D, v25.4S, v4.S[2]
    umlal v2.2D, v20.2S, v9.S[1]
    umlal v2.2D, v6.2S, v9.S[2]
    umlal2 v2.2D, v19.4S, v9.S[3]
    umlal2 v2.2D, v5.4S, v10.S[0]
    umlal v2.2D, v19.2S, v10.S[1]
    umlal v2.2D, v5.2S, v10.S[2]
    umlal2 v2.2D, v15.4S, v4.S[3]
    ldr d3, [sp, #120]
    umlal v1.2D, v3.2S, v22.2S
    umov x8, v1.d[0]
    add x7, x8, x7
    umov x8, v1.d[1]
    add x8, x8, x7, lsr       #29
    and x7, x7, #0x1fffffff
    bfi x7, x8, #29, #29
    lsr x8, x8, #29
    orr x6, x6, x7, lsl       #58
    lsr x7, x7, #6
    ldr d1, [sp, #128]
    umlal v2.2D, v1.2S, v22.2S
    umov x9, v2.d[0]
    add x8, x9, x8
    umov x9, v2.d[1]
    add x9, x9, x8, lsr       #29
    umull2 v25.2D, v0.4S, v8.S[2]
    ldr d7, [sp, #136]
    lsr x15, x9, #29
    and x20, x8, #0x1fffffff
    umull2 v1.2D, v0.4S, v9.S[2]
    bfi x20, x9, #29, #29
    ldr d17, [sp, #144]
    ushl v4.4S, v19.4S, v21.4S
    orr x7, x7, x20, lsl             #52
    lsr x8, x20, #12
    umull2 v3.2D, v0.4S, v9.S[0]
    ushl v28.4S, v5.4S, v21.4S
    umlal v25.2D, v14.2S, v8.S[3]
    umlal v25.2D, v0.2S, v9.S[0]
    umlal2 v25.2D, v20.4S, v9.S[1]
    umlal2 v25.2D, v6.4S, v9.S[2]
    umlal v25.2D, v20.2S, v9.S[3]
    umlal v25.2D, v6.2S, v10.S[0]
    umlal2 v25.2D, v19.4S, v10.S[1]
    umlal2 v25.2D, v5.4S, v10.S[2]
    umlal v25.2D, v19.2S, v10.S[3]
    umlal v25.2D, v28.2S, v5.S[0]
    umlal v25.2D, v7.2S, v22.2S
    umlal v3.2D, v14.2S, v9.S[1]
    umlal v3.2D, v0.2S, v9.S[2]
    umlal2 v3.2D, v20.4S, v9.S[3]
    umov x12, v25.d[0]
    umlal2 v3.2D, v6.4S, v10.S[0]
    umov x10, v25.d[1]
    umlal v3.2D, v20.2S, v10.S[1]
    add x9, x12, x15
    umlal v3.2D, v6.2S, v10.S[2]
    add x10, x10, x9, lsr             #29
    and x9, x9, #0x1fffffff
    umlal2 v3.2D, v19.4S, v10.S[3]
    umlal2 v3.2D, v5.4S, v11.S[0]
    bfi x9, x10, #29, #29
    umlal v3.2D, v4.2S, v5.S[1]
    orr x8, x8, x9, lsl             #46
    umlal v3.2D, v17.2S, v22.2S
    lsr x10, x10, #29
    umlal v1.2D, v14.2S, v9.S[3]
    lsr x9, x9, #18
    umlal v1.2D, v0.2S, v10.S[0]
    umlal2 v1.2D, v20.4S, v10.S[1]
    umlal2 v1.2D, v6.4S, v10.S[2]
    umov x20, v3.d[0]
    umov x11, v3.d[1]
    umlal v1.2D, v20.2S, v10.S[3]
    add x10, x20, x10
    umlal v1.2D, v6.2S, v11.S[0]
    add x20, x11, x10, lsr         #29
    and x10, x10, #0x1fffffff
    umull2 v2.2D, v0.4S, v10.S[0]
    umlal2 v1.2D, v19.4S, v11.S[1]
    lsr x11, x20, #29
    bfi x10, x20, #29, #29
    umlal2 v1.2D, v28.4S, v5.S[2]
    orr x9, x9, x10, lsl         #40
    umlal v2.2D, v14.2S, v10.S[1]
    lsr x10, x10, #24
    umlal v2.2D, v0.2S, v10.S[2]
    umlal2 v2.2D, v20.4S, v10.S[3]
    umlal2 v2.2D, v6.4S, v11.S[0]
    umlal v2.2D, v20.2S, v11.S[1]
    umlal v2.2D, v6.2S, v11.S[2]
    umlal2 v2.2D, v4.4S, v5.S[3]
    ldr d3, [sp, #152]
    umlal v1.2D, v3.2S, v22.2S
    umov x12, v1.d[0]
    add x11, x12, x11
    umov x12, v1.d[1]
    add x12, x12, x11, lsr       #29
    and x11, x11, #0x1fffffff
    bfi x11, x12, #29, #29
    lsr x12, x12, #29
    orr x10, x10, x11, lsl       #34
    lsr x11, x11, #30
    ldr d1, [sp, #160]
    umlal v2.2D, v1.2S, v22.2S
    umov x13, v2.d[0]
    add x12, x13, x12
    umov x13, v2.d[1]
    add x13, x13, x12, lsr       #29
    and x12, x12, #0x1fffffff
    bfi x12, x13, #29, #29
    lsr x13, x13, #29
    ushl v2.4S, v6.4S, v21.4S
    umull2 v7.2D, v0.4S, v10.S[2]
    ldr d1, [sp, #192]
    ldr d5, [sp, #168]
    ldr d24, [sp, #184]
    ushl v4.4S, v20.4S, v21.4S
    ldr d9, [sp, #176]
    umull2 v17.2D, v0.4S, v11.S[2]
    lsr x21, x12, #36
    orr x11, x11, x12, lsl             #28
    umull2 v3.2D, v0.4S, v11.S[0]
    umlal v7.2D, v14.2S, v10.S[3]
    umlal v7.2D, v0.2S, v11.S[0]
    umlal2 v7.2D, v20.4S, v11.S[1]
    umlal2 v7.2D, v6.4S, v11.S[2]
    umlal v7.2D, v20.2S, v11.S[3]
    umlal v7.2D, v2.2S, v6.S[0]
    umlal v7.2D, v5.2S, v22.2S
    umlal v3.2D, v14.2S, v11.S[1]
    umlal v3.2D, v0.2S, v11.S[2]
    umlal2 v3.2D, v20.4S, v11.S[3]
    umov x14, v7.d[0]
    umlal2 v3.2D, v6.4S, v12.S[0]
    umlal v3.2D, v4.2S, v6.S[1]
    umov x19, v7.d[1]
    umlal v3.2D, v9.2S, v22.2S
    add x20, x14, x13
    umlal v17.2D, v14.2S, v11.S[3]
    and x13, x20, #0x1fffffff
    add x14, x19, x20, lsr             #29
    umull2 v7.2D, v0.4S, v12.S[0]
    bfi x13, x14, #29, #29
    umlal v17.2D, v0.2S, v12.S[0]
    umov x24, v3.d[0]
    umlal2 v17.2D, v20.4S, v12.S[1]
    umlal2 v17.2D, v2.4S, v6.S[2]
    umov x15, v3.d[1]
    lsr x14, x14, #29
    umlal v17.2D, v24.2S, v22.2S
    add x12, x24, x14
    add x22, x15, x12, lsr             #29
    and x14, x12, #0x1fffffff
    umlal v7.2D, v14.2S, v12.S[1]
    orr x12, x21, x13, lsl             #22
    umlal v7.2D, v0.2S, v12.S[2]
    lsr x15, x22, #29
    bfi x14, x22, #29, #29
    umlal2 v7.2D, v4.4S, v6.S[3]
    lsr x13, x13, #42
    orr x13, x13, x14, lsl         #16
    lsr x14, x14, #48
    umlal v7.2D, v1.2S, v22.2S
    umov x20, v17.d[0]
    umov x16, v17.d[1]
    add x15, x20, x15
    and x21, x15, #0x1fffffff
    add x16, x16, x15, lsr         #29
    umov x17, v7.d[0]
    bfi x21, x16, #29, #29
    lsr x20, x16, #29
    orr x14, x14, x21, lsl         #10
    lsr x15, x21, #54
    add x16, x17, x20
    umov x17, v7.d[1]
    add x17, x17, x16, lsr       #29
    and x16, x16, #0x1fffffff
    bfi x16, x17, #29, #29
    lsr x17, x17, #29
    orr x15, x15, x16, lsl       #4
    umull2 v1.2D, v0.4S, v12.S[2]
    umlal v1.2D, v14.2S, v12.S[3]
    ushl v2.4S, v0.4S, v21.4S
    umlal v1.2D, v2.2S, v0.S[0]
    umull2 v3.2D, v0.4S, v13.S[0]
    ushl v4.4S, v14.4S, v21.4S
    umlal v3.2D, v4.2S, v0.S[1]
    ldr d4, [sp, #200]
    umlal v1.2D, v4.2S, v22.2S
    umov x16, v1.d[0]
    add x16, x16, x17
    umov x17, v1.d[1]
    add x17, x17, x16, lsr       #29
    and x16, x16, #0x1fffffff
    bfi x16, x17, #29, #29
    lsr x17, x17, #29
    orr x15, x15, x16, lsl       #62
    lsr x16, x16, #2
    ldr d1, [sp, #208]
    extr x24, x12, x11, #14
    umlal v3.2D, v1.2S, v22.2S
    eor x20, x6, #0x2000
    extr x6, x7, x6, #14
    sbfx x20, x20, #0, #14
    umull2 v0.2D, v2.4S, v0.S[2]
    extr x21, x14, x13, #14
    mul x5, x20, x5
    umov x19, v3.d[0]
    extr x23, x10, x9, #14
    extr x10, x11, x10, #14
    umov x11, v3.d[1]
    add x17, x19, x17
    extr x9, x9, x8, #14
    umov x20, v0.d[0]
    add x19, x11, x17, lsr             #29
    and x17, x17, #0x1fffffff
    extr x14, x15, x14, #14
    bfi x17, x19, #29, #29
    lsr x19, x19, #29
    orr x16, x16, x17, lsl             #56
    add x19, x20, x19
    lsr x17, x17, #8
    orr x17, x17, x19, lsl             #50
    extr x22, x17, x16, #14
    lsr x19, x19, #14
    extr x17, x19, x17, #14
    extr x15, x16, x15, #14
    extr x12, x13, x12, #14
    add x5, x17, x5, lsl             #36
    extr x7, x8, x7, #14
    movz x4, #62912, lsl #48
    and x4, x4, x5, asr             #63
    lsr x3, x5, #63
    subs x6, x6, x3
    str x6, [x0, #0]
    sbcs x6, x7, xzr
    str x6, [x0, #8]
    sbcs x6, x9, xzr
    str x6, [x0, #16]
    sbcs x6, x23, xzr
    str x6, [x0, #24]
    sbcs x6, x10, xzr
    str x6, [x0, #32]
    sbcs x6, x24, xzr
    str x6, [x0, #40]
    sbcs x6, x12, xzr
    str x6, [x0, #48]
    sbcs x6, x21, xzr
    str x6, [x0, #56]
    sbcs x6, x14, xzr
    str x6, [x0, #64]
    sbcs x6, x15, xzr
    str x6, [x0, #72]
    sbcs x6, x22, xzr
    str x6, [x0, #80]
    sbc x5, x5, x4
    str x5, [x0, #88]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #224
    ret
#if defined(__ELF__)
.size CDECL(fp_sqr), .-CDECL(fp_sqr)
#endif

// gf/41t2p758m1/fp2/montmul/ucano_ucano/single/opt/__6.opt.0e3f9e7dea2ecc33.s
// SHA-256 0e3f9e7dea2ecc33c6bbe939a6d485e9b331554f0c6ad314e363b5e71aa3e98e
// Stack frame: 1760 bytes.
.p2align 7
.global CDECL(fp2_mul)
#if defined(__ELF__)
.type CDECL(fp2_mul), %function
#endif
CDECL(fp2_mul):
    sub sp, sp, #1760
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Save the left imaginary coefficient and both signed left combinations.
    mov x5, #-2
    ldr d3, [x1, #0]
    ldr d4, [x1, #7]
    movi v1.16B, #252
    movi v2.16B, #255
    ldr d5, [x1, #21]
    movi v0.16B, #0
    ushr v2.4S, v2.4S, #3
    ins v0.d[1], x5
    mov x5, #-6
    zip1 v3.2D, v3.2D, v4.2D
    ushl v3.2D, v3.2D, v0.2D
    ushr v4.2D, v3.2D, #29
    ins v1.d[1], x5
    trn1 v3.4S, v3.4S, v4.4S
    ldr d4, [x1, #14]
    and v3.16B, v3.16B, v2.16B
    zip1 v4.2D, v4.2D, v5.2D
    ushl v4.2D, v4.2D, v1.2D
    ushr v5.2D, v4.2D, #29
    trn1 v4.4S, v4.4S, v5.4S
    and v4.16B, v4.16B, v2.16B
    ldr d5, [x1, #29]
    ldr d6, [x1, #36]
    zip1 v5.2D, v5.2D, v6.2D
    ushl v5.2D, v5.2D, v0.2D
    ushr v6.2D, v5.2D, #29
    ldp x5, x6, [x1, #80]
    ldr d8, [x1, #65]
    ldr d7, [x1, #50]
    trn1 v5.4S, v5.4S, v6.4S
    ldr d6, [x1, #43]
    ldr d9, [x1, #79]
    and v5.16B, v5.16B, v2.16B
    zip1 v6.2D, v6.2D, v7.2D
    ushl v6.2D, v6.2D, v1.2D
    ushr v7.2D, v6.2D, #29
    trn1 v6.4S, v6.4S, v7.4S
    ldr d7, [x1, #58]
    and v6.16B, v6.16B, v2.16B
    zip1 v7.2D, v7.2D, v8.2D
    ushl v7.2D, v7.2D, v0.2D
    ushr v8.2D, v7.2D, #29
    trn1 v7.4S, v7.4S, v8.4S
    ldr d8, [x1, #72]
    zip1 v8.2D, v8.2D, v9.2D
    ushl v8.2D, v8.2D, v1.2D
    ushr v9.2D, v8.2D, #29
    trn1 v8.4S, v8.4S, v9.4S
    and v7.16B, v7.16B, v2.16B
    and v2.16B, v8.16B, v2.16B
    extr x5, x6, x5, #56
    ldr d10, [x1, #96]
    and x7, x5, #0x1fffffff
    ubfx x5, x5, #29, #29
    ldr d11, [x1, #103]
    ldr d13, [x1, #132]
    ldr d12, [x1, #117]
    movi v9.16B, #255
    orr x5, x7, x5, lsl           #32
    fmov d8, x5
    ldr d14, [x1, #146]
    ubfx x6, x6, #50, #11
    ushr v9.4S, v9.4S, #3
    zip1 v10.2D, v10.2D, v11.2D
    ushl v10.2D, v10.2D, v0.2D
    ins v8.d[1], x6
    ushr v11.2D, v10.2D, #29
    trn1 v10.4S, v10.4S, v11.4S
    ldr d11, [x1, #110]
    and v10.16B, v10.16B, v9.16B
    zip1 v11.2D, v11.2D, v12.2D
    ushl v11.2D, v11.2D, v1.2D
    ushr v12.2D, v11.2D, #29
    trn1 v11.4S, v11.4S, v12.4S
    ldr d12, [x1, #125]
    and v11.16B, v11.16B, v9.16B
    zip1 v12.2D, v12.2D, v13.2D
    ldr d15, [x1, #161]
    ushl v12.2D, v12.2D, v0.2D
    ldp x5, x6, [x1, #176]
    ushr v13.2D, v12.2D, #29
    trn1 v12.4S, v12.4S, v13.4S
    ldr d13, [x1, #139]
    and v12.16B, v12.16B, v9.16B
    zip1 v13.2D, v13.2D, v14.2D
    ldr d14, [x1, #154]
    ushl v13.2D, v13.2D, v1.2D
    zip1 v14.2D, v14.2D, v15.2D
    ldr d15, [x1, #175]
    ushl v0.2D, v14.2D, v0.2D
    ushr v14.2D, v13.2D, #29
    trn1 v13.4S, v13.4S, v14.4S
    ushr v14.2D, v0.2D, #29
    trn1 v0.4S, v0.4S, v14.4S
    ldr d14, [x1, #168]
    and v13.16B, v13.16B, v9.16B
    and v0.16B, v0.16B, v9.16B
    str q10, [sp, #768]
    zip1 v14.2D, v14.2D, v15.2D
    extr x5, x6, x5, #56
    ubfx x6, x6, #50, #11
    ushl v1.2D, v14.2D, v1.2D
    ushr v14.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v14.4S
    sub v14.4S, v3.4S, v10.4S
    and x7, x5, #0x1fffffff
    ubfx x5, x5, #29, #29
    orr x5, x7, x5, lsl             #32
    add v3.4S, v3.4S, v10.4S
    str q12, [sp, #800]
    str q11, [sp, #784]
    and v1.16B, v1.16B, v9.16B
    str q14, [sp, #544]
    fmov d9, x5
    str q3, [sp, #656]
    add v3.4S, v4.4S, v11.4S
    str q3, [sp, #672]
    sub v3.4S, v4.4S, v11.4S
    ins v9.d[1], x6
    str q3, [sp, #560]
    sub v3.4S, v5.4S, v12.4S
    str q3, [sp, #576]
    add v3.4S, v5.4S, v12.4S
    str q3, [sp, #688]
    str q13, [sp, #816]
    sub v3.4S, v6.4S, v13.4S
    str q3, [sp, #592]
    str q0, [sp, #832]
    sub v3.4S, v7.4S, v0.4S
    add v0.4S, v7.4S, v0.4S
    str q9, [sp, #864]
    str q1, [sp, #848]
    str q3, [sp, #608]
    add v3.4S, v6.4S, v13.4S
    str q0, [sp, #720]
    add v0.4S, v8.4S, v9.4S
    str q3, [sp, #704]
    str q0, [sp, #752]
    sub v0.4S, v8.4S, v9.4S
    str q0, [sp, #640]
    sub v0.4S, v2.4S, v1.4S
    str q0, [sp, #624]
    add v0.4S, v2.4S, v1.4S
    str q0, [sp, #736]

// Save the two right coefficients and their signed difference.
    movi v0.16B, #0
    mov x5, #-2
    ldr d4, [x2, #7]
    ldr d3, [x2, #0]
    ldr d5, [x2, #21]
    movi v2.16B, #255
    movi v1.16B, #252
    ushr v2.4S, v2.4S, #3
    ins v0.d[1], x5
    mov x5, #-6
    zip1 v3.2D, v3.2D, v4.2D
    ushl v3.2D, v3.2D, v0.2D
    ushr v4.2D, v3.2D, #29
    ins v1.d[1], x5
    trn1 v3.4S, v3.4S, v4.4S
    ldr d4, [x2, #14]
    and v3.16B, v3.16B, v2.16B
    zip1 v4.2D, v4.2D, v5.2D
    ushl v4.2D, v4.2D, v1.2D
    ushr v5.2D, v4.2D, #29
    ldr d9, [x2, #79]
    ldr d8, [x2, #65]
    ldr d7, [x2, #50]
    trn1 v4.4S, v4.4S, v5.4S
    ldr d5, [x2, #29]
    ldr d6, [x2, #36]
    and v4.16B, v4.16B, v2.16B
    zip1 v5.2D, v5.2D, v6.2D
    ushl v5.2D, v5.2D, v0.2D
    ushr v6.2D, v5.2D, #29
    trn1 v5.4S, v5.4S, v6.4S
    ldr d6, [x2, #43]
    and v5.16B, v5.16B, v2.16B
    zip1 v6.2D, v6.2D, v7.2D
    ushl v6.2D, v6.2D, v1.2D
    ushr v7.2D, v6.2D, #29
    trn1 v6.4S, v6.4S, v7.4S
    ldr d7, [x2, #58]
    and v6.16B, v6.16B, v2.16B
    ldr d13, [x2, #132]
    ldr d12, [x2, #117]
    zip1 v7.2D, v7.2D, v8.2D
    ldp x5, x6, [x2, #80]
    ushl v7.2D, v7.2D, v0.2D
    ldr d10, [x2, #96]
    ldr d11, [x2, #103]
    ushr v8.2D, v7.2D, #29
    trn1 v7.4S, v7.4S, v8.4S
    ldr d8, [x2, #72]
    and v7.16B, v7.16B, v2.16B
    zip1 v8.2D, v8.2D, v9.2D
    ushl v8.2D, v8.2D, v1.2D
    ushr v9.2D, v8.2D, #29
    trn1 v8.4S, v8.4S, v9.4S
    movi v9.16B, #255
    and v2.16B, v8.16B, v2.16B
    ushr v9.4S, v9.4S, #3
    extr x5, x6, x5, #56
    and x7, x5, #0x1fffffff
    ubfx x5, x5, #29, #29
    ubfx x6, x6, #50, #11
    zip1 v10.2D, v10.2D, v11.2D
    orr x5, x7, x5, lsl                 #32
    ldr d14, [x2, #154]
    fmov d8, x5
    ushl v10.2D, v10.2D, v0.2D
    ushr v11.2D, v10.2D, #29
    trn1 v10.4S, v10.4S, v11.4S
    ldr d11, [x2, #110]
    ins v8.d[1], x6
    and v10.16B, v10.16B, v9.16B
    zip1 v11.2D, v11.2D, v12.2D
    ushl v11.2D, v11.2D, v1.2D
    ushr v12.2D, v11.2D, #29
    trn1 v11.4S, v11.4S, v12.4S
    ldr d12, [x2, #125]
    and v11.16B, v11.16B, v9.16B
    ldr d15, [x2, #161]
    zip1 v12.2D, v12.2D, v13.2D
    ldp x5, x6, [x2, #176]
    ushl v12.2D, v12.2D, v0.2D
    ushr v13.2D, v12.2D, #29
    zip1 v14.2D, v14.2D, v15.2D
    ldr d15, [x2, #175]
    ushl v0.2D, v14.2D, v0.2D
    trn1 v12.4S, v12.4S, v13.4S
    ldr d13, [x2, #139]
    ldr d14, [x2, #146]
    and v12.16B, v12.16B, v9.16B
    zip1 v13.2D, v13.2D, v14.2D
    ushl v13.2D, v13.2D, v1.2D
    ushr v14.2D, v13.2D, #29
    trn1 v13.4S, v13.4S, v14.4S
    ldr d14, [x2, #168]
    and v13.16B, v13.16B, v9.16B
    zip1 v14.2D, v14.2D, v15.2D
    extr x5, x6, x5, #56
    ushl v1.2D, v14.2D, v1.2D
    str q4, [sp, #896]
    and x7, x5, #0x1fffffff
    ubfx x5, x5, #29, #29
    orr x5, x7, x5, lsl                   #32
    str q11, [sp, #1008]
    str q3, [sp, #880]
    sub v3.4S, v3.4S, v10.4S
    ushr v14.2D, v1.2D, #29
    ubfx x6, x6, #50, #11
    str q10, [sp, #992]
    str q3, [sp, #1104]
    sub v3.4S, v4.4S, v11.4S
    trn1 v1.4S, v1.4S, v14.4S
    ushr v14.2D, v0.2D, #29
    str q3, [sp, #1120]
    and v1.16B, v1.16B, v9.16B
    trn1 v0.4S, v0.4S, v14.4S
    and v0.16B, v0.16B, v9.16B
    fmov d9, x5
    str q5, [sp, #912]
    str q12, [sp, #1024]
    sub v3.4S, v5.4S, v12.4S
    str q1, [sp, #1072]
    str q0, [sp, #1056]
    sub v0.4S, v7.4S, v0.4S
    str q8, [sp, #976]
    str q3, [sp, #1136]
    sub v3.4S, v6.4S, v13.4S
    str q2, [sp, #960]
    str q0, [sp, #1168]
    str q6, [sp, #928]
    ins v9.d[1], x6
    str q3, [sp, #1152]
    str q9, [sp, #1088]
    sub v0.4S, v8.4S, v9.4S
    str q0, [sp, #1200]
    sub v0.4S, v2.4S, v1.4S
    str q7, [sp, #944]
    str q13, [sp, #1040]
    str q0, [sp, #1184]

// Keep the uncarried coefficients of a1 times the signed difference b0 minus b1.
    ldr q2, [sp, #784]
    ldr q5, [sp, #1104]
    movi v0.16B, #0
    ldr q30, [sp, #1168]
    ldr q1, [sp, #768]
    ldr q4, [sp, #816]
    ldr q6, [sp, #1120]
    smull2 v16.2D, v2.4S, v5.S[0]
    ldr q3, [sp, #800]
    smull2 v18.2D, v1.4S, v5.S[0]
    ext v10.16B, v1.16B, v2.16B, #4
    ldr q8, [sp, #1152]
    ldr q7, [sp, #1136]
    zip1 v4.2D, v4.2D, v0.2D
    smull v20.2D, v1.2S, v5.S[0]
    ext v9.16B, v0.16B, v1.16B, #12
    ldr q15, [sp, #1184]
    smull v29.2D, v2.2S, v5.S[0]
    ext v12.16B, v3.16B, v4.16B, #4
    smull2 v14.2D, v3.4S, v5.S[0]
    zip1 v8.2D, v8.2D, v0.2D
    smlal v18.2D, v10.2S, v5.S[1]
    ext v13.16B, v4.16B, v0.16B, #4
    smlal v18.2D, v1.2S, v5.S[2]
    smlal v18.2D, v9.2S, v5.S[3]
    ext v11.16B, v2.16B, v3.16B, #4
    smlal v14.2D, v12.2S, v5.S[1]
    smlal v14.2D, v3.2S, v5.S[2]
    smlal2 v14.2D, v11.4S, v5.S[3]
    str q18, [sp, #1232]
    smlal2 v14.2D, v2.4S, v6.S[0]
    smlal v14.2D, v11.2S, v6.S[1]
    smlal v14.2D, v2.2S, v6.S[2]
    smlal2 v29.2D, v10.4S, v5.S[1]
    smlal2 v29.2D, v1.4S, v5.S[2]
    smlal v29.2D, v10.2S, v5.S[3]
    smlal v29.2D, v1.2S, v6.S[0]
    smlal v29.2D, v9.2S, v6.S[1]
    smlal v16.2D, v11.2S, v5.S[1]
    smlal v16.2D, v2.2S, v5.S[2]
    smlal2 v16.2D, v10.4S, v5.S[3]
    str q29, [sp, #1248]
    smlal2 v16.2D, v1.4S, v6.S[0]
    smlal v16.2D, v10.2S, v6.S[1]
    smlal v16.2D, v1.2S, v6.S[2]
    smull v25.2D, v4.2S, v5.S[0]
    smlal v20.2D, v9.2S, v5.S[1]
    smlal v16.2D, v9.2S, v6.S[3]
    smull v21.2D, v3.2S, v5.S[0]
    smlal2 v25.2D, v12.4S, v5.S[1]
    str q20, [sp, #1216]
    smlal2 v25.2D, v3.4S, v5.S[2]
    str q16, [sp, #1264]
    smlal v25.2D, v12.2S, v5.S[3]
    smlal2 v21.2D, v11.4S, v5.S[1]
    smlal2 v21.2D, v2.4S, v5.S[2]
    smlal v21.2D, v11.2S, v5.S[3]
    smlal v21.2D, v2.2S, v6.S[0]
    smlal2 v21.2D, v10.4S, v6.S[1]
    smlal2 v21.2D, v1.4S, v6.S[2]
    smlal v21.2D, v10.2S, v6.S[3]
    smlal v21.2D, v1.2S, v7.S[0]
    smlal v21.2D, v9.2S, v7.S[1]
    smlal v25.2D, v3.2S, v6.S[0]
    smlal2 v25.2D, v11.4S, v6.S[1]
    smlal2 v25.2D, v2.4S, v6.S[2]
    str q21, [sp, #1280]
    smlal v25.2D, v11.2S, v6.S[3]
    smlal v25.2D, v2.2S, v7.S[0]
    smlal2 v25.2D, v10.4S, v7.S[1]
    smlal2 v25.2D, v1.4S, v7.S[2]
    smlal v25.2D, v10.2S, v7.S[3]
    smlal v25.2D, v1.2S, v8.S[0]
    smlal v25.2D, v9.2S, v8.S[1]
    smlal2 v14.2D, v10.4S, v6.S[3]
    smlal2 v14.2D, v1.4S, v7.S[0]
    smlal v14.2D, v10.2S, v7.S[1]
    str q25, [sp, #1312]
    smlal v14.2D, v1.2S, v7.S[2]
    smlal v14.2D, v9.2S, v7.S[3]
    smull v16.2D, v13.2S, v5.S[1]
    ldr q28, [sp, #816]
    str q14, [sp, #1296]
    ext v14.16B, v30.16B, v15.16B, #8
    ldr q23, [sp, #1200]
    smull v21.2D, v13.2S, v8.S[1]
    ldr q26, [sp, #1200]
    ldr q30, [sp, #1152]
    smull v15.2D, v13.2S, v5.S[3]
    ldr q17, [sp, #848]
    smlal v16.2D, v4.2S, v5.S[2]
    ldr q24, [sp, #1168]
    ldr q29, [sp, #864]
    smlal2 v16.2D, v12.4S, v5.S[3]
    ldr q31, [sp, #848]
    ldr q27, [sp, #864]
    ldr q25, [sp, #1184]
    str q21, [sp, #1424]
    ldr q9, [sp, #832]
    smull v18.2D, v13.2S, v6.S[1]
    smull v20.2D, v13.2S, v7.S[3]
    ldr q22, [sp, #832]
    smlal v15.2D, v4.2S, v6.S[0]
    smlal v18.2D, v4.2S, v6.S[2]
    ext v9.16B, v28.16B, v9.16B, #8
    smlal2 v18.2D, v12.4S, v6.S[3]
    smlal2 v18.2D, v3.4S, v7.S[0]
    smlal v18.2D, v12.2S, v7.S[1]
    smlal v18.2D, v3.2S, v7.S[2]
    smlal2 v18.2D, v11.4S, v7.S[3]
    smlal2 v18.2D, v2.4S, v8.S[0]
    smlal v18.2D, v11.2S, v8.S[1]
    smull v19.2D, v13.2S, v6.S[3]
    str q18, [sp, #1360]
    smlal2 v16.2D, v3.4S, v6.S[0]
    smlal v16.2D, v12.2S, v6.S[1]
    smlal v19.2D, v4.2S, v7.S[0]
    smlal2 v19.2D, v12.4S, v7.S[1]
    smlal2 v19.2D, v3.4S, v7.S[2]
    smlal v19.2D, v12.2S, v7.S[3]
    smlal v19.2D, v3.2S, v8.S[0]
    smlal2 v19.2D, v11.4S, v8.S[1]
    smlal v20.2D, v4.2S, v8.S[0]
    smlal2 v15.2D, v12.4S, v6.S[1]
    smlal2 v15.2D, v3.4S, v6.S[2]
    str q19, [sp, #1376]
    smlal v15.2D, v12.2S, v6.S[3]
    smlal v15.2D, v3.2S, v7.S[0]
    smlal2 v15.2D, v11.4S, v7.S[1]
    smlal2 v15.2D, v2.4S, v7.S[2]
    smlal v15.2D, v11.2S, v7.S[3]
    smlal v15.2D, v2.2S, v8.S[0]
    smlal2 v15.2D, v10.4S, v8.S[1]
    smlal v16.2D, v3.2S, v6.S[2]
    smlal2 v16.2D, v11.4S, v6.S[3]
    smlal2 v16.2D, v2.4S, v7.S[0]
    str q15, [sp, #1344]
    smlal v16.2D, v11.2S, v7.S[1]
    ext v15.16B, v25.16B, v26.16B, #8
    smull v28.2D, v13.2S, v7.S[1]
    ext v13.16B, v30.16B, v24.16B, #8
    ext v11.16B, v31.16B, v29.16B, #8
    smlal2 v20.2D, v12.4S, v8.S[1]
    smull2 v29.2D, v9.4S, v13.S[0]
    smlal v28.2D, v4.2S, v7.S[2]
    smlal2 v28.2D, v12.4S, v7.S[3]
    str q20, [sp, #1408]
    smlal2 v28.2D, v3.4S, v8.S[0]
    smlal v28.2D, v12.2S, v8.S[1]
    ext v12.16B, v27.16B, v0.16B, #8
    smlal v16.2D, v2.2S, v7.S[2]
    ext v20.16B, v11.16B, v12.16B, #4
    smlal2 v16.2D, v10.4S, v7.S[3]
    smlal2 v16.2D, v1.4S, v8.S[0]
    sub v1.4S, v9.4S, v1.4S
    str q28, [sp, #1392]
    smlal v16.2D, v10.2S, v8.S[1]
    ext v10.16B, v22.16B, v17.16B, #8
    ext v17.16B, v0.16B, v9.16B, #12
    smull v25.2D, v11.2S, v13.S[0]
    smull v27.2D, v10.2S, v13.S[0]
    ext v18.16B, v9.16B, v10.16B, #4
    ext v19.16B, v10.16B, v11.16B, #4
    smull v21.2D, v9.2S, v13.S[0]
    sub v2.4S, v10.4S, v2.4S
    str q16, [sp, #1328]
    smlal v29.2D, v18.2S, v13.S[1]
    ext v16.16B, v23.16B, v0.16B, #8
    smlal2 v25.2D, v19.4S, v13.S[1]
    smlal v21.2D, v17.2S, v13.S[1]
    smlal2 v25.2D, v10.4S, v13.S[2]
    smlal v25.2D, v19.2S, v13.S[3]
    smlal v25.2D, v10.2S, v14.S[0]
    smlal2 v25.2D, v18.4S, v14.S[1]
    smlal2 v25.2D, v9.4S, v14.S[2]
    smlal v25.2D, v18.2S, v14.S[3]
    smlal v25.2D, v9.2S, v15.S[0]
    smlal v25.2D, v17.2S, v15.S[1]
    smlal v29.2D, v9.2S, v13.S[2]
    smlal v29.2D, v17.2S, v13.S[3]
    smull2 v30.2D, v10.4S, v13.S[0]
    smull2 v23.2D, v11.4S, v13.S[0]
    str q25, [sp, #1504]
    smlal v23.2D, v20.2S, v13.S[1]
    smlal2 v27.2D, v18.4S, v13.S[1]
    smlal2 v27.2D, v9.4S, v13.S[2]
    str q29, [sp, #1456]
    str q21, [sp, #1440]
    smlal v27.2D, v18.2S, v13.S[3]
    smlal v27.2D, v9.2S, v14.S[0]
    smlal v27.2D, v17.2S, v14.S[1]
    smlal v23.2D, v11.2S, v13.S[2]
    ldr q29, [sp, #1328]
    str q27, [sp, #1472]
    ldr q27, [sp, #1216]
    smull v31.2D, v12.2S, v14.S[2]
    ldr q22, [sp, #1264]
    ldr q24, [sp, #1216]
    sub v8.4S, v16.4S, v8.4S
    smull v26.2D, v12.2S, v16.S[0]
    smull v21.2D, v12.2S, v15.S[2]
    sub v7.4S, v15.4S, v7.4S
    sub v5.4S, v13.4S, v5.4S
    smull v28.2D, v12.2S, v13.S[0]
    smlal2 v31.2D, v20.4S, v14.S[3]
    sub v3.4S, v11.4S, v3.4S
    smlal2 v31.2D, v11.4S, v15.S[0]
    str q26, [sp, #1632]
    ldr q26, [sp, #1248]
    sub v4.4S, v12.4S, v4.4S
    smlal2 v21.2D, v20.4S, v15.S[3]
    smlal2 v21.2D, v11.4S, v16.S[0]
    smlal2 v28.2D, v20.4S, v13.S[1]
    smlal2 v28.2D, v11.4S, v13.S[2]
    smlal v28.2D, v20.2S, v13.S[3]
    smlal v28.2D, v11.2S, v14.S[0]
    smlal2 v28.2D, v19.4S, v14.S[1]
    smlal2 v28.2D, v10.4S, v14.S[2]
    smlal v28.2D, v19.2S, v14.S[3]
    smlal v28.2D, v10.2S, v15.S[0]
    smlal2 v28.2D, v18.4S, v15.S[1]
    smlal2 v28.2D, v9.4S, v15.S[2]
    smlal v28.2D, v18.2S, v15.S[3]
    smlal v28.2D, v9.2S, v16.S[0]
    smull v25.2D, v12.2S, v14.S[0]
    smlal v31.2D, v20.2S, v15.S[1]
    str q21, [sp, #1616]
    ldr q21, [sp, #1344]
    smlal v31.2D, v11.2S, v15.S[2]
    str q28, [sp, #1536]
    smlal2 v23.2D, v19.4S, v13.S[3]
    ldr q28, [sp, #1296]
    smlal v30.2D, v19.2S, v13.S[1]
    orr v24.16B, v24.16B, v24.16B
    smlal2 v23.2D, v10.4S, v14.S[0]
    sub v6.4S, v14.4S, v6.4S
    smlal v23.2D, v19.2S, v14.S[1]
    smlal2 v25.2D, v20.4S, v14.S[1]
    smlal2 v25.2D, v11.4S, v14.S[2]
    smlal v23.2D, v10.2S, v14.S[2]
    smlal2 v23.2D, v18.4S, v14.S[3]
    smlal2 v23.2D, v9.4S, v15.S[0]
    smlal2 v31.2D, v19.4S, v15.S[3]
    smlal2 v31.2D, v10.4S, v16.S[0]
    smlal v23.2D, v18.2S, v15.S[1]
    smlal v30.2D, v10.2S, v13.S[2]
    smlal2 v30.2D, v18.4S, v13.S[3]
    str q31, [sp, #1584]
    ldr q31, [sp, #1280]
    smlal2 v30.2D, v9.4S, v14.S[0]
    smlal v30.2D, v18.2S, v14.S[1]
    smlal v30.2D, v9.2S, v14.S[2]
    smlal v30.2D, v17.2S, v14.S[3]
    smlal v23.2D, v9.2S, v15.S[2]
    smlal v23.2D, v17.2S, v15.S[3]
    smull v17.2D, v12.2S, v13.S[2]
    str q30, [sp, #1488]
    smull v30.2D, v12.2S, v15.S[0]
    ext v12.16B, v3.16B, v4.16B, #4
    smlal v25.2D, v20.2S, v14.S[3]
    str q23, [sp, #1520]
    smlal v25.2D, v11.2S, v15.S[0]
    smlal2 v17.2D, v20.4S, v13.S[3]
    ldr q13, [sp, #1456]
    smlal2 v25.2D, v19.4S, v15.S[1]
    smlal2 v25.2D, v10.4S, v15.S[2]
    smull v23.2D, v1.2S, v5.S[0]
    smlal v25.2D, v19.2S, v15.S[3]
    smlal v25.2D, v10.2S, v16.S[0]
    smlal2 v17.2D, v11.4S, v14.S[0]
    smlal v17.2D, v20.2S, v14.S[1]
    smlal v17.2D, v11.2S, v14.S[2]
    str q25, [sp, #1568]
    smlal2 v17.2D, v19.4S, v14.S[3]
    ldr q25, [sp, #1264]
    smlal2 v17.2D, v10.4S, v15.S[0]
    smlal v17.2D, v19.2S, v15.S[1]
    ldr q19, [sp, #1232]
    smlal2 v30.2D, v20.4S, v15.S[1]
    smlal2 v30.2D, v11.4S, v15.S[2]
    smlal v30.2D, v20.2S, v15.S[3]
    smlal v17.2D, v10.2S, v15.S[2]
    ext v10.16B, v1.16B, v2.16B, #4
    smlal2 v17.2D, v18.4S, v15.S[3]
    orr v15.16B, v26.16B, v26.16B
    ldr q26, [sp, #1232]
    smlal2 v17.2D, v9.4S, v16.S[0]
    ext v9.16B, v0.16B, v1.16B, #12
    ldr q18, [sp, #1376]
    str q15, [sp, #144]
    smull2 v15.2D, v1.4S, v5.S[0]
    ext v0.16B, v4.16B, v0.16B, #4
    smull v20.2D, v3.2S, v5.S[0]
    smlal v23.2D, v9.2S, v5.S[1]
    ldr q14, [sp, #1312]
    str q24, [sp, #112]
    smlal v30.2D, v11.2S, v16.S[0]
    ldr q16, [sp, #1536]
    ext v11.16B, v2.16B, v3.16B, #4
    orr v24.16B, v28.16B, v28.16B
    smlal v15.2D, v10.2S, v5.S[1]
    str q17, [sp, #1552]
    orr v17.16B, v31.16B, v31.16B
    ldr q31, [sp, #1440]
    smlal2 v20.2D, v11.4S, v5.S[1]
    orr v14.16B, v14.16B, v14.16B
    str q24, [sp, #192]
    smlal2 v20.2D, v2.4S, v5.S[2]
    str q17, [sp, #176]
    sub v29.2D, v29.2D, v23.2D
    str q30, [sp, #1600]
    smlal v20.2D, v11.2S, v5.S[3]
    str q14, [sp, #208]
    orr v19.16B, v19.16B, v19.16B
    smlal v20.2D, v2.2S, v6.S[0]
    smlal2 v20.2D, v10.4S, v6.S[1]
    add v29.2D, v29.2D, v27.2D
    ldr q27, [sp, #1280]
    smull v23.2D, v2.2S, v5.S[0]
    str q19, [sp, #128]
    orr v24.16B, v25.16B, v25.16B
    add v29.2D, v29.2D, v31.2D
    ldr q31, [sp, #1472]
    smlal v15.2D, v1.2S, v5.S[2]
    smlal v15.2D, v9.2S, v5.S[3]
    str q24, [sp, #160]
    smlal2 v20.2D, v1.4S, v6.S[2]
    orr v30.16B, v29.16B, v29.16B
    smull2 v14.2D, v2.4S, v5.S[0]
    str q30, [sp, #224]
    smlal v20.2D, v10.2S, v6.S[3]
    sub v25.2D, v21.2D, v15.2D
    ldr q15, [sp, #1248]
    smlal v20.2D, v1.2S, v7.S[0]
    smlal v20.2D, v9.2S, v7.S[1]
    add v19.2D, v25.2D, v26.2D
    ldr q25, [sp, #1312]
    ldr q26, [sp, #1392]
    smlal v14.2D, v11.2S, v5.S[1]
    smlal v14.2D, v2.2S, v5.S[2]
    ldr q24, [sp, #1296]
    add v30.2D, v19.2D, v13.2D
    ldr q19, [sp, #1520]
    smlal2 v14.2D, v10.4S, v5.S[3]
    smlal2 v14.2D, v1.4S, v6.S[0]
    ldr q13, [sp, #1360]
    smlal v14.2D, v10.2S, v6.S[1]
    sub v29.2D, v26.2D, v20.2D
    ldr q26, [sp, #1504]
    orr v17.16B, v30.16B, v30.16B
    ldr q30, [sp, #1424]
    ldr q20, [sp, #1360]
    smlal v14.2D, v1.2S, v6.S[2]
    add v21.2D, v29.2D, v27.2D
    smlal v14.2D, v9.2S, v6.S[3]
    str q17, [sp, #240]
    smlal2 v23.2D, v10.4S, v5.S[1]
    add v21.2D, v21.2D, v26.2D
    ldr q26, [sp, #1440]
    smlal2 v23.2D, v1.4S, v5.S[2]
    smlal v23.2D, v10.2S, v5.S[3]
    orr v21.16B, v21.16B, v21.16B
    sub v29.2D, v18.2D, v14.2D
    ldr q18, [sp, #1328]
    ldr q14, [sp, #1488]
    smlal v23.2D, v1.2S, v6.S[0]
    add v29.2D, v29.2D, v22.2D
    smull v22.2D, v0.2S, v5.S[1]
    str q21, [sp, #288]
    smlal v23.2D, v9.2S, v6.S[1]
    add v29.2D, v29.2D, v14.2D
    smull2 v14.2D, v3.4S, v5.S[0]
    smlal v22.2D, v4.2S, v5.S[2]
    smlal2 v22.2D, v12.4S, v5.S[3]
    orr v29.16B, v29.16B, v29.16B
    smlal2 v22.2D, v3.4S, v6.S[0]
    sub v21.2D, v13.2D, v23.2D
    smlal v22.2D, v12.2S, v6.S[1]
    str q29, [sp, #272]
    ldr q13, [sp, #1408]
    add v21.2D, v21.2D, v15.2D
    smlal v22.2D, v3.2S, v6.S[2]
    smlal2 v22.2D, v11.4S, v6.S[3]
    ldr q15, [sp, #1456]
    add v17.2D, v21.2D, v31.2D
    smlal2 v22.2D, v2.4S, v7.S[0]
    ldr q31, [sp, #1568]
    smlal v22.2D, v11.2S, v7.S[1]
    smlal v22.2D, v2.2S, v7.S[2]
    orr v27.16B, v17.16B, v17.16B
    ldr q17, [sp, #1552]
    smlal2 v22.2D, v10.4S, v7.S[3]
    smlal2 v22.2D, v1.4S, v8.S[0]
    str q27, [sp, #256]
    smlal v14.2D, v12.2S, v5.S[1]
    smlal v14.2D, v3.2S, v5.S[2]
    smlal2 v14.2D, v11.4S, v5.S[3]
    smlal2 v14.2D, v2.4S, v6.S[0]
    smlal v14.2D, v11.2S, v6.S[1]
    smlal v14.2D, v2.2S, v6.S[2]
    smull v23.2D, v4.2S, v5.S[0]
    smlal2 v14.2D, v10.4S, v6.S[3]
    smlal2 v14.2D, v1.4S, v7.S[0]
    ldr q29, [sp, #1472]
    smlal v14.2D, v10.2S, v7.S[1]
    ldr q21, [sp, #1600]
    smlal v22.2D, v10.2S, v8.S[1]
    smlal v14.2D, v1.2S, v7.S[2]
    smlal v14.2D, v9.2S, v7.S[3]
    smull v27.2D, v0.2S, v5.S[3]
    smlal2 v23.2D, v12.4S, v5.S[1]
    smlal2 v23.2D, v3.4S, v5.S[2]
    smlal v23.2D, v12.2S, v5.S[3]
    sub v14.2D, v13.2D, v14.2D
    ldr q13, [sp, #1584]
    smlal v23.2D, v3.2S, v6.S[0]
    add v14.2D, v14.2D, v24.2D
    smlal2 v23.2D, v11.4S, v6.S[1]
    smlal2 v23.2D, v2.4S, v6.S[2]
    add v19.2D, v14.2D, v19.2D
    smlal v23.2D, v11.2S, v6.S[3]
    smlal v23.2D, v2.2S, v7.S[0]
    orr v24.16B, v19.16B, v19.16B
    smlal2 v23.2D, v10.4S, v7.S[1]
    sub v19.2D, v26.2D, v22.2D
    smlal2 v23.2D, v1.4S, v7.S[2]
    str q24, [sp, #304]
    smlal v23.2D, v10.2S, v7.S[3]
    add v28.2D, v19.2D, v18.2D
    smlal v23.2D, v1.2S, v8.S[0]
    smlal v23.2D, v9.2S, v8.S[1]
    ldr q9, [sp, #1344]
    add v19.2D, v28.2D, v17.2D
    smlal v27.2D, v4.2S, v6.S[0]
    smlal2 v27.2D, v12.4S, v6.S[1]
    orr v18.16B, v19.16B, v19.16B
    smlal2 v27.2D, v3.4S, v6.S[2]
    ldr q19, [sp, #1488]
    sub v26.2D, v30.2D, v23.2D
    smull v30.2D, v0.2S, v6.S[1]
    str q18, [sp, #336]
    smlal v27.2D, v12.2S, v6.S[3]
    add v25.2D, v26.2D, v25.2D
    smlal v27.2D, v3.2S, v7.S[0]
    smlal2 v27.2D, v11.4S, v7.S[1]
    smlal2 v27.2D, v2.4S, v7.S[2]
    add v25.2D, v25.2D, v16.2D
    ldr q26, [sp, #1552]
    ldr q17, [sp, #1616]
    orr v25.16B, v25.16B, v25.16B
    smlal v27.2D, v11.2S, v7.S[3]
    smlal v27.2D, v2.2S, v8.S[0]
    ldr q28, [sp, #1392]
    str q25, [sp, #320]
    smlal2 v27.2D, v10.4S, v8.S[1]
    ldr q16, [sp, #1376]
    smlal v30.2D, v4.2S, v6.S[2]
    smlal2 v30.2D, v12.4S, v6.S[3]
    smull v14.2D, v0.2S, v6.S[3]
    ldr q6, [sp, #1616]
    sub v25.2D, v15.2D, v27.2D
    ldr q27, [sp, #1536]
    smlal2 v30.2D, v3.4S, v7.S[0]
    smlal v30.2D, v12.2S, v7.S[1]
    add v10.2D, v25.2D, v9.2D
    ldr q9, [sp, #1632]
    smlal v30.2D, v3.2S, v7.S[2]
    orr v6.16B, v6.16B, v6.16B
    smlal2 v30.2D, v11.4S, v7.S[3]
    smlal2 v30.2D, v2.4S, v8.S[0]
    ldr q2, [sp, #1584]
    add v25.2D, v10.2D, v31.2D
    smlal v30.2D, v11.2S, v8.S[1]
    orr v10.16B, v25.16B, v25.16B
    smlal v14.2D, v4.2S, v7.S[0]
    orr v15.16B, v9.16B, v9.16B
    smlal2 v14.2D, v12.4S, v7.S[1]
    str q10, [sp, #352]
    smlal2 v14.2D, v3.4S, v7.S[2]
    sub v1.2D, v29.2D, v30.2D
    ldr q29, [sp, #1504]
    str q15, [sp, #528]
    smlal v14.2D, v12.2S, v7.S[3]
    smlal v14.2D, v3.2S, v8.S[0]
    smlal2 v14.2D, v11.4S, v8.S[1]
    ldr q11, [sp, #1408]
    add v1.2D, v1.2D, v20.2D
    orr v20.16B, v2.16B, v2.16B
    smull v5.2D, v0.2S, v7.S[1]
    add v30.2D, v1.2D, v13.2D
    smull v13.2D, v0.2S, v7.S[3]
    str q20, [sp, #480]
    ldr q20, [sp, #1568]
    smull v18.2D, v0.2S, v8.S[1]
    orr v25.16B, v30.16B, v30.16B
    ldr q30, [sp, #1424]
    smlal v5.2D, v4.2S, v7.S[2]
    sub v1.2D, v19.2D, v14.2D
    ldr q14, [sp, #1632]
    smlal v13.2D, v4.2S, v8.S[0]
    str q25, [sp, #368]
    ldr q25, [sp, #1520]
    smlal2 v13.2D, v12.4S, v8.S[1]
    add v19.2D, v1.2D, v16.2D
    smlal2 v5.2D, v12.4S, v7.S[3]
    smlal2 v5.2D, v3.4S, v8.S[0]
    smlal v5.2D, v12.2S, v8.S[1]
    add v31.2D, v19.2D, v21.2D
    orr v21.16B, v26.16B, v26.16B
    sub v19.2D, v25.2D, v13.2D
    orr v22.16B, v31.16B, v31.16B
    orr v26.16B, v20.16B, v20.16B
    add v1.2D, v19.2D, v11.2D
    ldr q19, [sp, #1600]
    sub v9.2D, v27.2D, v18.2D
    sub v16.2D, v29.2D, v5.2D
    str q22, [sp, #384]
    str q26, [sp, #464]
    str q6, [sp, #512]
    add v4.2D, v16.2D, v28.2D
    add v20.2D, v9.2D, v30.2D
    str q21, [sp, #448]
    add v1.2D, v1.2D, v14.2D
    add v25.2D, v4.2D, v17.2D
    orr v19.16B, v19.16B, v19.16B
    orr v0.16B, v20.16B, v20.16B
    orr v1.16B, v1.16B, v1.16B
    orr v26.16B, v25.16B, v25.16B
    str q19, [sp, #496]
    str q0, [sp, #432]
    str q1, [sp, #416]
    str q26, [sp, #400]

// Carry and reduce the signed real product within one region.
    movi v0.16B, #0
    ldr q5, [sp, #880]
    ldr q3, [sp, #576]
    ldr q2, [sp, #560]
    ldr q7, [sp, #912]
    ldr q4, [sp, #592]
    ldr q1, [sp, #544]
    smull v21.2D, v3.2S, v5.S[0]
    ldr q8, [sp, #928]
    ldr q6, [sp, #896]
    ext v11.16B, v2.16B, v3.16B, #4
    smull v29.2D, v2.2S, v5.S[0]
    smull2 v24.2D, v2.4S, v5.S[0]
    zip1 v4.2D, v4.2D, v0.2D
    smull v15.2D, v1.2S, v5.S[0]
    ext v9.16B, v0.16B, v1.16B, #12
    smlal2 v21.2D, v11.4S, v5.S[1]
    zip1 v8.2D, v8.2D, v0.2D
    ext v10.16B, v1.16B, v2.16B, #4
    smlal2 v21.2D, v2.4S, v5.S[2]
    smlal v21.2D, v11.2S, v5.S[3]
    ext v13.16B, v4.16B, v0.16B, #4
    smlal v21.2D, v2.2S, v6.S[0]
    ext v12.16B, v3.16B, v4.16B, #4
    smlal2 v21.2D, v10.4S, v6.S[1]
    smlal2 v21.2D, v1.4S, v6.S[2]
    smlal v15.2D, v9.2S, v5.S[1]
    smlal v21.2D, v10.2S, v6.S[3]
    smull2 v18.2D, v1.4S, v5.S[0]
    smull2 v16.2D, v3.4S, v5.S[0]
    smlal v24.2D, v11.2S, v5.S[1]
    str q15, [sp, #1216]
    smlal v24.2D, v2.2S, v5.S[2]
    smlal v18.2D, v10.2S, v5.S[1]
    smlal v18.2D, v1.2S, v5.S[2]
    smlal v18.2D, v9.2S, v5.S[3]
    smlal2 v24.2D, v10.4S, v5.S[3]
    smlal2 v24.2D, v1.4S, v6.S[0]
    smlal v24.2D, v10.2S, v6.S[1]
    str q18, [sp, #1232]
    smlal v24.2D, v1.2S, v6.S[2]
    smlal v24.2D, v9.2S, v6.S[3]
    smlal v16.2D, v12.2S, v5.S[1]
    smlal v16.2D, v3.2S, v5.S[2]
    smlal2 v16.2D, v11.4S, v5.S[3]
    str q24, [sp, #1264]
    smlal2 v16.2D, v2.4S, v6.S[0]
    smlal v16.2D, v11.2S, v6.S[1]
    smlal v16.2D, v2.2S, v6.S[2]
    smlal2 v16.2D, v10.4S, v6.S[3]
    smlal2 v16.2D, v1.4S, v7.S[0]
    smlal v16.2D, v10.2S, v7.S[1]
    smlal v16.2D, v1.2S, v7.S[2]
    smlal v16.2D, v9.2S, v7.S[3]
    smlal2 v29.2D, v10.4S, v5.S[1]
    smlal2 v29.2D, v1.4S, v5.S[2]
    smull v14.2D, v4.2S, v5.S[0]
    str q16, [sp, #1296]
    smlal v29.2D, v10.2S, v5.S[3]
    smlal v29.2D, v1.2S, v6.S[0]
    smlal v29.2D, v9.2S, v6.S[1]
    smlal2 v14.2D, v12.4S, v5.S[1]
    smlal2 v14.2D, v3.4S, v5.S[2]
    smlal v14.2D, v12.2S, v5.S[3]
    str q29, [sp, #1248]
    smlal v14.2D, v3.2S, v6.S[0]
    smlal2 v14.2D, v11.4S, v6.S[1]
    smlal2 v14.2D, v2.4S, v6.S[2]
    smlal v14.2D, v11.2S, v6.S[3]
    smlal v21.2D, v1.2S, v7.S[0]
    smlal v21.2D, v9.2S, v7.S[1]
    smlal v14.2D, v2.2S, v7.S[0]
    smlal2 v14.2D, v10.4S, v7.S[1]
    smlal2 v14.2D, v1.4S, v7.S[2]
    str q21, [sp, #1280]
    smlal v14.2D, v10.2S, v7.S[3]
    smlal v14.2D, v1.2S, v8.S[0]
    smlal v14.2D, v9.2S, v8.S[1]
    str q14, [sp, #1312]
    smull v9.2D, v13.2S, v5.S[1]
    smlal v9.2D, v4.2S, v5.S[2]
    smlal2 v9.2D, v12.4S, v5.S[3]
    smlal2 v9.2D, v3.4S, v6.S[0]
    smlal v9.2D, v12.2S, v6.S[1]
    smlal v9.2D, v3.2S, v6.S[2]
    smlal2 v9.2D, v11.4S, v6.S[3]
    ldr q30, [sp, #592]
    ldr q25, [sp, #608]
    smull v29.2D, v13.2S, v6.S[1]
    smull v14.2D, v13.2S, v5.S[3]
    ldr q21, [sp, #624]
    ldr q16, [sp, #608]
    smlal2 v9.2D, v2.4S, v7.S[0]
    smlal v29.2D, v4.2S, v6.S[2]
    smlal2 v29.2D, v12.4S, v6.S[3]
    smlal2 v29.2D, v3.4S, v7.S[0]
    smlal v9.2D, v11.2S, v7.S[1]
    smlal v9.2D, v2.2S, v7.S[2]
    smull v19.2D, v13.2S, v7.S[3]
    smlal2 v9.2D, v10.4S, v7.S[3]
    smlal2 v9.2D, v1.4S, v8.S[0]
    smlal v19.2D, v4.2S, v8.S[0]
    smlal v9.2D, v10.2S, v8.S[1]
    smull v27.2D, v13.2S, v6.S[3]
    smlal v14.2D, v4.2S, v6.S[0]
    smull v26.2D, v13.2S, v7.S[1]
    smlal v27.2D, v4.2S, v7.S[0]
    str q9, [sp, #1328]
    ext v9.16B, v30.16B, v25.16B, #8
    smlal2 v27.2D, v12.4S, v7.S[1]
    smlal2 v14.2D, v12.4S, v6.S[1]
    smlal2 v14.2D, v3.4S, v6.S[2]
    smlal v14.2D, v12.2S, v6.S[3]
    smlal v14.2D, v3.2S, v7.S[0]
    smlal2 v14.2D, v11.4S, v7.S[1]
    smlal2 v14.2D, v2.4S, v7.S[2]
    smlal v14.2D, v11.2S, v7.S[3]
    smlal v14.2D, v2.2S, v8.S[0]
    smlal2 v14.2D, v10.4S, v8.S[1]
    ext v10.16B, v16.16B, v21.16B, #8
    smlal v29.2D, v12.2S, v7.S[1]
    ldr q28, [sp, #944]
    str q14, [sp, #1344]
    ldr q25, [sp, #624]
    smlal v29.2D, v3.2S, v7.S[2]
    ext v18.16B, v9.16B, v10.16B, #4
    ldr q22, [sp, #944]
    ldr q21, [sp, #960]
    smlal2 v29.2D, v11.4S, v7.S[3]
    ext v17.16B, v0.16B, v9.16B, #12
    ldr q30, [sp, #640]
    ldr q20, [sp, #960]
    smlal2 v29.2D, v2.4S, v8.S[0]
    ldr q16, [sp, #976]
    ldr q31, [sp, #640]
    smlal v29.2D, v11.2S, v8.S[1]
    ldr q23, [sp, #976]
    smull v14.2D, v13.2S, v8.S[1]
    ldr q13, [sp, #928]
    smlal2 v27.2D, v3.4S, v7.S[2]
    ext v15.16B, v20.16B, v16.16B, #8
    smlal v27.2D, v12.2S, v7.S[3]
    str q29, [sp, #1360]
    smlal v26.2D, v4.2S, v7.S[2]
    ext v16.16B, v23.16B, v0.16B, #8
    smlal2 v26.2D, v12.4S, v7.S[3]
    str q14, [sp, #1424]
    ext v13.16B, v13.16B, v22.16B, #8
    smlal2 v19.2D, v12.4S, v8.S[1]
    ext v14.16B, v28.16B, v21.16B, #8
    smlal2 v26.2D, v3.4S, v8.S[0]
    smlal v26.2D, v12.2S, v8.S[1]
    ext v12.16B, v30.16B, v0.16B, #8
    smlal v27.2D, v3.2S, v8.S[0]
    str q19, [sp, #1408]
    smlal2 v27.2D, v11.4S, v8.S[1]
    ext v11.16B, v25.16B, v31.16B, #8
    smull v22.2D, v9.2S, v13.S[0]
    str q26, [sp, #1392]
    smull v21.2D, v10.2S, v13.S[0]
    ext v19.16B, v10.16B, v11.16B, #4
    smull2 v24.2D, v10.4S, v13.S[0]
    ext v20.16B, v11.16B, v12.16B, #4
    str q27, [sp, #1376]
    smull2 v27.2D, v9.4S, v13.S[0]
    smlal v22.2D, v17.2S, v13.S[1]
    smull2 v31.2D, v11.4S, v13.S[0]
    smull v30.2D, v11.2S, v13.S[0]
    smlal v27.2D, v18.2S, v13.S[1]
    str q22, [sp, #1440]
    smlal v27.2D, v9.2S, v13.S[2]
    smull v28.2D, v12.2S, v13.S[0]
    smlal v27.2D, v17.2S, v13.S[3]
    smlal2 v21.2D, v18.4S, v13.S[1]
    smlal2 v21.2D, v9.4S, v13.S[2]
    smlal v21.2D, v18.2S, v13.S[3]
    str q27, [sp, #1456]
    smlal2 v30.2D, v19.4S, v13.S[1]
    smlal v24.2D, v19.2S, v13.S[1]
    smlal2 v30.2D, v10.4S, v13.S[2]
    smlal v31.2D, v20.2S, v13.S[1]
    smlal v31.2D, v11.2S, v13.S[2]
    smlal2 v31.2D, v19.4S, v13.S[3]
    smlal2 v31.2D, v10.4S, v14.S[0]
    smlal2 v28.2D, v20.4S, v13.S[1]
    smlal v31.2D, v19.2S, v14.S[1]
    smlal v31.2D, v10.2S, v14.S[2]
    smlal2 v31.2D, v18.4S, v14.S[3]
    smlal2 v31.2D, v9.4S, v15.S[0]
    smlal v31.2D, v18.2S, v15.S[1]
    smlal v31.2D, v9.2S, v15.S[2]
    smlal v31.2D, v17.2S, v15.S[3]
    smlal2 v28.2D, v11.4S, v13.S[2]
    smlal v28.2D, v20.2S, v13.S[3]
    smlal v28.2D, v11.2S, v14.S[0]
    smlal2 v28.2D, v19.4S, v14.S[1]
    str q31, [sp, #1520]
    smlal2 v28.2D, v10.4S, v14.S[2]
    smlal v30.2D, v19.2S, v13.S[3]
    smlal v30.2D, v10.2S, v14.S[0]
    smlal2 v30.2D, v18.4S, v14.S[1]
    smlal2 v30.2D, v9.4S, v14.S[2]
    smlal v30.2D, v18.2S, v14.S[3]
    smlal v30.2D, v9.2S, v15.S[0]
    smlal v30.2D, v17.2S, v15.S[1]
    smlal v28.2D, v19.2S, v14.S[3]
    smlal v28.2D, v10.2S, v15.S[0]
    smlal2 v28.2D, v18.4S, v15.S[1]
    str q30, [sp, #1504]
    smlal v24.2D, v10.2S, v13.S[2]
    smlal2 v24.2D, v18.4S, v13.S[3]
    smlal2 v24.2D, v9.4S, v14.S[0]
    smlal v24.2D, v18.2S, v14.S[1]
    smlal v24.2D, v9.2S, v14.S[2]
    smlal v24.2D, v17.2S, v14.S[3]
    smlal v21.2D, v9.2S, v14.S[0]
    smlal v21.2D, v17.2S, v14.S[1]
    smull v17.2D, v12.2S, v13.S[2]
    smlal2 v28.2D, v9.4S, v15.S[2]
    str q24, [sp, #1488]
    smlal v28.2D, v18.2S, v15.S[3]
    smlal v28.2D, v9.2S, v16.S[0]
    str q21, [sp, #1472]
    str q28, [sp, #1536]
    smlal2 v17.2D, v20.4S, v13.S[3]
    ldr q27, [sp, #1216]
    smlal2 v17.2D, v11.4S, v14.S[0]
    sub v4.4S, v12.4S, v4.4S
    ldr q22, [sp, #144]
    mov x6, #0
    smlal v17.2D, v20.2S, v14.S[1]
    sub v7.4S, v15.4S, v7.4S
    ldr q21, [sp, #1248]
    ldr q26, [sp, #112]
    smlal v17.2D, v11.2S, v14.S[2]
    movz x5, #656
    sub v1.4S, v9.4S, v1.4S
    ldr q25, [sp, #1232]
    orr v29.16B, v27.16B, v27.16B
    smlal2 v17.2D, v19.4S, v14.S[3]
    ldr q31, [sp, #1280]
    ldr q30, [sp, #128]
    add v23.2D, v29.2D, v26.2D
    orr v25.16B, v25.16B, v25.16B
    ldr q24, [sp, #1312]
    smlal2 v17.2D, v10.4S, v15.S[0]
    smlal v17.2D, v19.2S, v15.S[1]
    umov x11, v23.d[0]
    smlal v17.2D, v10.2S, v15.S[2]
    umov x22, v23.d[1]
    smlal2 v17.2D, v18.4S, v15.S[3]
    add v26.2D, v25.2D, v30.2D
    ldr q25, [sp, #1264]
    add x6, x11, x6
    smlal2 v17.2D, v9.4S, v16.S[0]
    ext v9.16B, v0.16B, v1.16B, #12
    and x10, x6, #0x1fffffff
    add x11, x22, x6, asr                           #29
    ext v0.16B, v4.16B, v0.16B, #4
    umov x21, v26.d[0]
    bfi x10, x11, #32, #29
    smull v28.2D, v12.2S, v16.S[0]
    umov x7, v26.d[1]
    asr x9, x11, #29
    sub v8.4S, v16.4S, v8.4S
    str x10, [sp, #1648]
    add x6, x21, x9
    str q17, [sp, #1552]
    smull v17.2D, v12.2S, v14.S[0]
    sub v5.4S, v13.4S, v5.4S
    add x7, x7, x6, asr                           #29
    sub v3.4S, v11.4S, v3.4S
    and x9, x6, #0x1fffffff
    dup v13.2S, w5
    asr x20, x7, #29
    sub v2.4S, v10.4S, v2.4S
    str q28, [sp, #1632]
    smull v26.2D, v1.2S, v5.S[0]
    sub v6.4S, v14.4S, v6.4S
    bfi x9, x7, #32, #29
    orr v21.16B, v21.16B, v21.16B
    smlal2 v17.2D, v20.4S, v14.S[1]
    smlal2 v17.2D, v11.4S, v14.S[2]
    smlal v17.2D, v20.2S, v14.S[3]
    smlal v17.2D, v11.2S, v15.S[0]
    smlal2 v17.2D, v19.4S, v15.S[1]
    smlal2 v17.2D, v10.4S, v15.S[2]
    smlal v17.2D, v19.2S, v15.S[3]
    smlal v17.2D, v10.2S, v16.S[0]
    str q17, [sp, #1568]
    smull v17.2D, v12.2S, v14.S[2]
    smlal2 v17.2D, v20.4S, v14.S[3]
    add v14.2D, v21.2D, v22.2D
    smlal2 v17.2D, v11.4S, v15.S[0]
    smlal v17.2D, v20.2S, v15.S[1]
    umov x6, v14.d[0]
    smlal v17.2D, v11.2S, v15.S[2]
    umov x11, v14.d[1]
    smlal2 v17.2D, v19.4S, v15.S[3]
    add x6, x6, x20
    smlal2 v17.2D, v10.4S, v16.S[0]
    ext v10.16B, v1.16B, v2.16B, #4
    smull v19.2D, v12.2S, v15.S[2]
    str q17, [sp, #1584]
    smull v17.2D, v12.2S, v15.S[0]
    ext v12.16B, v3.16B, v4.16B, #4
    smlal2 v19.2D, v20.4S, v15.S[3]
    smlal2 v19.2D, v11.4S, v16.S[0]
    smlal2 v17.2D, v20.4S, v15.S[1]
    smlal2 v17.2D, v11.4S, v15.S[2]
    str q19, [sp, #1616]
    smlal v17.2D, v20.2S, v15.S[3]
    ldr q20, [sp, #1296]
    smlal v17.2D, v11.2S, v16.S[0]
    ext v11.16B, v2.16B, v3.16B, #4
    str q17, [sp, #1600]
    smull2 v19.2D, v1.4S, v5.S[0]
    ldr q15, [sp, #160]
    ldr q18, [sp, #208]
    and x20, x6, #0x1fffffff
    ldr q29, [sp, #1328]
    ldr q17, [sp, #192]
    add x22, x11, x6, asr                         #29
    smlal v26.2D, v9.2S, v5.S[1]
    orr v27.16B, v24.16B, v24.16B
    ldr q22, [sp, #224]
    ldr q30, [sp, #1232]
    orr v25.16B, v25.16B, v25.16B
    orr v21.16B, v31.16B, v31.16B
    bfi x20, x22, #32, #29
    ldr q16, [sp, #1216]
    orr v20.16B, v20.16B, v20.16B
    add v31.2D, v27.2D, v18.2D
    str x20, [sp, #1664]
    ldr q14, [sp, #176]
    add v27.2D, v25.2D, v15.2D
    sub v23.2D, v29.2D, v26.2D
    add v20.2D, v20.2D, v17.2D
    ldr q25, [sp, #1456]
    ldr q17, [sp, #1440]
    smlal v19.2D, v10.2S, v5.S[1]
    umov x6, v27.d[0]
    asr x19, x22, #29
    ldr q28, [sp, #1344]
    add v16.2D, v23.2D, v16.2D
    umov x7, v27.d[1]
    str x9, [sp, #1656]
    add x16, x6, x19
    umov x17, v20.d[0]
    add v15.2D, v21.2D, v14.2D
    ldr q21, [sp, #240]
    add v16.2D, v16.2D, v17.2D
    umov x13, v31.d[1]
    and x20, x16, #0x1fffffff
    add x22, x7, x16, asr                     #29
    umov x11, v15.d[0]
    smlal v19.2D, v1.2S, v5.S[2]
    smlal v19.2D, v9.2S, v5.S[3]
    bfi x20, x22, #32, #29
    umov x23, v20.d[1]
    smull v20.2D, v2.2S, v5.S[0]
    ldr q17, [sp, #1488]
    str x20, [sp, #1672]
    umov x8, v15.d[1]
    asr x7, x22, #29
    smull2 v15.2D, v3.4S, v5.S[0]
    ldr q29, [sp, #1360]
    sub v14.2D, v28.2D, v19.2D
    add x6, x11, x7
    ldr q26, [sp, #1248]
    and x14, x6, #0x1fffffff
    umov x21, v31.d[0]
    smull2 v31.2D, v2.4S, v5.S[0]
    add x20, x8, x6, asr                         #29
    add v19.2D, v14.2D, v30.2D
    ldr q30, [sp, #1280]
    smlal2 v20.2D, v10.4S, v5.S[1]
    smlal2 v20.2D, v1.4S, v5.S[2]
    asr x7, x20, #29
    orr v16.16B, v16.16B, v16.16B
    bfi x14, x20, #32, #29
    add x10, x17, x7
    str x14, [sp, #1680]
    add v14.2D, v19.2D, v25.2D
    smlal v20.2D, v10.2S, v5.S[3]
    add x11, x23, x10, asr                           #29
    and x6, x10, #0x1fffffff
    add v16.2D, v16.2D, v22.2D
    smlal v20.2D, v1.2S, v6.S[0]
    smlal v20.2D, v9.2S, v6.S[1]
    orr v22.16B, v14.16B, v14.16B
    ldr q14, [sp, #1408]
    asr x7, x11, #29
    ldr q19, [sp, #256]
    bfi x6, x11, #32, #29
    add x10, x21, x7
    umov x7, v16.d[1]
    add v22.2D, v22.2D, v21.2D
    str x6, [sp, #1688]
    umov x6, v16.d[0]
    and x11, x10, #0x1fffffff
    ldr q16, [sp, #1264]
    add x21, x13, x10, asr                           #29
    sub v27.2D, v29.2D, v20.2D
    ldr q29, [sp, #272]
    ldr q25, [sp, #1472]
    bfi x11, x21, #32, #29
    asr x22, x21, #29
    umov x21, v22.d[0]
    ldr q20, [sp, #1376]
    str x11, [sp, #1696]
    add x10, x6, x22
    add v26.2D, v27.2D, v26.2D
    umov x15, v22.d[1]
    and x6, x10, #0x1fffffff
    add x10, x7, x10, asr                           #29
    add v26.2D, v26.2D, v25.2D
    asr x7, x10, #29
    orr v26.16B, v26.16B, v26.16B
    add x22, x21, x7
    bfi x6, x10, #32, #29
    add x7, x15, x22, asr                       #29
    add v19.2D, v26.2D, v19.2D
    str x6, [sp, #1704]
    and x6, x22, #0x1fffffff
    bfi x6, x7, #32, #29
    asr x22, x7, #29
    str x6, [sp, #1712]
    umov x6, v19.d[0]
    umov x7, v19.d[1]
    add x6, x6, x22
    add x17, x7, x6, asr                       #29
    and x6, x6, #0x1fffffff
    bfi x6, x17, #32, #29
    str x6, [sp, #1720]
    asr x7, x17, #29
    smull v19.2D, v3.2S, v5.S[0]
    ldr q21, [sp, #288]
    ldr q25, [sp, #1504]
    smlal v31.2D, v11.2S, v5.S[1]
    ldr q27, [sp, #1392]
    smlal v31.2D, v2.2S, v5.S[2]
    smlal2 v31.2D, v10.4S, v5.S[3]
    smlal2 v31.2D, v1.4S, v6.S[0]
    smlal v31.2D, v10.2S, v6.S[1]
    smlal v31.2D, v1.2S, v6.S[2]
    ldr q22, [sp, #304]
    ldr q23, [sp, #1424]
    smlal v31.2D, v9.2S, v6.S[3]
    smlal2 v19.2D, v11.4S, v5.S[1]
    smlal2 v19.2D, v2.4S, v5.S[2]
    smlal v19.2D, v11.2S, v5.S[3]
    sub v31.2D, v20.2D, v31.2D
    ldr q20, [sp, #320]
    smlal v19.2D, v2.2S, v6.S[0]
    smlal2 v19.2D, v10.4S, v6.S[1]
    add v16.2D, v31.2D, v16.2D
    ldr d31, [sp, #1648]
    smlal2 v19.2D, v1.4S, v6.S[2]
    smlal v19.2D, v10.2S, v6.S[3]
    add v16.2D, v16.2D, v17.2D
    ldr q17, [sp, #1520]
    smlal v19.2D, v1.2S, v7.S[0]
    smlal v19.2D, v9.2S, v7.S[1]
    orr v16.16B, v16.16B, v16.16B
    smlal v15.2D, v12.2S, v5.S[1]
    smlal v15.2D, v3.2S, v5.S[2]
    add v24.2D, v16.2D, v29.2D
    ldr q29, [sp, #1440]
    ldr q16, [sp, #1296]
    smlal2 v15.2D, v11.4S, v5.S[3]
    sub v19.2D, v27.2D, v19.2D
    smlal2 v15.2D, v2.4S, v6.S[0]
    smlal v15.2D, v11.2S, v6.S[1]
    umov x6, v24.d[0]
    add v28.2D, v19.2D, v30.2D
    ldr q19, [sp, #1328]
    umov x11, v24.d[1]
    ldr q30, [sp, #1552]
    add v27.2D, v28.2D, v25.2D
    ldr q25, [sp, #336]
    add x21, x6, x7
    smlal v15.2D, v2.2S, v6.S[2]
    and x6, x21, #0x1fffffff
    add x24, x11, x21, asr                                 #29
    smlal2 v15.2D, v10.4S, v6.S[3]
    smlal2 v15.2D, v1.4S, v7.S[0]
    orr v27.16B, v27.16B, v27.16B
    asr x17, x24, #29
    smull v18.2D, v4.2S, v5.S[0]
    bfi x6, x24, #32, #29
    add v26.2D, v27.2D, v21.2D
    str x6, [sp, #1728]
    smlal v15.2D, v10.2S, v7.S[1]
    ldr d21, [sp, #1656]
    smlal v15.2D, v1.2S, v7.S[2]
    umov x20, v26.d[0]
    smlal v15.2D, v9.2S, v7.S[3]
    smull v27.2D, v0.2S, v5.S[1]
    umov x7, v26.d[1]
    add x11, x20, x17
    smlal2 v18.2D, v12.4S, v5.S[1]
    and x6, x11, #0x1fffffff
    add x7, x7, x11, asr                                 #29
    smlal2 v18.2D, v3.4S, v5.S[2]
    sub v14.2D, v14.2D, v15.2D
    smlal v18.2D, v12.2S, v5.S[3]
    bfi x6, x7, #32, #29
    asr x20, x7, #29
    smlal v18.2D, v3.2S, v6.S[0]
    add v14.2D, v14.2D, v16.2D
    ldr q16, [sp, #1536]
    smlal2 v18.2D, v11.4S, v6.S[1]
    str x6, [sp, #1736]
    smlal2 v18.2D, v2.4S, v6.S[2]
    smlal v18.2D, v11.2S, v6.S[3]
    add v14.2D, v14.2D, v17.2D
    smlal v18.2D, v2.2S, v7.S[0]
    smlal2 v18.2D, v10.4S, v7.S[1]
    orr v14.16B, v14.16B, v14.16B
    smlal2 v18.2D, v1.4S, v7.S[2]
    add v14.2D, v14.2D, v22.2D
    ldr q22, [sp, #1312]
    smlal v18.2D, v10.2S, v7.S[3]
    smlal v18.2D, v1.2S, v8.S[0]
    umov x7, v14.d[1]
    smlal v18.2D, v9.2S, v8.S[1]
    umov x6, v14.d[0]
    smlal v27.2D, v4.2S, v5.S[2]
    smlal2 v27.2D, v12.4S, v5.S[3]
    smlal2 v27.2D, v3.4S, v6.S[0]
    add x11, x6, x20
    and x6, x11, #0x1fffffff
    add x20, x7, x11, asr                       #29
    sub v14.2D, v23.2D, v18.2D
    smlal v27.2D, v12.2S, v6.S[1]
    smlal v27.2D, v3.2S, v6.S[2]
    smlal2 v27.2D, v11.4S, v6.S[3]
    add v9.2D, v14.2D, v22.2D
    asr x7, x20, #29
    bfi x6, x20, #32, #29
    str x6, [sp, #1744]
    smlal2 v27.2D, v2.4S, v7.S[0]
    add v9.2D, v9.2D, v16.2D
    smlal v27.2D, v11.2S, v7.S[1]
    smlal v27.2D, v2.2S, v7.S[2]
    smlal2 v27.2D, v10.4S, v7.S[3]
    orr v9.16B, v9.16B, v9.16B
    smlal2 v27.2D, v1.4S, v8.S[0]
    smlal v27.2D, v10.2S, v8.S[1]
    add v9.2D, v9.2D, v20.2D
    umlal v9.2D, v31.2S, v13.2S
    sub v1.2D, v29.2D, v27.2D
    umov x17, v9.d[1]
    add v1.2D, v1.2D, v19.2D
    umov x6, v9.d[0]
    add v1.2D, v1.2D, v30.2D
    add x6, x6, #0x2000
    add x6, x6, x7
    add x11, x17, x6, asr                       #29
    orr v1.16B, v1.16B, v1.16B
    and x6, x6, #0x1fffffff
    add v1.2D, v1.2D, v25.2D
    asr x7, x11, #29
    bfi x6, x11, #29, #29
    umlal v1.2D, v21.2S, v13.2S
    mov x6, x6
    umov x8, v1.d[0]
    add x7, x8, x7
    umov x8, v1.d[1]
    add x8, x8, x7, asr               #29
    and x7, x7, #0x1fffffff
    bfi x7, x8, #29, #29
    asr x8, x8, #29
    orr x6, x6, x7, lsl               #58
    lsr x7, x7, #6
    ldr q1, [sp, #1456]
    smull v5.2D, v0.2S, v5.S[3]
    smlal v5.2D, v4.2S, v6.S[0]
    smlal2 v5.2D, v12.4S, v6.S[1]
    smlal2 v5.2D, v3.4S, v6.S[2]
    smlal v5.2D, v12.2S, v6.S[3]
    smlal v5.2D, v3.2S, v7.S[0]
    smlal2 v5.2D, v11.4S, v7.S[1]
    smlal2 v5.2D, v2.4S, v7.S[2]
    smlal v5.2D, v11.2S, v7.S[3]
    smlal v5.2D, v2.2S, v8.S[0]
    smlal2 v5.2D, v10.4S, v8.S[1]
    ldr q9, [sp, #1344]
    ldr q10, [sp, #1568]
    sub v1.2D, v1.2D, v5.2D
    add v1.2D, v1.2D, v9.2D
    add v1.2D, v1.2D, v10.2D
    orr v1.16B, v1.16B, v1.16B
    ldr q5, [sp, #352]
    add v1.2D, v1.2D, v5.2D
    ldr d5, [sp, #1664]
    umlal v1.2D, v5.2S, v13.2S
    ldr q9, [sp, #1584]
    umov x9, v1.d[0]
    ldr q31, [sp, #400]
    ldr q10, [sp, #1600]
    smull v5.2D, v0.2S, v6.S[1]
    smull v26.2D, v0.2S, v7.S[1]
    ldr d15, [sp, #1688]
    umov x11, v1.d[1]
    ldr q25, [sp, #1488]
    ldr q24, [sp, #1392]
    ldr q1, [sp, #384]
    add x8, x9, x8
    smull v16.2D, v0.2S, v6.S[3]
    add x21, x11, x8, asr                       #29
    and x11, x8, #0x1fffffff
    ldr d30, [sp, #1672]
    smlal v5.2D, v4.2S, v6.S[2]
    smlal2 v5.2D, v12.4S, v6.S[3]
    ldr q20, [sp, #1504]
    ldr q27, [sp, #1376]
    asr x9, x21, #29
    ldr q29, [sp, #1472]
    bfi x11, x21, #29, #29
    smlal2 v5.2D, v3.4S, v7.S[0]
    orr x7, x7, x11, lsl                             #52
    lsr x8, x11, #12
    ldr q28, [sp, #1616]
    smlal v5.2D, v12.2S, v7.S[1]
    smlal v5.2D, v3.2S, v7.S[2]
    ldr q14, [sp, #368]
    ldr d21, [sp, #1680]
    smlal2 v5.2D, v11.4S, v7.S[3]
    ldr q19, [sp, #1360]
    smlal2 v5.2D, v2.4S, v8.S[0]
    smlal v5.2D, v11.2S, v8.S[1]
    smlal v16.2D, v4.2S, v7.S[0]
    smlal2 v16.2D, v12.4S, v7.S[1]
    smlal2 v16.2D, v3.4S, v7.S[2]
    sub v18.2D, v29.2D, v5.2D
    smlal v16.2D, v12.2S, v7.S[3]
    add v5.2D, v18.2D, v19.2D
    smull v19.2D, v0.2S, v8.S[1]
    smlal v16.2D, v3.2S, v8.S[0]
    add v5.2D, v5.2D, v9.2D
    smlal2 v16.2D, v11.4S, v8.S[1]
    smlal v26.2D, v4.2S, v7.S[2]
    orr v6.16B, v5.16B, v5.16B
    smlal2 v26.2D, v12.4S, v7.S[3]
    smlal2 v26.2D, v3.4S, v8.S[0]
    sub v11.2D, v25.2D, v16.2D
    ldr q16, [sp, #448]
    add v17.2D, v6.2D, v14.2D
    ldr q14, [sp, #1424]
    smlal v26.2D, v12.2S, v8.S[1]
    umlal v17.2D, v30.2S, v13.2S
    add v5.2D, v11.2D, v27.2D
    smull v2.2D, v0.2S, v7.S[3]
    ldr q7, [sp, #1536]
    add v3.2D, v5.2D, v10.2D
    sub v26.2D, v20.2D, v26.2D
    orr v0.16B, v3.16B, v3.16B
    ldr q3, [sp, #1408]
    umov x11, v17.d[0]
    umov x10, v17.d[1]
    smlal v2.2D, v4.2S, v8.S[0]
    add v27.2D, v0.2D, v1.2D
    sub v0.2D, v7.2D, v19.2D
    add x9, x11, x9
    ldr q1, [sp, #1520]
    add x21, x10, x9, asr                                 #29
    smlal2 v2.2D, v12.4S, v8.S[1]
    add v26.2D, v26.2D, v24.2D
    ldr q7, [sp, #416]
    and x11, x9, #0x1fffffff
    bfi x11, x21, #29, #29
    add v26.2D, v26.2D, v28.2D
    lsr x9, x11, #18
    ldr q10, [sp, #1552]
    umlal v27.2D, v21.2S, v13.2S
    ldr d21, [sp, #1712]
    ldr q29, [sp, #1632]
    orr x8, x8, x11, lsl                                 #46
    ldr q30, [sp, #432]
    asr x10, x21, #29
    orr v26.16B, v26.16B, v26.16B
    add v0.2D, v0.2D, v14.2D
    ldr d25, [sp, #1704]
    orr v4.16B, v10.16B, v10.16B
    sub v1.2D, v1.2D, v2.2D
    add v10.2D, v26.2D, v31.2D
    orr v0.16B, v0.16B, v0.16B
    umov x24, v27.d[0]
    add v1.2D, v1.2D, v3.2D
    umlal v10.2D, v15.2S, v13.2S
    add v0.2D, v0.2D, v30.2D
    add x16, x24, x10
    umov x22, v27.d[1]
    ldr d27, [sp, #1696]
    add v1.2D, v1.2D, v29.2D
    and x15, x16, #0x1fffffff
    umlal v0.2D, v25.2S, v13.2S
    add x17, x22, x16, asr                             #29
    add v4.2D, v4.2D, v16.2D
    orr v1.16B, v1.16B, v1.16B
    umov x12, v10.d[0]
    asr x11, x17, #29
    bfi x15, x17, #29, #29
    umov x16, v10.d[1]
    umlal v4.2D, v21.2S, v13.2S
    add v1.2D, v1.2D, v7.2D
    add x22, x12, x11
    orr x9, x9, x15, lsl                           #40
    umov x19, v0.d[0]
    add x12, x16, x22, asr                           #29
    and x11, x22, #0x1fffffff
    umov x14, v0.d[1]
    umlal v1.2D, v27.2S, v13.2S
    lsr x15, x15, #24
    bfi x11, x12, #29, #29
    asr x12, x12, #29
    ldr q0, [sp, #1568]
    orr x10, x15, x11, lsl                                   #34
    umov x21, v1.d[0]
    eor x24, x6, #0x2000
    umov x13, v1.d[1]
    ldr q1, [sp, #464]
    extr x6, x7, x6, #14
    ldr q21, [sp, #1632]
    add x12, x21, x12
    umov x21, v4.d[0]
    ldr d25, [sp, #1736]
    ldr q26, [sp, #528]
    umov x15, v4.d[1]
    ldr d4, [sp, #1744]
    sbfx x24, x24, #0, #14
    add x13, x13, x12, asr                           #29
    mul x5, x24, x5
    and x16, x12, #0x1fffffff
    orr v0.16B, v0.16B, v0.16B
    lsr x11, x11, #30
    bfi x16, x13, #29, #29
    asr x13, x13, #29
    ldr q15, [sp, #1600]
    orr v2.16B, v21.16B, v21.16B
    add v0.2D, v0.2D, v1.2D
    lsr x23, x16, #36
    add x13, x19, x13
    ldr d1, [sp, #1720]
    add v21.2D, v2.2D, v26.2D
    and x22, x13, #0x1fffffff
    add x14, x14, x13, asr                       #29
    movz x4, #62912, lsl #48
    orr x11, x11, x16, lsl                       #28
    ldr q16, [sp, #512]
    bfi x22, x14, #29, #29
    orr v15.16B, v15.16B, v15.16B
    asr x14, x14, #29
    ldr q10, [sp, #1616]
    umlal v0.2D, v1.2S, v13.2S
    orr x12, x23, x22, lsl                       #22
    extr x23, x8, x7, #14
    ldr q1, [sp, #496]
    extr x8, x9, x8, #14
    lsr x13, x22, #42
    extr x20, x12, x11, #14
    add x14, x21, x14
    add x15, x15, x14, asr                       #29
    and x14, x14, #0x1fffffff
    extr x9, x10, x9, #14
    add v24.2D, v15.2D, v1.2D
    ldr q1, [sp, #480]
    umov x16, v0.d[0]
    bfi x14, x15, #29, #29
    asr x15, x15, #29
    add x15, x16, x15
    umov x16, v0.d[1]
    ldr q0, [sp, #1584]
    orr x13, x13, x14, lsl                   #16
    extr x19, x13, x12, #14
    lsr x14, x14, #48
    add x16, x16, x15, asr                   #29
    and x15, x15, #0x1fffffff
    bfi x15, x16, #29, #29
    asr x16, x16, #29
    orr v0.16B, v0.16B, v0.16B
    orr x14, x14, x15, lsl                   #10
    extr x13, x14, x13, #14
    add v0.2D, v0.2D, v1.2D
    lsr x15, x15, #54
    ldr d1, [sp, #1728]
    umlal v0.2D, v1.2S, v13.2S
    umov x17, v0.d[0]
    add x16, x17, x16
    umov x17, v0.d[1]
    orr v0.16B, v10.16B, v10.16B
    add v18.2D, v0.2D, v16.2D
    and x22, x16, #0x1fffffff
    umlal v24.2D, v25.2S, v13.2S
    umlal v18.2D, v4.2S, v13.2S
    add x17, x17, x16, asr                             #29
    umov x7, v21.d[0]
    asr x21, x17, #29
    bfi x22, x17, #29, #29
    umov x16, v24.d[0]
    orr x15, x15, x22, lsl                             #4
    extr x22, x11, x10, #14
    umov x10, v24.d[1]
    umov x17, v18.d[0]
    add x21, x16, x21
    add x24, x10, x21, asr                             #29
    and x16, x21, #0x1fffffff
    umov x21, v18.d[1]
    bfi x16, x24, #29, #29
    asr x24, x24, #29
    add x24, x17, x24
    add x10, x21, x24, asr                             #29
    orr x11, x15, x16, lsl                             #62
    and x24, x24, #0x1fffffff
    lsr x15, x16, #2
    asr x21, x10, #29
    bfi x24, x10, #29, #29
    orr x15, x15, x24, lsl                         #56
    lsr x16, x24, #8
    add x17, x7, x21
    orr x16, x16, x17, lsl                         #50
    asr x24, x17, #14
    extr x17, x24, x16, #14
    extr x16, x16, x15, #14
    extr x15, x15, x11, #14
    add x5, x17, x5, lsl                     #36
    extr x14, x11, x14, #14
    lsr x3, x5, #63
    and x4, x4, x5, asr                     #63
    subs x6, x6, x3
    str x6, [x0, #0]
    sbcs x6, x23, xzr
    str x6, [x0, #8]
    sbcs x6, x8, xzr
    str x6, [x0, #16]
    sbcs x6, x9, xzr
    str x6, [x0, #24]
    sbcs x6, x22, xzr
    str x6, [x0, #32]
    sbcs x6, x20, xzr
    str x6, [x0, #40]
    sbcs x6, x19, xzr
    str x6, [x0, #48]
    sbcs x6, x13, xzr
    str x6, [x0, #56]
    sbcs x6, x14, xzr
    str x6, [x0, #64]
    sbcs x6, x15, xzr
    str x6, [x0, #72]
    sbcs x6, x16, xzr
    str x6, [x0, #80]
    sbc x5, x5, x4
    str x5, [x0, #88]

// Carry and reduce the nonnegative imaginary product within one region.
    ldr q3, [sp, #688]
    movi v0.16B, #0
    ldr q5, [sp, #992]
    ldr q2, [sp, #672]
    ldr q7, [sp, #1024]
    ldr q1, [sp, #656]
    ldr q30, [sp, #704]
    ldr q6, [sp, #1008]
    ldr q8, [sp, #1040]
    ldr q4, [sp, #704]
    ldr q25, [sp, #720]
    smull2 v17.2D, v3.4S, v5.S[0]
    smull2 v16.2D, v2.4S, v5.S[0]
    ext v11.16B, v2.16B, v3.16B, #4
    ext v9.16B, v0.16B, v1.16B, #12
    smull v29.2D, v2.2S, v5.S[0]
    ext v10.16B, v1.16B, v2.16B, #4
    smull v21.2D, v3.2S, v5.S[0]
    smull2 v18.2D, v1.4S, v5.S[0]
    zip1 v4.2D, v4.2D, v0.2D
    smlal v16.2D, v11.2S, v5.S[1]
    zip1 v8.2D, v8.2D, v0.2D
    ext v13.16B, v4.16B, v0.16B, #4
    smlal v16.2D, v2.2S, v5.S[2]
    ext v12.16B, v3.16B, v4.16B, #4
    smull v14.2D, v4.2S, v5.S[0]
    smlal2 v16.2D, v10.4S, v5.S[3]
    smlal v17.2D, v12.2S, v5.S[1]
    smlal2 v16.2D, v1.4S, v6.S[0]
    smlal v16.2D, v10.2S, v6.S[1]
    smlal v16.2D, v1.2S, v6.S[2]
    smlal v16.2D, v9.2S, v6.S[3]
    smlal2 v14.2D, v12.4S, v5.S[1]
    smlal2 v14.2D, v3.4S, v5.S[2]
    smlal v14.2D, v12.2S, v5.S[3]
    str q16, [sp, #1264]
    smlal v14.2D, v3.2S, v6.S[0]
    smlal2 v14.2D, v11.4S, v6.S[1]
    smlal2 v14.2D, v2.4S, v6.S[2]
    smlal v14.2D, v11.2S, v6.S[3]
    smlal v14.2D, v2.2S, v7.S[0]
    smlal2 v14.2D, v10.4S, v7.S[1]
    smlal2 v14.2D, v1.4S, v7.S[2]
    smlal v14.2D, v10.2S, v7.S[3]
    smlal v14.2D, v1.2S, v8.S[0]
    smlal2 v21.2D, v11.4S, v5.S[1]
    smlal2 v21.2D, v2.4S, v5.S[2]
    smlal v21.2D, v11.2S, v5.S[3]
    smlal v14.2D, v9.2S, v8.S[1]
    smlal v18.2D, v10.2S, v5.S[1]
    smlal v18.2D, v1.2S, v5.S[2]
    smlal v18.2D, v9.2S, v5.S[3]
    smlal v21.2D, v2.2S, v6.S[0]
    str q14, [sp, #1312]
    smlal2 v21.2D, v10.4S, v6.S[1]
    smlal2 v21.2D, v1.4S, v6.S[2]
    str q18, [sp, #1232]
    smlal v21.2D, v10.2S, v6.S[3]
    smlal v21.2D, v1.2S, v7.S[0]
    smlal2 v29.2D, v10.4S, v5.S[1]
    smlal v21.2D, v9.2S, v7.S[1]
    smull v15.2D, v1.2S, v5.S[0]
    smlal2 v29.2D, v1.4S, v5.S[2]
    smlal v29.2D, v10.2S, v5.S[3]
    str q21, [sp, #1280]
    ldr q21, [sp, #736]
    smlal v15.2D, v9.2S, v5.S[1]
    smlal v29.2D, v1.2S, v6.S[0]
    smlal v29.2D, v9.2S, v6.S[1]
    smlal v17.2D, v3.2S, v5.S[2]
    str q15, [sp, #1216]
    smlal2 v17.2D, v11.4S, v5.S[3]
    smlal2 v17.2D, v2.4S, v6.S[0]
    str q29, [sp, #1248]
    smlal v17.2D, v11.2S, v6.S[1]
    smlal v17.2D, v2.2S, v6.S[2]
    smlal2 v17.2D, v10.4S, v6.S[3]
    smlal2 v17.2D, v1.4S, v7.S[0]
    smlal v17.2D, v10.2S, v7.S[1]
    smlal v17.2D, v1.2S, v7.S[2]
    smlal v17.2D, v9.2S, v7.S[3]
    smull v9.2D, v13.2S, v5.S[1]
    smull v29.2D, v13.2S, v6.S[1]
    smull v14.2D, v13.2S, v5.S[3]
    str q17, [sp, #1296]
    smlal v9.2D, v4.2S, v5.S[2]
    smlal2 v9.2D, v12.4S, v5.S[3]
    smlal2 v9.2D, v3.4S, v6.S[0]
    smlal v9.2D, v12.2S, v6.S[1]
    smlal v9.2D, v3.2S, v6.S[2]
    smlal2 v9.2D, v11.4S, v6.S[3]
    ldr q16, [sp, #720]
    smlal2 v9.2D, v2.4S, v7.S[0]
    smlal v29.2D, v4.2S, v6.S[2]
    smlal2 v29.2D, v12.4S, v6.S[3]
    smlal2 v29.2D, v3.4S, v7.S[0]
    smlal v9.2D, v11.2S, v7.S[1]
    smlal v9.2D, v2.2S, v7.S[2]
    smull v19.2D, v13.2S, v7.S[3]
    smlal2 v9.2D, v10.4S, v7.S[3]
    smlal2 v9.2D, v1.4S, v8.S[0]
    smlal v19.2D, v4.2S, v8.S[0]
    smlal v9.2D, v10.2S, v8.S[1]
    smull v27.2D, v13.2S, v6.S[3]
    smlal v14.2D, v4.2S, v6.S[0]
    smull v26.2D, v13.2S, v7.S[1]
    smlal v27.2D, v4.2S, v7.S[0]
    str q9, [sp, #1328]
    ext v9.16B, v30.16B, v25.16B, #8
    smlal2 v27.2D, v12.4S, v7.S[1]
    smlal2 v14.2D, v12.4S, v6.S[1]
    smlal2 v14.2D, v3.4S, v6.S[2]
    smlal v14.2D, v12.2S, v6.S[3]
    smlal v14.2D, v3.2S, v7.S[0]
    smlal2 v14.2D, v11.4S, v7.S[1]
    smlal2 v14.2D, v2.4S, v7.S[2]
    smlal v14.2D, v11.2S, v7.S[3]
    smlal v14.2D, v2.2S, v8.S[0]
    smlal2 v14.2D, v10.4S, v8.S[1]
    ext v10.16B, v16.16B, v21.16B, #8
    smlal v29.2D, v12.2S, v7.S[1]
    smlal v29.2D, v3.2S, v7.S[2]
    smlal2 v29.2D, v11.4S, v7.S[3]
    str q14, [sp, #1344]
    smull v14.2D, v13.2S, v8.S[1]
    smlal2 v29.2D, v2.4S, v8.S[0]
    smlal v29.2D, v11.2S, v8.S[1]
    smlal2 v27.2D, v3.4S, v7.S[2]
    smlal v27.2D, v12.2S, v7.S[3]
    ext v18.16B, v9.16B, v10.16B, #4
    ldr q13, [sp, #1040]
    ldr q22, [sp, #1056]
    ldr q28, [sp, #1056]
    ldr q25, [sp, #736]
    ext v17.16B, v0.16B, v9.16B, #12
    smlal v27.2D, v3.2S, v8.S[0]
    smlal2 v27.2D, v11.4S, v8.S[1]
    ldr q20, [sp, #1072]
    str q14, [sp, #1424]
    ldr q21, [sp, #1072]
    ldr q16, [sp, #1088]
    smlal v26.2D, v4.2S, v7.S[2]
    str q29, [sp, #1360]
    ext v13.16B, v13.16B, v22.16B, #8
    ldr q31, [sp, #752]
    ldr q30, [sp, #752]
    smlal2 v26.2D, v12.4S, v7.S[3]
    smlal2 v26.2D, v3.4S, v8.S[0]
    ldr q23, [sp, #1088]
    str q27, [sp, #1376]
    ext v14.16B, v28.16B, v21.16B, #8
    smull2 v27.2D, v9.4S, v13.S[0]
    smlal2 v19.2D, v12.4S, v8.S[1]
    ext v15.16B, v20.16B, v16.16B, #8
    str q19, [sp, #1408]
    ext v11.16B, v25.16B, v31.16B, #8
    smull v21.2D, v10.2S, v13.S[0]
    smlal v26.2D, v12.2S, v8.S[1]
    smull v25.2D, v11.2S, v13.S[0]
    ext v19.16B, v10.16B, v11.16B, #4
    smull2 v24.2D, v10.4S, v13.S[0]
    ext v12.16B, v30.16B, v0.16B, #8
    smlal2 v21.2D, v18.4S, v13.S[1]
    smlal2 v21.2D, v9.4S, v13.S[2]
    ext v20.16B, v11.16B, v12.16B, #4
    str q26, [sp, #1392]
    smlal v21.2D, v18.2S, v13.S[3]
    smlal v21.2D, v9.2S, v14.S[0]
    smlal v21.2D, v17.2S, v14.S[1]
    smlal v27.2D, v18.2S, v13.S[1]
    smull2 v26.2D, v11.4S, v13.S[0]
    smlal v27.2D, v9.2S, v13.S[2]
    str q21, [sp, #1472]
    smlal v24.2D, v19.2S, v13.S[1]
    smlal v24.2D, v10.2S, v13.S[2]
    smlal2 v24.2D, v18.4S, v13.S[3]
    smlal v27.2D, v17.2S, v13.S[3]
    ext v16.16B, v23.16B, v0.16B, #8
    smull v22.2D, v9.2S, v13.S[0]
    smull v28.2D, v12.2S, v13.S[0]
    smlal2 v25.2D, v19.4S, v13.S[1]
    str q27, [sp, #1456]
    sub v1.4S, v9.4S, v1.4S
    smlal2 v25.2D, v10.4S, v13.S[2]
    sub v5.4S, v13.4S, v5.4S
    smlal v25.2D, v19.2S, v13.S[3]
    smlal v25.2D, v10.2S, v14.S[0]
    ldr q30, [sp, #128]
    movz x5, #656
    ldr q27, [sp, #1216]
    smlal2 v25.2D, v18.4S, v14.S[1]
    ldr q21, [sp, #1248]
    smlal2 v25.2D, v9.4S, v14.S[2]
    sub v7.4S, v15.4S, v7.4S
    smlal v25.2D, v18.2S, v14.S[3]
    sub v6.4S, v14.4S, v6.4S
    mov x6, #0
    smlal v25.2D, v9.2S, v15.S[0]
    orr v29.16B, v27.16B, v27.16B
    smlal v25.2D, v17.2S, v15.S[1]
    sub v2.4S, v10.4S, v2.4S
    sub v4.4S, v12.4S, v4.4S
    smlal v26.2D, v20.2S, v13.S[1]
    smlal v22.2D, v17.2S, v13.S[1]
    smlal2 v24.2D, v9.4S, v14.S[0]
    str q25, [sp, #1504]
    smlal v24.2D, v18.2S, v14.S[1]
    ldr q25, [sp, #1232]
    smlal2 v28.2D, v20.4S, v13.S[1]
    smlal2 v28.2D, v11.4S, v13.S[2]
    str q22, [sp, #1440]
    ldr q22, [sp, #144]
    smlal v28.2D, v20.2S, v13.S[3]
    smlal v28.2D, v11.2S, v14.S[0]
    orr v25.16B, v25.16B, v25.16B
    smlal2 v28.2D, v19.4S, v14.S[1]
    smlal2 v28.2D, v10.4S, v14.S[2]
    smlal v28.2D, v19.2S, v14.S[3]
    smlal v28.2D, v10.2S, v15.S[0]
    smlal2 v28.2D, v18.4S, v15.S[1]
    smlal v26.2D, v11.2S, v13.S[2]
    smlal2 v26.2D, v19.4S, v13.S[3]
    smlal2 v26.2D, v10.4S, v14.S[0]
    smlal v26.2D, v19.2S, v14.S[1]
    smlal v26.2D, v10.2S, v14.S[2]
    smlal2 v26.2D, v18.4S, v14.S[3]
    smlal2 v26.2D, v9.4S, v15.S[0]
    smlal v26.2D, v18.2S, v15.S[1]
    smlal v26.2D, v9.2S, v15.S[2]
    smlal v26.2D, v17.2S, v15.S[3]
    smlal v24.2D, v9.2S, v14.S[2]
    smlal v24.2D, v17.2S, v14.S[3]
    smull v17.2D, v12.2S, v13.S[2]
    str q26, [sp, #1520]
    smlal2 v28.2D, v9.4S, v15.S[2]
    ldr q26, [sp, #112]
    smlal v28.2D, v18.2S, v15.S[3]
    smlal v28.2D, v9.2S, v16.S[0]
    str q24, [sp, #1488]
    smlal2 v17.2D, v20.4S, v13.S[3]
    smlal2 v17.2D, v11.4S, v14.S[0]
    dup v13.2S, w5
    add v23.2D, v29.2D, v26.2D
    smlal v17.2D, v20.2S, v14.S[1]
    add v26.2D, v25.2D, v30.2D
    smlal v17.2D, v11.2S, v14.S[2]
    umov x11, v23.d[0]
    smlal2 v17.2D, v19.4S, v14.S[3]
    str q28, [sp, #1536]
    umov x21, v26.d[0]
    add x6, x11, x6
    smlal2 v17.2D, v10.4S, v15.S[0]
    umov x22, v23.d[1]
    umov x7, v26.d[1]
    and x10, x6, #0x1fffffff
    smlal v17.2D, v19.2S, v15.S[1]
    ldr q26, [sp, #1264]
    smlal v17.2D, v10.2S, v15.S[2]
    add x11, x22, x6, lsr                             #29
    smlal2 v17.2D, v18.4S, v15.S[3]
    smlal2 v17.2D, v9.4S, v16.S[0]
    bfi x10, x11, #32, #29
    ext v9.16B, v0.16B, v1.16B, #12
    lsr x9, x11, #29
    str x10, [sp, #1648]
    smull v18.2D, v1.2S, v5.S[0]
    ext v0.16B, v4.16B, v0.16B, #4
    add x6, x21, x9
    smull v28.2D, v12.2S, v16.S[0]
    str q17, [sp, #1552]
    smull v17.2D, v12.2S, v14.S[0]
    add x7, x7, x6, lsr                         #29
    and x9, x6, #0x1fffffff
    smlal2 v17.2D, v20.4S, v14.S[1]
    orr v21.16B, v21.16B, v21.16B
    str q28, [sp, #1632]
    sub v3.4S, v11.4S, v3.4S
    smlal2 v17.2D, v11.4S, v14.S[2]
    bfi x9, x7, #32, #29
    smlal v17.2D, v20.2S, v14.S[3]
    sub v8.4S, v16.4S, v8.4S
    smlal v17.2D, v11.2S, v15.S[0]
    smlal2 v17.2D, v19.4S, v15.S[1]
    smlal2 v17.2D, v10.4S, v15.S[2]
    smlal v17.2D, v19.2S, v15.S[3]
    smlal v17.2D, v10.2S, v16.S[0]
    str q17, [sp, #1568]
    smull v17.2D, v12.2S, v14.S[2]
    smlal2 v17.2D, v20.4S, v14.S[3]
    smlal2 v17.2D, v11.4S, v15.S[0]
    add v14.2D, v21.2D, v22.2D
    smlal v17.2D, v20.2S, v15.S[1]
    smlal v17.2D, v11.2S, v15.S[2]
    umov x6, v14.d[0]
    umov x22, v14.d[1]
    smlal2 v17.2D, v19.4S, v15.S[3]
    smlal2 v17.2D, v10.4S, v16.S[0]
    ext v10.16B, v1.16B, v2.16B, #4
    smull v19.2D, v12.2S, v15.S[2]
    str q17, [sp, #1584]
    smull v17.2D, v12.2S, v15.S[0]
    ext v12.16B, v3.16B, v4.16B, #4
    smlal2 v19.2D, v20.4S, v15.S[3]
    smlal2 v19.2D, v11.4S, v16.S[0]
    smlal2 v17.2D, v20.4S, v15.S[1]
    smlal2 v17.2D, v11.4S, v15.S[2]
    str q19, [sp, #1616]
    smlal v17.2D, v20.2S, v15.S[3]
    ldr q19, [sp, #1344]
    smlal v17.2D, v11.2S, v16.S[0]
    ext v11.16B, v2.16B, v3.16B, #4
    str q17, [sp, #1600]
    ldr q29, [sp, #1312]
    ldr q16, [sp, #1328]
    lsr x11, x7, #29
    smull2 v22.2D, v1.4S, v5.S[0]
    ldr q21, [sp, #240]
    str x9, [sp, #1656]
    ldr q15, [sp, #160]
    add x6, x6, x11
    ldr q30, [sp, #1456]
    ldr q20, [sp, #1280]
    add x11, x22, x6, lsr                       #29
    smlal v18.2D, v9.2S, v5.S[1]
    ldr q25, [sp, #1216]
    ldr q24, [sp, #1296]
    orr v28.16B, v26.16B, v26.16B
    lsr x22, x11, #29
    ldr q23, [sp, #176]
    orr v27.16B, v29.16B, v29.16B
    smlal v22.2D, v10.2S, v5.S[1]
    smlal v22.2D, v1.2S, v5.S[2]
    add v15.2D, v28.2D, v15.2D
    ldr q31, [sp, #192]
    ldr q26, [sp, #208]
    sub v14.2D, v16.2D, v18.2D
    ldr q18, [sp, #1232]
    orr v16.16B, v20.16B, v20.16B
    umov x13, v15.d[0]
    ldr q17, [sp, #1440]
    orr v20.16B, v24.16B, v24.16B
    umov x7, v15.d[1]
    add v29.2D, v16.2D, v23.2D
    ldr q23, [sp, #224]
    add x23, x13, x22
    and x22, x6, #0x1fffffff
    add v20.2D, v20.2D, v31.2D
    add v31.2D, v27.2D, v26.2D
    and x16, x23, #0x1fffffff
    add x7, x7, x23, lsr                   #29
    umov x6, v29.d[0]
    smlal v22.2D, v9.2S, v5.S[3]
    umov x21, v31.d[0]
    bfi x22, x11, #32, #29
    bfi x16, x7, #32, #29
    lsr x19, x7, #29
    str x22, [sp, #1664]
    umov x14, v29.d[1]
    umov x22, v31.d[1]
    umov x23, v20.d[1]
    add x13, x6, x19
    str x16, [sp, #1672]
    sub v26.2D, v19.2D, v22.2D
    and x17, x13, #0x1fffffff
    umov x12, v20.d[0]
    add x7, x14, x13, lsr                       #29
    smull v20.2D, v2.2S, v5.S[0]
    add v29.2D, v26.2D, v18.2D
    ldr q18, [sp, #1424]
    ldr q19, [sp, #256]
    add v16.2D, v14.2D, v25.2D
    bfi x17, x7, #32, #29
    smull2 v31.2D, v2.4S, v5.S[0]
    ldr q26, [sp, #1248]
    lsr x7, x7, #29
    add v16.2D, v16.2D, v17.2D
    str x17, [sp, #1680]
    smull2 v15.2D, v3.4S, v5.S[0]
    add x10, x12, x7
    add x11, x23, x10, lsr                           #29
    and x6, x10, #0x1fffffff
    add v14.2D, v29.2D, v30.2D
    smlal2 v20.2D, v10.4S, v5.S[1]
    orr v16.16B, v16.16B, v16.16B
    ldr q17, [sp, #1488]
    ldr q29, [sp, #1360]
    smlal2 v20.2D, v1.4S, v5.S[2]
    bfi x6, x11, #32, #29
    orr v22.16B, v14.16B, v14.16B
    smlal v20.2D, v10.2S, v5.S[3]
    lsr x7, x11, #29
    add x10, x21, x7
    add v16.2D, v16.2D, v23.2D
    str x6, [sp, #1688]
    smlal v20.2D, v1.2S, v6.S[0]
    add v22.2D, v22.2D, v21.2D
    ldr q21, [sp, #288]
    smlal v20.2D, v9.2S, v6.S[1]
    add x21, x22, x10, lsr                           #29
    smlal v31.2D, v11.2S, v5.S[1]
    umov x6, v16.d[0]
    and x11, x10, #0x1fffffff
    ldr q25, [sp, #1472]
    bfi x11, x21, #32, #29
    smlal v31.2D, v2.2S, v5.S[2]
    umov x7, v16.d[1]
    lsr x22, x21, #29
    str x11, [sp, #1696]
    ldr q16, [sp, #1264]
    add x10, x6, x22
    smlal2 v31.2D, v10.4S, v5.S[3]
    and x6, x10, #0x1fffffff
    add x10, x7, x10, lsr                           #29
    sub v27.2D, v29.2D, v20.2D
    smlal2 v31.2D, v1.4S, v6.S[0]
    smlal v31.2D, v10.2S, v6.S[1]
    umov x21, v22.d[0]
    ldr q29, [sp, #272]
    ldr q14, [sp, #1408]
    bfi x6, x10, #32, #29
    lsr x7, x10, #29
    umov x15, v22.d[1]
    add v26.2D, v27.2D, v26.2D
    str x6, [sp, #1704]
    ldr q24, [sp, #304]
    add x22, x21, x7
    add x7, x15, x22, lsr                       #29
    and x6, x22, #0x1fffffff
    ldr q30, [sp, #1280]
    add v26.2D, v26.2D, v25.2D
    ldr q20, [sp, #1376]
    orr v26.16B, v26.16B, v26.16B
    lsr x22, x7, #29
    bfi x6, x7, #32, #29
    ldr q22, [sp, #1312]
    str x6, [sp, #1712]
    ldr q27, [sp, #1392]
    add v19.2D, v26.2D, v19.2D
    ldr q25, [sp, #1504]
    umov x6, v19.d[0]
    umov x7, v19.d[1]
    smull v19.2D, v3.2S, v5.S[0]
    add x6, x6, x22
    add x17, x7, x6, lsr                       #29
    and x6, x6, #0x1fffffff
    lsr x7, x17, #29
    smlal2 v19.2D, v11.4S, v5.S[1]
    bfi x6, x17, #32, #29
    smlal2 v19.2D, v2.4S, v5.S[2]
    str x6, [sp, #1720]
    smlal v31.2D, v1.2S, v6.S[2]
    smlal v31.2D, v9.2S, v6.S[3]
    smlal v19.2D, v11.2S, v5.S[3]
    smlal v19.2D, v2.2S, v6.S[0]
    smlal2 v19.2D, v10.4S, v6.S[1]
    smlal2 v19.2D, v1.4S, v6.S[2]
    sub v31.2D, v20.2D, v31.2D
    ldr q20, [sp, #320]
    smlal v19.2D, v10.2S, v6.S[3]
    add v16.2D, v31.2D, v16.2D
    ldr d31, [sp, #1648]
    smlal v19.2D, v1.2S, v7.S[0]
    smlal v19.2D, v9.2S, v7.S[1]
    add v16.2D, v16.2D, v17.2D
    ldr q17, [sp, #1520]
    smlal v15.2D, v12.2S, v5.S[1]
    smlal v15.2D, v3.2S, v5.S[2]
    smlal2 v15.2D, v11.4S, v5.S[3]
    orr v16.16B, v16.16B, v16.16B
    sub v26.2D, v27.2D, v19.2D
    ldr q19, [sp, #1328]
    smlal2 v15.2D, v2.4S, v6.S[0]
    add v28.2D, v16.2D, v29.2D
    smlal v15.2D, v11.2S, v6.S[1]
    ldr q16, [sp, #1536]
    add v27.2D, v26.2D, v30.2D
    ldr q26, [sp, #1296]
    ldr q30, [sp, #1552]
    smlal v15.2D, v2.2S, v6.S[2]
    smlal2 v15.2D, v10.4S, v6.S[3]
    add v27.2D, v27.2D, v25.2D
    ldr q25, [sp, #336]
    smlal2 v15.2D, v1.4S, v7.S[0]
    umov x6, v28.d[0]
    orr v27.16B, v27.16B, v27.16B
    smlal v15.2D, v10.2S, v7.S[1]
    add x21, x6, x7
    umov x11, v28.d[1]
    smull v23.2D, v4.2S, v5.S[0]
    add v29.2D, v27.2D, v21.2D
    and x6, x21, #0x1fffffff
    smlal v15.2D, v1.2S, v7.S[2]
    ldr d21, [sp, #1656]
    add x14, x11, x21, lsr                             #29
    smlal v15.2D, v9.2S, v7.S[3]
    umov x22, v29.d[0]
    smull v27.2D, v0.2S, v5.S[1]
    umov x7, v29.d[1]
    ldr q29, [sp, #1440]
    lsr x17, x14, #29
    smlal2 v23.2D, v12.4S, v5.S[1]
    add x11, x22, x17
    smlal2 v23.2D, v3.4S, v5.S[2]
    add x7, x7, x11, lsr                             #29
    sub v14.2D, v14.2D, v15.2D
    bfi x6, x14, #32, #29
    smlal v23.2D, v12.2S, v5.S[3]
    str x6, [sp, #1728]
    and x6, x11, #0x1fffffff
    smlal v23.2D, v3.2S, v6.S[0]
    lsr x22, x7, #29
    bfi x6, x7, #32, #29
    add v14.2D, v14.2D, v26.2D
    smlal2 v23.2D, v11.4S, v6.S[1]
    str x6, [sp, #1736]
    smlal2 v23.2D, v2.4S, v6.S[2]
    add v14.2D, v14.2D, v17.2D
    smlal v23.2D, v11.2S, v6.S[3]
    smlal v23.2D, v2.2S, v7.S[0]
    orr v14.16B, v14.16B, v14.16B
    smlal2 v23.2D, v10.4S, v7.S[1]
    smlal2 v23.2D, v1.4S, v7.S[2]
    add v14.2D, v14.2D, v24.2D
    smlal v23.2D, v10.2S, v7.S[3]
    smlal v23.2D, v1.2S, v8.S[0]
    smlal v23.2D, v9.2S, v8.S[1]
    umov x6, v14.d[0]
    umov x7, v14.d[1]
    smlal v27.2D, v4.2S, v5.S[2]
    add x14, x6, x22
    smlal2 v27.2D, v12.4S, v5.S[3]
    and x6, x14, #0x1fffffff
    add x22, x7, x14, lsr                     #29
    smlal2 v27.2D, v3.4S, v6.S[0]
    sub v14.2D, v18.2D, v23.2D
    smlal v27.2D, v12.2S, v6.S[1]
    lsr x7, x22, #29
    smlal v27.2D, v3.2S, v6.S[2]
    bfi x6, x22, #32, #29
    add v9.2D, v14.2D, v22.2D
    str x6, [sp, #1744]
    ldr q14, [sp, #368]
    smlal2 v27.2D, v11.4S, v6.S[3]
    smlal2 v27.2D, v2.4S, v7.S[0]
    ldr d15, [sp, #1688]
    ldr q17, [sp, #1504]
    smlal v27.2D, v11.2S, v7.S[1]
    add v9.2D, v9.2D, v16.2D
    ldr q23, [sp, #400]
    smlal v27.2D, v2.2S, v7.S[2]
    smlal2 v27.2D, v10.4S, v7.S[3]
    orr v9.16B, v9.16B, v9.16B
    smlal2 v27.2D, v1.4S, v8.S[0]
    smlal v27.2D, v10.2S, v8.S[1]
    add v9.2D, v9.2D, v20.2D
    smull v5.2D, v0.2S, v5.S[3]
    umlal v9.2D, v31.2S, v13.2S
    smull v16.2D, v0.2S, v6.S[3]
    sub v1.2D, v29.2D, v27.2D
    ldr q29, [sp, #1472]
    smlal v5.2D, v4.2S, v6.S[0]
    ldr q27, [sp, #1376]
    smlal2 v5.2D, v12.4S, v6.S[1]
    add v1.2D, v1.2D, v19.2D
    umov x6, v9.d[0]
    ldr q19, [sp, #1360]
    umov x17, v9.d[1]
    ldr q9, [sp, #1344]
    smlal2 v5.2D, v3.4S, v6.S[2]
    add v1.2D, v1.2D, v30.2D
    ldr d30, [sp, #1672]
    smlal v5.2D, v12.2S, v6.S[3]
    add x6, x6, #0x2000
    add x6, x6, x7
    smlal v5.2D, v3.2S, v7.S[0]
    add x11, x17, x6, lsr                           #29
    smlal2 v5.2D, v11.4S, v7.S[1]
    orr v1.16B, v1.16B, v1.16B
    smlal2 v5.2D, v2.4S, v7.S[2]
    and x6, x6, #0x1fffffff
    add v1.2D, v1.2D, v25.2D
    lsr x7, x11, #29
    ldr q25, [sp, #1488]
    smlal v5.2D, v11.2S, v7.S[3]
    smlal v5.2D, v2.2S, v8.S[0]
    bfi x6, x11, #29, #29
    umlal v1.2D, v21.2S, v13.2S
    ldr q21, [sp, #384]
    mov x6, x6
    smlal2 v5.2D, v10.4S, v8.S[1]
    ldr q10, [sp, #1568]
    umov x8, v1.d[0]
    add x7, x8, x7
    umov x8, v1.d[1]
    ldr q1, [sp, #1456]
    add x8, x8, x7, lsr                   #29
    and x7, x7, #0x1fffffff
    bfi x7, x8, #29, #29
    sub v1.2D, v1.2D, v5.2D
    lsr x8, x8, #29
    orr x6, x6, x7, lsl                   #58
    lsr x7, x7, #6
    add v1.2D, v1.2D, v9.2D
    ldr q9, [sp, #1584]
    add v1.2D, v1.2D, v10.2D
    ldr q10, [sp, #1600]
    ldr q5, [sp, #352]
    orr v1.16B, v1.16B, v1.16B
    add v1.2D, v1.2D, v5.2D
    ldr d5, [sp, #1664]
    umlal v1.2D, v5.2S, v13.2S
    smull v5.2D, v0.2S, v6.S[1]
    umov x9, v1.d[0]
    smlal v5.2D, v4.2S, v6.S[2]
    umov x21, v1.d[1]
    smlal2 v5.2D, v12.4S, v6.S[3]
    add x8, x9, x8
    smlal2 v5.2D, v3.4S, v7.S[0]
    and x11, x8, #0x1fffffff
    add x21, x21, x8, lsr                       #29
    smlal v5.2D, v12.2S, v7.S[1]
    smlal v5.2D, v3.2S, v7.S[2]
    lsr x9, x21, #29
    bfi x11, x21, #29, #29
    ldr d6, [sp, #1680]
    smlal2 v5.2D, v11.4S, v7.S[3]
    lsr x8, x11, #12
    smlal2 v5.2D, v2.4S, v8.S[0]
    orr x7, x7, x11, lsl                           #52
    ldr q1, [sp, #1520]
    ldr q22, [sp, #1392]
    smlal v5.2D, v11.2S, v8.S[1]
    smlal v16.2D, v4.2S, v7.S[0]
    smlal2 v16.2D, v12.4S, v7.S[1]
    smlal2 v16.2D, v3.4S, v7.S[2]
    smlal v16.2D, v12.2S, v7.S[3]
    sub v5.2D, v29.2D, v5.2D
    smull v26.2D, v0.2S, v7.S[1]
    add v5.2D, v5.2D, v19.2D
    smlal v16.2D, v3.2S, v8.S[0]
    smlal2 v16.2D, v11.4S, v8.S[1]
    smlal v26.2D, v4.2S, v7.S[2]
    add v5.2D, v5.2D, v9.2D
    smlal2 v26.2D, v12.4S, v7.S[3]
    orr v5.16B, v5.16B, v5.16B
    smlal2 v26.2D, v3.4S, v8.S[0]
    sub v9.2D, v25.2D, v16.2D
    smlal v26.2D, v12.2S, v8.S[1]
    ldr q16, [sp, #448]
    smull v2.2D, v0.2S, v7.S[3]
    ldr q7, [sp, #1536]
    add v14.2D, v5.2D, v14.2D
    add v5.2D, v9.2D, v27.2D
    smull v19.2D, v0.2S, v8.S[1]
    umlal v14.2D, v30.2S, v13.2S
    add v5.2D, v5.2D, v10.2D
    sub v26.2D, v17.2D, v26.2D
    ldr q17, [sp, #1616]
    add v26.2D, v26.2D, v22.2D
    orr v20.16B, v5.16B, v5.16B
    umov x11, v14.d[0]
    add v26.2D, v26.2D, v17.2D
    add v24.2D, v20.2D, v21.2D
    ldr d21, [sp, #1712]
    add x9, x11, x9
    umov x10, v14.d[1]
    and x11, x9, #0x1fffffff
    ldr q29, [sp, #1632]
    ldr q14, [sp, #1424]
    add x21, x10, x9, lsr                               #29
    smlal v2.2D, v4.2S, v8.S[0]
    ldr q10, [sp, #1552]
    sub v0.2D, v7.2D, v19.2D
    ldr q7, [sp, #416]
    smlal2 v2.2D, v12.4S, v8.S[1]
    bfi x11, x21, #29, #29
    lsr x10, x21, #29
    umlal v24.2D, v6.2S, v13.2S
    orr v26.16B, v26.16B, v26.16B
    lsr x9, x11, #18
    orr x8, x8, x11, lsl                               #46
    ldr q3, [sp, #1408]
    ldr d25, [sp, #1704]
    add v0.2D, v0.2D, v14.2D
    add v6.2D, v26.2D, v23.2D
    ldr q30, [sp, #432]
    orr v4.16B, v10.16B, v10.16B
    sub v1.2D, v1.2D, v2.2D
    ldr d27, [sp, #1696]
    orr v0.16B, v0.16B, v0.16B
    umov x11, v24.d[0]
    add v1.2D, v1.2D, v3.2D
    add v4.2D, v4.2D, v16.2D
    add v0.2D, v0.2D, v30.2D
    add x10, x11, x10
    umlal v6.2D, v15.2S, v13.2S
    umlal v4.2D, v21.2S, v13.2S
    add v1.2D, v1.2D, v29.2D
    and x14, x10, #0x1fffffff
    umlal v0.2D, v25.2S, v13.2S
    umov x13, v24.d[1]
    orr v1.16B, v1.16B, v1.16B
    add x16, x13, x10, lsr                           #29
    umov x12, v6.d[0]
    umov x15, v4.d[1]
    add v1.2D, v1.2D, v7.2D
    umov x19, v0.d[0]
    bfi x14, x16, #29, #29
    lsr x11, x16, #29
    orr x9, x9, x14, lsl                           #40
    lsr x10, x14, #24
    umov x14, v0.d[1]
    umlal v1.2D, v27.2S, v13.2S
    add x17, x12, x11
    umov x22, v6.d[1]
    add x12, x22, x17, lsr                           #29
    umov x21, v1.d[0]
    and x11, x17, #0x1fffffff
    umov x13, v1.d[1]
    ldr q1, [sp, #464]
    extr x20, x8, x7, #14
    ldr q0, [sp, #1568]
    movz x4, #62912, lsl #48
    ldr q15, [sp, #1600]
    bfi x11, x12, #29, #29
    lsr x12, x12, #29
    ldr d25, [sp, #1736]
    ldr q26, [sp, #528]
    add x12, x21, x12
    eor x21, x6, #0x2000
    sbfx x21, x21, #0, #14
    ldr q10, [sp, #1616]
    add x13, x13, x12, lsr                             #29
    and x16, x12, #0x1fffffff
    mul x5, x21, x5
    umov x21, v4.d[0]
    ldr d4, [sp, #1744]
    orr v0.16B, v0.16B, v0.16B
    orr v15.16B, v15.16B, v15.16B
    bfi x16, x13, #29, #29
    orr x10, x10, x11, lsl                                     #34
    lsr x13, x13, #29
    add v0.2D, v0.2D, v1.2D
    ldr d1, [sp, #1720]
    add x13, x19, x13
    extr x19, x10, x9, #14
    add x14, x14, x13, lsr                         #29
    and x13, x13, #0x1fffffff
    ldr q21, [sp, #1632]
    lsr x11, x11, #30
    extr x6, x7, x6, #14
    orr x11, x11, x16, lsl                         #28
    ldr q16, [sp, #512]
    lsr x12, x16, #36
    bfi x13, x14, #29, #29
    lsr x14, x14, #29
    umlal v0.2D, v1.2S, v13.2S
    ldr q1, [sp, #496]
    orr x12, x12, x13, lsl                         #22
    add x14, x21, x14
    lsr x13, x13, #42
    orr v2.16B, v21.16B, v21.16B
    add x15, x15, x14, lsr                         #29
    and x14, x14, #0x1fffffff
    extr x24, x9, x8, #14
    bfi x14, x15, #29, #29
    add v21.2D, v2.2D, v26.2D
    orr x13, x13, x14, lsl                     #16
    lsr x14, x14, #48
    add v24.2D, v15.2D, v1.2D
    umov x16, v0.d[0]
    extr x22, x13, x12, #14
    ldr q1, [sp, #480]
    lsr x15, x15, #29
    extr x12, x12, x11, #14
    add x15, x16, x15
    umov x16, v0.d[1]
    orr v0.16B, v10.16B, v10.16B
    umlal v24.2D, v25.2S, v13.2S
    add x16, x16, x15, lsr                     #29
    and x15, x15, #0x1fffffff
    add v18.2D, v0.2D, v16.2D
    ldr q0, [sp, #1584]
    bfi x15, x16, #29, #29
    umlal v18.2D, v4.2S, v13.2S
    orr x14, x14, x15, lsl                     #10
    umov x9, v24.d[1]
    extr x13, x14, x13, #14
    lsr x15, x15, #54
    orr v0.16B, v0.16B, v0.16B
    add v0.2D, v0.2D, v1.2D
    ldr d1, [sp, #1728]
    umlal v0.2D, v1.2S, v13.2S
    lsr x16, x16, #29
    umov x17, v0.d[0]
    add x16, x17, x16
    umov x17, v0.d[1]
    and x23, x16, #0x1fffffff
    add x17, x17, x16, lsr                                 #29
    umov x16, v24.d[0]
    lsr x21, x17, #29
    bfi x23, x17, #29, #29
    add x17, x16, x21
    extr x21, x11, x10, #14
    umov x10, v18.d[0]
    orr x23, x15, x23, lsl                                 #4
    and x16, x17, #0x1fffffff
    add x17, x9, x17, lsr                               #29
    umov x15, v18.d[1]
    lsr x11, x17, #29
    bfi x16, x17, #29, #29
    lsr x9, x16, #2
    add x17, x10, x11
    add x11, x15, x17, lsr                           #29
    umov x10, v21.d[0]
    orr x8, x23, x16, lsl                           #62
    and x15, x17, #0x1fffffff
    extr x14, x8, x14, #14
    bfi x15, x11, #29, #29
    lsr x16, x11, #29
    orr x23, x9, x15, lsl                       #56
    add x9, x10, x16
    lsr x10, x15, #8
    orr x10, x10, x9, lsl                       #50
    extr x16, x10, x23, #14
    lsr x17, x9, #14
    extr x9, x17, x10, #14
    extr x15, x23, x8, #14
    add x5, x9, x5, lsl                   #36
    and x4, x4, x5, asr                   #63
    lsr x3, x5, #63
    subs x6, x6, x3
    str x6, [x0, #96]
    sbcs x6, x20, xzr
    str x6, [x0, #104]
    sbcs x6, x24, xzr
    str x6, [x0, #112]
    sbcs x6, x19, xzr
    str x6, [x0, #120]
    sbcs x6, x21, xzr
    str x6, [x0, #128]
    sbcs x6, x12, xzr
    str x6, [x0, #136]
    sbcs x6, x22, xzr
    str x6, [x0, #144]
    sbcs x6, x13, xzr
    str x6, [x0, #152]
    sbcs x6, x14, xzr
    str x6, [x0, #160]
    sbcs x6, x15, xzr
    str x6, [x0, #168]
    sbcs x6, x16, xzr
    str x6, [x0, #176]
    sbc x5, x5, x4
    str x5, [x0, #184]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #1760
    ret
#if defined(__ELF__)
.size CDECL(fp2_mul), .-CDECL(fp2_mul)
#endif

// gf/41t2p758m1/fp2/montsqr/ucano_ucano/single/opt/__4.opt.b2975407e9807251.s
// SHA-256 b2975407e98072516425da388dc7fd3da58d2076e5bc7bea55528762b34f1629
// Stack frame: 880 bytes.
.p2align 4
.global CDECL(fp2_sqr)
#if defined(__ELF__)
.type CDECL(fp2_sqr), %function
#endif
CDECL(fp2_sqr):
    sub sp, sp, #880
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp d8, d9, [sp, #48]
    stp d10, d11, [sp, #64]
    stp d12, d13, [sp, #80]
    stp d14, d15, [sp, #96]

// Unpack both coefficients once for the three square convolutions.
    ldr q19, [x1, #0]
    movi v0.16B, #255
    ldr q3, [x1, #16]
    ushr v0.4S, v0.4S, #3
    ext v2.16B, v19.16B, v19.16B, #7
    ext v1.16B, v19.16B, v3.16B, #14
    ushr v2.2D, v2.2D, #2
    ext v4.16B, v1.16B, v1.16B, #7
    ushr v1.2D, v1.2D, #4
    zip1 v2.2D, v19.2D, v2.2D
    ushr v4.2D, v4.2D, #6
    zip1 v1.2D, v1.2D, v4.2D
    ushr v19.2D, v2.2D, #29
    trn1 v2.4S, v2.4S, v19.4S
    ushr v4.2D, v1.2D, #29
    trn1 v1.4S, v1.4S, v4.4S
    ldr q4, [x1, #32]
    and v2.16B, v2.16B, v0.16B
    ldr q5, [x1, #48]
    and v1.16B, v1.16B, v0.16B
    ext v3.16B, v3.16B, v4.16B, #13
    ext v4.16B, v4.16B, v5.16B, #11
    ext v19.16B, v3.16B, v3.16B, #7
    ext v6.16B, v4.16B, v4.16B, #7
    ushr v4.2D, v4.2D, #4
    ushr v19.2D, v19.2D, #2
    ushr v6.2D, v6.2D, #6
    zip1 v3.2D, v3.2D, v19.2D
    zip1 v4.2D, v4.2D, v6.2D
    ldr q7, [x1, #80]
    ldr q17, [x1, #64]
    ushr v6.2D, v4.2D, #29
    ushr v19.2D, v3.2D, #29
    trn1 v4.4S, v4.4S, v6.4S
    trn1 v3.4S, v3.4S, v19.4S
    ext v6.16B, v17.16B, v7.16B, #8
    ext v5.16B, v5.16B, v17.16B, #10
    and v3.16B, v3.16B, v0.16B
    ext v19.16B, v5.16B, v5.16B, #7
    ext v8.16B, v6.16B, v6.16B, #7
    ushr v6.2D, v6.2D, #4
    ushr v19.2D, v19.2D, #2
    and v4.16B, v4.16B, v0.16B
    zip1 v5.2D, v5.2D, v19.2D
    ushr v19.2D, v5.2D, #29
    movi v13.16B, #0
    str q2, [sp, #544]
    ushr v8.2D, v8.2D, #6
    trn1 v5.4S, v5.4S, v19.4S
    ext v7.16B, v7.16B, v13.16B, #7
    zip1 v6.2D, v6.2D, v8.2D
    and v5.16B, v5.16B, v0.16B
    str q1, [sp, #560]
    ext v8.16B, v7.16B, v7.16B, #7
    ushr v8.2D, v8.2D, #2
    zip1 v7.2D, v7.2D, v8.2D
    ushr v8.2D, v6.2D, #29
    ushr v19.2D, v7.2D, #29
    trn1 v6.4S, v6.4S, v8.4S
    str q3, [sp, #576]
    ldr q3, [x1, #112]
    trn1 v7.4S, v7.4S, v19.4S
    ldr q1, [x1, #96]
    movi v19.16B, #255
    str q5, [sp, #608]
    str q4, [sp, #592]
    and v6.16B, v6.16B, v0.16B
    and v13.16B, v7.16B, v0.16B
    ushr v0.4S, v19.4S, #3
    str q6, [sp, #624]
    str q13, [sp, #640]
    ext v2.16B, v1.16B, v1.16B, #7
    ushr v2.2D, v2.2D, #2
    zip1 v2.2D, v1.2D, v2.2D
    ext v1.16B, v1.16B, v3.16B, #14
    ushr v19.2D, v2.2D, #29
    ldr q4, [x1, #128]
    trn1 v2.4S, v2.4S, v19.4S
    ext v19.16B, v1.16B, v1.16B, #7
    ushr v1.2D, v1.2D, #4
    ushr v19.2D, v19.2D, #6
    ext v3.16B, v3.16B, v4.16B, #13
    and v2.16B, v2.16B, v0.16B
    zip1 v1.2D, v1.2D, v19.2D
    ext v5.16B, v3.16B, v3.16B, #7
    ushr v5.2D, v5.2D, #2
    ushr v19.2D, v1.2D, #29
    zip1 v3.2D, v3.2D, v5.2D
    ldr q6, [x1, #160]
    trn1 v1.4S, v1.4S, v19.4S
    ushr v5.2D, v3.2D, #29
    ldr q13, [x1, #144]
    and v1.16B, v1.16B, v0.16B
    trn1 v3.4S, v3.4S, v5.4S
    ext v4.16B, v4.16B, v13.16B, #11
    ext v5.16B, v13.16B, v6.16B, #10
    and v3.16B, v3.16B, v0.16B
    ext v19.16B, v4.16B, v4.16B, #7
    ushr v4.2D, v4.2D, #4
    ext v7.16B, v5.16B, v5.16B, #7
    ushr v19.2D, v19.2D, #6
    ushr v7.2D, v7.2D, #2
    zip1 v4.2D, v4.2D, v19.2D
    movi v8.16B, #0
    zip1 v5.2D, v5.2D, v7.2D
    ldr q13, [x1, #176]
    ushr v19.2D, v4.2D, #29
    ushr v7.2D, v5.2D, #29
    trn1 v4.4S, v4.4S, v19.4S
    ext v6.16B, v6.16B, v13.16B, #8
    trn1 v5.4S, v5.4S, v7.4S
    ext v7.16B, v13.16B, v8.16B, #7
    ext v8.16B, v6.16B, v6.16B, #7
    ushr v6.2D, v6.2D, #4
    and v4.16B, v4.16B, v0.16B
    ushr v8.2D, v8.2D, #6
    and v5.16B, v5.16B, v0.16B
    zip1 v6.2D, v6.2D, v8.2D
    ushr v8.2D, v6.2D, #29
    str q3, [sp, #688]
    ext v19.16B, v7.16B, v7.16B, #7
    trn1 v6.4S, v6.4S, v8.4S
    str q2, [sp, #656]
    str q1, [sp, #672]
    ushr v8.2D, v19.2D, #2
    str q4, [sp, #704]
    str q5, [sp, #720]
    and v6.16B, v6.16B, v0.16B
    zip1 v7.2D, v7.2D, v8.2D
    ushr v8.2D, v7.2D, #29
    str q6, [sp, #736]
    trn1 v7.4S, v7.4S, v8.4S
    and v0.16B, v7.16B, v0.16B
    str q0, [sp, #752]

// Save the real input square as uncarried coefficient pairs.
    ldr q2, [sp, #576]
    movi v14.16B, #0
    mov x5, #0x100000000
    ldr q0, [sp, #544]
    ldr q5, [sp, #624]
    dup v21.2D, x5
    ldr q3, [sp, #592]
    ldr q1, [sp, #560]
    ldr q6, [sp, #640]
    shl v7.4S, v0.4S, #1
    ldr q4, [sp, #608]
    ext v17.16B, v2.16B, v3.16B, #4
    shl v10.4S, v3.4S, #1
    umull v19.2D, v1.2S, v7.S[0]
    ushl v22.4S, v0.4S, v21.4S
    umull2 v13.2D, v0.4S, v7.S[0]
    ext v15.16B, v0.16B, v1.16B, #4
    ext v16.16B, v1.16B, v2.16B, #4
    umull v23.2D, v22.2S, v0.S[0]
    ushl v24.4S, v15.4S, v21.4S
    umlal2 v19.2D, v15.4S, v7.S[1]
    ext v18.16B, v3.16B, v4.16B, #4
    umlal2 v19.2D, v22.4S, v0.S[2]
    shl v9.4S, v2.4S, #1
    umlal v13.2D, v24.2S, v0.S[1]
    str q23, [sp, #112]
    ext v20.16B, v5.16B, v6.16B, #4
    shl v11.4S, v4.4S, #1
    ext v14.16B, v6.16B, v14.16B, #4
    umull v12.2D, v3.2S, v7.S[0]
    str q19, [sp, #144]
    ext v19.16B, v4.16B, v5.16B, #4
    str q13, [sp, #128]
    umull2 v15.2D, v1.4S, v7.S[0]
    shl v13.4S, v6.4S, #1
    umull2 v30.2D, v2.4S, v7.S[0]
    ushl v22.4S, v16.4S, v21.4S
    ushl v25.4S, v1.4S, v21.4S
    umull v23.2D, v2.2S, v7.S[0]
    shl v8.4S, v1.4S, #1
    umlal v15.2D, v16.2S, v7.S[1]
    umlal v15.2D, v1.2S, v7.S[2]
    umlal2 v15.2D, v24.4S, v0.S[3]
    umlal2 v23.2D, v16.4S, v7.S[1]
    umlal2 v23.2D, v1.4S, v7.S[2]
    umlal v23.2D, v16.2S, v7.S[3]
    umlal v23.2D, v25.2S, v1.S[0]
    str q15, [sp, #160]
    umlal v30.2D, v17.2S, v7.S[1]
    umlal v30.2D, v2.2S, v7.S[2]
    umlal2 v30.2D, v16.4S, v7.S[3]
    str q23, [sp, #176]
    umlal2 v30.2D, v1.4S, v8.S[0]
    umlal v30.2D, v22.2S, v1.S[1]
    umlal2 v12.2D, v17.4S, v7.S[1]
    umlal2 v12.2D, v2.4S, v7.S[2]
    umlal v12.2D, v17.2S, v7.S[3]
    str q30, [sp, #192]
    umull2 v0.2D, v3.4S, v7.S[0]
    umull v30.2D, v4.2S, v7.S[0]
    umlal v12.2D, v2.2S, v8.S[0]
    umlal v0.2D, v18.2S, v7.S[1]
    umlal2 v12.2D, v16.4S, v8.S[1]
    umlal2 v12.2D, v25.4S, v1.S[2]
    umlal v0.2D, v3.2S, v7.S[2]
    umlal2 v0.2D, v17.4S, v7.S[3]
    umlal2 v0.2D, v2.4S, v8.S[0]
    str q12, [sp, #208]
    umlal v0.2D, v17.2S, v8.S[1]
    shl v12.4S, v5.4S, #1
    umlal v0.2D, v2.2S, v8.S[2]
    umlal2 v0.2D, v22.4S, v1.S[3]
    ushl v1.4S, v2.4S, v21.4S
    umlal2 v30.2D, v18.4S, v7.S[1]
    umlal2 v30.2D, v3.4S, v7.S[2]
    umlal v30.2D, v18.2S, v7.S[3]
    str q0, [sp, #224]
    umlal v30.2D, v3.2S, v8.S[0]
    umlal2 v30.2D, v17.4S, v8.S[1]
    umlal2 v30.2D, v2.4S, v8.S[2]
    umull2 v0.2D, v4.4S, v7.S[0]
    umlal v30.2D, v17.2S, v8.S[3]
    umlal v30.2D, v1.2S, v2.S[0]
    umlal v0.2D, v19.2S, v7.S[1]
    umlal v0.2D, v4.2S, v7.S[2]
    umlal2 v0.2D, v18.4S, v7.S[3]
    ushl v15.4S, v17.4S, v21.4S
    str q30, [sp, #240]
    umlal2 v0.2D, v3.4S, v8.S[0]
    umlal v0.2D, v18.2S, v8.S[1]
    umlal v0.2D, v3.2S, v8.S[2]
    umlal2 v0.2D, v17.4S, v8.S[3]
    umull v16.2D, v5.2S, v7.S[0]
    umlal2 v0.2D, v2.4S, v9.S[0]
    umlal v0.2D, v15.2S, v2.S[1]
    umlal2 v16.2D, v19.4S, v7.S[1]
    umlal2 v16.2D, v4.4S, v7.S[2]
    umlal v16.2D, v19.2S, v7.S[3]
    umlal v16.2D, v4.2S, v8.S[0]
    str q0, [sp, #256]
    umlal2 v16.2D, v18.4S, v8.S[1]
    umlal2 v16.2D, v3.4S, v8.S[2]
    umlal v16.2D, v18.2S, v8.S[3]
    umull2 v0.2D, v5.4S, v7.S[0]
    umlal v16.2D, v3.2S, v9.S[0]
    umlal2 v16.2D, v17.4S, v9.S[1]
    umlal2 v16.2D, v1.4S, v2.S[2]
    umlal v0.2D, v20.2S, v7.S[1]
    umlal v0.2D, v5.2S, v7.S[2]
    umlal2 v0.2D, v19.4S, v7.S[3]
    str q16, [sp, #272]
    umlal2 v0.2D, v4.4S, v8.S[0]
    umlal v0.2D, v19.2S, v8.S[1]
    umlal v0.2D, v4.2S, v8.S[2]
    umlal2 v0.2D, v18.4S, v8.S[3]
    umlal2 v0.2D, v3.4S, v9.S[0]
    ushl v1.4S, v3.4S, v21.4S
    umlal v0.2D, v18.2S, v9.S[1]
    umull v30.2D, v6.2S, v7.S[0]
    umlal v0.2D, v3.2S, v9.S[2]
    umlal2 v0.2D, v15.4S, v2.S[3]
    ushl v2.4S, v18.4S, v21.4S
    umlal2 v30.2D, v20.4S, v7.S[1]
    umlal2 v30.2D, v5.4S, v7.S[2]
    umlal v30.2D, v20.2S, v7.S[3]
    str q0, [sp, #288]
    umlal v30.2D, v5.2S, v8.S[0]
    umlal2 v30.2D, v19.4S, v8.S[1]
    umlal2 v30.2D, v4.4S, v8.S[2]
    umlal v30.2D, v19.2S, v8.S[3]
    umlal v30.2D, v4.2S, v9.S[0]
    umlal2 v30.2D, v18.4S, v9.S[1]
    umlal2 v30.2D, v3.4S, v9.S[2]
    umull2 v0.2D, v6.4S, v7.S[0]
    umlal v30.2D, v18.2S, v9.S[3]
    umlal v30.2D, v1.2S, v3.S[0]
    umlal v0.2D, v14.2S, v7.S[1]
    umlal v0.2D, v6.2S, v7.S[2]
    umlal2 v0.2D, v20.4S, v7.S[3]
    str q30, [sp, #304]
    umlal2 v0.2D, v5.4S, v8.S[0]
    umlal v0.2D, v20.2S, v8.S[1]
    umlal v0.2D, v5.2S, v8.S[2]
    umlal2 v0.2D, v19.4S, v8.S[3]
    umlal2 v0.2D, v4.4S, v9.S[0]
    umull2 v28.2D, v6.4S, v7.S[2]
    umlal v0.2D, v19.2S, v9.S[1]
    umlal v0.2D, v4.2S, v9.S[2]
    umlal v28.2D, v14.2S, v7.S[3]
    umlal v28.2D, v6.2S, v8.S[0]
    umlal2 v28.2D, v20.4S, v8.S[1]
    umlal2 v28.2D, v5.4S, v8.S[2]
    umlal v28.2D, v20.2S, v8.S[3]
    umlal v28.2D, v5.2S, v9.S[0]
    umlal2 v28.2D, v19.4S, v9.S[1]
    umlal2 v0.2D, v18.4S, v9.S[3]
    umlal2 v0.2D, v3.4S, v10.S[0]
    umlal v0.2D, v2.2S, v3.S[1]
    umlal2 v28.2D, v4.4S, v9.S[2]
    umlal v28.2D, v19.2S, v9.S[3]
    umlal v28.2D, v4.2S, v10.S[0]
    str q0, [sp, #320]
    umull2 v0.2D, v6.4S, v8.S[0]
    umlal2 v28.2D, v18.4S, v10.S[1]
    umlal2 v28.2D, v1.4S, v3.S[2]
    umlal v0.2D, v14.2S, v8.S[1]
    umlal v0.2D, v6.2S, v8.S[2]
    umlal2 v0.2D, v20.4S, v8.S[3]
    str q28, [sp, #336]
    umlal2 v0.2D, v5.4S, v9.S[0]
    umlal v0.2D, v20.2S, v9.S[1]
    umlal v0.2D, v5.2S, v9.S[2]
    umlal2 v0.2D, v19.4S, v9.S[3]
    ushl v1.4S, v4.4S, v21.4S
    umlal2 v0.2D, v4.4S, v10.S[0]
    umlal v0.2D, v19.2S, v10.S[1]
    umull2 v26.2D, v6.4S, v8.S[2]
    umlal v0.2D, v4.2S, v10.S[2]
    umlal2 v0.2D, v2.4S, v3.S[3]
    ushl v2.4S, v19.4S, v21.4S
    umlal v26.2D, v14.2S, v8.S[3]
    umlal v26.2D, v6.2S, v9.S[0]
    umlal2 v26.2D, v20.4S, v9.S[1]
    str q0, [sp, #352]
    umull2 v0.2D, v6.4S, v9.S[0]
    umlal2 v26.2D, v5.4S, v9.S[2]
    umlal v26.2D, v20.2S, v9.S[3]
    umlal v0.2D, v14.2S, v9.S[1]
    umlal v0.2D, v6.2S, v9.S[2]
    umlal2 v0.2D, v20.4S, v9.S[3]
    umlal2 v0.2D, v5.4S, v10.S[0]
    umlal v0.2D, v20.2S, v10.S[1]
    umlal v0.2D, v5.2S, v10.S[2]
    umlal2 v0.2D, v19.4S, v10.S[3]
    umlal2 v0.2D, v4.4S, v11.S[0]
    umlal v26.2D, v5.2S, v10.S[0]
    umlal v0.2D, v2.2S, v4.S[1]
    umlal2 v26.2D, v19.4S, v10.S[1]
    umlal2 v26.2D, v4.4S, v10.S[2]
    umlal v26.2D, v19.2S, v10.S[3]
    str q0, [sp, #384]
    umull2 v0.2D, v6.4S, v9.S[2]
    umull2 v16.2D, v6.4S, v10.S[0]
    umull2 v3.2D, v6.4S, v10.S[2]
    umlal v0.2D, v14.2S, v9.S[3]
    umlal v0.2D, v6.2S, v10.S[0]
    umlal2 v0.2D, v20.4S, v10.S[1]
    umlal2 v0.2D, v5.4S, v10.S[2]
    umlal v0.2D, v20.2S, v10.S[3]
    umlal v0.2D, v5.2S, v11.S[0]
    umlal2 v0.2D, v19.4S, v11.S[1]
    umlal2 v0.2D, v1.4S, v4.S[2]
    umlal v26.2D, v1.2S, v4.S[0]
    ushl v1.4S, v5.4S, v21.4S
    umlal v16.2D, v14.2S, v10.S[1]
    umlal v16.2D, v6.2S, v10.S[2]
    str q0, [sp, #400]
    umlal2 v16.2D, v20.4S, v10.S[3]
    str q26, [sp, #368]
    umlal2 v16.2D, v5.4S, v11.S[0]
    umlal v16.2D, v20.2S, v11.S[1]
    umlal v16.2D, v5.2S, v11.S[2]
    umlal2 v16.2D, v2.4S, v4.S[3]
    umlal v3.2D, v14.2S, v10.S[3]
    umlal v3.2D, v6.2S, v11.S[0]
    umlal2 v3.2D, v20.4S, v11.S[1]
    umlal2 v3.2D, v5.4S, v11.S[2]
    str q16, [sp, #416]
    umull2 v0.2D, v6.4S, v11.S[0]
    umlal v3.2D, v20.2S, v11.S[3]
    umlal v3.2D, v1.2S, v5.S[0]
    umlal v0.2D, v14.2S, v11.S[1]
    ushl v2.4S, v20.4S, v21.4S
    umull2 v23.2D, v6.4S, v11.S[2]
    umull2 v10.2D, v6.4S, v12.S[0]
    str q3, [sp, #432]
    umlal v0.2D, v6.2S, v11.S[2]
    umull2 v25.2D, v6.4S, v12.S[2]
    ushl v30.4S, v6.4S, v21.4S
    umull2 v9.2D, v6.4S, v13.S[0]
    ushl v13.4S, v14.4S, v21.4S
    umull2 v19.2D, v30.4S, v6.S[2]
    umlal2 v0.2D, v20.4S, v11.S[3]
    umlal2 v0.2D, v5.4S, v12.S[0]
    umlal v0.2D, v2.2S, v5.S[1]
    umlal v23.2D, v14.2S, v11.S[3]
    str q19, [sp, #528]
    umlal v23.2D, v6.2S, v12.S[0]
    umlal2 v23.2D, v20.4S, v12.S[1]
    str q0, [sp, #448]
    umlal2 v23.2D, v1.4S, v5.S[2]
    umlal v10.2D, v14.2S, v12.S[1]
    umlal v10.2D, v6.2S, v12.S[2]
    umlal2 v10.2D, v2.4S, v5.S[3]
    str q23, [sp, #464]
    umlal v25.2D, v14.2S, v12.S[3]
    umlal v25.2D, v30.2S, v6.S[0]
    umlal v9.2D, v13.2S, v6.S[1]
    str q10, [sp, #480]
    str q25, [sp, #496]
    str q9, [sp, #512]

// Carry the signed difference of the two input squares.
    movz x5, #656
    mov x6, #0
    ldr q0, [sp, #656]
    mov x9, #0x100000000
    ldr q27, [sp, #128]
    ldr q5, [sp, #736]
    movi v14.16B, #0
    dup v21.2D, x9
    dup v22.2S, w5
    ldr q1, [sp, #672]
    ldr q2, [sp, #688]
    ldr q25, [sp, #112]
    ushl v23.4S, v0.4S, v21.4S
    shl v7.4S, v0.4S, #1
    ldr q3, [sp, #704]
    ldr q19, [sp, #144]
    umull v29.2D, v23.2S, v0.S[0]
    ext v15.16B, v0.16B, v1.16B, #4
    umull2 v30.2D, v0.4S, v7.S[0]
    shl v9.4S, v2.4S, #1
    ldr q6, [sp, #752]
    umull v13.2D, v1.2S, v7.S[0]
    ushl v26.4S, v15.4S, v21.4S
    ldr q4, [sp, #720]
    ext v17.16B, v2.16B, v3.16B, #4
    shl v10.4S, v3.4S, #1
    umlal v30.2D, v26.2S, v0.S[1]
    sub v24.2D, v25.2D, v29.2D
    umlal2 v13.2D, v15.4S, v7.S[1]
    shl v8.4S, v1.4S, #1
    umlal2 v13.2D, v23.4S, v0.S[2]
    umov x13, v24.d[0]
    add v12.2D, v25.2D, v29.2D
    umov x7, v24.d[1]
    add x13, x13, x6
    add v28.2D, v27.2D, v30.2D
    sub v25.2D, v27.2D, v30.2D
    str q12, [sp, #112]
    ext v14.16B, v6.16B, v14.16B, #4
    add x12, x7, x13, asr       #29
    shl v12.4S, v5.4S, #1
    str q28, [sp, #128]
    ext v20.16B, v5.16B, v6.16B, #4
    umov x6, v25.d[0]
    umov x7, v25.d[1]
    asr x19, x12, #29
    ext v18.16B, v3.16B, v4.16B, #4
    add v23.2D, v19.2D, v13.2D
    add x6, x6, x19
    ext v16.16B, v1.16B, v2.16B, #4
    sub v15.2D, v19.2D, v13.2D
    add x7, x7, x6, asr       #29
    and x9, x6, #0x1fffffff
    and x6, x13, #0x1fffffff
    shl v13.4S, v6.4S, #1
    str q23, [sp, #144]
    bfi x6, x12, #32, #29
    str x6, [sp, #768]
    bfi x9, x7, #32, #29
    umov x6, v15.d[0]
    asr x7, x7, #29
    str x9, [sp, #776]
    shl v11.4S, v4.4S, #1
    ext v19.16B, v4.16B, v5.16B, #4
    add x6, x6, x7
    umov x7, v15.d[1]
    add x7, x7, x6, asr     #29
    and x6, x6, #0x1fffffff
    bfi x6, x7, #32, #29
    asr x7, x7, #29
    str x6, [sp, #784]
    umull2 v15.2D, v1.4S, v7.S[0]
    ushl v27.4S, v1.4S, v21.4S
    ldr q31, [sp, #192]
    ldr q28, [sp, #160]
    umlal v15.2D, v16.2S, v7.S[1]
    umlal v15.2D, v1.2S, v7.S[2]
    ushl v25.4S, v16.4S, v21.4S
    ldr q23, [sp, #176]
    umlal2 v15.2D, v26.4S, v0.S[3]
    umull v29.2D, v2.2S, v7.S[0]
    umull2 v26.2D, v2.4S, v7.S[0]
    umull v0.2D, v3.2S, v7.S[0]
    sub v30.2D, v28.2D, v15.2D
    umlal2 v29.2D, v16.4S, v7.S[1]
    umlal2 v29.2D, v1.4S, v7.S[2]
    umov x6, v30.d[0]
    umlal v29.2D, v16.2S, v7.S[3]
    umlal v29.2D, v27.2S, v1.S[0]
    umov x9, v30.d[1]
    add x6, x6, x7
    umlal v26.2D, v17.2S, v7.S[1]
    add x9, x9, x6, asr       #29
    and x13, x6, #0x1fffffff
    umlal v26.2D, v2.2S, v7.S[2]
    umlal2 v26.2D, v16.4S, v7.S[3]
    sub v30.2D, v23.2D, v29.2D
    bfi x13, x9, #32, #29
    umlal2 v26.2D, v1.4S, v8.S[0]
    umlal v26.2D, v25.2S, v1.S[1]
    str x13, [sp, #792]
    umov x7, v30.d[1]
    umlal2 v0.2D, v17.4S, v7.S[1]
    umov x6, v30.d[0]
    ldr q30, [sp, #208]
    umlal2 v0.2D, v2.4S, v7.S[2]
    umlal v0.2D, v17.2S, v7.S[3]
    asr x9, x9, #29
    sub v24.2D, v31.2D, v26.2D
    add x9, x6, x9
    umlal v0.2D, v2.2S, v8.S[0]
    add x7, x7, x9, asr       #29
    and x9, x9, #0x1fffffff
    umlal2 v0.2D, v16.4S, v8.S[1]
    umlal2 v0.2D, v27.4S, v1.S[2]
    umov x6, v24.d[0]
    bfi x9, x7, #32, #29
    umov x10, v24.d[1]
    add v27.2D, v31.2D, v26.2D
    asr x7, x7, #29
    add x6, x6, x7
    add v29.2D, v23.2D, v29.2D
    add v23.2D, v28.2D, v15.2D
    str x9, [sp, #800]
    str q27, [sp, #192]
    umull2 v15.2D, v3.4S, v7.S[0]
    add x10, x10, x6, asr       #29
    and x9, x6, #0x1fffffff
    add v16.2D, v30.2D, v0.2D
    str q29, [sp, #176]
    asr x7, x10, #29
    sub v0.2D, v30.2D, v0.2D
    bfi x9, x10, #32, #29
    str q23, [sp, #160]
    str q16, [sp, #208]
    str x9, [sp, #808]
    umlal v15.2D, v18.2S, v7.S[1]
    umlal v15.2D, v3.2S, v7.S[2]
    umlal2 v15.2D, v17.4S, v7.S[3]
    umlal2 v15.2D, v2.4S, v8.S[0]
    umlal v15.2D, v17.2S, v8.S[1]
    umlal v15.2D, v2.2S, v8.S[2]
    umlal2 v15.2D, v25.4S, v1.S[3]
    ldr q30, [sp, #256]
    umull v25.2D, v4.2S, v7.S[0]
    ldr q27, [sp, #224]
    umov x6, v0.d[0]
    ldr q29, [sp, #240]
    umov x10, v0.d[1]
    umull2 v23.2D, v4.4S, v7.S[0]
    add x6, x6, x7
    ushl v1.4S, v17.4S, v21.4S
    add x7, x10, x6, asr       #29
    and x6, x6, #0x1fffffff
    ushl v16.4S, v2.4S, v21.4S
    umlal2 v25.2D, v18.4S, v7.S[1]
    umlal2 v25.2D, v3.4S, v7.S[2]
    sub v28.2D, v27.2D, v15.2D
    asr x22, x7, #29
    bfi x6, x7, #32, #29
    add v0.2D, v27.2D, v15.2D
    umlal v25.2D, v18.2S, v7.S[3]
    umov x9, v28.d[1]
    str x6, [sp, #816]
    umlal v25.2D, v3.2S, v8.S[0]
    umov x6, v28.d[0]
    str q0, [sp, #224]
    umlal2 v25.2D, v17.4S, v8.S[1]
    umlal2 v25.2D, v2.4S, v8.S[2]
    add x13, x6, x22
    umlal v25.2D, v17.2S, v8.S[3]
    and x6, x13, #0x1fffffff
    add x13, x9, x13, asr       #29
    umlal v25.2D, v16.2S, v2.S[0]
    umull v15.2D, v5.2S, v7.S[0]
    asr x14, x13, #29
    bfi x6, x13, #32, #29
    umlal v23.2D, v19.2S, v7.S[1]
    str x6, [sp, #824]
    umlal v23.2D, v4.2S, v7.S[2]
    sub v27.2D, v29.2D, v25.2D
    umlal2 v23.2D, v18.4S, v7.S[3]
    add v24.2D, v29.2D, v25.2D
    umlal2 v23.2D, v3.4S, v8.S[0]
    umov x6, v27.d[0]
    umlal v23.2D, v18.2S, v8.S[1]
    str q24, [sp, #240]
    umov x7, v27.d[1]
    umlal v23.2D, v3.2S, v8.S[2]
    add x19, x6, x14
    umlal2 v23.2D, v17.4S, v8.S[3]
    add x15, x7, x19, asr       #29
    and x6, x19, #0x1fffffff
    umlal2 v23.2D, v2.4S, v9.S[0]
    umlal v23.2D, v1.2S, v2.S[1]
    asr x7, x15, #29
    bfi x6, x15, #32, #29
    umlal2 v15.2D, v19.4S, v7.S[1]
    umlal2 v15.2D, v4.4S, v7.S[2]
    str x6, [sp, #832]
    umlal v15.2D, v19.2S, v7.S[3]
    umlal v15.2D, v4.2S, v8.S[0]
    add v28.2D, v30.2D, v23.2D
    sub v0.2D, v30.2D, v23.2D
    umlal2 v15.2D, v18.4S, v8.S[1]
    str q28, [sp, #256]
    umlal2 v15.2D, v3.4S, v8.S[2]
    umlal v15.2D, v18.2S, v8.S[3]
    umlal v15.2D, v3.2S, v9.S[0]
    umlal2 v15.2D, v17.4S, v9.S[1]
    umlal2 v15.2D, v16.4S, v2.S[2]
    ldr q16, [sp, #272]
    add v17.2D, v16.2D, v15.2D
    str q17, [sp, #272]
    sub v15.2D, v16.2D, v15.2D
    umull2 v16.2D, v5.4S, v7.S[0]
    umov x19, v0.d[1]
    ldr q30, [sp, #304]
    ldr q23, [sp, #288]
    umov x9, v15.d[1]
    umull v25.2D, v6.2S, v7.S[0]
    umov x10, v15.d[0]
    umov x6, v0.d[0]
    umlal v16.2D, v20.2S, v7.S[1]
    umlal v16.2D, v5.2S, v7.S[2]
    add x23, x6, x7
    umlal2 v16.2D, v19.4S, v7.S[3]
    umlal2 v16.2D, v4.4S, v8.S[0]
    and x6, x23, #0x1fffffff
    add x7, x19, x23, asr       #29
    umlal v16.2D, v19.2S, v8.S[1]
    umlal v16.2D, v4.2S, v8.S[2]
    asr x19, x7, #29
    bfi x6, x7, #32, #29
    umlal2 v16.2D, v18.4S, v8.S[3]
    add x10, x10, x19
    str x6, [sp, #840]
    and x6, x10, #0x1fffffff
    add x9, x9, x10, asr       #29
    umlal2 v16.2D, v3.4S, v9.S[0]
    umlal v16.2D, v18.2S, v9.S[1]
    umlal v16.2D, v3.2S, v9.S[2]
    asr x7, x9, #29
    bfi x6, x9, #32, #29
    umlal2 v16.2D, v1.4S, v2.S[3]
    ushl v1.4S, v3.4S, v21.4S
    str x6, [sp, #848]
    umull2 v2.2D, v6.4S, v7.S[0]
    umlal2 v25.2D, v20.4S, v7.S[1]
    umlal2 v25.2D, v5.4S, v7.S[2]
    add v24.2D, v23.2D, v16.2D
    umlal v25.2D, v20.2S, v7.S[3]
    sub v23.2D, v23.2D, v16.2D
    umlal v25.2D, v5.2S, v8.S[0]
    str q24, [sp, #288]
    umlal2 v25.2D, v19.4S, v8.S[1]
    umov x6, v23.d[0]
    umlal2 v25.2D, v4.4S, v8.S[2]
    umov x9, v23.d[1]
    umlal v25.2D, v19.2S, v8.S[3]
    add x6, x6, x7
    umlal v25.2D, v4.2S, v9.S[0]
    add x9, x9, x6, asr       #29
    umlal2 v25.2D, v18.4S, v9.S[1]
    umlal2 v25.2D, v3.4S, v9.S[2]
    and x6, x6, #0x1fffffff
    asr x7, x9, #29
    umlal v25.2D, v18.2S, v9.S[3]
    bfi x6, x9, #32, #29
    umlal v25.2D, v1.2S, v3.S[0]
    str x6, [sp, #856]
    umlal v2.2D, v14.2S, v7.S[1]
    umlal v2.2D, v6.2S, v7.S[2]
    umlal2 v2.2D, v20.4S, v7.S[3]
    add v15.2D, v30.2D, v25.2D
    umlal2 v2.2D, v5.4S, v8.S[0]
    umlal v2.2D, v20.2S, v8.S[1]
    sub v0.2D, v30.2D, v25.2D
    str q15, [sp, #304]
    umlal v2.2D, v5.2S, v8.S[2]
    umlal2 v2.2D, v19.4S, v8.S[3]
    umlal2 v2.2D, v4.4S, v9.S[0]
    umlal v2.2D, v19.2S, v9.S[1]
    umlal v2.2D, v4.2S, v9.S[2]
    umlal2 v2.2D, v18.4S, v9.S[3]
    umlal2 v2.2D, v3.4S, v10.S[0]
    ldr d30, [sp, #776]
    ldr q25, [sp, #336]
    ushl v15.4S, v18.4S, v21.4S
    umull2 v23.2D, v6.4S, v7.S[2]
    ldr q16, [sp, #320]
    ldr d29, [sp, #768]
    umov x6, v0.d[0]
    umlal v2.2D, v15.2S, v3.S[1]
    umov x9, v0.d[1]
    add x10, x6, x7
    umlal v23.2D, v14.2S, v7.S[3]
    and x6, x10, #0x1fffffff
    add x7, x9, x10, asr       #29
    umlal v23.2D, v6.2S, v8.S[0]
    umlal2 v23.2D, v20.4S, v8.S[1]
    add v17.2D, v16.2D, v2.2D
    asr x9, x7, #29
    bfi x6, x7, #32, #29
    umlal2 v23.2D, v5.4S, v8.S[2]
    str x6, [sp, #864]
    umlal v23.2D, v20.2S, v8.S[3]
    sub v2.2D, v16.2D, v2.2D
    str q17, [sp, #320]
    umlal v23.2D, v5.2S, v9.S[0]
    umlal2 v23.2D, v19.4S, v9.S[1]
    umlal2 v23.2D, v4.4S, v9.S[2]
    umlal v23.2D, v19.2S, v9.S[3]
    umlal v23.2D, v4.2S, v10.S[0]
    umlal2 v23.2D, v18.4S, v10.S[1]
    umlal2 v23.2D, v1.4S, v3.S[2]
    umlal v2.2D, v29.2S, v22.2S
    umull2 v0.2D, v6.4S, v8.S[0]
    add v7.2D, v25.2D, v23.2D
    sub v1.2D, v25.2D, v23.2D
    umlal v0.2D, v14.2S, v8.S[1]
    umov x6, v2.d[0]
    umov x17, v2.d[1]
    str q7, [sp, #336]
    umlal v1.2D, v30.2S, v22.2S
    add x6, x6, x9
    umlal v0.2D, v6.2S, v8.S[2]
    and x7, x6, #0x1fffffff
    add x10, x17, x6, asr       #29
    umlal2 v0.2D, v20.4S, v8.S[3]
    umlal2 v0.2D, v5.4S, v9.S[0]
    bfi x7, x10, #29, #29
    umlal v0.2D, v20.2S, v9.S[1]
    umov x9, v1.d[0]
    umov x8, v1.d[1]
    mov x6, x7
    asr x7, x10, #29
    umlal v0.2D, v5.2S, v9.S[2]
    add x10, x9, x7
    umlal2 v0.2D, v19.4S, v9.S[3]
    add x9, x8, x10, asr       #29
    and x7, x10, #0x1fffffff
    umlal2 v0.2D, v4.4S, v10.S[0]
    umlal v0.2D, v19.2S, v10.S[1]
    bfi x7, x9, #29, #29
    asr x8, x9, #29
    umlal v0.2D, v4.2S, v10.S[2]
    umlal2 v0.2D, v15.4S, v3.S[3]
    orr x6, x6, x7, lsl       #58
    lsr x7, x7, #6
    ldr q1, [sp, #352]
    add v2.2D, v1.2D, v0.2D
    str q2, [sp, #352]
    sub v0.2D, v1.2D, v0.2D
    umull2 v1.2D, v6.4S, v8.S[2]
    umlal v1.2D, v14.2S, v8.S[3]
    umlal v1.2D, v6.2S, v9.S[0]
    umlal2 v1.2D, v20.4S, v9.S[1]
    ldr q3, [sp, #368]
    ldr d25, [sp, #792]
    ushl v7.4S, v19.4S, v21.4S
    umlal2 v1.2D, v5.4S, v9.S[2]
    umlal v1.2D, v20.2S, v9.S[3]
    ushl v2.4S, v4.4S, v21.4S
    ldr d15, [sp, #784]
    umlal v1.2D, v5.2S, v10.S[0]
    ldr d30, [sp, #800]
    umlal2 v1.2D, v19.4S, v10.S[1]
    ldr q8, [sp, #384]
    umlal2 v1.2D, v4.4S, v10.S[2]
    umlal v0.2D, v15.2S, v22.2S
    umull2 v17.2D, v6.4S, v9.S[0]
    umlal v1.2D, v19.2S, v10.S[3]
    umlal v1.2D, v2.2S, v4.S[0]
    umlal v17.2D, v14.2S, v9.S[1]
    umov x14, v0.d[0]
    umov x9, v0.d[1]
    umlal v17.2D, v6.2S, v9.S[2]
    add x8, x14, x8
    umlal2 v17.2D, v20.4S, v9.S[3]
    add x9, x9, x8, asr       #29
    umlal2 v17.2D, v5.4S, v10.S[0]
    and x8, x8, #0x1fffffff
    add v23.2D, v3.2D, v1.2D
    sub v1.2D, v3.2D, v1.2D
    umlal v17.2D, v20.2S, v10.S[1]
    asr x20, x9, #29
    bfi x8, x9, #29, #29
    str q23, [sp, #368]
    umlal v17.2D, v5.2S, v10.S[2]
    lsr x21, x8, #12
    orr x7, x7, x8, lsl       #52
    umlal2 v17.2D, v19.4S, v10.S[3]
    umlal2 v17.2D, v4.4S, v11.S[0]
    umlal v17.2D, v7.2S, v4.S[1]
    umlal v1.2D, v25.2S, v22.2S
    umull2 v0.2D, v6.4S, v9.S[2]
    add v15.2D, v8.2D, v17.2D
    sub v25.2D, v8.2D, v17.2D
    umlal v0.2D, v14.2S, v9.S[3]
    umov x9, v1.d[0]
    umlal v25.2D, v30.2S, v22.2S
    str q15, [sp, #384]
    umov x10, v1.d[1]
    umlal v0.2D, v6.2S, v10.S[0]
    add x9, x9, x20
    and x23, x9, #0x1fffffff
    umlal2 v0.2D, v20.4S, v10.S[1]
    add x22, x10, x9, asr       #29
    asr x10, x22, #29
    bfi x23, x22, #29, #29
    umov x9, v25.d[0]
    orr x8, x21, x23, lsl       #46
    lsr x19, x23, #18
    umov x11, v25.d[1]
    add x10, x9, x10
    and x9, x10, #0x1fffffff
    add x10, x11, x10, asr       #29
    asr x11, x10, #29
    bfi x9, x10, #29, #29
    lsr x10, x9, #24
    orr x9, x19, x9, lsl       #40
    umlal2 v0.2D, v5.4S, v10.S[2]
    umlal v0.2D, v20.2S, v10.S[3]
    umlal v0.2D, v5.2S, v11.S[0]
    umlal2 v0.2D, v19.4S, v11.S[1]
    umlal2 v0.2D, v2.4S, v4.S[2]
    ldr q1, [sp, #400]
    add v2.2D, v1.2D, v0.2D
    str q2, [sp, #400]
    ldr q2, [sp, #416]
    sub v31.2D, v1.2D, v0.2D
    umull2 v18.2D, v6.4S, v10.S[0]
    ldr d9, [sp, #816]
    ldr q24, [sp, #432]
    umull2 v0.2D, v6.4S, v11.S[0]
    ldr d30, [sp, #808]
    ushl v1.4S, v20.4S, v21.4S
    ushl v3.4S, v5.4S, v21.4S
    ldr d19, [sp, #824]
    umull2 v25.2D, v6.4S, v10.S[2]
    umlal v18.2D, v14.2S, v10.S[1]
    umlal v18.2D, v6.2S, v10.S[2]
    umlal2 v18.2D, v20.4S, v10.S[3]
    umlal2 v18.2D, v5.4S, v11.S[0]
    umlal v18.2D, v20.2S, v11.S[1]
    umlal v18.2D, v5.2S, v11.S[2]
    umlal2 v18.2D, v7.4S, v4.S[3]
    umlal v31.2D, v30.2S, v22.2S
    umlal v25.2D, v14.2S, v10.S[3]
    umlal v25.2D, v6.2S, v11.S[0]
    add v23.2D, v2.2D, v18.2D
    umlal2 v25.2D, v20.4S, v11.S[1]
    umov x12, v31.d[0]
    umlal2 v25.2D, v5.4S, v11.S[2]
    umov x20, v31.d[1]
    str q23, [sp, #416]
    umlal v25.2D, v20.2S, v11.S[3]
    add x11, x12, x11
    sub v10.2D, v2.2D, v18.2D
    umlal v25.2D, v3.2S, v5.S[0]
    and x19, x11, #0x1fffffff
    add x15, x20, x11, asr       #29
    umlal v10.2D, v9.2S, v22.2S
    bfi x19, x15, #29, #29
    add v7.2D, v24.2D, v25.2D
    sub v2.2D, v24.2D, v25.2D
    lsr x11, x19, #30
    orr x10, x10, x19, lsl       #34
    str q7, [sp, #432]
    umov x13, v10.d[0]
    umlal v2.2D, v19.2S, v22.2S
    umov x23, v10.d[1]
    asr x12, x15, #29
    add x12, x13, x12
    add x23, x23, x12, asr       #29
    and x19, x12, #0x1fffffff
    umov x14, v2.d[0]
    bfi x19, x23, #29, #29
    asr x13, x23, #29
    umov x23, v2.d[1]
    lsr x12, x19, #36
    add x13, x14, x13
    orr x11, x11, x19, lsl       #28
    add x23, x23, x13, asr       #29
    and x19, x13, #0x1fffffff
    umlal v0.2D, v14.2S, v11.S[1]
    umlal v0.2D, v6.2S, v11.S[2]
    bfi x19, x23, #29, #29
    asr x14, x23, #29
    umlal2 v0.2D, v20.4S, v11.S[3]
    lsr x13, x19, #42
    orr x12, x12, x19, lsl       #22
    umlal2 v0.2D, v5.4S, v12.S[0]
    umlal v0.2D, v1.2S, v5.S[1]
    ldr q2, [sp, #448]
    add v4.2D, v2.2D, v0.2D
    str q4, [sp, #448]
    sub v0.2D, v2.2D, v0.2D
    umull2 v2.2D, v6.4S, v11.S[2]
    umlal v2.2D, v14.2S, v11.S[3]
    ldr q19, [sp, #512]
    ushl v9.4S, v14.4S, v21.4S
    ldr d4, [sp, #832]
    umlal v2.2D, v6.2S, v12.S[0]
    ldr q18, [sp, #464]
    ldr q24, [sp, #480]
    umlal2 v2.2D, v20.4S, v12.S[1]
    ushl v25.4S, v6.4S, v21.4S
    ldr d20, [sp, #848]
    ldr d7, [sp, #840]
    umull2 v17.2D, v6.4S, v12.S[0]
    umlal2 v2.2D, v3.4S, v5.S[2]
    ldr q3, [sp, #528]
    ldr q30, [sp, #496]
    umlal v0.2D, v4.2S, v22.2S
    umlal v17.2D, v14.2S, v12.S[1]
    umlal v17.2D, v6.2S, v12.S[2]
    umlal2 v17.2D, v1.4S, v5.S[3]
    sub v23.2D, v18.2D, v2.2D
    umov x15, v0.d[0]
    umull2 v10.2D, v6.4S, v12.S[2]
    umlal v23.2D, v7.2S, v22.2S
    add x14, x15, x14
    umov x15, v0.d[1]
    umull2 v13.2D, v6.4S, v13.S[0]
    umlal v10.2D, v14.2S, v12.S[3]
    and x24, x14, #0x1fffffff
    sub v21.2D, v24.2D, v17.2D
    add v12.2D, v24.2D, v17.2D
    add x19, x15, x14, asr       #29
    umlal v10.2D, v25.2S, v6.S[0]
    umlal v21.2D, v20.2S, v22.2S
    umov x16, v23.d[0]
    umov x23, v23.d[1]
    umlal v13.2D, v9.2S, v6.S[1]
    asr x15, x19, #29
    bfi x24, x19, #29, #29
    orr x13, x13, x24, lsl       #16
    umull2 v1.2D, v25.4S, v6.S[2]
    add x19, x16, x15
    lsr x14, x24, #48
    add v9.2D, v30.2D, v10.2D
    sub v0.2D, v30.2D, v10.2D
    add x20, x23, x19, asr       #29
    and x15, x19, #0x1fffffff
    umov x22, v21.d[0]
    str q12, [sp, #480]
    add v12.2D, v18.2D, v2.2D
    bfi x15, x20, #29, #29
    asr x16, x20, #29
    add v4.2D, v19.2D, v13.2D
    umov x17, v21.d[1]
    orr x14, x14, x15, lsl       #10
    lsr x15, x15, #54
    add x19, x22, x16
    sub v2.2D, v19.2D, v13.2D
    add x23, x17, x19, asr       #29
    and x16, x19, #0x1fffffff
    str q4, [sp, #512]
    str q9, [sp, #496]
    str q12, [sp, #464]
    bfi x16, x23, #29, #29
    asr x17, x23, #29
    orr x15, x15, x16, lsl       #4
    add v4.2D, v3.2D, v1.2D
    str q4, [sp, #528]
    sub v1.2D, v3.2D, v1.2D
    ldr d3, [sp, #856]
    umlal v0.2D, v3.2S, v22.2S
    umov x16, v0.d[0]
    add x16, x16, x17
    umov x17, v0.d[1]
    extr x22, x11, x10, #14
    movz x23, #2624, lsl #48
    ldr d18, [sp, #864]
    umov x20, v1.d[0]
    extr x11, x12, x11, #14
    extr x12, x13, x12, #14
    add x19, x17, x16, asr       #29
    and x17, x16, #0x1fffffff
    and x16, x6, #0x3fff
    extr x21, x8, x7, #14
    umlal v2.2D, v18.2S, v22.2S
    extr x7, x7, x6, #14
    bfi x17, x19, #29, #29
    orr x15, x15, x17, lsl       #62
    extr x24, x9, x8, #14
    extr x9, x10, x9, #14
    and x3, x7, x21
    lsr x8, x17, #2
    umov x6, v2.d[0]
    asr x10, x19, #29
    extr x13, x14, x13, #14
    and x3, x3, x24
    umov x19, v2.d[1]
    and x3, x3, x9
    add x17, x6, x10
    mul x5, x16, x5
    and x6, x17, #0x1fffffff
    add x10, x19, x17, asr       #29
    and x3, x3, x22
    and x3, x3, x11
    extr x14, x15, x14, #14
    asr x19, x10, #29
    bfi x6, x10, #29, #29
    and x3, x3, x12
    add x19, x20, x19
    lsr x17, x6, #8
    orr x16, x8, x6, lsl       #56
    extr x15, x16, x15, #14
    and x3, x3, x13
    orr x20, x17, x19, lsl       #50
    extr x16, x20, x16, #14
    asr x19, x19, #14
    extr x17, x19, x20, #14
    and x3, x3, x14
    and x3, x3, x15
    add x5, x17, x5, lsl       #36
    and x3, x3, x16
    adds x3, x3, #1
    adc x4, x5, xzr
    subs x4, x4, x23
    cset x4, cs
    asr x3, x5, #63
    orr x4, x4, x3
    msub x5, x4, x23, x5
    adds x6, x7, x4
    str x6, [x0, #0]
    adcs x20, x21, x3
    str x20, [x0, #8]
    adcs x6, x24, x3
    str x6, [x0, #16]
    adcs x6, x9, x3
    str x6, [x0, #24]
    adcs x6, x22, x3
    str x6, [x0, #32]
    adcs x6, x11, x3
    str x6, [x0, #40]
    adcs x6, x12, x3
    str x6, [x0, #48]
    adcs x6, x13, x3
    str x6, [x0, #56]
    adcs x6, x14, x3
    str x6, [x0, #64]
    adcs x6, x15, x3
    str x6, [x0, #72]
    adcs x6, x16, x3
    str x6, [x0, #80]
    adc x5, x5, x3
    str x5, [x0, #88]

// Square the uncarried input sum and cancel the two individual squares.
    movz x5, #656
    mov x6, #0
    ldr q13, [sp, #752]
    ldr q6, [sp, #640]
    ldr q7, [sp, #656]
    movi v14.16B, #0
    ldr q0, [sp, #544]
    mov x10, #0x100000000
    ldr q1, [sp, #560]
    ldr q12, [sp, #736]
    dup v21.2D, x10
    dup v22.2S, w5
    ldr q2, [sp, #576]
    ldr q8, [sp, #672]
    add v6.4S, v6.4S, v13.4S
    ldr q4, [sp, #608]
    ldr q9, [sp, #688]
    ldr q19, [sp, #144]
    ldr q3, [sp, #592]
    add v0.4S, v0.4S, v7.4S
    shl v13.4S, v6.4S, #1
    ldr q5, [sp, #624]
    ext v14.16B, v6.16B, v14.16B, #4
    add v1.4S, v1.4S, v8.4S
    ldr q10, [sp, #704]
    ushl v23.4S, v0.4S, v21.4S
    ldr q27, [sp, #128]
    shl v7.4S, v0.4S, #1
    add v2.4S, v2.4S, v9.4S
    umull v24.2D, v23.2S, v0.S[0]
    ldr q25, [sp, #112]
    ext v15.16B, v0.16B, v1.16B, #4
    add v5.4S, v5.4S, v12.4S
    umull2 v12.2D, v0.4S, v7.S[0]
    ldr q11, [sp, #720]
    add v3.4S, v3.4S, v10.4S
    ushl v26.4S, v15.4S, v21.4S
    umull v9.2D, v1.2S, v7.S[0]
    ext v16.16B, v1.16B, v2.16B, #4
    sub v24.2D, v24.2D, v25.2D
    umlal v12.2D, v26.2S, v0.S[1]
    add v4.4S, v4.4S, v11.4S
    shl v8.4S, v1.4S, #1
    umlal2 v9.2D, v15.4S, v7.S[1]
    umov x7, v24.d[0]
    umov x19, v24.d[1]
    umlal2 v9.2D, v23.4S, v0.S[2]
    sub v25.2D, v12.2D, v27.2D
    shl v12.4S, v5.4S, #1
    add x6, x7, x6
    add x7, x19, x6, lsr       #29
    and x13, x6, #0x1fffffff
    shl v11.4S, v4.4S, #1
    ext v18.16B, v3.16B, v4.16B, #4
    ext v20.16B, v5.16B, v6.16B, #4
    umov x6, v25.d[0]
    sub v15.2D, v9.2D, v19.2D
    shl v9.4S, v2.4S, #1
    bfi x13, x7, #32, #29
    ext v19.16B, v4.16B, v5.16B, #4
    lsr x7, x7, #29
    str x13, [sp, #768]
    ext v17.16B, v2.16B, v3.16B, #4
    shl v10.4S, v3.4S, #1
    add x6, x6, x7
    umov x7, v25.d[1]
    add x7, x7, x6, lsr     #29
    and x23, x6, #0x1fffffff
    ldr q30, [sp, #192]
    umov x19, v15.d[0]
    umull2 v28.2D, v1.4S, v7.S[0]
    bfi x23, x7, #32, #29
    umull v27.2D, v2.2S, v7.S[0]
    umov x9, v15.d[1]
    lsr x10, x7, #29
    ushl v23.4S, v1.4S, v21.4S
    ldr q31, [sp, #176]
    umull2 v24.2D, v2.4S, v7.S[0]
    add x10, x19, x10
    and x6, x10, #0x1fffffff
    add x9, x9, x10, lsr       #29
    ushl v25.4S, v16.4S, v21.4S
    umlal v28.2D, v16.2S, v7.S[1]
    umlal v28.2D, v1.2S, v7.S[2]
    str x23, [sp, #776]
    bfi x6, x9, #32, #29
    lsr x7, x9, #29
    umlal2 v28.2D, v26.4S, v0.S[3]
    ldr q26, [sp, #160]
    umlal2 v27.2D, v16.4S, v7.S[1]
    str x6, [sp, #784]
    umlal2 v27.2D, v1.4S, v7.S[2]
    umlal v27.2D, v16.2S, v7.S[3]
    umlal v27.2D, v23.2S, v1.S[0]
    sub v0.2D, v28.2D, v26.2D
    umlal v24.2D, v17.2S, v7.S[1]
    umlal v24.2D, v2.2S, v7.S[2]
    umov x6, v0.d[0]
    umlal2 v24.2D, v16.4S, v7.S[3]
    umov x9, v0.d[1]
    umlal2 v24.2D, v1.4S, v8.S[0]
    sub v15.2D, v27.2D, v31.2D
    add x6, x6, x7
    and x19, x6, #0x1fffffff
    umlal v24.2D, v25.2S, v1.S[1]
    add x9, x9, x6, lsr       #29
    umov x6, v15.d[0]
    umull v0.2D, v3.2S, v7.S[0]
    lsr x10, x9, #29
    umov x7, v15.d[1]
    bfi x19, x9, #32, #29
    str x19, [sp, #792]
    add x6, x6, x10
    and x12, x6, #0x1fffffff
    add x7, x7, x6, lsr       #29
    sub v24.2D, v24.2D, v30.2D
    umlal2 v0.2D, v17.4S, v7.S[1]
    umlal2 v0.2D, v2.4S, v7.S[2]
    lsr x9, x7, #29
    umlal v0.2D, v17.2S, v7.S[3]
    bfi x12, x7, #32, #29
    umov x6, v24.d[0]
    str x12, [sp, #800]
    umov x7, v24.d[1]
    umlal v0.2D, v2.2S, v8.S[0]
    add x9, x6, x9
    and x6, x9, #0x1fffffff
    add x7, x7, x9, lsr       #29
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    str x6, [sp, #808]
    umlal2 v0.2D, v16.4S, v8.S[1]
    umlal2 v0.2D, v23.4S, v1.S[2]
    ldr q15, [sp, #208]
    sub v29.2D, v0.2D, v15.2D
    umull2 v31.2D, v3.4S, v7.S[0]
    ldr q30, [sp, #256]
    ldr q26, [sp, #224]
    umull2 v0.2D, v4.4S, v7.S[0]
    ushl v16.4S, v2.4S, v21.4S
    ldr q23, [sp, #240]
    umov x6, v29.d[0]
    umull v24.2D, v4.2S, v7.S[0]
    umov x9, v29.d[1]
    umlal v31.2D, v18.2S, v7.S[1]
    umlal v31.2D, v3.2S, v7.S[2]
    add x6, x6, x7
    and x13, x6, #0x1fffffff
    add x7, x9, x6, lsr       #29
    umlal2 v31.2D, v17.4S, v7.S[3]
    umlal2 v31.2D, v2.4S, v8.S[0]
    bfi x13, x7, #32, #29
    lsr x15, x7, #29
    umlal v31.2D, v17.2S, v8.S[1]
    umlal v31.2D, v2.2S, v8.S[2]
    str x13, [sp, #816]
    umlal2 v31.2D, v25.4S, v1.S[3]
    ushl v1.4S, v17.4S, v21.4S
    umlal2 v24.2D, v18.4S, v7.S[1]
    umlal2 v24.2D, v3.4S, v7.S[2]
    umlal v24.2D, v18.2S, v7.S[3]
    sub v25.2D, v31.2D, v26.2D
    umlal v24.2D, v3.2S, v8.S[0]
    umlal2 v24.2D, v17.4S, v8.S[1]
    umov x6, v25.d[0]
    umlal2 v24.2D, v2.4S, v8.S[2]
    umov x9, v25.d[1]
    umlal v24.2D, v17.2S, v8.S[3]
    add x6, x6, x15
    umlal v24.2D, v16.2S, v2.S[0]
    add x13, x9, x6, lsr       #29
    and x9, x6, #0x1fffffff
    umlal v0.2D, v19.2S, v7.S[1]
    umlal v0.2D, v4.2S, v7.S[2]
    bfi x9, x13, #32, #29
    lsr x11, x13, #29
    umlal2 v0.2D, v18.4S, v7.S[3]
    str x9, [sp, #824]
    sub v29.2D, v24.2D, v23.2D
    umlal2 v0.2D, v3.4S, v8.S[0]
    umlal v0.2D, v18.2S, v8.S[1]
    umov x12, v29.d[0]
    umlal v0.2D, v3.2S, v8.S[2]
    umov x7, v29.d[1]
    umlal2 v0.2D, v17.4S, v8.S[3]
    add x6, x12, x11
    umull v15.2D, v5.2S, v7.S[0]
    add x7, x7, x6, lsr       #29
    and x15, x6, #0x1fffffff
    umlal2 v0.2D, v2.4S, v9.S[0]
    umlal v0.2D, v1.2S, v2.S[1]
    bfi x15, x7, #32, #29
    umlal2 v15.2D, v19.4S, v7.S[1]
    lsr x7, x7, #29
    str x15, [sp, #832]
    umlal2 v15.2D, v4.4S, v7.S[2]
    umlal v15.2D, v19.2S, v7.S[3]
    sub v0.2D, v0.2D, v30.2D
    umlal v15.2D, v4.2S, v8.S[0]
    umlal2 v15.2D, v18.4S, v8.S[1]
    ldr q25, [sp, #288]
    ldr q24, [sp, #272]
    umull2 v23.2D, v5.4S, v7.S[0]
    umov x6, v0.d[0]
    umull v29.2D, v6.2S, v7.S[0]
    umov x10, v0.d[1]
    ldr q30, [sp, #304]
    umlal2 v15.2D, v3.4S, v8.S[2]
    add x9, x6, x7
    and x6, x9, #0x1fffffff
    umlal v23.2D, v20.2S, v7.S[1]
    add x7, x10, x9, lsr       #29
    umlal v23.2D, v5.2S, v7.S[2]
    lsr x10, x7, #29
    umlal2 v23.2D, v19.4S, v7.S[3]
    bfi x6, x7, #32, #29
    umlal2 v23.2D, v4.4S, v8.S[0]
    str x6, [sp, #840]
    umlal v23.2D, v19.2S, v8.S[1]
    umlal v23.2D, v4.2S, v8.S[2]
    umlal2 v23.2D, v18.4S, v8.S[3]
    umlal2 v23.2D, v3.4S, v9.S[0]
    umlal v23.2D, v18.2S, v9.S[1]
    umlal v23.2D, v3.2S, v9.S[2]
    umlal2 v23.2D, v1.4S, v2.S[3]
    ushl v1.4S, v3.4S, v21.4S
    umlal v15.2D, v18.2S, v8.S[3]
    umlal v15.2D, v3.2S, v9.S[0]
    umlal2 v15.2D, v17.4S, v9.S[1]
    sub v23.2D, v23.2D, v25.2D
    umlal2 v15.2D, v16.4S, v2.S[2]
    umlal2 v29.2D, v20.4S, v7.S[1]
    umov x9, v23.d[0]
    umlal2 v29.2D, v5.4S, v7.S[2]
    umlal v29.2D, v20.2S, v7.S[3]
    sub v15.2D, v15.2D, v24.2D
    umlal v29.2D, v5.2S, v8.S[0]
    umlal2 v29.2D, v19.4S, v8.S[1]
    umlal2 v29.2D, v4.4S, v8.S[2]
    umov x6, v15.d[0]
    umlal v29.2D, v19.2S, v8.S[3]
    umov x7, v15.d[1]
    add x16, x6, x10
    umlal v29.2D, v4.2S, v9.S[0]
    and x6, x16, #0x1fffffff
    umlal2 v29.2D, v18.4S, v9.S[1]
    add x7, x7, x16, lsr       #29
    umlal2 v29.2D, v3.4S, v9.S[2]
    bfi x6, x7, #32, #29
    lsr x7, x7, #29
    umlal v29.2D, v18.2S, v9.S[3]
    str x6, [sp, #848]
    add x6, x9, x7
    umov x7, v23.d[1]
    umlal v29.2D, v1.2S, v3.S[0]
    umull2 v2.2D, v6.4S, v7.S[0]
    add x7, x7, x6, lsr       #29
    and x6, x6, #0x1fffffff
    sub v0.2D, v29.2D, v30.2D
    bfi x6, x7, #32, #29
    umlal v2.2D, v14.2S, v7.S[1]
    umlal v2.2D, v6.2S, v7.S[2]
    lsr x7, x7, #29
    str x6, [sp, #856]
    umlal2 v2.2D, v20.4S, v7.S[3]
    umlal2 v2.2D, v5.4S, v8.S[0]
    umlal v2.2D, v20.2S, v8.S[1]
    ldr q23, [sp, #336]
    ldr d25, [sp, #768]
    umull2 v16.2D, v6.4S, v7.S[2]
    umov x6, v0.d[0]
    ldr q24, [sp, #320]
    umov x9, v0.d[1]
    ldr d30, [sp, #776]
    umlal v2.2D, v5.2S, v8.S[2]
    add x10, x6, x7
    ushl v15.4S, v18.4S, v21.4S
    umlal2 v2.2D, v19.4S, v8.S[3]
    and x6, x10, #0x1fffffff
    add x9, x9, x10, lsr       #29
    umlal v16.2D, v14.2S, v7.S[3]
    umlal v16.2D, v6.2S, v8.S[0]
    lsr x7, x9, #29
    bfi x6, x9, #32, #29
    umlal2 v16.2D, v20.4S, v8.S[1]
    str x6, [sp, #864]
    umlal2 v16.2D, v5.4S, v8.S[2]
    umlal v16.2D, v20.2S, v8.S[3]
    umlal v16.2D, v5.2S, v9.S[0]
    umlal2 v16.2D, v19.4S, v9.S[1]
    umlal2 v2.2D, v4.4S, v9.S[0]
    umlal v2.2D, v19.2S, v9.S[1]
    umlal v2.2D, v4.2S, v9.S[2]
    umlal2 v2.2D, v18.4S, v9.S[3]
    umlal2 v2.2D, v3.4S, v10.S[0]
    umlal v2.2D, v15.2S, v3.S[1]
    umlal2 v16.2D, v4.4S, v9.S[2]
    umlal v16.2D, v19.2S, v9.S[3]
    umlal v16.2D, v4.2S, v10.S[0]
    umlal2 v16.2D, v18.4S, v10.S[1]
    sub v2.2D, v2.2D, v24.2D
    umlal2 v16.2D, v1.4S, v3.S[2]
    umlal v2.2D, v25.2S, v22.2S
    umull2 v0.2D, v6.4S, v8.S[0]
    sub v1.2D, v16.2D, v23.2D
    umlal v0.2D, v14.2S, v8.S[1]
    umov x6, v2.d[0]
    umov x9, v2.d[1]
    umlal v1.2D, v30.2S, v22.2S
    umlal v0.2D, v6.2S, v8.S[2]
    add x10, x6, x7
    and x6, x10, #0x1fffffff
    add x10, x9, x10, lsr       #29
    umlal2 v0.2D, v20.4S, v8.S[3]
    umlal2 v0.2D, v5.4S, v9.S[0]
    bfi x6, x10, #29, #29
    umlal v0.2D, v20.2S, v9.S[1]
    lsr x7, x10, #29
    umov x9, v1.d[0]
    umov x8, v1.d[1]
    umlal v0.2D, v5.2S, v9.S[2]
    mov x6, x6
    add x9, x9, x7
    umlal2 v0.2D, v19.4S, v9.S[3]
    and x7, x9, #0x1fffffff
    add x9, x8, x9, lsr       #29
    umlal2 v0.2D, v4.4S, v10.S[0]
    lsr x8, x9, #29
    bfi x7, x9, #29, #29
    orr x6, x6, x7, lsl       #58
    lsr x7, x7, #6
    umlal v0.2D, v19.2S, v10.S[1]
    umlal v0.2D, v4.2S, v10.S[2]
    umlal2 v0.2D, v15.4S, v3.S[3]
    ldr d29, [sp, #800]
    ushl v2.4S, v4.4S, v21.4S
    umull2 v15.2D, v6.4S, v8.S[2]
    ldr q1, [sp, #352]
    umull2 v28.2D, v6.4S, v9.S[0]
    ldr q30, [sp, #384]
    ldr d25, [sp, #784]
    ushl v7.4S, v19.4S, v21.4S
    ldr q18, [sp, #368]
    ldr d23, [sp, #792]
    umlal v15.2D, v14.2S, v8.S[3]
    sub v24.2D, v0.2D, v1.2D
    umlal v28.2D, v14.2S, v9.S[1]
    umlal v28.2D, v6.2S, v9.S[2]
    umlal v24.2D, v25.2S, v22.2S
    umlal v15.2D, v6.2S, v9.S[0]
    umlal2 v15.2D, v20.4S, v9.S[1]
    umlal2 v15.2D, v5.4S, v9.S[2]
    umov x12, v24.d[0]
    umlal v15.2D, v20.2S, v9.S[3]
    umov x13, v24.d[1]
    umlal v15.2D, v5.2S, v10.S[0]
    add x8, x12, x8
    umlal2 v15.2D, v19.4S, v10.S[1]
    add x20, x13, x8, lsr       #29
    and x8, x8, #0x1fffffff
    umlal2 v15.2D, v4.4S, v10.S[2]
    umlal v15.2D, v19.2S, v10.S[3]
    lsr x23, x20, #29
    bfi x8, x20, #29, #29
    umlal v15.2D, v2.2S, v4.S[0]
    orr x7, x7, x8, lsl       #52
    lsr x8, x8, #12
    umlal2 v28.2D, v20.4S, v9.S[3]
    umlal2 v28.2D, v5.4S, v10.S[0]
    umlal v28.2D, v20.2S, v10.S[1]
    sub v1.2D, v15.2D, v18.2D
    umlal v28.2D, v5.2S, v10.S[2]
    umlal2 v28.2D, v19.4S, v10.S[3]
    umlal2 v28.2D, v4.4S, v11.S[0]
    umlal v28.2D, v7.2S, v4.S[1]
    umull2 v0.2D, v6.4S, v9.S[2]
    umlal v1.2D, v23.2S, v22.2S
    sub v3.2D, v28.2D, v30.2D
    umlal v0.2D, v14.2S, v9.S[3]
    umlal v3.2D, v29.2S, v22.2S
    umov x10, v1.d[0]
    umov x19, v1.d[1]
    add x15, x10, x23
    add x23, x19, x15, lsr       #29
    umov x9, v3.d[0]
    umov x11, v3.d[1]
    lsr x10, x23, #29
    add x9, x9, x10
    and x10, x9, #0x1fffffff
    add x19, x11, x9, lsr       #29
    and x9, x15, #0x1fffffff
    bfi x9, x23, #29, #29
    lsr x11, x19, #29
    lsr x13, x9, #18
    bfi x10, x19, #29, #29
    orr x8, x8, x9, lsl       #46
    orr x9, x13, x10, lsl       #40
    lsr x10, x10, #24
    umlal v0.2D, v6.2S, v10.S[0]
    umlal2 v0.2D, v20.4S, v10.S[1]
    umlal2 v0.2D, v5.4S, v10.S[2]
    umlal v0.2D, v20.2S, v10.S[3]
    ldr q18, [sp, #400]
    ldr d30, [sp, #824]
    ushl v3.4S, v5.4S, v21.4S
    umlal v0.2D, v5.2S, v11.S[0]
    ldr q24, [sp, #416]
    ldr d9, [sp, #816]
    umlal2 v0.2D, v19.4S, v11.S[1]
    ldr d25, [sp, #808]
    ldr q23, [sp, #432]
    umull2 v28.2D, v6.4S, v10.S[2]
    umull2 v1.2D, v6.4S, v10.S[0]
    umlal2 v0.2D, v2.4S, v4.S[2]
    umlal v28.2D, v14.2S, v10.S[3]
    umlal v1.2D, v14.2S, v10.S[1]
    umlal v1.2D, v6.2S, v10.S[2]
    umlal2 v1.2D, v20.4S, v10.S[3]
    sub v19.2D, v0.2D, v18.2D
    umlal2 v1.2D, v5.4S, v11.S[0]
    umlal v1.2D, v20.2S, v11.S[1]
    umlal v1.2D, v5.2S, v11.S[2]
    umlal2 v1.2D, v7.4S, v4.S[3]
    umlal v19.2D, v25.2S, v22.2S
    umlal v28.2D, v6.2S, v11.S[0]
    umlal2 v28.2D, v20.4S, v11.S[1]
    sub v1.2D, v1.2D, v24.2D
    umlal2 v28.2D, v5.4S, v11.S[2]
    umlal v28.2D, v20.2S, v11.S[3]
    umov x19, v19.d[0]
    umov x12, v19.d[1]
    umlal v28.2D, v3.2S, v5.S[0]
    umlal v1.2D, v9.2S, v22.2S
    add x11, x19, x11
    add x19, x12, x11, lsr       #29
    and x23, x11, #0x1fffffff
    umull2 v0.2D, v6.4S, v11.S[0]
    sub v2.2D, v28.2D, v23.2D
    bfi x23, x19, #29, #29
    lsr x12, x19, #29
    lsr x11, x23, #30
    orr x10, x10, x23, lsl       #34
    umov x21, v1.d[0]
    umlal v0.2D, v14.2S, v11.S[1]
    umlal v2.2D, v30.2S, v22.2S
    umov x13, v1.d[1]
    add x12, x21, x12
    umlal v0.2D, v6.2S, v11.S[2]
    add x13, x13, x12, lsr       #29
    and x19, x12, #0x1fffffff
    umlal2 v0.2D, v20.4S, v11.S[3]
    umlal2 v0.2D, v5.4S, v12.S[0]
    bfi x19, x13, #29, #29
    umov x21, v2.d[0]
    umov x14, v2.d[1]
    orr x11, x11, x19, lsl       #28
    lsr x12, x19, #36
    lsr x13, x13, #29
    add x13, x21, x13
    add x19, x14, x13, lsr       #29
    and x13, x13, #0x1fffffff
    bfi x13, x19, #29, #29
    lsr x14, x19, #29
    orr x12, x12, x13, lsl       #22
    lsr x13, x13, #42
    ushl v1.4S, v20.4S, v21.4S
    umlal v0.2D, v1.2S, v5.S[1]
    umull2 v15.2D, v6.4S, v11.S[2]
    ushl v23.4S, v6.4S, v21.4S
    ldr d19, [sp, #856]
    ldr q2, [sp, #448]
    umull2 v4.2D, v6.4S, v12.S[2]
    ushl v25.4S, v14.4S, v21.4S
    ldr q30, [sp, #512]
    ldr q10, [sp, #496]
    ldr d24, [sp, #848]
    ldr d7, [sp, #840]
    umull2 v31.2D, v6.4S, v12.S[0]
    umlal v15.2D, v14.2S, v11.S[3]
    ldr q18, [sp, #480]
    ldr d9, [sp, #832]
    sub v0.2D, v0.2D, v2.2D
    umlal v15.2D, v6.2S, v12.S[0]
    ldr q21, [sp, #464]
    umlal2 v15.2D, v20.4S, v12.S[1]
    umlal2 v15.2D, v3.4S, v5.S[2]
    umlal v0.2D, v9.2S, v22.2S
    ldr q9, [sp, #528]
    umlal v31.2D, v14.2S, v12.S[1]
    umlal v31.2D, v6.2S, v12.S[2]
    sub v2.2D, v15.2D, v21.2D
    umlal2 v31.2D, v1.4S, v5.S[3]
    umull2 v21.2D, v23.4S, v6.S[2]
    umov x19, v0.d[0]
    umov x15, v0.d[1]
    umlal v2.2D, v7.2S, v22.2S
    add x14, x19, x14
    umlal v4.2D, v14.2S, v12.S[3]
    umlal v4.2D, v23.2S, v6.S[0]
    sub v12.2D, v31.2D, v18.2D
    and x23, x14, #0x1fffffff
    add x19, x15, x14, lsr       #29
    sub v1.2D, v21.2D, v9.2D
    umull2 v13.2D, v6.4S, v13.S[0]
    umlal v12.2D, v24.2S, v22.2S
    lsr x15, x19, #29
    bfi x23, x19, #29, #29
    umov x16, v2.d[0]
    umov x19, v2.d[1]
    lsr x14, x23, #48
    orr x13, x13, x23, lsl       #16
    add x15, x16, x15
    sub v0.2D, v4.2D, v10.2D
    umlal v13.2D, v25.2S, v6.S[1]
    and x23, x15, #0x1fffffff
    add x15, x19, x15, lsr       #29
    umlal v0.2D, v19.2S, v22.2S
    umov x17, v12.d[0]
    umov x19, v12.d[1]
    lsr x16, x15, #29
    bfi x23, x15, #29, #29
    sub v2.2D, v13.2D, v30.2D
    lsr x15, x23, #54
    add x16, x17, x16
    add x19, x19, x16, lsr       #29
    and x16, x16, #0x1fffffff
    orr x14, x14, x23, lsl       #10
    lsr x17, x19, #29
    bfi x16, x19, #29, #29
    orr x15, x15, x16, lsl       #4
    umov x16, v0.d[0]
    add x16, x16, x17
    umov x17, v0.d[1]
    add x17, x17, x16, lsr     #29
    extr x21, x10, x9, #14
    umov x20, v1.d[0]
    and x16, x16, #0x1fffffff
    ldr d18, [sp, #864]
    extr x23, x13, x12, #14
    bfi x16, x17, #29, #29
    orr x15, x15, x16, lsl       #62
    extr x13, x14, x13, #14
    extr x22, x7, x6, #14
    lsr x17, x17, #29
    umlal v2.2D, v18.2S, v22.2S
    extr x7, x8, x7, #14
    extr x14, x15, x14, #14
    extr x8, x9, x8, #14
    and x3, x22, x7
    extr x24, x12, x11, #14
    umov x19, v2.d[0]
    extr x10, x11, x10, #14
    and x3, x3, x8
    umov x9, v2.d[1]
    lsr x16, x16, #2
    add x17, x19, x17
    and x3, x3, x21
    and x19, x6, #0x3fff
    add x6, x9, x17, lsr       #29
    and x3, x3, x10
    mul x5, x19, x5
    and x3, x3, x24
    and x9, x17, #0x1fffffff
    and x3, x3, x23
    lsr x11, x6, #29
    bfi x9, x6, #29, #29
    orr x12, x16, x9, lsl       #56
    lsr x17, x9, #8
    add x11, x20, x11
    orr x17, x17, x11, lsl       #50
    extr x16, x17, x12, #14
    extr x15, x12, x15, #14
    lsr x19, x11, #14
    extr x17, x19, x17, #14
    and x3, x3, x13
    and x3, x3, x14
    and x3, x3, x15
    add x5, x17, x5, lsl       #36
    and x3, x3, x16
    adds x3, x3, #1
    movz x3, #2624, lsl #48
    adc x4, x5, xzr
    subs x4, x4, x3
    csel x5, x4, x5, cs
    adcs x6, x22, xzr
    str x6, [x0, #96]
    adcs x6, x7, xzr
    str x6, [x0, #104]
    adcs x6, x8, xzr
    adcs x7, x21, xzr
    str x6, [x0, #112]
    str x7, [x0, #120]
    adcs x6, x10, xzr
    str x6, [x0, #128]
    adcs x6, x24, xzr
    str x6, [x0, #136]
    adcs x6, x23, xzr
    str x6, [x0, #144]
    adcs x6, x13, xzr
    str x6, [x0, #152]
    adcs x6, x14, xzr
    str x6, [x0, #160]
    adcs x6, x15, xzr
    str x6, [x0, #168]
    adc x6, x16, xzr
    str x6, [x0, #176]
    str x5, [x0, #184]
    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp d8, d9, [sp, #48]
    ldp d10, d11, [sp, #64]
    ldp d12, d13, [sp, #80]
    ldp d14, d15, [sp, #96]
    add sp, sp, #880
    ret
#if defined(__ELF__)
.size CDECL(fp2_sqr), .-CDECL(fp2_sqr)
#endif

# MIKE

This library is a C implementation of MIKE.

## EvolveMul on Arm64

This branch adds opt-in [EvolveMul](https://github.com/cheng-wei-huang0612/EvolveMul)
assembly for `fp_mul`, `fp_sqr`, `fp2_mul`, and `fp2_sqr` across all six primes.
The kernels target Cortex-A76 and use MIKE's per-prime symbols, 64-bit limbs,
and canonical Montgomery representation. Each function in
`src/gf/sat64/<prime>/arm64/evolvemul/fp_asm.S` records its source archive
and SHA-256 digest.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DMIKE_BUILD_TYPE=arm64 \
    -DMIKE_PRIME_CHOICE=fast -DMIKE_USE_EVOLVEMUL=ON
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

Set `MIKE_PRIME_CHOICE=conservative` for the other three primes.
`MIKE_USE_EVOLVEMUL` defaults to `OFF`, which selects the original Arm64
assembly. Both configurations expose the same C API.

### Raspberry Pi 5 comparison

Arrows show the original Arm64 backend from `6057473` (`OFF`) → EvolveMul (`ON`).
Speedup is the ratio of median cycles per call. The API table reports millions
of user-mode cycles and elapsed milliseconds per call.

| Prime | Keypair M cycles | Keypair ms | Speedup | Exchange M cycles | Exchange ms | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `p308_633` | 6.86 → 3.30 | 2.86 → 1.38 | 2.08× | 59.27 → 32.46 | 24.71 → 13.53 | 1.83× |
| `p374_117` | 16.50 → 8.27 | 6.88 → 3.45 | 1.99× | 139.84 → 73.29 | 58.30 → 30.55 | 1.91× |
| `p474_593` | 25.12 → 10.20 | 10.47 → 4.25 | 2.46× | 213.76 → 102.10 | 89.11 → 42.56 | 2.09× |
| `p566_77` | 55.44 → 23.90 | 23.11 → 9.96 | 2.32× | 465.26 → 226.96 | 193.96 → 94.61 | 2.05× |
| `p628_317` | 52.49 → 21.84 | 21.88 → 9.10 | 2.40× | 438.00 → 204.42 | 182.61 → 85.22 | 2.14× |
| `p758_41` | 132.02 → 51.73 | 55.04 → 21.57 | 2.55× | 1068.62 → 469.27 | 445.49 → 195.65 | 2.28× |

Both builds use the same 32 deterministic operand sets for the field operations.
Entries show cycles per call and speedup.

| Prime | `fp_mul` | `fp_sqr` | `fp2_mul` | `fp2_sqr` |
| --- | ---: | ---: | ---: | ---: |
| `p308_633` | 219.9 → 103.2 (2.13×) | 218.4 → 81.6 (2.68×) | 673.1 → 297.9 (2.26×) | 441.6 → 204.4 (2.16×) |
| `p374_117` | 304.4 → 146.1 (2.08×) | 303.5 → 90.9 (3.34×) | 929.4 → 430.5 (2.16×) | 611.3 → 289.9 (2.11×) |
| `p474_593` | 505.5 → 224.0 (2.26×) | 505.6 → 131.2 (3.85×) | 1574.4 → 583.4 (2.70×) | 1030.3 → 401.3 (2.57×) |
| `p566_77` | 641.8 → 298.6 (2.15×) | 644.1 → 178.4 (3.61×) | 1968.0 → 815.4 (2.41×) | 1292.2 → 475.8 (2.72×) |
| `p628_317` | 781.7 → 346.0 (2.26×) | 781.8 → 215.2 (3.63×) | 2396.9 → 950.9 (2.52×) | 1578.9 → 577.6 (2.73×) |
| `p758_41` | 1107.2 → 466.8 (2.37×) | 1108.5 → 285.4 (3.88×) | 3380.5 → 1246.0 (2.71×) | 2233.7 → 822.7 (2.72×) |

The measurements used a Raspberry Pi 5 Model B (Cortex-A76, CPU 3, 2.4 GHz,
performance governor), GCC 14.2.0 and a Release build with LTO. The
[Linux benchmark](test/benchmark_pmu.c) reads a pinned `perf_event_open`
hardware counter and `CLOCK_MONOTONIC_RAW`. It takes the median of 21
samples after one warm-up sample, independently for cycles and elapsed time.
Each field sample batches 32,768 calls with disjoint inputs and output.
Each API sample times two key generations with the system RNG, then times
both directions of the exchange. The benchmark compares the resulting shared
secrets outside the timed region. The measurements include call and loop
overhead.

Both builds passed all 48 CTest cases. For each prime, three pairs of seeded
keys produced matching public keys, secret keys and shared secrets across the
two builds. The 24 integrated functions matched the original EvolveMul machine
code byte for byte and passed 1,709,856 arithmetic and ABI checks in total.

To reproduce the comparison on AArch64 Linux with user-mode PMU access, run

```sh
set -eu
for group in fast conservative; do
    for mode in OFF ON; do
        build="build-$group-$mode"
        cmake -S . -B "$build" -DCMAKE_BUILD_TYPE=Release -DMIKE_BUILD_TYPE=arm64 \
            -DMIKE_PRIME_CHOICE="$group" -DMIKE_USE_EVOLVEMUL="$mode"
        cmake --build "$build" -j4 --target benchmark_pmu
    done
    for before in "build-$group-OFF"/test/benchmark_pmu_p*; do
        name=${before##*/}
        echo "$name OFF"
        taskset -c 3 "$before"
        echo "$name ON"
        taskset -c 3 "build-$group-ON/test/$name"
    done
done
```

## Requirements

- CMake (version 3.13 or later)
- C11-compatible compiler


## Build

For a generic build
```
$ mkdir -p build
$ cd build
$ cmake -DMIKE_BUILD_TYPE=ref -DMIKE_PRIME_CHOICE=fast ..
$ make
$ make test
```

An optimized executable with debug code and assertions disabled can be built
replacing the `cmake` command above by
```
cmake -DMIKE_BUILD_TYPE=ref -DMIKE_PRIME_CHOICE=<fast/conservative> -DCMAKE_BUILD_TYPE=Release ..
```

## Build options

CMake build options can be specified with `-D<BUILD_OPTION>=<VALUE>`.

### MIKE_BUILD_TYPE

Specifies the build type for which MIKE is built. The currently supported values are:
- `ref`: builds the plain reference implementation (pure C).
- `broadwell`: builds an additional assembly optimized implementation targeting the Intel Broadwell architecture (and later). The optimizations are applied to the finite field arithmetic.
- `arm64`: builds an additional assembly optimized implementation targeting the ARM 64 architecture (and later). The optimizations are applied to the finite field arithmetic.

### MIKE_PRIME_CHOICE

Specifies if fast or conservative primes should be chosen to reach NIST security levels I, III, V. The currently supported values are:
- `fast`: for primes `p308_633`, `p474_593` and `p628_317` for NIST levels I, III and V respectively.
- `conservative`: for primes `p374_117`, `p566_77` and `p758_41` for NIST levels I, III and V respectively.

where `pf_c` denotes a prime of the form $c\cdot 2^f-1$. 

### CMAKE_BUILD_TYPE

Can be used to specify special build types. The options are:

- `Release`: Builds with optimizations enabled and assertions disabled.
- `Debug`: Builds with debug symbols.
- `ASAN`: Builds with AddressSanitizer memory error detector.
- `UBSAN`: Builds with UndefinedBehaviorSanitizer for undefined behavior detection.

The default build type uses the flags `-O2 -Wstrict-prototypes -Wno-error=strict-prototypes -fvisibility=hidden -Wno-error=implicit-function-declaration -Wno-error=attributes`. (Notice that assertions remain enabled in this configuration, which harms performance.)


## Pre-computation

Finite field arithmetic in pure C (`ref`) and in ASM (`broadwell`, `arm64`), constants from `src/precomp` and MIKE namespace can be generated from the `scripts` directory. We refer to the file `script/README.md` for detailed instructions. 

For each prime parameter, a synthetic description of the parameter set is provided in `src/precomp/ref/.../mike_parameters.txt`.

## Test

In the build directory, run `make test` or `ctest`.

The test harness consists of the following units:

- Self-tests: `MIKE_test_scheme_<pe_c>` - runs random self-tests (key generation & key exchange).
- Sub-library specific unit-tests.

Note that, `ctest` has a default timeout of 1500s, which is applied to all tests. To override the default timeout, run
`ctest --timeout <seconds>`.


## Benchmarks

A benchmarking suite is built and can be executed with the following command:
```
test/benchmark_<pe_c> [--iterations=<iterations>]
```
where `<pe_c>` specifies the MIKE parameter set and `<iterations>` is the
number of iterations used for benchmarking; if the `--iterations` option is omitted, a default of 100 iterations is used.

The benchmarks profile the key generation and key exchange functions. The results are reported in CPU cycles if available on the host platform, and timing in nanoseconds otherwise.

## Project Structure

The source code consists of a number of sub-libraries used to implement the
final MIKE library:
- `common`: common code for hash function, seed expansion, PRNG, memory handling.
- `gf`: GF(p^2) and GF(p) arithmetic.
- `ec`: elliptic curves, dim1 isogenies and pairings. Everything that is purely defined using GF(p^2) arithmetic.
- `precomp`: constants and precomputed values.
- `theta`: dimension 2 and 4 abelian varieties and their generic isogenies in the theta model. Everything that is purely defined using GF(p) arithmetic.
- `weil`: gluing, invariant, mike's basis generation. Everything requiring both GF(p) and GF(p^2) and highly specific to the mike key exchange.  
- `nike`: code for the key generation and exchange protocols.


## Acknowledgements

- The general infrastructure of this project is inherited from [SQIsign](https://github.com/SQIsign/the-sqisign).

- The ec module implementation of the (`src/ec`) is a modification from the ec module of [qt-Pegasis-Fp](https://github.com/Pierrick-Dartois/qt-pegasis-Fp/tree/main) and the isogeny code and normalization of the latest version of [SQIsign](https://github.com/SQIsign/the-sqisign). 


- The reference implementation for finite field arithemtic (i.e., `src/gf/ref`)
was generated using [modarith](https://github.com/mcarrickscott/modarith) by
Michael Scott.


## License

MIKE is licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Third party code is used in some files:

- `src/gf/sat64/*/arm64/evolvemul/fp_asm.S` uses the [EvolveMul MIT license](src/gf/sat64/LICENSE.EvolveMul), copyright 2026 Cesare Huang.
- `src/common/aes_c.c`; MIT: "Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>"
- `src/common/fips202.c`: CC0: Copyright (c) 2023, the PQClean team
- `src/common/randombytes_system.c`: MIT: Copyright (c) 2017 Daan Sprenkels <hello@dsprenkels.com>
- `src/common/broadwell/{aes_ni.c, vaes256_key_expansion.S}`: Apache-2.0: Copyright 2019 Amazon.com, Inc.
- `src/common/broadwell/ctr_drbg.c`: ISC: Copyright (c) 2017, Google Inc.

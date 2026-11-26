<div align="center">

# Falcon-512 ASIC

**Falcon-512 post-quantum signatures in hardware: key generation, signing, and verification on one shared datapath.**
**The output is byte-exact against the official NIST Round-3 KATs, and the timing does not depend on secret data.**

![standard](https://img.shields.io/badge/standard-Falcon--512%20%2F%20NIST%20Round--3-blue)
![KAT](https://img.shields.io/badge/KAT-100%2F100%20keygen%20%7C%20sign%20%7C%20verify-brightgreen)
![CT](https://img.shields.io/badge/constant--time-verified%20in%20simulation-brightgreen)
![HDL](https://img.shields.io/badge/HDL-Verilog--2005-orange)
![target](https://img.shields.io/badge/target-SCL180%20ASIC%20(in%20progress)-yellow)

</div>

---

## Contents

- [What this is](#what-this-is)
- [Highlights](#highlights)
- [Architecture](#architecture)
- [Host interface](#host-interface)
- [Verification results](#verification-results)
- [Constant-time evidence](#constant-time-evidence)
- [Area and implementation](#area-and-implementation)
- [Repository layout](#repository-layout)
- [Running it](#running-it)
- [Sign-off status and roadmap](#sign-off-status-and-roadmap)
- [Limitations](#limitations)
- [References](#references)

---

## What this is

[Falcon](https://falcon-sign.info/) is a lattice-based signature scheme selected by NIST for
post-quantum standardisation (FIPS 206, FN-DSA). It is notoriously hard to build in hardware:

- **Key generation** solves the NTRU equation `fG - gF = q` with exact big-integer arithmetic over
  a tower of field norms (numbers up to ~10,000 bits), plus floating-point Babai reduction.
- **Signing** runs fast-Fourier sampling (ffSampling) over a tree of `fpr` (IEEE-754 double)
  values with a discrete Gaussian sampler. To reproduce the reference output it must match the
  reference's *integer-emulated* floating point bit for bit.
- **Verification** is NTT-based polynomial arithmetic modulo `q = 12289` plus SHAKE256 hashing.

This repository has a full RTL implementation of all three operations in plain Verilog-2005:

- The results match the unmodified NIST Round-3 reference (`falcon512int`) byte for byte on all
  100 entries of the official `falcon512-KAT.rsp`.
- The design is being taken to a 180 nm ASIC (SCL180, 5 × 5 mm die).

## Highlights

| | |
|---|---|
| **Byte-exact** | 100/100 public and secret keys, 100/100 signatures, and 100/100 verifications against the official KAT, through the single chip-level top. |
| **One shared datapath** | Keygen, sign, and verify share one SHAKE256, one FP ALU, one FFT engine with its RAM, and one NTT engine. This reduced the logic from 10.1 mm² (three separate blocks) to 6.1 mm² of cell area. |
| **Constant time** | The cycle count of every operation is a fixed function of public data and of the rejection-loop counts the algorithm defines (the same loops the reference has). This was measured exactly in simulation, not estimated. |
| **Exact FP** | `fpr_alu` is a bit-exact port of the reference integer-emulated `fpr.c` (add, sub, mul, div, sqrt, rint, floor, trunc, expm_p63, ...). It was checked on 43,504 vectors, and every operation has a fixed latency. |
| **Program-driven keygen** | The NTRU solver runs as a fixed 4,287-command program, generated from and cross-checked against the reference on 1,100 seeds. It is stored as a compressed hard-wired ROM (58 bits per command plus a 490-entry constant pool, about 0.2 mm²). |
| **ASIC-clean RTL** | No `$readmemh`, no `initial` blocks, and no hierarchical references in the synthesizable code. All ROMs are generated as case functions. |

## Architecture

```mermaid
flowchart LR
    subgraph HOST["Host"]
        IN["in_data[7:0]<br/>valid / ready"]
        OUT["out_data[7:0]<br/>valid / ready / last"]
    end

    subgraph TOP["falcon512_top"]
        FR["Input framer<br/>mode, lengths, phases"]
        FIFO["Keygen output FIFO<br/>16 B, back-pressure"]

        subgraph CORES["Operation cores (one active at a time)"]
            KG["keygen_core<br/>Gaussian f,g · NTRU solver<br/>zint engine · Bezout unit<br/>compute_h · pk/sk encode"]
            SG["sign_core<br/>sk decode · complete_g<br/>ffSampling · SamplerZ<br/>ChaCha20 PRNG · compress"]
            VF["verify_core<br/>pk decode · decompress<br/>NTT check · norm bound"]
        end

        subgraph UNITS["Shared units (muxed by mode)"]
            SH["SHAKE256<br/>Keccak-f1600"]
            FPC["fp_cluster<br/>fpoly_engine + fpr_alu<br/>4.6K x 64 fp RAM"]
            NTT["ntt_engine<br/>q = 12289, n = 512"]
        end
    end

    IN --> FR --> KG & SG & VF
    KG --> FIFO --> OUT
    SG --> OUT
    KG & SG & VF <--> SH
    KG & SG <--> FPC
    KG & SG & VF <--> NTT
```

| Block | Role |
|---|---|
| `shake256_core` / `keccak_f1600` | SHAKE256 absorb/squeeze. Used for keygen seed expansion, HashToPoint, and the signing-PRNG seed. |
| `fp_cluster` | `fpoly_engine` (FFT-domain kernels: FFT/iFFT, split/merge, LDL, mul/adj/autoadj, leaf sampling) with its fp RAM, plus the shared `fpr_alu`. A second requester (SamplerZ in signing, the bridge kernels in keygen) shares the ALU. |
| `ntt_engine` | Forward/inverse NTT and pointwise multiply mod 12289. Used by verify, by `complete_g` (G = (q + gF)/f), and by `compute_h` (h = g/f). |
| `zint_engine` + `zbez_unit` | Keygen big-integer kernels: convolutions, Babai `sub_scaled`, mod-p reduction, and the binary extended GCD (Bezout) at the deepest level. |
| `samplerz_nist` + `prng_chacha` | Discrete Gaussian sampler and the ChaCha20 PRNG. Both are bit-exact with `sign.c` / `rng.c`; the PRNG is double-buffered for constant time. |

Each operation core is a `*_core` module with the shared units as ports. The original
per-block tops (`falcon_keygen_nist`, `falcon_sign_nist`, `falcon_verify_nist_top`) are kept as
thin wrappers (core plus their own units), so each operation can still be simulated and
synthesised on its own.

## Host interface

One byte stream in and one byte stream out, both valid/ready. Pulse `start` with `mode` set
while `busy = 0`.

| `mode` | Input stream | Output stream | Result |
|---|---|---|---|
| `0` keygen | seed (48 B) | pk (897 B: `0x09 ‖ h`) then sk (1281 B: `0x59 ‖ f ‖ g ‖ F`) | `ok = 1` |
| `1` sign | sk (1281 B) ‖ nonce (40 B) ‖ msg_len (2 B, big-endian, ≥ 1) ‖ msg ‖ sign seed (48 B) | signature `0x39 ‖ nonce ‖ comp(s2)`, `out_last` on the final byte | `ok`, `err` |
| `2` verify | pk (897 B) ‖ sig_len (2 B, ≥ 42) ‖ sig ‖ msg_len (2 B, ≥ 1) ‖ msg | none | `ok` = signature valid |

`done` pulses once at the end. `err`: 1 = sk encoding, 2 = G computation, 3 = compression,
4 = bad length field. On a length error the cores and units are reset, so the next operation
starts cleanly. The nonce and seeds come from the host, as in the NIST KAT harness; a
production chip would add an on-chip TRNG.

## Verification results

All results come from Vivado XSim 2026.1. They are compared against golden data from the
unmodified Round-3 reference; the AES-CTR DRBG of the NIST harness is replayed to recover each
KAT entry's seeds and nonce.

**Chip-level top (`falcon512_top`):** 414 / 414 checks pass.
[`results/kat/topall_*.sim.log`](results/kat) covers all 100 KAT entries. The host inserts
random input gaps and output stalls throughout.

| Check | Result | Cycles (min / avg / max, including byte streaming) |
|---|---|---|
| keygen: pk + sk byte-exact | 100 / 100 | 9.79M / 10.85M / 15.40M |
| sign: signature byte-exact | 100 / 100 | 2.22M / 2.25M / 2.29M |
| verify: valid signature accepted | 100 / 100 | 24.6k / 28.4k / 32.2k |
| verify: tampered message rejected | 100 / 100 | – |
| framing error (msg_len = 0), then a good verify | 7 / 7 | – |

At 100 MHz that is about 108 ms per key, about 22.5 ms per signature, and about 0.28 ms per
verification.

**Unit and trace benches** (quick regression, [`results/kat/quick_regression_summary.txt`](results/kat/quick_regression_summary.txt)):

| Bench | Result |
|---|---|
| verify KAT incl. 407 tampered signature/nonce/msg/pk and bad-encoding rejects | 507 / 507 |
| `fpr_alu` vs reference `fpr.c` | 43,504 vectors, 0 fail; fixed latency per op |
| `prng_chacha` vs `rng.c` | 4,000 ops, 0 fail, 0 refill stalls |
| `samplerz_nist` vs reference SamplerZ | 3,000 samples, 0 fail |
| `fpoly_engine` signing trace | all 9,258 kernel commands bit-exact |
| keygen solver trace | all 4,269 solver commands bit-exact |
| signature decompression edge cases | 30 / 30 |

## Constant-time evidence

The goal is that no operation's cycle count depends on secret data, except through the
rejection loops that Falcon itself specifies. Testbench monitors (`-d CT_MON`) count cycles
per phase, and the counts are fitted exactly:

| Component | Measured timing | Data |
|---|---|---|
| `fpr_alu` | one fixed latency per operation (9 cycles; div 57, sqrt 56, expm 110) | [`fpr_alu_latency.log`](results/constant_time/fpr_alu_latency.log) |
| SamplerZ | `61 + 311 × attempts` cycles, zero residual over 3,000 calls | [`ct_samplerz.txt`](results/constant_time/ct_samplerz.txt) |
| Signing (secret path) | `1,689,423 + 311 × SamplerZ attempts`, zero residual over all 100 KAT | [`ct_sign_*.txt`](results/constant_time) |
| Keygen (accepted key) | identical total (9,777,710 cycles) and identical per-command cycles for all 4,287 solver commands across keys | [`ct_kg_*.txt`](results/constant_time) |

Getting there required two RTL changes:

1. **BerExp padding.** The lazy byte comparison in BerExp now idles for the bytes it skips. The
   PRNG byte stream is unchanged, so the output stays bit-exact.
2. **Double-buffered ChaCha20 PRNG.** The next 512-byte block is generated in the background, so a
   refill never stalls a request.

What still varies is exactly what the algorithm and the reference vary: the number of SamplerZ
attempts, signing restarts, and rejected keygen candidates. Only public data (message length,
compressed signature length) affects the rest. Masking and power-analysis resistance are out of
scope.

## Area and implementation

**ASIC: SCL180 (fs120 standard cells, slow corner), Yosys + ABC estimate.** RAMs of 64 words or
more are counted separately as SRAM macros. Data: [`results/area`](results/area).

| Configuration | Cells | Cell area |
|---|---|---|
| verify + sign + keygen as three separate blocks | 395k | 10.1 mm² |
| **`falcon512_top` (shared units)** | **244k** | **6.1 mm²** (~8.7 mm² placed at 70 %) |
| all hard-wired ROMs (solver program and pool, FFT roots, NTT twiddles) | 10.9k | 0.20 mm² |

Memory planning:

- The keygen big-integer RAM was liveness-packed from 32K to 8K words, which maps to two
  DP SRAM 4096x32 cuts (3.2 mm²).
- The fp RAM is 4,608 × 64 (SP SRAM 4096x72 + 3 × SP SRAM 512x24, 1.8 mm²).
- The remaining ~25 small arrays are being mapped to SRAM cuts next (see the roadmap).

**FPGA: Xilinx Artix-7 xc7a100t-2 (ChipWhisperer CW305), out-of-context place and route at
100 MHz, per block.** These numbers are from an earlier RTL revision, before the constant-time,
memory, and unified-top changes. Data: [`results/fpga_ooc`](results/fpga_ooc).

| Block | Routed WNS | LUT | FF | BRAM36/18 | DSP |
|---|---|---|---|---|---|
| verify | +0.205 ns | 9.7k | 4.8k | 0 / 4 | 8 |
| sign | 0.000 ns | 37.8k | 16.1k | 16 / 10 | 53 |
| keygen | +0.004 ns | 41.0k | 14.0k | 48 / 6 | 114 |

## Repository layout

```
src/
  falcon512_top.v          chip-level top: framer, shared units, mode muxing, output FIFO
  common/                  shake256_core, keccak_f1600, ntt_engine, hash_to_point, fp_cluster,
                           generated case-ROMs (rom_*.vh)
  keygen_nist/             keygen core, NTRU solver (kg_solver, zint_engine, zbez_unit), compute_h
  sign_nist/               sign core, fpoly_engine, fpr_alu, samplerz_nist, prng_chacha, complete_g
  verify/                  verify core, pk_decode, sig_decompress
sim/
  top/                     tb_falcon512_top: all modes through the chip interface
  keygen/ sign/ verify/    per-block KAT benches, unit benches, trace benches, vectors
  kat/                     the 100 official KAT entries, unpacked (seeds, pk, sk, msg, sig)
  ref/                     reference RTL models used by the differential benches
  filelists/               one .f per bench
mem/                       source ROM images (solver program, FFT roots, NTT twiddles)
scripts/
  xsim.sh                  generic XSim runner (compile, elaborate, run, PASS/FAIL)
  run_regression.sh        quick (~10 min) / full regression
  gen_roms.py              mem/*.mem -> synthesizable case-ROM functions (round-trip checked)
  ref/                     C golden-model generators built against the NIST reference
  synth/                   Vivado OOC synthesis + place and route
  asic/asic_area.sh        Yosys + ABC area estimate on SCL180 (PDK not included)
results/                   committed evidence: KAT logs, constant-time data, area and timing reports
docs/legacy_diagrams/      draw.io diagrams of the earlier (pre-Round-3-rewrite) blocks
FALCON512_SIGNOFF.md       ASIC sign-off gates, area plan, architecture decisions
FALCON512_STATUS.md        detailed KAT / implementation status
```

## Running it

Requirements:

- Vivado 2026.1 (XSim) for simulation.
- Yosys for the ASIC estimate.
- gcc plus the [Falcon Round-3 package](https://falcon-sign.info/) only if you want to regenerate
  golden data.

All commands run from the repository root in bash (Git Bash / MSYS2 on Windows).

```bash
# quick regression: unit benches + verify KAT 0-99 + sign/keygen KAT entry 0 (~10 min)
bash scripts/run_regression.sh            # summary -> build/xsim/regression_summary.txt

# all three operations through the chip-level top
bash scripts/xsim.sh tb_falcon512_top sim/filelists/top_kat.f top "ALL PASS" -- FIRST=0 LAST=9 MODES=7
#   MODES: bit0 keygen, bit1 sign, bit2 verify   (~23 min per KAT entry with all modes)

# per-block KAT benches with the constant-time monitors
XVLOG_OPTS="-d CT_MON" bash scripts/xsim.sh tb_sign_kat   sim/filelists/sign_kat.f   sg "ALL PASS" -- FIRST=0 LAST=99
XVLOG_OPTS="-d CT_MON" bash scripts/xsim.sh tb_keygen_kat sim/filelists/keygen_kat.f kg "ALL PASS" -- FIRST=0 LAST=6

# regenerate the case-ROMs after changing mem/*.mem
python scripts/gen_roms.py

# keygen solver program: rebuild and self-check against the reference (1,100 seeds)
bash scripts/ref/build_ref.sh keygen_prog
KG_GARBAGE=1 <build>/keygen_prog.exe x 1000

# FPGA out-of-context place and route (xc7a100t, 100 MHz)
bash scripts/synth/run_synth.sh all 10.0 impl

# ASIC area estimate (needs the SCL180 liberty, not distributed here)
SCL_LIB=/path/to/tsl18fs120_scl_ss.lib bash scripts/asic/asic_area.sh falcon512_top
```

> **Tip:** keygen dominates simulation time (15–25 min per KAT entry in XSim). Split long runs into
> parallel `FIRST..LAST` chunks.

## Sign-off status and roadmap

The full gate definitions are in [`FALCON512_SIGNOFF.md`](FALCON512_SIGNOFF.md).

| Gate | Status |
|---|---|
| G1 functional: 100/100 KAT for all three operations | ✅ through the chip-level top |
| G2 RTL hygiene: lint, no sim-only constructs | 🟡 sim-only constructs removed; lint warning review open |
| G3 constant time | ✅ sign and keygen (measured, see above) |
| G4 ASIC memories: SRAM cut mapping | 🟡 big RAMs packed and planned; small-array mapping next |
| G5 unified top with shared datapaths | ✅ |
| G6 ASIC synthesis at 100 MHz, ≥ 0.5 ns slack, slow corner | ⏳ |
| G7 gate-level simulation | ⏳ |
| G8 place and route (Innovus), DRC/LVS, post-route GLS | ⏳ |
| G9 reset / X-propagation checks | ⏳ |

## Limitations

- **Not yet taped out.** The ASIC numbers above are synthesis estimates, and the SRAM mapping and
  timing closure are still in progress.
- **No side-channel hardening.** Timing is constant, but there is no masking, no power or EM
  countermeasures, and no fault-injection hardening.
- **Falcon-512 only.** `logn = 9`; the solver program and memory sizing are specific to it.
- **Host-supplied randomness.** Seeds and nonces come from the host, matching the KAT harness;
  there is no on-chip TRNG yet.
- **Proprietary PDK not included.** SCL180 PDK files and SRAM models are licensed and are not
  included in this repository.

## References

- T. Prest et al., *Falcon: Fast-Fourier Lattice-based Compact Signatures over NTRU*, specification
  v1.2 (NIST PQC Round 3), 2020. <https://falcon-sign.info/>
- NIST, *FIPS 206 (draft): FN-DSA*.
- T. Pornin, *Falcon reference implementation* (`falcon512int`), Round-3 package.
- J. Howe, T. Prest, T. Ricosset, M. Rossi, *Isochronous Gaussian Sampling*, PQCrypto 2020.

---

<div align="center">

**Author:** Nithesh VH, B.Tech ECE, PES University, Bengaluru

</div>

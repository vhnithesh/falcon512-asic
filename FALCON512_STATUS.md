# Falcon-512 Vivado Status

Target standard: Falcon v1.2 / NIST PQC Round-3 (`falcon512int` reference), which
defines the official `falcon512-KAT.rsp` (100 entries). All RTL simulation is
Vivado XSim 2026.1. C code is used only to build reference models and golden data
from the unmodified Round-3 reference (`D:/eda/falcon_ref/falcon-round3`).
The previous version of this file is kept at `build/FALCON512_STATUS_old.md`.

## KAT results (all 100 official entries)

| Function | RTL top | Result (XSim) | Cycles |
|---|---|---|---|
| Verify | `src/verify/falcon_verify_nist_top.v` | 507/507 checks pass (100 accepts + 407 rejects of tampered sig/nonce/msg/pk and bad encodings) | ~20.7k after the last input byte |
| Sign | `src/sign_nist/falcon_sign_nist.v` | 100/100 signatures byte-exact (`sm` of the rsp) | ~2.25M per signature (1 attempt each) |
| Keygen | `src/keygen_nist/falcon_keygen_nist.v` | 100/100 pk (897 B) and sk (1281 B) byte-exact | ~9.8M-15.4M per key (avg 10.8M over the 100 KAT seeds) |

Logs (current RTL): `build/xsim/verify_kat_norm3.sim.log`, `build/xsim/sign_kat_fin_all.sim.log`,
`build/xsim/keygen_final_all.txt` (100/100), `build/xsim/kg_normpipe.sim.log` (entries 0-3 after the
norm-check pipeline fix of 2026-11-21). Quick regression (2026-11-21): 9/9 PASS, `build/xsim/regression_summary.txt`.

## Implementation (Vivado 2026.1, OOC place+route, xc7a100tftg256-2 = CW305, 10 ns)

| Top | Routed WNS | WHS | LUT | FF | RAMB36/18 | DSP |
|---|---|---|---|---|---|---|
| falcon_verify_nist_top | +0.205 ns | +0.088 | 9.7k | 4.8k | 0/4 | 8 |
| falcon_sign_nist | 0.000 ns (met, no margin) | +0.046 | 37.8k | 16.1k | 16/10 | 53 |
| falcon_keygen_nist | +0.004 ns | +0.059 | 41.0k | 14.0k | 48/6 | 114 |

All routed, 0 unrouted nets. Reproduce: `bash scripts/synth/run_synth.sh all 10.0 impl`
(reports + routed.dcp in build/vivado/syn_<blk>/). Keygen fix: f/g squared-norm check pipelined
(was BRAM->32-bit mul->add, -0.265 ns). The three tops together (~88k LUT) exceed the device (63.4k):
one function per bitstream unless datapaths are shared.

KAT randomness: the NIST harness's AES-CTR DRBG is replayed by `scripts/ref/kat_dump.c`
(100/100 entries reproduce the official rsp), giving per entry the 48-byte keygen seed
and the 40-byte nonce + 48-byte signing seed, which the testbenches feed as inputs.

## Unit / trace qualification

- `fpr_alu` (bit-exact port of the integer-emulated `fpr.c`: add/sub/mul/div/sqrt/rint/floor/trunc/expm_p63...): 43,504 vectors, 0 fail. Mutation check: 3,501 fails.
- `prng_chacha` (rng.c ChaCha20 PRNG): 4,000 ops, 0 fail.
- `samplerz_nist`: matches reference SamplerZ vectors.
- `fpoly_engine` signing trace: all 9,258 kernel commands of KAT attempt 0 bit-exact (hash per command), s2 matches. Re-run after the keygen kernels were added: still passes.
- NTRU solver: `scripts/ref/keygen_prog.c` emits the solver as a fixed 4,291-command program (`mem/kg_rom.mem`). Its C interpreter matches the reference `Zf(keygen)` on 100 KAT + 1,000 random seeds, including with garbage-initialised RAM. RTL `kg_solver` matches the C trace on all 4,273 solve commands of KAT entry 0.
- `sig_decompress`: 25/25 cases vs. a port of the reference `comp_decode`. The pre-fix decoder fails the 64-zero counter-wrap case (accepts an invalid signature).
- Mutation check of the keygen bench (inverted last-coefficient parity rule): FAIL (watchdog), as expected.

## Fixes against the standard (vs. the previous design)

- Verify: added public-key decoding (header 0x09, 14-bit packing, coefficient < q, exact length); signature decompression now rejects magnitudes > 2047 and no longer wraps its 6-bit unary counter.
- Sign: new design. Exact `fpr` arithmetic, ChaCha20 PRNG seeded from SHAKE256, ffSampling over the LDL tree, retry loop, norm bound, compression and the NIST `sm` format. The old `src/sign` design (two-sampler arbitration, no ChaCha20) is not used.
- Keygen: new design. SHAKE256 gaussian sampling (`poly_small_mkgauss`), bound/norm/Gram-Schmidt checks, `h = g/f mod q`, exact big-integer NTRU solver (field norms, binary modular inverse, Babai reduction per depth, depth-1/0 FP rounding) and pk/sk encoding. The old `src/keygen` design is not used.

## Reproduce (from the project root, bash)

    bash scripts/xsim.sh tb_keygen_kat sim/filelists/keygen_kat.f kg "ALL PASS" -- FIRST=0 LAST=99
    bash scripts/xsim.sh tb_sign_kat   sim/filelists/sign_kat.f   sg "ALL PASS" -- FIRST=0 LAST=99
    scripts\run_verify_kat.bat 0 99            (cmd)
    bash scripts/xsim.sh tb_sig_decompress sim/filelists/decomp.f decomp "ALL PASS"
    bash scripts/ref/build_ref.sh <tool>       (reference models; tools in D:/eda/falcon_ref/build)

## Not done / caveats

- Verify runs on the CW305-A100 (2026-12-02): `src/board/cw305_falcon_verify_top.v` (single usb_clk domain,
  routed WNS +0.970 ns @ 10 ns), bench `sim/board/tb_cw305_verify.v` (filelist cw305_verify.f) PASS, host
  `scripts/board/cw305_verify.py` (cw_venv, CW 7.0): 300/300 board cases correct on KAT 0-99 (accept official
  pair, reject 1-bit-tampered signature and message); 22.5k-28.5k cycles start->done, rejects take the
  same cycle count as accepts. Results: results/board/cw305_verify_kat.csv. Build: scripts/board/run_build_cw305_verify.bat.
- CW305 power capture (setup validation only; verify handles no secret): `scripts/board/cw305_sca.py`, 3000 traces x
  25k samples fixed-vs-random message on KAT 0, constant 22,594 cycles. TVLA max|t| 83.6 (message-dependent, expected);
  known-input HW CPA finds message byte 0 (|rho| 0.38). Summary: results/board/sca_v0_analysis.txt (raw traces not committed).
- Sign/keygen: OOC implementation only (not on the board; each ~40k LUT, timing margins ~0 ns; any change needs re-routing).
- Keygen takes ~10-13M cycles (~0.1 s at 100 MHz). Signing takes ~2.25M cycles on a single shared FP ALU.
- `zint_engine` uses 512-word product and 256-word operand buffers and an 8K-word RAM (liveness-packed solver memory map, see FALCON512_SIGNOFF.md); `zinv_unit` supports up to 128 limbs (Falcon-512 needs 106). Sized for Falcon-512 only.
- Fault/side-channel hardening (constant time, masking) is out of scope; the FP ALU follows the constant-time reference structure but this is not verified.

# Falcon-512 ASIC sign-off plan (SCL180)

Decisions (user, 2026-11-21): ASIC only (SCL180, fs120 std cells + SCL SRAM cuts);
one chip top holding keygen + sign + verify with shared datapaths; constant-time
check (no secret-dependent cycle count / control flow inside an operation), no
masking; >= 0.5 ns setup slack at 100 MHz after P&R.

"Perfect" is defined as passing every gate below. Each gate has a script and a
result file. A gate counts as passed only once its result file is newer than the
last RTL edit.

| # | Gate | Tool / method | Status |
|---|------|---------------|--------|
| G1 | Functional: 100/100 KAT keygen, sign, verify (+407 rejects), unit + trace benches | XSim | PASS on per-block tops (2026-11-21) |
| G2 | RTL hygiene: no sim-only constructs in synth RTL ($display/$fflush/initial/$readmemh), no set+reset same-priority regs, no latches/multi-drivers, every lint warning fixed or waived with a reason | Verilator -Wall, Vivado and Yosys warning lists | open |
| G3 | Constant time: per-operation cycle count independent of secrets; only the public / accepted retry loops may vary (keygen candidate rejection, sign attempt restart, SamplerZ rejection as in the reference) | XSim cycle-count study + RTL review of every data-dependent branch | sign PASS (2026-11-21): fpr_alu fixed latency per op (43,504 vectors); SamplerZ = 61 + 311*attempts exactly (3,000 calls) after BerExp padding + double-buffered ChaCha PRNG; sign secret path = 1,689,423 + 311*SamplerZ attempts exactly over all 100 KAT (100/100 byte-exact, 0 PRNG stalls; build/xsim/ct_sign_*.txt, tb -d CT_MON). Keygen PASS (2026-11-21, KAT 0-6, 7/7 byte-exact): accepted candidate takes 9,785,719 cycles from S_CHK to done for every key, and all 4,288 solver commands have identical cycle counts across keys (build/xsim/ct_kg_*.txt); only the number of rejected candidates varies (as in the reference) |
| G4 | ASIC memories: every array >= 1 Kbit mapped to an SCL180 SRAM cut (wrapper with a behavioural model), ROMs as synthesizable logic | KAT re-run with the wrappers | open |
| G5 | Unified top `falcon512_top` (mode select, shared SHAKE256 / NTT / FP ALU / RAMs) | KAT re-run of all three modes through the one top | open |
| G6 | ASIC synthesis at 10 ns, ss corner, >= 0.5 ns slack, SRAM timing from the cut libs | local: Yosys + OpenSTA on tsl18fs120 ss; final: Genus (lab) | open |
| G7 | Gate-level simulation of the synthesized netlist (KAT entries, all modes) | XSim/Icarus netlist sim with SCL cell models | open |
| G8 | P&R: Innovus (lab), setup >= 0.5 ns / hold met at ss/ff, DRC/LVS clean, post-route gate-level sim | lab kit | open |
| G9 | Reset/X: all control state reset, no X reaches outputs after reset (X-prop sim) | XSim | open |

Not covered (out of scope by decision): masking / power-analysis resistance, fault
injection hardening, DFT/scan insertion (done in Genus at the lab if required).

## Area plan (budget: 5x5 mm die, ~18 mm2 core; solver program as hard-wired ROM)

Before packing (Yosys memory inventory, 2026-11-21): zint RAM 32Kx32 (true dual
port), fp RAM 8Kx64, solver ROM 4,288x188 bits, gm ROM 1Kx64 -> ~20+ mm2 of memory.

| Step | Change | Status |
|---|---|---|
| A1 | keygen_prog.c: zint RAM liveness-packed into 8,192 words (depth-0 scratch over dead ZN/ZW, Fa/Ga in place, one t1/t2 buffer); every write range checked < 8192 | DONE 2026-11-21: C model 1100/1100 vs reference (KG_GARBAGE); RTL ZAW 13, ROM 4,287 cmds; solver trace 4,269 cmds 0 fail; keygen KAT 0-6 byte-exact; accepted candidate 9,773,423 cycles for every key, per-command cycles identical (CT holds) |
| A2 | fp RAM: keygen uses 1,792 words; sign writes up to word 4,605 (data-independent layout) -> 4,608 x 64 = SP SRAM 4096x72 + 3x SP SRAM 512x24 (~1.8 mm2) | DECIDED 2026-11-21 (mapping in A4) |
| A3 | Solver ROM compressed (58-bit command + 490-entry p0/p1 pool) and all $readmemh ROMs (kg prog/pool, fpr_gm, NTT twiddles) as case-ROM functions (scripts/gen_roms.py -> src/common/rom_*.vh, round-trip checked) | DONE 2026-11-21: quick regression 9/9 PASS, ntt_diff PASS, keygen KAT 0-4 byte-exact, accepted candidate 9,777,710 cycles for every key, per-command cycles identical; Yosys SCL180 ss: all four ROMs 10,858 cells, 0.198 mm2 cell area |
| A4 | Map: zint -> 2x DP 4096x32, fp -> SP cuts, small arrays -> flops / small cuts; all reads registered | open |

Logic baseline (scripts/asic/asic_area.sh, Yosys + ABC on tsl18fs120 ss, RAMs >= 64
words excluded as macros, 2026-11-21): verify 1.03 mm2 (36.8k cells), sign 4.13 mm2
(158k), keygen 4.95 mm2 (200k) = 10.1 mm2 cell area as three separate blocks -> ~14.5
mm2 placed at 70 % + ~9 mm2 macros: does NOT fit 18 mm2 core. Duplicated units (Vivado
LUT proxy): SHAKE256 x4 (~6k LUT each), fpr_alu x2 (4.7k), fpoly_engine x2 (9-10k,
+ its 4.6Kx64 RAM), NTT x3 (0.7k). Sharing -> ~5.7 mm2 cells (~8.2 placed) + ~6 mm2
macros = ~14-15 mm2: fits.

Unified top measured (same flow, 2026-11-21): falcon512_top 244k cells, 6.11 mm2 cell
area (17.7k flops = 1.17 mm2) -> ~8.7 mm2 placed at 70 %. Macro budget: zint 2x
DP SRAM 4096x32 = 3.16 mm2, fp RAM SP SRAM 4096x72 + 3x SP SRAM 512x24 = 1.83 mm2;
the ~25 small arrays (~171 Kbit: sign kf/kg/kF/kG/hm/s2/sbuf, keygen pf/pg/pF/ph,
complete_g tbuf, prng bufw, zbez 8x128x32 (2 write ports), zint col 256x80, NTT
poly RAMs 2x512x14 (2R2W), verify c_mem/s2_mem) would be ~11 mm2 as flops -> must
be SRAM cuts (~2-3 mm2 as ~20 cuts) and/or shared between modes (never live
together). Estimate: 8.7 + 5.0 + ~2.5 = ~16 mm2 + macro halos vs ~18 mm2 core: tight.
SCL cut ports: A, CE (clk), WEB, OEB, CSB, I, O; clk->q ~3.3-4.75 ns at ss, so a
cut output feeding logic leaves ~5 ns at 100 MHz (pipelining in G6).

## G5 unified top -- architecture

- Cores without units: sign_core, keygen_core, verify_core (bodies of today's tops);
  shared units outside: 1 shake256_core, 1 fpr_alu, 1 fpoly_engine (+ fp RAM),
  1 ntt_engine; sign-only prng_chacha/samplerz and keygen-only zint/zbez stay in
  their core. Sign uses SHAKE for HashToPoint then for the PRNG seed (sequential).
- Today's falcon_*_nist tops become thin wrappers (core + units), so every existing
  testbench keeps running unchanged.
- falcon512_top: mode {keygen, sign, verify} latched at start; unit inputs muxed
  from the active core, unit done/valid outputs gated to 0 for idle cores.
- Pin budget: one 8-bit byte-stream in (valid/ready) and one out, mode, start,
  done, ok/err -> ~25 signal pads instead of the union of all block ports.
- Gate: all 100 KAT of each mode through falcon512_top + CT monitors.
- Status 2026-11-21: implemented (src/falcon512_top.v, src/common/fp_cluster.v, *_core
  modules + wrappers; tb sim/top/tb_falcon512_top.v, filelist sim/filelists/top_kat.f).
  Quick regression on the split RTL 9/9 PASS; wrappers: sign secret path unchanged
  (2,246,113), keygen KAT 1-2 accepted candidate 9,777,710 (unchanged). Through the top:
  KAT 0 keygen/sign byte-exact, verify accept + tampered-msg reject, msg_len=0 -> err 4
  and recovery. Full 100-entry x 3-mode run: PASS 414/414 (build/xsim/topall_*.sim.log,
  2026-11-21 15:54-21:00): 100 keygen pk+sk byte-exact, 100 signatures byte-exact,
  100 verify accepts, 100 tampered-message rejects, 7x framing error + recovery; random
  in/out stalls. CT measured on the same cores through the wrappers (top adds only
  framing on public data); a CT monitor inside falcon512_top is not built yet.

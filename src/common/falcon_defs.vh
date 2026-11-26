// =============================================================================
// falcon_defs.vh -- Global parameters for the Falcon-512/1024 KeyGen engine
//
// Plain Verilog-2001: no packages. Include this header in every module with
//   `include "falcon_defs.vh"
// and reference the macros below (e.g. `Q, `R2_MOD_Q).
//
// q = 12289 = 3*2^12 + 1 ; negacyclic-NTT-friendly for n up to 1024.
// Montgomery radix R = 2^16. All constants verified by scripts/gen_tables.py.
// =============================================================================
`ifndef FALCON_DEFS_VH
`define FALCON_DEFS_VH

// ---- ring parameters --------------------------------------------------------
`define Q              14'd12289     // modulus
`define QINV_NEG       16'd12287     // -q^-1 mod 2^16
`define R_MOD_Q        14'd4091      // 2^16 mod q
`define R2_MOD_Q       14'd10952     // 2^32 mod q (Montgomery fixup factor)
`define NINV_MONT_512  14'd128       // (512^-1  * 2^16) mod q
`define NINV_MONT_1024 14'd64        // (1024^-1 * 2^16) mod q

// ---- acceptance bound (FIPS 206 / Falcon spec) ------------------------------
// floor(1.17^2 * q) : bound on ||(f,g)||^2
`define L2_BOUND       32'd16822

// ---- coefficient widths -----------------------------------------------------
`define COEF_W         14            // mod-q coefficient width
`define FG_W           8             // signed small f/g coefficient width

`endif


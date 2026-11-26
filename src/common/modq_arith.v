// =============================================================================
// modq_arith.v -- Modular arithmetic primitives for q = 12289, R = 2^16
//
// montmul_comb(a,b) = a*b*R^-1 mod q  (Montgomery product / REDC).
// Identity used throughout: twiddle factors are stored pre-scaled by R
// (psi^k * R mod q), so montmul(twiddle, plain) cancels the R and yields a
// plain-domain result. A plain*plain product is fixed up by a second montmul
// against R2_MOD_Q (= 2^32 mod q).
//
// The combinational multiplier closes timing comfortably at 150-250 MHz on
// mid-range FPGAs (one 14x14 + one 16x14 multiply). A 2-stage registered
// variant (montmul_pipe2) is provided for higher clocks / ASIC.
// =============================================================================
`include "falcon_defs.vh"

module montmul_comb (
  input  wire [13:0] a,        // < q
  input  wire [13:0] b,        // < q
  output wire [13:0] p         // a*b*2^-16 mod q, < q
);
  wire [27:0] t = a * b;                       // < q^2 < 2^28
  wire [15:0] m = t[15:0] * `QINV_NEG;         // mod 2^16 (truncating multiply)
  wire [29:0] s = t + m * `Q;                  // low 16 bits guaranteed zero
  wire [13:0] u = s[29:16];                    // < 2q
  assign p = (u >= `Q) ? (u - `Q) : u;         // conditional subtract -> < q
endmodule

// 2-stage pipelined Montgomery multiplier (p valid 2 cycles after a,b).
module montmul_pipe2 (
  input  wire        clk,
  input  wire [13:0] a, b,
  output reg  [13:0] p
);
  reg  [27:0] t_q;
  reg  [15:0] m_q;
  wire [29:0] s = t_q + m_q * `Q;
  wire [13:0] u = s[29:16];
  always @(posedge clk) begin
    t_q <= a * b;
    m_q <= (a * b) * `QINV_NEG;
    p   <= (u >= `Q) ? (u - `Q) : u;
  end
endmodule

// Modular add: single LUT level + carry chain.
module modq_add (
  input  wire [13:0] a, b,
  output wire [13:0] s
);
  wire [14:0] t = a + b;
  assign s = (t >= `Q) ? (t - `Q) : t[13:0];
endmodule

// Modular subtract.
module modq_sub (
  input  wire [13:0] a, b,
  output wire [13:0] s
);
  wire [14:0] t = {1'b0, a} + `Q - b;
  assign s = (t >= `Q) ? (t - `Q) : t[13:0];
endmodule


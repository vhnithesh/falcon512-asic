`timescale 1ns/1ps
// =============================================================================
// shake256_core.v -- SHAKE256 XOF (FIPS 202) built on keccak_f1600
//
// rate = 1088 bits = 136 bytes = 17 lanes ; capacity = 512 bits.
// Absorb : byte-serial (seeds are short; 1 byte/cycle is plenty).
// Squeeze: 64-bit words with valid/ready handshake (PRNG port for sampler).
//
// Byte order follows FIPS 202 string<->state: byte k -> state bits [8k +: 8].
// pad10*1 with the SHAKE domain suffix is 0x1F at the first free byte and
// 0x80 at byte 135 (if both land on byte 135 the XOR gives 0x9F).
// =============================================================================
`include "falcon_defs.vh"

module shake256_core (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        init,        // pulse: reset state, begin a new hash

  // absorb stream
  input  wire [7:0]  in_data,
  input  wire        in_valid,
  input  wire        in_last,     // asserted with the final seed byte
  output wire        in_ready,

  // squeeze stream (valid after padding + permute completes)
  output wire [63:0] out_data,
  output wire        out_valid,
  input  wire        out_ready
);
  localparam RATE_BYTES = 136;
  localparam RATE_WORDS = 17;

  localparam S_ABSORB  = 3'd0;
  localparam S_PAD     = 3'd1;
  localparam S_PERM    = 3'd2;
  localparam S_SQUEEZE = 3'd3;
  localparam S_PERM_SQ = 3'd4;
  reg [2:0] st;

  reg  [1599:0] sponge;
  reg  [7:0]    byte_idx;     // 0..135 absorb position
  reg  [4:0]    word_idx;     // 0..16 squeeze position
  reg           p_start;
  reg           pad_pend;
  wire          p_busy, p_done;
  wire [1599:0] p_out;

  keccak_f1600 u_perm (
    .clk(clk), .rst_n(rst_n), .start(p_start),
    .state_in(sponge), .state_out(p_out), .busy(p_busy), .done(p_done)
  );

  assign in_ready  = (st == S_ABSORB);
  assign out_valid = (st == S_SQUEEZE);
  assign out_data  = sponge[64*word_idx +: 64];

  // padding mask (combinational)
  reg [1599:0] pad_mask;
  integer b;
  always @(*) begin
    pad_mask = 1600'd0;
    pad_mask[8*byte_idx +: 8]            = 8'h1F;
    pad_mask[8*(RATE_BYTES-1) +: 8]      = pad_mask[8*(RATE_BYTES-1) +: 8] ^ 8'h80;
  end

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      st <= S_ABSORB; sponge <= 1600'd0; byte_idx <= 8'd0; word_idx <= 5'd0;
      p_start <= 1'b0; pad_pend <= 1'b0;
    end else begin
      p_start <= 1'b0;
      if (init) begin
        st <= S_ABSORB; sponge <= 1600'd0; byte_idx <= 8'd0; word_idx <= 5'd0;
        pad_pend <= 1'b0;
      end else begin
        case (st)
          S_ABSORB: if (in_valid) begin
            sponge[8*byte_idx +: 8] <= sponge[8*byte_idx +: 8] ^ in_data;
            if (byte_idx == RATE_BYTES-1) begin
              st <= S_PERM; p_start <= 1'b1; pad_pend <= in_last;
              byte_idx <= 8'd0;
            end else begin
              if (in_last) st <= S_PAD;
              byte_idx <= byte_idx + 8'd1;
            end
          end
          S_PAD: begin
            sponge   <= sponge ^ pad_mask;
            st       <= S_PERM_SQ; p_start <= 1'b1;
            byte_idx <= 8'd0;
          end
          S_PERM: if (p_done) begin
            sponge   <= p_out;
            st       <= pad_pend ? S_PAD : S_ABSORB;
            pad_pend <= 1'b0;
          end
          S_PERM_SQ: if (p_done) begin
            sponge <= p_out; word_idx <= 5'd0; st <= S_SQUEEZE;
          end
          S_SQUEEZE: if (out_ready) begin
            if (word_idx == RATE_WORDS-1) begin
              st <= S_PERM_SQ; p_start <= 1'b1; word_idx <= 5'd0;
            end else
              word_idx <= word_idx + 5'd1;
          end
          default: st <= S_ABSORB;
        endcase
      end
    end
  end
endmodule

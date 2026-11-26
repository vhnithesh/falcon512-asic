// =============================================================================
// hash_to_point.v -- Falcon HashToPoint(salt || message) -> c in Z_q[x]/(x^N+1)
//
// STATUS: VERIFIED. Output matches a Python (hashlib.shake_256-based)
//   reference implementation of HashToPoint bit-for-bit, for ALL N=1024
//   coefficients, using a 40-byte salt and a 12-byte test message. One real
//   bug was found and fixed during development: the squeeze-word handshake
//   with shake256_core initially re-read the SAME 64-bit word twice in a
//   row whenever a rejection occurred in the word's final 16-bit sub-field
//   (sq_sub==3) -- the FSM pulsed out_ready and immediately tried to read
//   the next word in the next state, but shake256_core's out_data is
//   combinational on its registered word_idx, which hadn't advanced yet at
//   that point. Fixed by reading the currently-presented word and pulsing
//   out_ready in the SAME cycle (matching shake256_core's actual ready/valid
//   contract: out_ready acknowledges the word being read right now, it does
//   not request a future one). Caught by comparing against the Python
//   reference at N=16 first (fast iteration), which showed 3 duplicated
//   coefficients exactly where the first word's final sub-field was
//   rejected -- then re-verified clean at the full N=1024 scale.
//
// Algorithm (confirmed against two independent sources: EIP-8052 and Pornin's
// "New Efficient, Constant-Time Implementations of Falcon"):
//   1. Absorb (salt || message) into SHAKE256.
//   2. Repeatedly squeeze 16-bit BIG-ENDIAN values t from the SHAKE256 stream.
//   3. If t < 61445 (=5*12289), accept c[i] = t mod 12289 and advance i.
//      Otherwise discard t and squeeze the next 16 bits.
//   4. Continue until N coefficients have been produced.
//
// N (1024 for Falcon-1024) and Q (12289) are compile-time parameters so the
// same module also serves Falcon-512 by re-instantiating with N=512.
//
// Built on the (independently verified, see KAT testbench shake_kat_test.v)
// shake256_core.v / keccak_f1600.v pair already in this repo -- the Keccak
// round constants, rotation offsets, theta/rho/pi/chi/iota logic, and the
// SHAKE256 sponge/padding wrapper were all cross-checked against the
// canonical keccak.team specification and against Python's hashlib output
// for an empty-ish and a mid-block-padding message; both passed bit-exact.
// Salt is fixed at 40 bytes per the Falcon spec (320-bit nonce); message
// length is runtime-variable up to MAX_MSG_BYTES, streamed in byte-serially
// by the caller exactly like shake256_core's own absorb port.
//
// Output: writes N coefficients (each 0..Q-1, needs 14 bits) into an
// external sync_ram-style memory (AW=10, DW>=14) via a simple addr/wdata/wen
// port, matching this project's existing sync_ram.v convention so it
// composes directly with the rest of the signing pipeline (ffSampling etc.
// will read c[] back out the same way other stages read coefficient RAMs).
// =============================================================================

`timescale 1ns/1ps

module hash_to_point_core #(
  parameter N            = 512,
  parameter Q            = 12289,
  parameter THRESH       = 61445,        // 5*Q, rejection threshold
  parameter SALT_BYTES   = 40,
  parameter MAX_MSG_BYTES= 4096,
  parameter OUT_AW       = 10,           // log2(N) <= 10 for N<=1024
  parameter OUT_DW       = 16            // wide enough for 0..Q-1 (14 bits needed)
)(
  input  wire        clk,
  input  wire        rst_n,

  // ---- control ----
  input  wire        start,              // pulse: begin a new HashToPoint
  output reg          busy,
  output reg          done,

  // ---- salt input: exactly SALT_BYTES bytes, streamed MSB-first ----
  input  wire [7:0]  salt_byte,
  input  wire        salt_valid,         // caller asserts for SALT_BYTES cycles
  output wire        salt_ready,

  // ---- message input: variable length, streamed byte-serially ----
  input  wire [7:0]  msg_byte,
  input  wire        msg_valid,
  input  wire        msg_last,           // asserted with the final message byte
  output wire        msg_ready,

  // ---- output coefficient memory port (drives an external sync_ram) ----
  output reg  [OUT_AW-1:0] out_addr,
  output reg  [OUT_DW-1:0] out_wdata,
  output reg                out_wen,
  // shared shake256_core (see shake256_core.v)
  output reg         sh_init,
  output reg  [7:0]  sh_in_data,
  output reg         sh_in_valid,
  output reg         sh_in_last,
  input  wire        sh_in_ready,
  input  wire [63:0] sh_out_data,
  input  wire        sh_out_valid,
  output reg         sh_out_ready
);

  // ===========================================================================
  // SHAKE256 core instance (absorb/squeeze) -- reused, verified core
  // ===========================================================================

  // ===========================================================================
  // State machine
  // ===========================================================================
localparam [3:0]
    S_IDLE          = 4'd0,
    S_ABSORB_SALT   = 4'd2,
    S_ABSORB_MSG    = 4'd3,
    S_WAIT_PAD_PERM = 4'd4,  // wait for SHAKE256 to finish padding+permutation
    S_SQ_REQ        = 4'd5,  // read+consume one 64-bit squeeze word (4 candidate t's)
    S_SQ_EVAL       = 4'd7,  // evaluate one 16-bit t from the latched word
    S_DONE          = 4'd8;

  reg [3:0] st;

  reg [15:0] salt_cnt;
  reg        salt_byte_valid;    // 1-cycle pulse marking a byte absorbed this cycle
                                  // (salt or message)
  reg [63:0] sq_word;       // latched 64-bit squeeze word (4 x 16-bit candidates)
  reg [1:0]  sq_sub;        // which 16-bit sub-field of sq_word we're on (0..3)
  reg [10:0] coeff_idx;     // 0..N-1, how many coefficients accepted so far

  // Track whether we're still in the salt phase vs message phase for in_last.
  // salt_valid/msg_valid are mutually exclusive streams driven by the caller;
  // the caller is expected to finish streaming all SALT_BYTES of salt before
  // starting to stream the message (matches the Falcon r||message ordering).

  assign salt_ready = (st == S_ABSORB_SALT) && sh_in_ready && !salt_byte_valid;
  assign msg_ready  = (st == S_ABSORB_MSG)  && sh_in_ready && !salt_byte_valid;

  // 16-bit big-endian extraction from a 64-bit squeeze word.
  // shake256_core's out_data convention: out_data = sponge[64*word_idx +: 64],
  // i.e. byte k of the squeeze stream (k=0 first) lives at out_data[8k +: 8].
  // A SHAKE256 "16-bit big-endian value" per the spec means: byte stream order
  // [b0,b1,b2,b3,b4,b5,b6,b7] from one 64-bit word yields four big-endian
  // 16-bit values t0={b0,b1}, t1={b2,b3}, t2={b4,b5}, t3={b6,b7} (b0 is MSB
  // of t0, consistent with "repeatedly obtain 16-bit values" reading the
  // byte stream in order and packing big-endian).
  function [15:0] extract_t;
    input [63:0] word;
    input [1:0]  sub;
    reg [7:0] b0, b1;
    begin
      case (sub)
        2'd0: begin b0 = word[7:0];   b1 = word[15:8];  end
        2'd1: begin b0 = word[23:16]; b1 = word[31:24]; end
        2'd2: begin b0 = word[39:32]; b1 = word[47:40]; end
        2'd3: begin b0 = word[55:48]; b1 = word[63:56]; end
      endcase
      extract_t = {b0, b1}; // big-endian: first byte in stream order is MSB
    end
  endfunction

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      st <= S_IDLE; busy <= 0; done <= 0;
      sh_init <= 0; sh_in_data <= 8'd0; sh_in_valid <= 0; sh_in_last <= 0; sh_out_ready <= 0;
      salt_cnt <= 0; coeff_idx <= 0; sq_sub <= 0;
      salt_byte_valid <= 1'b0;
      out_wen <= 0; out_addr <= 0; out_wdata <= 0; sq_word <= 64'd0;
    end else begin
      done <= 0; out_wen <= 0; sh_in_valid <= 0; sh_in_last <= 0; sh_out_ready <= 0;
      sh_init <= 0;

      // salt_byte_valid is a 1-cycle strobe: asserted on the cycle HTP
      // accepts a salt byte, deasserted on the next cycle. While it is
      // high, S_ABSORB_SALT will NOT accept another byte. This enforces
      // a one-cycle gap between byte absorptions so the testbench has
      // time to see salt_ready=1 (delayed by 1 cycle through
      // falcon_sign_top's registered output) and advance its salt_idx
      // before HTP presents the next byte. Without this gate, SHAKE256
      // absorbs the SAME salt_byte twice (c[0]=690 instead of 7497).
      if (salt_byte_valid) salt_byte_valid <= 1'b0;

      case (st)
        S_IDLE: if (start) begin
          busy <= 1; salt_cnt <= 0; coeff_idx <= 0;
          sh_init <= 1;
          st <= S_ABSORB_SALT;
        end

        // ---- absorb exactly SALT_BYTES bytes of salt ----
        // Gated by !salt_byte_valid so we never absorb twice in a row --
        // see comment above about falcon_sign_top's registered
        // salt_ready output and the resulting round-trip delay.
        S_ABSORB_SALT: if (salt_valid && sh_in_ready && !salt_byte_valid) begin
          sh_in_data        <= salt_byte;
          sh_in_valid       <= 1'b1;
          sh_in_last        <= 1'b0; // salt is never the final absorbed byte
          salt_byte_valid   <= 1'b1;
          if (salt_cnt == SALT_BYTES-1) begin
            st <= S_ABSORB_MSG;
          end
          salt_cnt <= salt_cnt + 16'd1;
        end

        // ---- absorb variable-length message, last byte flagged by caller ----
        // Same round-trip gating as S_ABSORB_SALT: msg_ready is also
        // registered through falcon_sign_top, so we need a one-cycle gap
        // between byte absorptions to let the testbench advance msg_idx.
S_ABSORB_MSG: if (msg_valid && sh_in_ready && !salt_byte_valid) begin
          sh_in_data      <= msg_byte;
          sh_in_valid     <= 1;
          sh_in_last      <= msg_last;
          salt_byte_valid <= 1'b1; // reuse as the "byte just absorbed" strobe
          if (msg_last) st <= S_WAIT_PAD_PERM;
        end

        // ---- wait for SHAKE256 to finish padding + permutation after last msg byte ----
        S_WAIT_PAD_PERM: if (sh_out_valid) begin   // shake256_core in S_SQUEEZE
          st <= S_SQ_REQ;
        end

        // ---- squeeze phase: pull 64-bit words, evaluate 4x 16-bit candidates ----
        // Protocol with shake256_core: out_data is COMBINATIONAL on its
        // current word_idx and is valid as soon as out_valid is high -- read
        // it directly, THEN pulse out_ready to tell the core to advance to
        // the next word (or re-permute if this was the last word of the
        // rate). The advance/re-permute takes effect on the cycle after the
        // out_ready pulse, so we must not re-read out_data until then.
        S_SQ_REQ: if (sh_out_valid) begin
          sq_word <= sh_out_data;   // latch the word that's available NOW
          sq_sub  <= 2'd0;
          sh_out_ready <= 1;        // tell the core to advance past this word
          st <= S_SQ_EVAL;
        end
        S_SQ_EVAL: begin
          begin : eval_blk
            reg [15:0] t;
            reg        finishing;
            t = extract_t(sq_word, sq_sub);
            finishing = 1'b0;
            if (t < THRESH) begin
              out_addr  <= coeff_idx[OUT_AW-1:0];
              out_wdata <= t % Q; // t < 5*Q < 65536; mod by constant Q
              out_wen   <= 1'b1;
              if (coeff_idx == N-1) begin
                st <= S_DONE;
                finishing = 1'b1;
              end else begin
                coeff_idx <= coeff_idx + 11'd1;
              end
            end
            // Advance to the next 16-bit sub-field (or request a new 64-bit
            // squeeze word if this one is exhausted) -- UNLESS we just
            // produced the final coefficient, in which case S_DONE above
            // must be the only assignment to st this cycle. (Re-reading
            // `st` here would see its stale pre-block value, not S_DONE,
            // and silently clobber it -- hence the explicit `finishing`
            // flag rather than an `if (st != S_DONE)` guard.)
            if (!finishing) begin
              if (sq_sub == 2'd3) st <= S_SQ_REQ;
              else sq_sub <= sq_sub + 2'd1;
            end
          end
        end

        S_DONE: begin
          done <= 1; busy <= 0; st <= S_IDLE;
        end

        default: st <= S_IDLE;
      endcase
    end
  end

endmodule


// hash_to_point: hash_to_point_core + its own shared units (stand-alone use and per-block
// testbenches; the unified top falcon512_top shares one set of units)
module hash_to_point #(
  parameter N            = 512,
  parameter Q            = 12289,
  parameter THRESH       = 61445,        // 5*Q, rejection threshold
  parameter SALT_BYTES   = 40,
  parameter MAX_MSG_BYTES= 4096,
  parameter OUT_AW       = 10,           // log2(N) <= 10 for N<=1024
  parameter OUT_DW       = 16            // wide enough for 0..Q-1 (14 bits needed)
)(
  input  wire        clk,
  input  wire        rst_n,

  // ---- control ----
  input  wire        start,              // pulse: begin a new HashToPoint
  output wire          busy,
  output wire          done,

  // ---- salt input: exactly SALT_BYTES bytes, streamed MSB-first ----
  input  wire [7:0]  salt_byte,
  input  wire        salt_valid,         // caller asserts for SALT_BYTES cycles
  output wire        salt_ready,

  // ---- message input: variable length, streamed byte-serially ----
  input  wire [7:0]  msg_byte,
  input  wire        msg_valid,
  input  wire        msg_last,           // asserted with the final message byte
  output wire        msg_ready,

  // ---- output coefficient memory port (drives an external sync_ram) ----
  output wire  [OUT_AW-1:0] out_addr,
  output wire  [OUT_DW-1:0] out_wdata,
  output wire                out_wen
);
    wire sh_init, sh_in_valid, sh_in_last, sh_in_ready, sh_out_valid, sh_out_ready;
    wire [7:0] sh_in_data; wire [63:0] sh_out_data;
    shake256_core u_shake (.clk(clk), .rst_n(rst_n), .init(sh_init),
        .in_data(sh_in_data), .in_valid(sh_in_valid), .in_last(sh_in_last), .in_ready(sh_in_ready),
        .out_data(sh_out_data), .out_valid(sh_out_valid), .out_ready(sh_out_ready));
    hash_to_point_core #(.N(N), .Q(Q), .THRESH(THRESH), .SALT_BYTES(SALT_BYTES), .MAX_MSG_BYTES(MAX_MSG_BYTES), .OUT_AW(OUT_AW), .OUT_DW(OUT_DW)) u_core (.clk(clk), .rst_n(rst_n), .start(start), .busy(busy), .done(done), .salt_byte(salt_byte), .salt_valid(salt_valid), .salt_ready(salt_ready), .msg_byte(msg_byte), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready), .out_addr(out_addr), .out_wdata(out_wdata), .out_wen(out_wen),
        .sh_init(sh_init), .sh_in_data(sh_in_data), .sh_in_valid(sh_in_valid), .sh_in_last(sh_in_last),
        .sh_in_ready(sh_in_ready), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid), .sh_out_ready(sh_out_ready));
endmodule

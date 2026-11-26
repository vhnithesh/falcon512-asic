`timescale 1ns/1ps
// =============================================================================
// ntt_engine.v -- pipelined in-place negacyclic NTT engine for Z_q[x]/(x^n+1)
//                 q = 12289, n = 2^LOGN (LOGN = 9 -> Falcon-512)
//
// Commands (bit-identical results to the previous combinational engine,
// kept as sim/ref/ntt_engine_ref.v and checked by sim/common/tb_ntt_diff.v):
//   CMD_FWD (0): A <- NTT(A)    Cooley-Tukey DIT, natural -> bit-reversed
//   CMD_INV (1): A <- INTT(A)   Gentleman-Sande,  bit-reversed -> natural,
//                               then scaling by NINV_MONT = n^-1 * R mod q
//   CMD_PWM (2): A <- A o B     pointwise product: REDC(REDC(a*b) * R^2)
//
// Twiddle ROM: zetas[k] = psi^bitrev(k) * R mod q. The inverse pass reuses it
// with a decrementing index (zetas[2m-1-g] = -(zeta_fwd)^-1 and the GS
// butterfly computes zeta*(v-u), so the signs cancel).
//
// Timing: every arithmetic step is registered. The modular multiplier is
// mm_pipe4 (product | m = t*(-q^-1) mod R | (t + m q) >> 16 | cond. subtract),
// so the longest path is one DSP multiply or one short add.
//   butterflies : 1 per 2 cycles (u,v read on even cycles on ports A/B,
//                 u',v' written 7 cycles later on odd cycles), 8-cycle drain
//                 between stages (read-after-write across stages)
//   PWM / scale : 1 element per cycle (read port A, write port B)
// n=512: FWD ~4.7k cycles, INV ~5.2k, PWM ~0.53k (same butterfly rate as the
// old engine; the gain is the clock rate -- no long combinational path).
// =============================================================================
`include "falcon_defs.vh"

// ---- true dual-port RAM, synchronous read (1-cycle latency) -----------------
module poly_ram #(parameter LOGN = 9) (
  input  wire            clk,
  input  wire [LOGN-1:0] addr_a, addr_b,
  input  wire [13:0]     wdata_a, wdata_b,
  input  wire            we_a, we_b,
  output reg  [13:0]     rdata_a, rdata_b
);
  (* ram_style = "block" *) reg [13:0] mem [0:(1<<LOGN)-1];
  always @(posedge clk) begin
    if (we_a) mem[addr_a] <= wdata_a;
    rdata_a <= mem[addr_a];
  end
  always @(posedge clk) begin
    if (we_b) mem[addr_b] <= wdata_b;
    rdata_b <= mem[addr_b];
  end
endmodule

// ---- 4-stage Montgomery multiplier: p = a*b*2^-16 mod q ---------------------
// a,b presented in cycle c -> p valid in cycle c+4
module mm_pipe4 (
  input  wire        clk,
  input  wire [13:0] a, b,          // < q
  output reg  [13:0] p
);
  reg [27:0] t1, t2;
  reg [15:0] m2;
  reg [13:0] u3;
  wire [29:0] s = t2 + m2 * `Q;
  always @(posedge clk) begin
    t1 <= a * b;                                  // < q^2
    t2 <= t1;
    m2 <= t1[15:0] * `QINV_NEG;                   // mod 2^16
    u3 <= s[29:16];                               // < 2q
    p  <= (u3 >= `Q) ? (u3 - `Q) : u3;
  end
endmodule

module ntt_engine #(
  parameter LOGN    = 9,
  parameter TW_FILE = "mem/ntt_twiddle_512.mem"
)(
  input  wire            clk,
  input  wire            rst_n,
  input  wire [1:0]      cmd,           // 0=FWD 1=INV 2=PWM
  input  wire            start,
  output reg             done,
  output reg             busy,
  // external load/store port (active when !busy); ext_sel: 0 = RAM A, 1 = RAM B
  input  wire            ext_sel,
  input  wire [LOGN-1:0] ext_addr,
  input  wire [13:0]     ext_wdata,
  input  wire            ext_we,
  output wire [13:0]     ext_rdata      // 1-cycle read latency
);
  localparam N = (1 << LOGN);
  localparam [1:0] CMD_FWD = 2'd0, CMD_INV = 2'd1, CMD_PWM = 2'd2;
  localparam [13:0] NINV = (LOGN == 9) ? `NINV_MONT_512 : `NINV_MONT_1024;

  function [13:0] addq; input [13:0] a, b; reg [14:0] t;
    begin t = a + b; addq = (t >= `Q) ? (t - `Q) : t[13:0]; end endfunction
  function [13:0] subq; input [13:0] a, b; reg [14:0] t;
    begin t = {1'b0, a} + `Q - b; subq = (t >= `Q) ? (t - `Q) : t[13:0]; end endfunction

  // ---- twiddle ROM ------------------------------------------------------------
`include "rom_ntt_tw.vh"

  // ---- control state ----------------------------------------------------------
  localparam ST_IDLE = 3'd0, ST_BFLY = 3'd1, ST_DRAIN = 3'd2, ST_ELEM = 3'd3,
             ST_EDRAIN = 3'd4, ST_FIN = 3'd5;
  reg [2:0]       st;
  reg [1:0]       op;
  reg [3:0]       s;              // stage: len = 1 << s
  reg [LOGN-2:0]  jcnt;           // butterfly index in the stage
  reg [LOGN-1:0]  k;              // twiddle index
  reg             ph;             // butterfly phase: 0 = issue reads, 1 = write slot
  reg [LOGN:0]    ecnt;           // element counter
  reg [4:0]       dcnt;           // drain counter
  reg             escale;         // element pass: 1 = INTT scaling, 0 = PWM

  wire [LOGN-1:0] ONE = {{(LOGN-1){1'b0}}, 1'b1};
  wire [LOGN-1:0] jext = {1'b0, jcnt};
  wire [LOGN-1:0] mask_lo = (ONE << s) - 1'b1;
  wire [LOGN-1:0] u_addr = ((jext >> s) << (s + 1)) | (jext & mask_lo);
  wire [LOGN-1:0] v_addr = u_addr | (ONE << s);
  wire group_end = ((jext & mask_lo) == mask_lo);
  wire stage_end = (jcnt == (N >> 1) - 1);

  // ---- butterfly pipeline -----------------------------------------------------
  // issue in cycle c0 (ph=0); bv[k]/ua[k] valid in c(k+1)
  // c1 RAM out | c2 x1,y1,z1 | c3 x2,s2,o2,z2 -> mm | c7 mm_p, xd[3], sd[3] -> write
  reg [6:0]       bv;
  reg [LOGN-1:0]  ua [0:6], va [0:6];
  reg [13:0]      z0, x1, y1, z1, x2, s2, o2, z2;
  reg [13:0]      xd [0:3], sd [0:3];
  reg [13:0]      mm_a, mm_b;
  wire [13:0]     mm_p;
  mm_pipe4 u_mm (.clk(clk), .a(mm_a), .b(mm_b), .p(mm_p));
  reg  [13:0]     m2_a;
  wire [13:0]     m2_p;
  mm_pipe4 u_mm2 (.clk(clk), .a(m2_a), .b(`R2_MOD_Q), .p(m2_p));

  // ---- element pipeline -------------------------------------------------------
  // issue e0 (ev[k]/ea[k] valid in e(k+1)) | e1 RAM out | e2 ex,ey -> mm
  // scale: mm_p valid e6 -> write e6 ;  PWM: mm2 in e6 -> m2_p valid e10 -> write
  reg [9:0]       ev;
  reg [LOGN-1:0]  ea [0:9];
  reg [13:0]      ex, ey;

  // ---- RAMs -------------------------------------------------------------------
  reg  [LOGN-1:0] pa_addr, pb_addr;
  reg  [13:0]     pa_wd, pb_wd;
  reg             pa_we, pb_we;
  wire [13:0]     a_rd_a, a_rd_b, b_rd_a;

  poly_ram #(.LOGN(LOGN)) u_ram_a (.clk(clk),
    .addr_a (busy ? pa_addr : ext_addr), .addr_b (pb_addr),
    .wdata_a(busy ? pa_wd : ext_wdata),  .wdata_b(pb_wd),
    .we_a   (busy ? pa_we : (ext_we & ~ext_sel)), .we_b(pb_we),
    .rdata_a(a_rd_a), .rdata_b(a_rd_b));
  poly_ram #(.LOGN(LOGN)) u_ram_b (.clk(clk),
    .addr_a (busy ? ecnt[LOGN-1:0] : ext_addr), .addr_b ({LOGN{1'b0}}),
    .wdata_a(busy ? 14'd0 : ext_wdata), .wdata_b(14'd0),
    .we_a   (busy ? 1'b0 : (ext_we & ext_sel)), .we_b(1'b0),
    .rdata_a(b_rd_a), .rdata_b());
  assign ext_rdata = ext_sel ? b_rd_a : a_rd_a;

  wire            elem_mode = (st == ST_ELEM) || (st == ST_EDRAIN);
  wire            bw_valid  = bv[6];
  wire [13:0]     bw_u = (op == CMD_FWD) ? addq(xd[3], mm_p) : sd[3];
  wire [13:0]     bw_v = (op == CMD_FWD) ? subq(xd[3], mm_p) : mm_p;
  wire            ew_valid  = escale ? ev[5] : ev[9];
  wire [LOGN-1:0] ew_addr   = escale ? ea[5] : ea[9];
  wire [13:0]     ew_data   = escale ? mm_p : m2_p;

  always @(*) begin
    pa_addr = u_addr; pb_addr = v_addr; pa_wd = 14'd0; pb_wd = 14'd0; pa_we = 1'b0; pb_we = 1'b0;
    if (elem_mode) begin
      pa_addr = ecnt[LOGN-1:0];
      pb_addr = ew_addr; pb_wd = ew_data; pb_we = ew_valid;
    end else if (bw_valid) begin
      pa_addr = ua[6]; pb_addr = va[6]; pa_wd = bw_u; pb_wd = bw_v; pa_we = 1'b1; pb_we = 1'b1;
    end
    if (elem_mode) begin mm_a = escale ? NINV : ex; mm_b = escale ? ex : ey; end
    else begin mm_a = z2; mm_b = o2; end
    m2_a = mm_p;
  end

  integer i;
  always @(posedge clk) begin
    x1 <= a_rd_a; y1 <= a_rd_b; z1 <= z0;
    x2 <= x1; z2 <= z1;
    s2 <= addq(x1, y1);
    o2 <= (op == CMD_FWD) ? y1 : subq(y1, x1);
    xd[0] <= x2; sd[0] <= s2;
    for (i = 1; i < 4; i = i + 1) begin xd[i] <= xd[i-1]; sd[i] <= sd[i-1]; end
    ex <= a_rd_a; ey <= b_rd_a;
  end

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      st <= ST_IDLE; busy <= 1'b0; done <= 1'b0; op <= 2'd0; s <= 4'd0; jcnt <= 0; k <= 0;
      ph <= 1'b0; ecnt <= 0; dcnt <= 0; escale <= 1'b0; bv <= 7'd0; ev <= 10'd0; z0 <= 14'd0;
      for (i = 0; i < 7; i = i + 1) begin ua[i] <= 0; va[i] <= 0; end
      for (i = 0; i < 10; i = i + 1) ea[i] <= 0;
    end else begin
      done <= 1'b0;
      bv <= {bv[5:0], 1'b0};
      for (i = 1; i < 7; i = i + 1) begin ua[i] <= ua[i-1]; va[i] <= va[i-1]; end
      ev <= {ev[8:0], 1'b0};
      for (i = 1; i < 10; i = i + 1) ea[i] <= ea[i-1];

      case (st)
      ST_IDLE: if (start) begin
        op <= cmd; busy <= 1'b1; jcnt <= 0; ecnt <= 0; ph <= 1'b0;
        if (cmd == CMD_FWD)      begin s <= LOGN-1; k <= 1;     st <= ST_BFLY; end
        else if (cmd == CMD_INV) begin s <= 4'd0;   k <= N - 1; st <= ST_BFLY; end
        else                     begin escale <= 1'b0;          st <= ST_ELEM; end
      end
      ST_BFLY: begin
        ph <= ~ph;
        if (!ph) begin
          bv[0] <= 1'b1; ua[0] <= u_addr; va[0] <= v_addr; z0 <= ntt_tw_rom(k);
          if (group_end) k <= (op == CMD_FWD) ? (k + 1'b1) : (k - 1'b1);
          if (stage_end) begin jcnt <= 0; dcnt <= 0; st <= ST_DRAIN; end
          else jcnt <= jcnt + 1'b1;
        end
      end
      // last write of the stage lands at issue+7; resume issuing after it
      ST_DRAIN: begin
        dcnt <= dcnt + 1'b1;
        if (dcnt == 5'd7) begin
          ph <= 1'b0;
          if (op == CMD_FWD) begin
            if (s == 4'd0) st <= ST_FIN;
            else begin s <= s - 4'd1; st <= ST_BFLY; end
          end else begin
            if (s == LOGN-1) begin ecnt <= 0; escale <= 1'b1; st <= ST_ELEM; end
            else begin s <= s + 4'd1; st <= ST_BFLY; end
          end
        end
      end
      ST_ELEM: begin
        ev[0] <= 1'b1; ea[0] <= ecnt[LOGN-1:0];
        if (ecnt == N - 1) begin dcnt <= 0; st <= ST_EDRAIN; end
        ecnt <= ecnt + 1'b1;
      end
      ST_EDRAIN: begin
        dcnt <= dcnt + 1'b1;
        if (dcnt == 5'd10) st <= ST_FIN;
      end
      ST_FIN: begin done <= 1'b1; busy <= 1'b0; st <= ST_IDLE; end
      default: st <= ST_IDLE;
      endcase
    end
  end
endmodule

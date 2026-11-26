// =============================================================================
// ntt_engine.v -- Iterative in-place negacyclic NTT engine for Z_q[x]/(x^n+1)
//                 q = 12289, n = 2^LOGN (LOGN = 9 -> Falcon-512)
//
// Commands:
//   CMD_FWD (0): A <- NTT(A)    Cooley-Tukey DIT, natural -> bit-reversed
//   CMD_INV (1): A <- INTT(A)   Gentleman-Sande,  bit-reversed -> natural
//   CMD_PWM (2): A <- A o B     pointwise product, Montgomery R^2 fix-up
//
// One twiddle ROM: zetas[k] = psi^bitrev(k) * R mod q (psi=49 for n=512).
// The inverse pass REUSES the forward ROM with a decrementing index: since
// psi^n = -1, zetas[2m-1-g] = -(zeta_fwd of group g)^-1, and the GS butterfly
// computes zeta*(v-u), so the two sign flips cancel. INTT ends with a scaling
// pass by NINV_MONT = n^-1 * R mod q.
//
// Schedule: 1 butterfly / 2 cycles (RD: address settle, WR: compute+write) on
// one true-dual-port RAM. n=512: FWD ~4.65k, INV ~5.7k, PWM ~1k cycles.
// =============================================================================
`timescale 1ns/1ps
`include "falcon_defs.vh"

// ---- true dual-port RAM, synchronous read (1-cycle latency) -----------------
(* ram_style = "block" *)
module poly_ram_ref #(parameter LOGN = 9) (
  input  wire            clk,
  input  wire [LOGN-1:0] addr_a, addr_b,
  input  wire [13:0]     wdata_a, wdata_b,
  input  wire            we_a, we_b,
  output reg  [13:0]     rdata_a, rdata_b
);
  (* ram_style = "block" *) reg [13:0] mem [0:(1<<LOGN)-1];
  
  // Port A
  always @(posedge clk) begin
    if (we_a)
      mem[addr_a] <= wdata_a;
    rdata_a <= mem[addr_a];
  end

  // Port B
  always @(posedge clk) begin
    if (we_b)
      mem[addr_b] <= wdata_b;
    rdata_b <= mem[addr_b];
  end
endmodule

module ntt_engine_ref #(
  parameter LOGN      = 9,
  parameter TW_FILE   = "mem/ntt_twiddle_512.mem"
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

  // ---- twiddle ROM (Falcon-512) -------------------------------------------
  (* rom_style = "block" *) reg [13:0] zrom_mem [0:N-1];
  initial $readmemh(TW_FILE, zrom_mem);

  reg [LOGN-1:0] k;          // twiddle index
  reg [13:0] zrom_out;
  always @(*) begin
    zrom_out = zrom_mem[k];
  end

  // ---- state ----------------------------------------------------------------
  localparam ST_IDLE=3'd0, ST_RD=3'd1, ST_WR=3'd2,
             ST_PRD=3'd3, ST_PWR=3'd4, ST_FIN=3'd5;
  reg [2:0]        st;
  reg [1:0]        op;
  reg [3:0]        s;          // stage shift: len = 1 << s
  reg [LOGN-2:0]   jcnt;       // butterfly index in stage, 0 .. N/2-1
  reg [LOGN-1:0]   scnt;       // scaling / pwm element counter

  // butterfly addresses: u = ((j>>s)<<(s+1)) | (j & ((1<<s)-1)); v = u | (1<<s)
  wire [LOGN-1:0] ONE = {{(LOGN-1){1'b0}}, 1'b1};
  wire [LOGN-1:0] jext = {1'b0, jcnt};
  wire [LOGN-1:0] mask_lo = (ONE << s) - 1'b1;
  wire [LOGN-1:0] u_addr = ((jext >> s) << (s + 1)) | (jext & mask_lo);
  wire [LOGN-1:0] v_addr = u_addr | (ONE << s);

  // ---- RAM A / RAM B ---------------------------------------------------------
  reg  [LOGN-1:0] a_addr_a, a_addr_b;
  reg  [13:0]     a_wd_a, a_wd_b;
  reg             a_we_a, a_we_b;
  wire [13:0]     a_rd_a, a_rd_b, b_rd_a;

  poly_ram_ref #(.LOGN(LOGN)) u_ram_a (
    .clk(clk),
    .addr_a (busy ? a_addr_a : ext_addr),
    .addr_b (a_addr_b),
    .wdata_a(busy ? a_wd_a : ext_wdata),
    .wdata_b(a_wd_b),
    .we_a   (busy ? a_we_a : (ext_we & ~ext_sel)),
    .we_b   (a_we_b),
    .rdata_a(a_rd_a), .rdata_b(a_rd_b)
  );
  poly_ram_ref #(.LOGN(LOGN)) u_ram_b (
    .clk(clk),
    .addr_a (busy ? scnt : ext_addr),
    .addr_b ({LOGN{1'b0}}),
    .wdata_a(busy ? 14'd0 : ext_wdata),
    .wdata_b(14'd0),
    .we_a   (busy ? 1'b0 : (ext_we & ext_sel)),
    .we_b   (1'b0),
    .rdata_a(b_rd_a), .rdata_b()
  );
  assign ext_rdata = ext_sel ? b_rd_a : a_rd_a;

  // ---- arithmetic units ------------------------------------------------------
  wire [13:0] zeta = zrom_out;
  reg  [13:0] mm1_a, mm1_b;
  wire [13:0] mm1_p, mm2_p, add_s, sub_s;
  reg  [13:0] add_x, add_y, sub_x, sub_y;
  montmul_comb u_mm1 (.a(mm1_a),  .b(mm1_b),  .p(mm1_p));
  montmul_comb u_mm2 (.a(a_rd_a), .b(b_rd_a), .p(mm2_p));
  modq_add    u_add (.a(add_x), .b(add_y), .s(add_s));
  modq_sub    u_sub (.a(sub_x), .b(sub_y), .s(sub_s));

  wire [13:0] ninv_mont = (LOGN == 9) ? `NINV_MONT_512 : `NINV_MONT_1024;

  // ---- datapath mux (combinational) ------------------------------------------
  always @(*) begin
    a_addr_a = u_addr;  a_addr_b = v_addr;
    a_wd_a = 14'd0; a_wd_b = 14'd0; a_we_a = 1'b0; a_we_b = 1'b0;
    mm1_a = zeta; mm1_b = a_rd_b;
    add_x = a_rd_a; add_y = mm1_p;
    sub_x = a_rd_a; sub_y = mm1_p;

    case (st)
      ST_WR: begin
        if (op == CMD_FWD) begin
          // t = zeta*v ; u' = u+t ; v' = u-t
          mm1_a = zeta;   mm1_b = a_rd_b;
          add_x = a_rd_a; add_y = mm1_p; a_wd_a = add_s;
          sub_x = a_rd_a; sub_y = mm1_p; a_wd_b = sub_s;
        end else begin
          // u' = u+v ; v' = zeta*(v-u)
          add_x = a_rd_a; add_y = a_rd_b; a_wd_a = add_s;
          sub_x = a_rd_b; sub_y = a_rd_a;
          mm1_a = zeta;   mm1_b = sub_s;  a_wd_b = mm1_p;
        end
        a_we_a = 1'b1; a_we_b = 1'b1;
      end
      ST_PRD: a_addr_a = scnt;
      ST_PWR: begin
        a_addr_a = scnt;
        if (op == CMD_INV) begin            // x *= n^-1 (Montgomery)
          mm1_a = ninv_mont; mm1_b = a_rd_a;
        end else begin                      // PWM stage 2: REDC(t * R^2)
          mm1_a = mm2_p;     mm1_b = `R2_MOD_Q;
        end
        a_wd_a = mm1_p; a_we_a = 1'b1;
      end
      default: ;
    endcase
  end

  // ---- sequencer -------------------------------------------------------------
  wire group_end = ((jext & mask_lo) == mask_lo);
  wire stage_end = (jcnt == (N >> 1) - 1);

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      st <= ST_IDLE; busy <= 1'b0; done <= 1'b0;
      s <= 4'd0; jcnt <= {(LOGN-1){1'b0}}; k <= {LOGN{1'b0}};
      scnt <= {LOGN{1'b0}}; op <= 2'd0;
    end else begin
      done <= 1'b0;
      case (st)
        ST_IDLE: if (start) begin
          op <= cmd; busy <= 1'b1; jcnt <= {(LOGN-1){1'b0}};
          scnt <= {LOGN{1'b0}};
          if (cmd == CMD_FWD)      begin s <= LOGN-1; k <= 14'd1;        st <= ST_RD;  end
          else if (cmd == CMD_INV) begin s <= 4'd0;   k <= N[LOGN-1:0]-1'b1; st <= ST_RD; end
          else                     begin                                   st <= ST_PRD; end
        end

        ST_RD: st <= ST_WR;

        ST_WR: begin
          if (group_end) k <= (op == CMD_FWD) ? (k + 1'b1) : (k - 1'b1);
          if (stage_end) begin
            jcnt <= {(LOGN-1){1'b0}};
            if (op == CMD_FWD) begin
              if (s == 4'd0) st <= ST_FIN;
              else begin s <= s - 4'd1; st <= ST_RD; end
            end else begin
              if (s == LOGN-1) begin scnt <= {LOGN{1'b0}}; st <= ST_PRD; end
              else begin s <= s + 4'd1; st <= ST_RD; end
            end
          end else begin
            jcnt <= jcnt + 1'b1;
            st   <= ST_RD;
          end
        end

        ST_PRD: st <= ST_PWR;

        ST_PWR: begin
          if (scnt == N[LOGN-1:0]-1'b1) st <= ST_FIN;
          else begin scnt <= scnt + 1'b1; st <= ST_PRD; end
        end

        ST_FIN: begin done <= 1'b1; busy <= 1'b0; st <= ST_IDLE; end
        default: st <= ST_IDLE;
      endcase
    end
  end
endmodule


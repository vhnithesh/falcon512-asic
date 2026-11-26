`timescale 1ns/1ps
// =============================================================================
// kg_solver.v -- datapath + command dispatch for Falcon-512 key generation
//
// One command = {op, logn, a, b, c, p0, p1} exactly as emitted by
// scripts/ref/keygen_prog.c (validated against the reference keygen):
//   op  0..31 : fpoly_engine kernel  (FFT-domain arithmetic on the fp RAM)
//   op 32..47 : zint_engine kernel   (big-integer arithmetic on the word RAM)
//   op 48..52 : bridge kernels (fp RAM <-> word RAM through the fpr_alu)
//      48 BIG2FP   fp[a+u] = poly_big_to_fp(z[b + u*p1], flen = p0)
//      49 FP2K     z[a] = (int32)rint(fp[b+u]); p1: abort unless |x| < 2^31-1;
//                  p0 = 1 raw int32 word, p0 = 2 two 31-bit limbs
//      50 RINTOF63 fp[a+u] = of(rint(fp[a+u])); abort unless |x| < 2^63-1
//      51 FP2U32   z[a+u] = rint(fp[b+u]) & 0x7FFFFFFF
//      52 BNORM    sum_u sqr(fp[a+u]) + sqr(fp[b+u]) (reference order);
//                  abort unless bnorm < fpr_bnorm_max
// done pulses per command; abort is valid with done.
// =============================================================================
module kg_solver_core (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [5:0]  op,
    input  wire [3:0]  logn,
    input  wire [15:0] a, b, c,
    input  wire [63:0] p0, p1,
    output reg         done,
    output reg         abort,
    // small polynomials (f, g sources; F, G sinks)
    output wire        sm_sel,
    output wire [8:0]  sm_addr,
    input  wire signed [7:0] sm_rdata,
    output wire        sm_we,
    output wire [7:0]  sm_wdata,
    // shared fp_cluster (fpoly_engine + fpr_alu); kernel fields come from op/logn/a/b/c/p0
    output reg         f_start,
    input  wire        f_done,
    input  wire        f_busy,
    output reg  [12:0] f_xaddr,
    output reg  [63:0] f_xwdata,
    output reg         f_xwe,
    input  wire [63:0] f_xrdata,
    output reg         b_as,           // aux ALU request (bridge kernels)
    output reg  [3:0]  b_op,
    output reg  [63:0] b_a,
    output reg  [63:0] b_b,
    input  wire        alu_done,
    input  wire [63:0] alu_y
);
    localparam [63:0] MTWO31M1 = 64'd13970166044099084288, PTWO31M1 = 64'd4746794007244308480;
    localparam [63:0] MTWO63M1 = 64'd14114281232179134464, PTWO63M1 = 64'd4890909195324358656;
    localparam [63:0] PTWO31   = 64'd4746794007248502784;
    localparam [63:0] FPR_ONE  = 64'd4607182418800017408;
    localparam [63:0] BNORM_MAX= 64'd4670353323383631276;

    function lt; input [63:0] x, y;      // fpr_lt
        reg c0, c1;
        begin
            c0 = $signed(x) < $signed(y);
            c1 = $signed(x) > $signed(y);
            lt = c0 ^ ((c0 ^ c1) & x[63] & y[63]);
        end
    endfunction

    // ---------------------------------------------------------------- units

    reg        z_start; wire z_done, z_abort, z_busy;
    localparam ZAW = 13;                 // zint RAM 8192 words (keygen_prog.c ZR_WORDS)
    reg [ZAW-1:0] z_xaddr; reg [31:0] z_xwdata; reg z_xwe; wire [31:0] z_xrdata;
    zint_engine #(.AW(ZAW)) u_z (.clk(clk), .rst_n(rst_n),
        .cmd_start(z_start), .cmd_op(op), .cmd_logn(logn), .cmd_a(a[ZAW-1:0]), .cmd_b(b[ZAW-1:0]),
        .cmd_c(c[ZAW-1:0]), .cmd_p0(p0), .cmd_p1(p1), .cmd_done(z_done), .cmd_abort(z_abort),
        .busy(z_busy), .ext_addr(z_xaddr), .ext_wdata(z_xwdata), .ext_we(z_xwe), .ext_rdata(z_xrdata),
        .sm_sel(sm_sel), .sm_addr(sm_addr), .sm_rdata(sm_rdata), .sm_we(sm_we), .sm_wdata(sm_wdata));

    // ---------------------------------------------------------------- control
    localparam S_IDLE=0, S_FP=1, S_Z=2, S_BR=3, S_FIN=4;
    reg [2:0] st;
    reg [4:0] bs;          // bridge state
    reg [10:0] u, v;
    reg [63:0] x, fsc, prod, val;
    reg [31:0] neg, xm, ccw;
    reg [1:0]  wt;

    task alu; input [3:0] o; input [63:0] p, q; begin b_op <= o; b_a <= p; b_b <= q; b_as <= 1'b1; end endtask

    wire [10:0] nn = 11'd1 << logn;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE; done <= 0; abort <= 0; f_start <= 0; z_start <= 0;
            b_as <= 0; b_op <= 0; b_a <= 0; b_b <= 0; bs <= 0; u <= 0; v <= 0;
            x <= 0; fsc <= 0; prod <= 0; val <= 0; neg <= 0; xm <= 0; ccw <= 0; wt <= 0;
            f_xaddr <= 0; f_xwdata <= 0; f_xwe <= 0; z_xaddr <= 0; z_xwdata <= 0; z_xwe <= 0;
        end else begin
            done <= 0; f_start <= 0; z_start <= 0; b_as <= 0; f_xwe <= 0; z_xwe <= 0;
            case (st)
            S_IDLE: if (start) begin
                abort <= 1'b0;
                if (op < 6'd32) begin f_start <= 1'b1; st <= S_FP; end
                else if (op < 6'd48) begin z_start <= 1'b1; st <= S_Z; end
                else if (op == 6'd63) begin done <= 1'b1; end
                else begin u <= 0; bs <= 0; x <= 0; st <= S_BR; end
            end
            S_FP: if (f_done) begin done <= 1'b1; st <= S_IDLE; end
            S_Z:  if (z_done) begin done <= 1'b1; abort <= z_abort; st <= S_IDLE; end
            // ---------------------------------------------------- bridges
            S_BR: begin
                case (op)
                6'd48: begin   // BIG2FP
                    case (bs)
                    0: if (u == nn) st <= S_FIN;
                       else begin z_xaddr <= b + u * p1[10:0] + p0[10:0] - 1; wt <= 0; bs <= 1; end
                    1: begin wt <= wt + 1; if (wt == 1) begin
                            neg <= {32{z_xrdata[30]}};
                            xm <= {1'b0, {31{z_xrdata[30]}}}; ccw <= {31'd0, z_xrdata[30]};
                            x <= 64'd0; fsc <= FPR_ONE; v <= 0; bs <= 2; end end
                    2: if (v == p0[10:0]) begin f_xaddr <= a + u; f_xwdata <= x; f_xwe <= 1'b1; u <= u + 1; bs <= 0; end
                       else begin z_xaddr <= b + u * p1[10:0] + v; wt <= 0; bs <= 3; end
                    3: begin wt <= wt + 1; if (wt == 1) begin : w31
                            reg [31:0] w;
                            w = (z_xrdata ^ xm) + ccw;
                            ccw <= w >> 31;
                            w = w & 32'h7FFFFFFF;
                            w = w - ((w << 1) & neg);
                            alu(4'd5, {{32{w[31]}}, w}, 64'd0);   // OF
                            bs <= 4; end end
                    4: if (alu_done) begin alu(4'd2, alu_y, fsc); bs <= 5; end          // * fsc
                    5: if (alu_done) begin alu(4'd0, x, alu_y); bs <= 6; end            // x +=
                    6: if (alu_done) begin x <= alu_y; alu(4'd2, fsc, PTWO31); bs <= 7; end
                    7: if (alu_done) begin fsc <= alu_y; v <= v + 1; bs <= 2; end
                    default: bs <= 0;
                    endcase
                end
                6'd49, 6'd51: begin   // FP2K / FP2U32
                    case (bs)
                    0: if (u == nn) st <= S_FIN;
                       else begin f_xaddr <= b + u; wt <= 0; bs <= 1; end
                    1: begin wt <= wt + 1; if (wt == 1) begin
                            if (op == 6'd49 && p1[0] && (!lt(MTWO31M1, f_xrdata) || !lt(f_xrdata, PTWO31M1))) begin
                                abort <= 1'b1; done <= 1'b1; st <= S_IDLE;
                            end else begin alu(4'd6, f_xrdata, 64'd0); bs <= 2; end
                         end end
                    2: if (alu_done) begin
                        if (op == 6'd51) begin z_xaddr <= a + u; z_xwdata <= alu_y[31:0] & 32'h7FFFFFFF; z_xwe <= 1'b1; u <= u + 1; bs <= 0; end
                        else if (p0[1:0] == 2'd1) begin z_xaddr <= a + u; z_xwdata <= alu_y[31:0]; z_xwe <= 1'b1; u <= u + 1; bs <= 0; end
                        else begin z_xaddr <= a + 2 * u; z_xwdata <= alu_y[31:0] & 32'h7FFFFFFF; z_xwe <= 1'b1;
                                   val <= alu_y; bs <= 3; end
                       end
                    3: begin z_xaddr <= a + 2 * u + 1; z_xwdata <= val[31] ? 32'h7FFFFFFF : 32'd0; z_xwe <= 1'b1;
                             u <= u + 1; bs <= 0; end
                    default: bs <= 0;
                    endcase
                end
                6'd50: begin   // RINTOF63 in place
                    case (bs)
                    0: if (u == nn) st <= S_FIN;
                       else begin f_xaddr <= a + u; wt <= 0; bs <= 1; end
                    1: begin wt <= wt + 1; if (wt == 1) begin
                            if (!lt(f_xrdata, PTWO63M1) || !lt(MTWO63M1, f_xrdata)) begin
                                abort <= 1'b1; done <= 1'b1; st <= S_IDLE;
                            end else begin alu(4'd6, f_xrdata, 64'd0); bs <= 2; end
                         end end
                    2: if (alu_done) begin alu(4'd5, alu_y, 64'd0); bs <= 3; end
                    3: if (alu_done) begin f_xaddr <= a + u; f_xwdata <= alu_y; f_xwe <= 1'b1; u <= u + 1; bs <= 0; end
                    default: bs <= 0;
                    endcase
                end
                6'd52: begin   // BNORM
                    case (bs)
                    0: if (u == nn) begin
                           if (!lt(x, BNORM_MAX)) abort <= 1'b1;
                           st <= S_FIN;
                       end else begin f_xaddr <= a + u; wt <= 0; bs <= 1; end
                    1: begin wt <= wt + 1; if (wt == 1) begin alu(4'd2, f_xrdata, f_xrdata); bs <= 2; end end
                    2: if (alu_done) begin alu(4'd0, x, alu_y); bs <= 3; end
                    3: if (alu_done) begin x <= alu_y; f_xaddr <= b + u; wt <= 0; bs <= 4; end
                    4: begin wt <= wt + 1; if (wt == 1) begin alu(4'd2, f_xrdata, f_xrdata); bs <= 5; end end
                    5: if (alu_done) begin alu(4'd0, x, alu_y); bs <= 6; end
                    6: if (alu_done) begin x <= alu_y; u <= u + 1; bs <= 0; end
                    default: bs <= 0;
                    endcase
                end
                default: st <= S_FIN;
                endcase
            end
            S_FIN: begin done <= 1'b1; st <= S_IDLE; end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

// kg_solver: kg_solver_core + its own shared units (stand-alone use and per-block
// testbenches; the unified top falcon512_top shares one set of units)
module kg_solver (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [5:0]  op,
    input  wire [3:0]  logn,
    input  wire [15:0] a, b, c,
    input  wire [63:0] p0, p1,
    output wire         done,
    output wire         abort,
    // small polynomials (f, g sources; F, G sinks)
    output wire        sm_sel,
    output wire [8:0]  sm_addr,
    input  wire signed [7:0] sm_rdata,
    output wire        sm_we,
    output wire [7:0]  sm_wdata,
    // fpoly int source (SMALL2FP: sel 0 = f, 1 = g)
    output wire [2:0]  int_sel,
    output wire [9:0]  int_addr,
    input  wire [63:0] int_data
);
    wire f_start, f_done, f_busy, f_xwe, b_as, alu_done; wire [12:0] f_xaddr; wire [63:0] f_xwdata, f_xrdata;
    wire [3:0] b_op; wire [63:0] b_a, b_b, alu_y;
    fp_cluster #(.AW(13)) u_fpc (.clk(clk), .rst_n(rst_n),
        .cmd_start(f_start), .cmd_kernel(op[4:0]), .cmd_logn(logn),
        .cmd_a(a[12:0]), .cmd_b(b[12:0]), .cmd_c(c[12:0]), .cmd_k(p0), .cmd_rev(1'b0),
        .cmd_done(f_done), .busy(f_busy),
        .ext_addr(f_xaddr), .ext_wdata(f_xwdata), .ext_we(f_xwe), .ext_rdata(f_xrdata),
        .int_sel(int_sel), .int_addr(int_addr), .int_data(int_data),
        .smp_start(), .smp_mu(), .smp_isig(), .smp_done(1'b0), .smp_z(32'd0),
        .aux_start(b_as), .aux_op(b_op), .aux_a(b_a), .aux_b(b_b), .alu_done(alu_done), .alu_y(alu_y));
    kg_solver_core u_core (.clk(clk), .rst_n(rst_n), .start(start), .op(op), .logn(logn), .a(a), .b(b), .c(c), .p0(p0), .p1(p1), .done(done), .abort(abort), .sm_sel(sm_sel), .sm_addr(sm_addr), .sm_rdata(sm_rdata), .sm_we(sm_we), .sm_wdata(sm_wdata),
        .f_start(f_start), .f_done(f_done), .f_busy(f_busy), .f_xaddr(f_xaddr), .f_xwdata(f_xwdata), .f_xwe(f_xwe),
        .f_xrdata(f_xrdata), .b_as(b_as), .b_op(b_op), .b_a(b_a), .b_b(b_b), .alu_done(alu_done), .alu_y(alu_y));
endmodule

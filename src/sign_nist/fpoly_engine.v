`timescale 1ns/1ps
// =============================================================================
// fpoly_engine.v -- microcoded FFT-domain polynomial engine for Falcon signing
//
// Executes the reference fft.c / sign.c polynomial kernels on a 64-bit scratch
// RAM (word-addressed, same layout as the reference `tmp` buffer of
// sign_dyn). Every per-element program issues exactly the fpr operations of
// the reference macros (FPC_ADD/SUB/MUL/DIV, fpr_half, ...) on the shared,
// bit-exact fpr_alu.
//
//   kernel  name        operands (word addresses)          loop
//   0  ADD        A[u] += B[u]                          u < 2^logn
//   1  SUB        A[u] -= B[u]
//   2  NEG        A[u] = -A[u]
//   3  MULCONST   A[u] *= K
//   4  COPY       A[u] = B[u]   (rev=1: descending, for overlapping memmove)
//   5  RINT       A[u] = (int64)fpr_rint(A[u])
//   6  SMALL2FP   A[u] = fpr_of(int_src[K[2:0]][u])
//   7  ZERO       A[u] = 0
//   8  MULFFT     poly_mul_fft(A, B)                    u < hn
//   9  MULADJ     poly_muladj_fft(A, B)
//   10 MULSELFADJ poly_mulselfadj_fft(A)
//   11 LDL        poly_LDL_fft(g00=A, g01=B, g11=C)
//   12 SPLIT      poly_split_fft(f0=A, f1=B, f=C)
//   13 MERGE      poly_merge_fft(f=A, f0=B, f1=C)
//   14 FFT        Zf(FFT)(A)            (in place)
//   15 IFFT       butterflies of Zf(iFFT)(A); the final 2/n scaling is a
//                 separate MULCONST with K = fpr_p2_tab[logn]
//   18 INVNORM2   poly_invnorm2_fft(d=A, a=B, b=C)       u < hn
//   19 MULAUTOADJ poly_mul_autoadj_fft(A, B)
//   20 DIVAUTOADJ poly_div_autoadj_fft(A, B)
//   16 LEAF       ffSampling leaf: t0=A, t1=B, g00=C:
//                 leaf = sqrt(g00[0]) * inv_sigma[9];
//                 A[0] = of(samp(A[0], leaf)); B[0] = of(samp(B[0], leaf))
// =============================================================================
module fpoly_engine #(
    parameter AW = 13,
    parameter GM_FILE = "mem/fpr_gm_tab.mem"
)(
    input  wire          clk,
    input  wire          rst_n,
    // command
    input  wire          cmd_start,
    input  wire [4:0]    cmd_kernel,
    input  wire [3:0]    cmd_logn,
    input  wire [AW-1:0] cmd_a, cmd_b, cmd_c,
    input  wire [63:0]   cmd_k,
    input  wire          cmd_rev,
    output reg           cmd_done,
    output wire          busy,
    // external RAM port (only when idle)
    input  wire [AW-1:0] ext_addr,
    input  wire [63:0]   ext_wdata,
    input  wire          ext_we,
    output wire [63:0]   ext_rdata,
    // small-integer source (f,g,F,G,hm) read port, 1-cycle latency
    output reg  [2:0]    int_sel,
    output reg  [9:0]    int_addr,
    input  wire [63:0]   int_data,      // sign-extended
    // shared fpr_alu
    output reg           alu_start,
    output reg  [3:0]    alu_op,
    output reg  [63:0]   alu_a,
    output reg  [63:0]   alu_b,
    input  wire          alu_done,
    input  wire [63:0]   alu_y,
    // sampler
    output reg           smp_start,
    output reg  [63:0]   smp_mu,
    output reg  [63:0]   smp_isig,
    input  wire          smp_done,
    input  wire [31:0]   smp_z
);
    localparam [63:0] FPR_ONE = 64'd4607182418800017408;
    localparam [63:0] INV_SIGMA9 = 64'd4573606369665796042;   // fpr_inv_sigma[9]

    // ------------------------------------------------------------ memories
    (* ram_style = "block" *) reg [63:0] ram [0:(1<<AW)-1];
`include "rom_fpr_gm.vh"

    reg  [AW-1:0] r_addr;
    reg  [63:0]   r_wdata;
    reg           r_we;
    reg  [63:0]   ram_q;
    wire [AW-1:0] m_addr  = busy ? r_addr  : ext_addr;
    wire [63:0]   m_wdata = busy ? r_wdata : ext_wdata;
    wire          m_we    = busy ? r_we    : ext_we;
    always @(posedge clk) begin
        if (m_we) ram[m_addr] <= m_wdata;
        ram_q <= ram[m_addr];
    end
    assign ext_rdata = ram_q;

    // ------------------------------------------------------------ microcode
    localparam T_END=4'd0, T_LD=4'd1, T_ST=4'd2, T_AL=4'd3, T_LDI=4'd4, T_SMP=4'd5;
    localparam O_ADD=4'd0, O_SUB=4'd1, O_MUL=4'd2, O_DIV=4'd3, O_SQRT=4'd4, O_OF=4'd5,
               O_RINT=4'd6, O_HALF=4'd9, O_NEG=4'd11;
    // operand ids: 0..15 registers, 16 K, 17 ZERO, 18 ONE, 19 GM_RE, 20 GM_IM, 21 INV_SIGMA9
    localparam [4:0] K_=5'd16, ZR=5'd17, ONE_=5'd18, GR=5'd19, GI=5'd20, ISG=5'd21;

    function [31:0] LD;  input [4:0] rd; input [2:0] ad; LD = {T_LD, 4'd0, rd, 5'd0, 5'd0, 6'd0, ad}; endfunction
    function [31:0] ST;  input [2:0] ad; input [4:0] rs; ST = {T_ST, 4'd0, 5'd0, rs, 5'd0, 6'd0, ad}; endfunction
    function [31:0] AL;  input [3:0] o; input [4:0] rd, ra, rb; AL = {T_AL, o, rd, ra, rb, 6'd0, 3'd0}; endfunction
    function [31:0] LDI; input [4:0] rd; LDI = {T_LDI, 4'd0, rd, 5'd0, 5'd0, 6'd0, 3'd0}; endfunction
    function [31:0] SMP; input [4:0] rd, ra, rb; SMP = {T_SMP, 4'd0, rd, ra, rb, 6'd0, 3'd0}; endfunction
    localparam [31:0] END = 32'd0;

    // CMUL(dre,dim) = (are,aim)*(bre,bim) with scratch t1,t2 (FPC_MUL order)
    function [31:0] uprog;
        input [4:0] kern; input [5:0] pc;
        reg [31:0] I;
        begin
            I = END;
            case (kern)
            5'd0, 5'd1: case (pc)   // ADD / SUB
                0: I = LD(0, 0); 1: I = LD(1, 1);
                2: I = AL(kern == 5'd0 ? O_ADD : O_SUB, 0, 0, 1);
                3: I = ST(0, 0); endcase
            5'd2: case (pc) 0: I = LD(0, 0); 1: I = AL(O_NEG, 0, 0, 0); 2: I = ST(0, 0); endcase
            5'd3: case (pc) 0: I = LD(0, 0); 1: I = AL(O_MUL, 0, 0, K_); 2: I = ST(0, 0); endcase
            5'd4: case (pc) 0: I = LD(0, 1); 1: I = ST(0, 0); endcase
            5'd5: case (pc) 0: I = LD(0, 0); 1: I = AL(O_RINT, 0, 0, 0); 2: I = ST(0, 0); endcase
            5'd6: case (pc) 0: I = LDI(0); 1: I = AL(O_OF, 0, 0, 0); 2: I = ST(0, 0); endcase
            5'd7: case (pc) 0: I = ST(0, ZR); endcase
            5'd8, 5'd9: case (pc)   // MULFFT / MULADJ: A0,A1 = a ; A2,A3 = b
                0: I = LD(0, 0); 1: I = LD(1, 1); 2: I = LD(2, 2); 3: I = LD(3, 3);
                4: I = (kern == 5'd9) ? AL(O_NEG, 3, 3, 0) : AL(O_ADD, 15, 3, ZR);  // NOP for MULFFT
                5: I = AL(O_MUL, 4, 0, 2); 6: I = AL(O_MUL, 5, 1, 3); 7: I = AL(O_SUB, 6, 4, 5);
                8: I = AL(O_MUL, 4, 0, 3); 9: I = AL(O_MUL, 5, 1, 2); 10: I = AL(O_ADD, 7, 4, 5);
                11: I = ST(0, 6); 12: I = ST(1, 7); endcase
            5'd10: case (pc)        // MULSELFADJ
                0: I = LD(0, 0); 1: I = LD(1, 1);
                2: I = AL(O_MUL, 4, 0, 0); 3: I = AL(O_MUL, 5, 1, 1); 4: I = AL(O_ADD, 6, 4, 5);
                5: I = ST(0, 6); 6: I = ST(1, ZR); endcase
            5'd11: case (pc)        // LDL: g00=A0,A1 g01=A2,A3 g11=A4,A5
                0: I = LD(0, 0); 1: I = LD(1, 1); 2: I = LD(2, 2); 3: I = LD(3, 3);
                4: I = LD(8, 4); 5: I = LD(9, 5);
                6: I = AL(O_MUL, 4, 0, 0); 7: I = AL(O_MUL, 5, 1, 1); 8: I = AL(O_ADD, 4, 4, 5);
                9: I = AL(O_DIV, 4, ONE_, 4);
                10: I = AL(O_MUL, 5, 0, 4); 11: I = AL(O_NEG, 6, 1, 0); 12: I = AL(O_MUL, 6, 6, 4);
                13: I = AL(O_MUL, 7, 2, 5); 14: I = AL(O_MUL, 10, 3, 6); 15: I = AL(O_SUB, 11, 7, 10);
                16: I = AL(O_MUL, 7, 2, 6); 17: I = AL(O_MUL, 10, 3, 5); 18: I = AL(O_ADD, 12, 7, 10);
                19: I = AL(O_NEG, 13, 3, 0);
                20: I = AL(O_MUL, 7, 11, 2); 21: I = AL(O_MUL, 10, 12, 13); 22: I = AL(O_SUB, 4, 7, 10);
                23: I = AL(O_MUL, 7, 11, 13); 24: I = AL(O_MUL, 10, 12, 2); 25: I = AL(O_ADD, 5, 7, 10);
                26: I = AL(O_SUB, 8, 8, 4); 27: I = AL(O_SUB, 9, 9, 5);
                28: I = ST(4, 8); 29: I = ST(5, 9);
                30: I = ST(2, 11); 31: I = AL(O_NEG, 12, 12, 0); 32: I = ST(3, 12); endcase
            5'd12: case (pc)        // SPLIT element: A0..A3 = f, A4,A5 = f0, A6,A7 = f1
                0: I = LD(0, 0); 1: I = LD(1, 1); 2: I = LD(2, 2); 3: I = LD(3, 3);
                4: I = AL(O_ADD, 4, 0, 2); 5: I = AL(O_ADD, 5, 1, 3);
                6: I = AL(O_HALF, 4, 4, 0); 7: I = AL(O_HALF, 5, 5, 0);
                8: I = ST(4, 4); 9: I = ST(5, 5);
                10: I = AL(O_SUB, 6, 0, 2); 11: I = AL(O_SUB, 7, 1, 3); 12: I = AL(O_NEG, 8, GI, 0);
                13: I = AL(O_MUL, 4, 6, GR); 14: I = AL(O_MUL, 5, 7, 8); 15: I = AL(O_SUB, 9, 4, 5);
                16: I = AL(O_MUL, 4, 6, 8); 17: I = AL(O_MUL, 5, 7, GR); 18: I = AL(O_ADD, 10, 4, 5);
                19: I = AL(O_HALF, 9, 9, 0); 20: I = AL(O_HALF, 10, 10, 0);
                21: I = ST(6, 9); 22: I = ST(7, 10); endcase
            5'd13: case (pc)        // MERGE element: A0,A1 = f0 ; A2,A3 = f1 ; A4..A7 = f
                0: I = LD(0, 0); 1: I = LD(1, 1); 2: I = LD(2, 2); 3: I = LD(3, 3);
                4: I = AL(O_MUL, 4, 2, GR); 5: I = AL(O_MUL, 5, 3, GI); 6: I = AL(O_SUB, 6, 4, 5);
                7: I = AL(O_MUL, 4, 2, GI); 8: I = AL(O_MUL, 5, 3, GR); 9: I = AL(O_ADD, 7, 4, 5);
                10: I = AL(O_ADD, 8, 0, 6); 11: I = AL(O_ADD, 9, 1, 7); 12: I = ST(4, 8); 13: I = ST(5, 9);
                14: I = AL(O_SUB, 8, 0, 6); 15: I = AL(O_SUB, 9, 1, 7); 16: I = ST(6, 8); 17: I = ST(7, 9);
                endcase
            5'd14: case (pc)        // FFT butterfly: x = A0,A1 ; y = A2,A3 ; s = gm
                0: I = LD(0, 0); 1: I = LD(1, 1); 2: I = LD(2, 2); 3: I = LD(3, 3);
                4: I = AL(O_MUL, 4, 2, GR); 5: I = AL(O_MUL, 5, 3, GI); 6: I = AL(O_SUB, 6, 4, 5);
                7: I = AL(O_MUL, 4, 2, GI); 8: I = AL(O_MUL, 5, 3, GR); 9: I = AL(O_ADD, 7, 4, 5);
                10: I = AL(O_ADD, 8, 0, 6); 11: I = AL(O_ADD, 9, 1, 7); 12: I = ST(0, 8); 13: I = ST(1, 9);
                14: I = AL(O_SUB, 8, 0, 6); 15: I = AL(O_SUB, 9, 1, 7); 16: I = ST(2, 8); 17: I = ST(3, 9);
                endcase
            5'd15: case (pc)        // iFFT butterfly: x = A0,A1 ; y = A2,A3 ; s = (gm_re, -gm_im)
                0: I = LD(0, 0); 1: I = LD(1, 1); 2: I = LD(2, 2); 3: I = LD(3, 3);
                4: I = AL(O_ADD, 4, 0, 2); 5: I = AL(O_ADD, 5, 1, 3); 6: I = ST(0, 4); 7: I = ST(1, 5);
                8: I = AL(O_SUB, 6, 0, 2); 9: I = AL(O_SUB, 7, 1, 3); 10: I = AL(O_NEG, 8, GI, 0);
                11: I = AL(O_MUL, 4, 6, GR); 12: I = AL(O_MUL, 5, 7, 8); 13: I = AL(O_SUB, 9, 4, 5);
                14: I = AL(O_MUL, 4, 6, 8); 15: I = AL(O_MUL, 5, 7, GR); 16: I = AL(O_ADD, 10, 4, 5);
                17: I = ST(2, 9); 18: I = ST(3, 10); endcase
            5'd16: case (pc)        // LEAF: A0 = t0[0], A1 = t1[0], A2 = g00[0]
                0: I = LD(0, 2); 1: I = AL(O_SQRT, 0, 0, 0); 2: I = AL(O_MUL, 0, 0, ISG);
                3: I = LD(1, 0); 4: I = SMP(2, 1, 0); 5: I = AL(O_OF, 2, 2, 0); 6: I = ST(0, 2);
                7: I = LD(1, 1); 8: I = SMP(2, 1, 0); 9: I = AL(O_OF, 2, 2, 0); 10: I = ST(1, 2);
                endcase
            5'd18: case (pc)        // INVNORM2: d=A0 ; a=A2,A3 ; b=A4,A5
                0: I = LD(0, 2); 1: I = LD(1, 3); 2: I = LD(2, 4); 3: I = LD(3, 5);
                4: I = AL(O_MUL, 4, 0, 0); 5: I = AL(O_MUL, 5, 1, 1); 6: I = AL(O_ADD, 6, 4, 5);
                7: I = AL(O_MUL, 4, 2, 2); 8: I = AL(O_MUL, 5, 3, 3); 9: I = AL(O_ADD, 7, 4, 5);
                10: I = AL(O_ADD, 8, 6, 7); 11: I = AL(O_DIV, 8, ONE_, 8); 12: I = ST(0, 8); endcase
            5'd19: case (pc)        // MULAUTOADJ: a=A0,A1 ; b=A2
                0: I = LD(0, 0); 1: I = LD(1, 1); 2: I = LD(2, 2);
                3: I = AL(O_MUL, 0, 0, 2); 4: I = AL(O_MUL, 1, 1, 2); 5: I = ST(0, 0); 6: I = ST(1, 1); endcase
            5'd20: case (pc)        // DIVAUTOADJ: ib = 1/b[u]
                0: I = LD(0, 0); 1: I = LD(1, 1); 2: I = LD(2, 2); 3: I = AL(O_DIV, 2, ONE_, 2);
                4: I = AL(O_MUL, 0, 0, 2); 5: I = AL(O_MUL, 1, 1, 2); 6: I = ST(0, 0); 7: I = ST(1, 1); endcase
            5'd17: case (pc)        // two scalar copies: A1 <- A0 ; A3 <- A2 (split/merge u=0)
                0: I = LD(0, 0); 1: I = ST(1, 0); 2: I = LD(0, 2); 3: I = ST(3, 0); endcase
            default: I = END;
            endcase
            uprog = I;
        end
    endfunction

    // ------------------------------------------------------------ state
    // Issue unit: two element contexts (c = 0/1) run the per-element
    // microprogram concurrently, one instruction issued per cycle, in order
    // within a context. Register scoreboard (RAW/WAW), WAR against queued
    // stores, an 8-entry store queue, and address checks between the older
    // and the younger element keep the result identical to sequential
    // execution. ALU ops are pipelined (tag FIFO, in-order completion);
    // DIV/SQRT and sampler calls drain the ALU first and run alone.
    reg [4:0]    ckern;          // command kernel
    reg [3:0]    logn;
    reg [AW-1:0] ba, bb, bc;
    reg [63:0]   kc;
    reg          rev;
    reg          active;
    reg [10:0]   u, ulen;
    reg [9:0]    fj, fj2, fi1, ft, fm;
    reg [3:0]    fstage;
    reg [9:0]    hn, qn;
    reg          phase;
    reg          it_more;        // iterator has another element

    // contexts
    reg [4:0]    ck  [0:1];
    reg [5:0]    cpc [0:1];
    reg [5:0]    cpn [0:1];      // cpc + 2 (registered, for the decode prefetch)
    reg [1:0]    cact;
    reg [10:0]   cu  [0:1];
    reg [63:0]   cgre[0:1], cgim[0:1];
    reg [16*AW-1:0] cadrv;       // address slot {ctx, k} at [{ctx,k}*AW +: AW]
    reg          oldc;           // older active context
    reg [63:0]   R [0:31];       // {ctx, id}
    reg [31:0]   pend;

    // store queue
    reg [8*AW-1:0] sq_av;        // entry q address at [q*AW +: AW]
    reg [47:0]   sq_rv;          // entry q {ctx, operand id} at [q*6 +: 6]
    reg [2:0]    sq_h, sq_t;
    reg [3:0]    sq_n;
    // ALU tag FIFO
    reg [4:0]    af [0:15];
    reg [3:0]    af_h, af_t;
    reg [4:0]    af_n;
    reg          iterb, smpb;
    reg [4:0]    smp_tag;
    // load pipeline
    reg          lp1, lp2, lq1, lq2;      // lp: RAM load, lq: int load
    reg [4:0]    lt1, lt2;

    assign busy = active;

    function [63:0] opnd;
        input c; input [4:0] id;
        begin
            case (id)
                K_:   opnd = kc;
                ZR:   opnd = 64'd0;
                ONE_: opnd = FPR_ONE;
                GR:   opnd = cgre[c];
                GI:   opnd = cgim[c];
                ISG:  opnd = INV_SIGMA9;
                default: opnd = R[{c, id[3:0]}];
            endcase
        end
    endfunction

    // pre-decoded current instruction and its RAM address per context
    // (registered when the context's pc advances or an element is dispatched)
    reg  [31:0]   insr [0:1];
    reg  [AW-1:0] iadr [0:1];
    reg  [31:0]   insn [0:1];    // next instruction (pc + 1), pre-decoded
    wire [31:0] ins0 = insr[0];
    wire [31:0] ins1 = insr[1];

    // ---------------------------------------------------- hazard logic
    // Pure functions: every piece of state is an argument, so continuous
    // assignments re-evaluate exactly when it changes (simulation == synthesis).
    function sq_reads; input [4:0] r; input [47:0] rv; input [2:0] h; input [3:0] n;
        integer q; reg hit; reg [5:0] e;
        begin hit = 1'b0;
            for (q = 0; q < 8; q = q + 1) begin
                e = rv[q*6 +: 6];
                if (((q - h) & 7) < n && e[4] == 1'b0 && {e[5], e[3:0]} == r) hit = 1'b1;
            end
            sq_reads = hit; end endfunction
    function sq_hit; input [AW-1:0] ad; input [8*AW-1:0] av; input [2:0] h; input [3:0] n;
        integer q; reg hit;
        begin hit = 1'b0;
            for (q = 0; q < 8; q = q + 1)
                if (((q - h) & 7) < n && av[q*AW +: AW] == ad) hit = 1'b1;
            sq_hit = hit; end endfunction
    function adr_in; input c; input [AW-1:0] ad; input [16*AW-1:0] cv;
        integer q; reg hit;
        begin hit = 1'b0;
            for (q = 0; q < 8; q = q + 1) if (cv[(c*8 + q)*AW +: AW] == ad) hit = 1'b1;
            adr_in = hit; end endfunction
    function rdy; input c; input [4:0] id; input [31:0] pd;
        rdy = (id >= 5'd16) || !pd[{c, id[3:0]}]; endfunction

    wire [5:0] sq_hr   = sq_rv[sq_h*6 +: 6];
    wire       st_exec = (sq_n != 0) && rdy(sq_hr[5], sq_hr[4:0], pend);

    function can_issue;
        input c; input [31:0] I; input [31:0] pd; input [47:0] rv; input [8*AW-1:0] av;
        input [2:0] h; input [3:0] n; input [16*AW-1:0] cv; input [1:0] ca; input oc;
        input ib; input sb; input [4:0] an; input sx; input [AW-1:0] ad;
        reg [3:0] t, o; reg [4:0] rd, ra, rb;
        reg dok, oo, iter;
        begin
            t = I[31:28]; o = I[27:24]; rd = I[23:19]; ra = I[18:14]; rb = I[13:9];
            dok = !pd[{c, rd[3:0]}] && !sq_reads({c, rd[3:0]}, rv, h, n);
            oo  = ca[~c] && (oc != c);              // the other context is older and active
            iter = (o == O_DIV) || (o == O_SQRT);
            case (t)
                T_END: can_issue = 1'b1;
                T_LD:  can_issue = !sx && dok && !sq_hit(ad, av, h, n) && !(oo && adr_in(~c, ad, cv));
                T_LDI: can_issue = dok;
                T_ST:  can_issue = (n < 8) && !(oo && adr_in(~c, ad, cv));
                T_AL:  can_issue = rdy(c, ra, pd) && rdy(c, rb, pd) && dok && !ib && !sb &&
                                   (iter ? (an == 0) : (an < 5'd15));
                T_SMP: can_issue = rdy(c, ra, pd) && rdy(c, rb, pd) && dok && !ib && !sb && (an == 0);
                default: can_issue = 1'b1;
            endcase
        end
    endfunction
    wire ok0 = cact[0] && can_issue(1'b0, ins0, pend, sq_rv, sq_av, sq_h, sq_n, cadrv, cact, oldc, iterb, smpb, af_n, st_exec, iadr[0]);
    wire ok1 = cact[1] && can_issue(1'b1, ins1, pend, sq_rv, sq_av, sq_h, sq_n, cadrv, cact, oldc, iterb, smpb, af_n, st_exec, iadr[1]);
    // older context first
    wire       do_iss = ok0 || ok1;
    wire       ic     = (oldc == 1'b0) ? (ok0 ? 1'b0 : 1'b1) : (ok1 ? 1'b1 : 1'b0);
    wire [31:0] I     = ic ? ins1 : ins0;
    wire [3:0]  i_t   = I[31:28];
    wire [3:0]  i_op  = I[27:24];
    wire [4:0]  i_rd  = I[23:19];
    wire [4:0]  i_ra  = I[18:14];
    wire [4:0]  i_rb  = I[13:9];
    wire [2:0]  i_ad  = I[2:0];

    // free context for dispatch
    wire        can_disp = active && it_more && (!cact[0] || !cact[1]);
    wire        all_idle = !cact[0] && !cact[1] && !it_more && (sq_n == 0) && (af_n == 0) &&
                           !lp1 && !lp2 && !lq1 && !lq2 && !iterb && !smpb;

    // ---------------------------------------------------- element address generation
    reg [AW-1:0] na [0:7];
    reg [10:0]   gidx;
    always @(*) begin : agen
        integer q;
        for (q = 0; q < 8; q = q + 1) na[q] = {AW{1'b1}};
        case (ckern)
        5'd0,5'd1,5'd2,5'd3,5'd4,5'd5,5'd6,5'd7: begin
            na[0] = ba + u; na[1] = bb + u;
        end
        5'd8,5'd9,5'd10,5'd11,5'd18,5'd19,5'd20: begin
            na[0] = ba + u; na[1] = ba + u + hn;
            na[2] = bb + u; na[3] = bb + u + hn;
            na[4] = bc + u; na[5] = bc + u + hn;
        end
        5'd12: if (!phase) begin
            na[0] = bc; na[1] = ba; na[2] = bc + hn; na[3] = bb;
        end else begin
            na[0] = bc + 2*u; na[1] = bc + 2*u + hn;
            na[2] = bc + 2*u + 1; na[3] = bc + 2*u + 1 + hn;
            na[4] = ba + u; na[5] = ba + u + qn;
            na[6] = bb + u; na[7] = bb + u + qn;
        end
        5'd13: if (!phase) begin
            na[0] = bb; na[1] = ba; na[2] = bc; na[3] = ba + hn;
        end else begin
            na[0] = bb + u; na[1] = bb + u + qn;
            na[2] = bc + u; na[3] = bc + u + qn;
            na[4] = ba + 2*u; na[5] = ba + 2*u + hn;
            na[6] = ba + 2*u + 1; na[7] = ba + 2*u + 1 + hn;
        end
        5'd14, 5'd15: begin
            na[0] = ba + fj; na[1] = ba + fj + hn;
            na[2] = ba + fj + ft; na[3] = ba + fj + ft + hn;
        end
        5'd16: begin na[0] = ba; na[1] = bb; na[2] = bc; end
        default: ;
        endcase
        case (ckern)
            5'd12, 5'd13: gidx = (u + hn) << 1;
            5'd14, 5'd15: gidx = (fm + fi1) << 1;
            default: gidx = 0;
        endcase
    end
    wire [4:0] nkern = ((ckern == 5'd12 || ckern == 5'd13) && !phase) ? 5'd17 : ckern;

    integer k;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            active <= 1'b0; cmd_done <= 1'b0; ckern <= 0;
            r_we <= 1'b0; r_addr <= 0; r_wdata <= 0; alu_start <= 1'b0; alu_op <= 0;
            alu_a <= 0; alu_b <= 0; smp_start <= 1'b0; smp_mu <= 0; smp_isig <= 0;
            int_sel <= 0; int_addr <= 0; u <= 0; ulen <= 0; logn <= 0; ba <= 0; bb <= 0; bc <= 0;
            kc <= 0; rev <= 0; fj <= 0; fj2 <= 0; fi1 <= 0; ft <= 0; fm <= 0;
            fstage <= 0; hn <= 0; qn <= 0; phase <= 0; it_more <= 1'b0;
            oldc <= 1'b0; pend <= 0; sq_h <= 0; sq_t <= 0; sq_n <= 0; af_h <= 0; af_t <= 0; af_n <= 0;
            iterb <= 1'b0; smpb <= 1'b0; smp_tag <= 0; lp1 <= 0; lp2 <= 0; lq1 <= 0; lq2 <= 0; lt1 <= 0; lt2 <= 0;
            cact <= 2'b00;
            for (k = 0; k < 2; k = k + 1) begin
                ck[k] <= 0; cpc[k] <= 0; cpn[k] <= 6'd2; insn[k] <= 0; insr[k] <= 0; iadr[k] <= 0; cu[k] <= 0; cgre[k] <= 0; cgim[k] <= 0;
            end
            for (k = 0; k < 32; k = k + 1) R[k] <= 64'd0;
            cadrv <= 0;
            for (k = 0; k < 16; k = k + 1) af[k] <= 0;
            sq_av <= 0; sq_rv <= 0;
        end else begin : main
            reg [31:0] pn;
            reg [3:0]  sqn_n; reg [4:0] afn_n;
            reg        adv; reg [31:0] nI;
            adv = 1'b0;
            cmd_done <= 1'b0; r_we <= 1'b0; alu_start <= 1'b0; smp_start <= 1'b0;
            pn = pend; sqn_n = sq_n; afn_n = af_n;

            // ---------------- write-backs
            lp2 <= lp1; lq2 <= lq1; lt2 <= lt1; lp1 <= 1'b0; lq1 <= 1'b0;
            if (lp2) begin R[lt2] <= ram_q;    pn[lt2] = 1'b0; end
            if (lq2) begin R[lt2] <= int_data; pn[lt2] = 1'b0; end
            if (alu_done && !smpb && af_n != 0) begin   // only results of ops issued here
                                                          // (kg_solver bridges share the ALU)
                R[af[af_h]] <= alu_y; pn[af[af_h]] = 1'b0;
                af_h <= af_h + 1; afn_n = afn_n - 1; iterb <= 1'b0;
            end
            if (smp_done && smpb) begin
                R[smp_tag] <= {{32{smp_z[31]}}, smp_z}; pn[smp_tag] = 1'b0; smpb <= 1'b0;
            end

            // ---------------- store queue head
            if (st_exec) begin
                r_addr <= sq_av[sq_h*AW +: AW]; r_wdata <= opnd(sq_hr[5], sq_hr[4:0]); r_we <= 1'b1;
                sq_h <= sq_h + 1; sqn_n = sqn_n - 1;
            end

            // ---------------- issue (one instruction)
            if (do_iss) begin
                case (i_t)
                T_END: begin
                    cact[ic] <= 1'b0;
                    if (oldc == ic) oldc <= ~ic;
                end
                T_LD: begin
                    r_addr <= iadr[ic]; lp1 <= 1'b1; lt1 <= {ic, i_rd[3:0]};
                    pn[{ic, i_rd[3:0]}] = 1'b1; adv = 1'b1;
                end
                T_LDI: begin
                    int_sel <= kc[2:0]; int_addr <= cu[ic][9:0]; lq1 <= 1'b1; lt1 <= {ic, i_rd[3:0]};
                    pn[{ic, i_rd[3:0]}] = 1'b1; adv = 1'b1;
                end
                T_ST: begin
                    sq_av[sq_t*AW +: AW] <= iadr[ic]; sq_rv[sq_t*6 +: 6] <= {ic, i_ra};
                    sq_t <= sq_t + 1; sqn_n = sqn_n + 1; adv = 1'b1;
                end
                T_AL: begin
                    alu_op <= i_op; alu_a <= opnd(ic, i_ra); alu_b <= opnd(ic, i_rb); alu_start <= 1'b1;
                    af[af_t] <= {ic, i_rd[3:0]}; af_t <= af_t + 1; afn_n = afn_n + 1;
                    if (i_op == O_DIV || i_op == O_SQRT) iterb <= 1'b1;
                    pn[{ic, i_rd[3:0]}] = 1'b1; adv = 1'b1;
                end
                T_SMP: begin
                    smp_mu <= opnd(ic, i_ra); smp_isig <= opnd(ic, i_rb); smp_start <= 1'b1;
                    smpb <= 1'b1; smp_tag <= {ic, i_rd[3:0]};
                    pn[{ic, i_rd[3:0]}] = 1'b1; adv = 1'b1;
                end
                default: begin cact[ic] <= 1'b0; if (oldc == ic) oldc <= ~ic; end
                endcase
            end
            if (adv) begin
                nI = insn[ic];
                cpc[ic] <= cpc[ic] + 6'd1; insr[ic] <= nI; iadr[ic] <= cadrv[{ic, nI[2:0]}*AW +: AW];
                insn[ic] <= uprog(ck[ic], cpn[ic]); cpn[ic] <= cpn[ic] + 6'd1;
            end
            pend <= pn; sq_n <= sqn_n; af_n <= afn_n;

            // ---------------- command start / element dispatch / completion
            if (!active) begin
                if (cmd_start) begin
                    active <= 1'b1;
                    ckern <= cmd_kernel; logn <= cmd_logn;
                    ba <= cmd_a; bb <= cmd_b; bc <= cmd_c; kc <= cmd_k; rev <= cmd_rev;
                    hn <= (10'd1 << cmd_logn) >> 1;
                    qn <= (10'd1 << cmd_logn) >> 2;
                    phase <= 1'b0;
                    it_more <= 1'b1;
                    case (cmd_kernel)
                    5'd0,5'd1,5'd2,5'd3,5'd4,5'd5,5'd6,5'd7: begin
                        ulen <= 11'd1 << cmd_logn; u <= cmd_rev ? ((11'd1 << cmd_logn) - 1) : 0;
                    end
                    5'd8,5'd9,5'd10,5'd11,5'd18,5'd19,5'd20: begin ulen <= (11'd1 << cmd_logn) >> 1; u <= 0; end
                    5'd12,5'd13: begin ulen <= (11'd1 << cmd_logn) >> 2; u <= 0; end
                    5'd14: begin
                        fstage <= 4'd1; fm <= 10'd2; ft <= ((10'd1 << cmd_logn) >> 1) >> 1; fi1 <= 0; fj <= 0;
                        fj2 <= ((10'd1 << cmd_logn) >> 1) >> 1;
                        if (cmd_logn <= 1) it_more <= 1'b0;
                    end
                    5'd15: begin
                        fstage <= cmd_logn; fm <= (10'd1 << cmd_logn) >> 1; ft <= 10'd1; fi1 <= 0;
                        fj <= 0; fj2 <= 10'd1;
                        if (cmd_logn <= 1) it_more <= 1'b0;
                    end
                    5'd16: begin u <= 0; ulen <= 1; end
                    default: it_more <= 1'b0;
                    endcase
                end
            end else if (can_disp) begin : disp
                reg f;
                f = cact[0] ? 1'b1 : 1'b0;
                for (k = 0; k < 8; k = k + 1) cadrv[{f, k[2:0]}*AW +: AW] <= na[k];
                cgre[f] <= fpr_gm_rom(gidx[9:0]); cgim[f] <= fpr_gm_rom(gidx[9:0] + 10'd1);
                ck[f] <= nkern; cpc[f] <= 0; cpn[f] <= 6'd2; insn[f] <= uprog(nkern, 6'd1); cact[f] <= 1'b1; cu[f] <= u;
                insr[f] <= uprog(nkern, 6'd0);
                iadr[f] <= (nkern == 5'd16 || nkern == 5'd18) ? na[2] : (nkern == 5'd4) ? na[1] : na[0];   // pc-0 address slot per kernel
                if (!cact[~f] || (do_iss && (i_t == T_END) && ic == ~f)) oldc <= f;
                // advance the iterator (reference loop order)
                case (ckern)
                5'd12, 5'd13: begin
                    if (!phase) begin
                        phase <= 1'b1; u <= 0;
                        if (qn == 0) it_more <= 1'b0;
                    end else if (u + 1 >= ulen) it_more <= 1'b0;
                    else u <= u + 1;
                end
                5'd14: begin
                    if (fj + 1 < fj2) fj <= fj + 1;
                    else if (fi1 + 1 < (fm >> 1)) begin
                        fi1 <= fi1 + 1;
                        fj  <= (fi1 + 1) * (ft << 1);
                        fj2 <= (fi1 + 1) * (ft << 1) + ft;
                    end else if (fstage + 1 < logn) begin
                        fstage <= fstage + 1; fm <= fm << 1; ft <= ft >> 1;
                        fi1 <= 0; fj <= 0; fj2 <= ft >> 1;
                    end else it_more <= 1'b0;
                end
                5'd15: begin
                    if (fj + 1 < fj2) fj <= fj + 1;
                    else if ((fi1 + 1) * (ft << 1) < hn) begin
                        fi1 <= fi1 + 1;
                        fj  <= (fi1 + 1) * (ft << 1);
                        fj2 <= (fi1 + 1) * (ft << 1) + ft;
                    end else if (fstage > 2) begin
                        fstage <= fstage - 1; ft <= ft << 1; fm <= fm >> 1;
                        fi1 <= 0; fj <= 0; fj2 <= ft << 1;
                    end else it_more <= 1'b0;
                end
                default: begin
                    if ((!rev && (u + 1 >= ulen)) || (rev && u == 0)) it_more <= 1'b0;
                    else u <= rev ? u - 1 : u + 1;
                end
                endcase
            end else if (all_idle) begin
                cmd_done <= 1'b1; active <= 1'b0;
            end
        end
    end
`ifdef FPE_DEBUG
    reg [31:0] dbg_cyc = 0, dbg_last = 0;
    always @(posedge clk) begin
        dbg_cyc <= dbg_cyc + 1;
        if (do_iss || cmd_done || !active) dbg_last <= dbg_cyc;
        if (active && dbg_cyc - dbg_last >= 2000 && (dbg_cyc - dbg_last) % 100000 == 2000)
            $display("FPE STALL t=%0t kern=%0d it_more=%0d cact=%0d%0d ck=%0d/%0d pc=%0d/%0d ins=%h/%h ok=%0d%0d pend=%h sq_n=%0d af_n=%0d iterb=%0d smpb=%0d lp=%0d%0d oldc=%0d",
                $time, ckern, it_more, cact[0], cact[1], ck[0], ck[1], cpc[0], cpc[1], ins0, ins1, ok0, ok1, pend, sq_n, af_n, iterb, smpb, lp1, lp2, oldc);
    end
`endif
endmodule

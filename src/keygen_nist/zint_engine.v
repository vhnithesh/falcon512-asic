`timescale 1ns/1ps
// =============================================================================
// zint_engine.v -- big-integer polynomial engine for the Falcon NTRU solver
//
// Word RAM (32-bit words holding 31-bit limbs, two's complement big integers
// as in the reference keygen.c). Kernels (command op ids as in
// scripts/ref/keygen_prog.c, whose C interpreter defines the semantics and
// was validated against the reference keygen on the official KAT seeds):
//
//  32 FILL      a[0..p0) = p1
//  33 COPY      memmove(a, b, p0 words)
//  34 CONV      d=a += sgn * y^sh * (A (*) B) negacyclic, m = p1>>2 terms,
//               A at b, B at c; p0 = dlen|ds<<10|alen<<20|as<<30|blen<<40|bs<<50
//               Row-oriented: per output row k, all pairs i+j+sh = k (mod m) are
//               multiply-accumulated (1 limb product / cycle, signed top limbs)
//               into 80-bit column accumulators, then the row is updated with
//               one carry pass: exactly d += R mod 2^(31 dlen).
//  35 LOADSMALL a[u] = small[p1][u] & 0x7FFFFFFF  (u < 2^logn, via small port)
//  36 BEZOUT    x = b, y = c (len p0): a = u, p1 = v with x u - y v = 1 (reference
//               zint_bezout: u = x^-1 mod y, v = x - (y^-1 mod x)); abort if gcd != 1
//  37 SUBU      a -= b (unsigned, len p0)
//  38 MULQ      a *= 12289 (len p0); abort on carry out
//  39 SUBSCALED poly_sub_scaled(F=a, f=b, k=c (int32), Flen,Fs,flen,fs,sch,scl)
//               (same row-oriented unit: F_r -= sum_u k[u] * (f_{r-u} << (31 sch + scl)),
//               negacyclic; the reference's per-word int32 carry never overflows,
//               so this is exact arithmetic mod 2^(31 Flen))
//  40 SIGNEXT   per coefficient: words FGlen..slen-1 = sign of word FGlen-1
//  41 COMPACT   cnt rows: a[r*slen + 0..slen) = b[r*llen + 0..slen)
//  42 ADJ       a[0] = b[0]; a[n-u] = -b[u]   (1-limb values)
//  43 MODP      a[u] = centred (b[u] mod p) (b has p0 limbs), p = 2147473409
//  44 CMPQ      a (p0 limbs/coef): coefficient 0 == p1, all others zero; else abort
//  45 RANGE     |one_to_plain(a[u])| <= p0 -> small_out[p1][u]; else abort
//  46 POSODD    a, b (len p0) positive and odd; else abort
// =============================================================================
module zint_engine #(
    parameter AW = 15
)(
    input  wire          clk,
    input  wire          rst_n,
    input  wire          cmd_start,
    input  wire [5:0]    cmd_op,
    input  wire [3:0]    cmd_logn,
    input  wire [AW-1:0] cmd_a, cmd_b, cmd_c,
    input  wire [63:0]   cmd_p0, cmd_p1,
    output reg           cmd_done,
    output reg           cmd_abort,      // valid with cmd_done
    output wire          busy,
    // external port (idle only)
    input  wire [AW-1:0] ext_addr,
    input  wire [31:0]   ext_wdata,
    input  wire          ext_we,
    output wire [31:0]   ext_rdata,
    // small polynomial source / sink (f,g in; F,G out), 1-cycle read latency
    output reg           sm_sel,
    output reg  [8:0]    sm_addr,
    input  wire signed [7:0] sm_rdata,
    output reg           sm_we,
    output reg  [7:0]    sm_wdata
);
    localparam [31:0] P    = 32'd2147473409;      // PRIMES[0].p
    localparam [31:0] RP   = 32'd10239;           // 2^31 mod p
    localparam [31:0] PHALF= 32'd1073736704;      // p >> 1
    localparam [31:0] Q    = 32'd12289;

    // ------------------------------------------------------------- RAM
    (* ram_style = "block" *) reg [31:0] ram [0:(1<<AW)-1];
    reg  [AW-1:0] r_addr; reg [31:0] r_wdata; reg r_we;
    reg  [31:0] q;
    reg           cv_act;            // CONV unit owns port A
    reg  [AW-1:0] cva_addr;
    wire [AW-1:0] m_addr  = !busy ? ext_addr  : cv_act ? cva_addr : r_addr;
    wire [31:0]   m_wdata = !busy ? ext_wdata : r_wdata;
    wire          m_we    = !busy ? ext_we    : (cv_act ? 1'b0 : r_we);
    always @(posedge clk) begin
        if (m_we) ram[m_addr] <= m_wdata;
        q <= ram[m_addr];
    end
    assign ext_rdata = q;
    // port B: CONV only (operand B reads, row write-back)
    reg  [AW-1:0] pb_addr; reg [31:0] pb_wdata; reg pb_we;
    reg  [31:0] qb;
    always @(posedge clk) begin
        if (pb_we) ram[pb_addr] <= pb_wdata;
        qb <= ram[pb_addr];
    end

    // ------------------------------------------------------------- params
    reg [5:0]  op; reg [3:0] logn;
    reg [AW-1:0] A, B, C;
    reg [63:0] p0, p1;
    wire [9:0] F0 = p0[9:0],  F1 = p0[19:10], F2 = p0[29:20], F3 = p0[39:30], F4 = p0[49:40], F5 = p0[59:50];

    // extended GCD unit (port of reference zint_bezout)
    reg        iv_ldx, iv_ldy, iv_start, iv_rdv; reg [6:0] iv_idx, iv_ridx; reg [31:0] iv_data;
    wire       iv_done, iv_ok; wire [31:0] iv_rdata;
    zbez_unit u_bez (.clk(clk), .rst_n(rst_n), .ld_x(iv_ldx), .ld_y(iv_ldy), .ld_idx(iv_idx),
        .ld_data(iv_data), .start(iv_start), .len(p0[7:0]), .done(iv_done), .ok(iv_ok),
        .rd_v(iv_rdv), .rd_idx(iv_ridx), .rd_data(iv_rdata));

    reg [5:0]  st, rs;           // state / return state for helper read
    reg active;
    assign busy = active;

    // generic counters
    reg [15:0] i, j, k, v, w;
    reg [15:0] len, alen, blen, dlen;
    reg        sa, sb, sgn_t, cy;
    reg [31:0] t0, t1, tw, ysg;
    reg [63:0] acc;
    reg [31:0] modr, modt;
    reg [63:0] mp1, mt1;
    reg signed [31:0] kf;
    reg [31:0] kword;

    // mod-p helpers (p < 2^31, 2^31 = p + RP)
    function [31:0] redp; input [63:0] z;     // z < 2^46 -> z mod p
        reg [63:0] y1, y2;
        begin
            y1 = (z >> 31) * RP + (z & 64'h7FFFFFFF);  // < 2^29 + 2^31
            y2 = (y1 >> 31) * RP + (y1 & 64'h7FFFFFFF);
            if (y2 >= P) y2 = y2 - P;
            if (y2 >= P) y2 = y2 - P;
            redp = y2[31:0];
        end
    endfunction

    localparam
      S_IDLE=0, S_DISPATCH=1, S_FILL=2, S_COPY_R=3, S_COPY_W=4, S_SMALL_R=5, S_SMALL_W=6,
      S_RD=7, S_RDW=8,
      S_CV_I=9, S_CV_LA=10, S_CV_J=11, S_CV_LB=12, S_CV_MUL=13, S_CV_ADD=14,
      S_POS=15, S_SUBU=16, S_MULQ=17,
      S_SS_U=18, S_SS_V=19, S_SS_W=20,
      S_SX=21, S_CP=22, S_ADJ=23, S_MODP=24, S_CMPQ=25, S_RANGE=26,
      S_INV=27, S_DONE=28, S_ABORT=29, S_CV_AW=30, S_SS_WW=31;

    // memory helpers: read word at addr then continue in state rs (data in t0)
    task rd; input [AW-1:0] ad; input [5:0] ret;
        begin r_addr <= ad; rs <= ret; st <= S_RD; end
    endtask
    task wr; input [AW-1:0] ad; input [31:0] dta;
        begin r_addr <= ad; r_wdata <= dta; r_we <= 1'b1; end
    endtask

    reg [31:0] carry;
    reg        cv_go; wire cv_done;

    integer z;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE; rs <= S_IDLE; active <= 1'b0; cmd_done <= 1'b0; cmd_abort <= 1'b0;
            r_addr <= 0; r_wdata <= 0; r_we <= 1'b0; op <= 0; logn <= 0; A <= 0; B <= 0; C <= 0;
            p0 <= 0; p1 <= 0; i <= 0; j <= 0; k <= 0; v <= 0; w <= 0; len <= 0; alen <= 0; blen <= 0;
            dlen <= 0; sa <= 0; sb <= 0; sgn_t <= 0; cy <= 0; t0 <= 0; t1 <= 0; tw <= 0; ysg <= 0;
            acc <= 0; modr <= 0; modt <= 0; kf <= 0; kword <= 0; sm_sel <= 0; sm_addr <= 0; sm_we <= 0;
            sm_wdata <= 0; carry <= 0; iv_ldx <= 0; iv_ldy <= 0; iv_start <= 0; iv_idx <= 0;
            iv_ridx <= 0; iv_data <= 0; cv_go <= 0; iv_rdv <= 0;
        end else begin
            cmd_done <= 1'b0; r_we <= 1'b0; sm_we <= 1'b0; cv_go <= 1'b0;
            iv_ldx <= 1'b0; iv_ldy <= 1'b0; iv_start <= 1'b0;
            case (st)
            S_IDLE: if (cmd_start) begin
                active <= 1'b1; cmd_abort <= 1'b0;
                op <= cmd_op; logn <= cmd_logn; A <= cmd_a; B <= cmd_b; C <= cmd_c; p0 <= cmd_p0; p1 <= cmd_p1;
                st <= S_DISPATCH;
            end
            S_DISPATCH: begin
                i <= 0; j <= 0; k <= 0; v <= 0; w <= 0;   // every kernel starts from clean counters
                case (op)
                6'd32: st <= S_FILL;
                6'd33: begin len <= p0[15:0]; st <= S_COPY_R;
                             i <= (A > B) ? p0[15:0] - 1 : 0; end
                6'd35: st <= S_SMALL_R;
                6'd34: st <= S_CV_I;
                6'd46: begin st <= S_POS; end
                6'd37: begin cy <= 0; st <= S_SUBU; end
                6'd38: begin acc <= 0; st <= S_MULQ; end
                6'd36: begin v <= 0; st <= S_INV; end
                6'd39: st <= S_CV_I;
                6'd40: begin st <= S_SX; end
                6'd41: begin st <= S_CP; end
                6'd42: begin st <= S_ADJ; end
                6'd43: begin st <= S_MODP; end
                6'd44: begin st <= S_CMPQ; end
                6'd45: begin st <= S_RANGE; end
                default: st <= S_DONE;
                endcase
            end
            // ---------------- read helper (1-cycle RAM latency)
            S_RD:  st <= S_RDW;
            S_RDW: begin t0 <= q; st <= rs; end
            // ---------------- FILL
            S_FILL: begin
                if (i < p0[15:0]) begin wr(A + i, p1[31:0]); i <= i + 1; end
                else st <= S_DONE;
            end
            // ---------------- COPY (memmove)
            S_COPY_R: begin
                if (len == 0) st <= S_DONE;
                else rd(B + i, S_COPY_W);
            end
            S_COPY_W: begin
                wr(A + i, t0);
                len <= len - 1;
                if (A > B) i <= i - 1; else i <= i + 1;
                st <= S_COPY_R;
            end
            // ---------------- LOADSMALL
            S_SMALL_R: begin
                if (i < (16'd1 << logn)) begin sm_sel <= p1[0]; sm_addr <= i[8:0]; st <= S_SMALL_W; j <= 0; end
                else st <= S_DONE;
            end
            S_SMALL_W: begin       // wait for the 1-cycle small read
                if (j == 1) begin
                    wr(A + i, {{24{sm_rdata[7]}}, sm_rdata} & 32'h7FFFFFFF);
                    i <= i + 1; st <= S_SMALL_R;
                end
                j <= j + 1;
            end
            // ---------------- CONV (separate pipelined unit below)
            S_CV_I: begin cv_go <= 1'b1; st <= S_CV_J; end
            S_CV_J: if (!cv_go && cv_done) st <= S_DONE;
            // ---------------- POSODD: a,b top limbs bit30 clear, low limbs odd
            S_POS: begin
                case (v)
                0: begin v <= 1; rd(A + p0[15:0] - 1, S_POS); end
                1: begin if (t0[30]) st <= S_ABORT; else begin v <= 2; rd(B + p0[15:0] - 1, S_POS); end end
                2: begin if (t0[30]) st <= S_ABORT; else begin v <= 3; rd(A, S_POS); end end
                3: begin if (!t0[0]) st <= S_ABORT; else begin v <= 4; rd(B, S_POS); end end
                default: begin if (!t0[0]) st <= S_ABORT; else st <= S_DONE; end
                endcase
            end
            // ---------------- SUBU  a -= b
            S_SUBU: begin
                if (i == p0[15:0]) st <= S_DONE;
                else if (v == 0) begin v <= 1; rd(B + i, S_SUBU); end
                else if (v == 1) begin t1 <= t0; v <= 2; rd(A + i, S_SUBU); end
                else begin : sub1
                    reg [31:0] ww;
                    ww = t0 - t1 - cy; cy <= ww[31];
                    wr(A + i, ww & 32'h7FFFFFFF); i <= i + 1; v <= 0;
                end
            end
            // ---------------- MULQ
            S_MULQ: begin
                if (i == p0[15:0]) begin if (acc != 0) st <= S_ABORT; else st <= S_DONE; end
                else if (v == 0) begin v <= 1; rd(A + i, S_MULQ); end
                else begin : mq
                    reg [63:0] zz;
                    zz = t0 * Q + acc;
                    wr(A + i, zz[30:0]); acc <= zz >> 31; i <= i + 1; v <= 0;
                end
            end
            // ---------------- SIGNEXT: p0 = FGlen | slen<<10 | llen<<20
            S_SX: begin
                if (i == (16'd1 << logn)) st <= S_DONE;
                else if (v == 0) begin v <= 1; rd(A + i * F2 + F0 - 1, S_SX); end
                else if (v == 1) begin tw <= t0[30] ? 32'h7FFFFFFF : 32'd0; w <= F0; v <= 2; end
                else begin
                    if (w < F1) begin wr(A + i * F2 + w, tw); w <= w + 1; end
                    else begin i <= i + 1; v <= 0; end
                end
            end
            // ---------------- COMPACT: cnt|slen<<10|llen<<20 (rows ascending, w ascending)
            S_CP: begin
                if (i == F0) st <= S_DONE;
                else if (v == 0) begin
                    if (w == F1) begin w <= 0; i <= i + 1; end
                    else begin v <= 1; rd(B + i * F2 + w, S_CP); end
                end else begin wr(A + i * F1 + w, t0); w <= w + 1; v <= 0; end
            end
            // ---------------- ADJ
            S_ADJ: begin
                if (i == (16'd1 << logn)) st <= S_DONE;
                else if (v == 0) begin v <= 1; rd(B + i, S_ADJ); end
                else begin : adj
                    reg [31:0] sx;
                    sx = {t0[30], t0[30:0]};
                    if (i == 0) wr(A, t0);
                    else wr(A + ((16'd1 << logn) - i), (-sx) & 32'h7FFFFFFF);
                    i <= i + 1; v <= 0;
                end
            end
            // ---------------- MODP: Horner from the top limb, then subtract 2^(31 len) if negative
            S_MODP: begin
                if (i == (16'd1 << logn)) st <= S_DONE;
                else if (v == 0) begin modr <= 0; modt <= 32'd1; w <= p0[15:0]; v <= 1; end
                else if (v == 1) begin
                    if (w == 0) v <= 3;
                    else begin v <= 2; rd(B + i * p0[15:0] + w - 1, S_MODP); end
                end else if (v == 2) begin          // 3 registered steps per word (timing)
                    if (w == p0[15:0]) sa <= t0[30];
                    mp1 <= {32'd0, modr} * RP + t0;
                    mt1 <= {32'd0, modt} * RP;
                    v <= 5;
                end else if (v == 5) begin
                    mp1 <= (mp1 >> 31) * RP + (mp1 & 64'h7FFFFFFF);
                    mt1 <= (mt1 >> 31) * RP + (mt1 & 64'h7FFFFFFF);
                    v <= 6;
                end else if (v == 6) begin
                    mp1 <= (mp1 >> 31) * RP + (mp1 & 64'h7FFFFFFF);    // < 2P
                    mt1 <= (mt1 >> 31) * RP + (mt1 & 64'h7FFFFFFF);
                    v <= 7;
                end else if (v == 7) begin : fold3
                    reg [63:0] y2r, y2t;
                    y2r = mp1; y2t = mt1;
                    if (y2r >= P) y2r = y2r - P;
                    if (y2r >= P) y2r = y2r - P;
                    if (y2t >= P) y2t = y2t - P;
                    if (y2t >= P) y2t = y2t - P;
                    modr <= y2r[31:0]; modt <= y2t[31:0];
                    w <= w - 1; v <= 1;
                end else begin : cen
                    reg [31:0] r; reg signed [31:0] c;
                    r = modr;
                    if (sa) r = (r >= modt) ? r - modt : r + P - modt;
                    c = (r > PHALF) ? $signed(r - P) : $signed(r);
                    wr(A + i, c & 32'h7FFFFFFF);
                    i <= i + 1; v <= 0;
                end
            end
            // ---------------- CMPQ (p0 limbs per coefficient)
            S_CMPQ: begin
                if (i == ((16'd1 << logn) * p0[15:0])) st <= S_DONE;
                else if (v == 0) begin v <= 1; rd(A + i, S_CMPQ); end
                else begin
                    if (t0 != ((i == 0) ? p1[31:0] : 32'd0)) st <= S_ABORT;
                    else begin i <= i + 1; v <= 0; end
                end
            end
            // ---------------- RANGE -> small sink
            S_RANGE: begin
                if (i == (16'd1 << logn)) st <= S_DONE;
                else if (v == 0) begin v <= 1; rd(A + i, S_RANGE); end
                else begin : rng
                    reg signed [31:0] zz;
                    zz = {t0[30], t0[30:0]};
                    if (zz < -$signed(p0[31:0]) || zz > $signed(p0[31:0])) st <= S_ABORT;
                    else begin sm_sel <= p1[0]; sm_addr <= i[8:0]; sm_wdata <= zz[7:0]; sm_we <= 1'b1;
                               i <= i + 1; v <= 0; end
                end
            end
            // ---------------- BEZOUT: x=B, y=C, len=p0 -> u at A, v at p1 (zbez_unit)
            S_INV: begin
                case (v)
                0: begin   // load x
                    if (i == p0[15:0]) begin i <= 0; v <= 2; end
                    else begin v <= 1; rd(B + i, S_INV); end
                end
                1: begin iv_ldx <= 1'b1; iv_idx <= i[6:0]; iv_data <= t0; i <= i + 1; v <= 0; end
                2: begin   // load y
                    if (i == p0[15:0]) begin i <= 0; v <= 4; iv_start <= 1'b1; end
                    else begin v <= 3; rd(C + i, S_INV); end
                end
                3: begin iv_ldy <= 1'b1; iv_idx <= i[6:0]; iv_data <= t0; i <= i + 1; v <= 2; end
                4: if (!iv_start && iv_done) begin
                    if (!iv_ok) st <= S_ABORT;
                    else begin i <= 0; v <= 5; iv_rdv <= 1'b0; iv_ridx <= 0; end
                end
                5: begin   // u -> A (async read port)
                    wr(A + i, iv_rdata);
                    if (i + 1 == p0[15:0]) begin i <= 0; iv_ridx <= 0; iv_rdv <= 1'b1; v <= 6; end
                    else begin i <= i + 1; iv_ridx <= i[6:0] + 1; end
                end
                default: begin   // v -> p1
                    wr(p1[AW-1:0] + i, iv_rdata);
                    if (i + 1 == p0[15:0]) st <= S_DONE;
                    else begin i <= i + 1; iv_ridx <= i[6:0] + 1; end
                end
                endcase
            end
            S_DONE:  begin cmd_done <= 1'b1; active <= 1'b0; st <= S_IDLE; end
            S_ABORT: begin cmd_done <= 1'b1; cmd_abort <= 1'b1; active <= 1'b0; st <= S_IDLE; end
            default: st <= S_IDLE;
            endcase
        end
    end
    // =========================================================================
    // CONV unit
    // =========================================================================
    localparam CV_IDLE=0, CV_PRE=1, CV_CLR=2, CV_ROW=3, CV_MAC=4, CV_MDR=5, CV_NORM=6, CV_NDR=7, CV_FIN=8;
    reg [3:0]  cs;
    reg [9:0]  c_m, c_dlen, c_ds, c_alen, c_as, c_blen, c_bs;
    reg        c_sh, c_sgn;
    reg        c_ss;                     // SUBSCALED mode
    reg [9:0]  c_sch; reg [4:0] c_scl;
    reg [30:0] ss_prev; reg ss_ysg;
    reg [9:0]  c_k, c_i, c_j, c_u, c_v, c_w;
    reg [AW-1:0] c_pa, c_pb, c_pd, c_bend;
    reg        c_wrap;
    reg [3:0]  c_dr;
    assign cv_done = (cs == CV_FIN);
    // column accumulators (LUTRAM, one read-modify-write per cycle)
    (* ram_style = "distributed" *) reg signed [79:0] col [0:255];
    // MAC pipeline: c1 RAM out | c2 operands | c3 product | c4 product | c5 accumulate
    reg  [4:0] mv;                       // mv[k] valid in stage c(k+1)
    reg  [7:0] mcol [0:4];
    reg  [4:0] mta, mtb, mng, mfst, mbey, mlst;
    reg signed [32:0] opa, opb;
    reg signed [65:0] pr1, pr2;
    // NORM pipeline: n1 RAM out | n2 add + write
    reg  [1:0] nv;
    reg  [7:0] ncol [0:1];
    reg  [AW-1:0] nad [0:1];
    reg signed [80:0] ncar;
    // limit of u for the current v: u + v < dlen and u < alen
    wire [9:0] c_vrem  = (c_dlen > c_v) ? (c_dlen - c_v) : 10'd0;
    wire [9:0] c_umax  = c_ss ? (c_dlen - c_sch) : ((c_alen < c_vrem) ? c_alen : c_vrem);
    wire       c_lastu = (c_u + 1 >= c_umax);
    wire       c_vend  = c_ss || (c_v + 1 >= c_blen) || (c_v + 1 >= c_dlen);
    // SUBSCALED operand: shifted word of y (sign-extended beyond flen), stage c1
    wire [30:0] ss_raw  = mbey[0] ? {31{ss_ysg}} : q[30:0];
    wire [30:0] ss_hi   = mfst[0] ? 31'd0 : (c_scl == 0 ? 31'd0 : (ss_prev >> (5'd31 - c_scl)));
    wire [30:0] ss_ys   = ((ss_raw << c_scl) & 31'h7FFFFFFF) | ss_hi;

    // column accumulator: one port, read-modify-write at the same address
    wire        col_mac = mv[3];                 // accumulate (product valid in c4)
    wire        col_nrm = nv[0];                 // NORM consume + clear (RAM data valid in n1)
    wire        col_clr = (cs == CV_CLR);
    wire [7:0]  col_a   = col_mac ? mcol[3] : col_nrm ? ncol[0] : c_w[7:0];
    wire signed [79:0] col_r = col[col_a];
    wire signed [79:0] col_wd = col_mac ? (mng[3] ? (col_r - pr2) : (col_r + pr2)) : 80'sd0;
    wire        col_we  = col_mac | col_nrm | col_clr;
    wire signed [80:0] ncar_sum = $signed({50'd0, q[30:0]}) + col_r + ncar;

    // port drive (combinational)
    always @(*) begin
        cva_addr = c_pd + c_w;                 // NORM read of d
        pb_addr  = c_pb + c_v; pb_wdata = 32'd0; pb_we = 1'b0;
        if (cs == CV_MAC) cva_addr = c_pa + c_u;
        if (col_nrm) begin                     // NORM write-back (port B)
            pb_addr = nad[0];
            pb_wdata = {1'b0, ncar_sum[30:0]};
            pb_we = 1'b1;
        end
    end

    integer zz;
    always @(posedge clk) begin
        // MAC datapath
        if (c_ss) begin
            opa <= $signed({2'b00, ss_ys});
            opb <= $signed({qb[31], qb});                 // raw int32 k[u]
            if (mv[0]) begin
                ss_prev <= ss_raw;
                if (mlst[0]) ss_ysg <= q[30];             // sign of y's top limb
            end
        end else begin
            opa <= mta[0] ? $signed({{2{q[30]}}, q[30:0]})  : $signed({2'b00, q[30:0]});
            opb <= mtb[0] ? $signed({{2{qb[30]}}, qb[30:0]}) : $signed({2'b00, qb[30:0]});
        end
        pr1 <= opa * opb;
        pr2 <= pr1;
        if (col_we) col[col_a] <= col_wd;
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            cs <= CV_IDLE; cv_act <= 1'b0; c_m <= 0; c_dlen <= 0; c_ds <= 0; c_alen <= 0; c_as <= 0;
            c_blen <= 0; c_bs <= 0; c_sh <= 0; c_sgn <= 0; c_k <= 0; c_i <= 0; c_j <= 0; c_u <= 0;
            c_v <= 0; c_w <= 0; c_pa <= 0; c_pb <= 0; c_pd <= 0; c_bend <= 0; c_wrap <= 0; c_dr <= 0;
            mv <= 0; mta <= 0; mtb <= 0; mng <= 0; nv <= 0; ncar <= 0;
            mfst <= 0; mbey <= 0; mlst <= 0; c_ss <= 0; c_sch <= 0; c_scl <= 0;
            for (zz = 0; zz < 5; zz = zz + 1) mcol[zz] <= 0;
            ncol[0] <= 0; ncol[1] <= 0; nad[0] <= 0; nad[1] <= 0;
        end else begin
            // pipeline shift
            mv <= {mv[3:0], 1'b0}; mta <= {mta[3:0], 1'b0}; mtb <= {mtb[3:0], 1'b0}; mng <= {mng[3:0], 1'b0};
            mfst <= {mfst[3:0], 1'b0}; mbey <= {mbey[3:0], 1'b0}; mlst <= {mlst[3:0], 1'b0};
            for (zz = 1; zz < 5; zz = zz + 1) mcol[zz] <= mcol[zz-1];
            nv <= {nv[0], 1'b0}; ncol[1] <= ncol[0]; nad[1] <= nad[0];
            if (col_nrm) ncar <= ncar_sum >>> 31;
            case (cs)
            CV_IDLE: if (cv_go) begin
                cv_act <= 1'b1;
                c_dlen <= F0; c_ds <= F1; c_alen <= F2; c_as <= F3;
                c_k <= 0; c_w <= 0; c_pd <= A; cs <= CV_PRE;
                if (op == 6'd39) begin                // SUBSCALED: k (int32, stride 1), F -= ...
                    c_ss <= 1'b1; c_blen <= 10'd1; c_bs <= 10'd1; c_sch <= F4; c_scl <= F5[4:0];
                    c_m <= 10'd1 << logn; c_sh <= 1'b0; c_sgn <= 1'b1;
                end else begin
                    c_ss <= 1'b0; c_blen <= F4; c_bs <= F5; c_sch <= 10'd0; c_scl <= 5'd0;
                    c_m <= p1[11:2]; c_sh <= p1[0]; c_sgn <= p1[1];
                end
            end
            CV_PRE: begin c_bend <= C + (c_m - 1) * c_bs; cs <= CV_CLR; end
            CV_CLR: begin
                if (c_w + 1 >= c_dlen || c_w == 10'd255) begin c_w <= 0; cs <= CV_ROW; end
                else c_w <= c_w + 1;
            end
            // start row k: i = 0, j = k - sh (mod m)
            CV_ROW: begin
                if (c_k == c_m) cs <= CV_FIN;
                else begin
                    c_i <= 0; c_u <= 0; c_v <= 0; c_pa <= B;
                    if (c_k < {9'd0, c_sh}) begin       // k=0, sh=1 -> j = m-1, wrapped
                        c_j <= c_m - 1; c_pb <= c_bend; c_wrap <= 1'b1;
                    end else begin
                        c_j <= c_k - c_sh; c_pb <= C + (c_k - c_sh) * c_bs; c_wrap <= 1'b0;
                    end
                    cs <= CV_MAC;
                end
            end
            // one limb product per cycle
            CV_MAC: begin
                if (c_umax != 0) begin
                    mv[0] <= 1'b1; mcol[0] <= c_ss ? (c_sch + c_u) : (c_u + c_v);
                    mta[0] <= (c_u + 1 == c_alen); mtb[0] <= (c_v + 1 == c_blen);
                    mng[0] <= c_sgn ^ c_wrap;
                    mfst[0] <= (c_u == 0); mbey[0] <= (c_u >= c_alen); mlst[0] <= (c_u + 1 == c_alen);
                end
                if (c_umax != 0 && !c_lastu) c_u <= c_u + 1;
                else begin
                    c_u <= 0;
                    if (!c_vend) c_v <= c_v + 1;
                    else begin
                        c_v <= 0;
                        // next pair: i+1, j-1 (mod m)
                        if (c_i + 1 == c_m) begin c_dr <= 0; cs <= CV_MDR; end
                        else begin
                            c_i <= c_i + 1; c_pa <= c_pa + c_as;
                            if (c_j == 0) begin c_j <= c_m - 1; c_pb <= c_bend; c_wrap <= ~c_wrap; end
                            else begin c_j <= c_j - 1; c_pb <= c_pb - c_bs; end
                        end
                    end
                end
            end
            // drain the MAC pipeline (last accumulate in c5)
            CV_MDR: begin
                c_dr <= c_dr + 1;
                if (c_dr == 4'd5) begin c_w <= 0; ncar <= 0; cs <= CV_NORM; end
            end
            // row update: d[w] += col[w] + carry, 1 word / cycle
            CV_NORM: begin
                nv[0] <= 1'b1; ncol[0] <= c_w[7:0]; nad[0] <= c_pd + c_w;
                if (c_w + 1 == c_dlen) begin c_dr <= 0; cs <= CV_NDR; end
                else c_w <= c_w + 1;
            end
            CV_NDR: begin
                c_dr <= c_dr + 1;
                if (c_dr == 4'd2) begin c_k <= c_k + 1; c_pd <= c_pd + c_ds; c_w <= 0; cs <= CV_ROW; end
            end
            CV_FIN: begin cv_act <= 1'b0; cs <= CV_IDLE; end
            default: cs <= CV_IDLE;
            endcase
        end
    end
endmodule

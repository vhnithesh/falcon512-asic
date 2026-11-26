`timescale 1ns/1ps
// =============================================================================
// zbez_unit.v -- binary extended GCD for the Falcon NTRU solver, a word-serial
// hardware port of the reference zint_bezout() (falcon round-3 keygen.c):
//   given odd x, y (len 31-bit limbs, len <= 128) find u, v with
//   x*u - y*v = 1, 0 <= u < y, 0 <= v < x;  ok = 0 if gcd(x, y) != 1.
// Outer loop: for (num = 62 len + 30; num >= 30; num -= 30)
//   SCAN   top-down: 64-bit approximations a_hi, b_hi (top two words)
//   INNER  31 divsteps on (a_lo, a_hi, b_lo, b_hi, pa, pb, qa, qb)
//   CORED  (a, b) <- ((a pa + b pb) >> 31, (a qa + b qb) >> 31)    (co_reduce)
//   NEG    conditional negate + 31-bit mask of a and b; flip pa,pb / qa,qb
//   MODU   (u0, u1) <- co_reduce_mod(.., y, y0i) ; FINU finish_mod (2 passes)
//   MODV   (v0, v1) <- co_reduce_mod(.., x, x0i) ; FINV finish_mod (2 passes)
// All arithmetic is bit-exact with the C code (32/64-bit wrapping included).
// Arrays are LUTRAM (one write port, async read). Validated against
// reference zint_bezout vectors (sim/keygen/tb_zbez.v).
// =============================================================================
module zbez_unit (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        ld_x, ld_y,          // load word ld_idx of x / y (idle only)
    input  wire [6:0]  ld_idx,
    input  wire [31:0] ld_data,
    input  wire        start,
    input  wire [7:0]  len,
    output reg         done,
    output reg         ok,
    input  wire        rd_v,                // 0: u, 1: v
    input  wire [6:0]  rd_idx,
    output wire [31:0] rd_data              // async (combinational) read
);
    localparam S_IDLE=0, S_NINV=1, S_ITER=2, S_SCAN=3, S_INNER=4, S_CORED=5, S_CDR=6, S_NEG=7,
               S_MPRE=8, S_MPRE2=9, S_MOD=10, S_SETL=11, S_FIN1=12, S_FIN2=13, S_CHK=14, S_DONE=15, S_MPRE3=16;
    reg [4:0]  st;
    // ------------------------------------------------------------ arrays
    (* ram_style = "distributed" *) reg [31:0] mA [0:127], mB [0:127], mU0 [0:127], mU1 [0:127],
                                             mV0 [0:127], mV1 [0:127], mX [0:127], mY [0:127];
    reg  [6:0]  ra;                          // common read index
    reg  [6:0]  wa;                          // common write index
    reg         weA, weB, weU0, weU1, weV0, weV1;
    reg  [31:0] wdA, wdB, wdU0, wdU1, wdV0, wdV1;
    wire        busy = (st != S_IDLE);
    wire [6:0]  rix = busy ? ra : rd_idx;
    wire [31:0] rA = mA[rix], rB = mB[rix], rU0 = mU0[rix], rU1 = mU1[rix],
                rV0 = mV0[rix], rV1 = mV1[rix], rX = mX[rix], rY = mY[rix];
    assign rd_data = rd_v ? rV0 : rU0;

    // loads: x -> A, X, V1 (V1[0] = x0 - 1), U0 = 1/0, V0 = 0 ; y -> B, Y, U1
    always @(posedge clk) begin
        if (ld_x) begin
            mA[ld_idx] <= ld_data; mX[ld_idx] <= ld_data;
            mV1[ld_idx] <= (ld_idx == 0) ? ld_data - 1 : ld_data;
            mU0[ld_idx] <= (ld_idx == 0) ? 32'd1 : 32'd0; mV0[ld_idx] <= 32'd0;
        end else begin
            if (weA) mA[wa] <= wdA; if (weU0) mU0[wa] <= wdU0; if (weV0) mV0[wa] <= wdV0;
            if (weV1) mV1[wa] <= wdV1;
        end
        if (ld_y) begin
            mB[ld_idx] <= ld_data; mY[ld_idx] <= ld_data; mU1[ld_idx] <= ld_data;
        end else begin
            if (weB) mB[wa] <= wdB; if (weU1) mU1[wa] <= wdU1;
        end
    end

    // ------------------------------------------------------------ state
    reg        sel_v;                        // MOD/FIN target: 0 = (u0,u1) mod y, 1 = (v0,v1) mod x
    reg [7:0]  u;                            // pass word counter (issue)
    reg [13:0] num;
    reg [4:0]  ii;                           // inner step
    reg [3:0]  nst;                          // ninv step
    reg [31:0] pxr, pyr, tx, ty;
    reg [31:0] x0i, y0i, ninv_y;             // modp_ninv31 temporaries
    // scan
    reg [31:0] a0, a1, b0, b1, c0, c1;
    // inner state
    reg [63:0] a_hi, b_hi;
    reg [31:0] a_lo, b_lo;
    reg signed [63:0] pa, pb, qa, qb;
    // passes
    reg signed [63:0] cca, ccb;
    reg [31:0] fa, fb;
    reg        nega, negb;
    reg [31:0] cc1a, cc1b;                   // finish_mod carries
    reg [31:0] lw0a, lw0b;                   // words 0 for fa/fb
    reg [31:0] mta, mtb, mm0;

    // ------------------------------------------------------------ multiply pipeline
    // issue (async read) -> p0 regs (words) -> m1 products -> m2 products -> s3 sum -> accumulate
    reg  [4:0]  pv;                          // pv[k] valid in stage k+1
    reg  [6:0]  pu [0:4];                    // word index
    reg  [31:0] w_a, w_b, w_m;               // stage 1: words
    reg signed [65:0] m1a, m1b, m1c, m1d, m1e, m1f, m2a, m2b, m2c, m2d, m2e, m2f;
    reg signed [65:0] s3a, s3b;
    // operands (constant during a pass)
    reg signed [63:0] k_xa, k_xb, k_ya, k_yb;
    reg        modp;                         // pass includes m * f terms
    always @(posedge clk) begin
        // stage 1: words read at issue
        w_a <= (st == S_CORED) ? rA : sel_v ? rV0 : rU0;
        w_b <= (st == S_CORED) ? rB : sel_v ? rV1 : rU1;
        w_m <= sel_v ? rX : rY;
        // stages 2,3: products (DSP pipeline)
        // update factors satisfy |k| <= 2^31 (zint_bezout analysis); 34-bit operands
        m1a <= $signed({2'b00, w_a}) * $signed(k_xa[33:0]);  m1b <= $signed({2'b00, w_b}) * $signed(k_xb[33:0]);
        m1c <= $signed({2'b00, w_a}) * $signed(k_ya[33:0]);  m1d <= $signed({2'b00, w_b}) * $signed(k_yb[33:0]);
        m1e <= modp ? $signed({2'b00, w_m}) * $signed({34'd0, fa}) : 66'sd0;
        m1f <= modp ? $signed({2'b00, w_m}) * $signed({34'd0, fb}) : 66'sd0;
        m2a <= m1a; m2b <= m1b; m2c <= m1c; m2d <= m1d; m2e <= m1e; m2f <= m1f;
        // stage 4: sums
        s3a <= m2a + m2b + m2e;
        s3b <= m2c + m2d + m2f;
    end
`ifndef SYNTHESIS
    always @(posedge clk)
        if (st == S_CORED || st == S_MOD)
            if (k_xa != {{30{k_xa[33]}}, k_xa[33:0]} || k_xb != {{30{k_xb[33]}}, k_xb[33:0]} ||
                k_ya != {{30{k_ya[33]}}, k_ya[33:0]} || k_yb != {{30{k_yb[33]}}, k_yb[33:0]})
                $display("ZBEZ ASSERT: update factor exceeds 34 bits at %0t", $time);
`endif
    // accumulate stage (stage 5): z = s3 + cc ; 64-bit wrapping, as the C code
    wire [63:0] za = s3a[63:0] + cca;
    wire [63:0] zb = s3b[63:0] + ccb;

    // ------------------------------------------------------------ inner divstep
    task automatic divstep;
        input  [4:0]  i;
        inout  [63:0] ahi, bhi;
        inout  [31:0] alo, blo;
        inout  signed [63:0] xpa, xpb, xqa, xqb;
        reg [63:0] rz; reg rt, oa, ob, cAB, cBA, cA;
        begin
            rz  = bhi - ahi;
            rt  = (rz ^ ((ahi ^ bhi) & (ahi ^ rz))) >> 63;
            oa  = (alo >> i) & 1;
            ob  = (blo >> i) & 1;
            cAB = oa & ob & rt;
            cBA = oa & ob & ~rt;
            cA  = cAB | (oa ^ 1'b1);
            if (cAB) begin alo = alo - blo; ahi = ahi - bhi; xpa = xpa - xqa; xpb = xpb - xqb; end
            if (cBA) begin blo = blo - alo; bhi = bhi - ahi; xqa = xqa - xpa; xqb = xqb - xpb; end
            if (!cA) begin alo = alo + alo; xpa = xpa + xpa; xpb = xpb + xpb; end
            else       ahi = ahi >> 1;
            if (cA)  begin blo = blo + blo; xqa = xqa + xqa; xqb = xqb + xqb; end
            else       bhi = bhi >> 1;
        end
    endtask

    integer k;
    wire [7:0] lenm1 = len - 1;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE; done <= 0; ok <= 0; sel_v <= 0; u <= 0; num <= 0; ii <= 0; nst <= 0;
            x0i <= 0; y0i <= 0; ninv_y <= 0; pxr <= 0; pyr <= 0; tx <= 0; ty <= 0; a0 <= 0; a1 <= 0; b0 <= 0; b1 <= 0; c0 <= 0; c1 <= 0;
            a_hi <= 0; b_hi <= 0; a_lo <= 0; b_lo <= 0; pa <= 0; pb <= 0; qa <= 0; qb <= 0;
            cca <= 0; ccb <= 0; fa <= 0; fb <= 0; nega <= 0; negb <= 0; cc1a <= 0; cc1b <= 0;
            lw0a <= 0; lw0b <= 0; mta <= 0; mtb <= 0; mm0 <= 0; pv <= 0; k_xa <= 0; k_xb <= 0; k_ya <= 0; k_yb <= 0; modp <= 0;
            ra <= 0; wa <= 0; weA <= 0; weB <= 0; weU0 <= 0; weU1 <= 0; weV0 <= 0; weV1 <= 0;
            wdA <= 0; wdB <= 0; wdU0 <= 0; wdU1 <= 0; wdV0 <= 0; wdV1 <= 0;
            for (k = 0; k < 5; k = k + 1) pu[k] <= 0;
        end else begin
            done <= 1'b0;
            weA <= 0; weB <= 0; weU0 <= 0; weU1 <= 0; weV0 <= 0; weV1 <= 0;
            pv <= {pv[3:0], 1'b0};
            for (k = 1; k < 5; k = k + 1) pu[k] <= pu[k-1];
            case (st)
            S_IDLE: if (start) begin
                ra <= 0; nst <= 0; st <= S_NINV;
            end
            // x0i = modp_ninv31(x[0]), y0i = modp_ninv31(y[0]) (mX/mY word 0 at ra = 0)
            S_NINV: begin : ninv            // 4 Newton steps, each split over 2 cycles (timing)
                case (nst)
                4'd0: begin pxr <= rX; pyr <= rY; nst <= 4'd1; end
                4'd1: begin x0i <= 32'd2 - pxr; y0i <= 32'd2 - pyr; nst <= 4'd2; end
                4'd2, 4'd4, 4'd6, 4'd8: begin
                    tx <= 32'd2 - pxr * x0i; ty <= 32'd2 - pyr * y0i; nst <= nst + 4'd1;
                end
                4'd3, 4'd5, 4'd7, 4'd9: begin
                    x0i <= x0i * tx; y0i <= y0i * ty; nst <= nst + 4'd1;
                end
                default: begin
                    x0i <= 32'h7FFFFFFF & -x0i; y0i <= 32'h7FFFFFFF & -y0i;
                    num <= 14'd62 * len + 14'd30; st <= S_ITER;
                end
                endcase
            end
            S_ITER: begin
                if (num < 14'd30) begin u <= 0; ra <= 0; st <= S_CHK; nst <= 0; end
                else begin
                    c0 <= 32'hFFFFFFFF; c1 <= 32'hFFFFFFFF; a0 <= 0; a1 <= 0; b0 <= 0; b1 <= 0;
                    u <= len; ra <= lenm1[6:0]; st <= S_SCAN;
                end
            end
            // top-down scan, one word per cycle (async reads at ra)
            S_SCAN: begin : scan
                reg [31:0] aw, bw, na0, na1, nb0, nb1, nc0, nc1;
                aw = rA; bw = rB;
                na0 = a0 ^ ((a0 ^ aw) & c0); na1 = a1 ^ ((a1 ^ aw) & c1);
                nb0 = b0 ^ ((b0 ^ bw) & c0); nb1 = b1 ^ ((b1 ^ bw) & c1);
                nc1 = c0;
                nc0 = c0 & ((((aw | bw) + 32'h7FFFFFFF) >> 31) - 32'd1);
                if (ra == 0) begin
                    // finalize approximations; a_lo/b_lo = word 0 (current read)
                    na1 = na1 | (na0 & nc1); na0 = na0 & ~nc1;
                    nb1 = nb1 | (nb0 & nc1); nb0 = nb0 & ~nc1;
                    a_hi <= ({32'd0, na0} << 31) + na1; b_hi <= ({32'd0, nb0} << 31) + nb1;
                    a_lo <= aw; b_lo <= bw;
                    pa <= 64'sd1; pb <= 64'sd0; qa <= 64'sd0; qb <= 64'sd1;
                    ii <= 0; st <= S_INNER;
                end else ra <= ra - 1;
                a0 <= na0; a1 <= na1; b0 <= nb0; b1 <= nb1; c0 <= nc0; c1 <= nc1;
            end
            S_INNER: begin : inner
                reg [63:0] ah, bh; reg [31:0] al, bl; reg signed [63:0] xpa, xpb, xqa, xqb;
                ah = a_hi; bh = b_hi; al = a_lo; bl = b_lo; xpa = pa; xpb = pb; xqa = qa; xqb = qb;
                divstep(ii, ah, bh, al, bl, xpa, xpb, xqa, xqb);
                a_hi <= ah; b_hi <= bh; a_lo <= al; b_lo <= bl; pa <= xpa; pb <= xpb; qa <= xqa; qb <= xqb;
                if (ii == 5'd30) begin
                    // co_reduce(a, b, pa, pb, qa, qb)
                    k_xa <= xpa; k_xb <= xpb; k_ya <= xqa; k_yb <= xqb; modp <= 1'b0;
                    cca <= 0; ccb <= 0; u <= 0; ra <= 0; st <= S_CORED;
                end
                ii <= ii + 1;
            end
            // word pass with products: issue words u = 0..len-1 (stage 0), results in stage 5
            S_CORED, S_MOD: begin
                if (u < len) begin
                    pv[0] <= 1'b1; pu[0] <= u[6:0]; u <= u + 1; ra <= u[6:0] + 1;
                end else begin st <= S_CDR; end
            end
            S_CDR: if (pv == 0) begin
                // all words written except the top one: a[len-1] = (uint32)cca
                wa <= lenm1[6:0];
                if (!modp) begin
                    weA <= 1; wdA <= cca[31:0]; weB <= 1; wdB <= ccb[31:0];
                    nega <= cca[63]; negb <= ccb[63];
                    u <= 0; ra <= 0; st <= S_SETL;
                end else begin
                    if (!sel_v) begin weU0 <= 1; wdU0 <= cca[31:0]; weU1 <= 1; wdU1 <= ccb[31:0]; end
                    else        begin weV0 <= 1; wdV0 <= cca[31:0]; weV1 <= 1; wdV1 <= ccb[31:0]; end
                    nega <= cca[63]; negb <= ccb[63];
                    cc1a <= 0; cc1b <= 0; u <= 0; ra <= 0; st <= S_SETL;
                end
            end
            S_SETL: st <= modp ? S_FIN1 : S_NEG;
            // zint_negate(a, nega), zint_negate(b, negb): in-place, one word per cycle
            S_NEG: begin : neg
                reg [31:0] aw, bw, ma, mb;
                ma = {1'b0, {31{nega}}}; mb = {1'b0, {31{negb}}};
                aw = (rA ^ ma) + (u == 0 ? {31'd0, nega} : cc1a);
                bw = (rB ^ mb) + (u == 0 ? {31'd0, negb} : cc1b);
                wa <= u[6:0]; weA <= 1; wdA <= aw & 32'h7FFFFFFF; weB <= 1; wdB <= bw & 32'h7FFFFFFF;
                cc1a <= aw >> 31; cc1b <= bw >> 31;
                if (u + 1 == len) begin
                    // pa -= (pa + pa) & -nega ... (sign flips)
                    if (nega) begin pa <= -pa; pb <= -pb; end
                    if (negb) begin qa <= -qa; qb <= -qb; end
                    sel_v <= 1'b0; ra <= 0; nst <= 0; st <= S_MPRE;
                end else begin u <= u + 1; ra <= u[6:0] + 1; end
            end
            // co_reduce_mod prologue: fa = ((w0*xa + w1*xb) * m0i) & 0x7FFFFFFF (32-bit wrap)
            S_MPRE: begin
                k_xa <= pa; k_xb <= pb; k_ya <= qa; k_yb <= qb; modp <= 1'b1;
                lw0a <= sel_v ? rV0 : rU0; lw0b <= sel_v ? rV1 : rU1;
                st <= S_MPRE2;
            end
            S_MPRE2: begin : mpre
                reg [31:0] m0, ta, tb;
                m0 = sel_v ? x0i : y0i;
                ta = lw0a * k_xa[31:0] + lw0b * k_xb[31:0];
                tb = lw0a * k_ya[31:0] + lw0b * k_yb[31:0];
                mta <= ta; mtb <= tb; mm0 <= m0; st <= S_MPRE3;   // split for timing
            end
            S_MPRE3: begin
                fa <= (mta * mm0) & 32'h7FFFFFFF;
                fb <= (mtb * mm0) & 32'h7FFFFFFF;
                cca <= 0; ccb <= 0; u <= 0; ra <= 0; st <= S_MOD;
            end
            // finish_mod pass 1: cc = (a[u] - m[u] - cc) >> 31 (compare), both arrays
            S_FIN1: begin : fin1
                reg [31:0] wa_, wb_, wm, ta, tb;
                wa_ = sel_v ? rV0 : rU0; wb_ = sel_v ? rV1 : rU1; wm = sel_v ? rX : rY;
                ta = (wa_ - wm - cc1a) >> 31; tb = (wb_ - wm - cc1b) >> 31;
                cc1a <= ta; cc1b <= tb;
                if (u + 1 == len) begin u <= 0; ra <= 0; nst <= 1; st <= S_FIN2; end
                else begin u <= u + 1; ra <= u[6:0] + 1; end
            end
            // finish_mod pass 2: a[u] = (a[u] - ((m[u]^xm) & ym) - cc) & 0x7FFFFFFF
            S_FIN2: begin : fin2
                reg [31:0] wa_, wb_, wm, xma, xmb, yma, ymb, ta, tb, ca, cb;
                wa_ = sel_v ? rV0 : rU0; wb_ = sel_v ? rV1 : rU1; wm = sel_v ? rX : rY;
                xma = {1'b0, {31{nega}}}; xmb = {1'b0, {31{negb}}};
                yma = {32{nega | ~cc1a[0]}}; ymb = {32{negb | ~cc1b[0]}};
                ca = (u == 0) ? {31'd0, nega} : cca[31:0];
                cb = (u == 0) ? {31'd0, negb} : ccb[31:0];
                ta = wa_ - ((wm ^ xma) & yma) - ca;
                tb = wb_ - ((wm ^ xmb) & ymb) - cb;
                wa <= u[6:0];
                if (!sel_v) begin weU0 <= 1; wdU0 <= ta & 32'h7FFFFFFF; weU1 <= 1; wdU1 <= tb & 32'h7FFFFFFF; end
                else        begin weV0 <= 1; wdV0 <= ta & 32'h7FFFFFFF; weV1 <= 1; wdV1 <= tb & 32'h7FFFFFFF; end
                cca <= {32'd0, ta >> 31}; ccb <= {32'd0, tb >> 31};
                if (u + 1 == len) begin
                    if (!sel_v) begin sel_v <= 1'b1; ra <= 0; st <= S_MPRE; end
                    else begin sel_v <= 1'b0; num <= num - 14'd30; st <= S_ITER; end
                end else begin u <= u + 1; ra <= u[6:0] + 1; end
            end
            // result: ok = (a == 1) & x0 & y0 (odd)
            S_CHK: begin
                if (u == 0) begin
                    ok <= (rA == 32'd1) && rX[0] && rY[0];
                end else if (rA != 32'd0) ok <= 1'b0;
                if (u + 1 >= len) st <= S_DONE;
                else begin u <= u + 1; ra <= u[6:0] + 1; end
            end
            S_DONE: begin done <= 1'b1; st <= S_IDLE; end
            default: st <= S_IDLE;
            endcase

            // ---- accumulate stage (stage 5) of CORED / MOD passes
            if (pv[3]) begin
                // word pu[3] produced z; write word index pu[3]-1 (if > 0)
                cca <= $signed(za) >>> 31; ccb <= $signed(zb) >>> 31;
                if (pu[3] != 0) begin
                    wa <= pu[3] - 1;
                    if (!modp) begin weA <= 1; wdA <= za[31:0] & 32'h7FFFFFFF; weB <= 1; wdB <= zb[31:0] & 32'h7FFFFFFF; end
                    else if (!sel_v) begin weU0 <= 1; wdU0 <= za[31:0] & 32'h7FFFFFFF; weU1 <= 1; wdU1 <= zb[31:0] & 32'h7FFFFFFF; end
                    else begin weV0 <= 1; wdV0 <= za[31:0] & 32'h7FFFFFFF; weV1 <= 1; wdV1 <= zb[31:0] & 32'h7FFFFFFF; end
                end
            end
        end
    end
endmodule

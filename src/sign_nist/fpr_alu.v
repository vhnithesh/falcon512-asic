`timescale 1ns/1ps
// =============================================================================
// fpr_alu.v -- bit-exact FP64 unit for Falcon (NIST Round-3 reference fpr.c)
//
// Every operation is a direct transliteration of the integer-only emulated
// floating-point code of the Falcon reference implementation (fpr.h/fpr.c,
// "falcon512int"), so results are bit-identical to the code that produced
// the official KAT files (round-to-nearest-even, Falcon's own subnormal and
// zero handling).
//
//   op  name        result
//   0   ADD         fpr_add(a, b)
//   1   SUB         fpr_sub(a, b)
//   2   MUL         fpr_mul(a, b)
//   3   DIV         fpr_div(a, b)          (55 iterations)
//   4   SQRT        fpr_sqrt(a)            (54 iterations)
//   5   OF          fpr_of((int64)a)
//   6   RINT        (int64)fpr_rint(a)
//   7   FLOOR       (int64)fpr_floor(a)
//   8   TRUNC       (int64)fpr_trunc(a)
//   9   HALF        fpr_half(a)
//   10  DOUBLE      fpr_double(a)
//   11  NEG         fpr_neg(a)
//   12  EXPM_POLY   polynomial part of fpr_expm_p63: y for z=a (12 steps)
//   13  MULHI       final scaled product of fpr_expm_p63: approx (a*b)>>64
// Handshake: pulse `start` with op/a/b; `done` pulses with `y` valid.
// =============================================================================
module fpr_alu (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [3:0]  op,
    input  wire [63:0] a,
    input  wire [63:0] b,
    output reg         done,
    output reg  [63:0] y
);
    localparam OP_ADD=4'd0, OP_SUB=4'd1, OP_MUL=4'd2, OP_DIV=4'd3, OP_SQRT=4'd4,
               OP_OF=4'd5, OP_RINT=4'd6, OP_FLOOR=4'd7, OP_TRUNC=4'd8,
               OP_HALF=4'd9, OP_DOUBLE=4'd10, OP_NEG=4'd11,
               OP_EXPM_POLY=4'd12, OP_MULHI=4'd13;

    // ---------------------------------------------------------------- FPR()
    function [63:0] f_FPR;
        input        s;
        input integer e_in;
        input [63:0] m_in;
        reg   [63:0] m, x;
        reg   [31:0] t, e;
        reg   [2:0]  f;
        begin
            e = e_in + 1076;
            t = {31'd0, e[31]};
            m = m_in & ({32'd0, t} - 64'd1);
            t = m >> 54;
            e = e & (-t);
            x = (({63'd0, s} << 63) | (m >> 2)) + ({32'd0, e} << 52);
            f = m[2:0];
            x = x + ((8'hC8 >> f) & 8'h01);
            f_FPR = x;
        end
    endfunction

    // ------------------------------------------------------- FPR_NORM64 helpers
    // Normalizes m so that bit 63 is set; e is adjusted exactly like the
    // reference macro (including the m == 0 case: e -= 63).
    function [63:0] norm_m;
        input [63:0] m_in;
        reg [63:0] m;
        begin
            m = m_in;
            if (m[63:32] == 0) m = m << 32;
            if (m[63:48] == 0) m = m << 16;
            if (m[63:56] == 0) m = m << 8;
            if (m[63:60] == 0) m = m << 4;
            if (m[63:62] == 0) m = m << 2;
            if (m[63]    == 0) m = m << 1;
            norm_m = m;
        end
    endfunction
    function integer norm_e;
        input [63:0] m_in;
        input integer e_in;
        reg [63:0] m;
        integer e;
        begin
            m = m_in; e = e_in - 63;
            if (m[63:32] == 0) m = m << 32; else e = e + 32;
            if (m[63:48] == 0) m = m << 16; else e = e + 16;
            if (m[63:56] == 0) m = m << 8;  else e = e + 8;
            if (m[63:60] == 0) m = m << 4;  else e = e + 4;
            if (m[63:62] == 0) m = m << 2;  else e = e + 2;
            if (m[63]    == 0) m = m << 1;  else e = e + 1;
            norm_e = e;
        end
    endfunction
    // m |= ((uint32_t)m & 0x1FF) + 0x1FF; m >>= 9;
    function [63:0] sticky9;
        input [63:0] m;
        reg [63:0] t;
        begin
            t = {54'd0, m[8:0]} + 64'h1FF;
            sticky9 = (m | t) >> 9;
        end
    endfunction

    // ------------------------------------------------------------ fpr_scaled
    function [63:0] f_scaled;
        input [63:0] i_in;
        input integer sc;
        reg s; reg [63:0] i, m, t; integer e;
        begin
            s = i_in[63];
            i = (i_in ^ {64{s}}) + {63'd0, s};
            e = 9 + sc;
            e = norm_e(i, e);
            m = norm_m(i);
            m = sticky9(m);
            t = (i != 0) ? 64'hFFFFFFFFFFFFFFFF : 64'd0;
            m = m & t;
            e = (i != 0) ? e : 0;
            f_scaled = f_FPR(s, e, m);
        end
    endfunction

    // --------------------------------------------------------------- fpr_add
    function [63:0] f_add;
        input [63:0] x_in, y_in;
        reg [63:0] x, y, m, xu, yu, za, mx;
        reg cs, sx, sy;
        integer ex, ey, cc;
        begin
            x = x_in; y = y_in;
            m  = 64'h7FFFFFFFFFFFFFFF;
            za = (x & m) - (y & m);
            cs = za[63] | ((((-za) >> 63) == 0) & x[63]);
            mx = (x ^ y) & {64{cs}};
            x = x ^ mx; y = y ^ mx;
            sx = x[63]; ex = x[62:52];
            xu = ((x & 64'h000FFFFFFFFFFFFF) | ((ex != 0) ? 64'h0010000000000000 : 64'd0)) << 3;
            ex = ex - 1078;
            sy = y[63]; ey = y[62:52];
            yu = ((y & 64'h000FFFFFFFFFFFFF) | ((ey != 0) ? 64'h0010000000000000 : 64'd0)) << 3;
            ey = ey - 1078;
            cc = ex - ey;
            if (!(cc < 60)) yu = 64'd0;       // (uint32)(cc-60)>>31
            cc = cc & 63;
            m = (64'd1 << cc) - 64'd1;
            yu = yu | ((yu & m) + m);
            yu = yu >> cc;
            xu = xu + (yu - ((yu << 1) & {64{sx ^ sy}}));
            ex = norm_e(xu, ex);
            xu = norm_m(xu);
            xu = sticky9(xu);
            ex = ex + 9;
            f_add = f_FPR(sx, ex, xu);
        end
    endfunction

    // --------------------------------------------------------------- fpr_mul
    function [63:0] f_mul;
        input [63:0] x, y;
        reg [63:0] xu, yu, zu, zv;
        reg [105:0] p;
        reg w, s, d;
        integer ex, ey, e;
        begin
            xu = (x & 64'h000FFFFFFFFFFFFF) | 64'h0010000000000000;
            yu = (y & 64'h000FFFFFFFFFFFFF) | 64'h0010000000000000;
            p  = xu[52:0] * yu[52:0];
            // == reference 25-bit limb schoolbook: floor(p/2^50) | sticky
            zu = p[105:50] | {63'd0, (p[49:0] != 0)};
            zv = (zu >> 1) | (zu & 64'd1);
            w  = zu[55];
            if (w) zu = zv;
            ex = x[62:52]; ey = y[62:52];
            e  = ex + ey - 2100 + w;
            s  = x[63] ^ y[63];
            d  = (ex != 0) && (ey != 0);
            if (!d) zu = 64'd0;
            f_mul = f_FPR(s, e, zu);
        end
    endfunction

    // -------------------------------------------------------------- fpr_rint
    function [63:0] f_rint;
        input [63:0] x;
        reg [63:0] m, d; reg [31:0] dd, f; integer e; reg s;
        begin
            m = ((x << 10) | (64'd1 << 62)) & 64'h7FFFFFFFFFFFFFFF;
            e = 1085 - x[62:52];
            if (!(e < 64)) m = 64'd0;          // (uint32)(e-64)>>31
            e = e & 63;
            d = m << (63 - e);
            dd = d[31:0] | (d[63:32] & 32'h1FFFFFFF);
            f = {29'd0, d[63:61]} | {31'd0, (dd != 0)};
            m = (m >> e) + {63'd0, ((8'hC8 >> f[2:0]) & 8'h01) != 0};
            s = x[63];
            f_rint = (m ^ {64{s}}) + {63'd0, s};
        end
    endfunction

    // ------------------------------------------------------------- fpr_floor
    function [63:0] f_floor;
        input [63:0] x;
        reg t; reg signed [63:0] xi; integer e, cc;
        begin
            e = x[62:52]; t = x[63];
            xi = ((x << 10) | (64'd1 << 62)) & 64'h7FFFFFFFFFFFFFFF;
            xi = (xi ^ {64{t}}) + {63'd0, t};
            cc = 1085 - e;
            xi = xi >>> (cc & 63);
            // xi ^= (xi ^ -t) & -((uint32)(63 - cc) >> 31)  -> when cc > 63
            if (cc > 63) xi = {64{t}};
            f_floor = xi;
        end
    endfunction

    // ------------------------------------------------------------- fpr_trunc
    function [63:0] f_trunc;
        input [63:0] x;
        reg [63:0] xu; reg t; integer e, cc;
        begin
            e = x[62:52];
            xu = ((x << 10) | (64'd1 << 62)) & 64'h7FFFFFFFFFFFFFFF;
            cc = 1085 - e;
            xu = xu >> (cc & 63);
            if (!(cc < 64)) xu = 64'd0;         // (uint32)(cc-64)>>31
            t = x[63];
            f_trunc = (xu ^ {64{t}}) + {63'd0, t};
        end
    endfunction

    function [63:0] f_half;
        input [63:0] x_in;
        reg [63:0] x; reg [31:0] t;
        begin
            x = x_in - (64'd1 << 52);
            t = ({21'd0, x[62:52]} + 32'd1) >> 11;
            f_half = x & ({32'd0, t} - 64'd1);
        end
    endfunction

    function [63:0] f_double;
        input [63:0] x;
        reg [31:0] t;
        begin
            t = ({21'd0, x[62:52]} + 32'h7FF) >> 11;
            f_double = x + ({32'd0, t} << 52);
        end
    endfunction

    // expm_p63 inner product approximation (exactly as reference)
    function [63:0] f_mulhi;
        input [63:0] z, yv;
        reg [63:0] a_, b_, c_;
        begin
            a_ = (z[31:0] * yv[63:32]) + ((z[31:0] * yv[31:0]) >> 32);
            b_ = z[63:32] * yv[31:0];
            c_ = (a_ >> 32) + (b_ >> 32);
            c_ = c_ + (({32'd0, a_[31:0]} + {32'd0, b_[31:0]}) >> 32);
            c_ = c_ + z[63:32] * yv[63:32];
            f_mulhi = c_;
        end
    endfunction

    function [63:0] expm_c;
        input [3:0] u;
        begin
            case (u)
                4'd0:  expm_c = 64'h00000004741183A3;
                4'd1:  expm_c = 64'h00000036548CFC06;
                4'd2:  expm_c = 64'h0000024FDCBF140A;
                4'd3:  expm_c = 64'h0000171D939DE045;
                4'd4:  expm_c = 64'h0000D00CF58F6F84;
                4'd5:  expm_c = 64'h000680681CF796E3;
                4'd6:  expm_c = 64'h002D82D8305B0FEA;
                4'd7:  expm_c = 64'h011111110E066FD0;
                4'd8:  expm_c = 64'h0555555555070F00;
                4'd9:  expm_c = 64'h155555555581FF00;
                4'd10: expm_c = 64'h400000000002B400;
                4'd11: expm_c = 64'h7FFFFFFFFFFF4800;
                default: expm_c = 64'h8000000000000000;
            endcase
        end
    endfunction

    // ------------------------------------------------- pipelined datapath
    // ADD/SUB/MUL/OF/RINT/FLOOR/TRUNC/HALF/DOUBLE/NEG/MULHI: fully pipelined,
    // one op per cycle, in order, fixed latency: start (operand register)
    // -> S1 .. S7 -> y/done (8 cycles). Each stage holds at most one 64-bit
    // add/subtract, a barrel shift or the priority normaliser; the 53x53 and
    // 32x32 products use 3 registered DSP stages. Bit-exact with the
    // functions above (= reference fpr.c), which remain as the specification.
    // DIV / SQRT / EXPM are iterative (EXPM steps reuse the MULHI pipeline).
    localparam [63:0] MSK63 = 64'h7FFFFFFFFFFFFFFF, FRAC = 64'h000FFFFFFFFFFFFF, HID = 64'h0010000000000000;

    // stage registers: v valid, o op, then generic payload
    reg        v0, v1, v2, v3, v4, v5, v6, v7;
    reg [3:0]  o0, o1, o2, o3, o4, o5, o6, o7;
    reg        x0e;                                   // stage-0 belongs to EXPM
    reg        x1e, x2e, x3e, x4e, x5e, x6e, x7e;
    reg [63:0] a0, b0;                                // operands
    reg [63:0] A1, B1, A2, B2, A3, B3, A4, A5, A6, A7, M4, M5;
    reg signed [15:0] E2, E3, E4, E5;
    reg        S2a, S2b, S3a, S3b, S4, S5, S6;
    reg [5:0]  C2;
    reg [2:0]  F2, F3, F6;
    reg        Z1, Z2, Z3;                            // misc flags
    reg [105:0] P1, P2, P3;                           // 53x53 product
    reg [63:0] Qll1, Qlh1, Qhl1, Qhh1, Qll2, Qlh2, Qhl2, Qhh2, Qll3, Qlh3, Qhl3, Qhh3, H4a, H4b, H4c, H5;
    reg signed [15:0] Em1, Em2, Em3;                  // MUL exponent sum
    reg        Sm1, Sm2, Sm3, Dm1, Dm2, Dm3;

    // ---- stage helpers (combinational)
    // RINT/TRUNC/FLOOR common pre-shift mantissa
    function [63:0] rmant; input [63:0] x; rmant = ((x << 10) | (64'd1 << 62)) & MSK63; endfunction

    always @(posedge clk) begin : pipe
        reg [63:0] t, u, m, za, xx, yy, xu, yu, mk, d;
        reg [31:0] dd;
        reg [2:0]  f;
        reg cs, sx, sy, sgn, w;
        reg signed [15:0] ex, ey, cc, e;
        reg signed [31:0] e32;
        // ---------------- S1 (from stage 0 operands)
        v1 <= v0; o1 <= o0; x1e <= x0e;
        P1 <= ((a0 & FRAC) | HID) * ((b0 & FRAC) | HID);      // MUL product (DSP)
        Qll1 <= a0[31:0] * b0[31:0];  Qlh1 <= a0[31:0] * b0[63:32];
        Qhl1 <= a0[63:32] * b0[31:0]; Qhh1 <= a0[63:32] * b0[63:32];
        Em1 <= $signed({5'd0, a0[62:52]}) + $signed({5'd0, b0[62:52]}) - 16'sd2100;
        Sm1 <= a0[63] ^ b0[63]; Dm1 <= (a0[62:52] != 0) && (b0[62:52] != 0);
        case (o0)
        OP_ADD, OP_SUB: begin
            yy = (o0 == OP_SUB) ? (b0 ^ (64'd1 << 63)) : b0;
            za = (a0 & MSK63) - (yy & MSK63);
            cs = za[63] | ((za == 64'd0) & a0[63]);
            A1 <= cs ? yy : a0; B1 <= cs ? a0 : yy;
        end
        OP_OF: begin A1 <= (a0 ^ {64{a0[63]}}) + {63'd0, a0[63]}; Z1 <= a0[63]; end
        OP_FLOOR: begin
            m = rmant(a0); A1 <= (m ^ {64{a0[63]}}) + {63'd0, a0[63]}; B1 <= a0;
        end
        OP_RINT, OP_TRUNC: begin A1 <= rmant(a0); B1 <= a0; end
        OP_HALF: begin
            xx = a0 - (64'd1 << 52);
            t = {53'd0, xx[62:52]} + 64'd1;
            A1 <= xx & ({63'd0, t[11]} - 64'd1);
        end
        OP_DOUBLE: begin
            t = {53'd0, a0[62:52]} + 64'h7FF;
            A1 <= a0 + ({63'd0, t[11]} << 52);
        end
        OP_NEG:  A1 <= a0 ^ (64'd1 << 63);
        default: A1 <= a0;
        endcase
        // ---------------- S2
        v2 <= v1; o2 <= o1; x2e <= x1e;
        P2 <= P1; Qll2 <= Qll1; Qlh2 <= Qlh1; Qhl2 <= Qhl1; Qhh2 <= Qhh1;
        Em2 <= Em1; Sm2 <= Sm1; Dm2 <= Dm1;
        case (o1)
        OP_ADD, OP_SUB: begin
            sx = A1[63]; ex = $signed({5'd0, A1[62:52]});
            xu = ((A1 & FRAC) | ((A1[62:52] != 0) ? HID : 64'd0)) << 3;
            sy = B1[63]; ey = $signed({5'd0, B1[62:52]});
            yu = ((B1 & FRAC) | ((B1[62:52] != 0) ? HID : 64'd0)) << 3;
            cc = ex - ey;
            if (!(cc < 16'sd60)) yu = 64'd0;
            mk = (64'd1 << cc[5:0]) - 64'd1;
            A2 <= xu; B2 <= yu | ((yu & mk) + mk); C2 <= cc[5:0];
            S2a <= sx; S2b <= sy; E2 <= ex - 16'sd1078;
        end
        OP_OF: begin
            A2 <= norm_m(A1); E2 <= norm_e(A1, 9); Z2 <= (A1 != 0); S2a <= Z1;
        end
        OP_RINT: begin
            e = 16'sd1085 - $signed({5'd0, B1[62:52]});
            m = (e < 16'sd64) ? A1 : 64'd0;
            d = m << (6'd63 - e[5:0]);
            dd = d[31:0] | (d[63:32] & 32'h1FFFFFFF);
            A2 <= m; C2 <= e[5:0]; F2 <= d[63:61] | {2'd0, (dd != 0)}; S2a <= B1[63];
        end
        OP_FLOOR: begin
            cc = 16'sd1085 - $signed({5'd0, B1[62:52]});
            t = $signed(A1) >>> cc[5:0];
            A2 <= (cc > 16'sd63) ? {64{B1[63]}} : t;
        end
        OP_TRUNC: begin
            cc = 16'sd1085 - $signed({5'd0, B1[62:52]});
            t = A1 >> cc[5:0];
            A2 <= (cc < 16'sd64) ? t : 64'd0; S2a <= B1[63];
        end
        default: A2 <= A1;
        endcase
        // ---------------- S3
        v3 <= v2; o3 <= o2; x3e <= x2e;
        P3 <= P2; Qll3 <= Qll2; Qlh3 <= Qlh2; Qhl3 <= Qhl2; Qhh3 <= Qhh2;
        Em3 <= Em2; Sm3 <= Sm2; Dm3 <= Dm2;
        case (o2)
        OP_ADD, OP_SUB: begin A3 <= A2; B3 <= B2 >> C2; S3a <= S2a; S3b <= S2b; E3 <= E2; end
        OP_OF: begin
            m = sticky9(A2);
            A3 <= Z2 ? m : 64'd0; E3 <= Z2 ? E2 : 16'sd0; S3a <= S2a;
        end
        OP_RINT: begin A3 <= (A2 >> C2) + {63'd0, ((8'hC8 >> F2) & 8'h01) != 0}; S3a <= S2a; end
        OP_TRUNC: A3 <= (A2 ^ {64{S2a}}) + {63'd0, S2a};
        default: A3 <= A2;
        endcase
        // ---------------- S4
        v4 <= v3; o4 <= o3; x4e <= x3e;
        case (o3)
        OP_ADD, OP_SUB: begin
            A4 <= (S3a ^ S3b) ? (A3 - B3) : (A3 + B3); E4 <= E3; S4 <= S3a;
        end
        OP_MUL: begin
            u = P3[105:50] | {63'd0, (P3[49:0] != 0)};
            t = (u >> 1) | (u & 64'd1);
            w = u[55];
            M4 <= Dm3 ? (w ? t : u) : 64'd0;
            E4 <= Em3 + {15'd0, w}; S4 <= Sm3;
        end
        OP_OF: begin M4 <= A3; E4 <= E3; S4 <= S3a; end
        OP_RINT: A4 <= (A3 ^ {64{S3a}}) + {63'd0, S3a};
        OP_MULHI: begin
            H4a <= Qlh3 + (Qll3 >> 32);          // a_
            H4b <= Qhl3;                         // b_
            H4c <= Qhh3;
        end
        default: A4 <= A3;
        endcase
        // ---------------- S5
        v5 <= v4; o5 <= o4; x5e <= x4e;
        case (o4)
        OP_ADD, OP_SUB: begin
            M5 <= sticky9(norm_m(A4)); E5 <= norm_e(A4, E4) + 16'sd9; S5 <= S4;
        end
        OP_MUL, OP_OF: begin M5 <= M4; E5 <= E4; S5 <= S4; end
        OP_MULHI: begin
            H5 <= (H4a >> 32) + (H4b >> 32) + (({32'd0, H4a[31:0]} + {32'd0, H4b[31:0]}) >> 32);
            A5 <= H4c;
        end
        default: A5 <= A4;
        endcase
        // ---------------- S6: f_FPR part 1 (ADD/SUB/MUL/OF)
        v6 <= v5; o6 <= o5; x6e <= x5e;
        case (o5)
        OP_ADD, OP_SUB, OP_MUL, OP_OF: begin
            e32 = {{16{E5[15]}}, E5} + 32'sd1076;
            m = e32[31] ? 64'd0 : M5;                 // m &= ((uint64)t - 1), t = e < 0
            t = m >> 54;
            e32 = e32 & (-$signed(t[31:0]));
            A6 <= (({63'd0, S5} << 63) | (m >> 2)) + ({32'd0, e32[31:0]} << 52);
            F6 <= m[2:0];
        end
        OP_MULHI: A6 <= H5 + A5;
        default: A6 <= A5;
        endcase
        // ---------------- S7: f_FPR part 2 (rounding)
        v7 <= v6; o7 <= o6; x7e <= x6e;
        case (o6)
        OP_ADD, OP_SUB, OP_MUL, OP_OF: A7 <= A6 + {63'd0, ((8'hC8 >> F6) & 8'h01) != 0};
        default: A7 <= A6;
        endcase
    end

    // ------------------------------------------------- control
    localparam S_IDLE=3'd0, S_DIV=3'd1, S_SQRT=3'd2, S_EXPM=3'd3, S_EXPW=3'd5;
    reg [2:0]  st;
    reg [5:0]  it;
    reg [63:0] r_xu, r_yu, r_q, r_s, r_r, r_y, r_z;
    reg        r_sgn, r_d;
    integer    r_e;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE; done <= 1'b0; y <= 64'd0; it <= 0;
            r_xu <= 0; r_yu <= 0; r_q <= 0; r_s <= 0; r_r <= 0; r_y <= 0; r_z <= 0;
            r_sgn <= 0; r_d <= 0; r_e <= 0; v0 <= 1'b0; o0 <= 0; a0 <= 0; b0 <= 0; x0e <= 1'b0;
        end else begin
            done <= 1'b0;
            v0 <= 1'b0; x0e <= 1'b0;
            // pipelined results (not EXPM-internal)
            if (v7 && !x7e) begin y <= A7; done <= 1'b1; end
            case (st)
            S_IDLE: if (start) begin
                case (op)
                    OP_DIV: begin
                        r_xu <= (a & 64'h000FFFFFFFFFFFFF) | 64'h0010000000000000;
                        r_yu <= (b & 64'h000FFFFFFFFFFFFF) | 64'h0010000000000000;
                        r_q  <= 64'd0;
                        r_e  <= a[62:52] - b[62:52] - 55;
                        r_sgn <= a[63] ^ b[63];
                        r_d  <= (a[62:52] != 0);
                        it <= 0; st <= S_DIV;
                    end
                    OP_SQRT: begin : sq_init
                        reg [63:0] xu0; integer e0;
                        xu0 = (a & 64'h000FFFFFFFFFFFFF) | 64'h0010000000000000;
                        e0 = a[62:52] - 1023;
                        if (e0 & 1) xu0 = xu0 + xu0;
                        r_e  <= e0 >>> 1;
                        r_xu <= xu0 << 1;
                        r_q <= 0; r_s <= 0; r_r <= 64'd1 << 53;
                        r_d <= (a[62:52] != 0);
                        it <= 0; st <= S_SQRT;
                    end
                    OP_EXPM_POLY: begin
                        r_y <= expm_c(4'd0); r_z <= a; it <= 6'd1; st <= S_EXPM;
                    end
                    default: begin v0 <= 1'b1; o0 <= op; a0 <= a; b0 <= b; end
                endcase
            end
            S_DIV: begin : div_step
                reg [63:0] bb, xu1, q1, q2;
                reg w;
                integer e1;
                if (it < 55) begin
                    bb  = (((r_xu - r_yu) >> 63) - 64'd1);
                    xu1 = r_xu - (bb & r_yu);
                    q1  = r_q | (bb & 64'd1);
                    r_xu <= xu1 << 1;
                    r_q  <= q1 << 1;
                    it <= it + 1;
                end else begin
                    q1 = r_q | {63'd0, (r_xu != 0)};
                    q2 = (q1 >> 1) | (q1 & 64'd1);
                    w  = q1[55];
                    if (w) q1 = q2;
                    e1 = r_e + w;
                    if (!r_d) begin q1 = 0; e1 = 0; end
                    y <= f_FPR(r_sgn & r_d, e1, q1);
                    done <= 1'b1; st <= S_IDLE;
                end
            end
            S_SQRT: begin : sqrt_step
                reg [63:0] t, bb, q1;
                integer e1;
                if (it < 54) begin
                    t  = r_s + r_r;
                    bb = (((r_xu - t) >> 63) - 64'd1);
                    r_s  <= r_s + ((r_r << 1) & bb);
                    r_xu <= (r_xu - (t & bb)) << 1;
                    r_q  <= r_q + (r_r & bb);
                    r_r  <= r_r >> 1;
                    it <= it + 1;
                end else begin
                    q1 = (r_q << 1) | {63'd0, (r_xu != 0)};
                    e1 = r_e - 54;
                    if (!r_d) q1 = 0;
                    y <= f_FPR(1'b0, e1, q1);
                    done <= 1'b1; st <= S_IDLE;
                end
            end
            // EXPM: y = c[it] - mulhi(z, y), it = 1..12, MULHI through the pipeline
            S_EXPM: begin
                if (it <= 12) begin
                    v0 <= 1'b1; o0 <= OP_MULHI; a0 <= r_z; b0 <= r_y; x0e <= 1'b1; st <= S_EXPW;
                end else begin
                    y <= r_y; done <= 1'b1; st <= S_IDLE;
                end
            end
            S_EXPW: if (v7 && x7e) begin
                r_y <= expm_c(it[3:0]) - A7;
                it <= it + 1; st <= S_EXPM;
            end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

`timescale 1ns/1ps
// =============================================================================
// falcon_sign_nist.v -- Falcon-512 signing, bit-exact with the NIST Round-3
// reference implementation (falcon512int, crypto_sign / sign_dyn), i.e. the
// code that generated the official falcon512-KAT.rsp.
//
// Byte streams (in order):
//   sk   : 1281 bytes  0x59 || f(6-bit x512) || g(6-bit x512) || F(8-bit x512)
//   rnd  : 88 bytes    nonce(40) || sign seed(48)   (the two randombytes()
//                      calls of crypto_sign, from an external TRNG/DRBG)
//   msg  : message bytes, msg_last on the final one (>= 1 byte)
// Output after done (ok=1): signature 0x39 || nonce || comp(s2), streamed on
// sig_* with sig_len bytes (the NIST "esig" is the same with header 0x29).
//
// Flow (reference nist.c / sign.c):
//   decode sk -> G = gF/f mod q (complete_private) -> hm = HashToPoint(nonce||m)
//   -> SHAKE256(seed) -> repeat { prng_init; do_sign_dyn } until is_short_half
//   -> comp_encode (fails if |s2|>2047 or > 647 bytes).
// do_sign_dyn runs as a fixed sequence of fpoly_engine kernel commands plus
// an explicit-stack ffSampling_fft_dyntree (validated command-for-command
// against the reference in scripts/ref/sign_model.c).
// =============================================================================
module falcon_sign_nist_core (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output reg         done,
    output reg         ok,
    output reg  [3:0]  err,            // 1 sk header/encoding, 2 G, 3 compress
    output reg  [7:0]  attempts,
    output wire        busy,

    input  wire [7:0]  sk_byte,
    input  wire        sk_valid,
    output wire        sk_ready,

    input  wire [7:0]  rnd_byte,
    input  wire        rnd_valid,
    output wire        rnd_ready,

    input  wire [7:0]  msg_byte,
    input  wire        msg_valid,
    input  wire        msg_last,
    output wire        msg_ready,

    output reg  [7:0]  sig_byte,
    output reg         sig_valid,
    output reg         sig_last,
    input  wire        sig_ready,
    output reg  [10:0] sig_len,
    // ---- shared units (falcon512_top) ----
    // shake256_core
    output wire        sh_init,
    output wire [7:0]  sh_in_data,
    output wire        sh_in_valid,
    output wire        sh_in_last,
    input  wire        sh_in_ready,
    input  wire [63:0] sh_out_data,
    input  wire        sh_out_valid,
    output wire        sh_out_ready,
    // fp_cluster (fpoly_engine + fpr_alu)
    output reg         c_start,
    output reg  [4:0]  c_kern,
    output reg  [3:0]  c_logn,
    output reg  [12:0] c_a, c_b, c_c,
    output reg  [63:0] c_k,
    output reg         c_rev,
    input  wire        c_done,
    input  wire        e_busy,
    output reg  [12:0] x_addr,
    input  wire [63:0] x_rdata,
    input  wire [2:0]  int_sel,
    input  wire [9:0]  int_addr,
    output reg  [63:0] int_data,
    input  wire        smp_start,
    input  wire [63:0] smp_mu,
    input  wire [63:0] smp_isig,
    output wire        smp_done,
    output wire [31:0] smp_z,
    output wire        s_as,
    output wire [3:0]  s_op,
    output wire [63:0] s_a,
    output wire [63:0] s_b,
    input  wire        alu_done,
    input  wire [63:0] alu_y,
    // ntt_engine (used by complete_g)
    output wire [1:0]  ntt_cmd,
    output wire        ntt_start,
    input  wire        ntt_done,
    input  wire        ntt_busy,
    output wire        ntt_esel,
    output wire [8:0]  ntt_eaddr,
    output wire [13:0] ntt_ewdata,
    output wire        ntt_ewe,
    input  wire [13:0] ntt_erdata
);
    localparam N = 512;
    localparam [63:0] NI     = 64'd4545632735260551042;   // fpr_inverse_of_q
    localparam [63:0] P2_9   = 64'h3F70000000000000;      // fpr_p2_tab[9] = 2/512
    localparam [31:0] L2B    = 32'd34034726;              // l2bound[9]
    localparam K_ADD=5'd0, K_SUB=5'd1, K_NEG=5'd2, K_MULCONST=5'd3, K_COPY=5'd4, K_RINT=5'd5,
               K_SMALL2FP=5'd6, K_ZERO=5'd7, K_MULFFT=5'd8, K_MULADJ=5'd9, K_MULSELFADJ=5'd10,
               K_LDL=5'd11, K_SPLIT=5'd12, K_MERGE=5'd13, K_FFT=5'd14, K_IFFT=5'd15, K_LEAF=5'd16;

    // ------------------------------------------------------------ key / data
    reg signed [7:0] kf [0:N-1], kg [0:N-1], kF [0:N-1], kG [0:N-1];
    reg [13:0] hm [0:N-1];
    reg signed [15:0] s2 [0:N-1];
    reg [7:0]  nonce [0:39];
    reg [7:0]  sbuf [0:1023];

    // ------------------------------------------------------------ units
    // SHAKE256 (shared port): HashToPoint in S_HASH, the signing-RNG seed/stream
    // otherwise; the two uses never overlap.
    reg        rs_init, rs_in_valid, rs_in_last; reg [7:0] rs_in_data;
    wire       rs_in_ready, rs_valid, rs_ready; wire [63:0] rs_data;
    reg  p_init;
    wire rng_u8, rng_u64, rng_done, rng_busy; wire [63:0] rng_data;
    prng_chacha u_prng (.clk(clk), .rst_n(rst_n), .init(p_init), .req_u8(rng_u8), .req_u64(rng_u64),
        .done(rng_done), .data(rng_data), .busy(rng_busy),
        .sh_data(rs_data), .sh_valid(rs_valid), .sh_ready(rs_ready));
    samplerz_nist u_smp (.clk(clk), .rst_n(rst_n), .start(smp_start), .mu(smp_mu), .isigma(smp_isig),
        .done(smp_done), .z_out(smp_z),
        .alu_start(s_as), .alu_op(s_op), .alu_a(s_a), .alu_b(s_b), .alu_done(alu_done), .alu_y(alu_y),
        .rng_u8(rng_u8), .rng_u64(rng_u64), .rng_done(rng_done), .rng_data(rng_data));
    // G computation
    reg  cg_start; wire cg_done, cg_ok; wire [1:0] cg_sel; wire [8:0] cg_raddr, cg_gaddr;
    reg  signed [7:0] cg_rdata; wire signed [7:0] cg_gdata; wire cg_we;   // combinational
    complete_g_core u_cg (.clk(clk), .rst_n(rst_n), .start(cg_start), .done(cg_done), .ok(cg_ok),
        .rd_sel(cg_sel), .rd_addr(cg_raddr), .rd_data(cg_rdata),
        .g_addr(cg_gaddr), .g_data(cg_gdata), .g_we(cg_we),
        .ncmd(ntt_cmd), .nstart(ntt_start), .ndone(ntt_done), .nbusy(ntt_busy), .esel(ntt_esel),
        .eaddr(ntt_eaddr), .ewdata(ntt_ewdata), .ewe(ntt_ewe), .erdata(ntt_erdata));
    // ------------------------------------------------------------ top FSM
    localparam S_IDLE=5'd0, S_SK=5'd1, S_G=5'd2, S_GW=5'd3, S_NONCE=5'd4, S_HASH=5'd5,
               S_SEED=5'd6, S_SEEDW=5'd7, S_ATT=5'd8, S_PINIT=5'd9, S_PROG=5'd10, S_PROGW=5'd11,
               S_FFS=5'd12, S_FFSW=5'd13, S_POST=5'd14, S_POSTW=5'd15, S_NORM=5'd16,
               S_COMP=5'd17, S_COMPB=5'd18, S_OUT=5'd19, S_FIN=5'd20, S_FAIL=5'd21, S_CSET=5'd22;
    reg [4:0]  st;
    assign busy = (st != S_IDLE);
    // HashToPoint
    wire h_mready;
    reg  h_start; wire h_busy, h_done, h_sready; reg [7:0] h_sbyte; reg h_svalid;
    wire [8:0] h_addr; wire [15:0] h_wdata; wire h_wen;
    wire h_sh_init, h_sh_in_valid, h_sh_in_last, h_sh_out_ready; wire [7:0] h_sh_in_data;
    hash_to_point_core #(.N(N), .Q(12289), .SALT_BYTES(40), .MAX_MSG_BYTES(4096), .OUT_AW(9), .OUT_DW(16))
    u_htp (.clk(clk), .rst_n(rst_n), .start(h_start), .busy(h_busy), .done(h_done),
        .sh_init(h_sh_init), .sh_in_data(h_sh_in_data), .sh_in_valid(h_sh_in_valid), .sh_in_last(h_sh_in_last),
        .sh_in_ready(sh_in_ready), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid), .sh_out_ready(h_sh_out_ready),
        .salt_byte(h_sbyte), .salt_valid(h_svalid), .salt_ready(h_sready),
        .msg_byte(msg_byte), .msg_valid(msg_valid && st == S_HASH), .msg_last(msg_last),
        .msg_ready(h_mready),
        .out_addr(h_addr), .out_wdata(h_wdata), .out_wen(h_wen));
    assign rnd_ready = (st == S_NONCE) || (st == S_SEED && rs_in_ready);
    assign msg_ready = (st == S_HASH) && h_mready;
    // SHAKE port select
    wire sh_sel_h = (st == S_HASH);
    assign sh_init      = sh_sel_h ? h_sh_init      : rs_init;
    assign sh_in_data   = sh_sel_h ? h_sh_in_data   : rs_in_data;
    assign sh_in_valid  = sh_sel_h ? h_sh_in_valid  : rs_in_valid;
    assign sh_in_last   = sh_sel_h ? h_sh_in_last   : rs_in_last;
    assign sh_out_ready = sh_sel_h ? h_sh_out_ready : rs_ready;
    assign rs_in_ready  = sh_in_ready && !sh_sel_h;
    assign rs_valid     = sh_out_valid && !sh_sel_h;
    assign rs_data      = sh_out_data;

    // sk decoding state
    reg [10:0] cnt;
    reg [15:0] bacc; reg [4:0] blen; reg [9:0] ci; reg [1:0] which;
    // program counter
    reg [6:0]  pc;
    // ffSampling stack
    reg [12:0] fs_t0 [0:9], fs_t1 [0:9], fs_g00 [0:9], fs_g01 [0:9], fs_g11 [0:9], fs_tmp [0:9];
    reg [3:0]  fs_logn [0:9];
    reg [1:0]  fs_pc [0:9];
    reg [3:0]  fs_sub;
    reg [3:0]  sp;
    // post-processing
    reg [9:0]  u;
    reg [1:0]  pw;
    reg [31:0] sqn, ng;
    reg [63:0] r0;
    // compression
    reg [31:0] cacc; reg [5:0] clen; reg [10:0] cv; reg [9:0] cu; reg [4:0] cw;

    // ---------------- top-level command program (do_sign_dyn) ----------------
    // {kern, logn, a, b, k-sel, rev}; ksel: 0 zero, 1..5 int source 0..4, 6 -ni, 7 ni, 8 p2
    // returns kern=31 for "call ffSampling", kern=30 for end of program
    function [43:0] prog;
        input [6:0] p;
        reg [4:0] kk; reg [3:0] lg; reg [12:0] a, b; reg [3:0] ks; reg rv;
        begin
            kk = 5'd30; lg = 4'd9; a = 0; b = 0; ks = 0; rv = 0;
            case (p)
            0:  begin kk = K_SMALL2FP; a = 512;  ks = 1; end
            1:  begin kk = K_SMALL2FP; a = 0;    ks = 2; end
            2:  begin kk = K_SMALL2FP; a = 1536; ks = 3; end
            3:  begin kk = K_SMALL2FP; a = 1024; ks = 4; end
            4:  begin kk = K_FFT; a = 512;  end
            5:  begin kk = K_FFT; a = 0;    end
            6:  begin kk = K_FFT; a = 1536; end
            7:  begin kk = K_FFT; a = 1024; end
            8:  begin kk = K_NEG; a = 512;  end
            9:  begin kk = K_NEG; a = 1536; end
            10: begin kk = K_COPY; a = 2048; b = 512; end
            11: begin kk = K_MULSELFADJ; a = 2048; end
            12: begin kk = K_COPY; a = 2560; b = 0; end
            13: begin kk = K_MULADJ; a = 2560; b = 1024; end
            14: begin kk = K_MULSELFADJ; a = 0; end
            15: begin kk = K_ADD; a = 0; b = 2048; end
            16: begin kk = K_COPY; a = 2048; b = 512; end
            17: begin kk = K_MULADJ; a = 512; b = 1536; end
            18: begin kk = K_ADD; a = 512; b = 2560; end
            19: begin kk = K_MULSELFADJ; a = 1024; end
            20: begin kk = K_COPY; a = 2560; b = 1536; end
            21: begin kk = K_MULSELFADJ; a = 2560; end
            22: begin kk = K_ADD; a = 1024; b = 2560; end
            23: begin kk = K_SMALL2FP; a = 2560; ks = 5; end
            24: begin kk = K_ZERO; a = 3072; end
            25: begin kk = K_FFT; a = 2560; end
            26: begin kk = K_COPY; a = 3072; b = 2560; end
            27: begin kk = K_MULFFT; a = 3072; b = 2048; end
            28: begin kk = K_MULCONST; a = 3072; ks = 6; end
            29: begin kk = K_MULFFT; a = 2560; b = 1536; end
            30: begin kk = K_MULCONST; a = 2560; ks = 7; end
            31: begin kk = K_COPY; lg = 4'd10; a = 1536; b = 2560; end
            32: begin kk = 5'd31; end                    // ffSampling(t0=3n,t1=4n,g=0,n,2n,tmp=5n)
            33: begin kk = K_COPY; lg = 4'd10; a = 2048; b = 1536; rv = 1; end
            34: begin kk = K_SMALL2FP; a = 512;  ks = 1; end
            35: begin kk = K_SMALL2FP; a = 0;    ks = 2; end
            36: begin kk = K_SMALL2FP; a = 1536; ks = 3; end
            37: begin kk = K_SMALL2FP; a = 1024; ks = 4; end
            38: begin kk = K_FFT; a = 512;  end
            39: begin kk = K_FFT; a = 0;    end
            40: begin kk = K_FFT; a = 1536; end
            41: begin kk = K_FFT; a = 1024; end
            42: begin kk = K_NEG; a = 512;  end
            43: begin kk = K_NEG; a = 1536; end
            44: begin kk = K_COPY; a = 3072; b = 2048; end
            45: begin kk = K_COPY; a = 3584; b = 2560; end
            46: begin kk = K_MULFFT; a = 3072; b = 0; end
            47: begin kk = K_MULFFT; a = 3584; b = 1024; end
            48: begin kk = K_ADD; a = 3072; b = 3584; end
            49: begin kk = K_COPY; a = 3584; b = 2048; end
            50: begin kk = K_MULFFT; a = 3584; b = 512; end
            51: begin kk = K_COPY; a = 2048; b = 3072; end
            52: begin kk = K_MULFFT; a = 2560; b = 1536; end
            53: begin kk = K_ADD; a = 2560; b = 3584; end
            54: begin kk = K_IFFT; a = 2048; end
            55: begin kk = K_MULCONST; a = 2048; ks = 8; end
            56: begin kk = K_IFFT; a = 2560; end
            57: begin kk = K_MULCONST; a = 2560; ks = 8; end
            58: begin kk = K_RINT; a = 2048; end
            59: begin kk = K_RINT; a = 2560; end
            default: kk = 5'd30;
            endcase
            prog = {kk, lg, a, b, ks, rv, 4'd0};
        end
    endfunction
    wire [43:0] pins = prog(pc);
    function [63:0] kval; input [3:0] ks;
        case (ks)
            1,2,3,4,5: kval = {61'd0, ks[2:0] - 3'd1};
            6: kval = NI ^ (64'd1 << 63);
            7: kval = NI;
            8: kval = P2_9;
            default: kval = 64'd0;
        endcase
    endfunction

    // current ffSampling frame
    wire [3:0]  F_logn = fs_logn[sp];
    wire [12:0] F_n    = 13'd1 << F_logn;
    wire [12:0] F_hn   = F_n >> 1;
    wire [12:0] F_t0 = fs_t0[sp], F_t1 = fs_t1[sp], F_g00 = fs_g00[sp], F_g01 = fs_g01[sp],
                F_g11 = fs_g11[sp], F_tmp = fs_tmp[sp];

    task issue; input [4:0] kk; input [3:0] lg; input [12:0] a, b, c; input [63:0] k; input rv;
        begin
            c_kern <= kk; c_logn <= lg; c_a <= a; c_b <= b; c_c <= c; c_k <= k; c_rev <= rv;
            c_start <= 1'b1;
        end
    endtask

    integer i;
    // ---- key / hm storage: RAM-mapped (one registered read address per array;
    // f/g/F have two write ports for the sk decoder, which emits <= 2 values/cycle)
    // read address: complete_g while it runs, else the post-processing index
    // during S_POST*, else the fpoly engine's integer port.
    reg  [8:0]  ka; reg [2:0] ksel_r; reg [1:0] cgsel_r;
    always @(*) ka = (st == S_G || st == S_GW) ? cg_raddr :
                     (st == S_POST || st == S_POSTW) ? u[8:0] : int_addr[8:0];
    reg  signed [7:0] rkf, rkg, rkF, rkG; reg [13:0] rhm;
    reg         kw0, kw1; reg [1:0] kw0a, kw1a; reg [8:0] kw0i, kw1i; reg [7:0] kw0d, kw1d;
    always @(posedge clk) begin
        if (kw0 && kw0a == 2'd0) kf[kw0i] <= kw0d;
        if (kw0 && kw0a == 2'd1) kg[kw0i] <= kw0d;
        if (kw0 && kw0a == 2'd2) kF[kw0i] <= kw0d;
        rkf <= kf[ka]; rkg <= kg[ka]; rkF <= kF[ka];
    end
    always @(posedge clk) begin
        if (cg_we) kG[cg_gaddr] <= cg_gdata;
        rkG <= kG[ka];
    end
    always @(posedge clk) begin
        if (h_wen) hm[h_addr] <= h_wdata[13:0];
        rhm <= hm[ka];
    end
    always @(posedge clk) begin ksel_r <= int_sel; cgsel_r <= cg_sel; end
    assign sk_ready = (st == S_SK) && !kw1;     // kw1: second value of a byte pending
    // s2 (one write, one read address) and compressed-signature buffer
    reg  [31:0] pz, psq;                      // post-processing pipeline
    reg         s2we; reg [8:0] s2wa; reg [15:0] s2wd; reg signed [15:0] rs2;
    wire [8:0]  s2ra = (st == S_COMP || st == S_COMPB || st == S_CSET) ? cu[8:0] : u[8:0];
    always @(posedge clk) begin
        if (s2we) s2[s2wa] <= s2wd;
        rs2 <= s2[s2ra];
    end
    reg         sbwe; reg [9:0] sbwa; reg [7:0] sbwd; reg [7:0] rsb; reg oph;
    always @(posedge clk) begin
        if (sbwe) sbuf[sbwa] <= sbwd;
        rsb <= sbuf[cnt[9:0]];
    end
    always @(*) begin
        case (ksel_r)
            3'd0: int_data = {{56{rkf[7]}}, rkf};
            3'd1: int_data = {{56{rkg[7]}}, rkg};
            3'd2: int_data = {{56{rkF[7]}}, rkF};
            3'd3: int_data = {{56{rkG[7]}}, rkG};
            default: int_data = {50'd0, rhm};
        endcase
        cg_rdata = (cgsel_r == 2'd0) ? rkf : (cgsel_r == 2'd1) ? rkg : rkF;
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE; done <= 0; ok <= 0; err <= 0; attempts <= 0;
            rs_init <= 0; rs_in_valid <= 0; rs_in_last <= 0; rs_in_data <= 0; p_init <= 0;
            c_start <= 0; c_kern <= 0; c_logn <= 0; c_a <= 0; c_b <= 0; c_c <= 0; c_k <= 0; c_rev <= 0;
            x_addr <= 0; cg_start <= 0; h_start <= 0; h_sbyte <= 0; h_svalid <= 0;
            sig_byte <= 0; sig_valid <= 0; sig_last <= 0; sig_len <= 0;
            cnt <= 0; bacc <= 0; blen <= 0; ci <= 0; which <= 0; pc <= 0; fs_sub <= 0; sp <= 0;
            u <= 0; pw <= 0; sqn <= 0; ng <= 0; r0 <= 0;
            cacc <= 0; clen <= 0; cv <= 0; cu <= 0; cw <= 0;
            kw0 <= 0; kw1 <= 0; kw0a <= 0; kw1a <= 0; kw0i <= 0; kw1i <= 0; kw0d <= 0; kw1d <= 0;
            s2we <= 0; s2wa <= 0; s2wd <= 0; sbwe <= 0; sbwa <= 0; sbwd <= 0; oph <= 0;
        end else begin
            done <= 0; rs_init <= 0; p_init <= 0; c_start <= 0; cg_start <= 0; h_start <= 0;
            rs_in_valid <= 0; rs_in_last <= 0; kw0 <= 0; s2we <= 0; sbwe <= 0;
            case (st)
            S_IDLE: if (start) begin
                ok <= 0; err <= 0; attempts <= 0; cnt <= 0; bacc <= 0; blen <= 0; ci <= 0; which <= 0;
                st <= S_SK;
            end
            // ---- secret key: header 0x59, f, g (6-bit), F (8-bit), trim_i8_decode
            S_SK: if (kw1) begin                       // write the deferred second value
                kw1 <= 1'b0; kw0 <= 1'b1; kw0a <= kw1a; kw0i <= kw1i; kw0d <= kw1d;
                if (cnt == 11'd1281) st <= S_G;
            end else if (sk_valid) begin : skd
                reg [15:0] acc2; reg [4:0] len2; reg [4:0] bits; reg [7:0] w;
                reg [9:0] ci2; reg [1:0] wh2; integer rep; reg two;
                two = 1'b0;
                cnt <= cnt + 1;
                if (cnt == 0) begin
                    if (sk_byte != 8'h59) err <= 4'd1;
                end else begin
                    acc2 = {bacc[7:0], sk_byte};
                    len2 = blen + 5'd8;
                    ci2 = ci; wh2 = which;
                    for (rep = 0; rep < 2; rep = rep + 1) begin
                        bits = (wh2 == 2'd2) ? 5'd8 : 5'd6;
                        if (len2 >= bits) begin
                            len2 = len2 - bits;
                            w = (acc2 >> len2) & ((16'd1 << bits) - 1);
                            if (bits == 6) w = {{2{w[5]}}, w[5:0]};
                            if ((bits == 6 && w == 8'hE0) || (bits == 8 && w == 8'h80)) err <= 4'd1;
                            if (rep == 0) begin kw0 <= 1'b1; kw0a <= wh2; kw0i <= ci2[8:0]; kw0d <= w; end
                            else          begin kw1 <= 1'b1; kw1a <= wh2; kw1i <= ci2[8:0]; kw1d <= w; two = 1'b1; end
                            if (ci2 == 511) begin ci2 = 0; wh2 = wh2 + 1; end else ci2 = ci2 + 1;
                        end
                    end
                    bacc <= acc2; blen <= len2; ci <= ci2; which <= wh2;
                end
                if (cnt == 11'd1280 && !two) st <= S_G;   // else after the deferred write
            end
            S_G: begin cg_start <= 1'b1; st <= S_GW; end
            S_GW: if (cg_done) begin
                if (!cg_ok) err <= 4'd2;
                cnt <= 0; st <= S_NONCE;
            end
            // ---- nonce (40 bytes), then HashToPoint(nonce || msg)
            S_NONCE: if (rnd_valid) begin
                nonce[cnt[5:0]] <= rnd_byte;
                if (cnt == 39) begin cnt <= 0; h_start <= 1'b1; st <= S_HASH; end
                else cnt <= cnt + 1;
            end
            S_HASH: begin
                if (h_busy && cnt < 40) begin
                    if (h_sready && !h_svalid) begin h_sbyte <= nonce[cnt[5:0]]; h_svalid <= 1'b1; end
                    else if (h_svalid) begin cnt <= cnt + 1; h_svalid <= 1'b0; end
                end else h_svalid <= 1'b0;
                if (h_done) begin cnt <= 0; rs_init <= 1'b1; st <= S_SEED; end
            end
            // ---- sign seed (48 bytes) -> SHAKE256
            S_SEED: if (rnd_valid && rs_in_ready) begin
                rs_in_data <= rnd_byte; rs_in_valid <= 1'b1; rs_in_last <= (cnt == 47);
                if (cnt == 47) st <= S_SEEDW;
                cnt <= cnt + 1;
            end
            S_SEEDW: st <= S_ATT;
            // ---- attempt: prng_init + do_sign_dyn
            S_ATT: begin
                if (err != 0) st <= S_FAIL;
                else begin p_init <= 1'b1; attempts <= attempts + 1; st <= S_PINIT; end
            end
            S_PINIT: if (rng_done) begin pc <= 0; st <= S_PROG; end
            S_PROG: begin
                if (pins[43:39] == 5'd30) begin u <= 0; pw <= 0; sqn <= 0; ng <= 0; st <= S_POST; end
                else if (pins[43:39] == 5'd31) begin
                    sp <= 0; fs_sub <= 0;
                    fs_t0[0] <= 1536; fs_t1[0] <= 2048; fs_g00[0] <= 0; fs_g01[0] <= 512;
                    fs_g11[0] <= 1024; fs_tmp[0] <= 2560; fs_logn[0] <= 9; fs_pc[0] <= 0;
                    st <= S_FFS;
                end else begin
                    issue(pins[43:39], pins[38:35], pins[34:22], pins[21:9], 13'd0,
                          kval(pins[8:5]), pins[4]);
                    st <= S_PROGW;
                end
            end
            S_PROGW: if (c_done) begin pc <= pc + 1; st <= S_PROG; end
            // ---- ffSampling_fft_dyntree stack machine
            S_FFS: begin
                if (F_logn == 0) begin
                    issue(K_LEAF, 4'd0, F_t0, F_t1, F_g00, 64'd0, 1'b0);
                    st <= S_FFSW;
                end else case (fs_pc[sp])
                2'd0: begin
                    case (fs_sub)
                    0: issue(K_LDL,   F_logn, F_g00, F_g01, F_g11, 0, 0);
                    1: issue(K_SPLIT, F_logn, F_tmp, F_tmp + F_hn, F_g00, 0, 0);
                    2: issue(K_COPY,  F_logn, F_g00, F_tmp, 0, 0, 0);
                    3: issue(K_SPLIT, F_logn, F_tmp, F_tmp + F_hn, F_g11, 0, 0);
                    4: issue(K_COPY,  F_logn, F_g11, F_tmp, 0, 0, 0);
                    5: issue(K_COPY,  F_logn, F_tmp, F_g01, 0, 0, 0);
                    6: issue(K_COPY,  F_logn - 1, F_g01, F_g00, 0, 0, 0);
                    7: issue(K_COPY,  F_logn - 1, F_g01 + F_hn, F_g11, 0, 0, 0);
                    default: issue(K_SPLIT, F_logn, F_tmp + F_n, F_tmp + F_n + F_hn, F_t1, 0, 0);
                    endcase
                    st <= S_FFSW;
                end
                2'd1: begin
                    case (fs_sub)
                    0: issue(K_MERGE,  F_logn, F_tmp + 2*F_n, F_tmp + F_n, F_tmp + F_n + F_hn, 0, 0);
                    1: issue(K_COPY,   F_logn, F_tmp + F_n, F_t1, 0, 0, 0);
                    2: issue(K_SUB,    F_logn, F_tmp + F_n, F_tmp + 2*F_n, 0, 0, 0);
                    3: issue(K_COPY,   F_logn, F_t1, F_tmp + 2*F_n, 0, 0, 0);
                    4: issue(K_MULFFT, F_logn, F_tmp, F_tmp + F_n, 0, 0, 0);
                    5: issue(K_ADD,    F_logn, F_t0, F_tmp, 0, 0, 0);
                    default: issue(K_SPLIT, F_logn, F_tmp, F_tmp + F_hn, F_t0, 0, 0);
                    endcase
                    st <= S_FFSW;
                end
                default: begin
                    issue(K_MERGE, F_logn, F_t0, F_tmp, F_tmp + F_hn, 0, 0);
                    st <= S_FFSW;
                end
                endcase
            end
            S_FFSW: if (c_done) begin
                if (F_logn == 0 || (fs_pc[sp] == 2'd2)) begin
                    // return from this frame
                    if (sp == 0) begin pc <= pc + 1; st <= S_PROG; end
                    else begin sp <= sp - 1; fs_sub <= 0; st <= S_FFS; end
                end else if (fs_pc[sp] == 2'd0 && fs_sub == 4'd8) begin
                    fs_pc[sp] <= 2'd1; fs_sub <= 0;
                    fs_t0[sp+1] <= F_tmp + F_n;  fs_t1[sp+1] <= F_tmp + F_n + F_hn;
                    fs_g00[sp+1] <= F_g11; fs_g01[sp+1] <= F_g11 + F_hn; fs_g11[sp+1] <= F_g01 + F_hn;
                    fs_tmp[sp+1] <= F_tmp + 2*F_n; fs_logn[sp+1] <= F_logn - 1; fs_pc[sp+1] <= 2'd0;
                    sp <= sp + 1; st <= S_FFS;
                end else if (fs_pc[sp] == 2'd1 && fs_sub == 4'd6) begin
                    fs_pc[sp] <= 2'd2; fs_sub <= 0;
                    fs_t0[sp+1] <= F_tmp; fs_t1[sp+1] <= F_tmp + F_hn;
                    fs_g00[sp+1] <= F_g00; fs_g01[sp+1] <= F_g00 + F_hn; fs_g11[sp+1] <= F_g01;
                    fs_tmp[sp+1] <= F_tmp + F_n; fs_logn[sp+1] <= F_logn - 1; fs_pc[sp+1] <= 2'd0;
                    sp <= sp + 1; st <= S_FFS;
                end else begin
                    fs_sub <= fs_sub + 1; st <= S_FFS;
                end
            end
            // ---- s1 = hm - rint(t0) (norm), s2 = -rint(t1)
            S_POST: begin
                x_addr <= (pw == 0) ? (13'd2048 + u) : (13'd2560 + u);
                st <= S_POSTW; cnt <= 0;
            end
            S_POSTW: begin
                cnt <= cnt + 1;
                if (pw == 0 && cnt == 2) psq <= pz * pz;
                if (pw == 0 && cnt == 3) begin
                    sqn <= sqn + psq;
                    ng  <= ng | (sqn + psq);
                    pw <= 1; st <= S_POST;
                end
                if (cnt == 1) begin : pp
                    reg [31:0] z, sq;
                    if (pw == 0) begin
                        z  = {18'd0, rhm} - x_rdata[31:0];          // hm[u] (registered read)
                        pz <= z;                                     // square/accumulate next cycles
                    end else begin
                        s2we <= 1'b1; s2wa <= u[8:0]; s2wd <= -x_rdata[15:0];
                        pw <= 0;
                        if (u == 511) begin u <= 0; st <= S_NORM; end
                        else begin u <= u + 1; st <= S_POST; end
                    end
                end
            end
            // is_short_half(sqn | -(ng>>31), s2): one coefficient per cycle
            S_NORM: begin : nrm
                reg [31:0] q, z, sq;
                if (u == 0 && pw == 0) begin
                    q = sqn | {32{ng[31]}};
                    sqn <= q; ng <= {32{q[31]}}; pw <= 1;
                end else if (pw == 1) begin
                    pw <= 3;                                   // s2[u] read in flight
                end else if (pw == 3) begin
                    z = {{16{rs2[15]}}, rs2};
                    sq = z * z;
                    sqn <= sqn + sq;
                    ng  <= ng | (sqn + sq);
                    if (u == 511) pw <= 2; else begin u <= u + 1; pw <= 1; end
                end else begin
                    q = sqn | {32{ng[31]}};
                    u <= 0; pw <= 0;
                    if (q <= L2B) begin
                        cu <= 0; cv <= 0; cacc <= 0; clen <= 0; st <= S_CSET;
                    end else st <= S_ATT;           // retry with a fresh prng_init
                end
            end
            S_CSET: st <= S_COMP;                      // s2[0] read settles
            // ---- comp_encode into sbuf[41..], max 647 bytes
            S_COMP: begin : ce
                reg signed [15:0] t; reg [15:0] wv; reg [31:0] a2; reg [5:0] l2;
                t = rs2;                                   // s2[cu] (registered read)
                if (t < -2047 || t > 2047) begin err <= 4'd3; st <= S_FAIL; end
                else begin
                    a2 = cacc << 1;
                    if (t < 0) begin t = -t; a2 = a2 | 1; end
                    wv = t;
                    a2 = (a2 << 7) | (wv & 16'd127);
                    wv = wv >> 7;
                    l2 = clen + 6'd8;
                    a2 = (a2 << (wv + 1)) | 32'd1;
                    l2 = l2 + wv[5:0] + 6'd1;
                    cacc <= a2; clen <= l2; st <= S_COMPB;
                end
            end
            S_COMPB: begin
                if (clen >= 8) begin
                    if (cv >= 11'd647) begin err <= 4'd3; st <= S_FAIL; end
                    else begin
                        sbwe <= 1'b1; sbwa <= 10'd41 + cv[9:0]; sbwd <= cacc >> (clen - 8);
                        cv <= cv + 1; clen <= clen - 8;
                    end
                end else if (cu == 511) begin
                    if (clen > 0) begin
                        if (cv >= 11'd647) begin err <= 4'd3; st <= S_FAIL; end
                        else begin
                            sbwe <= 1'b1; sbwa <= 10'd41 + cv[9:0]; sbwd <= cacc << (8 - clen);
                            sig_len <= 11'd41 + cv + 1; cnt <= 0; st <= S_OUT;
                        end
                    end else begin sig_len <= 11'd41 + cv; cnt <= 0; st <= S_OUT; end
                    // header 0x39 and the nonce are inserted at output time
                end else begin cu <= cu + 1; st <= S_CSET; end   // s2[cu+1] read settles
            end
            // ---- stream the signature
            S_OUT: begin
                if (!sig_valid || sig_ready) begin
                    if (!oph && cnt < sig_len) begin
                        sig_valid <= 1'b0; oph <= 1'b1;       // sbuf[cnt] read in flight
                    end else if (cnt < sig_len) begin
                        sig_byte <= (cnt == 0) ? 8'h39 : (cnt <= 40) ? nonce[cnt - 1] : rsb;
                        sig_valid <= 1'b1; sig_last <= (cnt == sig_len - 1);
                        cnt <= cnt + 1; oph <= 1'b0;
                    end else begin
                        sig_valid <= 1'b0; sig_last <= 1'b0; st <= S_FIN;
                    end
                end
            end
            S_FIN: begin ok <= 1'b1; done <= 1'b1; st <= S_IDLE; end
            S_FAIL: begin ok <= 1'b0; done <= 1'b1; st <= S_IDLE; end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

// falcon_sign_nist: falcon_sign_nist_core + its own shared units (stand-alone use and per-block
// testbenches; the unified top falcon512_top shares one set of units)
module falcon_sign_nist (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output wire         done,
    output wire         ok,
    output wire  [3:0]  err,            // 1 sk header/encoding, 2 G, 3 compress
    output wire  [7:0]  attempts,
    output wire        busy,

    input  wire [7:0]  sk_byte,
    input  wire        sk_valid,
    output wire        sk_ready,

    input  wire [7:0]  rnd_byte,
    input  wire        rnd_valid,
    output wire        rnd_ready,

    input  wire [7:0]  msg_byte,
    input  wire        msg_valid,
    input  wire        msg_last,
    output wire        msg_ready,

    output wire  [7:0]  sig_byte,
    output wire         sig_valid,
    output wire         sig_last,
    input  wire        sig_ready,
    output wire  [10:0] sig_len
);
    wire sh_init, sh_in_valid, sh_in_last, sh_in_ready, sh_out_valid, sh_out_ready;
    wire [7:0] sh_in_data; wire [63:0] sh_out_data;
    shake256_core u_shake (.clk(clk), .rst_n(rst_n), .init(sh_init),
        .in_data(sh_in_data), .in_valid(sh_in_valid), .in_last(sh_in_last), .in_ready(sh_in_ready),
        .out_data(sh_out_data), .out_valid(sh_out_valid), .out_ready(sh_out_ready));
    wire c_start, c_rev, c_done, e_busy, smp_start, smp_done, s_as, alu_done;
    wire [4:0] c_kern; wire [3:0] c_logn, s_op; wire [12:0] c_a, c_b, c_c, x_addr;
    wire [63:0] c_k, x_rdata, int_data, smp_mu, smp_isig, s_a, s_b, alu_y; wire [2:0] int_sel; wire [9:0] int_addr;
    wire [31:0] smp_z;
    fp_cluster #(.AW(13)) u_fpc (.clk(clk), .rst_n(rst_n),
        .cmd_start(c_start), .cmd_kernel(c_kern), .cmd_logn(c_logn),
        .cmd_a(c_a), .cmd_b(c_b), .cmd_c(c_c), .cmd_k(c_k), .cmd_rev(c_rev),
        .cmd_done(c_done), .busy(e_busy),
        .ext_addr(x_addr), .ext_wdata(64'd0), .ext_we(1'b0), .ext_rdata(x_rdata),
        .int_sel(int_sel), .int_addr(int_addr), .int_data(int_data),
        .smp_start(smp_start), .smp_mu(smp_mu), .smp_isig(smp_isig), .smp_done(smp_done), .smp_z(smp_z),
        .aux_start(s_as), .aux_op(s_op), .aux_a(s_a), .aux_b(s_b), .alu_done(alu_done), .alu_y(alu_y));
    wire [1:0] ntt_cmd; wire ntt_start, ntt_done, ntt_busy, ntt_esel, ntt_ewe; wire [8:0] ntt_eaddr;
    wire [13:0] ntt_ewdata, ntt_erdata;
    ntt_engine #(.LOGN(9)) u_ntt (.clk(clk), .rst_n(rst_n), .cmd(ntt_cmd), .start(ntt_start),
        .done(ntt_done), .busy(ntt_busy), .ext_sel(ntt_esel), .ext_addr(ntt_eaddr), .ext_wdata(ntt_ewdata),
        .ext_we(ntt_ewe), .ext_rdata(ntt_erdata));
    falcon_sign_nist_core u_core (.clk(clk), .rst_n(rst_n), .start(start), .done(done), .ok(ok), .err(err), .attempts(attempts), .busy(busy), .sk_byte(sk_byte), .sk_valid(sk_valid), .sk_ready(sk_ready), .rnd_byte(rnd_byte), .rnd_valid(rnd_valid), .rnd_ready(rnd_ready), .msg_byte(msg_byte), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready), .sig_byte(sig_byte), .sig_valid(sig_valid), .sig_last(sig_last), .sig_ready(sig_ready), .sig_len(sig_len),
        .sh_init(sh_init), .sh_in_data(sh_in_data), .sh_in_valid(sh_in_valid), .sh_in_last(sh_in_last),
        .sh_in_ready(sh_in_ready), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid), .sh_out_ready(sh_out_ready),
        .c_start(c_start), .c_kern(c_kern), .c_logn(c_logn), .c_a(c_a), .c_b(c_b), .c_c(c_c), .c_k(c_k), .c_rev(c_rev),
        .c_done(c_done), .e_busy(e_busy), .x_addr(x_addr), .x_rdata(x_rdata), .int_sel(int_sel), .int_addr(int_addr),
        .int_data(int_data), .smp_start(smp_start), .smp_mu(smp_mu), .smp_isig(smp_isig), .smp_done(smp_done),
        .smp_z(smp_z), .s_as(s_as), .s_op(s_op), .s_a(s_a), .s_b(s_b), .alu_done(alu_done), .alu_y(alu_y),
        .ntt_cmd(ntt_cmd), .ntt_start(ntt_start), .ntt_done(ntt_done), .ntt_busy(ntt_busy), .ntt_esel(ntt_esel),
        .ntt_eaddr(ntt_eaddr), .ntt_ewdata(ntt_ewdata), .ntt_ewe(ntt_ewe), .ntt_erdata(ntt_erdata));
endmodule

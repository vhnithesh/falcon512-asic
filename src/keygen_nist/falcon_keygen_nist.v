`timescale 1ns/1ps
// =============================================================================
// falcon_keygen_nist.v -- Falcon-512 key generation, bit-exact with the NIST
// Round-3 reference (Zf(keygen) + crypto_sign_keypair encoding).
//
//   seed (48 B, = randombytes() output in nist.c) -> SHAKE256
//   loop: f = mkgauss poly, g = mkgauss poly         (SHAKE stream, LE u64)
//         reject if |f|,|g| >= 32 or ||f||^2+||g||^2 >= 16823
//         ROM section 1 (kg_solver): Gram-Schmidt bound  -> reject on abort
//         compute_h: h = g/f mod q                        -> reject if f not invertible
//         ROM section 2 (kg_solver): solve NTRU -> F, G   -> reject on abort
//   pk = 0x09 || h (14 bit)   sk = 0x59 || f (6) || g (6) || F (8)
//
// ROM = scripts/ref/keygen_prog.exe romhex (validated against the reference
// keygen on all 100 KAT seeds and 1000 random seeds), compressed into the
// case-ROM functions of rom_kg_prog.vh by scripts/gen_roms.py.
// =============================================================================
module falcon_keygen_nist_core (
    input  wire        clk,
    input  wire        rst_n,
    // seed load (idle only)
    input  wire        seed_we,
    input  wire [5:0]  seed_addr,
    input  wire [7:0]  seed_data,
    input  wire        start,
    output reg         done,
    output reg  [15:0] candidates,
    // outputs
    output reg         pk_we,
    output reg  [9:0]  pk_addr,
    output reg  [7:0]  pk_data,
    output reg         sk_we,
    output reg  [10:0] sk_addr,
    output reg  [7:0]  sk_data,
    input  wire        hold,           // output back-pressure: pauses the pk/sk encoding states
    // ---- shared units (falcon512_top) ----
    // shake256_core
    output reg         sh_init,
    output reg  [7:0]  sh_in,
    output reg         sh_in_valid,
    output reg         sh_in_last,
    input  wire        sh_in_ready,
    input  wire [63:0] sh_out,
    input  wire        sh_out_valid,
    output reg         want,
    // fp_cluster (fpoly_engine + fpr_alu), driven by the solver
    output wire        f_start,
    output wire [4:0]  f_kernel,
    output wire [3:0]  f_logn,
    output wire [12:0] f_a, f_b, f_c,
    output wire [63:0] f_k,
    input  wire        f_done,
    input  wire        f_busy,
    output wire [12:0] f_xaddr,
    output wire [63:0] f_xwdata,
    output wire        f_xwe,
    input  wire [63:0] f_xrdata,
    input  wire [2:0]  kv_int_sel,
    input  wire [9:0]  kv_int_addr,
    output wire [63:0] kv_int_data,
    output wire        b_as,
    output wire [3:0]  b_op,
    output wire [63:0] b_a,
    output wire [63:0] b_b,
    input  wire        alu_done,
    input  wire [63:0] alu_y,
    // ntt_engine (used by compute_h)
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
    // ------------------------------------------------------------ storage
    reg [7:0]  seed [0:47];
    always @(posedge clk) if (seed_we) seed[seed_addr] <= seed_data;
    reg signed [7:0] pf [0:511], pg [0:511], pF [0:511];
    reg [13:0] ph [0:511];
    // solver program: {op6 logn4 a13 b13 c13 pidx9} + pool {p0[62:0] p1[13:0]}
`include "rom_kg_prog.vh"
    reg  [57:0] rq;                              // registered program word
    wire [76:0] rpool = kg_pool_rom(rq[8:0]);

    // ------------------------------------------------------------ SHAKE256
    // shared shake256_core: ports sh_init, sh_in, sh_in_valid, sh_in_last, sh_in_ready,
    // sh_out, sh_out_valid, want (= out_ready)

    // ------------------------------------------------------------ solver
    reg  kv_start; reg [187:0] cw;
    wire kv_done, kv_abort;
    wire kv_sm_sel, kv_sm_we; wire [8:0] kv_sm_addr; wire [7:0] kv_sm_wdata;
    wire signed [7:0] kv_sm_rdata;
    assign f_kernel = cw[184:180]; assign f_logn = cw[179:176];
    assign f_a = cw[172:160]; assign f_b = cw[156:144]; assign f_c = cw[140:128]; assign f_k = cw[127:64];
    kg_solver_core u_solver (.clk(clk), .rst_n(rst_n), .start(kv_start),
        .op(cw[185:180]), .logn(cw[179:176]), .a(cw[175:160]), .b(cw[159:144]), .c(cw[143:128]),
        .p0(cw[127:64]), .p1(cw[63:0]), .done(kv_done), .abort(kv_abort),
        .sm_sel(kv_sm_sel), .sm_addr(kv_sm_addr), .sm_rdata(kv_sm_rdata), .sm_we(kv_sm_we), .sm_wdata(kv_sm_wdata),
        .f_start(f_start), .f_done(f_done), .f_busy(f_busy), .f_xaddr(f_xaddr), .f_xwdata(f_xwdata), .f_xwe(f_xwe),
        .f_xrdata(f_xrdata), .b_as(b_as), .b_op(b_op), .b_a(b_a), .b_b(b_b), .alu_done(alu_done), .alu_y(alu_y));

    reg  ch_start; wire ch_done, ch_ok, ch_rd_sel, ch_h_we; wire [8:0] ch_rd_addr, ch_h_addr; wire [13:0] ch_h_data;
    wire signed [7:0] ch_rd_data;
    compute_h_core u_h (.clk(clk), .rst_n(rst_n), .start(ch_start), .done(ch_done), .ok(ch_ok),
        .rd_sel(ch_rd_sel), .rd_addr(ch_rd_addr), .rd_data(ch_rd_data),
        .h_addr(ch_h_addr), .h_data(ch_h_data), .h_we(ch_h_we),
        .ncmd(ntt_cmd), .nstart(ntt_start), .ndone(ntt_done), .nbusy(ntt_busy), .esel(ntt_esel),
        .eaddr(ntt_eaddr), .ewdata(ntt_ewdata), .ewe(ntt_ewe), .erdata(ntt_erdata));

    // ------------------------------------------------------------ gaussian
    localparam [63:0] T0 = 64'd1283868770400643928;
    function [63:0] tab; input [4:0] k;
        case (k)
        5'd1: tab = 64'd6416574995475331444;  5'd2: tab = 64'd4078260278032692663;
        5'd3: tab = 64'd2353523259288686585;  5'd4: tab = 64'd1227179971273316331;
        5'd5: tab = 64'd575931623374121527;   5'd6: tab = 64'd242543240509105209;
        5'd7: tab = 64'd91437049221049666;    5'd8: tab = 64'd30799446349977173;
        5'd9: tab = 64'd9255276791179340;     5'd10: tab = 64'd2478152334826140;
        5'd11: tab = 64'd590642893610164;     5'd12: tab = 64'd125206034929641;
        5'd13: tab = 64'd23590435911403;      5'd14: tab = 64'd3948334035941;
        5'd15: tab = 64'd586753615614;        5'd16: tab = 64'd77391054539;
        5'd17: tab = 64'd9056793210;          5'd18: tab = 64'd940121950;
        5'd19: tab = 64'd86539696;            5'd20: tab = 64'd7062824;
        5'd21: tab = 64'd510971;              5'd22: tab = 64'd32764;
        5'd23: tab = 64'd1862;                5'd24: tab = 64'd94;
        5'd25: tab = 64'd4;                   default: tab = 64'd0;
        endcase
    endfunction
    // one half-sample of mkgauss (r1 = sign/zero word, r2 = magnitude word)
    function signed [7:0] gsamp; input [63:0] r1, r2;
        reg [63:0] a, b; reg [4:0] v; reg fnd; integer k;
        begin
            a = {1'b0, r1[62:0]}; b = {1'b0, r2[62:0]};
            v = 0; fnd = (a < T0);
            for (k = 1; k <= 26; k = k + 1)
                if (!fnd && b >= tab(k)) begin v = k; fnd = 1'b1; end
            gsamp = r1[63] ? -$signed({3'd0, v}) : $signed({3'd0, v});
        end
    endfunction

    // ------------------------------------------------------------ control
    localparam S_IDLE=0, S_ABS=1, S_SAMP=2, S_WAITW=3, S_COEF=4, S_CHK=5, S_CHK2=6,
               S_ROM=7, S_ROMW=8, S_H=9, S_HW=10, S_ENC=11, S_EMIT=12, S_FIN=13, S_ENC0=14, S_GS=15, S_ROMP=16;
    reg [4:0]  st, wret;
    reg [5:0]  bi;
    reg        psel;              // 0 = f, 1 = g
    reg [9:0]  u;
    reg [1:0]  wi;                // word index within a coefficient (4 words)
    reg [63:0] w0, w2;
    reg signed [7:0] sacc, g2;
    reg        mod2;
    reg [31:0] norm;
    reg [15:0] nsq;                             // pipelined f^2+g^2 term (timing)
    reg        bad;
    reg        sect;              // 0: section 1, 1: section 2
    reg [12:0] pc;
    reg [1:0]  esel;              // 0 h->pk, 1 f, 2 g, 3 F -> sk
    reg [31:0] acc; reg [5:0] nb;



    // f/g/F/h storage: one write port and ONE registered read address per array
    // (maps to RAM). Read address is muxed by phase: solver command (LOADSMALL
    // or SMALL2FP), compute_h, otherwise the local loop index u.
    wire        ph_solve = (st == S_ROM) || (st == S_ROMW);
    wire        ph_h     = (st == S_HW);
    wire        use_int  = (cw[185:180] < 6'd32);          // fpoly SMALL2FP vs zint LOADSMALL
    wire [8:0]  fg_ra  = ph_solve ? (use_int ? kv_int_addr[8:0] : kv_sm_addr) : ph_h ? ch_rd_addr : u[8:0];
    wire        fg_sel = ph_solve ? (use_int ? (kv_int_sel == 3'd1) : kv_sm_sel) : ph_h ? ch_rd_sel : 1'b0;
    reg  signed [7:0] rpf, rpg, rpF; reg [13:0] rph; reg rsel;
    reg         fw_we, fw_sel; reg [8:0] fw_addr; reg [7:0] fw_data;   // sampler write port
    always @(posedge clk) begin
        if (fw_we) begin if (fw_sel) pg[fw_addr] <= fw_data; else pf[fw_addr] <= fw_data; end
        rpf <= pf[fg_ra]; rpg <= pg[fg_ra]; rpF <= pF[u[8:0]]; rph <= ph[u[8:0]]; rsel <= fg_sel;
        if (kv_sm_we && !kv_sm_sel) pF[kv_sm_addr] <= kv_sm_wdata;     // G is not stored
        if (ch_h_we) ph[ch_h_addr] <= ch_h_data;
    end
    wire signed [7:0] fg_r = rsel ? rpg : rpf;
    assign kv_sm_rdata = fg_r;
    assign kv_int_data = {{56{fg_r[7]}}, fg_r};
    assign ch_rd_data  = fg_r;

    wire [4:0] ebits = (esel == 2'd0) ? 5'd14 : (esel == 2'd3) ? 5'd8 : 5'd6;
    wire [13:0] eval = (esel == 2'd0) ? rph :
                       (esel == 2'd1) ? {6'd0, rpf} : (esel == 2'd2) ? {6'd0, rpg} : {6'd0, rpF};

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE; wret <= 0; done <= 0; candidates <= 0; pk_we <= 0; pk_addr <= 0; pk_data <= 0;
            sk_we <= 0; sk_addr <= 0; sk_data <= 0; sh_init <= 0; sh_in_valid <= 0; sh_in_last <= 0; sh_in <= 0;
            want <= 0; kv_start <= 0; cw <= 0; ch_start <= 0; bi <= 0; psel <= 0; u <= 0; wi <= 0; w0 <= 0; w2 <= 0;
            sacc <= 0; g2 <= 0; mod2 <= 0; norm <= 0; bad <= 0; sect <= 0; pc <= 0; esel <= 0; acc <= 0; nb <= 0;
            fw_we <= 0; fw_sel <= 0; fw_addr <= 0; fw_data <= 0;
        end else begin
            done <= 0; sh_init <= 0; kv_start <= 0; ch_start <= 0; pk_we <= 0; sk_we <= 0; fw_we <= 0;
            case (st)
            S_IDLE: if (start) begin sh_init <= 1'b1; bi <= 0; candidates <= 0; sh_in_valid <= 0; st <= S_ABS; end
            // absorb the 48-byte seed
            S_ABS: begin
                if (sh_in_valid && sh_in_ready) begin
                    if (bi == 6'd47) begin sh_in_valid <= 1'b0; psel <= 0; u <= 0; wi <= 0; sacc <= 0; g2 <= 0; mod2 <= 0;
                                           candidates <= 1; st <= S_SAMP; end
                    bi <= bi + 1;
                    sh_in <= seed[bi + 1]; sh_in_last <= (bi + 1 == 6'd47);
                end
                if (!sh_in_valid && bi == 0) begin sh_in <= seed[0]; sh_in_last <= 1'b0; sh_in_valid <= 1'b1; end
            end
            // fetch the next SHAKE word
            S_SAMP: begin want <= 1'b1; st <= S_WAITW; end
            S_WAITW: if (want && sh_out_valid) begin
                want <= 1'b0;
                case (wi)
                2'd0, 2'd2: begin w0 <= sh_out; wi <= wi + 1; st <= S_SAMP; end
                2'd1: begin sacc <= gsamp(w0, sh_out); wi <= 2'd2; st <= S_SAMP; end
                default: begin w2 <= sh_out; wi <= 2'd0; st <= S_GS; end
                endcase
            end
            S_GS: begin g2 <= gsamp(w0, w2); st <= S_COEF; end      // registered (timing)
            S_COEF: begin : coef
                reg signed [7:0] s;
                s = sacc + g2;
                // |s| <= 52 < 127 always; parity rule on the last coefficient
                if (u == 10'd511 && (mod2 ^ s[0]) == 1'b0) begin
                    st <= S_SAMP;                       // redraw the last coefficient
                end else begin
                    fw_we <= 1'b1; fw_sel <= psel; fw_addr <= u[8:0]; fw_data <= s;
                    mod2 <= mod2 ^ s[0];
                    if (u == 10'd511) begin
                        if (!psel) begin psel <= 1'b1; u <= 0; mod2 <= 1'b0; st <= S_SAMP; end
                        else begin u <= 0; norm <= 0; nsq <= 0; bad <= 0; st <= S_CHK; end
                    end else begin u <= u + 1; st <= S_SAMP; end
                end
            end
            // coefficient bound (|x| < 32) and squared norm (< 16823)
            S_CHK: begin : chk
                reg signed [7:0] a, b;
                reg signed [15:0] aa, bb;
                a = rpf; b = rpg;                       // f[u-1], g[u-1] (registered read)
                aa = a * a; bb = b * b;                 // each <= 16384
                norm <= norm + nsq;                     // add previous term (one-cycle pipeline)
                if (u != 0) begin
                    if (a >= 8'sd32 || a <= -8'sd32 || b >= 8'sd32 || b <= -8'sd32) bad <= 1'b1;
                    nsq <= $unsigned(aa) + $unsigned(bb);
                end else nsq <= 16'd0;
                if (u == 10'd512) st <= S_CHK2; else u <= u + 1;
            end
            S_CHK2: begin
                if (bad || (norm + nsq) >= 32'd16823) begin   // nsq = last term
                    candidates <= candidates + 1; psel <= 0; u <= 0; wi <= 0; mod2 <= 0; st <= S_SAMP;
                end else begin sect <= 1'b0; pc <= 0; st <= S_ROM; end
            end
            // ROM-driven solver sections
            S_ROM: begin rq <= kg_prog_rom(pc); st <= S_ROMP; end
            S_ROMP: begin
                cw <= {2'b00, rq[57:52], rq[51:48], 3'b000, rq[47:35], 3'b000, rq[34:22], 3'b000, rq[21:9],
                       1'b0, rpool[76:14], 50'd0, rpool[13:0]};
                kv_start <= 1'b1; st <= S_ROMW;
            end
            S_ROMW: if (!kv_start && kv_done) begin
                if (kv_abort) begin
                    candidates <= candidates + 1; psel <= 0; u <= 0; wi <= 0; mod2 <= 0; st <= S_SAMP;
                end else if (cw[185:180] == 6'd63) begin
                    pc <= pc + 1;
                    if (!sect) begin ch_start <= 1'b1; st <= S_HW; end
                    else begin esel <= 0; u <= 0; acc <= 0; nb <= 0;
                               pk_addr <= 0; pk_data <= 8'h09; pk_we <= 1'b1; st <= S_ENC0; end
                end else begin pc <= pc + 1; st <= S_ROM; end
            end
            S_HW: if (!ch_start && ch_done) begin
                if (!ch_ok) begin candidates <= candidates + 1; psel <= 0; u <= 0; wi <= 0; mod2 <= 0; st <= S_SAMP; end
                else begin sect <= 1'b1; st <= S_ROM; end
            end
            // encoding: pk = 0x09 || h ; sk = 0x59 || f || g || F (MSB-first bit packing)
            S_ENC: if (!hold) begin
                if (u == 10'd512) begin
                    u <= 0;
                    if (esel == 2'd3) st <= S_FIN;
                    else begin
                        if (esel == 2'd0) begin sk_addr <= 0; sk_data <= 8'h59; sk_we <= 1'b1; end
                        esel <= esel + 1;
                    end
                end else begin
                    acc <= (acc << ebits) | (eval & ((14'd1 << ebits) - 1));
                    nb <= nb + ebits; u <= u + 1; st <= S_EMIT;
                end
            end
            S_EMIT: if (!hold) begin
                if (nb >= 8) begin
                    if (esel == 2'd0) begin pk_addr <= pk_addr + 1; pk_data <= acc >> (nb - 8); pk_we <= 1'b1; end
                    else begin sk_addr <= sk_addr + 1; sk_data <= acc >> (nb - 8); sk_we <= 1'b1; end
                    nb <= nb - 8;
                end else st <= S_ENC;
            end
            S_ENC0: if (!hold) st <= S_ENC;            // read of index 0 settles
            S_FIN: begin done <= 1'b1; st <= S_IDLE; end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

// falcon_keygen_nist: falcon_keygen_nist_core + its own shared units (stand-alone use and per-block
// testbenches; the unified top falcon512_top shares one set of units)
module falcon_keygen_nist (
    input  wire        clk,
    input  wire        rst_n,
    // seed load (idle only)
    input  wire        seed_we,
    input  wire [5:0]  seed_addr,
    input  wire [7:0]  seed_data,
    input  wire        start,
    output wire         done,
    output wire  [15:0] candidates,
    // outputs
    output wire         pk_we,
    output wire  [9:0]  pk_addr,
    output wire  [7:0]  pk_data,
    output wire         sk_we,
    output wire  [10:0] sk_addr,
    output wire  [7:0]  sk_data
);
    wire sh_init, sh_in_valid, sh_in_last, sh_in_ready, sh_out_valid, want;
    wire [7:0] sh_in; wire [63:0] sh_out;
    shake256_core u_shake (.clk(clk), .rst_n(rst_n), .init(sh_init),
        .in_data(sh_in), .in_valid(sh_in_valid), .in_last(sh_in_last), .in_ready(sh_in_ready),
        .out_data(sh_out), .out_valid(sh_out_valid), .out_ready(want));
    wire f_start, f_done, f_busy, f_xwe, b_as, alu_done; wire [4:0] f_kernel; wire [3:0] f_logn, b_op;
    wire [12:0] f_a, f_b, f_c, f_xaddr; wire [63:0] f_k, f_xwdata, f_xrdata, kv_int_data, b_a, b_b, alu_y;
    wire [2:0] kv_int_sel; wire [9:0] kv_int_addr;
    fp_cluster #(.AW(13)) u_fpc (.clk(clk), .rst_n(rst_n),
        .cmd_start(f_start), .cmd_kernel(f_kernel), .cmd_logn(f_logn),
        .cmd_a(f_a), .cmd_b(f_b), .cmd_c(f_c), .cmd_k(f_k), .cmd_rev(1'b0),
        .cmd_done(f_done), .busy(f_busy),
        .ext_addr(f_xaddr), .ext_wdata(f_xwdata), .ext_we(f_xwe), .ext_rdata(f_xrdata),
        .int_sel(kv_int_sel), .int_addr(kv_int_addr), .int_data(kv_int_data),
        .smp_start(), .smp_mu(), .smp_isig(), .smp_done(1'b0), .smp_z(32'd0),
        .aux_start(b_as), .aux_op(b_op), .aux_a(b_a), .aux_b(b_b), .alu_done(alu_done), .alu_y(alu_y));
    wire [1:0] ntt_cmd; wire ntt_start, ntt_done, ntt_busy, ntt_esel, ntt_ewe; wire [8:0] ntt_eaddr;
    wire [13:0] ntt_ewdata, ntt_erdata;
    ntt_engine #(.LOGN(9)) u_ntt (.clk(clk), .rst_n(rst_n), .cmd(ntt_cmd), .start(ntt_start),
        .done(ntt_done), .busy(ntt_busy), .ext_sel(ntt_esel), .ext_addr(ntt_eaddr), .ext_wdata(ntt_ewdata),
        .ext_we(ntt_ewe), .ext_rdata(ntt_erdata));
    falcon_keygen_nist_core u_core (.hold(1'b0), .clk(clk), .rst_n(rst_n), .seed_we(seed_we), .seed_addr(seed_addr), .seed_data(seed_data), .start(start), .done(done), .candidates(candidates), .pk_we(pk_we), .pk_addr(pk_addr), .pk_data(pk_data), .sk_we(sk_we), .sk_addr(sk_addr), .sk_data(sk_data),
        .sh_init(sh_init), .sh_in(sh_in), .sh_in_valid(sh_in_valid), .sh_in_last(sh_in_last),
        .sh_in_ready(sh_in_ready), .sh_out(sh_out), .sh_out_valid(sh_out_valid), .want(want),
        .f_start(f_start), .f_kernel(f_kernel), .f_logn(f_logn), .f_a(f_a), .f_b(f_b), .f_c(f_c), .f_k(f_k),
        .f_done(f_done), .f_busy(f_busy), .f_xaddr(f_xaddr), .f_xwdata(f_xwdata), .f_xwe(f_xwe), .f_xrdata(f_xrdata),
        .kv_int_sel(kv_int_sel), .kv_int_addr(kv_int_addr), .kv_int_data(kv_int_data),
        .b_as(b_as), .b_op(b_op), .b_a(b_a), .b_b(b_b), .alu_done(alu_done), .alu_y(alu_y),
        .ntt_cmd(ntt_cmd), .ntt_start(ntt_start), .ntt_done(ntt_done), .ntt_busy(ntt_busy), .ntt_esel(ntt_esel),
        .ntt_eaddr(ntt_eaddr), .ntt_ewdata(ntt_ewdata), .ntt_ewe(ntt_ewe), .ntt_erdata(ntt_erdata));
endmodule

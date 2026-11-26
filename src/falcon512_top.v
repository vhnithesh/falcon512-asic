`timescale 1ns/1ps
// =============================================================================
// falcon512_top.v -- Falcon-512 (NIST Round 3) keygen / sign / verify on one
// set of shared datapath units:
//   1 x shake256_core, 1 x fp_cluster (fpoly_engine + fp RAM + fpr_alu),
//   1 x ntt_engine.
// Only one operation runs at a time; the unit inputs are taken from the core
// selected by the mode latched at start, and the unit handshake outputs are
// forced to 0 for the two idle cores.
//
// Host interface: one byte stream in (in_*), one byte stream out (out_*),
// both valid/ready. Pulse start with mode set while busy = 0, then:
//
//   mode 0 keygen : in  = seed (48 B)
//                   out = pk (897 B: 0x09 || h) then sk (1281 B: 0x59 || f || g || F)
//   mode 1 sign   : in  = sk (1281 B) | nonce (40 B) | msg_len (2 B, big endian, >= 1)
//                         | msg (msg_len B) | sign seed (48 B)
//                   out = signature 0x39 || nonce || comp(s2)   (out_last on the final byte)
//   mode 2 verify : in  = pk (897 B) | sig_len (2 B, >= 42) | sig (sig_len B: 0x39 || nonce || comp(s2))
//                         | msg_len (2 B, >= 1) | msg (msg_len B)
//                   out = nothing; ok = signature valid
//
// done pulses once at the end; ok / err hold until the next start.
// err: 1 sk encoding, 2 G, 3 compression (sign); 4 bad length field.
// =============================================================================
module falcon512_top (
    input  wire        clk,
    input  wire        rst_n,
    input  wire [1:0]  mode,
    input  wire        start,
    output wire        busy,
    output reg         done,
    output reg         ok,
    output reg  [3:0]  err,
    input  wire [7:0]  in_data,
    input  wire        in_valid,
    output wire        in_ready,
    output wire [7:0]  out_data,
    output wire        out_valid,
    output wire        out_last,
    input  wire        out_ready
);
    localparam M_KG = 2'd0, M_SG = 2'd1, M_VF = 2'd2;
    reg  [1:0] md;                       // latched mode
    reg        act;                      // an operation is running
    reg  [3:0] fwp, frp; reg [4:0] fcnt;     // keygen output FIFO pointers / fill
    assign busy = act;
    wire sel_kg = (md == M_KG), sel_sg = (md == M_SG), sel_vf = (md == M_VF);
    // Cores and units get a one-cycle reset after a framing error (bad length
    // field), so a core left waiting for input is returned to idle. srst is a
    // flop output, so the derived reset is glitch-free.
    reg  srst;
    wire urst_n = rst_n & ~srst;

    // ---------------------------------------------------------------- shared units
    wire        sh_init, sh_in_valid, sh_in_last, sh_out_ready, sh_in_ready, sh_out_valid;
    wire [7:0]  sh_in_data; wire [63:0] sh_out_data;
    shake256_core u_shake (.clk(clk), .rst_n(urst_n), .init(sh_init),
        .in_data(sh_in_data), .in_valid(sh_in_valid), .in_last(sh_in_last), .in_ready(sh_in_ready),
        .out_data(sh_out_data), .out_valid(sh_out_valid), .out_ready(sh_out_ready));

    wire        fc_start, fc_rev, fc_done, fc_busy, fc_xwe, fc_smp_start, fc_smp_done, fc_aux, alu_done;
    wire [4:0]  fc_kern; wire [3:0] fc_logn, fc_aux_op;
    wire [12:0] fc_a, fc_b, fc_c, fc_xaddr;
    wire [63:0] fc_k, fc_xwdata, fc_xrdata, fc_int_data, fc_smp_mu, fc_smp_isig, fc_aux_a, fc_aux_b, alu_y;
    wire [2:0]  fc_int_sel; wire [9:0] fc_int_addr; wire [31:0] fc_smp_z;
    fp_cluster #(.AW(13)) u_fpc (.clk(clk), .rst_n(urst_n),
        .cmd_start(fc_start), .cmd_kernel(fc_kern), .cmd_logn(fc_logn),
        .cmd_a(fc_a), .cmd_b(fc_b), .cmd_c(fc_c), .cmd_k(fc_k), .cmd_rev(fc_rev),
        .cmd_done(fc_done), .busy(fc_busy),
        .ext_addr(fc_xaddr), .ext_wdata(fc_xwdata), .ext_we(fc_xwe), .ext_rdata(fc_xrdata),
        .int_sel(fc_int_sel), .int_addr(fc_int_addr), .int_data(fc_int_data),
        .smp_start(fc_smp_start), .smp_mu(fc_smp_mu), .smp_isig(fc_smp_isig), .smp_done(fc_smp_done), .smp_z(fc_smp_z),
        .aux_start(fc_aux), .aux_op(fc_aux_op), .aux_a(fc_aux_a), .aux_b(fc_aux_b), .alu_done(alu_done), .alu_y(alu_y));

    wire [1:0]  nt_cmd; wire nt_start, nt_done, nt_busy, nt_esel, nt_ewe; wire [8:0] nt_eaddr;
    wire [13:0] nt_ewdata, nt_erdata;
    ntt_engine #(.LOGN(9)) u_ntt (.clk(clk), .rst_n(urst_n), .cmd(nt_cmd), .start(nt_start),
        .done(nt_done), .busy(nt_busy), .ext_sel(nt_esel), .ext_addr(nt_eaddr), .ext_wdata(nt_ewdata),
        .ext_we(nt_ewe), .ext_rdata(nt_erdata));

    // ---------------------------------------------------------------- keygen core
    reg         kg_seed_we, kg_start; reg [5:0] kg_seed_addr; reg [7:0] kg_seed_data;
    wire        kg_done, kg_pk_we, kg_sk_we, kg_hold; wire [15:0] kg_cand;
    wire [9:0]  kg_pk_addr; wire [10:0] kg_sk_addr; wire [7:0] kg_pk_data, kg_sk_data;
    wire        kg_sh_init, kg_sh_in_valid, kg_sh_in_last, kg_want; wire [7:0] kg_sh_in;
    wire        kg_f_start, kg_f_xwe, kg_b_as; wire [4:0] kg_f_kernel; wire [3:0] kg_f_logn, kg_b_op;
    wire [12:0] kg_f_a, kg_f_b, kg_f_c, kg_f_xaddr; wire [63:0] kg_f_k, kg_f_xwdata, kg_int_data, kg_b_a, kg_b_b;
    wire [1:0]  kg_ntt_cmd; wire kg_ntt_start, kg_ntt_esel, kg_ntt_ewe; wire [8:0] kg_ntt_eaddr; wire [13:0] kg_ntt_ewdata;
    falcon_keygen_nist_core u_kg (.clk(clk), .rst_n(urst_n),
        .seed_we(kg_seed_we), .seed_addr(kg_seed_addr), .seed_data(kg_seed_data),
        .start(kg_start), .done(kg_done), .candidates(kg_cand),
        .pk_we(kg_pk_we), .pk_addr(kg_pk_addr), .pk_data(kg_pk_data),
        .sk_we(kg_sk_we), .sk_addr(kg_sk_addr), .sk_data(kg_sk_data), .hold(kg_hold),
        .sh_init(kg_sh_init), .sh_in(kg_sh_in), .sh_in_valid(kg_sh_in_valid), .sh_in_last(kg_sh_in_last),
        .sh_in_ready(sh_in_ready && sel_kg), .sh_out(sh_out_data), .sh_out_valid(sh_out_valid && sel_kg), .want(kg_want),
        .f_start(kg_f_start), .f_kernel(kg_f_kernel), .f_logn(kg_f_logn), .f_a(kg_f_a), .f_b(kg_f_b), .f_c(kg_f_c),
        .f_k(kg_f_k), .f_done(fc_done && sel_kg), .f_busy(fc_busy), .f_xaddr(kg_f_xaddr), .f_xwdata(kg_f_xwdata),
        .f_xwe(kg_f_xwe), .f_xrdata(fc_xrdata), .kv_int_sel(fc_int_sel), .kv_int_addr(fc_int_addr),
        .kv_int_data(kg_int_data), .b_as(kg_b_as), .b_op(kg_b_op), .b_a(kg_b_a), .b_b(kg_b_b),
        .alu_done(alu_done && sel_kg), .alu_y(alu_y),
        .ntt_cmd(kg_ntt_cmd), .ntt_start(kg_ntt_start), .ntt_done(nt_done && sel_kg), .ntt_busy(nt_busy),
        .ntt_esel(kg_ntt_esel), .ntt_eaddr(kg_ntt_eaddr), .ntt_ewdata(kg_ntt_ewdata), .ntt_ewe(kg_ntt_ewe),
        .ntt_erdata(nt_erdata));

    // ---------------------------------------------------------------- sign core
    reg         sg_start; wire sg_done, sg_ok, sg_busy; wire [3:0] sg_err; wire [7:0] sg_att;
    wire        sg_sk_valid, sg_sk_ready, sg_rnd_valid, sg_rnd_ready, sg_msg_valid, sg_msg_last, sg_msg_ready;
    wire [7:0]  sg_sig_byte; wire sg_sig_valid, sg_sig_last, sg_sig_ready; wire [10:0] sg_sig_len;
    wire        sg_sh_init, sg_sh_in_valid, sg_sh_in_last, sg_sh_out_ready; wire [7:0] sg_sh_in_data;
    wire        sg_c_start, sg_c_rev, sg_smp_done, sg_s_as; wire [4:0] sg_c_kern; wire [3:0] sg_c_logn, sg_s_op;
    wire [12:0] sg_c_a, sg_c_b, sg_c_c, sg_x_addr; wire [63:0] sg_c_k, sg_int_data, sg_s_a, sg_s_b; wire [31:0] sg_smp_z;
    wire [1:0]  sg_ntt_cmd; wire sg_ntt_start, sg_ntt_esel, sg_ntt_ewe; wire [8:0] sg_ntt_eaddr; wire [13:0] sg_ntt_ewdata;
    falcon_sign_nist_core u_sg (.clk(clk), .rst_n(urst_n), .start(sg_start), .done(sg_done), .ok(sg_ok),
        .err(sg_err), .attempts(sg_att), .busy(sg_busy),
        .sk_byte(in_data), .sk_valid(sg_sk_valid), .sk_ready(sg_sk_ready),
        .rnd_byte(in_data), .rnd_valid(sg_rnd_valid), .rnd_ready(sg_rnd_ready),
        .msg_byte(in_data), .msg_valid(sg_msg_valid), .msg_last(sg_msg_last), .msg_ready(sg_msg_ready),
        .sig_byte(sg_sig_byte), .sig_valid(sg_sig_valid), .sig_last(sg_sig_last), .sig_ready(sg_sig_ready),
        .sig_len(sg_sig_len),
        .sh_init(sg_sh_init), .sh_in_data(sg_sh_in_data), .sh_in_valid(sg_sh_in_valid), .sh_in_last(sg_sh_in_last),
        .sh_in_ready(sh_in_ready && sel_sg), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid && sel_sg),
        .sh_out_ready(sg_sh_out_ready),
        .c_start(sg_c_start), .c_kern(sg_c_kern), .c_logn(sg_c_logn), .c_a(sg_c_a), .c_b(sg_c_b), .c_c(sg_c_c),
        .c_k(sg_c_k), .c_rev(sg_c_rev), .c_done(fc_done && sel_sg), .e_busy(fc_busy), .x_addr(sg_x_addr),
        .x_rdata(fc_xrdata), .int_sel(fc_int_sel), .int_addr(fc_int_addr), .int_data(sg_int_data),
        .smp_start(fc_smp_start && sel_sg), .smp_mu(fc_smp_mu), .smp_isig(fc_smp_isig), .smp_done(sg_smp_done),
        .smp_z(sg_smp_z), .s_as(sg_s_as), .s_op(sg_s_op), .s_a(sg_s_a), .s_b(sg_s_b),
        .alu_done(alu_done && sel_sg), .alu_y(alu_y),
        .ntt_cmd(sg_ntt_cmd), .ntt_start(sg_ntt_start), .ntt_done(nt_done && sel_sg), .ntt_busy(nt_busy),
        .ntt_esel(sg_ntt_esel), .ntt_eaddr(sg_ntt_eaddr), .ntt_ewdata(sg_ntt_ewdata), .ntt_ewe(sg_ntt_ewe),
        .ntt_erdata(nt_erdata));

    // ---------------------------------------------------------------- verify core
    reg         vf_pk_start, vf_start; wire vf_pk_done, vf_pk_ok, vf_done, vf_busy, vf_valid;
    wire        vf_pk_valid, vf_pk_last, vf_pk_ready, vf_sig_valid, vf_sig_last, vf_sig_ready;
    wire        vf_msg_valid, vf_msg_last, vf_msg_ready;
    wire        vf_sh_init, vf_sh_in_valid, vf_sh_in_last, vf_sh_out_ready; wire [7:0] vf_sh_in_data;
    wire [1:0]  vf_ntt_cmd; wire vf_ntt_start, vf_ntt_esel, vf_ntt_ewe; wire [8:0] vf_ntt_eaddr; wire [13:0] vf_ntt_ewdata;
    falcon_verify_nist_top_core u_vf (.clk(clk), .rst_n(urst_n),
        .pk_start(vf_pk_start), .pk_byte(in_data), .pk_valid(vf_pk_valid), .pk_last(vf_pk_last),
        .pk_ready(vf_pk_ready), .pk_done(vf_pk_done), .pk_ok(vf_pk_ok),
        .start(vf_start), .done(vf_done), .busy(vf_busy), .valid_out(vf_valid),
        .sig_byte(in_data), .sig_valid(vf_sig_valid), .sig_last(vf_sig_last), .sig_ready(vf_sig_ready),
        .msg_byte(in_data), .msg_valid(vf_msg_valid), .msg_last(vf_msg_last), .msg_ready(vf_msg_ready),
        .sh_init(vf_sh_init), .sh_in_data(vf_sh_in_data), .sh_in_valid(vf_sh_in_valid), .sh_in_last(vf_sh_in_last),
        .sh_in_ready(sh_in_ready && sel_vf), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid && sel_vf),
        .sh_out_ready(vf_sh_out_ready),
        .ntt_cmd(vf_ntt_cmd), .ntt_start(vf_ntt_start), .ntt_done(nt_done && sel_vf), .ntt_busy(nt_busy),
        .ntt_ext_sel(vf_ntt_esel), .ntt_ext_addr(vf_ntt_eaddr), .ntt_ext_wdata(vf_ntt_ewdata),
        .ntt_ext_we(vf_ntt_ewe), .ntt_ext_rdata(nt_erdata));

    // ---------------------------------------------------------------- unit input muxes
    assign sh_init      = sel_kg ? kg_sh_init     : sel_sg ? sg_sh_init     : sel_vf ? vf_sh_init     : 1'b0;
    assign sh_in_data   = sel_kg ? kg_sh_in       : sel_sg ? sg_sh_in_data  : vf_sh_in_data;
    assign sh_in_valid  = sel_kg ? kg_sh_in_valid : sel_sg ? sg_sh_in_valid : sel_vf ? vf_sh_in_valid : 1'b0;
    assign sh_in_last   = sel_kg ? kg_sh_in_last  : sel_sg ? sg_sh_in_last  : sel_vf ? vf_sh_in_last  : 1'b0;
    assign sh_out_ready = sel_kg ? kg_want        : sel_sg ? sg_sh_out_ready : sel_vf ? vf_sh_out_ready : 1'b0;

    assign fc_start   = sel_kg ? kg_f_start  : sel_sg ? sg_c_start : 1'b0;
    assign fc_kern    = sel_kg ? kg_f_kernel : sg_c_kern;
    assign fc_logn    = sel_kg ? kg_f_logn   : sg_c_logn;
    assign fc_a       = sel_kg ? kg_f_a      : sg_c_a;
    assign fc_b       = sel_kg ? kg_f_b      : sg_c_b;
    assign fc_c       = sel_kg ? kg_f_c      : sg_c_c;
    assign fc_k       = sel_kg ? kg_f_k      : sg_c_k;
    assign fc_rev     = sel_kg ? 1'b0        : sg_c_rev;
    assign fc_xaddr   = sel_kg ? kg_f_xaddr  : sg_x_addr;
    assign fc_xwdata  = sel_kg ? kg_f_xwdata : 64'd0;
    assign fc_xwe     = sel_kg ? kg_f_xwe    : 1'b0;
    assign fc_int_data= sel_kg ? kg_int_data : sg_int_data;
    assign fc_smp_done= sel_sg ? sg_smp_done : 1'b0;
    assign fc_smp_z   = sg_smp_z;
    assign fc_aux     = sel_kg ? kg_b_as     : sel_sg ? sg_s_as : 1'b0;
    assign fc_aux_op  = sel_kg ? kg_b_op     : sg_s_op;
    assign fc_aux_a   = sel_kg ? kg_b_a      : sg_s_a;
    assign fc_aux_b   = sel_kg ? kg_b_b      : sg_s_b;

    assign nt_cmd    = sel_kg ? kg_ntt_cmd    : sel_sg ? sg_ntt_cmd    : vf_ntt_cmd;
    assign nt_start  = sel_kg ? kg_ntt_start  : sel_sg ? sg_ntt_start  : sel_vf ? vf_ntt_start : 1'b0;
    assign nt_esel   = sel_kg ? kg_ntt_esel   : sel_sg ? sg_ntt_esel   : vf_ntt_esel;
    assign nt_eaddr  = sel_kg ? kg_ntt_eaddr  : sel_sg ? sg_ntt_eaddr  : vf_ntt_eaddr;
    assign nt_ewdata = sel_kg ? kg_ntt_ewdata : sel_sg ? sg_ntt_ewdata : vf_ntt_ewdata;
    assign nt_ewe    = sel_kg ? kg_ntt_ewe    : sel_sg ? sg_ntt_ewe    : sel_vf ? vf_ntt_ewe : 1'b0;

    // ---------------------------------------------------------------- input framer
    // phases: what the next input byte is
    localparam P_IDLE=4'd0, P_SEED=4'd1, P_SK=4'd2, P_NONCE=4'd3, P_LEN=4'd4, P_MSG=4'd5,
               P_SSEED=4'd6, P_PK=4'd7, P_SIG=4'd8, P_WAIT=4'd9, P_VSTART=4'd10;
    reg  [3:0]  ph;
    reg  [15:0] cnt, len;
    reg         lenb;                  // second length byte expected
    reg         len_sig;               // verify: length field is sig_len (else msg_len)
    wire last_b = (cnt == len - 16'd1);
    reg  pk_seen;                      // verify: pk_decode finished
    reg  kg_fin;                       // keygen: core finished, FIFO draining

    assign sg_sk_valid  = (ph == P_SK)    && in_valid;
    assign sg_rnd_valid = ((ph == P_NONCE) || (ph == P_SSEED)) && in_valid;
    assign sg_msg_valid = (ph == P_MSG) && sel_sg && in_valid;
    assign sg_msg_last  = last_b;
    assign vf_pk_valid  = (ph == P_PK)  && in_valid;
    assign vf_pk_last   = (cnt == 16'd896);
    assign vf_sig_valid = (ph == P_SIG) && in_valid;
    assign vf_sig_last  = last_b;
    assign vf_msg_valid = (ph == P_MSG) && sel_vf && in_valid;
    assign vf_msg_last  = last_b;

    assign in_ready = (ph == P_SEED) || (ph == P_LEN) ||
                      (ph == P_SK && sg_sk_ready) ||
                      ((ph == P_NONCE || ph == P_SSEED) && sg_rnd_ready) ||
                      (ph == P_MSG && (sel_sg ? sg_msg_ready : vf_msg_ready)) ||
                      (ph == P_PK && vf_pk_ready) ||
                      (ph == P_SIG && vf_sig_ready);
    wire take = in_valid && in_ready;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            md <= M_KG; act <= 1'b0; done <= 1'b0; ok <= 1'b0; err <= 4'd0;
            ph <= P_IDLE; cnt <= 16'd0; len <= 16'd0; lenb <= 1'b0; len_sig <= 1'b0;
            kg_seed_we <= 1'b0; kg_seed_addr <= 6'd0; kg_seed_data <= 8'd0; kg_start <= 1'b0;
            sg_start <= 1'b0; vf_pk_start <= 1'b0; vf_start <= 1'b0; pk_seen <= 1'b0; kg_fin <= 1'b0; srst <= 1'b0;
        end else begin
            srst <= 1'b0;
            if (vf_pk_done) pk_seen <= 1'b1;
            done <= 1'b0; kg_seed_we <= 1'b0; kg_start <= 1'b0; sg_start <= 1'b0;
            vf_pk_start <= 1'b0; vf_start <= 1'b0;
            if (!act) begin
                if (start && mode != 2'd3) begin
                    md <= mode; act <= 1'b1; ok <= 1'b0; err <= 4'd0; cnt <= 16'd0; lenb <= 1'b0;
                    pk_seen <= 1'b0; kg_fin <= 1'b0;
                    case (mode)
                        M_KG: ph <= P_SEED;
                        M_SG: begin ph <= P_SK; sg_start <= 1'b1; end
                        default: begin ph <= P_PK; vf_pk_start <= 1'b1; end
                    endcase
                end
            end else begin
                case (ph)
                P_SEED: if (take) begin
                    kg_seed_we <= 1'b1; kg_seed_addr <= cnt[5:0]; kg_seed_data <= in_data;
                    if (cnt == 16'd47) begin cnt <= 16'd0; kg_start <= 1'b1; ph <= P_WAIT; end
                    else cnt <= cnt + 16'd1;
                end
                P_SK: if (take) begin
                    if (cnt == 16'd1280) begin cnt <= 16'd0; ph <= P_NONCE; end else cnt <= cnt + 16'd1;
                end
                P_NONCE: if (take) begin
                    if (cnt == 16'd39) begin cnt <= 16'd0; len_sig <= 1'b0; ph <= P_LEN; end
                    else cnt <= cnt + 16'd1;
                end
                P_LEN: if (take) begin
                    if (!lenb) begin len[15:8] <= in_data; lenb <= 1'b1; end
                    else begin
                        lenb <= 1'b0; cnt <= 16'd0;
                        if ({len[15:8], in_data} == 16'd0 || (len_sig && {len[15:8], in_data} < 16'd42)) begin
                            err <= 4'd4; ph <= P_WAIT;            // abort: finish as failed
                            len <= 16'd0;
                        end else begin
                            len <= {len[15:8], in_data};
                            ph <= len_sig ? P_SIG : P_MSG;
                        end
                    end
                end
                P_MSG: if (take) begin
                    if (last_b) begin cnt <= 16'd0; ph <= sel_sg ? P_SSEED : P_WAIT; end
                    else cnt <= cnt + 16'd1;
                end
                P_SSEED: if (take) begin
                    if (cnt == 16'd47) begin cnt <= 16'd0; ph <= P_WAIT; end else cnt <= cnt + 16'd1;
                end
                P_PK: if (take) begin
                    if (cnt == 16'd896) begin cnt <= 16'd0; ph <= P_VSTART; end else cnt <= cnt + 16'd1;
                end
                P_VSTART: if (pk_seen || vf_pk_done) begin vf_start <= 1'b1; len_sig <= 1'b1; ph <= P_LEN; end
                P_SIG: if (take) begin
                    if (last_b) begin cnt <= 16'd0; len_sig <= 1'b0; ph <= P_LEN; end
                    else cnt <= cnt + 16'd1;
                end
                default: ;                                    // P_WAIT: operation running
                endcase
                // completion
                if (sel_kg && kg_done) kg_fin <= 1'b1;
                if (sel_kg && kg_fin && fcnt == 5'd0) begin ok <= 1'b1; done <= 1'b1; act <= 1'b0; ph <= P_IDLE; end
                if (sel_sg && sg_done) begin ok <= sg_ok && (err == 4'd0); if (err == 4'd0) err <= sg_err;
                                             done <= 1'b1; act <= 1'b0; ph <= P_IDLE; end
                if (sel_vf && vf_done) begin ok <= vf_valid && (err == 4'd0); done <= 1'b1; act <= 1'b0; ph <= P_IDLE; end
                // a length error leaves a core waiting for input that never comes:
                // finish at once and reset the cores and units (srst)
                if (err == 4'd4 && ph == P_WAIT) begin done <= 1'b1; act <= 1'b0; ph <= P_IDLE; srst <= 1'b1; end
            end
        end
    end

    // ---------------------------------------------------------------- output
    // keygen: pk/sk bytes are written in order into a 16-entry FIFO; the core is
    // held (hold) while the FIFO has fewer than 4 free entries.
    reg  [7:0] fq [0:15];
    wire fq_push = kg_pk_we | kg_sk_we;
    wire [7:0] fq_din = kg_pk_we ? kg_pk_data : kg_sk_data;
    reg  [11:0] kg_out_n;                // bytes popped (2178 total)
    wire fq_pop = (fcnt != 0) && out_ready && sel_kg;
    assign kg_hold = (fcnt >= 5'd12);
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin fwp <= 0; frp <= 0; fcnt <= 0; kg_out_n <= 0; end
        else begin
            if (fq_push) begin fq[fwp] <= fq_din; fwp <= fwp + 4'd1; end
            if (fq_pop) begin frp <= frp + 4'd1; kg_out_n <= (kg_out_n == 12'd2177) ? 12'd0 : kg_out_n + 12'd1; end
            fcnt <= fcnt + {4'd0, fq_push} - {4'd0, fq_pop};
        end
    end
    assign sg_sig_ready = sel_sg && out_ready;
    assign out_valid = sel_kg ? (fcnt != 0) : sel_sg ? sg_sig_valid : 1'b0;
    assign out_data  = sel_kg ? fq[frp] : sg_sig_byte;
    assign out_last  = sel_kg ? (kg_out_n == 12'd2177) : sg_sig_last;
endmodule

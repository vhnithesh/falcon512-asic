`timescale 1ns/1ps
// =============================================================================
// falcon_verify_ntt.v -- High-Speed Integer NTT-Based Signature Verifier
//
// Algorithm (NIST FALCON / FIPS 206 / Schmid et al. CHES 2023):
//   1. Strip header byte, buffer 40-byte salt.
//   2. sig_decompress : decode s2[N] from Golomb-Rice compressed bytes.
//   3. hash_to_point  : SHAKE256(salt || msg) -> c[N] in Z_q (q = 12289).
//   4. Compute NTT(h) in RAM B.
//   5. Compute NTT(s2) in RAM A.
//   6. Pointwise Montgomery multiplication: p_hat = NTT(s2) * NTT(h) mod q.
//   7. Inverse NTT -> p[N] = INTT(p_hat) = s2 * h mod (x^N+1) mod q.
//   8. Recover s1[i] = (c[i] - p[i] + Q) mod Q, center to (-Q/2, Q/2].
//   9. Euclidean Norm: sum(s1[i]^2 + s2[i]^2) <= SIG_BOUND.
// =============================================================================
`include "falcon_defs.vh"

module falcon_verify_ntt_core #(
    parameter LOGN      = 9,
    parameter N         = (1 << LOGN),
    parameter Q         = 12289,
    parameter [31:0] SIG_BOUND = (N == 512) ? 32'd34034726 : 32'd70265242
)(
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output reg         done,
    output reg         busy,
    output reg         valid_out,

    // Public key in coefficient or NTT domain (loaded into memory)
    input  wire [LOGN-1:0] pk_addr,
    input  wire [13:0]     pk_wdata,
    input  wire            pk_we,

    // Signature byte stream: header(1) + salt(40) + compressed_s2
    input  wire [7:0]  sig_byte,
    input  wire        sig_valid,
    input  wire        sig_last,
    output wire        sig_ready,

    // Message byte stream
    input  wire [7:0]  msg_byte,
    input  wire        msg_valid,
    input  wire        msg_last,
    output wire        msg_ready,
    // shared shake256_core
    output wire        sh_init,
    output wire [7:0]  sh_in_data,
    output wire        sh_in_valid,
    output wire        sh_in_last,
    input  wire        sh_in_ready,
    input  wire [63:0] sh_out_data,
    input  wire        sh_out_valid,
    output wire        sh_out_ready,
    // shared ntt_engine
    output reg  [1:0]      ntt_cmd,
    output reg             ntt_start,
    input  wire            ntt_done,
    input  wire            ntt_busy,
    output reg             ntt_ext_sel,
    output reg  [LOGN-1:0] ntt_ext_addr,
    output reg  [13:0]     ntt_ext_wdata,
    output reg             ntt_ext_we,
    input  wire [13:0]     ntt_ext_rdata
);

    // -------------------------------------------------------------------------
    // FSM States
    // -------------------------------------------------------------------------
    localparam [4:0]
        S_IDLE            = 5'd0,
        S_HDR             = 5'd1,
        S_SALT_WAIT       = 5'd2,
        S_SALT            = 5'd3,
        S_WAIT_FE         = 5'd4,
        S_LOAD_H_PRE      = 5'd5,
        S_LOAD_H          = 5'd6,
        S_NTT_H           = 5'd7,
        S_WAIT_NTT_H      = 5'd8,
        S_COPY_H_B_RD     = 5'd9,
        S_COPY_H_B_LATCH  = 5'd10,
        S_COPY_H_B_WR     = 5'd11,
        S_LOAD_S2_PRE     = 5'd12,
        S_LOAD_S2         = 5'd13,
        S_NTT_S2          = 5'd14,
        S_WAIT_NTT_S2     = 5'd15,
        S_PWM             = 5'd16,
        S_WAIT_PWM        = 5'd17,
        S_START_INTT      = 5'd18,
        S_WAIT_INTT       = 5'd19,
        S_NORM_READ       = 5'd20,
        S_NORM_ACC        = 5'd21,
        S_DONE            = 5'd22,
        S_LOAD_S2_DONE    = 5'd23,
        S_LOAD_S2_WR      = 5'd24,
        S_NORM_SQ         = 5'd25,
        S_NORM_ADD        = 5'd26;

    reg [4:0]        st;
    reg [LOGN-1:0]   idx;

    // -------------------------------------------------------------------------
    // Salt Buffer & Streaming
    // -------------------------------------------------------------------------
    // Salt Buffer (40 bytes)
    // -------------------------------------------------------------------------
    (* ram_style = "distributed" *) reg [7:0] salt_buf [0:39];
    reg [5:0] salt_cnt;
    reg [5:0] htp_salt_idx;

    // -------------------------------------------------------------------------
    // c[] memory (from hash_to_point) - Inferred as Synchronous Block RAM
    // -------------------------------------------------------------------------
    (* ram_style = "block" *) reg [13:0] c_mem [0:N-1];
    reg [13:0] c_rdata;
    wire [LOGN-1:0] htp_out_addr;
    wire [15:0]     htp_out_wdata;
    wire            htp_out_wen;

    always @(posedge clk) begin
        if (htp_out_wen)
            c_mem[htp_out_addr] <= htp_out_wdata[13:0];
        c_rdata <= c_mem[idx];
    end

    // -------------------------------------------------------------------------
    // s2[] memory (from sig_decompress) - Inferred as Synchronous Block RAM
    // -------------------------------------------------------------------------
    (* ram_style = "block" *) reg signed [12:0] s2_mem [0:N-1];
    reg signed [12:0] s2_rdata;
    wire [LOGN-1:0]   dc_s2_addr;
    wire signed [12:0] dc_s2_wdata;
    wire              dc_s2_wen;

    always @(posedge clk) begin
        if (dc_s2_wen)
            s2_mem[dc_s2_addr] <= dc_s2_wdata;
        s2_rdata <= s2_mem[idx];
    end

    // -------------------------------------------------------------------------
    // Submodules: sig_decompress & hash_to_point
    // -------------------------------------------------------------------------
    reg  dc_start;
    wire dc_busy, dc_done, dc_byte_ready, dc_invalid;
    wire dc_valid_in = sig_valid && (st == S_WAIT_FE);
    assign sig_ready = ((st == S_HDR) || (st == S_SALT_WAIT) || (st == S_SALT))
                     || ((st == S_WAIT_FE) && dc_byte_ready);

    sig_decompress #(.N(N)) u_decomp (
        .clk(clk), .rst_n(rst_n), .start(dc_start),
        .busy(dc_busy), .done(dc_done), .invalid(dc_invalid),
        .byte_in(sig_byte), .byte_valid(dc_valid_in), .byte_last(sig_last),
        .byte_ready(dc_byte_ready),
        .s2_addr(dc_s2_addr), .s2_wdata(dc_s2_wdata), .s2_wen(dc_s2_wen)
    );

    reg         htp_start;
    reg  [7:0]  htp_sbyte;
    reg         htp_svalid;
    wire        htp_sready;
    wire        htp_done, htp_busy;

    hash_to_point_core #(
        .N(N), .Q(Q), .SALT_BYTES(40), .MAX_MSG_BYTES(4096),
        .OUT_AW(LOGN), .OUT_DW(16)
    ) u_htp (
        .sh_init(sh_init), .sh_in_data(sh_in_data), .sh_in_valid(sh_in_valid), .sh_in_last(sh_in_last),
        .sh_in_ready(sh_in_ready), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid), .sh_out_ready(sh_out_ready),
        .clk(clk), .rst_n(rst_n), .start(htp_start),
        .busy(htp_busy), .done(htp_done),
        .salt_byte(htp_sbyte), .salt_valid(htp_svalid), .salt_ready(htp_sready),
        .msg_byte(msg_byte), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready),
        .out_addr(htp_out_addr), .out_wdata(htp_out_wdata), .out_wen(htp_out_wen)
    );

    // Latched completion flags
    reg dc_done_latched, htp_done_latched;
    reg header_ok;
    reg [N-1:0] pk_invalid_coeff;
    wire pk_invalid = |pk_invalid_coeff;

    // -------------------------------------------------------------------------
    // NTT Engine
    // -------------------------------------------------------------------------

    // -------------------------------------------------------------------------
    // Norm & Control Registers
    // -------------------------------------------------------------------------
    reg [39:0]     sqn_acc;
    reg signed [14:0] nv1; reg signed [12:0] nv2; reg [31:0] nq1, nq2;
    reg [13:0]     h_latched;

    function [13:0] s2_to_modq;
        input signed [12:0] val;
        reg signed [14:0] ext;
        begin
            ext = val;
            if (ext < 0) ext = ext + Q;
            s2_to_modq = ext[13:0];
        end
    endfunction

    // -------------------------------------------------------------------------
    // Main Verification FSM
    // -------------------------------------------------------------------------
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE;
            done <= 0;
            busy <= 0;
            valid_out <= 0;
            dc_start <= 0;
            htp_start <= 0;
            htp_svalid <= 0;
            htp_sbyte <= 0;
            ntt_start <= 0;
            ntt_cmd <= 2'd0;
            ntt_ext_sel <= 0;
            ntt_ext_we <= 0;
            ntt_ext_addr <= 0;
            ntt_ext_wdata <= 0;
            idx <= 0;
            sqn_acc <= 0;
            salt_cnt <= 0;
            htp_salt_idx <= 0;
            dc_done_latched <= 0;
            htp_done_latched <= 0;
            header_ok <= 0;
            pk_invalid_coeff <= {N{1'b0}};
            h_latched <= 0;
        end else begin
            done <= 0;
            dc_start <= 0;
            htp_start <= 0;
            ntt_start <= 0;

            if (dc_done)  dc_done_latched  <= 1'b1;
            if (htp_done) htp_done_latched <= 1'b1;

            // Stream buffered salt into hash_to_point
            if (htp_busy && (htp_salt_idx < 6'd40)) begin
                if (htp_sready && !htp_svalid) begin
                    htp_sbyte  <= salt_buf[htp_salt_idx];
                    htp_svalid <= 1'b1;
                end else if (htp_svalid) begin
                    htp_salt_idx <= htp_salt_idx + 6'd1;
                    htp_svalid   <= 1'b0;
                end
            end else begin
                htp_svalid <= 1'b0;
            end

            case (st)
                S_IDLE: begin
                    if (pk_we) begin
                        ntt_ext_sel   <= 1'b0;
                        ntt_ext_addr  <= pk_addr;
                        ntt_ext_wdata <= pk_wdata;
                        ntt_ext_we    <= 1'b1;
                        pk_invalid_coeff[pk_addr] <= (pk_wdata >= Q);
                    end else begin
                        ntt_ext_we    <= 1'b0;
                    end

                    if (start) begin
                        busy <= 1;
                        valid_out <= 0;
                        salt_cnt <= 0;
                        htp_salt_idx <= 0;
                        sqn_acc <= 0;
                        dc_done_latched <= 0;
                        htp_done_latched <= 0;
                        header_ok <= 0;
                        ntt_ext_we <= 0;
                        st <= S_HDR;
                    end
                end

                // Step 1 & 2: Consume Header and 40 Salt Bytes
                S_HDR, S_SALT_WAIT, S_SALT: begin
                    if (sig_valid) begin
                        if (salt_cnt == 6'd0)
                            header_ok <= (sig_byte == (8'h30 | LOGN));
                        if (salt_cnt > 6'd0)
                            salt_buf[salt_cnt - 6'd1] <= sig_byte;

                        if (salt_cnt == 6'd40) begin
                            dc_start     <= 1'b1;
                            htp_start    <= 1'b1;
                            htp_salt_idx <= 6'd0;
                            st           <= S_WAIT_FE;
                        end else begin
                            salt_cnt <= salt_cnt + 6'd1;
                        end
                    end
                end

                // Step 3: Wait for Decompressor and Hash-to-point -> trigger NTT(h)
                S_WAIT_FE: begin
                    if ((dc_done || dc_done_latched) && (htp_done || htp_done_latched)) begin
                        ntt_cmd   <= 2'd0; // CMD_FWD on h in RAM A
                        ntt_start <= 1'b1;
                        st        <= S_WAIT_NTT_H;
                    end
                end

                // Step 5: Wait for NTT(h)
                S_WAIT_NTT_H: begin
                    if (!ntt_start && ntt_done) begin
                        idx          <= 0;
                        ntt_ext_sel  <= 1'b0; // Select RAM A
                        ntt_ext_addr <= 0;
                        ntt_ext_we   <= 1'b0;
                        st           <= S_COPY_H_B_RD;
                    end
                end

                // Set the synchronous RAM read address; capture it next cycle.
                S_COPY_H_B_RD: begin
                    ntt_ext_sel  <= 1'b0;
                    ntt_ext_addr <= idx;
                    ntt_ext_we   <= 1'b0;
                    st           <= S_COPY_H_B_LATCH;
                end

                // Step 6a: Latch read value from RAM A and prepare write to RAM B
                S_COPY_H_B_LATCH: begin
                    ntt_ext_sel   <= 1'b1; // Select RAM B
                    ntt_ext_addr  <= idx;
                    ntt_ext_wdata <= ntt_ext_rdata;
                    ntt_ext_we    <= 1'b1;
                    st            <= S_COPY_H_B_WR;
                end

                // Step 6b: Deassert write enable, increment idx and read next from RAM A
                S_COPY_H_B_WR: begin
                    ntt_ext_we <= 1'b0;

                    if (idx == N - 1) begin
                        idx          <= 0;
                        ntt_ext_sel  <= 1'b0;
                        ntt_ext_addr <= 0;
                        st           <= S_LOAD_S2_PRE;
                    end else begin
                        idx          <= idx + 1;
                        ntt_ext_sel  <= 1'b0; // Select RAM A
                        ntt_ext_addr <= idx + 1;
                        st           <= S_COPY_H_B_RD;
                    end
                end

                // Step 7a: Start a synchronous read of s2[0].
                S_LOAD_S2_PRE: begin
                    ntt_ext_sel   <= 1'b0; // RAM A
                    ntt_ext_addr  <= 0;
                    ntt_ext_we    <= 1'b0;
                    idx           <= 0;
                    st            <= S_LOAD_S2;
                end

                // Allow the registered s2 RAM output to settle.
                S_LOAD_S2: begin
                    ntt_ext_we <= 1'b0;
                    st         <= S_LOAD_S2_DONE;
                end

                // Capture s2[idx] and schedule its write into NTT RAM A.
                S_LOAD_S2_DONE: begin
                    ntt_ext_sel   <= 1'b0;
                    ntt_ext_addr  <= idx;
                    ntt_ext_wdata <= s2_to_modq(s2_rdata);
                    ntt_ext_we    <= 1'b1;
                    st            <= S_LOAD_S2_WR;
                end

                // The write is committed by ntt_engine on this edge.
                S_LOAD_S2_WR: begin
                    ntt_ext_we <= 1'b0;
                    if (idx == N - 1) begin
                        ntt_cmd   <= 2'd0; // CMD_FWD
                        ntt_start <= 1'b1;
                        st        <= S_WAIT_NTT_S2;
                    end else begin
                        idx <= idx + 1'b1;
                        st  <= S_LOAD_S2;
                    end
                end

                // Step 8: Wait for NTT(s2) to finish
                S_WAIT_NTT_S2: begin
                    if (!ntt_start && ntt_done) begin
                        st <= S_PWM;
                    end
                end

                // Step 9: Pointwise Multiply: RAM A <= RAM A o RAM B
                S_PWM: begin
                    ntt_cmd   <= 2'd2; // CMD_PWM
                    ntt_start <= 1'b1;
                    st        <= S_WAIT_PWM;
                end

                // Step 10: Wait for Pointwise Multiply to finish
                S_WAIT_PWM: begin
                    if (!ntt_start && ntt_done) begin
                        st <= S_START_INTT;
                    end
                end

                // Step 11: Start INTT (ntt_engine is now in ST_IDLE)
                S_START_INTT: begin
                    ntt_cmd   <= 2'd1; // CMD_INV
                    ntt_start <= 1'b1;
                    st        <= S_WAIT_INTT;
                end

                // Step 12: Wait for Inverse NTT to finish (RAM A holds s2 * h)
                S_WAIT_INTT: begin
                    if (!ntt_start && ntt_done) begin
                        idx          <= 0;
                        sqn_acc      <= 0;
                        ntt_ext_sel  <= 1'b0;
                        ntt_ext_addr <= 0;
                        st           <= S_NORM_READ;
                    end
                end

                // Step 13: Read p[i]
                S_NORM_READ: begin
                    st <= S_NORM_ACC;
                end

                // Step 14: Accumulate Euclidean norm
                S_NORM_ACC: begin           // centre s1, latch s2 (3-stage norm, timing)
                    begin : norm_calc_blk
                        reg signed [14:0] s1_raw;
                        reg signed [14:0] s1_cen;
                        s1_raw = $signed({1'b0, c_rdata}) - $signed({1'b0, ntt_ext_rdata});
                        if (s1_raw < 0) s1_raw = s1_raw + Q;
                        s1_cen = (s1_raw > (Q / 2)) ? (s1_raw - Q) : s1_raw;
                        nv1 <= s1_cen;
                        nv2 <= s2_rdata;
                    end
                    st <= S_NORM_SQ;
                end
                S_NORM_SQ: begin
                    nq1 <= $unsigned($signed({{17{nv1[14]}}, nv1}) * $signed({{17{nv1[14]}}, nv1}));
                    nq2 <= $unsigned($signed({{19{nv2[12]}}, nv2}) * $signed({{19{nv2[12]}}, nv2}));
                    st <= S_NORM_ADD;
                end
                S_NORM_ADD: begin
                    sqn_acc <= sqn_acc + nq1 + nq2;
                    if (idx == N - 1) begin
                        st <= S_DONE;
                    end else begin
                        idx          <= idx + 1;
                        ntt_ext_sel  <= 1'b0;
                        ntt_ext_addr <= idx + 1;
                        st           <= S_NORM_READ;
                    end
                end

                // Step 15: Final Decision (NIST Algorithm 17)
                S_DONE: begin
                    valid_out <= (sqn_acc <= SIG_BOUND) && header_ok &&
                                 !dc_invalid && !pk_invalid;
                    done      <= 1;
                    busy      <= 0;
                    st        <= S_IDLE;
                end

                default: st <= S_IDLE;
            endcase
        end
    end

endmodule

// falcon_verify_ntt: falcon_verify_ntt_core + its own shared units (stand-alone use and per-block
// testbenches; the unified top falcon512_top shares one set of units)
module falcon_verify_ntt #(
    parameter LOGN      = 9,
    parameter N         = (1 << LOGN),
    parameter Q         = 12289,
    parameter [31:0] SIG_BOUND = (N == 512) ? 32'd34034726 : 32'd70265242
)(
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output wire         done,
    output wire         busy,
    output wire         valid_out,

    // Public key in coefficient or NTT domain (loaded into memory)
    input  wire [LOGN-1:0] pk_addr,
    input  wire [13:0]     pk_wdata,
    input  wire            pk_we,

    // Signature byte stream: header(1) + salt(40) + compressed_s2
    input  wire [7:0]  sig_byte,
    input  wire        sig_valid,
    input  wire        sig_last,
    output wire        sig_ready,

    // Message byte stream
    input  wire [7:0]  msg_byte,
    input  wire        msg_valid,
    input  wire        msg_last,
    output wire        msg_ready
);
    wire sh_init, sh_in_valid, sh_in_last, sh_in_ready, sh_out_valid, sh_out_ready;
    wire [7:0] sh_in_data; wire [63:0] sh_out_data;
    shake256_core u_shake (.clk(clk), .rst_n(rst_n), .init(sh_init),
        .in_data(sh_in_data), .in_valid(sh_in_valid), .in_last(sh_in_last), .in_ready(sh_in_ready),
        .out_data(sh_out_data), .out_valid(sh_out_valid), .out_ready(sh_out_ready));
    wire [1:0] ntt_cmd; wire ntt_start, ntt_done, ntt_busy, ntt_ext_sel, ntt_ext_we;
    wire [LOGN-1:0] ntt_ext_addr; wire [13:0] ntt_ext_wdata, ntt_ext_rdata;
    ntt_engine #(.LOGN(LOGN)) u_ntt (
        .clk(clk), .rst_n(rst_n),
        .cmd(ntt_cmd), .start(ntt_start), .done(ntt_done), .busy(ntt_busy),
        .ext_sel(ntt_ext_sel), .ext_addr(ntt_ext_addr),
        .ext_wdata(ntt_ext_wdata), .ext_we(ntt_ext_we), .ext_rdata(ntt_ext_rdata)
    );
    falcon_verify_ntt_core #(.LOGN(LOGN), .N(N), .Q(Q), .SIG_BOUND(SIG_BOUND)) u_core (.clk(clk), .rst_n(rst_n), .start(start), .done(done), .busy(busy), .valid_out(valid_out), .pk_addr(pk_addr), .pk_wdata(pk_wdata), .pk_we(pk_we), .sig_byte(sig_byte), .sig_valid(sig_valid), .sig_last(sig_last), .sig_ready(sig_ready), .msg_byte(msg_byte), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready),
        .sh_init(sh_init), .sh_in_data(sh_in_data), .sh_in_valid(sh_in_valid), .sh_in_last(sh_in_last),
        .sh_in_ready(sh_in_ready), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid), .sh_out_ready(sh_out_ready),
        .ntt_cmd(ntt_cmd), .ntt_start(ntt_start), .ntt_done(ntt_done), .ntt_busy(ntt_busy), .ntt_ext_sel(ntt_ext_sel),
        .ntt_ext_addr(ntt_ext_addr), .ntt_ext_wdata(ntt_ext_wdata), .ntt_ext_we(ntt_ext_we), .ntt_ext_rdata(ntt_ext_rdata));
endmodule

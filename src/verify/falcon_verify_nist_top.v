`timescale 1ns/1ps
// =============================================================================
// falcon_verify_nist_top.v -- Falcon-512 Verify on spec-encoded inputs
//
// Inputs use the byte encodings of the Falcon specification (v1.2, NIST
// Round-3 submission, which defines the official falcon512-KAT.rsp):
//   * public key : 0x09 || 14-bit packed h          (897 bytes, pk_decode)
//   * signature  : 0x39 || nonce(40) || comp(s2)    (falcon_verify_ntt)
//   * message    : arbitrary bytes (1..MAX_MSG_BYTES)
// Usage: pulse pk_start and stream the public key; then pulse start and
// stream signature and message. valid_out is 1 only if the public key decoded
// correctly AND the signature verifies.
// =============================================================================
module falcon_verify_nist_top_core #(
    parameter LOGN = 9,
    parameter N    = (1 << LOGN),
    parameter Q    = 12289
)(
    input  wire        clk,
    input  wire        rst_n,

    input  wire        pk_start,
    input  wire [7:0]  pk_byte,
    input  wire        pk_valid,
    input  wire        pk_last,
    output wire        pk_ready,
    output wire        pk_done,
    output reg         pk_ok,

    input  wire        start,
    output wire        done,
    output wire        busy,
    output wire        valid_out,

    input  wire [7:0]  sig_byte,
    input  wire        sig_valid,
    input  wire        sig_last,
    output wire        sig_ready,

    input  wire [7:0]  msg_byte,
    input  wire        msg_valid,
    input  wire        msg_last,
    output wire        msg_ready,
    // shared shake256_core / ntt_engine (passed through from falcon_verify_ntt_core)
    output wire        sh_init,
    output wire [7:0]  sh_in_data,
    output wire        sh_in_valid,
    output wire        sh_in_last,
    input  wire        sh_in_ready,
    input  wire [63:0] sh_out_data,
    input  wire        sh_out_valid,
    output wire        sh_out_ready,
    output wire [1:0]      ntt_cmd,
    output wire            ntt_start,
    input  wire            ntt_done,
    input  wire            ntt_busy,
    output wire            ntt_ext_sel,
    output wire [LOGN-1:0] ntt_ext_addr,
    output wire [13:0]     ntt_ext_wdata,
    output wire            ntt_ext_we,
    input  wire [13:0]     ntt_ext_rdata
);
    wire [LOGN-1:0] pk_addr;
    wire [13:0]     pk_wdata;
    wire            pk_we, pk_busy, pkd_ok, v_valid;

    pk_decode #(.LOGN(LOGN), .N(N), .Q(Q)) u_pk (
        .clk(clk), .rst_n(rst_n), .start(pk_start), .busy(pk_busy),
        .done(pk_done), .ok(pkd_ok),
        .pk_byte(pk_byte), .pk_valid(pk_valid), .pk_last(pk_last), .pk_ready(pk_ready),
        .wr_addr(pk_addr), .wr_data(pk_wdata), .wr_en(pk_we)
    );

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)        pk_ok <= 1'b0;
        else if (pk_start) pk_ok <= 1'b0;
        else if (pk_done)  pk_ok <= pkd_ok;
    end

    falcon_verify_ntt_core #(.LOGN(LOGN), .N(N), .Q(Q)) u_vrfy (
        .clk(clk), .rst_n(rst_n),
        .sh_init(sh_init), .sh_in_data(sh_in_data), .sh_in_valid(sh_in_valid), .sh_in_last(sh_in_last),
        .sh_in_ready(sh_in_ready), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid), .sh_out_ready(sh_out_ready),
        .ntt_cmd(ntt_cmd), .ntt_start(ntt_start), .ntt_done(ntt_done), .ntt_busy(ntt_busy), .ntt_ext_sel(ntt_ext_sel),
        .ntt_ext_addr(ntt_ext_addr), .ntt_ext_wdata(ntt_ext_wdata), .ntt_ext_we(ntt_ext_we), .ntt_ext_rdata(ntt_ext_rdata),
        .start(start), .done(done), .busy(busy), .valid_out(v_valid),
        .pk_addr(pk_addr), .pk_wdata(pk_wdata), .pk_we(pk_we),
        .sig_byte(sig_byte), .sig_valid(sig_valid), .sig_last(sig_last), .sig_ready(sig_ready),
        .msg_byte(msg_byte), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready)
    );

    assign valid_out = v_valid && pk_ok;
endmodule

// falcon_verify_nist_top: falcon_verify_nist_top_core + its own shared units (stand-alone use and per-block
// testbenches; the unified top falcon512_top shares one set of units)
module falcon_verify_nist_top #(
    parameter LOGN = 9,
    parameter N    = (1 << LOGN),
    parameter Q    = 12289
)(
    input  wire        clk,
    input  wire        rst_n,

    input  wire        pk_start,
    input  wire [7:0]  pk_byte,
    input  wire        pk_valid,
    input  wire        pk_last,
    output wire        pk_ready,
    output wire        pk_done,
    output wire         pk_ok,

    input  wire        start,
    output wire        done,
    output wire        busy,
    output wire        valid_out,

    input  wire [7:0]  sig_byte,
    input  wire        sig_valid,
    input  wire        sig_last,
    output wire        sig_ready,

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
    ntt_engine #(.LOGN(LOGN)) u_ntt (.clk(clk), .rst_n(rst_n),
        .cmd(ntt_cmd), .start(ntt_start), .done(ntt_done), .busy(ntt_busy),
        .ext_sel(ntt_ext_sel), .ext_addr(ntt_ext_addr),
        .ext_wdata(ntt_ext_wdata), .ext_we(ntt_ext_we), .ext_rdata(ntt_ext_rdata));
    falcon_verify_nist_top_core #(.LOGN(LOGN), .N(N), .Q(Q)) u_core (.clk(clk), .rst_n(rst_n), .pk_start(pk_start), .pk_byte(pk_byte), .pk_valid(pk_valid), .pk_last(pk_last), .pk_ready(pk_ready), .pk_done(pk_done), .pk_ok(pk_ok), .start(start), .done(done), .busy(busy), .valid_out(valid_out), .sig_byte(sig_byte), .sig_valid(sig_valid), .sig_last(sig_last), .sig_ready(sig_ready), .msg_byte(msg_byte), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready),
        .sh_init(sh_init), .sh_in_data(sh_in_data), .sh_in_valid(sh_in_valid), .sh_in_last(sh_in_last),
        .sh_in_ready(sh_in_ready), .sh_out_data(sh_out_data), .sh_out_valid(sh_out_valid), .sh_out_ready(sh_out_ready),
        .ntt_cmd(ntt_cmd), .ntt_start(ntt_start), .ntt_done(ntt_done), .ntt_busy(ntt_busy), .ntt_ext_sel(ntt_ext_sel),
        .ntt_ext_addr(ntt_ext_addr), .ntt_ext_wdata(ntt_ext_wdata), .ntt_ext_we(ntt_ext_we), .ntt_ext_rdata(ntt_ext_rdata));
endmodule

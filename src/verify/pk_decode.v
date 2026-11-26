`timescale 1ns/1ps
// =============================================================================
// pk_decode.v -- Falcon public-key decoder (Falcon spec v1.2, section 3.11.4)
//
// Byte stream:  header || modq_encode(h)
//   header = 0x00 | logn            (0x09 for Falcon-512)
//   h      = N coefficients, 14 bits each, packed MSB-first, total
//            1 + 14*N/8 bytes (897 for Falcon-512).
// Every coefficient must be < q (reference modq_decode rejects otherwise) and
// the stream must be exactly PK_BYTES long. `ok` is valid when `done` pulses.
// Decoded coefficients are written through (wr_addr, wr_data, wr_en) so the
// verifier can load h directly while bytes stream in.
// =============================================================================
module pk_decode #(
    parameter LOGN = 9,
    parameter N    = (1 << LOGN),
    parameter Q    = 12289,
    parameter PK_BYTES = 1 + (14 * (1 << LOGN)) / 8
)(
    input  wire            clk,
    input  wire            rst_n,
    input  wire            start,
    output reg             busy,
    output reg             done,
    output reg             ok,

    input  wire [7:0]      pk_byte,
    input  wire            pk_valid,
    input  wire            pk_last,
    output wire            pk_ready,

    output reg  [LOGN-1:0] wr_addr,
    output reg  [13:0]     wr_data,
    output reg             wr_en
);
    reg [11:0]     byte_cnt;
    reg [21:0]     acc;
    reg [4:0]      acc_len;
    reg [LOGN:0]   coef_cnt;
    reg            hdr_ok, range_ok;

    assign pk_ready = busy;

    // Accumulator after taking the incoming byte.
    wire [21:0] acc_in  = {acc[13:0], pk_byte};
    wire [4:0]  len_in  = acc_len + 5'd8;
    wire        emit    = (byte_cnt != 0) && (len_in >= 5'd14);
    wire [4:0]  len_out = emit ? (len_in - 5'd14) : len_in;
    wire [13:0] coef    = acc_in >> (len_in - 5'd14);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            busy <= 1'b0; done <= 1'b0; ok <= 1'b0;
            byte_cnt <= 0; acc <= 0; acc_len <= 0; coef_cnt <= 0;
            hdr_ok <= 1'b0; range_ok <= 1'b0;
            wr_addr <= 0; wr_data <= 0; wr_en <= 1'b0;
        end else begin
            done  <= 1'b0;
            wr_en <= 1'b0;
            if (start && !busy) begin
                busy <= 1'b1; ok <= 1'b0;
                byte_cnt <= 0; acc <= 0; acc_len <= 0; coef_cnt <= 0;
                hdr_ok <= 1'b0; range_ok <= 1'b1;
            end else if (busy && pk_valid) begin
                byte_cnt <= byte_cnt + 12'd1;
                if (byte_cnt == 0) begin
                    hdr_ok <= (pk_byte == LOGN);
                end else begin
                    acc     <= acc_in;
                    acc_len <= len_out;
                    if (emit && coef_cnt < N) begin
                        wr_addr  <= coef_cnt[LOGN-1:0];
                        wr_data  <= coef;
                        wr_en    <= 1'b1;
                        coef_cnt <= coef_cnt + 1'b1;
                        if (coef >= Q) range_ok <= 1'b0;
                    end
                end
                if (pk_last) begin
                    busy <= 1'b0;
                    done <= 1'b1;
                    // Exactly PK_BYTES bytes, all N coefficients, valid
                    // header, and every coefficient in [0, q).
                    ok <= ((byte_cnt + 12'd1) == PK_BYTES) && hdr_ok &&
                          range_ok && !(emit && coef >= Q) &&
                          ((coef_cnt + (emit ? 1 : 0)) == N) &&
                          (byte_cnt != 0);
                end
            end
        end
    end
endmodule

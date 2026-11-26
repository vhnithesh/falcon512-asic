`timescale 1ns/1ps
// =============================================================================
// sig_decompress.v -- Falcon Golomb-Rice Signature Decompressor
//
// Algorithm (NIST FALCON / FIPS 206):
//   For each coefficient s2[i] (i = 0..N-1):
//     1. sign = 1 bit (0 = positive, 1 = negative)
//     2. low7 = 7 bits (LSBs of |s2[i]|)
//     3. high = unary zeros (count 0s until terminator '1')
//     4. |s2[i]| = (high << 7) | low7
//     5. s2[i] = sign ? -|s2[i]| : +|s2[i]|
// =============================================================================

module sig_decompress #(
    parameter N = 512,
    parameter AW = (N <= 2) ? 1 : $clog2(N),
    // padded format (spec 3.11.3): compressed part padded with zero bytes to
    // sbytelen - 41 bytes (666 - 41 = 625 for n = 512, 1280 - 41 for n = 1024)
    parameter PADLEN = (N == 1024) ? 1239 : 625
)(
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output reg         busy,
    output reg         done,
    output reg         invalid,

    // Input byte stream (compressed s2 portion)
    input  wire [7:0]  byte_in,
    input  wire        byte_valid,
    input  wire        byte_last,
    output reg         byte_ready,

    // Output decompressed s2 coefficients
    output reg  [AW-1:0]      s2_addr,
    output reg signed [12:0]  s2_wdata,
    output reg                s2_wen
);

    localparam [2:0]
        S_IDLE  = 3'd0,
        S_SIGN  = 3'd1,
        S_LOW7  = 3'd2,
        S_UNARY = 3'd3,
        S_EMIT  = 3'd4,
        S_DONE  = 3'd5,
        S_PAD   = 3'd6;

    reg [2:0] st;

    // Bit Buffer Registers
    reg [31:0] bitbuf;
    reg [5:0]  bitbuf_len;

    reg [AW-1:0] coeff_idx;
    reg        sign_bit;
    reg [6:0]  low7;
    reg [5:0]  k_cnt;
    reg        last_seen;
    reg [10:0] nbytes;                 // compressed bytes accepted

    function automatic [31:0] low_mask;
        input [5:0] n;
        begin
            if (n == 0) low_mask = 32'd0;
            else if (n >= 32) low_mask = 32'hFFFFFFFF;
            else low_mask = (32'd1 << n) - 1'b1;
        end
    endfunction

    // Byte handshake (only accept bytes when active in decoding states)
    wire can_accept_byte = (busy && (st != S_IDLE) && (st != S_DONE) && (bitbuf_len <= 6'd24));

    // Combinational shift register update
    reg [31:0] bitbuf_after_in;
    reg [5:0]  len_after_in;

    always @(*) begin
        if (busy && byte_valid && byte_ready) begin    // every handshaked byte is kept
            bitbuf_after_in = (bitbuf << 8) | {24'd0, byte_in};
            len_after_in    = bitbuf_len + 6'd8;
        end else begin
            bitbuf_after_in = bitbuf;
            len_after_in    = bitbuf_len;
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st         <= S_IDLE;
            busy       <= 0;
            done       <= 0;
            invalid    <= 0;
            byte_ready <= 0;
            s2_addr    <= 0;
            s2_wdata   <= 0;
            s2_wen     <= 0;
            bitbuf     <= 0;
            bitbuf_len <= 0;
            coeff_idx  <= 0;
            sign_bit   <= 0;
            low7       <= 0;
            k_cnt      <= 0;
            last_seen  <= 0;
            nbytes     <= 0;
        end else begin
            done       <= 0;
            s2_wen     <= 0;
            byte_ready <= 0;

            // Generate 1-cycle ready pulse when space is available
            if (byte_valid && can_accept_byte && !byte_ready) begin
                byte_ready <= 1'b1;
            end
            if (byte_valid && byte_ready && byte_last)
                last_seen <= 1'b1;
            if (byte_valid && byte_ready)
                nbytes <= nbytes + 11'd1;

            case (st)
                S_IDLE: begin
                    if (start) begin
                        busy       <= 1;
                        invalid    <= 0;
                        coeff_idx  <= 0;
                        bitbuf     <= 0;
                        bitbuf_len <= 0;
                        last_seen  <= 0;
                        nbytes     <= 0;
                        st         <= S_SIGN;
                    end
                end

                // Step 1: Extract 1 Sign bit
                S_SIGN: begin
                    if (len_after_in >= 6'd1) begin
                        sign_bit   <= bitbuf_after_in[len_after_in - 1];
                        bitbuf     <= bitbuf_after_in;
                        bitbuf_len <= len_after_in - 6'd1;
                        st         <= S_LOW7;
                    end else begin
                        bitbuf     <= bitbuf_after_in;
                        bitbuf_len <= len_after_in;
                        if (last_seen) begin
                            invalid <= 1'b1;
                            busy <= 1'b0;
                            st <= S_DONE;
                        end
                    end
                end

                // Step 2: Extract 7 Low bits
                S_LOW7: begin
                    if (len_after_in >= 6'd7) begin
                        low7       <= (bitbuf_after_in >> (len_after_in - 6'd7)) & 7'h7F;
                        bitbuf     <= bitbuf_after_in;
                        bitbuf_len <= len_after_in - 6'd7;
                        k_cnt      <= 6'd0;
                        st         <= S_UNARY;
                    end else begin
                        bitbuf     <= bitbuf_after_in;
                        bitbuf_len <= len_after_in;
                        if (last_seen) begin
                            invalid <= 1'b1;
                            busy <= 1'b0;
                            st <= S_DONE;
                        end
                    end
                end

                // Step 3: Extract Unary zeros until '1'
                S_UNARY: begin
                    if (len_after_in >= 6'd1) begin
                        bitbuf     <= bitbuf_after_in;
                        bitbuf_len <= len_after_in - 6'd1;
                        if (bitbuf_after_in[len_after_in - 1] == 1'b0) begin
                            // Reference comp_decode rejects as soon as the
                            // magnitude would exceed 2047 (16th unary zero).
                            // Saturate so a long zero run cannot wrap the
                            // 6-bit counter back into the legal range.
                            if (k_cnt >= 6'd15) invalid <= 1'b1;
                            if (k_cnt != 6'd63) k_cnt <= k_cnt + 6'd1;
                        end else begin
                            st    <= S_EMIT;
                        end
                    end else begin
                        bitbuf     <= bitbuf_after_in;
                        bitbuf_len <= len_after_in;
                        if (last_seen) begin
                            invalid <= 1'b1;
                            busy <= 1'b0;
                            st <= S_DONE;
                        end
                    end
                end

                // Step 4: Emit reconstructed s2[coeff_idx]
                S_EMIT: begin
                    begin : emit_blk
                        reg [12:0] absval;
                        reg signed [12:0] val;
                        absval = {k_cnt, low7};
                        val = sign_bit ? (-$signed({1'b0, absval})) : $signed({1'b0, absval});
                        // Compressed Falcon signatures encode coefficients
                        // only in [-2047, 2047]; negative zero is non-canonical.
                        if ((k_cnt > 6'd15) || (absval > 13'd2047) ||
                            (sign_bit && (absval == 13'd0)))
                            invalid <= 1'b1;
                        s2_addr  <= coeff_idx;
                        s2_wdata <= val;
                        s2_wen   <= 1;
                    end

                    bitbuf     <= bitbuf_after_in;
                    bitbuf_len <= len_after_in;

                    if (coeff_idx == N - 1) begin
                        st   <= S_DONE;            // busy stays 1 (padding may follow)
                    end else begin
                        coeff_idx <= coeff_idx + 1'b1;
                        st        <= S_SIGN;
                    end
                end

                S_DONE: begin
                    // Unread bits must be zero. Unpadded: the stream ends in
                    // this byte (< 8 bits left). Padded: all remaining bytes
                    // are zero and the total is exactly PADLEN bytes.
                    // (a byte handshaked in this cycle is included via *_after_in)
                    if ((bitbuf_after_in & low_mask(len_after_in)) != 0) begin
                        invalid <= 1'b1; done <= 1; busy <= 0; st <= S_IDLE;
                    end else if (last_seen || (byte_valid && byte_ready && byte_last)) begin
                        if (!((len_after_in <= 6'd7) ||
                              ((nbytes + {10'd0, byte_valid && byte_ready}) == PADLEN))) invalid <= 1'b1;
                        done <= 1; busy <= 0; st <= S_IDLE;
                    end else begin
                        bitbuf_len <= 0; st <= S_PAD;
                    end
                end

                S_PAD: begin
                    if (byte_valid && byte_ready) begin
                        if (byte_in != 8'd0) invalid <= 1'b1;
                        if (byte_last) begin
                            if (nbytes + 11'd1 != PADLEN) invalid <= 1'b1;
                            done <= 1; busy <= 0; st <= S_IDLE;
                        end
                    end
                end

                default: st <= S_IDLE;
            endcase
        end
    end

endmodule

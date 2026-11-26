`timescale 1ns/1ps
// =============================================================================
// prng_chacha.v -- Falcon sampler PRNG (NIST Round-3 reference rng.c)
//
//   prng_init  : take 56 bytes from the SHAKE256 stream (7 x 64-bit squeeze
//                words, byte k = word[8k+:8]); state words are little-endian,
//                d[12..13] = 64-bit block counter cc; then refill.
//   prng_refill: 8 ChaCha20 blocks (counter cc..cc+7 XORed into state[14..15]),
//                output word v of block u stored little-endian at byte
//                (u<<2)+(v<<5) of the 512-byte buffer; cc += 8; ptr = 0.
//   get_u64    : if ptr >= 512-9 refill first; read 8 bytes LE at ptr; ptr+=8
//   get_u8     : read byte at ptr; ptr++; refill when ptr reaches 512.
//
// Constant time: the keystream is double-buffered. While requests are served
// from one 512-byte bank, the next refill (the following 8 blocks) is computed
// into the other bank in the background, so a refill point costs no extra
// cycles: get_u8 always takes 2 cycles and get_u64 10 cycles, independent of
// the buffer position. Only prng_init (fixed position at the start of every
// signing attempt) waits for the first bank. If a request ever arrives at a
// refill point before the background bank is ready it waits (correct but not
// constant time); `stall_cnt` counts such events for the testbenches. The
// Falcon sampler consumes at most ~18 bytes per ~330 cycles, so this cannot
// happen in signing (8 blocks take 456 cycles, a bank lasts > 9,000 cycles).
// The byte stream is identical to the reference.
// =============================================================================
module prng_chacha (
    input  wire        clk,
    input  wire        rst_n,
    // command interface
    input  wire        init,          // pulse: (re)seed from SHAKE words
    input  wire        req_u8,        // pulse
    input  wire        req_u64,       // pulse
    output reg         done,          // pulse: init finished or data valid
    output reg  [63:0] data,
    output wire        busy,
    // SHAKE256 squeeze word source (shake256_core out_* port)
    input  wire [63:0] sh_data,
    input  wire        sh_valid,
    output reg         sh_ready
);
    localparam [31:0] CW0 = 32'h61707865, CW1 = 32'h3320646e,
                      CW2 = 32'h79622d32, CW3 = 32'h6b206574;

    reg [31:0] d [0:11];             // key/IV words 0..11
    // keystream: 2 banks x 128 x 32-bit words (byte k of a bank = word k/4, lane k%4)
    (* ram_style = "distributed" *) reg [31:0] bufw [0:255];
    reg        bw_we; reg [7:0] bw_a; reg [31:0] bw_d;
    always @(posedge clk) if (bw_we) bufw[bw_a] <= bw_d;
    reg        cur;                  // bank being read
    reg        nxt_ok;               // bank ~cur holds the next refill
    reg        bg_pend;              // a background refill is in flight
    function [7:0] bbyte; input b; input [9:0] k; reg [31:0] wd;
        begin wd = bufw[{b, k[8:2]}]; bbyte = wd >> (8 * k[1:0]); end endfunction
    reg [9:0]  ptr;

    // ---------------- request side ----------------
    localparam R_IDLE=3'd0, R_FETCH=3'd1, R_FETCH_GAP=3'd2, R_WAIT0=3'd3,
               R_U64=3'd4, R_U8W=3'd5, R_U64W=3'd6;
    reg [2:0]  rs;
    reg [2:0]  fw;                   // fetched SHAKE word count
    reg [3:0]  bi;                   // byte index for u64 read
    reg [63:0] acc;
    reg [31:0] stall_cnt;            // refill points that had to wait (should stay 0)
    assign busy = (rs != R_IDLE);

    // ---------------- generator side ----------------
    localparam G_IDLE=2'd0, G_BLK=2'd1, G_RND=2'd2, G_STORE=2'd3;
    reg [1:0]  gs;
    reg        gbank;                // bank being generated
    reg [63:0] cc;                   // ChaCha block counter of the next block
    reg [31:0] x [0:15];
    reg [3:0]  blk;                  // block u (0..7)
    reg [4:0]  rnd;                  // double-round counter
    reg [4:0]  wv;                   // output word index during store
    reg [1:0]  rph;                  // 0/1 column halves, 2/3 diagonal halves
    reg        g_start;              // request side -> generator: fill bank g_bank_req
    reg        g_bank_req;
    reg        g_kill;               // abort a background refill (re-init)
    reg        g_done;               // generator -> request side: bank filled

    function [31:0] rotl;
        input [31:0] v; input integer n;
        rotl = (v << n) | (v >> (32 - n));
    endfunction
    reg [31:0] y [0:15];
    task automatic qh1; input integer a, b, c, e;
        begin y[a] = y[a] + y[b]; y[e] = rotl(y[e] ^ y[a], 16);
              y[c] = y[c] + y[e]; y[b] = rotl(y[b] ^ y[c], 12); end endtask
    task automatic qh2; input integer a, b, c, e;
        begin y[a] = y[a] + y[b]; y[e] = rotl(y[e] ^ y[a], 8);
              y[c] = y[c] + y[e]; y[b] = rotl(y[b] ^ y[c], 7); end endtask

    integer i;
    // generator: 8 ChaCha20 blocks into bank gbank, 57 cycles per block
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            gs <= G_IDLE; gbank <= 1'b0; blk <= 0; rnd <= 0; rph <= 0; wv <= 0;
            bw_we <= 1'b0; bw_a <= 0; bw_d <= 0; g_done <= 1'b0;
            for (i = 0; i < 16; i = i + 1) x[i] <= 32'd0;
        end else begin
            bw_we <= 1'b0; g_done <= 1'b0;
            if (g_kill) gs <= G_IDLE;
            else case (gs)
            G_IDLE: if (g_start) begin gbank <= g_bank_req; blk <= 0; gs <= G_BLK; end
            G_BLK: begin
                x[0] <= CW0; x[1] <= CW1; x[2] <= CW2; x[3] <= CW3;
                for (i = 0; i < 10; i = i + 1) x[4 + i] <= d[i];
                x[14] <= d[10] ^ cc[31:0];
                x[15] <= d[11] ^ cc[63:32];
                rnd <= 0; rph <= 0;
                gs <= G_RND;
            end
            G_RND: begin
                for (i = 0; i < 16; i = i + 1) y[i] = x[i];
                case (rph)
                2'd0: begin qh1(0, 4, 8, 12); qh1(1, 5, 9, 13); qh1(2, 6, 10, 14); qh1(3, 7, 11, 15); end
                2'd1: begin qh2(0, 4, 8, 12); qh2(1, 5, 9, 13); qh2(2, 6, 10, 14); qh2(3, 7, 11, 15); end
                2'd2: begin qh1(0, 5, 10, 15); qh1(1, 6, 11, 12); qh1(2, 7, 8, 13); qh1(3, 4, 9, 14); end
                default: begin qh2(0, 5, 10, 15); qh2(1, 6, 11, 12); qh2(2, 7, 8, 13); qh2(3, 4, 9, 14); end
                endcase
                for (i = 0; i < 16; i = i + 1) x[i] <= y[i];
                rph <= rph + 2'd1;
                if (rph == 2'd3) begin
                    if (rnd == 5'd9) begin gs <= G_STORE; wv <= 0; end
                    rnd <= rnd + 5'd1;
                end
            end
            default: begin : store             // G_STORE
                reg [31:0] w;
                case (wv)
                    5'd0: w = x[0] + CW0;  5'd1: w = x[1] + CW1;
                    5'd2: w = x[2] + CW2;  5'd3: w = x[3] + CW3;
                    5'd14: w = x[14] + (d[10] ^ cc[31:0]);
                    5'd15: w = x[15] + (d[11] ^ cc[63:32]);
                    default: w = x[wv] + d[wv - 4];
                endcase
                bw_we <= 1'b1; bw_a <= {gbank, wv[3:0], blk[2:0]}; bw_d <= w;   // bytes 4*blk + 32*wv + 0..3
                if (wv == 5'd15) begin
                    if (blk == 4'd7) begin g_done <= 1'b1; gs <= G_IDLE; end
                    else begin blk <= blk + 4'd1; gs <= G_BLK; end
                end
                wv <= wv + 5'd1;
            end
            endcase
        end
    end

    // request side; also owns d[], cc (cc advances once per generated block)
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            rs <= R_IDLE; done <= 1'b0; data <= 64'd0; ptr <= 10'd0;
            sh_ready <= 1'b0; fw <= 0; bi <= 0; acc <= 0; cur <= 1'b0; nxt_ok <= 1'b0; bg_pend <= 1'b0;
            g_start <= 1'b0; g_bank_req <= 1'b0; g_kill <= 1'b0; cc <= 64'd0; stall_cnt <= 0;
            for (i = 0; i < 12; i = i + 1) d[i] <= 32'd0;
        end else begin
            done <= 1'b0; sh_ready <= 1'b0; g_start <= 1'b0; g_kill <= 1'b0;
            if (gs == G_STORE && wv == 5'd15) cc <= cc + 64'd1;
            if (g_done && bg_pend) begin nxt_ok <= 1'b1; bg_pend <= 1'b0; end   // background bank ready
            case (rs)
            R_IDLE: begin
                if (init) begin fw <= 0; g_kill <= 1'b1; nxt_ok <= 1'b0; bg_pend <= 1'b0; rs <= R_FETCH; end
                else if (req_u64) begin
                    if (ptr >= 10'd503) begin                  // refill point
                        if (nxt_ok || (g_done && bg_pend)) begin
                            cur <= ~cur; ptr <= 10'd0; nxt_ok <= 1'b0; bi <= 0; acc <= 0;
                            g_start <= 1'b1; g_bank_req <= cur; bg_pend <= 1'b1;  // refill the bank just left
                            rs <= R_U64;
                        end else begin stall_cnt <= stall_cnt + 1; rs <= R_U64W; end
                    end else begin bi <= 0; acc <= 0; rs <= R_U64; end
                end else if (req_u8) begin
                    data <= {56'd0, bbyte(cur, ptr)};
                    if (ptr == 10'd511) begin                  // refill point after this byte
                        if (nxt_ok || (g_done && bg_pend)) begin
                            cur <= ~cur; ptr <= 10'd0; nxt_ok <= 1'b0; done <= 1'b1;
                            g_start <= 1'b1; g_bank_req <= cur; bg_pend <= 1'b1;
                        end else begin stall_cnt <= stall_cnt + 1; rs <= R_U8W; end
                    end else begin
                        ptr <= ptr + 10'd1; done <= 1'b1;
                    end
                end
            end
            // ---- prng_init: 7 SHAKE words -> d[0..11], cc
            R_FETCH: if (sh_valid) begin
                if (fw == 3'd6) cc <= sh_data;
                else begin d[2*fw] <= sh_data[31:0]; d[2*fw + 1] <= sh_data[63:32]; end
                sh_ready <= 1'b1;
                rs <= R_FETCH_GAP;
            end
            R_FETCH_GAP: begin                   // let the core advance
                if (fw == 3'd6) begin
                    cur <= 1'b0; ptr <= 10'd0; g_start <= 1'b1; g_bank_req <= 1'b0; rs <= R_WAIT0;
                end else begin
                    fw <= fw + 3'd1; rs <= R_FETCH;
                end
            end
            R_WAIT0: if (g_done) begin           // bank 0 ready: start bank 1 in background
                g_start <= 1'b1; g_bank_req <= 1'b1; bg_pend <= 1'b1; done <= 1'b1; rs <= R_IDLE;
            end
            // ---- stalled refill points (not expected in signing)
            R_U8W: if (g_done && bg_pend) begin
                cur <= ~cur; ptr <= 10'd0; nxt_ok <= 1'b0; done <= 1'b1;
                g_start <= 1'b1; g_bank_req <= cur; bg_pend <= 1'b1; rs <= R_IDLE;
            end
            R_U64W: if (g_done && bg_pend) begin
                cur <= ~cur; ptr <= 10'd0; nxt_ok <= 1'b0; bi <= 0; acc <= 0;
                g_start <= 1'b1; g_bank_req <= cur; bg_pend <= 1'b1; rs <= R_U64;
            end
            R_U64: begin
                acc <= acc | ({56'd0, bbyte(cur, ptr + bi)} << (8 * bi));
                if (bi == 4'd7) begin
                    data <= acc | ({56'd0, bbyte(cur, ptr + bi)} << 56);
                    ptr  <= ptr + 10'd8;
                    done <= 1'b1;
                    rs   <= R_IDLE;
                end
                bi <= bi + 4'd1;
            end
            default: rs <= R_IDLE;
            endcase
        end
    end
endmodule

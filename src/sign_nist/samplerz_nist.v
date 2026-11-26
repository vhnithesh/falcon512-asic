`timescale 1ns/1ps
// =============================================================================
// samplerz_nist.v -- Falcon SamplerZ, bit-exact with the NIST Round-3
// reference sign.c (Zf(sampler), gaussian0_sampler, BerExp, fpr_expm_p63).
//
// Uses an external fpr_alu and prng_chacha through request ports so the sign
// core can share them. The PRNG consumption order is identical to the
// reference: per attempt  u64,u8 (base sampler), u8 (sign bit), then 1..8
// u8 for BerExp.
// =============================================================================
module samplerz_nist (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    input  wire [63:0] mu,
    input  wire [63:0] isigma,
    output reg         done,
    output reg  [31:0] z_out,          // signed result s + z

    // fpr_alu port
    output reg         alu_start,
    output reg  [3:0]  alu_op,
    output reg  [63:0] alu_a,
    output reg  [63:0] alu_b,
    input  wire        alu_done,
    input  wire [63:0] alu_y,
    // prng port
    output reg         rng_u8,
    output reg         rng_u64,
    input  wire        rng_done,
    input  wire [63:0] rng_data
);
    localparam OP_ADD=4'd0, OP_SUB=4'd1, OP_MUL=4'd2, OP_OF=4'd5, OP_FLOOR=4'd7,
               OP_TRUNC=4'd8, OP_HALF=4'd9, OP_EXPM_POLY=4'd12, OP_MULHI=4'd13;
    localparam [63:0] SIGMA_MIN   = 64'd4608433670533905013;   // fpr_sigma_min[9]
    localparam [63:0] INV_2SQRS0  = 64'd4594603506513722306;
    localparam [63:0] INV_LOG2    = 64'd4609176140021203710;
    localparam [63:0] LOG2        = 64'd4604418534313441775;
    localparam [63:0] PTWO63      = 64'd4890909195324358656;

    // RCDT table of gaussian0_sampler, 72-bit thresholds (w2:w1:w0)
    function [71:0] rcdt;
        input [4:0] k;
        case (k)
            5'd0:  rcdt = {24'd10745844, 24'd3068844,  24'd3741698};
            5'd1:  rcdt = {24'd5559083,  24'd1580863,  24'd8248194};
            5'd2:  rcdt = {24'd2260429,  24'd13669192, 24'd2736639};
            5'd3:  rcdt = {24'd708981,   24'd4421575,  24'd10046180};
            5'd4:  rcdt = {24'd169348,   24'd7122675,  24'd4136815};
            5'd5:  rcdt = {24'd30538,    24'd13063405, 24'd7650655};
            5'd6:  rcdt = {24'd4132,     24'd14505003, 24'd7826148};
            5'd7:  rcdt = {24'd417,      24'd16768101, 24'd11363290};
            5'd8:  rcdt = {24'd31,       24'd8444042,  24'd8086568};
            5'd9:  rcdt = {24'd1,        24'd12844466, 24'd265321};
            5'd10: rcdt = {24'd0,        24'd1232676,  24'd13644283};
            5'd11: rcdt = {24'd0,        24'd38047,    24'd9111839};
            5'd12: rcdt = {24'd0,        24'd870,      24'd6138264};
            5'd13: rcdt = {24'd0,        24'd14,       24'd12545723};
            5'd14: rcdt = {24'd0,        24'd0,        24'd3104126};
            5'd15: rcdt = {24'd0,        24'd0,        24'd28824};
            5'd16: rcdt = {24'd0,        24'd0,        24'd198};
            default: rcdt = {24'd0,      24'd0,        24'd1};
        endcase
    endfunction
    function [4:0] gauss0;
        input [71:0] v;       // {hi(8), lo(64)} = v2:v1:v0
        integer k; reg [4:0] c;
        begin
            c = 0;
            for (k = 0; k < 18; k = k + 1)
                if (v < rcdt(k[4:0])) c = c + 1;
            gauss0 = c;
        end
    endfunction

    reg [5:0]  st;
    reg [63:0] r_mu, r_isig, r_r, r_dss, r_ccs, r_x, r_t, r_br, r_zz, r_y, r_ez, r_lo;
    reg [63:0] r_s, r_bs;            // int64 results
    reg [31:0] r_z, r_z0;            // signed ints
    reg [6:0]  ber_i;
    reg [3:0]  pad_n;                // BerExp constant-time padding counter
    reg        pad_acc;              // decision held during the padding
    reg        waiting;

    // issue helper
    task alu_go; input [3:0] o; input [63:0] x, z; begin
        alu_op <= o; alu_a <= x; alu_b <= z; alu_start <= 1'b1; waiting <= 1'b1;
    end endtask

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= 0; done <= 0; z_out <= 0; alu_start <= 0; alu_op <= 0; alu_a <= 0; alu_b <= 0;
            rng_u8 <= 0; rng_u64 <= 0; waiting <= 0;
            r_mu <= 0; r_isig <= 0; r_r <= 0; r_dss <= 0; r_ccs <= 0; r_x <= 0; r_t <= 0;
            r_br <= 0; r_zz <= 0; r_y <= 0; r_ez <= 0; r_lo <= 0; r_s <= 0; r_bs <= 0;
            r_z <= 0; r_z0 <= 0; ber_i <= 0; pad_n <= 0; pad_acc <= 0;
        end else begin
            done <= 1'b0; alu_start <= 1'b0; rng_u8 <= 1'b0; rng_u64 <= 1'b0;
            if (waiting) begin
                if (alu_done || rng_done) waiting <= 1'b0;
            end
            if (!waiting || alu_done || rng_done) begin
            case (st)
            // ---- idle
            6'd0: if (start) begin r_mu <= mu; r_isig <= isigma; alu_go(OP_FLOOR, mu, 0); st <= 1; end
            6'd1: begin r_s <= alu_y; alu_go(OP_OF, alu_y, 0); st <= 2; end
            6'd2: begin alu_go(OP_SUB, r_mu, alu_y); st <= 3; end
            6'd3: begin r_r <= alu_y; alu_go(OP_MUL, r_isig, r_isig); st <= 4; end
            6'd4: begin alu_go(OP_HALF, alu_y, 0); st <= 5; end
            6'd5: begin r_dss <= alu_y; alu_go(OP_MUL, r_isig, SIGMA_MIN); st <= 6; end
            6'd6: begin r_ccs <= alu_y; rng_u64 <= 1'b1; waiting <= 1'b1; st <= 7; end
            // ---- attempt loop
            6'd7: begin r_lo <= rng_data; rng_u8 <= 1'b1; waiting <= 1'b1; st <= 8; end
            6'd8: begin
                r_z0 <= {27'd0, gauss0({rng_data[7:0], r_lo})};
                rng_u8 <= 1'b1; waiting <= 1'b1; st <= 9;
            end
            6'd9: begin : signb
                reg [31:0] zz;
                zz = rng_data[0] ? r_z0 + 32'd1 : -r_z0;   // b + (2b-1)*z0
                r_z <= zz;
                alu_go(OP_OF, {{32{zz[31]}}, zz}, 0); st <= 10;
            end
            6'd10: begin alu_go(OP_SUB, alu_y, r_r); st <= 11; end
            6'd11: begin alu_go(OP_MUL, alu_y, alu_y); st <= 12; end
            6'd12: begin alu_go(OP_MUL, alu_y, r_dss); st <= 13; end
            6'd13: begin r_x <= alu_y; alu_go(OP_OF, {32'd0, r_z0 * r_z0}, 0); st <= 14; end
            6'd14: begin alu_go(OP_MUL, alu_y, INV_2SQRS0); st <= 15; end
            6'd15: begin alu_go(OP_SUB, r_x, alu_y); st <= 16; end
            // ---- BerExp(x, ccs)
            6'd16: begin r_x <= alu_y; alu_go(OP_MUL, alu_y, INV_LOG2); st <= 17; end
            6'd17: begin alu_go(OP_TRUNC, alu_y, 0); st <= 18; end
            6'd18: begin   // s = (int)trunc  -> fpr_of(s) uses the 32-bit int
                r_bs <= {{32{alu_y[31]}}, alu_y[31:0]};
                alu_go(OP_OF, {{32{alu_y[31]}}, alu_y[31:0]}, 0); st <= 19;
            end
            6'd19: begin alu_go(OP_MUL, alu_y, LOG2); st <= 20; end
            6'd20: begin
                alu_go(OP_SUB, r_x, alu_y); st <= 21;
                // sw ^= (sw ^ 63) & -((63 - sw) >> 31): clamp (unsigned) to 63
                if (r_bs[31:0] > 32'd63) r_bs <= 64'd63;
            end
            6'd21: begin alu_go(OP_MUL, alu_y, PTWO63); st <= 22; end
            6'd22: begin alu_go(OP_TRUNC, alu_y, 0); st <= 23; end
            6'd23: begin alu_go(OP_EXPM_POLY, alu_y << 1, 0); st <= 24; end
            6'd24: begin r_y <= alu_y; alu_go(OP_MUL, r_ccs, PTWO63); st <= 25; end
            6'd25: begin alu_go(OP_TRUNC, alu_y, 0); st <= 26; end
            6'd26: begin alu_go(OP_MULHI, alu_y << 1, r_y); st <= 27; end
            6'd27: begin
                r_ez <= ((alu_y << 1) - 64'd1) >> r_bs[5:0];
                ber_i <= 7'd64;
                rng_u8 <= 1'b1; waiting <= 1'b1; st <= 28;
            end
            6'd28: begin : ber
                reg [31:0] w; reg [6:0] i2;
                i2 = ber_i - 7'd8;
                w = {24'd0, rng_data[7:0]} - {24'd0, r_ez[i2 +: 8]};
                ber_i <= i2;
                if (w == 0 && i2 > 0) begin
                    rng_u8 <= 1'b1; waiting <= 1'b1;            // next byte
                end else if (i2 != 0) begin
                    // Constant time: the lazy comparison stopped after
                    // (64-i2)/8 of 8 bytes. Idle for the 2 cycles each unread
                    // byte would have cost, so every attempt takes the same
                    // time whatever z is. PRNG consumption is unchanged
                    // (bit-exact with the reference).
                    pad_acc <= w[31]; pad_n <= {i2[6:3], 1'b0} - 4'd1; st <= 29;
                end else if (w[31]) begin                       // accept
                    z_out <= r_s[31:0] + r_z;
                    done <= 1'b1; st <= 0;
                end else begin                                  // reject: retry
                    rng_u64 <= 1'b1; waiting <= 1'b1; st <= 7;
                end
            end
            6'd29: begin
                if (pad_n != 0) pad_n <= pad_n - 4'd1;
                else if (pad_acc) begin z_out <= r_s[31:0] + r_z; done <= 1'b1; st <= 0; end
                else begin rng_u64 <= 1'b1; waiting <= 1'b1; st <= 7; end
            end
            default: st <= 0;
            endcase
            end
        end
    end
endmodule

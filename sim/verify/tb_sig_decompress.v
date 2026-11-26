`timescale 1ns/1ps
// tb_sig_decompress.v -- sig_decompress vs. a port of reference comp_decode
// (cases from scripts/gen_decomp_cases.py). Checks the valid/invalid verdict
// for every case and every coefficient of the valid ones.
module tb_sig_decompress;
    parameter integer NCASES = 30;
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0, start = 0;
    reg [7:0] byte_in = 0; reg byte_valid = 0, byte_last = 0;
    wire busy, done, invalid, byte_ready;
    wire [8:0] s2_addr; wire signed [12:0] s2_wdata; wire s2_wen;
    sig_decompress #(.N(512)) dut (.clk(clk), .rst_n(rst_n), .start(start), .busy(busy),
        .done(done), .invalid(invalid), .byte_in(byte_in), .byte_valid(byte_valid),
        .byte_last(byte_last), .byte_ready(byte_ready),
        .s2_addr(s2_addr), .s2_wdata(s2_wdata), .s2_wen(s2_wen));

    reg [15:0] mem [0:40000];
    reg signed [12:0] got [0:511];
    always @(posedge clk) if (s2_wen) got[s2_addr] <= s2_wdata;
    reg done_seen = 0;
    always @(posedge clk) if (start) done_seen <= 0; else if (done) done_seen <= 1;

    integer c, p, len, j, k, errs, fails, cyc;
    reg expv, rx;
    initial begin
        $readmemh("sim/verify/decomp_cases.mem", mem);
        fails = 0; p = 0;
        repeat (3) @(negedge clk); rst_n = 1; @(negedge clk);
        for (c = 0; c < NCASES; c = c + 1) begin
            len = {mem[p][7:0], mem[p+1][7:0]}; expv = mem[p+2][0]; p = p + 3;
            start = 1; @(negedge clk); start = 0;
            j = 0;
            while (j < len && !done_seen) begin
                byte_in = mem[p + j][7:0]; byte_valid = 1; byte_last = (j == len - 1);
                #4; rx = byte_ready; @(negedge clk);
                if (rx) j = j + 1;
            end
            byte_valid = 0; byte_last = 0;
            if ($test$plusargs("verbose")) $display("  case %0d streamed %0d/%0d bytes, invalid=%0d at t=%0t", c, j, len, invalid, $time);
            cyc = 0;
            while (!done_seen && cyc < 5000) begin @(negedge clk); cyc = cyc + 1; end
            p = p + len;
            errs = 0;
            if (expv && !invalid)
                for (k = 0; k < 512; k = k + 1)
                    if (got[k] !== $signed(mem[p + k][12:0])) errs = errs + 1;
            p = p + 512;
            if (!done_seen || (invalid === expv) || errs != 0) begin
                fails = fails + 1;
                $display("FAIL case %0d: len=%0d expect_valid=%0d dut_invalid=%0d done=%0d coef_errs=%0d",
                         c, len, expv, invalid, done_seen, errs);
            end else
                $display("ok   case %0d: len=%0d valid=%0d", c, len, expv);
            repeat (3) @(negedge clk);
        end
        $display("DECOMP_RESULT cases=%0d fail=%0d", NCASES, fails);
        if (fails == 0) $display("ALL PASS");
        $finish;
    end
endmodule

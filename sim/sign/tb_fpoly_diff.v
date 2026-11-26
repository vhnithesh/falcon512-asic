`timescale 1ns/1ps
// tb_fpoly_diff -- differential test: pipelined/dual-context fpoly_engine vs
// the sequential reference engine (sim/ref/fpoly_engine_ref.v), each with its
// own fpr_alu. Random command streams (all kernels except LEAF), random logn,
// random and deliberately overlapping base addresses, random RAM contents.
// After every command the whole working region of both RAMs is compared.
module tb_fpoly_diff;
    parameter integer NCMD = 3000;
    parameter integer SEED = 1;
    parameter integer REG  = 2048;          // compared region (words)
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;
    reg start = 0; reg [4:0] kern = 0; reg [3:0] logn = 0;
    reg [12:0] ca = 0, cb = 0, cc = 0; reg [63:0] ck = 0; reg crev = 0;
    reg [12:0] eaddr = 0; reg [63:0] ewd = 0; reg ewe = 0;
    wire d0, d1, b0, b1; wire [63:0] q0, q1;
    // integer source (both engines see the same table)
    reg  [63:0] itab [0:4095];
    wire [2:0] is0, is1; wire [9:0] ia0, ia1;
    reg  [63:0] id0, id1;
    always @(posedge clk) begin id0 <= itab[{is0, ia0[8:0]}]; id1 <= itab[{is1, ia1[8:0]}]; end
    // ALUs
    wire as0, as1, ad0, ad1; wire [3:0] ao0, ao1; wire [63:0] aa0, ab0, aa1, ab1, ay0, ay1;
    fpr_alu alu0 (.clk(clk), .rst_n(rst_n), .start(as0), .op(ao0), .a(aa0), .b(ab0), .done(ad0), .y(ay0));
    fpr_alu alu1 (.clk(clk), .rst_n(rst_n), .start(as1), .op(ao1), .a(aa1), .b(ab1), .done(ad1), .y(ay1));
    wire ss0, ss1; wire [63:0] sm0, si0, sm1, si1;
    fpoly_engine dut (.clk(clk), .rst_n(rst_n), .cmd_start(start), .cmd_kernel(kern), .cmd_logn(logn),
        .cmd_a(ca), .cmd_b(cb), .cmd_c(cc), .cmd_k(ck), .cmd_rev(crev), .cmd_done(d0), .busy(b0),
        .ext_addr(eaddr), .ext_wdata(ewd), .ext_we(ewe), .ext_rdata(q0),
        .int_sel(is0), .int_addr(ia0), .int_data(id0),
        .alu_start(as0), .alu_op(ao0), .alu_a(aa0), .alu_b(ab0), .alu_done(ad0), .alu_y(ay0),
        .smp_start(ss0), .smp_mu(sm0), .smp_isig(si0), .smp_done(1'b0), .smp_z(32'd0));
    fpoly_engine_ref ref0 (.clk(clk), .rst_n(rst_n), .cmd_start(start), .cmd_kernel(kern), .cmd_logn(logn),
        .cmd_a(ca), .cmd_b(cb), .cmd_c(cc), .cmd_k(ck), .cmd_rev(crev), .cmd_done(d1), .busy(b1),
        .ext_addr(eaddr), .ext_wdata(ewd), .ext_we(ewe), .ext_rdata(q1),
        .int_sel(is1), .int_addr(ia1), .int_data(id1),
        .alu_start(as1), .alu_op(ao1), .alu_a(aa1), .alu_b(ab1), .alu_done(ad1), .alu_y(ay1),
        .smp_start(ss1), .smp_mu(sm1), .smp_isig(si1), .smp_done(1'b0), .smp_z(32'd0));

    integer seed, i, n, fails, bad, kc, done0, done1, cyc0, cyc1, t0;
    integer kcnt [0:31];
    reg [63:0] r;
    // random "reasonable" double: sign, exponent 1013..1033, random mantissa; some zeros
    function [63:0] rnd_fp; input integer dummy; reg [63:0] m; integer e;
        begin m = {$random(seed), $random(seed)}; e = 1013 + (($random(seed) & 32'h7FFFFFFF) % 21);
            rnd_fp = ((($random(seed) & 15) == 0) ? 64'd0 : {m[63], e[10:0], m[51:0]}); end endfunction
    function [12:0] rbase; input integer ln; integer mode;
        begin mode = ($random(seed) & 3);
            if (mode == 0) rbase = 13'd0;
            else if (mode == 1) rbase = ($random(seed) & 7);                      // tight overlaps
            else rbase = ($random(seed) & 32'h7FFFFFFF) % (REG - 3 * (1 << ln));
        end endfunction
    initial begin
        seed = SEED; fails = 0; cyc0 = 0; cyc1 = 0;
        for (i = 0; i < 32; i = i + 1) kcnt[i] = 0;
        for (i = 0; i < 4096; i = i + 1) itab[i] = $signed(($random(seed) % 128));
        repeat (4) @(posedge clk); rst_n = 1; @(posedge clk);
        // RAM init
        for (i = 0; i < REG; i = i + 1) begin
            @(negedge clk); eaddr = i; ewd = rnd_fp(0); ewe = 1;
        end
        @(negedge clk); ewe = 0;
        for (n = 0; n < NCMD; n = n + 1) begin
            // pick kernel 0..15, 18..20
            kc = ($random(seed) & 32'h7FFFFFFF) % 19; if (kc >= 16) kc = kc + 2;
            logn = (($random(seed) & 3) == 0) ? (6 + ($random(seed) & 32'h7FFFFFFF) % 4) : (1 + ($random(seed) & 32'h7FFFFFFF) % 5);
            if ((kc == 14 || kc == 15) && (($random(seed) & 1) == 0)) logn = 2 + ($random(seed) & 1);
            kern = kc; ca = rbase(logn); cb = rbase(logn); cc = rbase(logn);
            ck = (kc == 6) ? ($random(seed) & 3) : rnd_fp(0); crev = (kc == 4) ? ($random(seed) & 1) : 1'b0;
            if (kc == 4 && crev) cb = (ca >= 3) ? ca - ($random(seed) & 3) : ca;   // overlapping memmove
            kcnt[kc] = kcnt[kc] + 1;
            @(negedge clk); start = 1; @(negedge clk); start = 0;
            done0 = 0; done1 = 0; t0 = 0;
            while (!(done0 && done1) && t0 < 2000000) begin
                @(posedge clk); #1;
                if (d0 && !done0) begin done0 = 1; cyc0 = cyc0 + t0; end
                if (d1 && !done1) begin done1 = 1; cyc1 = cyc1 + t0; end
                t0 = t0 + 1;
            end
            if (!(done0 && done1)) begin
                $display("HANG cmd %0d kern=%0d logn=%0d a=%0d b=%0d c=%0d done=%0d%0d", n, kc, logn, ca, cb, cc, done0, done1);
                fails = fails + 1; n = NCMD;
            end else begin
                bad = 0;
                for (i = 0; i < REG + 1; i = i + 1) begin
                    @(negedge clk); eaddr = i;
                    @(posedge clk); #1;
                    if (i > 0) ;
                    @(negedge clk);
                    if (q0 !== q1) begin
                        if (bad < 3) $display("MISMATCH cmd %0d kern=%0d logn=%0d a=%0d b=%0d c=%0d rev=%0d addr=%0d new=%h ref=%h",
                                              n, kc, logn, ca, cb, cc, crev, i, q0, q1);
                        bad = bad + 1;
                    end
                    if (i == REG - 1) i = REG;
                end
                if (bad) begin fails = fails + 1; n = NCMD; end
            end
        end
        for (i = 0; i < 21; i = i + 1) if (kcnt[i]) $display("kernel %0d: %0d commands", i, kcnt[i]);
        $display("FPOLY_DIFF_RESULT commands=%0d fail=%0d cycles_new=%0d cycles_ref=%0d", NCMD, fails, cyc0, cyc1);
        if (fails == 0) $display("ALL PASS");
        $finish;
    end
endmodule

`timescale 1ns/1ps
// tb_zbez.v -- zbez_unit vs. reference zint_bezout vectors (scripts/ref/bezout_vectors.c)
module tb_zbez;
    parameter VEC = "sim/keygen/bezout_vectors.txt";
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;
    reg ld_x = 0, ld_y = 0, start = 0, rd_v = 0; reg [6:0] ld_idx = 0, rd_idx = 0; reg [31:0] ld_data = 0;
    reg [7:0] len = 0;
    wire done, ok; wire [31:0] rd_data;
    zbez_unit dut (.clk(clk), .rst_n(rst_n), .ld_x(ld_x), .ld_y(ld_y), .ld_idx(ld_idx), .ld_data(ld_data),
        .start(start), .len(len), .done(done), .ok(ok), .rd_v(rd_v), .rd_idx(rd_idx), .rd_data(rd_data));

    reg [31:0] X [0:127], Y [0:127], U [0:127], V [0:127];
    reg [8*4-1:0] tag;
    integer fd, rc, n, i, l, eok, fails, bad, cyc, totc, nvec, maxc;
    initial begin
        fails = 0; totc = 0; nvec = 0; maxc = 0;
        fd = $fopen(VEC, "r");
        repeat (3) @(negedge clk); rst_n = 1;
        while (!$feof(fd)) begin
            rc = $fscanf(fd, "%s %d %d\n", tag, l, eok);
            if (rc == 3) begin
                for (i = 0; i < l; i = i + 1) rc = $fscanf(fd, "%h\n", X[i]);
                for (i = 0; i < l; i = i + 1) rc = $fscanf(fd, "%h\n", Y[i]);
                for (i = 0; i < l; i = i + 1) rc = $fscanf(fd, "%h\n", U[i]);
                for (i = 0; i < l; i = i + 1) rc = $fscanf(fd, "%h\n", V[i]);
                for (i = 0; i < l; i = i + 1) begin
                    @(negedge clk); ld_x = 1; ld_y = 0; ld_idx = i; ld_data = X[i];
                    @(negedge clk); ld_x = 0; ld_y = 1; ld_data = Y[i];
                end
                @(negedge clk); ld_y = 0; len = l; start = 1; @(negedge clk); start = 0;
                cyc = 1;
                while (!done && cyc < 2000000) begin @(negedge clk); cyc = cyc + 1; end
                bad = 0;
                if (!done) bad = 1;
                else if (ok !== eok[0]) bad = 1;
                else if (eok) begin
                    for (i = 0; i < l; i = i + 1) begin
                        rd_v = 0; rd_idx = i; #1; if (rd_data !== U[i]) bad = bad + 1;
                        rd_v = 1; #1; if (rd_data !== V[i]) bad = bad + 1;
                    end
                end
                if (bad) begin
                    fails = fails + 1;
                    if (fails <= 5) $display("FAIL vector %0d len=%0d exp_ok=%0d ok=%0d done=%0d mism=%0d", nvec, l, eok, ok, done, bad);
                end
                if (l == 106) begin totc = totc + cyc; if (cyc > maxc) maxc = cyc; end
                nvec = nvec + 1;
            end
        end
        $display("ZBEZ_RESULT vectors=%0d fail=%0d max_cycles_len106=%0d", nvec, fails, maxc);
        if (fails == 0 && nvec > 0) $display("ALL PASS");
        $finish;
    end
endmodule

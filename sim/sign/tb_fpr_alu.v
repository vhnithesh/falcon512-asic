`timescale 1ns/1ps
// tb_fpr_alu.v -- fpr_alu vs. vectors from the reference fpr.c
// (scripts/ref/fpr_vectors.c -> sim/sign/fpr_vectors.txt). Op 14 is the full
// fpr_expm_p63 composed from ALU ops exactly as the sampler will do it.
module tb_fpr_alu;
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0, start = 0;
    reg [3:0] op = 0; reg [63:0] a = 0, b = 0;
    wire done; wire [63:0] y;
    fpr_alu dut (.clk(clk), .rst_n(rst_n), .start(start), .op(op), .a(a), .b(b), .done(done), .y(y));

    localparam [63:0] PTWO63 = 64'd4890909195324358656;

    integer lat, lmin [0:15], lmax [0:15];
    task alu;
        input [3:0] o; input [63:0] x, z; output [63:0] r;
        begin
            @(negedge clk); op = o; a = x; b = z; start = 1;
            @(negedge clk); start = 0; lat = 1;
            while (!done) begin @(negedge clk); lat = lat + 1; end
            r = y;
            if (lat < lmin[o]) lmin[o] = lat;
            if (lat > lmax[o]) lmax[o] = lat;
        end
    endtask

    integer fd, rc, opc, n, fails, perop [0:15], failop [0:15], k, ctfail;
    reg [63:0] va, vb, ve, r, t1, zz, yy, z2;
    initial begin
        for (k = 0; k < 16; k = k + 1) begin perop[k] = 0; failop[k] = 0; lmin[k] = 1000000; lmax[k] = 0; end
        fails = 0; n = 0;
        repeat (3) @(negedge clk); rst_n = 1;
        fd = $fopen("sim/sign/fpr_vectors.txt", "r");
        if (fd == 0) begin $display("cannot open vectors"); $finish; end
        while (!$feof(fd)) begin
            rc = $fscanf(fd, "%d %h %h %h\n", opc, va, vb, ve);
            if (rc == 4) begin
                if (opc == 14) begin
                    // z = trunc(x * 2^63) << 1; y = poly(z);
                    // z2 = trunc(ccs * 2^63) << 1; r = mulhi(z2, y)
                    alu(4'd2, va, PTWO63, t1); alu(4'd8, t1, 0, zz); zz = zz << 1;
                    alu(4'd12, zz, 0, yy);
                    alu(4'd2, vb, PTWO63, t1); alu(4'd8, t1, 0, z2); z2 = z2 << 1;
                    alu(4'd13, z2, yy, r);
                end else
                    alu(opc[3:0], va, vb, r);
                n = n + 1; perop[opc] = perop[opc] + 1;
                if (r !== ve) begin
                    fails = fails + 1; failop[opc] = failop[opc] + 1;
                    if (fails <= 20)
                        $display("FAIL op=%0d a=%h b=%h got=%h exp=%h", opc, va, vb, r, ve);
                end
            end
        end
        for (k = 0; k < 15; k = k + 1)
            $display("op %0d: %0d vectors, %0d fail", k, perop[k], failop[k]);
        // constant-time check: every ALU op must have one fixed latency
        ctfail = 0;
        for (k = 0; k < 14; k = k + 1) if (lmax[k] != 0) begin
            $display("FPR_LAT op %0d: min=%0d max=%0d%s", k, lmin[k], lmax[k], (lmin[k] == lmax[k]) ? "" : "  VARIABLE");
            if (lmin[k] != lmax[k]) ctfail = ctfail + 1;
        end
        $display("FPR_ALU_RESULT vectors=%0d fail=%0d latency_variable_ops=%0d", n, fails, ctfail);
        if (fails == 0 && n > 0 && ctfail == 0) $display("ALL PASS");
        $finish;
    end
endmodule

`timescale 1ns/1ps
// tb_prng_chacha.v -- SHAKE256(seed) -> prng_chacha vs. reference rng.c stream
module tb_prng_chacha;
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;
    reg sh_init = 0, in_valid = 0, in_last = 0; reg [7:0] in_data = 0;
    wire in_ready, sh_valid, sh_ready; wire [63:0] sh_data;
    shake256_core u_sh (.clk(clk), .rst_n(rst_n), .init(sh_init),
        .in_data(in_data), .in_valid(in_valid), .in_last(in_last), .in_ready(in_ready),
        .out_data(sh_data), .out_valid(sh_valid), .out_ready(sh_ready));
    reg init = 0, req_u8 = 0, req_u64 = 0;
    wire done, busy; wire [63:0] data;
    prng_chacha dut (.clk(clk), .rst_n(rst_n), .init(init), .req_u8(req_u8), .req_u64(req_u64),
        .done(done), .data(data), .busy(busy), .sh_data(sh_data), .sh_valid(sh_valid), .sh_ready(sh_ready));

    integer fd, rc, kind, n, fails, i;
    reg [383:0] seed;
    reg [63:0] ev;
    task cmd; input integer k; begin
        @(negedge clk);
        if (k == 0) req_u8 = 1; else if (k == 1) req_u64 = 1; else init = 1;
        @(negedge clk); req_u8 = 0; req_u64 = 0; init = 0;
        while (!done) @(negedge clk);
    end endtask
    initial begin
        fails = 0; n = 0;
        fd = $fopen("sim/sign/prng_vectors.txt", "r");
        rc = $fscanf(fd, "%h\n", seed);
        repeat (3) @(negedge clk); rst_n = 1;
        @(negedge clk); sh_init = 1; @(negedge clk); sh_init = 0;
        for (i = 0; i < 48; i = i + 1) begin
            in_data = seed[383 - 8*i -: 8]; in_valid = 1; in_last = (i == 47);
            @(negedge clk);
        end
        in_valid = 0; in_last = 0;
        cmd(2);
        while (!$feof(fd)) begin
            rc = $fscanf(fd, "%d %h\n", kind, ev);
            if (rc == 2) begin
                cmd(kind);
                n = n + 1;
                if (kind != 2 && data !== ev) begin
                    fails = fails + 1;
                    if (fails <= 10) $display("FAIL #%0d kind=%0d got=%h exp=%h", n, kind, data, ev);
                end
            end
        end
        $display("PRNG_RESULT ops=%0d fail=%0d refill_stalls=%0d", n, fails, dut.stall_cnt);
        if (fails == 0 && n > 100) $display("ALL PASS");
        $finish;
    end
endmodule

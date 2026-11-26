`timescale 1ns/1ps
// tb_samplerz.v -- samplerz_nist + fpr_alu + prng_chacha vs. reference Zf(sampler)
module tb_samplerz;
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;
    reg sh_init = 0, in_valid = 0, in_last = 0; reg [7:0] in_data = 0;
    wire in_ready, sh_valid, sh_ready; wire [63:0] sh_data;
    shake256_core u_sh (.clk(clk), .rst_n(rst_n), .init(sh_init),
        .in_data(in_data), .in_valid(in_valid), .in_last(in_last), .in_ready(in_ready),
        .out_data(sh_data), .out_valid(sh_valid), .out_ready(sh_ready));
    reg p_init = 0;
    wire rng_u8, rng_u64, rng_done, rng_busy; wire [63:0] rng_data;
    prng_chacha u_prng (.clk(clk), .rst_n(rst_n), .init(p_init), .req_u8(rng_u8), .req_u64(rng_u64),
        .done(rng_done), .data(rng_data), .busy(rng_busy),
        .sh_data(sh_data), .sh_valid(sh_valid), .sh_ready(sh_ready));
    wire alu_start, alu_done; wire [3:0] alu_op; wire [63:0] alu_a, alu_b, alu_y;
    fpr_alu u_alu (.clk(clk), .rst_n(rst_n), .start(alu_start), .op(alu_op), .a(alu_a), .b(alu_b),
        .done(alu_done), .y(alu_y));
    reg start = 0; reg [63:0] mu = 0, isig = 0;
    wire done; wire [31:0] z;
    samplerz_nist dut (.clk(clk), .rst_n(rst_n), .start(start), .mu(mu), .isigma(isig),
        .done(done), .z_out(z),
        .alu_start(alu_start), .alu_op(alu_op), .alu_a(alu_a), .alu_b(alu_b),
        .alu_done(alu_done), .alu_y(alu_y),
        .rng_u8(rng_u8), .rng_u64(rng_u64), .rng_done(rng_done), .rng_data(rng_data));

    // ---- timing monitors (constant-time study): per call cycles, #u64/#u8 draws,
    //      cycles spent waiting for the PRNG, PRNG requests that hit a refill
    integer c_u64, c_u8, c_rngw, c_alu, rng_t0, rng_pend, ctf, rngl_min, rngl_max;
    always @(posedge clk) if (rst_n) begin
        if (rng_u64) c_u64 = c_u64 + 1;
        if (rng_u8)  c_u8  = c_u8 + 1;
        if (rng_u64 | rng_u8) begin rng_pend = 1; rng_t0 = $time; end
        if (rng_pend) c_rngw = c_rngw + 1;
        if (rng_done) rng_pend = 0;
        if (alu_start) c_alu = c_alu + 1;
    end
    integer fd, rc, n, fails, i, ez, cyc0, cycs;
    reg [383:0] seed;
    initial begin
        fails = 0; n = 0; cycs = 0; rng_pend = 0; c_u64 = 0; c_u8 = 0; c_rngw = 0; c_alu = 0;
        ctf = $fopen("build/xsim/ct_samplerz.txt", "w");
        fd = $fopen("sim/sign/sampler_vectors.txt", "r");
        rc = $fscanf(fd, "%h\n", seed);
        repeat (3) @(negedge clk); rst_n = 1;
        @(negedge clk); sh_init = 1; @(negedge clk); sh_init = 0;
        for (i = 0; i < 48; i = i + 1) begin
            in_data = seed[383 - 8*i -: 8]; in_valid = 1; in_last = (i == 47); @(negedge clk);
        end
        in_valid = 0; in_last = 0;
        @(negedge clk); p_init = 1; @(negedge clk); p_init = 0;
        while (!rng_done) @(negedge clk);
        while (!$feof(fd)) begin
            rc = $fscanf(fd, "%h %h %d\n", mu, isig, ez);
            if (rc == 3) begin
                c_u64 = 0; c_u8 = 0; c_rngw = 0; c_alu = 0;
                @(negedge clk); start = 1; cyc0 = $time; @(negedge clk); start = 0;
                while (!done) @(negedge clk);
                cycs = cycs + ($time - cyc0) / 10;
                $fwrite(ctf, "%0d %0d %0d %0d %0d\n", ($time - cyc0) / 10, c_u64, c_u8, c_rngw, c_alu);
                n = n + 1;
                if ($signed(z) != ez) begin
                    fails = fails + 1;
                    if (fails <= 10) $display("FAIL #%0d mu=%h isig=%h got=%0d exp=%0d", n, mu, isig, $signed(z), ez);
                end
            end
        end
        $display("SAMPLERZ_RESULT samples=%0d fail=%0d avg_cycles=%0d", n, fails, cycs / (n > 0 ? n : 1));
        if (fails == 0 && n > 100) $display("ALL PASS");
        $finish;
    end
endmodule

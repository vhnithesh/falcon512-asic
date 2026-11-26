`timescale 1ns/1ps
// tb_fpoly_trace.v -- fpoly_engine + samplerz_nist + prng_chacha + fpr_alu
// replaying the command trace of the C model (scripts/ref/sign_model.c
// trace <i>) for a real KAT signing attempt. After every command the
// destination region(s) of the engine RAM are hashed (FNV-1a over 64-bit
// words) and compared with the model; at the end s2 = -rint(t1) is compared
// with the reference sign_dyn output.
module tb_fpoly_trace;
    parameter TRACE = "sim/sign/sign_trace_v0.txt";
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;

    // SHAKE256 + PRNG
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
    // shared ALU
    wire e_as, s_as, alu_done; wire [3:0] e_op, s_op; wire [63:0] e_a, e_b, s_a, s_b, alu_y;
    fpr_alu u_alu (.clk(clk), .rst_n(rst_n), .start(e_as | s_as), .op(s_as ? s_op : e_op),
        .a(s_as ? s_a : e_a), .b(s_as ? s_b : e_b), .done(alu_done), .y(alu_y));
    // sampler
    wire smp_start, smp_done; wire [63:0] smp_mu, smp_isig; wire [31:0] smp_z;
    samplerz_nist u_smp (.clk(clk), .rst_n(rst_n), .start(smp_start), .mu(smp_mu), .isigma(smp_isig),
        .done(smp_done), .z_out(smp_z),
        .alu_start(s_as), .alu_op(s_op), .alu_a(s_a), .alu_b(s_b), .alu_done(alu_done), .alu_y(alu_y),
        .rng_u8(rng_u8), .rng_u64(rng_u64), .rng_done(rng_done), .rng_data(rng_data));
    // engine
    reg cmd_start = 0; reg [4:0] cmd_kernel = 0; reg [3:0] cmd_logn = 0;
    reg [12:0] cmd_a = 0, cmd_b = 0, cmd_c = 0; reg [63:0] cmd_k = 0; reg cmd_rev = 0;
    wire cmd_done, ebusy;
    reg [12:0] ext_addr = 0; reg [63:0] ext_wdata = 0; reg ext_we = 0; wire [63:0] ext_rdata;
    wire [2:0] int_sel; wire [9:0] int_addr; reg [63:0] int_data = 0;
    fpoly_engine dut (.clk(clk), .rst_n(rst_n),
        .cmd_start(cmd_start), .cmd_kernel(cmd_kernel), .cmd_logn(cmd_logn),
        .cmd_a(cmd_a), .cmd_b(cmd_b), .cmd_c(cmd_c), .cmd_k(cmd_k), .cmd_rev(cmd_rev),
        .cmd_done(cmd_done), .busy(ebusy),
        .ext_addr(ext_addr), .ext_wdata(ext_wdata), .ext_we(ext_we), .ext_rdata(ext_rdata),
        .int_sel(int_sel), .int_addr(int_addr), .int_data(int_data),
        .alu_start(e_as), .alu_op(e_op), .alu_a(e_a), .alu_b(e_b), .alu_done(alu_done), .alu_y(alu_y),
        .smp_start(smp_start), .smp_mu(smp_mu), .smp_isig(smp_isig), .smp_done(smp_done), .smp_z(smp_z));

    integer kf [0:511], kg [0:511], kF [0:511], kG [0:511], khm [0:511], zs2 [0:511];
    always @(posedge clk) begin
        case (int_sel)
            3'd0: int_data <= {{32{kf[int_addr][31]}}, kf[int_addr]};
            3'd1: int_data <= {{32{kg[int_addr][31]}}, kg[int_addr]};
            3'd2: int_data <= {{32{kF[int_addr][31]}}, kF[int_addr]};
            3'd3: int_data <= {{32{kG[int_addr][31]}}, kG[int_addr]};
            default: int_data <= {32'd0, khm[int_addr]};
        endcase
    end

    function [63:0] fnv;
        input integer lo, len;
        integer i; reg [63:0] h;
        begin
            h = 64'd1469598103934665603;
            for (i = 0; i < len; i = i + 1) begin
                h = h ^ dut.ram[lo + i];
                h = h * 64'd1099511628211;
            end
            fnv = h;
        end
    endfunction

    integer fd, rc, ncmd, fails, i, kern, logn, a, b, c, rev, r1lo, r1len, r2lo, r2len;
    integer v0, v1, v2, v3, v4, nI, nZ, s2err, t0c, cyc_total;
    // per-kernel profile (port-level only): commands, cycles, ALU ops issued by the engine
    integer hk_n [0:31], hk_c [0:31], hk_a [0:31], alu_ops, alu_ops0, hk;
    initial begin alu_ops = 0; for (hk = 0; hk < 32; hk = hk + 1) begin hk_n[hk] = 0; hk_c[hk] = 0; hk_a[hk] = 0; end end
    always @(posedge clk) if (e_as) alu_ops = alu_ops + 1;
    reg [63:0] k, h1, h2, g1, g2;
    reg [383:0] seed;
    reg [8*16-1:0] tag;
    initial begin
        fails = 0; ncmd = 0; nI = 0; nZ = 0; cyc_total = 0;
        fd = $fopen(TRACE, "r");
        if (fd == 0) begin $display("no trace"); $finish; end
        repeat (3) @(negedge clk); rst_n = 1;
        while (!$feof(fd)) begin
            rc = $fscanf(fd, "%s", tag);
            if (rc != 1) begin end
            else if (tag == "S") begin
                rc = $fscanf(fd, "%h", seed);
                @(negedge clk); sh_init = 1; @(negedge clk); sh_init = 0;
                for (i = 0; i < 48; i = i + 1) begin
                    in_data = seed[383 - 8*i -: 8]; in_valid = 1; in_last = (i == 47); @(negedge clk);
                end
                in_valid = 0; in_last = 0;
            end else if (tag == "I") begin
                rc = $fscanf(fd, "%d %d %d %d %d", v0, v1, v2, v3, v4);
                kf[nI] = v0; kg[nI] = v1; kF[nI] = v2; kG[nI] = v3; khm[nI] = v4; nI = nI + 1;
            end else if (tag == "Z") begin
                rc = $fscanf(fd, "%d", v0); zs2[nZ] = v0; nZ = nZ + 1;
            end else if (tag == "A") begin
                rc = $fscanf(fd, "%s", tag);
                @(negedge clk); p_init = 1; @(negedge clk); p_init = 0;
                while (!rng_done) @(negedge clk);
                $display("[%0t] PRNG (re)initialised for a signing attempt", $time);
            end else if (tag == "C") begin
                rc = $fscanf(fd, "%d %d %d %d %d %h %d %d %d %h %d %d %h",
                             kern, logn, a, b, c, k, rev, r1lo, r1len, h1, r2lo, r2len, h2);
                @(negedge clk);
                cmd_kernel = kern; cmd_logn = logn; cmd_a = a; cmd_b = b; cmd_c = c;
                cmd_k = k; cmd_rev = rev; cmd_start = 1;
                t0c = $time; alu_ops0 = alu_ops;
                @(negedge clk); cmd_start = 0;
                while (!cmd_done) @(negedge clk);
                @(negedge clk);              // let the final store land
                cyc_total = cyc_total + ($time - t0c) / 10;
                hk_n[kern] = hk_n[kern] + 1; hk_c[kern] = hk_c[kern] + ($time - t0c) / 10; hk_a[kern] = hk_a[kern] + (alu_ops - alu_ops0);
                ncmd = ncmd + 1;
                g1 = fnv(r1lo, r1len);
                g2 = (r2len != 0) ? fnv(r2lo, r2len) : 64'd0;
                if (g1 !== h1 || g2 !== h2) begin
                    fails = fails + 1;
                    if (fails <= 10)
                        $display("FAIL cmd #%0d kern=%0d logn=%0d a=%0d b=%0d c=%0d: hash %h/%h exp %h/%h",
                                 ncmd, kern, logn, a, b, c, g1, g2, h1, h2);
                    if (fails == 10) begin $display("too many failures"); $finish; end
                end
                if (ncmd % 1000 == 0) $display("[%0t] %0d commands, %0d failing, %0d cycles", $time, ncmd, fails, cyc_total);
            end
        end
        // s2 = -rint(t1), t1 at 5n
        s2err = 0;
        for (i = 0; i < 512; i = i + 1)
            if (-$signed(dut.ram[5*512 + i]) != zs2[i]) s2err = s2err + 1;
        for (hk = 0; hk < 32; hk = hk + 1) if (hk_n[hk] != 0)
            $display("PROFILE kernel=%0d cmds=%0d cycles=%0d alu_ops=%0d", hk, hk_n[hk], hk_c[hk], hk_a[hk]);
        $display("FPOLY_TRACE_RESULT commands=%0d fail=%0d s2_mismatch=%0d engine_cycles=%0d", ncmd, fails, s2err, cyc_total);
        if (fails == 0 && s2err == 0 && ncmd > 1000) $display("ALL PASS");
        $finish;
    end
endmodule

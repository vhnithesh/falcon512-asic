`timescale 1ns/1ps
// tb_ntt_diff.v -- pipelined ntt_engine vs. the previous engine (sim/ref/ntt_engine_ref.v)
// Random A, B in [0,q) loaded through the ext port into both; each trial runs
// a command sequence on both engines and compares RAM A (read back through the
// ext port). Sequences: FWD, INV, PWM, and FWD;PWM;INV (the h = g/f use).
module tb_ntt_diff;
    parameter integer TRIALS = 40;
    localparam N = 512, Q = 12289;
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;
    reg [1:0] cmd = 0; reg start = 0;
    reg esel = 0; reg [8:0] eaddr = 0; reg [13:0] ewd = 0; reg ewe = 0;
    wire d_new, b_new, d_ref, b_ref; wire [13:0] r_new, r_ref;
    ntt_engine     #(.LOGN(9)) u_new (.clk(clk), .rst_n(rst_n), .cmd(cmd), .start(start), .done(d_new), .busy(b_new),
        .ext_sel(esel), .ext_addr(eaddr), .ext_wdata(ewd), .ext_we(ewe), .ext_rdata(r_new));
    ntt_engine_ref #(.LOGN(9), .TW_FILE("mem/ntt_twiddle_512.mem")) u_ref (.clk(clk), .rst_n(rst_n), .cmd(cmd), .start(start), .done(d_ref), .busy(b_ref),
        .ext_sel(esel), .ext_addr(eaddr), .ext_wdata(ewd), .ext_we(ewe), .ext_rdata(r_ref));

    integer t, i, seq, fails, mism, c_new, c_ref, tot_new, tot_ref, seed;
    reg dn, dr;
    task run(input [1:0] c);
        begin
            @(negedge clk); cmd = c; start = 1; @(negedge clk); start = 0;
            dn = 0; dr = 0; c_new = 1; c_ref = 1;
            while (!(dn && dr)) begin
                if (d_new) dn = 1; if (d_ref) dr = 1;
                if (!dn) c_new = c_new + 1; if (!dr) c_ref = c_ref + 1;
                @(negedge clk);
            end
            tot_new = tot_new + c_new; tot_ref = tot_ref + c_ref;
        end
    endtask
    initial begin
        fails = 0; tot_new = 0; tot_ref = 0; seed = 20261114;
        repeat (3) @(negedge clk); rst_n = 1;
        for (t = 0; t < TRIALS; t = t + 1) begin
            for (i = 0; i < 2 * N; i = i + 1) begin
                @(negedge clk); esel = i[9]; eaddr = i[8:0]; ewe = 1;
                // a few trials use edge values (0, q-1) only
                if (t % 10 == 9) ewd = ($random(seed) & 1) ? Q - 1 : 0;
                else ewd = {$random(seed)} % Q;
            end
            @(negedge clk); ewe = 0;
            seq = t % 4;
            case (seq)
                0: run(2'd0);
                1: run(2'd1);
                2: run(2'd2);
                default: begin run(2'd0); run(2'd2); run(2'd1); end
            endcase
            mism = 0; esel = 0;
            for (i = 0; i < N; i = i + 1) begin
                @(negedge clk); eaddr = i; @(negedge clk);
                if (r_new !== r_ref) begin
                    mism = mism + 1;
                    if (fails == 0 && mism <= 4) $display("  trial %0d seq %0d A[%0d]: new %0d ref %0d", t, seq, i, r_new, r_ref);
                end
            end
            if (mism) fails = fails + 1;
        end
        $display("NTT_DIFF_RESULT trials=%0d fail=%0d cycles_new=%0d cycles_ref=%0d", TRIALS, fails, tot_new, tot_ref);
        if (fails == 0) $display("ALL PASS");
        $finish;
    end
endmodule

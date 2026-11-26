`timescale 1ns/1ps
// tb_keygen_kat.v -- falcon_keygen_nist against the official falcon512-KAT.rsp
// For each entry: seed = sim/kat/vNN_kgseed.mem (the 48 bytes nist.c draws
// with randombytes() for crypto_sign_keypair); pk (897 B) and sk (1281 B)
// must equal vNN_pk.mem / vNN_sk.mem byte for byte. Black-box (ports only).
module tb_keygen_kat;
    parameter integer FIRST = 0;
    parameter integer LAST  = 0;
    parameter integer MAXCYC = 400000000;   // per vector watchdog
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;
    reg seed_we = 0; reg [5:0] seed_addr = 0; reg [7:0] seed_data = 0; reg start = 0;
    wire done; wire [15:0] cand;
    wire pk_we, sk_we; wire [9:0] pk_addr; wire [10:0] sk_addr; wire [7:0] pk_data, sk_data;
    falcon_keygen_nist dut (.clk(clk), .rst_n(rst_n), .seed_we(seed_we), .seed_addr(seed_addr),
        .seed_data(seed_data), .start(start), .done(done), .candidates(cand),
        .pk_we(pk_we), .pk_addr(pk_addr), .pk_data(pk_data), .sk_we(sk_we), .sk_addr(sk_addr), .sk_data(sk_data));

    reg [7:0] seed_mem [0:47], epk [0:896], esk [0:1280], opk [0:896], osk [0:1280];
    integer npk, nsk;
    always @(posedge clk) begin
        if (pk_we) begin opk[pk_addr] <= pk_data; npk <= npk + 1; end
        if (sk_we) begin osk[sk_addr] <= sk_data; nsk <= nsk + 1; end
    end

`ifdef TB_DEBUG
    // debug only: progress of the internal sequencer
    always @(posedge clk) if (rst_n && ($time / 10) % 5000000 == 0)
        $display("[dbg %0d Mcyc] st=%0d pc=%0d op=%0d cand=%0d u=%0d psel=%0d", $time / 10000000, dut.u_core.st, dut.u_core.pc,
                 dut.u_core.cw[185:180], dut.u_core.candidates, dut.u_core.u, dut.u_core.psel);
`endif
    reg [8*64-1:0] fname;
    integer v;
`ifdef CT_MON
    // Constant-time monitor (reads DUT internals; -d CT_MON). Per candidate:
    // cycles from the f/g check (S_CHK) to reject/accept; for the accepted
    // candidate also the cycles of every solver ROM command (pc), so commands
    // can be compared across keys.
    integer ct_t0, ct_lat [0:4999], ct_k, ctf, ct_lastc, ct_st_prev;
    reg [8*64-1:0] ctname;
    initial begin $sformat(ctname, "build/xsim/ct_kg_%0d.txt", FIRST); ctf = $fopen(ctname, "w"); ct_st_prev = 0; ct_lastc = 0; end
    always @(posedge clk) if (rst_n) begin
        if (dut.u_core.st == 5 && ct_st_prev != 5) begin
            ct_t0 = $time / 10;
            for (ct_k = 0; ct_k < 5000; ct_k = ct_k + 1) ct_lat[ct_k] = 0;
        end
        if (dut.u_core.st == 7 || dut.u_core.st == 8 || dut.u_core.st == 16) ct_lat[dut.u_core.pc] = ct_lat[dut.u_core.pc] + 1;
        if (dut.u_core.candidates != ct_lastc && dut.u_core.candidates != 0)
            $fwrite(ctf, "R %0d %0d %0d %0d\n", v, dut.u_core.candidates, $time / 10 - ct_t0, dut.u_core.pc);
        if (dut.u_core.st == 13) begin
            $fwrite(ctf, "A %0d %0d %0d\n", v, dut.u_core.candidates, $time / 10 - ct_t0);
            $fwrite(ctf, "P %0d", v);
            for (ct_k = 0; ct_k < 4400; ct_k = ct_k + 1) $fwrite(ctf, " %0d", ct_lat[ct_k]);
            $fwrite(ctf, "\n");
        end
        ct_lastc = dut.u_core.candidates; ct_st_prev = dut.u_core.st;
    end
`endif
    integer i, pass, fail, bad, cyc, hung;
    reg [63:0] totcyc;
    initial begin
        pass = 0; fail = 0; totcyc = 0; hung = 0;
        repeat (3) @(negedge clk); rst_n = 1;
        for (v = FIRST; v <= LAST; v = v + 1) begin
            $sformat(fname, "sim/kat/v%02d_kgseed.mem", v); $readmemh(fname, seed_mem);
            $sformat(fname, "sim/kat/v%02d_pk.mem", v);     $readmemh(fname, epk);
            $sformat(fname, "sim/kat/v%02d_sk.mem", v);     $readmemh(fname, esk);
            for (i = 0; i < 897; i = i + 1) opk[i] = 8'hxx;
            for (i = 0; i < 1281; i = i + 1) osk[i] = 8'hxx;
            npk = 0; nsk = 0;
            for (i = 0; i < 48; i = i + 1) begin
                @(negedge clk); seed_we = 1; seed_addr = i; seed_data = seed_mem[i];
            end
            @(negedge clk); seed_we = 0; start = 1; @(negedge clk); start = 0;
            cyc = 0;
            while (!done && cyc < MAXCYC) begin @(negedge clk); cyc = cyc + 1; end
            if (!done) begin $display("vector %0d HUNG after %0d cycles", v, cyc); hung = 1; fail = fail + 1; v = LAST; end
            else begin
                @(negedge clk);
                bad = 0;
                for (i = 0; i < 897; i = i + 1) if (opk[i] !== epk[i]) bad = bad + 1;
                for (i = 0; i < 1281; i = i + 1) if (osk[i] !== esk[i]) bad = bad + 1;
                if (npk != 897 || nsk != 1281) bad = bad + 1;
                totcyc = totcyc + cyc;
                if (bad == 0) pass = pass + 1; else fail = fail + 1;
                $display("vector %0d done: %s (byte mismatches=%0d, pk bytes=%0d, sk bytes=%0d, candidates=%0d, cycles=%0d)",
                         v, bad ? "FAIL" : "match", bad, npk, nsk, cand, cyc);
            end
        end
        $display("KEYGEN_KAT_RESULT vectors=%0d..%0d pass=%0d fail=%0d hung=%0d avg_cycles=%0d",
                 FIRST, LAST, pass, fail, hung, (pass + fail) ? totcyc / (pass + fail) : 0);
        if (fail == 0) $display("ALL PASS");
        $finish;
    end
endmodule

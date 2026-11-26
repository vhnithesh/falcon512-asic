`timescale 1ns/1ps
// =============================================================================
// tb_falcon512_top.v -- falcon512_top against the official falcon512-KAT.rsp,
// all three modes through the one byte-stream interface:
//   keygen(seed) -> pk || sk must equal the KAT pk/sk;
//   sign(sk, nonce, msg, seed) -> signature must equal the KAT signature;
//   verify(pk, sig, msg) -> ok = 1, and ok = 0 for a tampered message.
// Plus one framing-error case (msg_len = 0) followed by a good verify, to check
// the recovery path. The host side inserts random gaps on in_valid and random
// stalls on out_ready (exercises the keygen output FIFO hold).
// =============================================================================
module tb_falcon512_top;
    parameter integer FIRST = 0;
    parameter integer LAST  = 0;
    parameter integer MODES = 7;          // bit 0 keygen, bit 1 sign, bit 2 verify
    parameter integer SEED  = 1;
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;
    reg [1:0] mode = 0; reg start = 0;
    wire busy, done, ok; wire [3:0] err;
    reg  [7:0] in_data = 0; reg in_valid = 0; wire in_ready;
    wire [7:0] out_data; wire out_valid, out_last; reg out_ready = 0;
    falcon512_top dut (.clk(clk), .rst_n(rst_n), .mode(mode), .start(start), .busy(busy), .done(done),
        .ok(ok), .err(err), .in_data(in_data), .in_valid(in_valid), .in_ready(in_ready),
        .out_data(out_data), .out_valid(out_valid), .out_last(out_last), .out_ready(out_ready));

    integer rs; initial rs = SEED;
    function integer rnd; input integer m; begin rs = rs * 1103515245 + 12345; rnd = ((rs >>> 16) & 32767) % m; end endfunction

    // output collector (random stalls)
    reg [7:0] got [0:4095]; integer nout, lastpos;
    always @(posedge clk) begin
        if (out_valid && out_ready) begin got[nout] <= out_data; nout <= nout + 1; if (out_last) lastpos <= nout; end
    end
    always @(negedge clk) out_ready <= (rnd(10) < 7);

    // input bytes for the current operation
    reg [7:0] ib [0:8191]; integer nin;
    task push; input [7:0] b; begin ib[nin] = b; nin = nin + 1; end endtask
    integer t0, cyc, wd;
    task run; input [1:0] m;
        integer j;
        begin
            nout = 0; lastpos = -1;
            @(negedge clk); mode = m; start = 1; t0 = $time; @(negedge clk); start = 0;
            j = 0; wd = 0;
            while (!done && wd < 40000000) begin
                if (j < nin && (in_valid == 0 || in_ready)) begin
                    // previous byte (if any) was taken on the last edge
                end
                @(negedge clk); wd = wd + 1;
            end
            cyc = ($time - t0) / 10;
            if (!done) $display("WATCHDOG mode=%0d", m);
        end
    endtask
    // input driver: presents ib[0..nin-1] while an operation runs
    integer ip; reg running;
    always @(posedge clk) begin
        if (in_valid && in_ready) ip = ip + 1;
    end
    always @(negedge clk) begin
        if (running && ip < nin && rnd(8) != 0) begin in_valid <= 1; in_data <= ib[ip]; end
        else if (running && ip < nin && in_valid && !in_ready) ;      // keep presenting
        else in_valid <= 0;
    end

    reg [7:0] seed_m [0:47], pk_m [0:896], sk_m [0:1280], rnd_m [0:87], msg_m [0:4097], sig_m [0:1023];
    reg [8*64-1:0] fname;
    integer v, i, mlen, slen, bad, pass, fail, ctf;
    initial begin
        pass = 0; fail = 0; running = 0; ip = 0;
        ctf = $fopen("build/xsim/top_cycles.txt", "w");
        repeat (4) @(negedge clk); rst_n = 1; repeat (2) @(negedge clk);
        for (v = FIRST; v <= LAST; v = v + 1) begin
            $sformat(fname, "sim/kat/v%02d_kgseed.mem", v); $readmemh(fname, seed_m);
            $sformat(fname, "sim/kat/v%02d_pk.mem", v);     $readmemh(fname, pk_m);
            $sformat(fname, "sim/kat/v%02d_sk.mem", v);     $readmemh(fname, sk_m);
            $sformat(fname, "sim/kat/v%02d_rnd.mem", v);    $readmemh(fname, rnd_m);
            $sformat(fname, "sim/kat/v%02d_msg.mem", v);    $readmemh(fname, msg_m);
            $sformat(fname, "sim/kat/v%02d_sig.mem", v);    $readmemh(fname, sig_m);
            mlen = {msg_m[0], msg_m[1]}; slen = {sig_m[0], sig_m[1]};
            if (MODES & 1) begin            // ---- keygen
                nin = 0; for (i = 0; i < 48; i = i + 1) push(seed_m[i]);
                ip = 0; running = 1; run(2'd0); running = 0;
                bad = 0;
                for (i = 0; i < 897; i = i + 1)  if (got[i] !== pk_m[i]) bad = bad + 1;
                for (i = 0; i < 1281; i = i + 1) if (got[897 + i] !== sk_m[i]) bad = bad + 1;
                if (nout != 2178 || lastpos != 2177 || !ok) bad = bad + 1;
                if (bad == 0) pass = pass + 1; else fail = fail + 1;
                $display("KAT %0d keygen: %s (out=%0d mism=%0d) %0d cycles", v, bad ? "FAIL" : "PASS", nout, bad, cyc);
                $fwrite(ctf, "kg %0d %0d\n", v, cyc);
            end
            if (MODES & 2) begin            // ---- sign
                nin = 0;
                for (i = 0; i < 1281; i = i + 1) push(sk_m[i]);
                for (i = 0; i < 40; i = i + 1) push(rnd_m[i]);
                push(msg_m[0]); push(msg_m[1]);
                for (i = 0; i < mlen; i = i + 1) push(msg_m[2 + i]);
                for (i = 40; i < 88; i = i + 1) push(rnd_m[i]);
                ip = 0; running = 1; run(2'd1); running = 0;
                bad = 0;
                for (i = 0; i < slen; i = i + 1) if (got[i] !== sig_m[2 + i]) bad = bad + 1;
                if (nout != slen || lastpos != slen - 1 || !ok) bad = bad + 1;
                if (bad == 0) pass = pass + 1; else fail = fail + 1;
                $display("KAT %0d sign:   %s (len=%0d/%0d mism=%0d err=%0d) %0d cycles", v, bad ? "FAIL" : "PASS", nout, slen, bad, err, cyc);
                $fwrite(ctf, "sg %0d %0d\n", v, cyc);
            end
            if (MODES & 4) begin            // ---- verify: good, then tampered message
                nin = 0;
                for (i = 0; i < 897; i = i + 1) push(pk_m[i]);
                push(sig_m[0]); push(sig_m[1]);
                for (i = 0; i < slen; i = i + 1) push(sig_m[2 + i]);
                push(msg_m[0]); push(msg_m[1]);
                for (i = 0; i < mlen; i = i + 1) push(msg_m[2 + i]);
                ip = 0; running = 1; run(2'd2); running = 0;
                if (ok === 1'b1) pass = pass + 1; else fail = fail + 1;
                $display("KAT %0d verify: %s (ok=%0d) %0d cycles", v, ok ? "PASS" : "FAIL", ok, cyc);
                ib[897 + 2 + slen + 2 + (v % mlen)] = ib[897 + 2 + slen + 2 + (v % mlen)] ^ 8'h01;
                ip = 0; running = 1; run(2'd2); running = 0;
                if (ok === 1'b0 && err == 0) pass = pass + 1; else fail = fail + 1;
                $display("KAT %0d verify tampered msg: %s (ok=%0d)", v, ok ? "FAIL" : "PASS", ok);
            end
        end
        if (MODES & 4) begin                // framing error, then recovery
            nin = 0;
            for (i = 0; i < 897; i = i + 1) push(pk_m[i]);
            push(sig_m[0]); push(sig_m[1]);
            for (i = 0; i < slen; i = i + 1) push(sig_m[2 + i]);
            push(8'd0); push(8'd0);           // msg_len = 0 -> err 4
            ip = 0; running = 1; run(2'd2); running = 0;
            if (err == 4 && !ok) pass = pass + 1; else fail = fail + 1;
            $display("framing error (msg_len=0): %s (err=%0d ok=%0d)", (err == 4 && !ok) ? "PASS" : "FAIL", err, ok);
            nin = 0;
            for (i = 0; i < 897; i = i + 1) push(pk_m[i]);
            push(sig_m[0]); push(sig_m[1]);
            for (i = 0; i < slen; i = i + 1) push(sig_m[2 + i]);
            push(msg_m[0]); push(msg_m[1]);
            for (i = 0; i < mlen; i = i + 1) push(msg_m[2 + i]);
            ip = 0; running = 1; run(2'd2); running = 0;
            if (ok === 1'b1) pass = pass + 1; else fail = fail + 1;
            $display("verify after recovery: %s", ok ? "PASS" : "FAIL");
        end
        $display("TOP_KAT_RESULT vectors=%0d..%0d modes=%0d pass=%0d fail=%0d", FIRST, LAST, MODES, pass, fail);
        if (fail == 0 && pass > 0) $display("ALL PASS");
        $finish;
    end
endmodule

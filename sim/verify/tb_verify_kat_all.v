`timescale 1ns/1ps
// =============================================================================
// tb_verify_kat_all.v -- Falcon-512 verifier against the official NIST
// Round-3 KAT (sim/verify/falcon512-KAT.rsp, all 100 entries).
//
// Vectors are produced by scripts/gen_kat_vectors.py into sim/kat/.
// Per vector:
//   mode 0  official (pk, sig, msg)              -> must ACCEPT
//   mode 1  one bit flipped in compressed s2     -> must REJECT
//   mode 2  one bit flipped in the 40-byte nonce -> must REJECT
//   mode 3  one bit flipped in the message       -> must REJECT
//   mode 4  one bit flipped in the public key    -> must REJECT
// Plus encoding negatives on vector FIRST:
//   mode 5  truncated signature, 6 trailing zero byte, 7 bad sig header,
//   mode 8  bad pk header, 9 pk coefficient = q, 10 truncated pk.
// Prints "KAT_VERIFY_RESULT pass=<p> fail=<f>" and "ALL PASS" when clean.
// The testbench never reads DUT internals.
// =============================================================================
module tb_verify_kat_all;
    parameter integer FIRST   = 0;
    parameter integer LAST    = 99;
    parameter integer MAX_CYC = 200000;

    reg clk = 0;
    always #5 clk = ~clk;
    reg rst_n = 0;

    reg pk_start = 0, pk_valid = 0, pk_last = 0;
    reg [7:0] pk_byte = 0;
    wire pk_ready, pk_done, pk_ok;
    reg start = 0;
    wire done, busy, valid_out;
    reg [7:0] sig_byte = 0, msg_byte = 0;
    reg sig_valid = 0, sig_last = 0, msg_valid = 0, msg_last = 0;
    wire sig_ready, msg_ready;

    falcon_verify_nist_top dut (
        .clk(clk), .rst_n(rst_n),
        .pk_start(pk_start), .pk_byte(pk_byte), .pk_valid(pk_valid), .pk_last(pk_last),
        .pk_ready(pk_ready), .pk_done(pk_done), .pk_ok(pk_ok),
        .start(start), .done(done), .busy(busy), .valid_out(valid_out),
        .sig_byte(sig_byte), .sig_valid(sig_valid), .sig_last(sig_last), .sig_ready(sig_ready),
        .msg_byte(msg_byte), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready)
    );

    reg [7:0] pk_mem  [0:896];
    reg [7:0] sig_mem [0:1023];
    reg [7:0] msg_mem [0:4097];
    integer sig_len, msg_len, pk_len;
    reg [8*64-1:0] fname;

    task load_vector;
        input integer v;
        begin
            $sformat(fname, "sim/kat/v%02d_pk.mem", v);  $readmemh(fname, pk_mem);
            $sformat(fname, "sim/kat/v%02d_sig.mem", v); $readmemh(fname, sig_mem);
            $sformat(fname, "sim/kat/v%02d_msg.mem", v); $readmemh(fname, msg_mem);
            sig_len = {sig_mem[0], sig_mem[1]};
            msg_len = {msg_mem[0], msg_mem[1]};
            pk_len  = 897;
        end
    endtask

    integer cyc;
    reg verdict;
    reg done_seen = 0;
    always @(posedge clk) begin
        if (start) done_seen <= 1'b0;
        else if (done) done_seen <= 1'b1;
    end
    reg verbose = 0;
`ifdef TB_DEBUG
    always @(posedge clk) if (verbose && ($time/10) % 500 == 0)
        $display("[dbg %0t] vst=%0d dc_st=%0d dc_busy=%0d dc_idx=%0d bl=%0d htp_busy=%0d sig_valid=%0d sig_ready=%0d msg_v=%0d msg_r=%0d",
            $time, dut.u_core.u_vrfy.st, dut.u_core.u_vrfy.u_decomp.st, dut.u_core.u_vrfy.u_decomp.busy, dut.u_core.u_vrfy.u_decomp.coeff_idx,
            dut.u_core.u_vrfy.u_decomp.bitbuf_len, dut.u_core.u_vrfy.htp_busy, sig_valid, sig_ready, msg_valid, msg_ready);
`endif
    initial if ($test$plusargs("verbose")) verbose = 1;
    // Global watchdog: no single run may take more than MAX_CYC*4 cycles.
    integer wd = 0;
    always @(posedge clk) begin
        if (start) wd <= 0; else wd <= wd + 1;
        if (wd > 4 * MAX_CYC) begin
            $display("WATCHDOG: TB hung (sig_ready=%0d msg_ready=%0d done_seen=%0d)", sig_ready, msg_ready, done_seen);
            $display("KAT_VERIFY_RESULT HUNG");
            $finish;
        end
    end
    // Stream pk (pk_len bytes), then the signature (slen bytes starting at
    // sig_mem[2]) and the message concurrently. Stops streaming as soon as
    // the DUT reports done (e.g. an early decode failure).
    task run_once;
        input integer slen;
        integer j, m;
        reg xfer, sx, mx;   // separate flags per forked stream
        begin
            @(negedge clk); pk_start = 1; @(negedge clk); pk_start = 0;
            for (j = 0; j < pk_len; j = j + 1) begin
                pk_byte = pk_mem[j]; pk_valid = 1; pk_last = (j == pk_len - 1);
                #4; xfer = pk_ready; @(negedge clk);
                if (!xfer) j = j - 1;
            end
            pk_valid = 0; pk_last = 0;
            if (verbose) $display("[%0t] pk streamed ok=%0d", $time, pk_ok);
            @(negedge clk); @(negedge clk);
            start = 1; @(negedge clk); start = 0;
            fork
                begin : s_stream
                    j = 0;
                    while (j < slen && !done_seen) begin
                        sig_byte = sig_mem[2 + j]; sig_valid = 1; sig_last = (j == slen - 1);
                        #4; sx = sig_ready; @(negedge clk);
                        if (sx) j = j + 1;
                    end
                    sig_valid = 0; sig_last = 0;
                end
                begin : m_stream
                    m = 0;
                    while (m < msg_len && !done_seen) begin
                        msg_byte = msg_mem[2 + m]; msg_valid = 1; msg_last = (m == msg_len - 1);
                        #4; mx = msg_ready; @(negedge clk);
                        if (mx) m = m + 1;
                    end
                    msg_valid = 0; msg_last = 0;
                end
            join
            if (verbose) $display("[%0t] sig/msg streamed j=%0d m=%0d", $time, j, m);
            cyc = 0;
            while (!done_seen && cyc < MAX_CYC) begin @(negedge clk); cyc = cyc + 1; end
            verdict = valid_out;
            if (!done_seen) $display("  TIMEOUT");
        end
    endtask

    integer pass_cnt = 0, fail_cnt = 0, v, mode, idx, total_cyc, nacc;
    reg expect_ok;
    reg [7:0] saved;

    task check;
        input integer vv, md;
        input exp;
        begin
            if (done_seen === 1'b1 && verdict === exp) pass_cnt = pass_cnt + 1;
            else begin
                fail_cnt = fail_cnt + 1;
                $display("FAIL vec=%0d mode=%0d expected=%0d got=%0d done=%0d", vv, md, exp, verdict, done_seen);
            end
        end
    endtask

    initial begin
        repeat (4) @(posedge clk); rst_n = 1; repeat (4) @(posedge clk);
        total_cyc = 0; nacc = 0;
        for (v = FIRST; v <= LAST; v = v + 1) begin
            load_vector(v);
            // mode 0: official vector
            run_once(sig_len); check(v, 0, 1'b1);
            total_cyc = total_cyc + cyc; nacc = nacc + 1;
            // mode 1: compressed-s2 bit flip
            idx = 2 + 41 + ((v * 37) % (sig_len - 41));
            saved = sig_mem[idx]; sig_mem[idx] = saved ^ (8'h01 << (v % 8));
            run_once(sig_len); check(v, 1, 1'b0); sig_mem[idx] = saved;
            // mode 2: nonce bit flip
            idx = 2 + 1 + (v % 40);
            saved = sig_mem[idx]; sig_mem[idx] = saved ^ (8'h80 >> (v % 8));
            run_once(sig_len); check(v, 2, 1'b0); sig_mem[idx] = saved;
            // mode 3: message bit flip
            idx = 2 + ((v * 13) % msg_len);
            saved = msg_mem[idx]; msg_mem[idx] = saved ^ 8'h04;
            run_once(sig_len); check(v, 3, 1'b0); msg_mem[idx] = saved;
            // mode 4: public-key bit flip (keep the coefficient < q by
            // flipping a low bit of a byte in the packed area)
            idx = 1 + ((v * 29) % 896);
            saved = pk_mem[idx]; pk_mem[idx] = saved ^ 8'h01;
            run_once(sig_len); check(v, 4, 1'b0); pk_mem[idx] = saved;
            $display("vector %0d done (msg=%0d sig=%0d bytes, accept latency %0d cycles after streams)", v, msg_len, sig_len, cyc);
        end

        load_vector(FIRST);
        run_once(sig_len - 1); check(FIRST, 5, 1'b0);              // truncated
        sig_mem[2 + sig_len] = 8'h00;
        run_once(sig_len + 1); check(FIRST, 6, 1'b0);              // trailing byte
        saved = sig_mem[2]; sig_mem[2] = 8'h29;
        run_once(sig_len); check(FIRST, 7, 1'b0); sig_mem[2] = saved; // header
        saved = pk_mem[0]; pk_mem[0] = 8'h0A;
        run_once(sig_len); check(FIRST, 8, 1'b0); pk_mem[0] = saved;  // pk header
        // pk coefficient 0 = q = 12289 = 0x3001 -> bits 11 0000 0000 0001
        saved = pk_mem[1]; pk_mem[1] = 8'hC0; pk_mem[2] = (pk_mem[2] & 8'h03) | 8'h04;
        run_once(sig_len); check(FIRST, 9, 1'b0);
        load_vector(FIRST);
        pk_len = 896;
        run_once(sig_len); check(FIRST, 10, 1'b0);                 // short pk
        pk_len = 897;
        load_vector(FIRST);
        run_once(sig_len); check(FIRST, 0, 1'b1);                  // still accepts after negatives

        $display("KAT_VERIFY_RESULT vectors=%0d..%0d pass=%0d fail=%0d avg_accept_tail_cycles=%0d",
                 FIRST, LAST, pass_cnt, fail_cnt, total_cyc / nacc);
        if (fail_cnt == 0) $display("ALL PASS");
        $finish;
    end
endmodule

`timescale 1ns/1ps
// =============================================================================
// tb_sign_kat.v -- falcon_sign_nist vs. the official NIST Round-3
// falcon512-KAT.rsp. For each entry: stream sk (KAT), nonce||seed (the
// randombytes() outputs of crypto_sign, recovered with the reference DRBG),
// and the message; the produced signature 0x39||nonce||comp(s2) must equal
// the KAT signature byte for byte (KAT sm carries the same bytes with the
// 0x29 header). The testbench reads no DUT internals.
// =============================================================================
module tb_sign_kat;
    parameter integer FIRST = 0;
    parameter integer LAST  = 0;
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0, start = 0;
    reg [7:0] sk_byte = 0, rnd_byte = 0, msg_byte = 0;
    reg sk_valid = 0, rnd_valid = 0, msg_valid = 0, msg_last = 0, sig_ready = 1;
    wire sk_ready, rnd_ready, msg_ready, done, ok, busy, sig_valid, sig_last;
    wire [3:0] err; wire [7:0] attempts, sig_byte; wire [10:0] sig_len;
    falcon_sign_nist dut (.clk(clk), .rst_n(rst_n), .start(start), .done(done), .ok(ok), .err(err),
        .attempts(attempts), .busy(busy),
        .sk_byte(sk_byte), .sk_valid(sk_valid), .sk_ready(sk_ready),
        .rnd_byte(rnd_byte), .rnd_valid(rnd_valid), .rnd_ready(rnd_ready),
        .msg_byte(msg_byte), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready),
        .sig_byte(sig_byte), .sig_valid(sig_valid), .sig_last(sig_last), .sig_ready(sig_ready),
        .sig_len(sig_len));

    reg [7:0] sk_mem [0:1280], rnd_mem [0:87], msg_mem [0:4097], exp_mem [0:1023], got [0:1023];
    integer exp_len, msg_len, nout;
    reg [8*64-1:0] fname;
    always @(posedge clk) if (sig_valid && sig_ready) begin got[nout] <= sig_byte; nout <= nout + 1; end

    integer v, j, pass_cnt, fail_cnt, mism, t0, cyc;
`ifdef CT_MON
    // Constant-time monitor (reads DUT internals; enabled with -d CT_MON).
    // Per signature: cycles in states whose length depends only on public or
    // I/O data (sk/nonce/seed/msg input, HashToPoint, compression, output),
    // the remaining "secret-path" cycles, and the SamplerZ attempt count.
    integer m_pub, m_sec, m_smp, ctf, m_fphi;
    reg [8*64-1:0] ctname;
    initial begin $sformat(ctname, "build/xsim/ct_sign_%0d.txt", FIRST); ctf = $fopen(ctname, "w"); end
    always @(posedge clk) if (rst_n && dut.u_core.st != 0) begin
        case (dut.u_core.st)
            1, 4, 5, 6, 7, 17, 18, 19, 22: m_pub = m_pub + 1;   // S_SK S_NONCE S_HASH S_SEED S_SEEDW S_COMP S_COMPB S_OUT S_CSET
            default: m_sec = m_sec + 1;
        endcase
        if (dut.u_core.u_smp.rng_u64) m_smp = m_smp + 1;
        if (dut.u_fpc.u_eng.m_we && dut.u_fpc.u_eng.m_addr > m_fphi) m_fphi = dut.u_fpc.u_eng.m_addr;
    end
    initial m_fphi = 0;

`endif
    reg x;
    initial begin
        pass_cnt = 0; fail_cnt = 0; nout = 0;
        repeat (4) @(negedge clk); rst_n = 1; repeat (2) @(negedge clk);
        for (v = FIRST; v <= LAST; v = v + 1) begin
            $sformat(fname, "sim/kat/v%02d_sk.mem", v);  $readmemh(fname, sk_mem);
            $sformat(fname, "sim/kat/v%02d_rnd.mem", v); $readmemh(fname, rnd_mem);
            $sformat(fname, "sim/kat/v%02d_msg.mem", v); $readmemh(fname, msg_mem);
            $sformat(fname, "sim/kat/v%02d_sig.mem", v); $readmemh(fname, exp_mem);
            exp_len = {exp_mem[0], exp_mem[1]};
            msg_len = {msg_mem[0], msg_mem[1]};
            nout = 0;
            t0 = $time;
`ifdef CT_MON
            m_pub = 0; m_sec = 0; m_smp = 0;
`endif
            @(negedge clk); start = 1; @(negedge clk); start = 0;
            for (j = 0; j < 1281; j = j + 1) begin
                sk_byte = sk_mem[j]; sk_valid = 1; #4; x = sk_ready; @(negedge clk); if (!x) j = j - 1;
            end
            sk_valid = 0;
            for (j = 0; j < 40; j = j + 1) begin
                rnd_byte = rnd_mem[j]; rnd_valid = 1; #4; x = rnd_ready; @(negedge clk); if (!x) j = j - 1;
            end
            rnd_valid = 0;
            for (j = 0; j < msg_len; j = j + 1) begin
                msg_byte = msg_mem[2 + j]; msg_valid = 1; msg_last = (j == msg_len - 1);
                #4; x = msg_ready; @(negedge clk); if (!x) j = j - 1;
            end
            msg_valid = 0; msg_last = 0;
            for (j = 40; j < 88; j = j + 1) begin
                rnd_byte = rnd_mem[j]; rnd_valid = 1; #4; x = rnd_ready; @(negedge clk); if (!x) j = j - 1;
            end
            rnd_valid = 0;
            while (!done) @(negedge clk);
            cyc = ($time - t0) / 10;
`ifdef CT_MON
            $fwrite(ctf, "%0d %0d %0d %0d %0d %0d\n", v, attempts, m_pub, m_sec, m_smp, dut.u_core.u_prng.stall_cnt);
`endif
            @(negedge clk);
            mism = 0;
            for (j = 0; j < exp_len; j = j + 1) if (got[j] !== exp_mem[2 + j]) mism = mism + 1;
            if (ok && nout == exp_len && mism == 0) begin
                pass_cnt = pass_cnt + 1;
                $display("KAT %0d: PASS  sig=%0d bytes, attempts=%0d, %0d cycles", v, nout, attempts, cyc);
            end else begin
                fail_cnt = fail_cnt + 1;
                $display("KAT %0d: FAIL  ok=%0d err=%0d len=%0d/%0d mismatching bytes=%0d attempts=%0d",
                         v, ok, err, nout, exp_len, mism, attempts);
            end
        end
`ifdef CT_MON
        $display("CT_MON fp RAM highest written word = %0d", m_fphi);
`endif
        $display("SIGN_KAT_RESULT vectors=%0d..%0d pass=%0d fail=%0d", FIRST, LAST, pass_cnt, fail_cnt);
        if (fail_cnt == 0) $display("ALL PASS");
        $finish;
    end
endmodule

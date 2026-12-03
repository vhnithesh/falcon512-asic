`timescale 1ns/1ps
// tb_cw305_verify.v -- drives cw305_falcon_verify_top through its EBI register
// interface (multi-cycle write strobes) with KAT entry FIRST: accept, then a
// tampered message must reject.
module tb_cw305_verify;
    reg clk = 0; always #5 clk = ~clk;
    reg [20:0] addr = 0; reg rdn = 1, wrn = 1, cen = 1; reg [7:0] dout = 0; reg drive = 0;
    wire [7:0] data = drive ? dout : 8'bz;
    wire led1, led2, led3, trig, tclk;
    cw305_falcon_verify_top dut (.usb_clk(clk), .usb_data(data), .usb_addr(addr), .usb_rdn(rdn),
        .usb_wrn(wrn), .usb_cen(cen), .usb_trigger(1'b0), .j16_sel(1'b0), .k16_sel(1'b0),
        .k15_sel(1'b0), .l14_sel(1'b0), .pushbutton(1'b1), .led1(led1), .led2(led2), .led3(led3),
        .pll_clk1(1'b0), .tio_trigger(trig), .tio_clkout(tclk), .tio_clkin(1'b0));

    task wrb(input [6:0] r, input [6:0] b, input [7:0] v); begin
        @(negedge clk); addr = {7'd0, r, b}; dout = v; drive = 1; cen = 0; wrn = 0;
        repeat (3) @(negedge clk); wrn = 1; cen = 1; @(negedge clk); drive = 0; end endtask
    task rdb(input [6:0] r, input [6:0] b, output [7:0] v); begin
        @(negedge clk); addr = {7'd0, r, b}; cen = 0; rdn = 0;
        repeat (4) @(negedge clk); v = data; rdn = 1; cen = 1; @(negedge clk); end endtask

    reg [7:0] pk_mem [0:896]; reg [7:0] sig_mem [0:1023]; reg [7:0] msg_mem [0:4097];
    integer FIRST, i, sl, ml, pass; reg [7:0] v, s0; reg [255:0] fn;
    task load(input integer which, input integer n); integer k; begin
        for (k = 0; k < n; k = k + 1) begin
            if (k % 128 == 0) wrb(2, 0, k / 128);
            wrb(4 + which, k % 128, which == 0 ? pk_mem[k] : which == 1 ? sig_mem[2 + k] : msg_mem[2 + k]);
        end end endtask
    task run(output [7:0] st); integer t; begin
        wrb(1, 1, 8'h01);
        st = 0; t = 0;
        while (!st[0] && t < 200000) begin rdb(7, 0, st); t = t + 1; end
    end endtask
    initial begin
        if (!$value$plusargs("FIRST=%d", FIRST)) FIRST = 0;
        $sformat(fn, "sim/kat/v%02d_pk.mem", FIRST);  $readmemh(fn, pk_mem);
        $sformat(fn, "sim/kat/v%02d_sig.mem", FIRST); $readmemh(fn, sig_mem);
        $sformat(fn, "sim/kat/v%02d_msg.mem", FIRST); $readmemh(fn, msg_mem);
        sl = {sig_mem[0], sig_mem[1]}; ml = {msg_mem[0], msg_mem[1]}; pass = 0;
        repeat (5) @(negedge clk);
        rdb(0, 0, v); $display("ID0=%c", v);
        wrb(1, 0, 0);                                  // release reset
        wrb(3, 0, 897 & 255); wrb(3, 1, 897 >> 8); wrb(3, 2, sl & 255); wrb(3, 3, sl >> 8);
        wrb(3, 4, ml & 255); wrb(3, 5, ml >> 8);
        load(0, 897); load(1, sl); load(2, ml);
        run(v); $display("run1 status=%b (expect verdict=1)", v); if (v[3] && v[0] && !v[4]) pass = pass + 1;
        s0 = msg_mem[2]; msg_mem[2] = s0 ^ 8'h04; wrb(2, 0, 0); wrb(6, 0, msg_mem[2]);
        run(v); $display("run2 status=%b (expect verdict=0)", v); if (!v[3] && v[0] && !v[4]) pass = pass + 1;
        msg_mem[2] = s0; wrb(2, 0, 0); wrb(6, 0, msg_mem[2]);
        run(v); $display("run3 status=%b (expect verdict=1)", v); if (v[3] && v[0] && !v[4]) pass = pass + 1;
        if (pass == 3) $display("ALL PASS"); else $display("FAIL pass=%0d", pass);
        $finish;
    end
endmodule

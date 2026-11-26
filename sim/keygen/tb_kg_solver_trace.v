`timescale 1ns/1ps
// tb_kg_solver_trace.v -- kg_solver executing the solver ROM
// (keygen_prog rom) on the final (f,g) of a KAT entry; after every command
// the destination region is hashed (FNV-1a, 32-bit words for the word RAM,
// 64-bit words for the fp RAM) and compared with the C interpreter trace.
// At the end F and G must equal the reference keygen output.
module tb_kg_solver_trace;
    parameter TRACE = "sim/keygen/kg_trace_v0.txt";
    parameter ROM   = "sim/keygen/kg_rom.txt";
    parameter MAXC  = 8192;
    parameter START = 17;          // first command of the solve section
    parameter [31:0] FILLPAT = 0;   // non-zero: garbage-init RAMs (read-before-write check)
    reg clk = 0; always #5 clk = ~clk;
    reg rst_n = 0;
    reg start = 0; reg [5:0] op = 0; reg [3:0] logn = 0; reg [15:0] a = 0, b = 0, c = 0;
    reg [63:0] p0 = 0, p1 = 0;
    wire done, abort;
    wire sm_sel, sm_we; wire [8:0] sm_addr; wire [7:0] sm_wdata; reg signed [7:0] sm_rdata = 0;
    wire [2:0] int_sel; wire [9:0] int_addr; reg [63:0] int_data = 0;
    kg_solver dut (.clk(clk), .rst_n(rst_n), .start(start), .op(op), .logn(logn), .a(a), .b(b), .c(c),
        .p0(p0), .p1(p1), .done(done), .abort(abort),
        .sm_sel(sm_sel), .sm_addr(sm_addr), .sm_rdata(sm_rdata), .sm_we(sm_we), .sm_wdata(sm_wdata),
        .int_sel(int_sel), .int_addr(int_addr), .int_data(int_data));

    reg signed [7:0] kf [0:511], kg [0:511], eF [0:511], eG [0:511], oF [0:511], oG [0:511];
    always @(posedge clk) begin
        sm_rdata <= sm_sel ? kg[sm_addr] : kf[sm_addr];
        if (sm_we) begin if (sm_sel) oG[sm_addr] <= sm_wdata; else oF[sm_addr] <= sm_wdata; end
        int_data <= (int_sel == 3'd1) ? {{56{kg[int_addr[8:0]][7]}}, kg[int_addr[8:0]]}
                                      : {{56{kf[int_addr[8:0]][7]}}, kf[int_addr[8:0]]};
    end

    reg [5:0]  r_op [0:MAXC-1]; reg [3:0] r_lg [0:MAXC-1]; reg [15:0] r_a [0:MAXC-1], r_b [0:MAXC-1], r_c [0:MAXC-1];
    reg [63:0] r_p0 [0:MAXC-1], r_p1 [0:MAXC-1];
    integer nrom;

    function [63:0] hz; input integer lo, len; integer i; reg [63:0] h;
        begin h = 64'd1469598103934665603;
            for (i = 0; i < len; i = i + 1) begin h = h ^ {32'd0, dut.u_core.u_z.ram[lo + i]}; h = h * 64'd1099511628211; end
            hz = h; end
    endfunction
    function [63:0] hf; input integer lo, len; integer i; reg [63:0] h;
        begin h = 64'd1469598103934665603;
            for (i = 0; i < len; i = i + 1) begin h = h ^ dut.u_fpc.u_eng.ram[lo + i]; h = h * 64'd1099511628211; end
            hf = h; end
    endfunction

    integer fd, rc, i, n, v0, v1, v2, v3, kpc, kfp, klo, klen, fails, mF, t0, cyc, aborted;
    reg [63:0] kh, gh;
    // per-op profile (port-level): commands and cycles from start to done
    integer hp_n [0:63], hp_c [0:63], hq, tq;
    initial for (hq = 0; hq < 64; hq = hq + 1) begin hp_n[hq] = 0; hp_c[hq] = 0; end
    reg [8*8-1:0] tag;
    initial begin
        fails = 0; n = 0; aborted = 0;
        fd = $fopen(ROM, "r"); nrom = 0;
        while (!$feof(fd)) begin
            rc = $fscanf(fd, "%h %h %h %h %h %h %h\n", v0, v1, r_a[nrom], r_b[nrom], r_c[nrom], r_p0[nrom], r_p1[nrom]);
            if (rc == 7) begin r_op[nrom] = v0; r_lg[nrom] = v1; nrom = nrom + 1; end
        end
        $fclose(fd);
        fd = $fopen(TRACE, "r");
        for (i = 0; i < 512; i = i + 1) begin
            rc = $fscanf(fd, "%s %d %d %d %d\n", tag, v0, v1, v2, v3);
            kf[i] = v0; kg[i] = v1; eF[i] = v2; eG[i] = v3;
        end
        // zero-init the RAMs like the C interpreter (memset before each solve)
        for (i = 0; i < 32768; i = i + 1) dut.u_core.u_z.ram[i] = (FILLPAT == 0) ? 32'd0 : FILLPAT;
        for (i = 0; i < 8192; i = i + 1) dut.u_fpc.u_eng.ram[i] = (FILLPAT == 0) ? 64'd0 : {FILLPAT, FILLPAT};
        repeat (3) @(negedge clk); rst_n = 1; @(negedge clk);
        t0 = $time;
        for (i = START; i < nrom && !aborted; i = i + 1) begin
            op = r_op[i]; logn = r_lg[i]; a = r_a[i]; b = r_b[i]; c = r_c[i]; p0 = r_p0[i]; p1 = r_p1[i];
            start = 1; tq = $time; @(negedge clk); start = 0;
`ifdef TB_DEBUG
            $display("[%0t] start cmd %0d op %0d logn %0d", $time, i, op, logn);
`endif
            while (!done) @(negedge clk);
            hp_n[op] = hp_n[op] + 1; hp_c[op] = hp_c[op] + ($time - tq) / 10;
            if (abort) begin $display("ABORT at command %0d (op %0d)", i, op); aborted = 1; end
            @(negedge clk);
            if (r_op[i] != 63) begin
                rc = $fscanf(fd, "%s %d %d %d %d %h\n", tag, kpc, kfp, klo, klen, kh);
                gh = (klen == 0) ? 64'd0 : (kfp ? hf(klo, klen) : hz(klo, klen));
                n = n + 1;
                if (gh !== kh || kpc != i) begin
                    fails = fails + 1;
                    if (fails <= 5) $display("FAIL cmd %0d op=%0d logn=%0d a=%0d b=%0d c=%0d p0=%h p1=%h: hash %h exp %h (trace pc %0d)",
                                             i, op, logn, a, b, c, p0, p1, gh, kh, kpc);
                    if (fails == 5) begin $display("stopping"); i = nrom; end
                end
                if (i % 250 == 0) $display("[%0t] cmd %0d op %0d  fails=%0d  cycles=%0d", $time, i, op, fails, ($time - t0) / 10);
            end
        end
        cyc = ($time - t0) / 10;
        mF = 0;
        for (i = 0; i < 512; i = i + 1) if (oF[i] !== eF[i] || oG[i] !== eG[i]) mF = mF + 1;
        for (hq = 0; hq < 64; hq = hq + 1) if (hp_n[hq] != 0)
            $display("PROFILE op=%0d cmds=%0d cycles=%0d", hq, hp_n[hq], hp_c[hq]);
        $display("KG_SOLVER_TRACE_RESULT commands=%0d fail=%0d aborted=%0d FG_mismatch=%0d cycles=%0d", n, fails, aborted, mF, cyc);
        if (fails == 0 && !aborted && mF == 0) $display("ALL PASS");
        $finish;
    end
endmodule

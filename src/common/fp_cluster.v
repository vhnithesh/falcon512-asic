`timescale 1ns/1ps
// =============================================================================
// fp_cluster.v -- the shared floating-point datapath: fpoly_engine (FFT-domain
// kernels + its fp RAM) and the fpr_alu it drives. A second ALU requester
// ("aux": the SamplerZ in signing, the bridge kernels in keygen) shares the
// same ALU and has priority, exactly as in the original per-block designs.
// =============================================================================
module fp_cluster #(
    parameter AW = 13
)(
    input  wire          clk,
    input  wire          rst_n,
    // fpoly_engine command
    input  wire          cmd_start,
    input  wire [4:0]    cmd_kernel,
    input  wire [3:0]    cmd_logn,
    input  wire [AW-1:0] cmd_a, cmd_b, cmd_c,
    input  wire [63:0]   cmd_k,
    input  wire          cmd_rev,
    output wire          cmd_done,
    output wire          busy,
    // fp RAM external port (idle only)
    input  wire [AW-1:0] ext_addr,
    input  wire [63:0]   ext_wdata,
    input  wire          ext_we,
    output wire [63:0]   ext_rdata,
    // small-integer source read port
    output wire [2:0]    int_sel,
    output wire [9:0]    int_addr,
    input  wire [63:0]   int_data,
    // sampler port of the engine
    output wire          smp_start,
    output wire [63:0]   smp_mu,
    output wire [63:0]   smp_isig,
    input  wire          smp_done,
    input  wire [31:0]   smp_z,
    // aux ALU requester (priority)
    input  wire          aux_start,
    input  wire [3:0]    aux_op,
    input  wire [63:0]   aux_a,
    input  wire [63:0]   aux_b,
    // ALU result (to the engine and the aux requester)
    output wire          alu_done,
    output wire [63:0]   alu_y
);
    wire e_as; wire [3:0] e_op; wire [63:0] e_a, e_b;
    fpr_alu u_alu (.clk(clk), .rst_n(rst_n), .start(e_as | aux_start), .op(aux_start ? aux_op : e_op),
        .a(aux_start ? aux_a : e_a), .b(aux_start ? aux_b : e_b), .done(alu_done), .y(alu_y));
    fpoly_engine #(.AW(AW)) u_eng (.clk(clk), .rst_n(rst_n),
        .cmd_start(cmd_start), .cmd_kernel(cmd_kernel), .cmd_logn(cmd_logn),
        .cmd_a(cmd_a), .cmd_b(cmd_b), .cmd_c(cmd_c), .cmd_k(cmd_k), .cmd_rev(cmd_rev),
        .cmd_done(cmd_done), .busy(busy),
        .ext_addr(ext_addr), .ext_wdata(ext_wdata), .ext_we(ext_we), .ext_rdata(ext_rdata),
        .int_sel(int_sel), .int_addr(int_addr), .int_data(int_data),
        .alu_start(e_as), .alu_op(e_op), .alu_a(e_a), .alu_b(e_b), .alu_done(alu_done), .alu_y(alu_y),
        .smp_start(smp_start), .smp_mu(smp_mu), .smp_isig(smp_isig), .smp_done(smp_done), .smp_z(smp_z));
endmodule

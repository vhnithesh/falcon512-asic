`timescale 1ns/1ps
// =============================================================================
// compute_h.v -- Falcon public key h = g / f mod (q, x^512+1)
// (reference vrfy.c Zf(compute_public)); ok = 0 if some NTT(f) coefficient is
// zero (f not invertible mod q) -- keygen then draws a new (f, g).
// f/g read port: sel 0 = f, 1 = g, 1-cycle latency. h written via h_* port.
// =============================================================================
module compute_h_core (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output reg         done,
    output reg         ok,
    output reg         rd_sel,
    output reg  [8:0]  rd_addr,
    input  wire signed [7:0] rd_data,
    output reg  [8:0]  h_addr,
    output reg  [13:0] h_data,
    output reg         h_we,
    // shared ntt_engine (see ntt_engine.v)
    output reg  [1:0]  ncmd,
    output reg         nstart,
    input  wire        ndone,
    input  wire        nbusy,
    output reg         esel,
    output reg  [8:0]  eaddr,
    output reg  [13:0] ewdata,
    output reg         ewe,
    input  wire [13:0] erdata
);
    localparam Q = 12289;

    function [13:0] mulq; input [13:0] a, b; reg [27:0] p; begin p = a * b; mulq = p % Q; end endfunction

    localparam S_IDLE=0, S_LOAD=1, S_LOADW=2, S_LOADWR=3, S_NTT=4, S_NTTW=5, S_INV=6, S_INVW=7,
               S_POW=8, S_INVWR=9, S_OUT=10, S_OUTW=11, S_FIN=12;
    reg [3:0]  st;
    reg [1:0]  phase;     // 0: NTT(f) -> invert into B ; 1: NTT(g) ; 2: PWM ; 3: INV
    reg [9:0]  i;
    reg [1:0]  wcnt;
    reg [13:0] acc, base, e;
    reg [27:0] pa, pb; reg [14:0] ta, tb; reg [1:0] pst;
    localparam [26:0] BM = 27'd89471204;            // floor(2^40 / 12289)

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE; done <= 0; ok <= 0; rd_sel <= 0; rd_addr <= 0; h_addr <= 0; h_data <= 0; h_we <= 0;
            ncmd <= 0; nstart <= 0; esel <= 0; eaddr <= 0; ewdata <= 0; ewe <= 0;
            phase <= 0; i <= 0; wcnt <= 0; acc <= 0; base <= 0; e <= 0; pa <= 0; pb <= 0; ta <= 0; tb <= 0; pst <= 0;
        end else begin
            done <= 0; nstart <= 0; ewe <= 0; h_we <= 0;
            case (st)
            S_IDLE: if (start) begin ok <= 1'b1; phase <= 0; rd_sel <= 1'b0; i <= 0; st <= S_LOAD; end
            S_LOAD: begin rd_addr <= i[8:0]; st <= S_LOADW; end
            S_LOADW: st <= S_LOADWR;
            S_LOADWR: begin
                esel <= 1'b0; eaddr <= i[8:0];
                ewdata <= rd_data[7] ? (Q + {{6{rd_data[7]}}, rd_data}) : {6'd0, rd_data};
                ewe <= 1'b1;
                if (i == 511) begin i <= 0; st <= S_NTT; end else begin i <= i + 1; st <= S_LOAD; end
            end
            S_NTT: begin ncmd <= 2'd0; nstart <= 1'b1; st <= S_NTTW; end
            S_NTTW: if (!nstart && ndone) begin
                i <= 0;
                case (phase)
                    2'd0: st <= S_INV;
                    2'd1: begin ncmd <= 2'd2; nstart <= 1'b1; phase <= 2'd2; st <= S_NTTW; end
                    2'd2: begin ncmd <= 2'd1; nstart <= 1'b1; phase <= 2'd3; st <= S_NTTW; end
                    default: st <= S_OUT;
                endcase
            end
            S_INV: begin esel <= 1'b0; eaddr <= i[8:0]; wcnt <= 0; st <= S_INVW; end
            S_INVW: begin
                wcnt <= wcnt + 1;
                if (wcnt == 1) begin
                    if (erdata == 0) ok <= 1'b0;
                    base <= erdata; acc <= 14'd1; e <= 14'd12287; pst <= 0; st <= S_POW;
                end
            end
            // square-and-multiply, 3 registered steps per bit (Barrett, m = floor(2^40/q))
            S_POW: if (e == 0) st <= S_INVWR;
                   else case (pst)
                   2'd0: begin pa <= acc * base; pb <= base * base; pst <= 2'd1; end
                   2'd1: begin ta <= ({27'd0, pa} * {28'd0, BM}) >> 40; tb <= ({27'd0, pb} * {28'd0, BM}) >> 40; pst <= 2'd2; end
                   default: begin : red
                       reg [27:0] ra, rb;
                       ra = pa - ta * Q; if (ra >= Q) ra = ra - Q;
                       rb = pb - tb * Q; if (rb >= Q) rb = rb - Q;
                       if (e[0]) acc <= ra[13:0];
                       base <= rb[13:0];
                       e <= e >> 1; pst <= 2'd0;
                   end
                   endcase
            S_INVWR: begin
                esel <= 1'b1; eaddr <= i[8:0]; ewdata <= acc; ewe <= 1'b1;
                if (i == 511) begin i <= 0; phase <= 2'd1; rd_sel <= 1'b1; st <= S_LOAD; end
                else begin i <= i + 1; st <= S_INV; end
            end
            S_OUT: begin esel <= 1'b0; eaddr <= i[8:0]; wcnt <= 0; st <= S_OUTW; end
            S_OUTW: begin
                wcnt <= wcnt + 1;
                if (wcnt == 1) begin
                    h_addr <= i[8:0]; h_data <= erdata; h_we <= 1'b1;
                    if (i == 511) st <= S_FIN; else begin i <= i + 1; st <= S_OUT; end
                end
            end
            S_FIN: begin done <= 1'b1; st <= S_IDLE; end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

// compute_h: compute_h_core + its own ntt_engine (stand-alone use and per-block testbenches;
// the unified top shares one ntt_engine instead)
module compute_h (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output wire        done,
    output wire        ok,
    output wire        rd_sel,
    output wire [8:0]  rd_addr,
    input  wire signed [7:0] rd_data,
    output wire [8:0]  h_addr,
    output wire [13:0] h_data,
    output wire        h_we
);
    wire [1:0] ncmd; wire nstart, ndone, nbusy, esel, ewe; wire [8:0] eaddr; wire [13:0] ewdata, erdata;
    compute_h_core u_core (.clk(clk), .rst_n(rst_n), .start(start), .done(done), .ok(ok), .rd_sel(rd_sel), .rd_addr(rd_addr), .rd_data(rd_data), .h_addr(h_addr), .h_data(h_data), .h_we(h_we),
        .ncmd(ncmd), .nstart(nstart), .ndone(ndone), .nbusy(nbusy), .esel(esel), .eaddr(eaddr),
        .ewdata(ewdata), .ewe(ewe), .erdata(erdata));
    ntt_engine #(.LOGN(9)) u_ntt (.clk(clk), .rst_n(rst_n), .cmd(ncmd), .start(nstart),
        .done(ndone), .busy(nbusy), .ext_sel(esel), .ext_addr(eaddr), .ext_wdata(ewdata),
        .ext_we(ewe), .ext_rdata(erdata));
endmodule

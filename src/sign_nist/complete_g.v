`timescale 1ns/1ps
// =============================================================================
// complete_g.v -- recompute G from (f, g, F):  G = g*F / f  mod (q, x^n+1)
// (reference vrfy.c Zf(complete_private)), then centre each coefficient
// (w -= q if w >= q/2) and require |G| <= 127.
// Uses the project's verified ntt_engine (FWD/PWM/INV give the exact
// negacyclic product mod q). ok=0 if some NTT(f) coefficient is zero or a
// coefficient of G is out of range.
// The caller provides f, g, F through a read port (sel 0=f, 1=g, 2=F;
// 1-cycle latency) and receives G through a write port.
// =============================================================================
module complete_g_core (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output reg         done,
    output reg         ok,
    output reg  [1:0]  rd_sel,
    output reg  [8:0]  rd_addr,
    input  wire signed [7:0] rd_data,
    output reg  [8:0]  g_addr,
    output reg  signed [7:0] g_data,
    output reg         g_we,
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

    reg [13:0] tbuf [0:511];
    // RAM-mapped: registered write port, registered read at i
    reg        tbwe; reg [8:0] tbwa; reg [13:0] tbwd, rtb;
    reg [9:0]  i;
    always @(posedge clk) begin
        if (tbwe) tbuf[tbwa] <= tbwd;
        rtb <= tbuf[i[8:0]];
    end
    reg [4:0]  st, ret;
    reg [1:0]  wcnt;
    reg [13:0] x, acc, base;
    reg [27:0] pa, pb; reg [14:0] ta, tb; reg [1:0] pst;
    localparam [26:0] BM = 27'd89471204;            // floor(2^40 / 12289)
    reg [13:0] e;            // exponent bits remaining (q-2 = 12287)
    reg [3:0]  ebit;

    function [13:0] mulq; input [13:0] a, b; reg [27:0] p; begin p = a * b; mulq = p % Q; end endfunction

    localparam S_IDLE=0, S_LOAD=1, S_LOADW=2, S_LOADWR=3, S_NTT=4, S_NTTW=5,
               S_CPAB=6, S_CPABW=7, S_CPABWR=8, S_SAVE=9, S_SAVEW=10, S_INV=11,
               S_INVW=12, S_POW=13, S_INVWR=14, S_REST=15, S_RESTWR=16, S_OUT=17,
               S_OUTW=18, S_OUTWR=19, S_FIN=20;
    reg [2:0] phase;   // sequencing of the whole computation

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_IDLE; done <= 0; ok <= 0; rd_sel <= 0; rd_addr <= 0; g_addr <= 0; g_data <= 0;
            g_we <= 0; ncmd <= 0; nstart <= 0; esel <= 0; eaddr <= 0; ewdata <= 0; ewe <= 0;
            tbwe <= 0; tbwa <= 0; tbwd <= 0;
            i <= 0; wcnt <= 0; x <= 0; acc <= 0; base <= 0; e <= 0; pa <= 0; pb <= 0; ta <= 0; tb <= 0; pst <= 0; ebit <= 0; phase <= 0; ret <= 0;
        end else begin
            done <= 0; nstart <= 0; ewe <= 0; g_we <= 0; tbwe <= 0;
            case (st)
            S_IDLE: if (start) begin ok <= 1'b1; phase <= 0; rd_sel <= 2'd2; i <= 0; st <= S_LOAD; end
            // ---- load small poly rd_sel into RAM A (mod q)
            S_LOAD: begin rd_addr <= i[8:0]; st <= S_LOADW; end
            S_LOADW: st <= S_LOADWR;
            S_LOADWR: begin
                esel <= 1'b0; eaddr <= i[8:0];
                ewdata <= rd_data[7] ? (Q + {{6{rd_data[7]}}, rd_data}) : {6'd0, rd_data};
                ewe <= 1'b1;
                if (i == 511) begin i <= 0; st <= S_NTT; end
                else begin i <= i + 1; st <= S_LOAD; end
            end
            S_NTT: begin ncmd <= 2'd0; nstart <= 1'b1; st <= S_NTTW; end
            S_NTTW: if (!nstart && ndone) begin
                i <= 0;
                case (phase)
                    3'd0: st <= S_CPAB;                       // NTT(F) -> B
                    3'd1: begin ncmd <= 2'd2; nstart <= 1'b1; phase <= 3'd2; st <= S_NTTW; end // PWM
                    3'd2: st <= S_SAVE;                       // A = NTT(g)NTT(F) -> tbuf
                    3'd3: st <= S_INV;                        // A = NTT(f): invert into B
                    3'd4: begin ncmd <= 2'd1; nstart <= 1'b1; phase <= 3'd5; st <= S_NTTW; end // INV
                    default: st <= S_OUT;
                endcase
            end
            // copy A -> B
            S_CPAB: begin esel <= 1'b0; eaddr <= i[8:0]; st <= S_CPABW; wcnt <= 0; end
            S_CPABW: begin wcnt <= wcnt + 1; if (wcnt == 1) st <= S_CPABWR; end
            S_CPABWR: begin
                esel <= 1'b1; eaddr <= i[8:0]; ewdata <= erdata; ewe <= 1'b1;
                if (i == 511) begin phase <= 3'd1; rd_sel <= 2'd1; i <= 0; st <= S_LOAD; end
                else begin i <= i + 1; st <= S_CPAB; end
            end
            // A -> tbuf
            S_SAVE: begin esel <= 1'b0; eaddr <= i[8:0]; wcnt <= 0; st <= S_SAVEW; end
            S_SAVEW: begin
                wcnt <= wcnt + 1;
                if (wcnt == 1) begin
                    tbwe <= 1'b1; tbwa <= i[8:0]; tbwd <= erdata;
                    if (i == 511) begin phase <= 3'd3; rd_sel <= 2'd0; i <= 0; st <= S_LOAD; end
                    else begin i <= i + 1; st <= S_SAVE; end
                end
            end
            // B[i] = A[i]^-1 (Fermat, q-2 = 12287)
            S_INV: begin esel <= 1'b0; eaddr <= i[8:0]; wcnt <= 0; st <= S_INVW; end
            S_INVW: begin
                wcnt <= wcnt + 1;
                if (wcnt == 1) begin
                    if (erdata == 0) ok <= 1'b0;
                    base <= erdata; acc <= 14'd1; e <= 14'd12287; pst <= 0; st <= S_POW;
                end
            end
            // square-and-multiply, 3 registered steps per exponent bit:
            // products | Barrett quotient (m = floor(2^40/q)) | subtract + correct
            S_POW: begin
                if (e == 0) st <= S_INVWR;
                else begin
                    case (pst)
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
                end
            end
            S_INVWR: begin
                esel <= 1'b1; eaddr <= i[8:0]; ewdata <= acc; ewe <= 1'b1;
                if (i == 511) begin i <= 0; st <= S_REST; end
                else begin i <= i + 1; st <= S_INV; end
            end
            // tbuf -> A, then PWM, INV
            S_REST: begin             // writes element i-1 (rtb = tbuf[i-1]), i = 0..512
                if (i != 0) begin esel <= 1'b0; eaddr <= i[8:0] - 9'd1; ewdata <= rtb; ewe <= 1'b1; end
                if (i == 512) begin i <= 0; st <= S_RESTWR; end
                else i <= i + 1;
            end
            S_RESTWR: begin ncmd <= 2'd2; nstart <= 1'b1; phase <= 3'd4; st <= S_NTTW; end
            // read result, centre, range check, write G
            S_OUT: begin esel <= 1'b0; eaddr <= i[8:0]; wcnt <= 0; st <= S_OUTW; end
            S_OUTW: begin
                wcnt <= wcnt + 1;
                if (wcnt == 1) begin : centre
                    integer w;
                    w = erdata;
                    if (w >= (Q >> 1)) w = w - Q;
                    if (w < -127 || w > 127) ok <= 1'b0;
                    g_addr <= i[8:0]; g_data <= w[7:0]; g_we <= 1'b1;
                    if (i == 511) st <= S_FIN;
                    else begin i <= i + 1; st <= S_OUT; end
                end
            end
            S_FIN: begin done <= 1'b1; st <= S_IDLE; end
            default: st <= S_IDLE;
            endcase
        end
    end
endmodule

// complete_g: complete_g_core + its own ntt_engine (stand-alone use and per-block testbenches;
// the unified top shares one ntt_engine instead)
module complete_g (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        start,
    output wire        done,
    output wire        ok,
    output wire [1:0]  rd_sel,
    output wire [8:0]  rd_addr,
    input  wire signed [7:0] rd_data,
    output wire [8:0]  g_addr,
    output wire signed [7:0] g_data,
    output wire        g_we
);
    wire [1:0] ncmd; wire nstart, ndone, nbusy, esel, ewe; wire [8:0] eaddr; wire [13:0] ewdata, erdata;
    complete_g_core u_core (.clk(clk), .rst_n(rst_n), .start(start), .done(done), .ok(ok), .rd_sel(rd_sel), .rd_addr(rd_addr), .rd_data(rd_data), .g_addr(g_addr), .g_data(g_data), .g_we(g_we),
        .ncmd(ncmd), .nstart(nstart), .ndone(ndone), .nbusy(nbusy), .esel(esel), .eaddr(eaddr),
        .ewdata(ewdata), .ewe(ewe), .erdata(erdata));
    ntt_engine #(.LOGN(9)) u_ntt (.clk(clk), .rst_n(rst_n), .cmd(ncmd), .start(nstart),
        .done(ndone), .busy(nbusy), .ext_sel(esel), .ext_addr(eaddr), .ext_wdata(ewdata),
        .ext_we(ewe), .ext_rdata(erdata));
endmodule

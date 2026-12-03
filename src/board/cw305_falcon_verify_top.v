`timescale 1ns/1ps
// =============================================================================
// cw305_falcon_verify_top.v -- Falcon-512 verify on the ChipWhisperer CW305-A100
//
// Single clock domain: everything runs on usb_clk (~96 MHz from the CW305 SAM3U),
// so there is no CDC. Host protocol (fpga_write/fpga_read, address = reg<<7 | byte):
//   R_ID     0  read  "FV51"
//   R_CTRL   1  write byte0: bit0 = soft reset (1 = hold), any write to byte1 = GO
//   R_PAGE   2  write byte0: buffer page (128 bytes per page)
//   R_LEN    3  write pk_len[15:0], sig_len[15:0], msg_len[15:0] (little endian)
//   R_PK     4  write buffer byte  page*128 + bytecnt   (1 KiB)
//   R_SIG    5  write buffer byte  page*128 + bytecnt   (1 KiB)
//   R_MSG    6  write buffer byte  page*128 + bytecnt   (4 KiB)
//   R_STATUS 7  read byte0 {.., timeout, verdict, pk_ok, busy, done},
//               bytes1-4 cycles start->done, bytes 5-8 total cycles (incl. pk)
// Writes are idempotent (byte address from bytecnt), so long EBI strobes are safe.
// GO streams pk (pk_start, wait pk_done), then pulses start and streams signature
// (0x39||nonce||comp) and message concurrently, as tb_verify_kat_all does.
// tio_trigger is high from start to done (Husky capture window).
// =============================================================================
`default_nettype none
module cw305_falcon_verify_top (
    input  wire        usb_clk,
    inout  wire [7:0]  usb_data,
    input  wire [20:0] usb_addr,
    input  wire        usb_rdn,
    input  wire        usb_wrn,
    input  wire        usb_cen,
    input  wire        usb_trigger,
    input  wire        j16_sel, k16_sel, k15_sel, l14_sel,
    input  wire        pushbutton,
    output wire        led1, led2, led3,
    input  wire        pll_clk1,
    output wire        tio_trigger,
    output wire        tio_clkout,
    input  wire        tio_clkin
);
    localparam [6:0] R_ID = 0, R_CTRL = 1, R_PAGE = 2, R_LEN = 3, R_PK = 4, R_SIG = 5,
                     R_MSG = 6, R_STATUS = 7;
    wire clk;
    BUFG u_bufg (.I(usb_clk), .O(clk));

    wire        isout, reg_read, reg_write, reg_addrvalid;
    wire [13:0] reg_address;
    wire [6:0]  reg_bytecnt;
    wire [7:0]  usb_dout, wdat;
    reg  [7:0]  read_data, rd_mux;
    assign usb_data = isout ? usb_dout : 8'bZ;

    cw305_usb_reg_fe #(.pADDR_WIDTH(21), .pBYTECNT_SIZE(7)) u_fe (
        .rst(!pushbutton), .usb_clk(clk), .usb_din(usb_data), .usb_dout(usb_dout),
        .usb_rdn(usb_rdn), .usb_wrn(usb_wrn), .usb_cen(usb_cen), .usb_alen(1'b0), .usb_addr(usb_addr),
        .usb_isout(isout), .reg_address(reg_address), .reg_bytecnt(reg_bytecnt), .reg_datao(wdat),
        .reg_datai(read_data), .reg_read(reg_read), .reg_write(reg_write), .reg_addrvalid(reg_addrvalid));

    // ------------------------------------------------------------ host registers
    reg        srst = 1'b1;
    reg  [4:0] page = 5'd0;
    reg [15:0] pk_len = 16'd897, sig_len = 16'd0, msg_len = 16'd0;
    reg        wr_d = 1'b0, go = 1'b0;
    wire [6:0] ra = reg_address[6:0];
    wire       wr = reg_write && reg_addrvalid && (reg_address[13:7] == 7'd0);
    always @(posedge clk) begin
        wr_d <= wr;
        go   <= wr && !wr_d && ra == R_CTRL && reg_bytecnt == 7'd1;
        if (wr) case (ra)
            R_CTRL: if (reg_bytecnt == 0) srst <= wdat[0];
            R_PAGE: if (reg_bytecnt == 0) page <= wdat[4:0];
            R_LEN: case (reg_bytecnt)
                0: pk_len[7:0]   <= wdat;  1: pk_len[15:8]  <= wdat;
                2: sig_len[7:0]  <= wdat;  3: sig_len[15:8] <= wdat;
                4: msg_len[7:0]  <= wdat;  5: msg_len[15:8] <= wdat;
                default: ;
            endcase
            default: ;
        endcase
    end
    wire [11:0] baddr = {page, reg_bytecnt};

    // ------------------------------------------------------------ buffers (BRAM)
    reg [7:0] pk_mem  [0:1023];
    reg [7:0] sig_mem [0:1023];
    reg [7:0] msg_mem [0:4095];
    reg [9:0]  pk_idx, sig_idx;
    reg [11:0] msg_idx;
    reg [7:0]  pk_q, sig_q, msg_q;
    wire pk_fire, sig_fire, msg_fire;
    always @(posedge clk) begin
        if (wr && ra == R_PK)  pk_mem[baddr[9:0]]  <= wdat;
        if (wr && ra == R_SIG) sig_mem[baddr[9:0]] <= wdat;
        if (wr && ra == R_MSG) msg_mem[baddr]      <= wdat;
    end
    // read data always equals mem[idx] (address uses the next index)
    always @(posedge clk) begin
        pk_q  <= pk_mem[pk_fire ? pk_idx + 1'b1 : pk_idx];
        sig_q <= sig_mem[sig_fire ? sig_idx + 1'b1 : sig_idx];
        msg_q <= msg_mem[msg_fire ? msg_idx + 1'b1 : msg_idx];
    end

    // ------------------------------------------------------------ DUT
    wire rst_n = !(srst || !pushbutton);
    reg  pk_start, start, pk_valid, sig_valid, msg_valid;
    wire pk_ready, pk_done, pk_ok, done, busy, valid_out, sig_ready, msg_ready;
    wire pk_last  = (pk_idx  == pk_len[9:0]  - 1'b1);
    wire sig_last = (sig_idx == sig_len[9:0] - 1'b1);
    wire msg_last = (msg_idx == msg_len[11:0] - 1'b1);
    assign pk_fire  = pk_valid  && pk_ready;
    assign sig_fire = sig_valid && sig_ready;
    assign msg_fire = msg_valid && msg_ready;

    falcon_verify_nist_top u_dut (
        .clk(clk), .rst_n(rst_n),
        .pk_start(pk_start), .pk_byte(pk_q), .pk_valid(pk_valid), .pk_last(pk_last),
        .pk_ready(pk_ready), .pk_done(pk_done), .pk_ok(pk_ok),
        .start(start), .done(done), .busy(busy), .valid_out(valid_out),
        .sig_byte(sig_q), .sig_valid(sig_valid), .sig_last(sig_last), .sig_ready(sig_ready),
        .msg_byte(msg_q), .msg_valid(msg_valid), .msg_last(msg_last), .msg_ready(msg_ready));

    // ------------------------------------------------------------ sequencer
    localparam S_IDLE = 0, S_PKS = 1, S_PK = 2, S_PKW = 3, S_ST = 4, S_RUN = 5;
    reg [2:0]  st;
    reg        r_done, r_verdict, r_tmo, r_busy;
    reg [31:0] cyc_run, cyc_all;
    reg [15:0] wd;
    always @(posedge clk) begin
        pk_start <= 1'b0; start <= 1'b0;
        if (!rst_n) begin
            st <= S_IDLE; pk_valid <= 0; sig_valid <= 0; msg_valid <= 0;
            pk_idx <= 0; sig_idx <= 0; msg_idx <= 0;
            r_done <= 0; r_verdict <= 0; r_tmo <= 0; r_busy <= 0; cyc_run <= 0; cyc_all <= 0; wd <= 0;
        end else begin
            if (pk_fire)  pk_idx  <= pk_idx + 1'b1;
            if (sig_fire) sig_idx <= sig_idx + 1'b1;
            if (msg_fire) msg_idx <= msg_idx + 1'b1;
            if (r_busy) cyc_all <= cyc_all + 1'b1;
            case (st)
            S_IDLE: if (go) begin
                pk_idx <= 0; sig_idx <= 0; msg_idx <= 0;
                r_done <= 0; r_verdict <= 0; r_tmo <= 0; r_busy <= 1; cyc_run <= 0; cyc_all <= 0;
                pk_start <= 1'b1; st <= S_PKS;
            end
            S_PKS: begin pk_valid <= (pk_len != 0); st <= S_PK; wd <= 0; end
            S_PK: if (pk_fire && pk_last) begin pk_valid <= 0; st <= S_PKW; end
            S_PKW: begin
                wd <= wd + 1'b1;
                if (pk_done || wd == 16'd4000) begin start <= 1'b1; st <= S_ST; end
            end
            S_ST: begin sig_valid <= (sig_len != 0); msg_valid <= (msg_len != 0); st <= S_RUN; end
            S_RUN: begin
                cyc_run <= cyc_run + 1'b1;
                if (sig_fire && sig_last) sig_valid <= 0;
                if (msg_fire && msg_last) msg_valid <= 0;
                if (done) begin
                    sig_valid <= 0; msg_valid <= 0;
                    r_done <= 1; r_verdict <= valid_out; r_busy <= 0; st <= S_IDLE;
                end else if (cyc_run == 32'd50_000_000) begin
                    sig_valid <= 0; msg_valid <= 0;
                    r_done <= 1; r_tmo <= 1; r_busy <= 0; st <= S_IDLE;
                end
            end
            default: st <= S_IDLE;
            endcase
        end
    end

    // ------------------------------------------------------------ readback
    wire [71:0] st_vec = {cyc_all, cyc_run, 3'd0, r_tmo, r_verdict, pk_ok, r_busy, r_done};
    always @(*) begin
        rd_mux = 8'h00;
        if (reg_addrvalid && reg_read) case (ra)
            R_ID: case (reg_bytecnt) 0: rd_mux = "F"; 1: rd_mux = "V"; 2: rd_mux = "5"; 3: rd_mux = "1";
                                    default: rd_mux = 8'h00; endcase
            R_CTRL:   rd_mux = {7'd0, srst};
            R_PAGE:   rd_mux = {3'd0, page};
            R_LEN: case (reg_bytecnt)
                0: rd_mux = pk_len[7:0];  1: rd_mux = pk_len[15:8];
                2: rd_mux = sig_len[7:0]; 3: rd_mux = sig_len[15:8];
                4: rd_mux = msg_len[7:0]; 5: rd_mux = msg_len[15:8];
                default: rd_mux = 8'h00; endcase
            R_STATUS: rd_mux = (reg_bytecnt < 9) ? st_vec[reg_bytecnt*8 +: 8] : 8'h00;
            default:  rd_mux = 8'h00;
        endcase
    end
    always @(posedge clk) read_data <= rd_mux;

    reg [25:0] hb = 0;
    always @(posedge clk) hb <= hb + 1'b1;
    assign led1 = hb[25];
    assign led2 = r_busy;
    assign led3 = r_done & r_verdict;
    assign tio_trigger = (st == S_RUN);
    assign tio_clkout  = 1'b0;
endmodule
`default_nettype wire

`timescale 1ns/1ps
// =============================================================================
// keccak_f1600.v -- Keccak-f[1600] permutation, 1 round / cycle (24 cycles)
//
// FIPS 202 state mapping: lane(x,y) = state[64*(5y+x) +: 64]; bit z of a lane
// is LSB-first in the byte stream. Plain Verilog-2001 -- lanes are addressed
// with the LANE() part-select macro; the round logic is fully combinational
// and the 24-round sequencer registers the state once per cycle.
// =============================================================================

// Combinational single round.  rc = round constant for this round.
module keccak_round (
  input  wire [1599:0] s_in,
  input  wire [63:0]   rc,
  output wire [1599:0] s_out
);
  // ---- unpack lanes ---------------------------------------------------------
  wire [63:0] A0,A1,A2,A3,A4,A5,A6,A7,A8,A9,A10,A11,A12,
              A13,A14,A15,A16,A17,A18,A19,A20,A21,A22,A23,A24;
  assign A0 =s_in[  0+:64]; assign A1 =s_in[ 64+:64]; assign A2 =s_in[128+:64];
  assign A3 =s_in[192+:64]; assign A4 =s_in[256+:64]; assign A5 =s_in[320+:64];
  assign A6 =s_in[384+:64]; assign A7 =s_in[448+:64]; assign A8 =s_in[512+:64];
  assign A9 =s_in[576+:64]; assign A10=s_in[640+:64]; assign A11=s_in[704+:64];
  assign A12=s_in[768+:64]; assign A13=s_in[832+:64]; assign A14=s_in[896+:64];
  assign A15=s_in[960+:64]; assign A16=s_in[1024+:64];assign A17=s_in[1088+:64];
  assign A18=s_in[1152+:64];assign A19=s_in[1216+:64];assign A20=s_in[1280+:64];
  assign A21=s_in[1344+:64];assign A22=s_in[1408+:64];assign A23=s_in[1472+:64];
  assign A24=s_in[1536+:64];

  // ---- theta ----------------------------------------------------------------
  wire [63:0] C0 = A0 ^ A5 ^ A10 ^ A15 ^ A20;
  wire [63:0] C1 = A1 ^ A6 ^ A11 ^ A16 ^ A21;
  wire [63:0] C2 = A2 ^ A7 ^ A12 ^ A17 ^ A22;
  wire [63:0] C3 = A3 ^ A8 ^ A13 ^ A18 ^ A23;
  wire [63:0] C4 = A4 ^ A9 ^ A14 ^ A19 ^ A24;
  wire [63:0] D0 = C4 ^ {C1[62:0], C1[63]};
  wire [63:0] D1 = C0 ^ {C2[62:0], C2[63]};
  wire [63:0] D2 = C1 ^ {C3[62:0], C3[63]};
  wire [63:0] D3 = C2 ^ {C4[62:0], C4[63]};
  wire [63:0] D4 = C3 ^ {C0[62:0], C0[63]};

  wire [63:0] T0 =A0 ^D0; wire [63:0] T1 =A1 ^D1; wire [63:0] T2 =A2 ^D2;
  wire [63:0] T3 =A3 ^D3; wire [63:0] T4 =A4 ^D4; wire [63:0] T5 =A5 ^D0;
  wire [63:0] T6 =A6 ^D1; wire [63:0] T7 =A7 ^D2; wire [63:0] T8 =A8 ^D3;
  wire [63:0] T9 =A9 ^D4; wire [63:0] T10=A10^D0; wire [63:0] T11=A11^D1;
  wire [63:0] T12=A12^D2; wire [63:0] T13=A13^D3; wire [63:0] T14=A14^D4;
  wire [63:0] T15=A15^D0; wire [63:0] T16=A16^D1; wire [63:0] T17=A17^D2;
  wire [63:0] T18=A18^D3; wire [63:0] T19=A19^D4; wire [63:0] T20=A20^D0;
  wire [63:0] T21=A21^D1; wire [63:0] T22=A22^D2; wire [63:0] T23=A23^D3;
  wire [63:0] T24=A24^D4;

  // ---- rho + pi : B[5*((2x+3y)%5)+y] = rotl(T[5y+x], rho[5y+x]) --------------
  // rotl(v,r) = (v<<r)|(v>>(64-r)); r=0 -> v.
  // rho offsets per (5y+x):
  //  i : 0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24
  //  r : 0  1 62 28 27 36 44  6 55 20  3 10 43 25 39 41 45 15 21  8 18  2 61 56 14
  // dest index dst(i) = 5*((2x+3y)%5)+y
  wire [63:0] B0,B1,B2,B3,B4,B5,B6,B7,B8,B9,B10,B11,B12,
              B13,B14,B15,B16,B17,B18,B19,B20,B21,B22,B23,B24;
  // i=0 (x0y0) r0  dst0
  assign B0  = T0;
  // i=1 (x1y0) r1  dst 5*((2)%5)+0 =10
  assign B10 = {T1[62:0],  T1[63]};
  // i=2 (x2y0) r62 dst 5*((4)%5)+0 =20
  assign B20 = {T2[1:0],   T2[63:2]};
  // i=3 (x3y0) r28 dst 5*((6)%5)+0 =5
  assign B5  = {T3[35:0],  T3[63:36]};
  // i=4 (x4y0) r27 dst 5*((8)%5)+0 =15
  assign B15 = {T4[36:0],  T4[63:37]};
  // i=5 (x0y1) r36 dst 5*((3)%5)+1 =16
  assign B16 = {T5[27:0],  T5[63:28]};
  // i=6 (x1y1) r44 dst 5*((5)%5)+1 =1
  assign B1  = {T6[19:0],  T6[63:20]};
  // i=7 (x2y1) r6  dst 5*((7)%5)+1 =11
  assign B11 = {T7[57:0],  T7[63:58]};
  // i=8 (x3y1) r55 dst 5*((9)%5)+1 =21
  assign B21 = {T8[8:0],   T8[63:9]};
  // i=9 (x4y1) r20 dst 5*((11)%5)+1 =6
  assign B6  = {T9[43:0],  T9[63:44]};
  // i=10 (x0y2) r3  dst 5*((1)%5)+2 =7
  assign B7  = {T10[60:0], T10[63:61]};
  // i=11 (x1y2) r10 dst 5*((3)%5)+2 =17
  assign B17 = {T11[53:0], T11[63:54]};
  // i=12 (x2y2) r43 dst 5*((0)%5)+2 =2
  assign B2  = {T12[20:0], T12[63:21]};
  // i=13 (x3y2) r25 dst 5*((2)%5)+2 =12
  assign B12 = {T13[38:0], T13[63:39]};
  // i=14 (x4y2) r39 dst 5*((4)%5)+2 =22
  assign B22 = {T14[24:0], T14[63:25]};
  // i=15 (x0y3) r41 dst 5*((9)%5)+3 =23
  assign B23 = {T15[22:0], T15[63:23]};
  // i=16 (x1y3) r45 dst 5*((11)%5)+3 =8
  assign B8  = {T16[18:0], T16[63:19]};
  // i=17 (x2y3) r15 dst 5*((13)%5)+3 =18
  assign B18 = {T17[48:0], T17[63:49]};
  // i=18 (x3y3) r21 dst 5*((15)%5)+3 =3
  assign B3  = {T18[42:0], T18[63:43]};
  // i=19 (x4y3) r8  dst 5*((17)%5)+3 =13
  assign B13 = {T19[55:0], T19[63:56]};
  // i=20 (x0y4) r18 dst 5*((12)%5)+4 =14
  assign B14 = {T20[45:0], T20[63:46]};
  // i=21 (x1y4) r2  dst 5*((14)%5)+4 =24
  assign B24 = {T21[61:0], T21[63:62]};
  // i=22 (x2y4) r61 dst 5*((16)%5)+4 =9
  assign B9  = {T22[2:0],  T22[63:3]};
  // i=23 (x3y4) r56 dst 5*((18)%5)+4 =19
  assign B19 = {T23[7:0],  T23[63:8]};
  // i=24 (x4y4) r14 dst 5*((20)%5)+4 =4
  assign B4  = {T24[49:0], T24[63:50]};

  // ---- chi (+ iota on lane 0) ----------------------------------------------
  // row y: out[5y+x] = B[5y+x] ^ (~B[5y+(x+1)%5] & B[5y+(x+2)%5])
  assign s_out[  0+:64] = (B0  ^ (~B1  & B2 )) ^ rc;   // iota
  assign s_out[ 64+:64] =  B1  ^ (~B2  & B3 );
  assign s_out[128+:64] =  B2  ^ (~B3  & B4 );
  assign s_out[192+:64] =  B3  ^ (~B4  & B0 );
  assign s_out[256+:64] =  B4  ^ (~B0  & B1 );
  assign s_out[320+:64] =  B5  ^ (~B6  & B7 );
  assign s_out[384+:64] =  B6  ^ (~B7  & B8 );
  assign s_out[448+:64] =  B7  ^ (~B8  & B9 );
  assign s_out[512+:64] =  B8  ^ (~B9  & B5 );
  assign s_out[576+:64] =  B9  ^ (~B5  & B6 );
  assign s_out[640+:64] =  B10 ^ (~B11 & B12);
  assign s_out[704+:64] =  B11 ^ (~B12 & B13);
  assign s_out[768+:64] =  B12 ^ (~B13 & B14);
  assign s_out[832+:64] =  B13 ^ (~B14 & B10);
  assign s_out[896+:64] =  B14 ^ (~B10 & B11);
  assign s_out[960+:64] =  B15 ^ (~B16 & B17);
  assign s_out[1024+:64]=  B16 ^ (~B17 & B18);
  assign s_out[1088+:64]=  B17 ^ (~B18 & B19);
  assign s_out[1152+:64]=  B18 ^ (~B19 & B15);
  assign s_out[1216+:64]=  B19 ^ (~B15 & B16);
  assign s_out[1280+:64]=  B20 ^ (~B21 & B22);
  assign s_out[1344+:64]=  B21 ^ (~B22 & B23);
  assign s_out[1408+:64]=  B22 ^ (~B23 & B24);
  assign s_out[1472+:64]=  B23 ^ (~B24 & B20);
  assign s_out[1536+:64]=  B24 ^ (~B20 & B21);
endmodule

// -----------------------------------------------------------------------------
// 24-round sequencer: start pulse -> 24 cycles -> done pulse, state registered.
// -----------------------------------------------------------------------------
module keccak_f1600 (
  input  wire          clk,
  input  wire          rst_n,
  input  wire          start,
  input  wire [1599:0] state_in,
  output wire [1599:0] state_out,
  output reg           busy,
  output reg           done
);
  reg  [1599:0] st_q;
  reg  [4:0]    rcnt;
  wire [63:0]   rc;
  wire [1599:0] rnd_out;

  // round-constant lookup
  reg [63:0] rc_r;
  always @(*) begin
    case (rcnt)
      5'd0 : rc_r = 64'h0000000000000001;  5'd1 : rc_r = 64'h0000000000008082;
      5'd2 : rc_r = 64'h800000000000808A;  5'd3 : rc_r = 64'h8000000080008000;
      5'd4 : rc_r = 64'h000000000000808B;  5'd5 : rc_r = 64'h0000000080000001;
      5'd6 : rc_r = 64'h8000000080008081;  5'd7 : rc_r = 64'h8000000000008009;
      5'd8 : rc_r = 64'h000000000000008A;  5'd9 : rc_r = 64'h0000000000000088;
      5'd10: rc_r = 64'h0000000080008009;  5'd11: rc_r = 64'h000000008000000A;
      5'd12: rc_r = 64'h000000008000808B;  5'd13: rc_r = 64'h800000000000008B;
      5'd14: rc_r = 64'h8000000000008089;  5'd15: rc_r = 64'h8000000000008003;
      5'd16: rc_r = 64'h8000000000008002;  5'd17: rc_r = 64'h8000000000000080;
      5'd18: rc_r = 64'h000000000000800A;  5'd19: rc_r = 64'h800000008000000A;
      5'd20: rc_r = 64'h8000000080008081;  5'd21: rc_r = 64'h8000000000008080;
      5'd22: rc_r = 64'h0000000080000001;  default: rc_r = 64'h8000000080008008;
    endcase
  end
  assign rc = rc_r;

  keccak_round u_round (.s_in(st_q), .rc(rc), .s_out(rnd_out));

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      busy <= 1'b0; done <= 1'b0; rcnt <= 5'd0; st_q <= 1600'd0;
    end else begin
      done <= 1'b0;
      if (start && !busy) begin
        st_q <= state_in; rcnt <= 5'd0; busy <= 1'b1;
      end else if (busy) begin
        st_q <= rnd_out;
        if (rcnt == 5'd23) begin busy <= 1'b0; done <= 1'b1; end
        rcnt <= rcnt + 5'd1;
      end
    end
  end
  assign state_out = st_q;
endmodule

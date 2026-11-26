# =============================================================================
# vivado_falcon_sign.xdc
# Constraints for falcon_sign_top.v (NOT for ntru_solver_top -- the existing
# constraints.xdc is for that older module).
#
# Pin everything as virtual/internal ports (no I/O buffers). The top module
# is meant to be integrated as a sub-block in a larger design with its own
# external memory controller feeding ghat/fhat/Ghat/Fhat/twiddle data.
# Override the LOC/PORT lines below when integrating into a real board.
# =============================================================================

# -----------------------------------------------------------------------------
# Clock (single clock domain, 100 MHz default -- tune for your FPGA)
# -----------------------------------------------------------------------------
create_clock -period 10.000 -name clk -waveform {0.000 5.000} [get_ports clk]

# Async reset -- treat as false-path for timing
set_false_path -from [get_ports rst_n]

# -----------------------------------------------------------------------------
# Input delays (model external memory/RNG latency relative to clk)
# -----------------------------------------------------------------------------
# Top control + handshake inputs
set INPUT_DELAY_MAX 4.000
set INPUT_DELAY_MIN 1.000
set_input_delay -clock [get_clocks clk] -max $INPUT_DELAY_MAX [get_ports {start salt_valid msg_valid msg_last rng_valid}]
set_input_delay -clock [get_clocks clk] -min $INPUT_DELAY_MIN [get_ports {start salt_valid msg_valid msg_last rng_valid}]

# Salt/msg/RNG data
set_input_delay -clock [get_clocks clk] -max $INPUT_DELAY_MAX [get_ports {salt_byte msg_byte rng_byte}]
set_input_delay -clock [get_clocks clk] -min $INPUT_DELAY_MIN [get_ports {salt_byte msg_byte rng_byte}]

# External memory read data (back from BRAM controller)
set_input_delay -clock [get_clocks clk] -max $INPUT_DELAY_MAX [get_ports {ghat_rdata fhat_rdata Ghat_rdata Fhat_rdata tree_l10_rdata tree_leaf_rdata}]
set_input_delay -clock [get_clocks clk] -min $INPUT_DELAY_MIN [get_ports {ghat_rdata fhat_rdata Ghat_rdata Fhat_rdata tree_l10_rdata tree_leaf_rdata}]

# -----------------------------------------------------------------------------
# Output delays
# -----------------------------------------------------------------------------
set OUTPUT_DELAY_MAX 3.000
set OUTPUT_DELAY_MIN 1.000
# Status flags
set_output_delay -clock [get_clocks clk] -max $OUTPUT_DELAY_MAX [get_ports {done busy sig_valid}]
set_output_delay -clock [get_clocks clk] -min $OUTPUT_DELAY_MIN [get_ports {done busy sig_valid}]
# Handshake outputs
set_output_delay -clock [get_clocks clk] -max $OUTPUT_DELAY_MAX [get_ports {salt_ready msg_ready sig_byte_valid}]
set_output_delay -clock [get_clocks clk] -min $OUTPUT_DELAY_MIN [get_ports {salt_ready msg_ready sig_byte_valid}]
# Signature data + count
set_output_delay -clock [get_clocks clk] -max $OUTPUT_DELAY_MAX [get_ports {sig_byte sig_byte_count}]
set_output_delay -clock [get_clocks clk] -min $OUTPUT_DELAY_MIN [get_ports {sig_byte sig_byte_count}]
# Memory addresses
set_output_delay -clock [get_clocks clk] -max $OUTPUT_DELAY_MAX [get_ports {key_addr tree_l10_addr tree_leaf_addr}]
set_output_delay -clock [get_clocks clk] -min $OUTPUT_DELAY_MIN [get_ports {key_addr tree_l10_addr tree_leaf_addr}]
# RNG request
set_output_delay -clock [get_clocks clk] -max $OUTPUT_DELAY_MAX [get_ports {rng_req}]
set_output_delay -clock [get_clocks clk] -min $OUTPUT_DELAY_MIN [get_ports {rng_req}]

# -----------------------------------------------------------------------------
# Clock uncertainty
# -----------------------------------------------------------------------------
set_clock_uncertainty 0.150 [get_clocks clk]

# -----------------------------------------------------------------------------
# DSP / BRAM utilization guidance
# -----------------------------------------------------------------------------
# fp64_mul.v / fp64_add.v instantiate DSP48E1 (or DSP58 equivalent) heavily.
# Don't be surprised at reports with 1000+ DSPs and 200+ BRAMs for N=1024.
# For N=256 expect ~250 DSPs and ~60 BRAMs (rough rule of thumb).

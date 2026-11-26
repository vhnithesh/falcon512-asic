# Falcon-512 verification synthesis target: 100 MHz, 10 ns period.
create_clock -period 10.000 -name clk -waveform {0.000 5.000} [get_ports clk]
set_false_path -from [get_ports rst_n]
set_input_delay -clock [get_clocks clk] -max 4.000 [get_ports {start pk_addr pk_wdata pk_we sig_byte sig_valid sig_last msg_byte msg_valid msg_last}]
set_input_delay -clock [get_clocks clk] -min 1.000 [get_ports {start pk_addr pk_wdata pk_we sig_byte sig_valid sig_last msg_byte msg_valid msg_last}]
set_output_delay -clock [get_clocks clk] -max 3.000 [get_ports {done busy valid_out sig_ready msg_ready}]
set_output_delay -clock [get_clocks clk] -min 1.000 [get_ports {done busy valid_out sig_ready msg_ready}]

# Falcon-512 key generation synthesis target: 100 MHz, 10 ns period.
create_clock -period 10.000 -name clk -waveform {0.000 5.000} [get_ports clk]
set_false_path -from [get_ports rst_n]
set_input_delay -clock [get_clocks clk] -max 4.000 [get_ports {start seed_init seed_data seed_valid seed_last}]
set_input_delay -clock [get_clocks clk] -min 1.000 [get_ports {start seed_init seed_data seed_valid seed_last}]
set_output_delay -clock [get_clocks clk] -max 3.000 [get_ports {done busy attempts pk_data sk_f sk_g sk_F sk_G}]
set_output_delay -clock [get_clocks clk] -min 1.000 [get_ports {done busy attempts pk_data sk_f sk_g sk_F sk_G}]

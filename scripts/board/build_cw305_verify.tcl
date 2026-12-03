# build_cw305_verify.tcl -- CW305-A100 bitstream for Falcon-512 verify (run from project root)
#   vivado -mode batch -source scripts/board/build_cw305_verify.tcl
set out build/vivado/cw305_verify
file mkdir $out
set fh [open sim/filelists/verify_kat.f r]
foreach f [split [read $fh] "\n"] {
    set f [string trim $f]
    if {$f eq "" || [string match "sim/*" $f]} { continue }
    read_verilog $f
}
close $fh
read_verilog src/board/cw305_usb_reg_fe.v
read_verilog src/board/cw305_falcon_verify_top.v
foreach m [glob -nocomplain mem/*.mem] { read_mem $m }
read_xdc constraints/cw305_falcon_verify.xdc
synth_design -top cw305_falcon_verify_top -part xc7a100tftg256-2 -include_dirs {src/common} -flatten_hierarchy rebuilt
opt_design
place_design -directive Explore
phys_opt_design -directive AggressiveExplore
route_design -directive Explore
if {[get_property SLACK [get_timing_paths -max_paths 1 -setup]] < 0} { phys_opt_design -directive AggressiveExplore }
report_utilization -file $out/util.rpt
report_timing_summary -max_paths 10 -file $out/timing.rpt
set wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set whs [get_property SLACK [get_timing_paths -max_paths 1 -hold]]
write_bitstream -force $out/cw305_falcon_verify.bit
set o [open $out/result.txt w]; puts $o "BUILD_DONE WNS=$wns WHS=$whs"; close $o
puts "BUILD_DONE WNS=$wns WHS=$whs"

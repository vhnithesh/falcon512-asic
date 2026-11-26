# synth_ooc.tcl -- out-of-context synthesis of one Falcon-512 top (Vivado batch)
#   vivado -mode batch -source scripts/synth/synth_ooc.tcl -tclargs <top> <filelist> [period_ns] [part] [tag]
# Run from the project root (relative $readmemh paths resolve from there).
# Outputs: build/vivado/<tag>/{util.rpt,timing.rpt,paths.rpt,summary.txt}
set top    [lindex $argv 0]
set flist  [lindex $argv 1]
set period [expr {[llength $argv] > 2 ? [lindex $argv 2] : 10.0}]
set part   [expr {[llength $argv] > 3 ? [lindex $argv 3] : "xc7a100tftg256-2"}]
set tag    [expr {[llength $argv] > 4 ? [lindex $argv 4] : $top}]
set out    build/vivado/$tag
file mkdir $out

set fh [open $flist r]
foreach f [split [read $fh] "\n"] {
    set f [string trim $f]
    if {$f eq "" || [string match "sim/*" $f]} { continue }   ;# skip testbenches
    read_verilog $f
}
close $fh
foreach m [glob -nocomplain mem/*.mem] { read_mem $m }
if {[file exists ntt_twiddle_512.mem]} { read_mem ntt_twiddle_512.mem }

synth_design -top $top -part $part -mode out_of_context -include_dirs {src/common} \
    -flatten_hierarchy rebuilt -directive Default -global_retiming on
create_clock -period $period -name clk [get_ports clk]
set_false_path -from [get_ports rst_n]

report_utilization -file $out/util.rpt
report_utilization -hierarchical -hierarchical_depth 3 -file $out/util_hier.rpt
report_timing_summary -max_paths 10 -file $out/timing.rpt
report_timing -max_paths 20 -nworst 1 -unique_pins -file $out/paths.rpt

# one-line summary
set wns [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
set lut [llength [get_cells -hier -filter {PRIMITIVE_GROUP == LUT}]]
set ff  [llength [get_cells -hier -filter {PRIMITIVE_GROUP == FLOP_LATCH}]]
set bram36 [llength [get_cells -hier -filter {REF_NAME == RAMB36E1}]]
set bram18 [llength [get_cells -hier -filter {REF_NAME == RAMB18E1}]]
set dsp [llength [get_cells -hier -filter {REF_NAME == DSP48E1}]]
set fmax [expr {1000.0 / ($period - $wns)}]
set s [format "%s part=%s period=%.2fns WNS=%.3fns est_fmax=%.1fMHz LUT=%d FF=%d RAMB36=%d RAMB18=%d DSP=%d" \
        $top $part $period $wns $fmax $lut $ff $bram36 $bram18 $dsp]
puts "SYNTH_SUMMARY $s"
set o [open $out/summary.txt w]; puts $o $s; close $o

# optional OOC implementation: 6th arg "impl" -> opt/place/phys_opt/route
if {[llength $argv] > 5 && [lindex $argv 5] eq "impl"} {
    opt_design
    place_design -directive Explore
    phys_opt_design -directive AggressiveExplore
    route_design -directive Explore
    if {[get_property SLACK [get_timing_paths -max_paths 1 -setup]] < 0} { phys_opt_design -directive AggressiveExplore }
    report_utilization -file $out/impl_util.rpt
    report_timing_summary -max_paths 10 -file $out/impl_timing.rpt
    report_route_status -file $out/impl_route.rpt
    set wns  [get_property SLACK [get_timing_paths -max_paths 1 -setup]]
    set whs  [get_property SLACK [get_timing_paths -max_paths 1 -hold]]
    set unr  [llength [get_nets -hier -filter {ROUTE_STATUS == UNROUTED || ROUTE_STATUS == CONFLICTS}]]
    set fmax [expr {1000.0 / ($period - ($wns < 0 ? $wns : 0))}]
    set s [format "%s part=%s period=%.2fns routed WNS=%.3fns WHS=%.3fns fmax=%.1fMHz unrouted=%d LUT=%d FF=%d RAMB36=%d RAMB18=%d DSP=%d" \
            $top $part $period $wns $whs $fmax $unr \
            [llength [get_cells -hier -filter {PRIMITIVE_GROUP == LUT}]] \
            [llength [get_cells -hier -filter {PRIMITIVE_GROUP == FLOP_LATCH}]] \
            [llength [get_cells -hier -filter {REF_NAME == RAMB36E1}]] \
            [llength [get_cells -hier -filter {REF_NAME == RAMB18E1}]] \
            [llength [get_cells -hier -filter {REF_NAME == DSP48E1}]]]
    puts "IMPL_SUMMARY $s"
    set o [open $out/impl_summary.txt w]; puts $o $s; close $o
    write_checkpoint -force $out/routed.dcp
}

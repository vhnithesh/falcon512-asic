@echo off
cd /d D:\falcon_vivado\falcon_vivado
call C:\AMDDesignTools\2026.1\Vivado\bin\vivado.bat -mode batch -nojournal -log build\vivado\cw305_verify\vivado.log -source scripts/board/build_cw305_verify.tcl >nul 2>&1

# ASIC area estimate (Yosys + ABC, 180 nm standard cells, slow corner)

Generated with `scripts/asic/asic_area.sh` (2026-11-21). RAMs with >= 64 words are excluded
(counted as SRAM macros). Raw reports are not published because they are derived from the
licensed PDK libraries.

| Top | Cells | Cell area (mm2) |
|---|---|---|
| falcon_verify_nist_top | 36,790 | 1.03 |
| falcon_sign_nist | 158,435 | 4.13 |
| falcon_keygen_nist | 199,748 | 4.95 |
| **falcon512_top (shared units)** | **244,251** | **6.11** |
| hard-wired ROMs only (solver program + pool, FFT roots, NTT twiddles) | 10,858 | 0.20 |

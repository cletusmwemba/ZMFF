rule ZMFF_SIM_DYNAMIC_001
{
  meta:
    author = "ZMFF"
    description = "Detects ZMFF safe dynamic artifacts for SIM-DYNAMIC-001 (strict markers)"
    sample_id = "SIM-DYNAMIC-001"

  strings:
    $id = "SAMPLE_ID=SIM-DYNAMIC-001" ascii
    $m1 = "ZMFF_DYNAMIC_MARKER_ALPHA_61C2" ascii fullword
    $m2 = "ZMFF_DYNAMIC_MARKER_BETA_0A9E" ascii fullword
    $m3 = "ZMFF_DYNAMIC_MARKER_GAMMA_8B11" ascii fullword
    $c2 = "CFG_C2=localhost:4444" ascii

  condition:
    filesize < 500KB and ($id and $c2 and $m1 and $m2 and $m3)
}

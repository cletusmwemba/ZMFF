rule ZMFF_SIM_STATIC_001
{
  meta:
    author = "ZMFF"
    description = "Detects ZMFF safe static sample SIM-STATIC-001 (strict markers)"
    sample_id = "SIM-STATIC-001"

  strings:
    $id = "SAMPLE_ID=SIM-STATIC-001" ascii fullword
    $m1 = "ZMFF_STATIC_MARKER_ALPHA_9D1C" ascii fullword
    $m2 = "ZMFF_STATIC_MARKER_BETA_22F7" ascii fullword
    $camp = "CAMPAIGN=ZMB-TRAINING-CAMP-2026-A" ascii
    $b64 = "B64_BLOB=U0lNX1BBWUxPQURfQkxPQl9WMS0yMDI2LVpNRkYtU0FGRQ==" ascii

  condition:
    filesize < 200KB and all of them
}

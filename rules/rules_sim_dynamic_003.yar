rule ZMFF_SIM_SPYWARE_DYNAMIC_003
{
  meta:
    author = "ZMFF"
    description = "Detects benign spyware-family simulation SIM-DYNAMIC-003 with strict markers"
    sample_id = "SIM-DYNAMIC-003"

  strings:
    $id = "SAMPLE_ID=SIM-DYNAMIC-003" ascii
    $camp = "CAMPAIGN=ZMB-TRAINING-CAMP-2026-E" ascii
    $c2 = "CFG_C2=localhost:4666" ascii
    $reg = "CFG_REG_TAG=WinCacheSync" ascii
    $svc = "CFG_SERVICE=WinCacheTelemetry" ascii
    $fam = "FAMILY_CLASS=SPYWARE_STEALER_SIMULATION" ascii
    $beh = "BEHAVIOR_TAGS=autorun_registry_sim;service_bootstrap_sim;credential_collection_sim" ascii
    $m1 = "ZMFF_DYNAMIC3_MARKER_ALPHA_41BD" ascii fullword
    $m2 = "ZMFF_DYNAMIC3_MARKER_BETA_66AC" ascii fullword
    $m3 = "ZMFF_DYNAMIC3_MARKER_GAMMA_903E" ascii fullword
    $note = "SIM_NOTE=SAFE_TRAINING_ONLY_NO_PAYLOAD" ascii

  condition:
    filesize < 300KB and all of them
}

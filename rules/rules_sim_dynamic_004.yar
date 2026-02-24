rule ZMFF_SIM_VIRUS_DYNAMIC_004
{
  meta:
    author = "ZMFF"
    description = "Detects benign virus-family simulation SIM-DYNAMIC-004 with strict markers"
    sample_id = "SIM-DYNAMIC-004"

  strings:
    $id = "SAMPLE_ID=SIM-DYNAMIC-004" ascii
    $camp = "CAMPAIGN=ZMB-TRAINING-CAMP-2026-F" ascii
    $c2 = "CFG_C2=localhost:4777" ascii
    $prop = "CFG_PROPAGATION=shared_drive_copy_sim" ascii
    $targets = "CFG_TARGET_SET=.exe;.scr;.dll" ascii
    $fam = "FAMILY_CLASS=VIRUS_FILE_INFECTOR_SIMULATION" ascii
    $beh = "BEHAVIOR_TAGS=host_file_discovery_sim;append_stub_sim;removable_media_spread_sim" ascii
    $m1 = "ZMFF_VIRUS4_MARKER_ALPHA_A19D" ascii fullword
    $m2 = "ZMFF_VIRUS4_MARKER_BETA_5E2C" ascii fullword
    $m3 = "ZMFF_VIRUS4_MARKER_GAMMA_C731" ascii fullword
    $note = "SIM_NOTE=SAFE_TRAINING_ONLY_NO_PAYLOAD" ascii

  condition:
    filesize < 300KB and all of them
}

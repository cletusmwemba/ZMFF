rule ZMFF_SIM_RANSOMWARE_STATIC_002
{
  meta:
    author = "ZMFF"
    description = "Detects benign ransomware-family simulation SIM-STATIC-002 with strict markers"
    sample_id = "SIM-STATIC-002"

  strings:
    $id = "SAMPLE_ID=SIM-STATIC-002" ascii fullword
    $camp = "CAMPAIGN=ZMB-TRAINING-CAMP-2026-C" ascii
    $c2 = "CFG_C2=localhost:4545" ascii
    $fam = "FAMILY_CLASS=RANSOMWARE_SIMULATION" ascii
    $beh = "BEHAVIOR_TAGS=encryptor_config;shadow_copy_delete_sim;ransom_note_sim" ascii
    $m1 = "ZMFF_STATIC2_MARKER_ALPHA_7A31" ascii fullword
    $m2 = "ZMFF_STATIC2_MARKER_BETA_19CE" ascii fullword
    $m3 = "ZMFF_STATIC2_MARKER_GAMMA_4DF2" ascii fullword
    $note = "SIM_NOTE=SAFE_TRAINING_ONLY_NO_PAYLOAD" ascii

  condition:
    filesize < 200KB and all of them
}

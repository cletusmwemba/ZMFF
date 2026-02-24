rule ZMFF_SIM_TROJAN_DYNAMIC_002
{
  meta:
    author = "ZMFF"
    description = "Detects benign trojan-family simulation SIM-DYNAMIC-002 with strict markers"
    sample_id = "SIM-DYNAMIC-002"

  strings:
    $id = "SAMPLE_ID=SIM-DYNAMIC-002" ascii
    $camp = "CAMPAIGN=ZMB-TRAINING-CAMP-2026-D" ascii
    $c2 = "CFG_C2=localhost:4555" ascii
    $pipe = "CFG_PIPE_TAG=zmff_sync_4555" ascii
    $task = "CFG_TASK=UpdaterHealthMonitor" ascii
    $fam = "FAMILY_CLASS=TROJAN_DOWNLOADER_SIMULATION" ascii
    $beh = "BEHAVIOR_TAGS=staged_fetch_sim;named_pipe_sim;task_persistence_sim" ascii
    $m1 = "ZMFF_DYNAMIC2_MARKER_ALPHA_E12A" ascii fullword
    $m2 = "ZMFF_DYNAMIC2_MARKER_BETA_97F0" ascii fullword
    $m3 = "ZMFF_DYNAMIC2_MARKER_GAMMA_5C44" ascii fullword
    $note = "SIM_NOTE=SAFE_TRAINING_ONLY_NO_PAYLOAD" ascii

  condition:
    filesize < 300KB and all of them
}

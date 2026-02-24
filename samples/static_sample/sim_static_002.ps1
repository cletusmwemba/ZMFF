# ZMFF SAFE STATIC SAMPLE
# Benign training artifact: signature-only content, no execution logic.

$SampleId = "SIM-STATIC-002"
$Campaign = "ZMB-TRAINING-CAMP-2026-C"
$ConfigC2 = "localhost:4545"
$Mutex = "ZMFF_MUTEX_2A8F11D0"
$DropPath = "C:\Users\Public\Libraries\wincache\syncagent.ps1"
$FamilyClass = "RANSOMWARE_SIMULATION"
$BehaviorTags = "encryptor_config;shadow_copy_delete_sim;ransom_note_sim"

$MarkerAlpha = "ZMFF_STATIC2_MARKER_ALPHA_7A31"
$MarkerBeta = "ZMFF_STATIC2_MARKER_BETA_19CE"
$MarkerGamma = "ZMFF_STATIC2_MARKER_GAMMA_4DF2"

"SAMPLE_ID=$SampleId"
"CAMPAIGN=$Campaign"
"CFG_C2=$ConfigC2"
"CFG_MUTEX=$Mutex"
"CFG_DROP=$DropPath"
"FAMILY_CLASS=$FamilyClass"
"BEHAVIOR_TAGS=$BehaviorTags"
"$MarkerAlpha"
"$MarkerBeta"
"$MarkerGamma"
"SIM_NOTE=SAFE_TRAINING_ONLY_NO_PAYLOAD"

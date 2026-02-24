/*
  ZMFF SAFE DYNAMIC SAMPLE
  Benign JavaScript artifact for endpoint triage testing only.
*/

const SAMPLE_ID = "SIM-DYNAMIC-002";
const CAMPAIGN = "ZMB-TRAINING-CAMP-2026-D";
const CFG_C2 = "localhost:4555";
const CFG_PIPE = "\\\\.\\pipe\\zmff_sync_4555";
const CFG_PIPE_TAG = "zmff_sync_4555";
const CFG_TASK = "UpdaterHealthMonitor";
const FAMILY_CLASS = "TROJAN_DOWNLOADER_SIMULATION";
const BEHAVIOR_TAGS = "staged_fetch_sim;named_pipe_sim;task_persistence_sim";

const MARKER_ALPHA = "ZMFF_DYNAMIC2_MARKER_ALPHA_E12A";
const MARKER_BETA = "ZMFF_DYNAMIC2_MARKER_BETA_97F0";
const MARKER_GAMMA = "ZMFF_DYNAMIC2_MARKER_GAMMA_5C44";

const SUSPICIOUS_API_SIM = "virtualalloc writeprocessmemory createtoolhelp32snapshot";

console.log("SAMPLE_ID=" + SAMPLE_ID);
console.log("CAMPAIGN=" + CAMPAIGN);
console.log("CFG_C2=" + CFG_C2);
console.log("CFG_PIPE=" + CFG_PIPE);
console.log("CFG_PIPE_TAG=" + CFG_PIPE_TAG);
console.log("CFG_TASK=" + CFG_TASK);
console.log("FAMILY_CLASS=" + FAMILY_CLASS);
console.log("BEHAVIOR_TAGS=" + BEHAVIOR_TAGS);
console.log(MARKER_ALPHA);
console.log(MARKER_BETA);
console.log(MARKER_GAMMA);
console.log(SUSPICIOUS_API_SIM);
console.log("SIM_NOTE=SAFE_TRAINING_ONLY_NO_PAYLOAD");

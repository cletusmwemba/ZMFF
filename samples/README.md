# Samples

Safe simulation samples.

Triage-detectable additions:
- `samples/static_sample/sim_static_002.ps1` -> `ransomware` simulation (static config artifact)
- `samples/dynamic_sample/sim_dynamic_002_dropper.js` -> `trojan` simulation (dynamic-style metadata artifact)
- `samples/dynamic_sample/sim_dynamic_003_loader.bat` -> `spyware` simulation (dynamic-style metadata artifact)
- `samples/dynamic_sample/sim_dynamic_004_file_infector.vbs` -> `virus` simulation (dynamic-style metadata artifact)

To detect these with triage, run a full triage scan including:
- `samples\static_sample`
- `samples\dynamic_sample`

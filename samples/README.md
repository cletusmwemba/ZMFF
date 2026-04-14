# Samples

This directory is now reserved for analyst-provided evidence used in offline demos.

The active ZMFF build relies on the bundled public-rule catalog in:
- `database/yara_rules.json`
- `database/iocs.json`

Included reference set:
- `reference_evidence/svchost_patch_kb958644.bin` -> harmless Conficker-style worm trigger
- `reference_evidence/audio_driver_cache_48920.bin` -> harmless Sality-style virus trigger
- `reference_evidence/firewall_policy_update_see_mask.bin` -> harmless NjRAT-style trojan trigger
- `reference_evidence/vm_compute_service_cache.bin` -> harmless REvil-style ransomware trigger

These files are plain-text defensive fixtures that begin with `MZ` and contain public strings used by
the bundled YARA/IOC logic. They do not execute and they do not contain malware logic.

If you place reference files here for a defense demo, keep them isolated and handle them with
your normal malware-lab procedures.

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

Document simulation set:
- `defense_simulation_documents/Quarterly_Invoice_Remittance_0426.pdf` -> Trojan.PDF.CrimsonLedger.A
- `defense_simulation_documents/Secure_Document_Gateway_Notice.pdf` -> Trojan.PDF.NightHarbor.B
- `defense_simulation_documents/M365_Document_Session_Expired.html` -> Phish.HTML.AzureBait.A
- `defense_simulation_documents/Encrypted_File_Transfer_Portal.html` -> Trojan.HTML.GlassBridge.B
- `defense_simulation_documents/Payroll_Reconciliation_May_2026.xlsm` -> Trojan.XLSM.CopperTrail.A
- `defense_simulation_documents/Supplier_Aging_Ledger_Update.xlsm` -> Trojan.XLSM.LedgerJack.B

These files are plain-text defensive fixtures that begin with `MZ` and contain public strings used by
the bundled YARA/IOC logic, or inert document-lure fixtures with local simulation markers. They do not
execute and they do not contain malware logic.

The document simulation set is presentation-oriented:
- PDFs render briefing-style lure content and simulated loader notes.
- HTML pages render local-only portal/session lures with disabled form controls and no outbound requests.
- XLSM files are workbook-style OOXML fixtures with `Summary` and `Disabled Macro Flow` sheets, but no VBA project.

Rebuild the document fixtures with `python scripts/build_defense_simulation_documents.py`.

If you place reference files here for a defense demo, keep them isolated and handle them with
your normal malware-lab procedures.

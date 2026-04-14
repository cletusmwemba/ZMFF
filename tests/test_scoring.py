from app.services.scoring import score_candidate


def test_score_candidate_high_with_yara_and_persistence():
    candidate = {"path": r"C:\Users\User\AppData\Local\Temp\a.exe"}
    analysis = {
        "yara_matches": [{"rule": "mal_rule"}],
        "signature_status": "unknown",
        "path_user_writable": True,
        "is_running_process": True,
        "persistence_links": [{"source": "registry_run"}],
        "suspicious_indicators": ["powershell"],
        "entropy": 7.8,
        "recent_within_days": True,
    }
    result = score_candidate(candidate, analysis, time_range_days=7)
    assert result.score == 100
    assert result.label == "High"
    assert any("YARA" in reason for reason in result.reasons)


def test_score_candidate_low_without_hits():
    candidate = {"path": r"C:\Windows\System32\calc.exe"}
    analysis = {
        "yara_matches": [],
        "signature_status": "signed",
        "path_user_writable": False,
        "is_running_process": False,
        "persistence_links": [],
        "suspicious_indicators": [],
        "entropy": 5.2,
        "recent_within_days": False,
    }
    result = score_candidate(candidate, analysis, time_range_days=7)
    assert result.score == 0
    assert result.label == "Low"


def test_score_candidate_reaches_high_with_corroborated_static_evidence():
    candidate = {"path": r"C:\Users\User\AppData\Local\Temp\packed_loader.exe"}
    analysis = {
        "yara_matches": [{"rule": "ZMFF_GENERIC_PROCESS_INJECTION_LOADER"}],
        "ioc_hits": [{"type": "file_ioc"}],
        "signature_status": "unknown",
        "path_user_writable": True,
        "is_running_process": False,
        "persistence_links": [],
        "suspicious_indicators": ["virtualalloc", "writeprocessmemory"],
        "packer_signals": ["packer_upx"],
        "obfuscation_signals": ["obfuscation_base64"],
        "entropy": 7.8,
        "recent_within_days": True,
    }

    result = score_candidate(candidate, analysis, time_range_days=7)

    assert result.score >= 80
    assert result.label == "High"
    assert any("corroborated" in reason.lower() for reason in result.reasons)

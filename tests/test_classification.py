from app.services.classification import MalwareClassifier


def test_classifier_uses_profile_and_yara_sample_id():
    classifier = MalwareClassifier(
        [
            {
                "sample_id": "SIM-DYNAMIC-002",
                "name": "Trojan Downloader Simulation",
                "classification": "trojan",
                "family_label": "TROJAN_DOWNLOADER_SIMULATION",
            }
        ]
    )

    result = classifier.classify(
        path="samples/dynamic_sample/sim_dynamic_002_dropper.js",
        yara_matches=[{"rule": "ZMFF_SIM_TROJAN_DYNAMIC_002", "meta": {"sample_id": "SIM-DYNAMIC-002"}}],
    )

    assert result.malware_type == "trojan"
    assert result.family_label == "TROJAN_DOWNLOADER_SIMULATION"
    assert result.confidence == "high"


def test_classifier_uses_ioc_hits_when_profile_matches():
    classifier = MalwareClassifier(
        [
            {
                "sample_id": "SIM-STATIC-002",
                "name": "Ransomware Simulation",
                "classification": "ransomware",
                "family_label": "RANSOMWARE_SIMULATION",
            }
        ]
    )

    result = classifier.classify(
        path="samples/static_sample/sim_static_002.ps1",
        ioc_hits=[
            {
                "type": "file_ioc",
                "match": {
                    "sample_id": "SIM-STATIC-002",
                    "path_contains": "samples\\static_sample\\sim_static_002.ps1",
                    "type": "ransomware_config_artifact_sim",
                },
            }
        ],
    )

    assert result.malware_type == "ransomware"
    assert result.family_label == "RANSOMWARE_SIMULATION"
    assert result.confidence == "medium"


def test_classifier_falls_back_to_keyword_inference():
    classifier = MalwareClassifier([])

    result = classifier.classify(
        path="C:/evidence/sample.bin",
        yara_matches=[{"rule": "GENERIC_STEALER_RULE", "meta": {"description": "credential collection spyware behavior"}}],
        suspicious_indicators=["credential", "powershell"],
    )

    assert result.malware_type == "spyware"
    assert result.family_label == "GENERIC_SPYWARE"
    assert result.confidence == "low"


def test_classifier_uses_sha_or_content_ioc_indicators_in_rationale():
    classifier = MalwareClassifier(
        [
            {
                "sample_id": "SIM-STATIC-001",
                "name": "Static Signature Sample",
                "classification": "trojan",
                "family_label": "STATIC_SIGNATURE_SAMPLE",
            }
        ]
    )

    result = classifier.classify(
        path="C:/moved/sample.bin",
        ioc_hits=[
            {
                "type": "file_ioc",
                "match": {
                    "sample_id": "SIM-STATIC-001",
                    "sha256": "abc123",
                    "content_contains": "ZMFF_STATIC_MARKER_ALPHA_9D1C",
                    "type": "static_sample_file",
                },
            }
        ],
    )

    assert result.malware_type == "trojan"
    assert result.family_label == "STATIC_SIGNATURE_SAMPLE"
    assert any("abc123" in reason for reason in result.rationale)

import pytest
from unittest.mock import MagicMock, patch
from src.core import DetectionEngine

def test_detection_engine_log_match():
    config = {
        "detection_rules": {
            "test_rule": {
                "name": "Test Rule",
                "log_patterns": ["malicious_activity"],
                "severity": "HIGH"
            }
        }
    }
    engine = DetectionEngine(config)
    
    # Mocking file content
    with patch("builtins.open", MagicMock(return_value=["some malicious_activity here"])):
        with patch("pathlib.Path.is_file", return_value=True):
            findings = engine.run_scan("fake_path.log")
            assert len(findings) == 1
            assert findings[0]['rule'] == "Test Rule"

def test_no_findings():
    engine = DetectionEngine({"detection_rules": {}})
    findings = engine.run_scan("/tmp/nonexistent")
    assert findings == []
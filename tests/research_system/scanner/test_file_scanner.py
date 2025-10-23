import pytest
from research_system.scanner.file_scanner import FileScanner
from research_system.scanner.detectors.aws import (
    AWSSecretDetector,
    AWSSecretType,
)


class TestFileScannerInit:
    """Tests for FileScanner initialization."""

    def test_init_with_single_detector(self):
        """Test initialization with a single detector."""
        detector = AWSSecretDetector()
        scanner = FileScanner([detector])

        assert scanner.detectors == [detector]
        assert len(scanner.detectors) == 1

    def test_init_with_multiple_detectors(self):
        """Test initialization with multiple detectors."""
        detector1 = AWSSecretDetector()
        detector2 = AWSSecretDetector()
        scanner = FileScanner([detector1, detector2])

        assert len(scanner.detectors) == 2
        assert scanner.detectors[0] == detector1
        assert scanner.detectors[1] == detector2

    def test_init_with_empty_detectors_list(self):
        """Test that initialization with empty detector list raises error."""
        with pytest.raises(ValueError, match="At least one detector"):
            FileScanner([])


class TestFileScannerScan:
    """Tests for FileScanner.scan() method."""

    @pytest.mark.parametrize(
        "content,file_path,expected_count",
        [
            pytest.param(
                "aws_access_key = AKIAIOSFODNN7EXAMPLE",
                "config.py",
                1,
                id="single_secret_single_line",
            ),
            pytest.param(
                "AKIAIOSFODNN7EXAMPLE\nASIAJ73N6GYZRLJCM52Q",
                "keys.txt",
                2,
                id="two_secrets_different_lines",
            ),
            pytest.param(
                "AKIAIOSFODNN7EXAMPLE and ASIAJ73N6GYZRLJCM52Q",
                "data.txt",
                2,
                id="two_secrets_same_line",
            ),
        ],
    )
    def test_scan_success_cases(self, content, file_path, expected_count):
        """
        Test scanning file content with various secret patterns.

        :param content: File content to scan
        :param file_path: File path
        :param expected_count: Expected number of findings
        """
        scanner = FileScanner([AWSSecretDetector()])
        findings = scanner.scan(content, file_path)

        assert len(findings) == expected_count
        for finding in findings:
            assert finding['file_path'] == file_path
            assert finding['line_number'] >= 1
            assert finding['column_start'] >= 0
            assert finding['column_end'] > finding['column_start']
            assert 'secret_type' in finding

    @pytest.mark.parametrize(
        "content,file_path",
        [
            pytest.param("", "empty.txt", id="empty_file"),
            pytest.param("no secrets here", "clean.txt", id="no_secrets"),
            pytest.param(
                "line1\nline2\nline3",
                "multi.txt",
                id="multiple_lines_no_secrets",
            ),
        ],
    )
    def test_scan_edge_cases(self, content, file_path):
        """
        Test scanning edge cases with no secrets.

        :param content: File content to scan
        :param file_path: File path
        """
        scanner = FileScanner([AWSSecretDetector()])
        findings = scanner.scan(content, file_path)

        assert len(findings) == 0

    def test_scan_multiline_content_line_numbers(self):
        """Test that line numbers are correctly assigned in multiline content."""
        content = "line1\nAKIAIOSFODNN7EXAMPLE on line 2\nline3"
        scanner = FileScanner([AWSSecretDetector()])
        findings = scanner.scan(content, "test.txt")

        assert len(findings) == 1
        assert findings[0]['line_number'] == 2
        assert findings[0]['file_path'] == "test.txt"

    def test_scan_preserves_file_path(self):
        """Test that file path is correctly preserved in findings."""
        content = "AKIAIOSFODNN7EXAMPLE"
        file_path = "path/to/secrets.conf"
        scanner = FileScanner([AWSSecretDetector()])
        findings = scanner.scan(content, file_path)

        assert len(findings) == 1
        assert findings[0]['file_path'] == file_path

    def test_scan_includes_secret_type(self):
        """Test that secret type is included in findings."""
        content = "AKIAIOSFODNN7EXAMPLE"
        scanner = FileScanner([AWSSecretDetector()])
        findings = scanner.scan(content, "test.txt")

        assert len(findings) == 1
        assert findings[0]['secret_type'] == AWSSecretType.ACCESS_KEY_ID

    def test_scan_includes_column_positions(self):
        """Test that column positions are included and correct."""
        content = "prefix AKIAIOSFODNN7EXAMPLE suffix"
        scanner = FileScanner([AWSSecretDetector()])
        findings = scanner.scan(content, "test.txt")

        assert len(findings) == 1
        assert 'column_start' in findings[0]
        assert 'column_end' in findings[0]
        assert findings[0]['column_start'] < findings[0]['column_end']

        start = findings[0]['column_start']
        end = findings[0]['column_end']
        extracted = content[start:end]
        assert extracted == "AKIAIOSFODNN7EXAMPLE"

    def test_scan_with_multiple_detectors(self):
        """Test scanning with multiple detectors."""
        detector1 = AWSSecretDetector()
        detector2 = AWSSecretDetector()
        scanner = FileScanner([detector1, detector2])

        content = "AKIAIOSFODNN7EXAMPLE"
        findings = scanner.scan(content, "test.txt")

        assert len(findings) == 2

    def test_scan_different_secret_types(self):
        """Test scanning content with different secret types."""
        content = "key=AKIAIOSFODNN7EXAMPLE account=123456789012"
        scanner = FileScanner([AWSSecretDetector()])
        findings = scanner.scan(content, "test.txt")

        assert len(findings) == 2
        secret_types = [f['secret_type'] for f in findings]
        assert AWSSecretType.ACCESS_KEY_ID in secret_types
        assert AWSSecretType.ACCOUNT_ID in secret_types


class TestFileScannerGetSupportedSecretTypes:
    """Tests for FileScanner.get_supported_secret_types() method."""

    def test_get_supported_types_single_detector(self):
        """Test getting supported types from single detector."""
        scanner = FileScanner([AWSSecretDetector()])
        types = scanner.get_supported_secret_types()

        assert isinstance(types, list)
        assert len(types) > 0
        assert "AWS Access Key ID" in types

    def test_get_supported_types_multiple_detectors(self):
        """Test getting supported types from multiple detectors."""
        detector1 = AWSSecretDetector()
        detector2 = AWSSecretDetector()
        scanner = FileScanner([detector1, detector2])

        types = scanner.get_supported_secret_types()

        assert isinstance(types, list)
        assert len(types) == len(detector1.get_supported_types()) * 2

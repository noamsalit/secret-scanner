import base64
import pytest
from research_system.scanner.detectors.aws import (
    AWSSecretDetector,
    AWSSecretType,
)


class TestAWSSecretTypeEnum:
    """Tests for AWSSecretType enum properties."""

    @pytest.mark.parametrize(
        "secret_type,expected_name",
        [
            pytest.param(
                AWSSecretType.ACCESS_KEY_ID,
                "AWS Access Key ID",
                id="access_key_id_type_name",
            ),
            pytest.param(
                AWSSecretType.SECRET_ACCESS_KEY,
                "AWS Secret Access Key",
                id="secret_access_key_type_name",
            ),
            pytest.param(
                AWSSecretType.SESSION_TOKEN,
                "AWS Session Token",
                id="session_token_type_name",
            ),
            pytest.param(
                AWSSecretType.ACCOUNT_ID,
                "AWS Account ID",
                id="account_id_type_name",
            ),
        ],
    )
    def test_enum_type_name_success_cases(self, secret_type, expected_name):
        """
        Test that enum type_name property returns correct human-readable names.

        :param secret_type: The AWSSecretType enum value
        :param expected_name: Expected human-readable name
        """
        assert secret_type.type_name == expected_name

    @pytest.mark.parametrize(
        "secret_type,expected_pattern_count",
        [
            pytest.param(
                AWSSecretType.ACCESS_KEY_ID, 
                2, 
                id="access_key_has_two_patterns"
            ),
            pytest.param(
                AWSSecretType.SECRET_ACCESS_KEY,
                1,
                id="secret_key_has_one_pattern",
            ),
            pytest.param(
                AWSSecretType.SESSION_TOKEN, 
                1, 
                id="session_token_has_one_pattern"
            ),
            pytest.param(
                AWSSecretType.ACCOUNT_ID, 
                1, 
                id="account_id_has_one_pattern"
            ),
        ],
    )
    def test_enum_regex_patterns_success_cases(
        self, secret_type, expected_pattern_count
    ):
        """
        Test that enum regex_patterns property returns correct pattern lists.

        :param secret_type: The AWSSecretType enum value
        :param expected_pattern_count: Expected number of patterns
        """
        patterns = secret_type.regex_patterns
        assert isinstance(patterns, list)
        assert len(patterns) == expected_pattern_count
        for pattern in patterns:
            assert isinstance(pattern, str)
            assert len(pattern) > 0


class TestAWSSecretDetectorInit:
    """Tests for AWSSecretDetector initialization."""

    def test_init_compiles_all_patterns(self):
        """Test that __init__ compiles regex patterns for all secret types."""
        detector = AWSSecretDetector()

        assert hasattr(detector, "patterns")
        assert isinstance(detector.patterns, dict)
        assert len(detector.patterns) == len(AWSSecretType)

        for secret_type in AWSSecretType:
            assert secret_type in detector.patterns
            assert isinstance(detector.patterns[secret_type], list)
            assert len(detector.patterns[secret_type]) > 0


class TestAWSSecretDetectorDetect:
    """Tests for AWSSecretDetector.detect() method."""

    @pytest.mark.parametrize(
        "line,expected_type,expected_count",
        [
            pytest.param(
                "aws_access_key = AKIAIOSFODNN7EXAMPLE",
                AWSSecretType.ACCESS_KEY_ID,
                1,
                id="permanent_access_key",
            ),
            pytest.param(
                "temp_key = ASIAJ73N6GYZRLJCM52Q",
                AWSSecretType.ACCESS_KEY_ID,
                1,
                id="temporary_access_key",
            ),
            pytest.param(
                'aws_secret="5bEYu26084qjSFyclM/f2pz4gviSfoOg+mFwBH39"',
                AWSSecretType.SECRET_ACCESS_KEY,
                1,
                id="secret_access_key_with_quotes",
            ),
            pytest.param(
                "account_id: 123456789012",
                AWSSecretType.ACCOUNT_ID,
                1,
                id="account_id_twelve_digits",
            ),
        ],
    )
    def test_detect_success_cases(self, line, expected_type, expected_count):
        """
        Test detection of various AWS secret types in single lines.

        :param line: Line content to scan
        :param expected_type: Expected secret type to be found
        :param expected_count: Expected number of findings
        """
        detector = AWSSecretDetector()
        findings = detector.detect(line, 1)

        assert len(findings) == expected_count
        if expected_count > 0:
            assert findings[0]["secret_type"] == expected_type
            assert findings[0]["column_start"] >= 0
            assert findings[0]["column_end"] > findings[0]["column_start"]

    @pytest.mark.parametrize(
        "line,expected_count,expected_types",
        [
            pytest.param(
                "AKIAIOSFODNN7EXAMPLE and ASIAJ73N6GYZRLJCM52Q",
                2,
                [AWSSecretType.ACCESS_KEY_ID, AWSSecretType.ACCESS_KEY_ID],
                id="two_access_keys_same_line",
            ),
            pytest.param(
                "account 123456789012 and 987654321098",
                2,
                [AWSSecretType.ACCOUNT_ID, AWSSecretType.ACCOUNT_ID],
                id="two_account_ids_same_line",
            ),
            pytest.param(
                'key=AKIAIOSFODNN7EXAMPLE secret="5bEYu26084qjSFyclM'
                '/f2pz4gviSfoOg+mFwBH39"',
                2,
                [
                    AWSSecretType.ACCESS_KEY_ID,
                    AWSSecretType.SECRET_ACCESS_KEY,
                ],
                id="mixed_access_key_and_secret",
            ),
        ],
    )
    def test_detect_multiple_secrets_cases(
        self, line, expected_count, expected_types
    ):
        """
        Test detection of multiple secrets on the same line.

        :param line: Line content to scan
        :param expected_count: Expected number of findings
        :param expected_types: Expected secret types in order
        """
        detector = AWSSecretDetector()
        findings = detector.detect(line, 1)

        assert len(findings) == expected_count
        for i, finding in enumerate(findings):
            assert finding["secret_type"] == expected_types[i]
            assert finding["column_start"] >= 0
            assert finding["column_end"] > finding["column_start"]

    @pytest.mark.parametrize(
        "line,expected_count",
        [
            pytest.param("", 0, id="empty_line"),
            pytest.param("no secrets here", 0, id="no_secrets_plain_text"),
            pytest.param("AKIA123", 0, id="invalid_access_key_too_short"),
            pytest.param("12345", 0, id="account_id_too_short"),
            pytest.param("1234567890123", 0, id="account_id_too_long"),
            pytest.param(
                "BKIAIOSFODNN7EXAMPLE",
                0,
                id="wrong_prefix_not_akia_or_asia",
            ),
            pytest.param(
                "AKIAIOSFODNN7EXAMPLE",
                1,
                id="access_key_at_start_of_line",
            ),
            pytest.param(
                "end with AKIAIOSFODNN7EXAMPLE",
                1,
                id="access_key_at_end_of_line",
            ),
        ],
    )
    def test_detect_edge_cases(self, line, expected_count):
        """
        Test edge cases for secret detection.

        :param line: Line content to scan
        :param expected_count: Expected number of findings
        """
        detector = AWSSecretDetector()
        findings = detector.detect(line, 1)

        assert len(findings) == expected_count

    def test_detect_validates_column_positions(self):
        """Test that detected secrets have correct column positions."""
        detector = AWSSecretDetector()
        line = "prefix AKIAIOSFODNN7EXAMPLE suffix"
        findings = detector.detect(line, 1)

        assert len(findings) == 1
        finding = findings[0]

        start = finding["column_start"]
        end = finding["column_end"]
        extracted = line[start:end]

        assert extracted == "AKIAIOSFODNN7EXAMPLE"

    def test_detect_line_number_parameter_accepted(self):
        """Test that detect accepts line_number parameter."""
        detector = AWSSecretDetector()
        line = "key=AKIAIOSFODNN7EXAMPLE"

        findings_line_1 = detector.detect(line, 1)
        findings_line_100 = detector.detect(line, 100)

        assert len(findings_line_1) == 1
        assert len(findings_line_100) == 1


class TestAWSSecretDetectorValidateSessionToken:
    """Tests for AWSSecretDetector._validate_session_token() method."""

    @pytest.mark.parametrize(
        "token_data,expected_result",
        [
            pytest.param(
                b"\x15\n\x03\x61aws\x10\xf3\xff\xff\xff\xff\xff\xff",
                True,
                id="valid_token_with_aws_signature",
            ),
            pytest.param(
                b"\x00\x00\x00\x00aws\x00\x00\x00",
                True,
                id="valid_token_aws_at_position_4_to_6",
            ),
            pytest.param(
                b"\x15\n\x03\x61xyz\x10\xf3\xff",
                False,
                id="invalid_token_wrong_signature",
            ),
            pytest.param(b"aws", False, id="invalid_token_too_short"),
            pytest.param(
                b"\x00\x00\x00aws\x00",
                False,
                id="invalid_token_aws_at_wrong_position",
            ),
        ],
    )
    def test_validate_session_token_success_cases(
        self, token_data, expected_result
    ):
        """
        Test session token validation with valid and invalid tokens.

        :param token_data: Raw token data to validate
        :param expected_result: Expected validation result
        """
        detector = AWSSecretDetector()
        token_b64 = base64.b64encode(token_data).decode()

        result = detector._validate_session_token(token_b64)

        assert result == expected_result

    @pytest.mark.parametrize(
        "invalid_token",
        [
            pytest.param("not-base64!!!", id="invalid_base64_string"),
            pytest.param("", id="empty_string"),
            pytest.param("YQ==", id="valid_base64_but_too_short"),
        ],
    )
    def test_validate_session_token_error_cases(self, invalid_token):
        """
        Test session token validation handles errors gracefully.

        :param invalid_token: Invalid token string
        """
        detector = AWSSecretDetector()

        result = detector._validate_session_token(invalid_token)

        assert result is False

    def test_validate_session_token_filters_false_positives(self):
        """Test that session token validation reduces false positives."""
        detector = AWSSecretDetector()

        valid_token_data = b"\x15\n\x03\x61aws\x10\xf3" + b"\xff" * 100
        valid_token = base64.b64encode(valid_token_data).decode()

        invalid_token_data = b"\x15\n\x03\x61xyz\x10\xf3" + b"\xff" * 100
        invalid_token = base64.b64encode(invalid_token_data).decode()

        line_valid = f'token="{valid_token}"'
        line_invalid = f'token="{invalid_token}"'

        findings_valid = detector.detect(line_valid, 1)
        findings_invalid = detector.detect(line_invalid, 1)

        assert len(findings_valid) == 1
        assert findings_valid[0]["secret_type"] == AWSSecretType.SESSION_TOKEN
        assert len(findings_invalid) == 0

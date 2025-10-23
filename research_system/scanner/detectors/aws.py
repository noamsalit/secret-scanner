import re
import base64
from enum import Enum
from typing import List, Dict
from .base import SecretDetector


class AWSSecretType(Enum):
    """
    AWS secret types with their patterns.
    
    Based on: https://summitroute.com/blog/2018/06/20/aws_security_credential_formats/
    
    Each enum value is a dict containing:
    - name: Human-readable type name
    - patterns: List of regex patterns to detect this secret type
    
    Pattern details:
    - Access Keys: Start with AKIA (permanent) or ASIA (temporary), followed by 
      16 chars from [A-Z2-7] (base32 without 0,1,8,9)
    - Secret Keys: 40 chars of base64 [A-Za-z0-9+/], needs context to reduce 
      false positives
    - Session Tokens: Longer base64 strings (100+ chars), when decoded contain 
      "aws" signature
    - Account IDs: Exactly 12 digits
    """
    ACCESS_KEY_ID = {
        'name': 'AWS Access Key ID',
        'patterns': [
            r'\b(AKIA[A-Z2-7]{16})\b',
            r'\b(ASIA[A-Z2-7]{16})\b',
        ]
    }
    SECRET_ACCESS_KEY = {
        'name': 'AWS Secret Access Key',
        'patterns': [
            r'(?i)(?:secret|aws).{0,20}?[\'"\s=:>]([A-Za-z0-9+/]{40})(?:[\'"\s<]|$)',
        ]
    }
    SESSION_TOKEN = {
        'name': 'AWS Session Token',
        'patterns': [
            r'(?i)(?:token|session).{0,30}?[\'"\s=:>]([A-Za-z0-9+/=]{100,})(?:[\'"\s<]|$)',
        ]
    }
    ACCOUNT_ID = {
        'name': 'AWS Account ID',
        'patterns': [
            r'\b(\d{12})\b',
        ]
    }

    @property
    def type_name(self) -> str:
        """
        Get the human-readable name of this secret type.
        
        :return: Secret type name
        """
        return self.value['name']

    @property
    def regex_patterns(self) -> List[str]:
        """
        Get the regex patterns for this secret type.
        
        :return: List of regex pattern strings
        """
        return self.value['patterns']


class AWSSecretDetector(SecretDetector):
    """
    Detector for AWS secrets such as access keys, session tokens, account IDs, etc.
    """

    def __init__(self):
        """
        Initialize AWS secret detector with compiled regex patterns.
        
        Example of self.patterns structure:
        {
            AWSSecretType.ACCESS_KEY_ID: [
                re.compile(r'\b(AKIA[A-Z2-7]{16})\b'),
                re.compile(r'\b(ASIA[A-Z2-7]{16})\b')
            ],
            AWSSecretType.SECRET_ACCESS_KEY: [
                re.compile(r'(?i)(?:secret|aws)...')
            ],
            ...
        }
        """
        self.patterns = {}
        for secret_type in AWSSecretType:
            self.patterns[secret_type] = [
                re.compile(pattern) for pattern in secret_type.regex_patterns
            ]

    def get_supported_types(self) -> List[str]:
        """
        Return list of AWS secret types this detector can find.

        :return: List of AWS secret type strings
        """
        return [secret_type.type_name for secret_type in AWSSecretType]

    def detect(self, line: str, line_number: int) -> List[Dict]:
        """
        Scan a single line for AWS secrets.

        :param line: The line content to scan
        :param line_number: The line number (1-indexed)
        :return: List of findings with secret_type, column_start, column_end
        """
        findings = []

        for secret_type, pattern_list in self.patterns.items():
            for pattern in pattern_list:
                for match in pattern.finditer(line):
                    if match.lastindex and match.lastindex >= 1:
                        secret_start = match.start(1)
                        secret_end = match.end(1)
                        matched_text = match.group(1)
                    else:
                        secret_start = match.start()
                        secret_end = match.end()
                        matched_text = match.group()

                    if secret_type == AWSSecretType.SESSION_TOKEN:
                        if not self._validate_session_token(matched_text):
                            continue

                    findings.append({
                        'secret_type': secret_type,
                        'column_start': secret_start,
                        'column_end': secret_end,
                    })

        return findings

    def _validate_session_token(self, token: str) -> bool:
        """
        Validate session token by checking if it decodes to contain 'aws'.
        
        Based on AWS session token format where bytes 4-6 contain 'aws' when 
        base64 decoded.

        :param token: The potential session token
        :return: True if valid session token format
        """
        try:
            decoded = base64.b64decode(token, validate=True)
            if len(decoded) > 6:
                return decoded[4:7] == b'aws'
        except Exception:
            pass
        return False

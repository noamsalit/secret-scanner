from typing import List, Dict
from research_system.scanner.detectors.base import SecretDetector


class FileScanner:
    """
    Scans file content for secrets using multiple detectors.
    
    Coordinates one or more secret detectors to scan file content line by line
    and returns findings with file-level context (path, line numbers, columns).
    """

    def __init__(self, detectors: List[SecretDetector]):
        """
        Initialize file scanner with secret detectors.

        :param detectors: List of SecretDetector instances to use for scanning
        """
        if not detectors:
            raise ValueError("At least one detector must be provided")
        self.detectors = detectors

    def scan(self, content: str, file_path: str) -> List[Dict]:
        """
        Scan file content for secrets.

        :param content: File content as string
        :param file_path: Relative path to the file
        :return: List of findings with file path, line number, secret type,
                 column positions
        """
        findings = []
        
        lines = content.split('\n')
        
        for line_number, line in enumerate(lines, start=1):
            for detector in self.detectors:
                detector_findings = detector.detect(line, line_number)
                
                for finding in detector_findings:
                    findings.append({
                        'file_path': file_path,
                        'line_number': line_number,
                        'secret_type': finding['secret_type'],
                        'column_start': finding['column_start'],
                        'column_end': finding['column_end'],
                    })
        
        return findings

    def get_supported_secret_types(self) -> List[str]:
        """
        Get all secret types supported by configured detectors.

        :return: List of secret type names
        """
        secret_types = []
        for detector in self.detectors:
            secret_types.extend(detector.get_supported_types())
        return secret_types

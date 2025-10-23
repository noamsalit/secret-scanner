from abc import ABC, abstractmethod
from typing import List, Dict


class SecretDetector(ABC):
    """Abstract base class for secret detectors."""

    @abstractmethod
    def get_supported_types(self) -> List[str]:
        """
        Return list of secret type names this detector can find.

        :return: List of secret type strings
        """
        pass

    @abstractmethod
    def detect(self, line: str, line_number: int) -> List[Dict]:
        """
        Scan a single line for secrets.

        :param line: The line content to scan
        :param line_number: The line number (1-indexed)
        :return: List of findings, each dict containing:
                 - secret_type: str (type of secret)
                 - column_start: int (0-indexed start position)
                 - column_end: int (0-indexed end position)
        """
        pass

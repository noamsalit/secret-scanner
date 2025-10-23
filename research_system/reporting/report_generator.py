import json
import csv
import logging
from io import StringIO
from research_system.models import ScanResults

logger = logging.getLogger("secret_scanner.reporting")


class ReportGenerator:
    """Generates reports from scan results in various formats."""
    
    @staticmethod
    def to_json(results: ScanResults, pretty: bool = True) -> str:
        """
        Generate JSON report.
        
        :param results: Scan results
        :param pretty: Pretty print with indentation
        :return: JSON string
        """
        data = results.model_dump(mode='json')
        if pretty:
            return json.dumps(data, indent=2, default=str)
        return json.dumps(data, default=str)
    
    @staticmethod
    def to_text(results: ScanResults, detailed: bool = True) -> str:
        """
        Generate human-readable text report.
        
        :param results: Scan results
        :param detailed: Include detailed findings
        :return: Text string
        """
        lines = []
        lines.append("=" * 60)
        lines.append("SCAN RESULTS SUMMARY")
        lines.append("=" * 60)
        
        lines.append(f"\nRepository: {results.repo_url}")
        lines.append(f"Duration: {results.total_scan_duration:.2f}s")
        lines.append(f"Branches: {', '.join(results.branches_scanned)}")
        lines.append(f"Commits Scanned: {results.total_scanned_commits}")
        lines.append(f"Files Scanned: {results.total_scanned_files}")
        lines.append(f"\nTotal Findings: {results.total_findings}")
        
        if detailed and results.total_findings > 0:
            lines.append("\n" + "-" * 60)
            lines.append("FINDINGS DETAILS")
            lines.append("-" * 60)
            
            for branch_result in results.branch_results:
                if branch_result.total_findings > 0:
                    lines.append(f"\nBranch: {branch_result.branch}")
                    
                    for idx, finding in enumerate(branch_result.findings, 1):
                        lines.append(f"\n  [{idx}] {finding.secret_type}")
                        lines.append(f"      File: {finding.file_path}")
                        lines.append(f"      Line: {finding.line_number}")
                        lines.append(f"      Columns: {finding.column_start}-{finding.column_end}")
                        lines.append(f"      Commit: {finding.commit_sha[:12]}")
                        lines.append(f"      Author: {finding.commit_author}")
                        lines.append(f"      Date: {finding.commit_date}")
        
        if results.has_failures:
            lines.append("\n" + "-" * 60)
            lines.append("FAILURES")
            lines.append("-" * 60)
            for idx, failure in enumerate(results.failures, 1):
                lines.append(f"\n  [{idx}] Type: {failure.failure_type}")
                if failure.branch:
                    lines.append(f"      Branch: {failure.branch}")
                if failure.commit_sha:
                    lines.append(f"      Commit: {failure.commit_sha[:12]}")
                if failure.file_path:
                    lines.append(f"      File: {failure.file_path}")
                lines.append(f"      Error: {failure.error_message}")
        
        lines.append("\n" + "=" * 60)
        return "\n".join(lines)
    
    @staticmethod
    def to_csv(results: ScanResults) -> str:
        """
        Generate CSV report of findings.
        
        :param results: Scan results
        :return: CSV string
        """
        output = StringIO()
        writer = csv.writer(output)
        
        writer.writerow([
            'Branch',
            'Secret Type',
            'File Path',
            'Line Number',
            'Column Start',
            'Column End',
            'Commit SHA',
            'Commit Author',
            'Commit Date',
        ])
        
        for branch_result in results.branch_results:
            for finding in branch_result.findings:
                writer.writerow([
                    branch_result.branch,
                    finding.secret_type,
                    finding.file_path,
                    finding.line_number,
                    finding.column_start,
                    finding.column_end,
                    finding.commit_sha,
                    finding.commit_author,
                    finding.commit_date.isoformat(),
                ])
        
        return output.getvalue()
    
    @staticmethod
    def save_json(results: ScanResults, file_path: str, pretty: bool = True) -> None:
        """
        Save JSON report to file.
        
        :param results: Scan results
        :param file_path: Output file path
        :param pretty: Pretty print with indentation
        """
        logger.info(f"Saving JSON report to: {file_path}")
        try:
            with open(file_path, 'w') as f:
                f.write(ReportGenerator.to_json(results, pretty))
            logger.debug(f"JSON report saved successfully, {results.total_findings} findings")
        except Exception as e:
            logger.error(f"Failed to save JSON report: {str(e)}")
            raise
    
    @staticmethod
    def save_text(results: ScanResults, file_path: str, detailed: bool = True) -> None:
        """
        Save text report to file.
        
        :param results: Scan results
        :param file_path: Output file path
        :param detailed: Include detailed findings
        """
        logger.info(f"Saving text report to: {file_path}")
        try:
            with open(file_path, 'w') as f:
                f.write(ReportGenerator.to_text(results, detailed))
            logger.debug("Text report saved successfully")
        except Exception as e:
            logger.error(f"Failed to save text report: {str(e)}")
            raise
    
    @staticmethod
    def save_csv(results: ScanResults, file_path: str) -> None:
        """
        Save CSV report to file.
        
        :param results: Scan results
        :param file_path: Output file path
        """
        logger.info(f"Saving CSV report to: {file_path}")
        try:
            with open(file_path, 'w') as f:
                f.write(ReportGenerator.to_csv(results))
            logger.debug("CSV report saved successfully")
        except Exception as e:
            logger.error(f"Failed to save CSV report: {str(e)}")
            raise


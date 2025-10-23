import pytest
import json
import csv
from datetime import datetime
from io import StringIO
from research_system.reporting.report_generator import ReportGenerator
from research_system.models import (
    ScanResults,
    BranchScanResult,
    Finding,
    ScanFailure,
)
from research_system.scanner.detectors.aws import AWSSecretType


@pytest.fixture
def sample_results():
    """Create sample scan results for testing."""
    finding1 = Finding(
        secret_type=AWSSecretType.ACCESS_KEY_ID,
        file_path="config/aws.py",
        line_number=10,
        column_start=5,
        column_end=25,
        commit_sha="a" * 40,
        commit_author="John Doe",
        commit_date=datetime(2023, 1, 1, 12, 0, 0),
    )
    
    finding2 = Finding(
        secret_type=AWSSecretType.SECRET_ACCESS_KEY,
        file_path="src/utils.py",
        line_number=45,
        column_start=10,
        column_end=50,
        commit_sha="b" * 40,
        commit_author="Jane Smith",
        commit_date=datetime(2023, 1, 2, 14, 30, 0),
    )
    
    branch_result = BranchScanResult(
        branch="main",
        findings=[finding1, finding2],
        scanned_commits=10,
        scanned_files=50,
        scan_duration=45.5,
        start_time=datetime(2023, 1, 1, 10, 0, 0),
        end_time=datetime(2023, 1, 1, 10, 0, 45),
    )
    
    failure = ScanFailure(
        failure_type="scan_file",
        branch="main",
        commit_sha="c" * 40,
        file_path="locked.txt",
        error_message="Permission denied",
        timestamp=datetime(2023, 1, 1, 10, 0, 30),
    )
    
    return ScanResults(
        repo_url="https://github.com/test/repo.git",
        branch_results=[branch_result],
        total_scan_duration=45.5,
        start_time=datetime(2023, 1, 1, 10, 0, 0),
        end_time=datetime(2023, 1, 1, 10, 0, 45),
        failures=[failure],
    )


@pytest.fixture
def empty_results():
    """Create empty scan results for testing."""
    branch_result = BranchScanResult(
        branch="main",
        findings=[],
        scanned_commits=5,
        scanned_files=20,
        scan_duration=10.0,
        start_time=datetime(2023, 1, 1, 10, 0, 0),
        end_time=datetime(2023, 1, 1, 10, 0, 10),
    )
    
    return ScanResults(
        repo_url="https://github.com/test/repo.git",
        branch_results=[branch_result],
        total_scan_duration=10.0,
        start_time=datetime(2023, 1, 1, 10, 0, 0),
        end_time=datetime(2023, 1, 1, 10, 0, 10),
        failures=[],
    )


class TestReportGeneratorJSON:
    """Tests for JSON report generation."""
    
    def test_to_json_returns_valid_json(self, sample_results):
        """Test that JSON output is valid JSON."""
        output = ReportGenerator.to_json(sample_results)
        
        parsed = json.loads(output)
        assert parsed is not None
        assert isinstance(parsed, dict)
    
    def test_to_json_includes_all_key_fields(self, sample_results):
        """Test that JSON includes all important fields."""
        output = ReportGenerator.to_json(sample_results)
        data = json.loads(output)
        
        assert data['repo_url'] == "https://github.com/test/repo.git"
        assert len(data['branch_results']) == 1
        assert len(data['branch_results'][0]['findings']) == 2
        assert len(data['failures']) == 1
    
    @pytest.mark.parametrize("pretty,expected", [
        pytest.param(True, True, id="pretty_has_indentation"),
        pytest.param(False, False, id="compact_no_indentation"),
    ])
    def test_to_json_pretty_formatting(self, sample_results, pretty, expected):
        """Test pretty vs compact JSON formatting."""
        output = ReportGenerator.to_json(sample_results, pretty=pretty)
        
        has_indentation = '  ' in output or '\n  ' in output
        assert has_indentation == expected
    
    def test_to_json_empty_results(self, empty_results):
        """Test JSON generation with empty results."""
        output = ReportGenerator.to_json(empty_results)
        data = json.loads(output)
        
        assert len(data['branch_results'][0]['findings']) == 0
        assert len(data['failures']) == 0


class TestReportGeneratorText:
    """Tests for text report generation."""
    
    def test_to_text_includes_summary_info(self, sample_results):
        """Test that text includes summary information."""
        output = ReportGenerator.to_text(sample_results)
        
        assert "SCAN RESULTS SUMMARY" in output
        assert "https://github.com/test/repo.git" in output
        assert "Duration: 45.50s" in output
        assert "Commits Scanned: 10" in output
        assert "Files Scanned: 50" in output
        assert "Total Findings: 2" in output
    
    def test_to_text_detailed_includes_findings(self, sample_results):
        """Test that detailed text includes findings."""
        output = ReportGenerator.to_text(sample_results, detailed=True)
        
        assert "FINDINGS DETAILS" in output
        assert "Branch: main" in output
        assert "config/aws.py" in output
        assert "src/utils.py" in output
        assert "John Doe" in output
        assert "Jane Smith" in output
    
    def test_to_text_not_detailed_excludes_findings(self, sample_results):
        """Test that non-detailed text excludes findings."""
        output = ReportGenerator.to_text(sample_results, detailed=False)
        
        assert "FINDINGS DETAILS" not in output
        assert "config/aws.py" not in output
    
    def test_to_text_includes_failures(self, sample_results):
        """Test that text includes failures section."""
        output = ReportGenerator.to_text(sample_results)
        
        assert "FAILURES" in output
        assert "scan_file" in output
        assert "Permission denied" in output
        assert "locked.txt" in output
    
    def test_to_text_empty_results_no_findings(self, empty_results):
        """Test text generation with empty results."""
        output = ReportGenerator.to_text(empty_results)
        
        assert "Total Findings: 0" in output
        assert "FINDINGS DETAILS" not in output
        assert "FAILURES" not in output


class TestReportGeneratorCSV:
    """Tests for CSV report generation."""
    
    def test_to_csv_has_header_row(self, sample_results):
        """Test that CSV has header row."""
        output = ReportGenerator.to_csv(sample_results)
        
        lines = output.strip().split('\n')
        header = lines[0]
        
        assert 'Branch' in header
        assert 'Secret Type' in header
        assert 'File Path' in header
        assert 'Line Number' in header
        assert 'Commit SHA' in header
        assert 'Commit Author' in header
    
    def test_to_csv_includes_all_findings(self, sample_results):
        """Test that CSV includes all findings."""
        output = ReportGenerator.to_csv(sample_results)
        
        lines = output.strip().split('\n')
        assert len(lines) == 3
    
    def test_to_csv_valid_format(self, sample_results):
        """Test that CSV is valid and parseable."""
        output = ReportGenerator.to_csv(sample_results)
        
        reader = csv.DictReader(StringIO(output))
        rows = list(reader)
        
        assert len(rows) == 2
        assert rows[0]['Branch'] == 'main'
        assert rows[0]['File Path'] == 'config/aws.py'
        assert rows[0]['Line Number'] == '10'
        assert rows[1]['File Path'] == 'src/utils.py'
    
    def test_to_csv_empty_results(self, empty_results):
        """Test CSV generation with empty results."""
        output = ReportGenerator.to_csv(empty_results)
        
        lines = output.strip().split('\n')
        assert len(lines) == 1


class TestReportGeneratorSaveFiles:
    """Tests for save to file methods."""
    
    def test_save_json_creates_file(self, sample_results, tmp_path):
        """Test that save_json creates a file."""
        output_file = tmp_path / "results.json"
        
        ReportGenerator.save_json(sample_results, str(output_file))
        
        assert output_file.exists()
        data = json.loads(output_file.read_text())
        assert data['repo_url'] == "https://github.com/test/repo.git"
    
    def test_save_text_creates_file(self, sample_results, tmp_path):
        """Test that save_text creates a file."""
        output_file = tmp_path / "results.txt"
        
        ReportGenerator.save_text(sample_results, str(output_file))
        
        assert output_file.exists()
        content = output_file.read_text()
        assert "SCAN RESULTS SUMMARY" in content
    
    def test_save_csv_creates_file(self, sample_results, tmp_path):
        """Test that save_csv creates a file."""
        output_file = tmp_path / "results.csv"
        
        ReportGenerator.save_csv(sample_results, str(output_file))
        
        assert output_file.exists()
        content = output_file.read_text()
        assert "Branch,Secret Type" in content
    
    @pytest.mark.parametrize("method,filename,content_check", [
        pytest.param(
            'save_json', 'test.json', '"repo_url"',
            id="json_file_content"
        ),
        pytest.param(
            'save_text', 'test.txt', 'SCAN RESULTS',
            id="text_file_content"
        ),
        pytest.param(
            'save_csv', 'test.csv', 'Branch,Secret',
            id="csv_file_content"
        ),
    ])
    def test_save_methods_write_correct_content(
        self, sample_results, tmp_path, method, filename, content_check
    ):
        """Test that save methods write correct content."""
        output_file = tmp_path / filename
        
        save_method = getattr(ReportGenerator, method)
        save_method(sample_results, str(output_file))
        
        content = output_file.read_text()
        assert content_check in content


class TestReportGeneratorEdgeCases:
    """Tests for edge cases."""
    
    def test_multiple_branches(self):
        """Test report generation with multiple branches."""
        branch1 = BranchScanResult(
            branch="main",
            findings=[],
            scanned_commits=5,
            scanned_files=10,
            scan_duration=10.0,
            start_time=datetime(2023, 1, 1),
            end_time=datetime(2023, 1, 1),
        )
        
        branch2 = BranchScanResult(
            branch="develop",
            findings=[],
            scanned_commits=3,
            scanned_files=8,
            scan_duration=5.0,
            start_time=datetime(2023, 1, 1),
            end_time=datetime(2023, 1, 1),
        )
        
        results = ScanResults(
            repo_url="https://github.com/test/repo.git",
            branch_results=[branch1, branch2],
            total_scan_duration=15.0,
            start_time=datetime(2023, 1, 1),
            end_time=datetime(2023, 1, 1),
        )
        
        text = ReportGenerator.to_text(results)
        assert "main, develop" in text or "main,develop" in text
    
    def test_special_characters_in_fields(self):
        """Test handling of special characters in fields."""
        finding = Finding(
            secret_type=AWSSecretType.ACCESS_KEY_ID,
            file_path='path/with spaces/file.py',
            line_number=1,
            column_start=0,
            column_end=20,
            commit_sha="a" * 40,
            commit_author='Author "Nickname" Name',
            commit_date=datetime(2023, 1, 1),
        )
        
        branch_result = BranchScanResult(
            branch="feature/test-branch",
            findings=[finding],
            scanned_commits=1,
            scanned_files=1,
            scan_duration=1.0,
            start_time=datetime(2023, 1, 1),
            end_time=datetime(2023, 1, 1),
        )
        
        results = ScanResults(
            repo_url="https://github.com/test/repo.git",
            branch_results=[branch_result],
            total_scan_duration=1.0,
            start_time=datetime(2023, 1, 1),
            end_time=datetime(2023, 1, 1),
        )
        
        csv_output = ReportGenerator.to_csv(results)
        assert 'path/with spaces/file.py' in csv_output
        
        json_output = ReportGenerator.to_json(results)
        assert 'Author' in json_output and 'Nickname' in json_output


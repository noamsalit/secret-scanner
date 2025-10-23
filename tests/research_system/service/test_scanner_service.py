import pytest
from unittest.mock import Mock, MagicMock, patch, call
from datetime import datetime
from research_system.service.scanner_service import SecretScannerService
from research_system.models import (
    ScanConfig,
    ScanResults,
    ScanState,
    ScanFailure,
)
from research_system.scanner.detectors.aws import AWSSecretType
from research_system.repository.exceptions import (
    CloneError,
    BranchError,
    CommitError,
    FileError,
)


class TestSecretScannerServiceInit:
    """Tests for SecretScannerService initialization."""

    def test_init_with_single_detector(self):
        """Test initialization with single detector."""
        mock_detector = Mock()
        
        service = SecretScannerService([mock_detector])
        
        assert service.detectors == [mock_detector]
        assert service.max_retries == 3
        assert service.retry_wait_multiplier == 1
        assert service.retry_wait_max == 10
        assert isinstance(service.state, ScanState)
        assert service.failures == []

    def test_init_with_custom_retry_params(self):
        """Test initialization with custom retry parameters."""
        mock_detector = Mock()
        
        service = SecretScannerService(
            [mock_detector],
            max_retries=5,
            retry_wait_multiplier=2,
            retry_wait_max=20,
        )
        
        assert service.max_retries == 5
        assert service.retry_wait_multiplier == 2
        assert service.retry_wait_max == 20

    def test_init_with_multiple_detectors(self):
        """Test initialization with multiple detectors."""
        mock_detector1 = Mock()
        mock_detector2 = Mock()
        
        service = SecretScannerService([mock_detector1, mock_detector2])
        
        assert len(service.detectors) == 2
        assert service.detectors == [mock_detector1, mock_detector2]


class TestSecretScannerServiceScanRepository:
    """Tests for scan_repository method."""

    @patch('research_system.service.scanner_service.RepositoryManager')
    def test_scan_repository_success(self, mock_repo_manager_class):
        """Test successful repository scan."""
        mock_detector = Mock()
        mock_repo_manager = MagicMock()
        mock_repo_manager_class.return_value.__enter__.return_value = mock_repo_manager
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_repo_manager.iterate_commits.return_value = iter([mock_commit])
        mock_repo_manager.get_all_files_in_commit.return_value = ["file1.py"]
        mock_repo_manager.get_file_content.return_value = "some content"
        mock_repo_manager.get_commit_metadata.return_value = {
            'sha': mock_commit.hexsha,
            'author': 'John Doe',
            'date': datetime(2023, 1, 1),
        }
        
        service = SecretScannerService([mock_detector])
        service.file_scanner.scan = Mock(return_value=[])
        
        config = ScanConfig(
            repo_url="https://github.com/user/repo.git",
            branch="main",
        )
        
        result = service.scan_repository(config)
        
        assert isinstance(result, ScanResults)
        assert result.repo_url == "https://github.com/user/repo.git"
        assert len(result.branch_results) == 1
        assert result.branch_results[0].branch == "main"
        mock_repo_manager.clone_repository.assert_called_once()
        mock_repo_manager.checkout_branch.assert_called_once_with("main")

    @patch('research_system.service.scanner_service.RepositoryManager')
    def test_scan_repository_clone_failure(self, mock_repo_manager_class):
        """Test repository scan with clone failure."""
        mock_detector = Mock()
        mock_repo_manager = MagicMock()
        mock_repo_manager_class.return_value.__enter__.return_value = mock_repo_manager
        mock_repo_manager.clone_repository.side_effect = CloneError("Clone failed")
        
        service = SecretScannerService([mock_detector])
        config = ScanConfig(repo_url="https://github.com/user/repo.git")
        
        with pytest.raises(CloneError):
            service.scan_repository(config)
        
        assert len(service.failures) == 1
        assert service.failures[0].failure_type == "clone"
        assert "Clone failed" in service.failures[0].error_message

    @patch('research_system.service.scanner_service.RepositoryManager')
    def test_scan_repository_includes_failures_in_results(self, mock_repo_manager_class):
        """Test that failures are included in scan results."""
        mock_detector = Mock()
        mock_repo_manager = MagicMock()
        mock_repo_manager_class.return_value.__enter__.return_value = mock_repo_manager
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_repo_manager.iterate_commits.return_value = iter([mock_commit])
        mock_repo_manager.get_all_files_in_commit.side_effect = CommitError("Error")
        
        service = SecretScannerService([mock_detector])
        config = ScanConfig(repo_url="https://github.com/user/repo.git")
        
        result = service.scan_repository(config)
        
        assert len(result.failures) > 0
        assert result.has_failures


class TestSecretScannerServiceScanBranch:
    """Tests for _scan_branch method."""

    def test_scan_branch_checkout_failure(self):
        """Test branch scan with checkout failure."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_repo_manager.checkout_branch.side_effect = BranchError("Branch not found")
        
        service = SecretScannerService([mock_detector])
        
        with pytest.raises(BranchError):
            service._scan_branch(mock_repo_manager, "nonexistent", None)
        
        assert len(service.failures) == 1
        assert service.failures[0].failure_type == "checkout"
        assert service.failures[0].branch == "nonexistent"

    def test_scan_branch_iterate_commits_failure(self):
        """Test branch scan with iterate commits failure."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_repo_manager.iterate_commits.side_effect = CommitError("Commit error")
        
        service = SecretScannerService([mock_detector])
        
        with pytest.raises(CommitError):
            service._scan_branch(mock_repo_manager, "main", None)
        
        assert len(service.failures) == 1
        assert service.failures[0].failure_type == "iterate_commits"

    def test_scan_branch_single_commit_calls_full_scan(self):
        """Test that first commit triggers full scan."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_repo_manager.iterate_commits.return_value = iter([mock_commit])
        
        service = SecretScannerService([mock_detector])
        service._scan_commit_full = Mock(return_value=([], 0))
        
        result = service._scan_branch(mock_repo_manager, "main", None)
        
        service._scan_commit_full.assert_called_once()
        assert result.scanned_commits == 1

    def test_scan_branch_multiple_commits_calls_diff_scan(self):
        """Test that subsequent commits trigger diff scan."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit1 = Mock()
        mock_commit1.hexsha = "c1" * 20
        mock_commit2 = Mock()
        mock_commit2.hexsha = "c2" * 20
        mock_repo_manager.iterate_commits.return_value = iter([mock_commit1, mock_commit2])
        
        service = SecretScannerService([mock_detector])
        service._scan_commit_full = Mock(return_value=([], 0))
        service._scan_commit_diff = Mock(return_value=([], 0))
        
        result = service._scan_branch(mock_repo_manager, "main", None)
        
        service._scan_commit_full.assert_called_once()
        service._scan_commit_diff.assert_called_once()
        assert result.scanned_commits == 2


class TestSecretScannerServiceScanCommitFull:
    """Tests for _scan_commit_full method."""

    def test_scan_commit_full_success(self):
        """Test full commit scan with files."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        
        mock_repo_manager.get_all_files_in_commit.return_value = ["file1.py", "file2.py"]
        
        service = SecretScannerService([mock_detector])
        service._scan_file = Mock(return_value=[])
        
        findings, file_count = service._scan_commit_full(mock_repo_manager, mock_commit)
        
        assert file_count == 2
        assert service._scan_file.call_count == 2

    def test_scan_commit_full_get_files_failure(self):
        """Test full commit scan with get files failure."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        
        mock_repo_manager.get_all_files_in_commit.side_effect = CommitError("Error")
        
        service = SecretScannerService([mock_detector])
        
        findings, file_count = service._scan_commit_full(mock_repo_manager, mock_commit)
        
        assert findings == []
        assert file_count == 0
        assert len(service.failures) == 1
        assert service.failures[0].failure_type == "get_all_files"

    def test_scan_commit_full_tracks_files_with_secrets(self):
        """Test that files with secrets are tracked in state."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        
        mock_repo_manager.get_all_files_in_commit.return_value = ["file1.py"]
        
        mock_finding = {
            'secret_type': AWSSecretType.ACCESS_KEY_ID,
            'line_number': 1,
            'column_start': 0,
            'column_end': 20,
        }
        
        service = SecretScannerService([mock_detector])
        service._scan_file = Mock(return_value=[Mock()])
        
        service._scan_commit_full(mock_repo_manager, mock_commit)
        
        assert mock_commit.hexsha in service.state.files_with_secrets
        assert "file1.py" in service.state.files_with_secrets[mock_commit.hexsha]


class TestSecretScannerServiceScanCommitDiff:
    """Tests for _scan_commit_diff method (including backtracking)."""

    def test_scan_commit_diff_scans_changed_files(self):
        """Test that diff scan processes changed files."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_prev_commit = Mock()
        mock_prev_commit.hexsha = "d" * 40
        
        mock_repo_manager.get_changed_files.return_value = ["changed.py"]
        
        service = SecretScannerService([mock_detector])
        service._scan_file = Mock(return_value=[])
        
        findings, file_count = service._scan_commit_diff(
            mock_repo_manager, mock_commit, mock_prev_commit
        )
        
        assert file_count == 1
        service._scan_file.assert_called_once()

    def test_scan_commit_diff_get_changed_files_failure(self):
        """Test diff scan with get changed files failure."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_prev_commit = Mock()
        
        mock_repo_manager.get_changed_files.side_effect = CommitError("Error")
        
        service = SecretScannerService([mock_detector])
        
        findings, file_count = service._scan_commit_diff(
            mock_repo_manager, mock_commit, mock_prev_commit
        )
        
        assert findings == []
        assert file_count == 0
        assert len(service.failures) == 1

    def test_scan_commit_diff_backtracking_scans_unchanged_files_with_secrets(self):
        """Test backtracking: unchanged files with secrets are re-scanned."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_prev_commit = Mock()
        mock_prev_commit.hexsha = "d" * 40
        
        mock_repo_manager.get_changed_files.return_value = ["changed.py"]
        
        service = SecretScannerService([mock_detector])
        service.state.mark_file_has_secret(mock_prev_commit.hexsha, "unchanged_secret.py")
        service._scan_file = Mock(return_value=[Mock()])
        
        findings, file_count = service._scan_commit_diff(
            mock_repo_manager, mock_commit, mock_prev_commit
        )
        
        assert file_count == 2
        assert service._scan_file.call_count == 2
        
        call_args_list = [call[0][2] for call in service._scan_file.call_args_list]
        assert "changed.py" in call_args_list
        assert "unchanged_secret.py" in call_args_list

    def test_scan_commit_diff_backtracking_skips_changed_files(self):
        """Test backtracking: files already scanned as changed are skipped."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_prev_commit = Mock()
        mock_prev_commit.hexsha = "d" * 40
        
        mock_repo_manager.get_changed_files.return_value = ["changed.py"]
        
        service = SecretScannerService([mock_detector])
        service.state.mark_file_has_secret(mock_prev_commit.hexsha, "changed.py")
        service._scan_file = Mock(return_value=[])
        
        findings, file_count = service._scan_commit_diff(
            mock_repo_manager, mock_commit, mock_prev_commit
        )
        
        assert file_count == 1
        service._scan_file.assert_called_once_with(
            mock_repo_manager, mock_commit, "changed.py"
        )

    def test_scan_commit_diff_backtracking_tracks_secrets_in_older_commit(self):
        """Test backtracking: secrets found in older commits are tracked."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_prev_commit = Mock()
        mock_prev_commit.hexsha = "d" * 40
        
        mock_repo_manager.get_changed_files.return_value = []
        
        service = SecretScannerService([mock_detector])
        service.state.mark_file_has_secret(mock_prev_commit.hexsha, "secret.py")
        service._scan_file = Mock(return_value=[Mock()])
        
        service._scan_commit_diff(
            mock_repo_manager, mock_commit, mock_prev_commit
        )
        
        assert mock_commit.hexsha in service.state.files_with_secrets
        assert "secret.py" in service.state.files_with_secrets[mock_commit.hexsha]

    def test_scan_commit_diff_backtracking_no_secrets_in_previous_commit(self):
        """Test backtracking: no extra scans if previous commit had no secrets."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_prev_commit = Mock()
        mock_prev_commit.hexsha = "d" * 40
        
        mock_repo_manager.get_changed_files.return_value = ["changed.py"]
        
        service = SecretScannerService([mock_detector])
        service._scan_file = Mock(return_value=[])
        
        findings, file_count = service._scan_commit_diff(
            mock_repo_manager, mock_commit, mock_prev_commit
        )
        
        assert file_count == 1
        service._scan_file.assert_called_once()

    def test_scan_commit_diff_backtracking_multiple_files_with_secrets(self):
        """Test backtracking: multiple unchanged files with secrets are scanned."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_prev_commit = Mock()
        mock_prev_commit.hexsha = "d" * 40
        
        mock_repo_manager.get_changed_files.return_value = []
        
        service = SecretScannerService([mock_detector])
        service.state.mark_file_has_secret(mock_prev_commit.hexsha, "secret1.py")
        service.state.mark_file_has_secret(mock_prev_commit.hexsha, "secret2.py")
        service.state.mark_file_has_secret(mock_prev_commit.hexsha, "secret3.py")
        service._scan_file = Mock(return_value=[Mock()])
        
        findings, file_count = service._scan_commit_diff(
            mock_repo_manager, mock_commit, mock_prev_commit
        )
        
        assert file_count == 3
        assert service._scan_file.call_count == 3


class TestSecretScannerServiceScanFile:
    """Tests for _scan_file method."""

    def test_scan_file_success_with_findings(self):
        """Test successful file scan with findings."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        mock_commit.hexsha = "a" * 40
        
        mock_repo_manager.get_file_content.return_value = "content"
        mock_repo_manager.get_commit_metadata.return_value = {
            'sha': mock_commit.hexsha,
            'author': 'John Doe',
            'date': datetime(2023, 1, 1),
        }
        
        service = SecretScannerService([mock_detector])
        service._get_file_content_with_retry = Mock(return_value="content")
        service.file_scanner.scan = Mock(return_value=[{
            'secret_type': AWSSecretType.ACCESS_KEY_ID,
            'line_number': 1,
            'column_start': 0,
            'column_end': 20,
        }])
        
        findings = service._scan_file(mock_repo_manager, mock_commit, "test.py")
        
        assert len(findings) == 1
        assert findings[0].file_path == "test.py"
        assert findings[0].commit_sha == mock_commit.hexsha
        assert findings[0].commit_author == 'John Doe'

    def test_scan_file_success_no_findings(self):
        """Test successful file scan with no findings."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        mock_commit.hexsha = "b" * 40
        
        mock_repo_manager.get_commit_metadata.return_value = {
            'sha': mock_commit.hexsha,
            'author': 'John Doe',
            'date': datetime(2023, 1, 1),
        }
        
        service = SecretScannerService([mock_detector])
        service._get_file_content_with_retry = Mock(return_value="content")
        service.file_scanner.scan = Mock(return_value=[])
        
        findings = service._scan_file(mock_repo_manager, mock_commit, "test.py")
        
        assert findings == []

    def test_scan_file_failure_records_and_returns_empty(self):
        """Test file scan failure records error and returns empty list."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        
        service = SecretScannerService([mock_detector])
        service._get_file_content_with_retry = Mock(side_effect=FileError("Read error"))
        
        findings = service._scan_file(mock_repo_manager, mock_commit, "test.py")
        
        assert findings == []
        assert len(service.failures) == 1
        assert service.failures[0].failure_type == "scan_file"
        assert service.failures[0].file_path == "test.py"


class TestSecretScannerServiceRetry:
    """Tests for retry mechanism."""

    def test_get_all_files_with_retry_success_after_retry(self):
        """Test that get_all_files retries and succeeds."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        
        call_count = 0
        def side_effect(*args):
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise CommitError("Temporary error")
            return ["file1.py"]
        
        mock_repo_manager.get_all_files_in_commit.side_effect = side_effect
        
        service = SecretScannerService([mock_detector])
        
        result = service._get_all_files_with_retry(mock_repo_manager, mock_commit)
        
        assert result == ["file1.py"]
        assert call_count == 2

    def test_get_changed_files_with_retry_success_after_retry(self):
        """Test that get_changed_files retries and succeeds."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        
        call_count = 0
        def side_effect(*args):
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise CommitError("Temporary error")
            return ["changed.py"]
        
        mock_repo_manager.get_changed_files.side_effect = side_effect
        
        service = SecretScannerService([mock_detector])
        
        result = service._get_changed_files_with_retry(mock_repo_manager, mock_commit)
        
        assert result == ["changed.py"]
        assert call_count == 2

    def test_get_file_content_with_retry_success_after_retry(self):
        """Test that get_file_content retries and succeeds."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_commit = Mock()
        
        call_count = 0
        def side_effect(*args):
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise FileError("Temporary error")
            return "file content"
        
        mock_repo_manager.get_file_content.side_effect = side_effect
        
        service = SecretScannerService([mock_detector])
        
        result = service._get_file_content_with_retry(
            mock_repo_manager, mock_commit, "test.py"
        )
        
        assert result == "file content"
        assert call_count == 2


class TestSecretScannerServiceFailureRecording:
    """Tests for failure recording."""

    @pytest.mark.parametrize("failure_data", [
        pytest.param(
            {
                'failure_type': 'clone',
                'error_message': 'Repository not found',
            },
            id="clone_failure"
        ),
        pytest.param(
            {
                'failure_type': 'checkout',
                'branch': 'main',
                'error_message': 'Branch not found',
            },
            id="checkout_failure_with_branch"
        ),
        pytest.param(
            {
                'failure_type': 'get_all_files',
                'commit_sha': 'abc123' * 7,
                'error_message': 'Commit error',
            },
            id="commit_failure_with_sha"
        ),
        pytest.param(
            {
                'failure_type': 'scan_file',
                'commit_sha': 'def456' * 7,
                'file_path': 'test.py',
                'error_message': 'File read error',
            },
            id="file_failure_with_all_context"
        ),
    ])
    def test_record_failure_creates_failure_object(self, failure_data):
        """Test that _record_failure creates proper ScanFailure objects."""
        mock_detector = Mock()
        service = SecretScannerService([mock_detector])
        
        service._record_failure(**failure_data)
        
        assert len(service.failures) == 1
        failure = service.failures[0]
        
        assert failure.failure_type == failure_data['failure_type']
        assert failure.error_message == failure_data['error_message']
        
        if 'branch' in failure_data:
            assert failure.branch == failure_data['branch']
        if 'commit_sha' in failure_data:
            assert failure.commit_sha == failure_data['commit_sha']
        if 'file_path' in failure_data:
            assert failure.file_path == failure_data['file_path']
        
        assert isinstance(failure.timestamp, datetime)

    def test_record_failure_accumulates_multiple_failures(self):
        """Test that multiple failures are accumulated."""
        mock_detector = Mock()
        service = SecretScannerService([mock_detector])
        
        service._record_failure('clone', error_message='Error 1')
        service._record_failure('checkout', branch='main', error_message='Error 2')
        service._record_failure('scan_file', file_path='test.py', error_message='Error 3')
        
        assert len(service.failures) == 3
        assert service.failures[0].failure_type == 'clone'
        assert service.failures[1].failure_type == 'checkout'
        assert service.failures[2].failure_type == 'scan_file'


class TestSecretScannerServiceStateTracking:
    """Tests for state tracking across operations."""

    def test_state_tracks_scanned_branches(self):
        """Test that state tracks scanned branches."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        mock_repo_manager.iterate_commits.return_value = iter([])
        
        service = SecretScannerService([mock_detector])
        
        service._scan_branch(mock_repo_manager, "main", None)
        
        assert "main" in service.state.scanned_branches

    def test_state_tracks_scanned_commits(self):
        """Test that state tracks scanned commits."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit = Mock()
        mock_commit.hexsha = "c" * 40
        mock_repo_manager.iterate_commits.return_value = iter([mock_commit])
        
        service = SecretScannerService([mock_detector])
        service._scan_commit_full = Mock(return_value=([], 0))
        
        service._scan_branch(mock_repo_manager, "main", None)
        
        assert mock_commit.hexsha in service.state.scanned_commits

    def test_state_tracks_files_with_secrets_correctly(self):
        """Test that state correctly tracks which files have secrets in which commits."""
        mock_detector = Mock()
        service = SecretScannerService([mock_detector])
        
        service.state.mark_file_has_secret("commit1", "file1.py")
        service.state.mark_file_has_secret("commit1", "file2.py")
        service.state.mark_file_has_secret("commit2", "file1.py")
        
        assert service.state.has_secrets_in_commit("commit1", "file1.py")
        assert service.state.has_secrets_in_commit("commit1", "file2.py")
        assert service.state.has_secrets_in_commit("commit2", "file1.py")
        assert not service.state.has_secrets_in_commit("commit2", "file2.py")


class TestSecretScannerServiceCheckpoint:
    """Tests for checkpoint save/load functionality."""

    def test_save_checkpoint_creates_file(self, tmp_path):
        """Test that checkpoint file is created."""
        mock_detector = Mock()
        service = SecretScannerService([mock_detector])
        
        checkpoint_file = tmp_path / "checkpoint.json"
        service.checkpoint_file = str(checkpoint_file)
        service.state.mark_commit_scanned("abc123")
        
        service._save_checkpoint()
        
        assert checkpoint_file.exists()

    def test_save_checkpoint_includes_state_findings_failures(self, tmp_path):
        """Test that checkpoint saves state, findings, and failures."""
        mock_detector = Mock()
        service = SecretScannerService([mock_detector])
        
        checkpoint_file = tmp_path / "checkpoint.json"
        service.checkpoint_file = str(checkpoint_file)
        
        service.state.mark_commit_scanned("abc123")
        service.findings.append(Mock(model_dump=lambda: {"test": "finding"}))
        service.failures.append(ScanFailure(
            failure_type="test",
            error_message="test error"
        ))
        
        service._save_checkpoint()
        
        import json
        with open(checkpoint_file) as f:
            data = json.load(f)
        
        assert "state" in data
        assert "findings" in data
        assert "failures" in data
        assert "abc123" in data["state"]["scanned_commits"]

    def test_load_checkpoint_restores_state(self, tmp_path):
        """Test that checkpoint loads state correctly."""
        mock_detector = Mock()
        service = SecretScannerService([mock_detector])
        
        checkpoint_file = tmp_path / "checkpoint.json"
        service.checkpoint_file = str(checkpoint_file)
        
        service.state.mark_commit_scanned("abc123")
        service.state.mark_branch_scanned("main")
        service._save_checkpoint()
        
        service2 = SecretScannerService([mock_detector])
        service2.checkpoint_file = str(checkpoint_file)
        service2._load_checkpoint()
        
        assert "abc123" in service2.state.scanned_commits
        assert "main" in service2.state.scanned_branches

    def test_load_checkpoint_no_file_does_not_crash(self):
        """Test that loading non-existent checkpoint doesn't crash."""
        mock_detector = Mock()
        service = SecretScannerService([mock_detector])
        
        service.checkpoint_file = "/nonexistent/checkpoint.json"
        service._load_checkpoint()
        
        assert service.state.scanned_commits == []

    def test_resume_skips_already_scanned_commits(self):
        """Test that resume skips already scanned commits."""
        mock_detector = Mock()
        mock_repo_manager = Mock()
        
        mock_commit1 = Mock()
        mock_commit1.hexsha = "c1" * 20
        mock_commit2 = Mock()
        mock_commit2.hexsha = "c2" * 20
        
        mock_repo_manager.iterate_commits.return_value = iter([
            mock_commit1, mock_commit2
        ])
        
        service = SecretScannerService([mock_detector])
        service.state.mark_commit_scanned(mock_commit1.hexsha)
        service._scan_commit_full = Mock(return_value=([], 0))
        service._scan_commit_diff = Mock(return_value=([], 0))
        
        service._scan_branch(mock_repo_manager, "main", None)
        
        service._scan_commit_full.assert_not_called()
        service._scan_commit_diff.assert_called_once()

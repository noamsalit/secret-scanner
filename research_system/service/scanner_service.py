from datetime import datetime
from typing import List, Dict, Optional
import json
import logging
from pathlib import Path
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type,
)

from research_system.models import (
    ScanConfig,
    ScanResults,
    BranchScanResult,
    Finding,
    ScanState,
    ScanFailure,
)
from research_system.repository.manager import RepositoryManager
from research_system.repository.exceptions import (
    RepositoryError,
    CommitError,
    FileError,
)
from research_system.scanner.file_scanner import FileScanner
from research_system.scanner.detectors.base import SecretDetector


class SecretScannerService:
    """Orchestrates the secret scanning process across repository commits."""
    
    def __init__(
        self,
        detectors: List[SecretDetector],
        max_retries: int = 3,
        retry_wait_multiplier: int = 1,
        retry_wait_max: int = 10,
    ):
        """
        Initialize the scanner service.
        
        :param detectors: List of secret detectors to use
        :param max_retries: Maximum number of retry attempts
        :param retry_wait_multiplier: Multiplier for exponential backoff
        :param retry_wait_max: Maximum wait time between retries in seconds
        """
        self.detectors = detectors
        self.file_scanner = FileScanner(detectors)
        self.max_retries = max_retries
        self.retry_wait_multiplier = retry_wait_multiplier
        self.retry_wait_max = retry_wait_max
        self.state = ScanState()
        self.failures: List[ScanFailure] = []
        self.findings: List[Finding] = []
        self.checkpoint_file: Optional[str] = None
        self.last_checkpoint_time: Optional[datetime] = None
        self.logger = logging.getLogger("secret_scanner.service")
    
    def scan_repository(self, config: ScanConfig) -> ScanResults:
        """
        Scan a repository for secrets.
        
        :param config: Scan configuration
        :return: Scan results with findings and metadata
        """
        start_time = datetime.now()
        self.logger.info(f"Starting repository scan: {config.repo_url}")
        self.logger.info(f"Branch: {config.branch}, Commits: {config.num_commits or 'all'}")
        
        self.checkpoint_file = config.checkpoint_file
        if self.checkpoint_file:
            self.logger.info(f"Checkpoint file configured: {self.checkpoint_file}")
            self._load_checkpoint()
        
        with RepositoryManager(
            repo_url=config.repo_url,
            github_token=config.github_token,
            clone_path=config.clone_path,
        ) as repo_manager:
            try:
                repo_manager.clone_repository()
            except RepositoryError as e:
                self.logger.error(f"Failed to clone repository: {str(e)}")
                self._record_failure(
                    failure_type="clone",
                    error_message=str(e)
                )
                raise
            
            branch_result = self._scan_branch(
                repo_manager=repo_manager,
                branch=config.branch,
                num_commits=config.num_commits,
            )
            
            end_time = datetime.now()
            total_duration = (end_time - start_time).total_seconds()
            
            self.logger.info(f"Scan completed in {total_duration:.2f}s")
            self.logger.info(f"Total findings: {len(self.findings)}, Failures: {len(self.failures)}")
            
            return ScanResults(
                repo_url=config.repo_url,
                branch_results=[branch_result],
                total_scan_duration=total_duration,
                start_time=start_time,
                end_time=end_time,
                failures=self.failures,
            )
    
    def _scan_branch(
        self,
        repo_manager: RepositoryManager,
        branch: str,
        num_commits: Optional[int] = None,
    ) -> BranchScanResult:
        """
        Scan a specific branch.
        
        :param repo_manager: Repository manager instance
        :param branch: Branch name to scan
        :param num_commits: Number of commits to scan (None = all)
        :return: Branch scan results
        """
        start_time = datetime.now()
        scanned_commit_count = 0
        scanned_file_count = 0
        
        self.logger.info(f"Scanning branch: {branch}")
        
        try:
            repo_manager.checkout_branch(branch)
        except RepositoryError as e:
            self.logger.error(f"Failed to checkout branch {branch}: {str(e)}")
            self._record_failure(
                failure_type="checkout",
                branch=branch,
                error_message=str(e)
            )
            raise
        
        self.state.mark_branch_scanned(branch)
        
        try:
            commits = list(repo_manager.iterate_commits(branch, num_commits))
            self.logger.info(f"Found {len(commits)} commits to scan")
        except RepositoryError as e:
            self.logger.error(f"Failed to iterate commits on branch {branch}: {str(e)}")
            self._record_failure(
                failure_type="iterate_commits",
                branch=branch,
                error_message=str(e)
            )
            raise
        
        for idx, commit in enumerate(commits):
            commit_sha = commit.hexsha
            
            if commit_sha in self.state.scanned_commits:
                self.logger.debug(f"Skipping already scanned commit {commit_sha[:12]}")
                continue
            
            self.logger.debug(f"Scanning commit {idx+1}/{len(commits)}: {commit_sha[:12]}")
            
            if idx == 0:
                self.logger.debug("Performing full scan of latest commit")
                commit_findings, file_count = self._scan_commit_full(
                    repo_manager, commit
                )
            else:
                self.logger.debug("Performing diff-based scan")
                commit_findings, file_count = self._scan_commit_diff(
                    repo_manager, commit, commits[idx - 1]
                )
            
            if commit_findings:
                self.logger.info(f"Found {len(commit_findings)} secrets in commit {commit_sha[:12]}")
            
            self.findings.extend(commit_findings)
            scanned_commit_count += 1
            scanned_file_count += file_count
            self.state.mark_commit_scanned(commit_sha)
            
            self._maybe_save_checkpoint()
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        return BranchScanResult(
            branch=branch,
            findings=self.findings,
            scanned_commits=scanned_commit_count,
            scanned_files=scanned_file_count,
            scan_duration=duration,
            start_time=start_time,
            end_time=end_time,
        )
    
    def _scan_commit_full(
        self,
        repo_manager: RepositoryManager,
        commit,
    ) -> tuple[List[Finding], int]:
        """
        Perform a full scan of all files in a commit.
        
        :param repo_manager: Repository manager instance
        :param commit: Git commit object
        :return: Tuple of (findings, number of files scanned)
        """
        findings: List[Finding] = []
        file_count = 0
        
        try:
            all_files = self._get_all_files_with_retry(
                repo_manager, commit
            )
        except Exception as e:
            self._record_failure(
                failure_type="get_all_files",
                commit_sha=commit.hexsha,
                error_message=str(e)
            )
            return findings, file_count
        
        for file_path in all_files:
            file_findings = self._scan_file(
                repo_manager, commit, file_path
            )
            
            if file_findings:
                findings.extend(file_findings)
                self.state.mark_file_has_secret(commit.hexsha, file_path)
            
            self.state.mark_file_scanned(file_path)
            file_count += 1
        
        return findings, file_count
    
    def _scan_commit_diff(
        self,
        repo_manager: RepositoryManager,
        commit,
        previous_commit,
    ) -> tuple[List[Finding], int]:
        """
        Scan only changed files in a commit (diff-based scanning).
        Also backtrack unchanged files that had secrets in previous commit.
        
        :param repo_manager: Repository manager instance
        :param commit: Current git commit object
        :param previous_commit: Previous git commit object (more recent)
        :return: Tuple of (findings, number of files scanned)
        """
        findings: List[Finding] = []
        file_count = 0
        
        try:
            changed_files = self._get_changed_files_with_retry(
                repo_manager, commit
            )
        except Exception as e:
            self._record_failure(
                failure_type="get_changed_files",
                commit_sha=commit.hexsha,
                error_message=str(e)
            )
            return findings, file_count
        
        for file_path in changed_files:
            file_findings = self._scan_file(
                repo_manager, commit, file_path
            )
            
            if file_findings:
                findings.extend(file_findings)
                self.state.mark_file_has_secret(commit.hexsha, file_path)
            
            file_count += 1
        
        if previous_commit.hexsha in self.state.files_with_secrets:
            files_with_secrets = self.state.files_with_secrets[
                previous_commit.hexsha
            ]
            
            for file_path in files_with_secrets:
                if file_path in changed_files:
                    continue
                
                file_findings = self._scan_file(
                    repo_manager, commit, file_path
                )
                
                if file_findings:
                    findings.extend(file_findings)
                    self.state.mark_file_has_secret(commit.hexsha, file_path)
                
                file_count += 1
        
        return findings, file_count
    
    def _scan_file(
        self,
        repo_manager: RepositoryManager,
        commit,
        file_path: str,
    ) -> List[Finding]:
        """
        Scan a single file for secrets.
        
        :param repo_manager: Repository manager instance
        :param commit: Git commit object
        :param file_path: Path to file
        :return: List of findings
        """
        try:
            content = self._get_file_content_with_retry(
                repo_manager, commit, file_path
            )
            
            metadata = repo_manager.get_commit_metadata(commit)
            
            raw_findings = self.file_scanner.scan(content, file_path)
            
            findings = []
            for raw_finding in raw_findings:
                finding = Finding(
                    secret_type=raw_finding['secret_type'],
                    file_path=file_path,
                    line_number=raw_finding['line_number'],
                    column_start=raw_finding['column_start'],
                    column_end=raw_finding['column_end'],
                    commit_sha=commit.hexsha,
                    commit_author=metadata['author'],
                    commit_date=metadata['date'],
                )
                findings.append(finding)
            
            return findings
            
        except Exception as e:
            self._record_failure(
                failure_type="scan_file",
                commit_sha=commit.hexsha,
                file_path=file_path,
                error_message=str(e)
            )
            return []
    
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, max=10),
        retry=retry_if_exception_type((CommitError, FileError)),
        reraise=True,
    )
    def _get_all_files_with_retry(
        self, repo_manager: RepositoryManager, commit
    ) -> List[str]:
        """
        Get all files in commit with retry logic.
        
        :param repo_manager: Repository manager instance
        :param commit: Git commit object
        :return: List of file paths
        """
        return repo_manager.get_all_files_in_commit(commit)
    
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, max=10),
        retry=retry_if_exception_type((CommitError,)),
        reraise=True,
    )
    def _get_changed_files_with_retry(
        self, repo_manager: RepositoryManager, commit
    ) -> List[str]:
        """
        Get changed files in commit with retry logic.
        
        :param repo_manager: Repository manager instance
        :param commit: Git commit object
        :return: List of file paths
        """
        return repo_manager.get_changed_files(commit)
    
    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, max=10),
        retry=retry_if_exception_type((FileError,)),
        reraise=True,
    )
    def _get_file_content_with_retry(
        self, repo_manager: RepositoryManager, commit, file_path: str
    ) -> str:
        """
        Get file content with retry logic.
        
        :param repo_manager: Repository manager instance
        :param commit: Git commit object
        :param file_path: Path to file
        :return: File content
        """
        return repo_manager.get_file_content(commit, file_path)
    
    def _record_failure(
        self,
        failure_type: str,
        branch: Optional[str] = None,
        commit_sha: Optional[str] = None,
        file_path: Optional[str] = None,
        error_message: str = "",
    ) -> None:
        """
        Record a failure during scanning.
        
        :param failure_type: Type of failure
        :param branch: Branch name (if applicable)
        :param commit_sha: Commit SHA (if applicable)
        :param file_path: File path (if applicable)
        :param error_message: Error message
        """
        self.logger.warning(f"Recording failure: {failure_type} - {error_message}")
        failure = ScanFailure(
            failure_type=failure_type,
            branch=branch,
            commit_sha=commit_sha,
            file_path=file_path,
            error_message=error_message,
            timestamp=datetime.now(),
        )
        self.failures.append(failure)
    
    def _load_checkpoint(self) -> None:
        """Load state from checkpoint file if it exists."""
        if not self.checkpoint_file:
            return
        
        checkpoint_path = Path(self.checkpoint_file)
        if not checkpoint_path.exists():
            self.logger.info("No checkpoint file found, starting fresh scan")
            return
        
        try:
            self.logger.info(f"Loading checkpoint from {self.checkpoint_file}")
            with open(checkpoint_path, 'r') as f:
                checkpoint_data = json.load(f)
                self.state = ScanState(**checkpoint_data.get('state', {}))
                
                self.findings = [
                    Finding(**f) for f in checkpoint_data.get('findings', [])
                ]
                self.failures = [
                    ScanFailure(**f) for f in checkpoint_data.get('failures', [])
                ]
            self.logger.info(f"Loaded checkpoint: {len(self.state.scanned_commits)} commits, "
                           f"{len(self.findings)} findings, {len(self.failures)} failures")
        except Exception as e:
            self.logger.warning(f"Failed to load checkpoint: {str(e)}, starting fresh")
    
    def _save_checkpoint(self) -> None:
        """Save current state to checkpoint file."""
        if not self.checkpoint_file:
            return
        
        try:
            checkpoint_path = Path(self.checkpoint_file)
            checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
            
            checkpoint_data = {
                'state': self.state.model_dump(),
                'findings': [f.model_dump() for f in self.findings],
                'failures': [f.model_dump() for f in self.failures],
            }
            
            with open(checkpoint_path, 'w') as f:
                json.dump(checkpoint_data, f, default=str)
            
            self.last_checkpoint_time = datetime.now()
            self.logger.info(f"Checkpoint saved: {len(self.state.scanned_commits)} commits, "
                           f"{len(self.findings)} findings")
        except Exception as e:
            self.logger.warning(f"Failed to save checkpoint: {str(e)}")
    
    def _maybe_save_checkpoint(self) -> None:
        """Save checkpoint if 5 minutes have passed since last save."""
        if not self.checkpoint_file:
            return
        
        now = datetime.now()
        if (self.last_checkpoint_time is None or 
            (now - self.last_checkpoint_time).total_seconds() >= 300):
            self._save_checkpoint()


from datetime import datetime
from typing import List, Optional, Union, Any
from pydantic import BaseModel, Field, field_validator, field_serializer
from research_system.scanner.detectors.aws import AWSSecretType


SecretTypeUnion = Union[AWSSecretType]


class Finding(BaseModel):
    """Represents a single secret finding in the repository."""
    secret_type: SecretTypeUnion = Field(..., description="Type of secret detected")
    file_path: str = Field(..., description="Path to file containing secret")
    line_number: int = Field(..., ge=1, description="Line number (1-indexed)")
    column_start: int = Field(..., ge=0, description="Column start position")
    column_end: int = Field(..., ge=0, description="Column end position")
    commit_sha: str = Field(..., min_length=40, max_length=40, description="Commit SHA")
    commit_author: str = Field(..., description="Commit author name")
    commit_date: datetime = Field(..., description="Commit timestamp")

    @field_validator('commit_sha')
    @classmethod
    def validate_sha(cls, v: str) -> str:
        """
        Validate that SHA is a valid hex string.
        
        :param v: The commit SHA to validate
        :return: Lowercase SHA string
        """
        if not all(c in '0123456789abcdef' for c in v.lower()):
            raise ValueError('SHA must be a valid hexadecimal string')
        return v.lower()

    @field_serializer('secret_type')
    def serialize_secret_type(self, secret_type: SecretTypeUnion) -> str:
        """
        Serialize secret type enum to its human-readable name.
        
        :param secret_type: The secret type enum value
        :return: Human-readable secret type name
        """
        return secret_type.type_name


class ScanConfig(BaseModel):
    """Configuration for a repository scan."""
    repo_url: str = Field(..., description="Git repository URL")
    branch: str = Field(default="main", description="Branch to scan")
    num_commits: Optional[int] = Field(
        default=None, 
        ge=1, 
        description="Number of commits to scan (None = all)"
    )
    github_token: Optional[str] = Field(
        default=None, 
        description="GitHub token for private repos"
    )
    clone_path: Optional[str] = Field(
        default=None, 
        description="Path to clone repo (None = temp)"
    )
    checkpoint_file: Optional[str] = Field(
        default=None,
        description="Path to checkpoint file for resume capability"
    )

    @field_validator('repo_url')
    @classmethod
    def validate_repo_url(cls, v: str) -> str:
        """
        Validate repository URL format.
        
        :param v: The repository URL to validate
        :return: The validated URL
        """
        if not (v.startswith('https://') or v.startswith('git@')):
            raise ValueError('Repository URL must start with https:// or git@')
        return v


class BranchScanResult(BaseModel):
    """Results from scanning a single branch."""
    branch: str = Field(..., description="Branch that was scanned")
    findings: List[Finding] = Field(
        default_factory=list, 
        description="List of secret findings"
    )
    scanned_commits: int = Field(
        default=0, 
        ge=0, 
        description="Number of commits scanned"
    )
    scanned_files: int = Field(
        default=0, 
        ge=0, 
        description="Number of files scanned"
    )
    scan_duration: float = Field(
        default=0.0, 
        ge=0.0, 
        description="Duration of scan in seconds"
    )
    start_time: datetime = Field(..., description="When the scan started")
    end_time: datetime = Field(..., description="When the scan ended")

    @property
    def total_findings(self) -> int:
        """
        Total number of findings in this branch.
        
        :return: Count of all findings
        """
        return len(self.findings)

    @property
    def unique_files_with_secrets(self) -> int:
        """
        Number of unique files containing secrets in this branch.
        
        :return: Count of unique file paths with findings
        """
        return len(set(f.file_path for f in self.findings))

    @property
    def unique_commits_with_secrets(self) -> int:
        """
        Number of unique commits containing secrets in this branch.
        
        :return: Count of unique commit SHAs with findings
        """
        return len(set(f.commit_sha for f in self.findings))


class ScanFailure(BaseModel):
    """Records a failure during scanning."""
    failure_type: str = Field(..., description="Type of failure")
    branch: Optional[str] = Field(None, description="Branch name if applicable")
    commit_sha: Optional[str] = Field(
        None, 
        description="Commit SHA if applicable"
    )
    file_path: Optional[str] = Field(None, description="File path if applicable")
    error_message: str = Field(default="", description="Error message")
    timestamp: datetime = Field(
        default_factory=datetime.now, 
        description="When the failure occurred"
    )


class ScanState(BaseModel):
    """Tracks the state of an ongoing scan."""
    scanned_branches: List[str] = Field(
        default_factory=list,
        description="List of branches that have been scanned"
    )
    scanned_commits: List[str] = Field(
        default_factory=list,
        description="List of commit SHAs that have been scanned"
    )
    scanned_files: List[str] = Field(
        default_factory=list,
        description="List of file paths that have been scanned"
    )
    files_with_secrets: dict[str, List[str]] = Field(
        default_factory=dict,
        description="Mapping of commit SHA to list of files with secrets"
    )
    
    def mark_branch_scanned(self, branch: str) -> None:
        """Mark a branch as scanned."""
        if branch not in self.scanned_branches:
            self.scanned_branches.append(branch)
    
    def mark_commit_scanned(self, commit_sha: str) -> None:
        """Mark a commit as scanned."""
        if commit_sha not in self.scanned_commits:
            self.scanned_commits.append(commit_sha)
    
    def mark_file_scanned(self, file_path: str) -> None:
        """Mark a file as scanned."""
        if file_path not in self.scanned_files:
            self.scanned_files.append(file_path)
    
    def mark_file_has_secret(self, commit_sha: str, file_path: str) -> None:
        """Mark that a file has secrets in a specific commit."""
        if commit_sha not in self.files_with_secrets:
            self.files_with_secrets[commit_sha] = []
        if file_path not in self.files_with_secrets[commit_sha]:
            self.files_with_secrets[commit_sha].append(file_path)
    
    def has_secrets_in_commit(self, commit_sha: str, file_path: str) -> bool:
        """Check if a file has secrets in a specific commit."""
        return (commit_sha in self.files_with_secrets and 
                file_path in self.files_with_secrets[commit_sha])


class ScanResults(BaseModel):
    """Results from a complete repository scan (one or more branches)."""
    repo_url: str = Field(..., description="Repository URL that was scanned")
    branch_results: List[BranchScanResult] = Field(
        default_factory=list,
        description="Results for each branch scanned"
    )
    total_scan_duration: float = Field(
        default=0.0,
        ge=0.0,
        description="Total duration of entire scan in seconds"
    )
    start_time: datetime = Field(..., description="When the scan started")
    end_time: datetime = Field(..., description="When the scan ended")
    failures: List[ScanFailure] = Field(
        default_factory=list,
        description="List of failures encountered during scan"
    )

    @property
    def total_findings(self) -> int:
        """
        Total number of findings across all branches.
        
        :return: Count of all findings
        """
        return sum(branch.total_findings for branch in self.branch_results)

    @property
    def total_scanned_commits(self) -> int:
        """
        Total number of commits scanned across all branches.
        
        :return: Count of all scanned commits
        """
        return sum(branch.scanned_commits for branch in self.branch_results)

    @property
    def total_scanned_files(self) -> int:
        """
        Total number of files scanned across all branches.
        
        :return: Count of all scanned files
        """
        return sum(branch.scanned_files for branch in self.branch_results)

    @property
    def branches_scanned(self) -> List[str]:
        """
        List of branch names that were scanned.
        
        :return: List of branch names
        """
        return [branch.branch for branch in self.branch_results]
    
    @property
    def has_failures(self) -> bool:
        """
        Check if any failures occurred during scan.
        
        :return: True if there were failures
        """
        return len(self.failures) > 0

import tempfile
import logging
from typing import List, Dict, Optional, Iterator
from datetime import datetime
import git
from git import Repo, Commit
from research_system.repository.exceptions import (
    CloneError,
    BranchError,
    CommitError,
    FileError,
    RepositoryNotInitializedError,
)


class RepositoryManager:
    """
    Manages Git repository operations using GitPython.
    
    Provides methods for cloning repositories, checking out branches,
    iterating through commits, and accessing file content at specific commits.
    """

    def __init__(self, repo_url: str, clone_path: Optional[str] = None, 
                 github_token: Optional[str] = None):
        """
        Initialize repository manager.

        :param repo_url: Git repository URL
        :param clone_path: Path to clone repository (None = temp directory)
        :param github_token: GitHub personal access token for private repos
        """
        self.repo_url = repo_url
        self.github_token = github_token
        self.clone_path = clone_path
        self.repo: Optional[Repo] = None
        self._temp_dir: Optional[tempfile.TemporaryDirectory] = None
        self.logger = logging.getLogger("secret_scanner.repository")

    def clone_repository(self) -> None:
        """
        Clone the repository to the specified or temporary path.
        
        Authenticates using GitHub token if provided for private repos.
        
        :raises CloneError: If cloning fails
        """
        if self.clone_path:
            target_path = self.clone_path
            self.logger.info(f"Cloning repository to specified path: {target_path}")
        else:
            self._temp_dir = tempfile.TemporaryDirectory()
            target_path = self._temp_dir.name
            self.logger.warning(f"Cloning repository to temporary directory: {target_path}")

        auth_url = self._get_authenticated_url()
        self.logger.debug(f"Using authentication: {bool(self.github_token)}")
        
        try:
            self.logger.info(f"Cloning repository from {self.repo_url}")
            self.repo = Repo.clone_from(auth_url, target_path)
            self.logger.info("Repository cloned successfully")
        except git.exc.GitCommandError as e:
            self.logger.error(f"Git command failed during clone: {str(e)}")
            raise CloneError(
                f"Failed to clone repository from {self.repo_url}: {str(e)}"
            ) from e
        except Exception as e:
            self.logger.error(f"Unexpected error during clone: {str(e)}")
            raise CloneError(
                f"Unexpected error cloning repository from {self.repo_url}: {str(e)}"
            ) from e

    def open_repository(self, path: str) -> None:
        """
        Open an existing repository.

        :param path: Path to the repository
        :raises CloneError: If opening repository fails
        """
        try:
            self.repo = Repo(path)
        except git.exc.InvalidGitRepositoryError as e:
            raise CloneError(
                f"Invalid Git repository at {path}: {str(e)}"
            ) from e
        except git.exc.NoSuchPathError as e:
            raise CloneError(
                f"Path does not exist: {path}"
            ) from e
        except Exception as e:
            raise CloneError(
                f"Failed to open repository at {path}: {str(e)}"
            ) from e

    def checkout_branch(self, branch: str) -> None:
        """
        Checkout a specific branch.

        :param branch: Branch name to checkout
        :raises RepositoryNotInitializedError: If repository not initialized
        :raises BranchError: If checkout fails
        """
        if not self.repo:
            raise RepositoryNotInitializedError(
                "Repository must be cloned or opened before checking out branches"
            )
        
        try:
            self.logger.info(f"Checking out branch: {branch}")
            self.repo.git.checkout(branch)
            self.logger.debug(f"Branch {branch} checked out successfully")
        except git.exc.GitCommandError as e:
            self.logger.error(f"Failed to checkout branch {branch}: {str(e)}")
            raise BranchError(
                f"Failed to checkout branch '{branch}': {str(e)}"
            ) from e

    def list_branches(self) -> List[str]:
        """
        List all local branches.

        :return: List of branch names
        :raises RepositoryNotInitializedError: If repository not initialized
        :raises BranchError: If listing branches fails
        """
        if not self.repo:
            raise RepositoryNotInitializedError(
                "Repository must be cloned or opened before listing branches"
            )
        
        try:
            return [branch.name for branch in self.repo.branches]
        except Exception as e:
            raise BranchError(
                f"Failed to list branches: {str(e)}"
            ) from e

    def list_remote_branches(self) -> List[str]:
        """
        List all remote branches.

        :return: List of remote branch names (without 'origin/' prefix)
        :raises RepositoryNotInitializedError: If repository not initialized
        :raises BranchError: If listing remote branches fails
        """
        if not self.repo:
            raise RepositoryNotInitializedError(
                "Repository must be cloned or opened before listing remote branches"
            )
        
        try:
            remote_refs = self.repo.remotes.origin.refs
            branches = []
            for ref in remote_refs:
                if not ref.name.endswith('HEAD'):
                    branch_name = ref.name.replace('origin/', '')
                    branches.append(branch_name)
            return branches
        except Exception as e:
            raise BranchError(
                f"Failed to list remote branches: {str(e)}"
            ) from e

    def get_default_branch(self) -> str:
        """
        Get the default branch name (what HEAD points to).

        :return: Default branch name
        :raises RepositoryNotInitializedError: If repository not initialized
        """
        if not self.repo:
            raise RepositoryNotInitializedError(
                "Repository must be cloned or opened before getting default branch"
            )
        
        try:
            default_ref = self.repo.remotes.origin.refs.HEAD.reference
            branch = default_ref.name.replace('origin/', '')
            self.logger.info(f"Detected default branch: {branch}")
            return branch
        except Exception:
            self.logger.warning("Could not detect default branch, defaulting to 'main'")
            return 'main'

    def iterate_commits(self, branch: str, 
                       max_count: Optional[int] = None) -> Iterator[Commit]:
        """
        Iterate through commits on a branch from newest to oldest.

        :param branch: Branch name
        :param max_count: Maximum number of commits to return (None = all)
        :return: Iterator of Commit objects
        :raises RepositoryNotInitializedError: If repository not initialized
        :raises CommitError: If iterating commits fails
        """
        if not self.repo:
            raise RepositoryNotInitializedError(
                "Repository must be cloned or opened before iterating commits"
            )
        
        try:
            commit_limit = max_count if max_count else "all"
            self.logger.debug(f"Iterating commits on branch {branch}, limit: {commit_limit}")
            return self.repo.iter_commits(branch, max_count=max_count)
        except git.exc.GitCommandError as e:
            self.logger.error(f"Failed to iterate commits on branch {branch}: {str(e)}")
            raise CommitError(
                f"Failed to iterate commits on branch '{branch}': {str(e)}"
            ) from e

    def get_commit_metadata(self, commit: Commit) -> Dict:
        """
        Extract metadata from a commit.

        :param commit: Git commit object
        :return: Dictionary with commit metadata
        """
        return {
            'sha': commit.hexsha,
            'author': commit.author.name,
            'email': commit.author.email,
            'date': datetime.fromtimestamp(commit.committed_date),
            'message': commit.message.split('\n')[0],
        }

    def get_changed_files(self, commit: Commit) -> List[str]:
        """
        Get list of files changed in a commit.

        :param commit: Git commit object
        :return: List of file paths changed in the commit
        :raises CommitError: If getting changed files fails
        """
        try:
            if commit.parents:
                parent = commit.parents[0]
                diffs = parent.diff(commit)
            else:
                diffs = commit.diff(git.NULL_TREE)
            
            changed_files = []
            for diff in diffs:
                if diff.b_path:
                    changed_files.append(diff.b_path)
            
            return changed_files
        except Exception as e:
            raise CommitError(
                f"Failed to get changed files for commit {commit.hexsha}: {str(e)}"
            ) from e

    def get_file_content(self, commit: Commit, file_path: str) -> str:
        """
        Get file content at a specific commit.

        :param commit: Git commit object
        :param file_path: Relative path to the file
        :return: File content as string
        :raises FileError: If file not found or reading fails
        """
        try:
            self.logger.debug(f"Reading file {file_path} at commit {commit.hexsha[:12]}")
            blob = commit.tree[file_path]
            content = blob.data_stream.read()
            
            try:
                return content.decode('utf-8')
            except UnicodeDecodeError:
                self.logger.warning(f"Unicode decode error for {file_path}, using replacement")
                return content.decode('utf-8', errors='replace')
        except KeyError:
            self.logger.error(f"File not found: {file_path} in commit {commit.hexsha[:12]}")
            raise FileError(
                f"File {file_path} not found in commit {commit.hexsha}"
            )
        except Exception as e:
            self.logger.error(f"Failed to read file {file_path}: {str(e)}")
            raise FileError(
                f"Failed to read file '{file_path}' at commit {commit.hexsha}: {str(e)}"
            ) from e

    def get_all_files_in_commit(self, commit: Commit) -> List[str]:
        """
        Get all files in a commit's tree.

        :param commit: Git commit object
        :return: List of all file paths in the commit
        :raises CommitError: If getting files fails
        """
        try:
            files = []
            
            for item in commit.tree.traverse():
                if item.type == 'blob':
                    files.append(item.path)
            
            return files
        except Exception as e:
            raise CommitError(
                f"Failed to get files for commit {commit.hexsha}: {str(e)}"
            ) from e

    def cleanup(self) -> None:
        """
        Clean up resources (close repo, delete temp directory if used).
        """
        if self.repo:
            self.repo.close()
            self.repo = None
        
        if self._temp_dir:
            self._temp_dir.cleanup()
            self._temp_dir = None

    def _get_authenticated_url(self) -> str:
        """
        Get repository URL with authentication if token provided.

        :return: Authenticated or original URL
        """
        if not self.github_token:
            return self.repo_url
        
        if self.repo_url.startswith('https://github.com/'):
            return self.repo_url.replace(
                'https://github.com/',
                f'https://{self.github_token}@github.com/'
            )
        
        return self.repo_url

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - cleanup resources."""
        self.cleanup()


import pytest
from unittest.mock import Mock, MagicMock, patch, PropertyMock
from datetime import datetime
from research_system.repository.manager import RepositoryManager
from research_system.repository.exceptions import (
    CloneError,
    BranchError,
    CommitError,
    FileError,
    RepositoryNotInitializedError,
)
import git


class TestRepositoryManagerInit:
    """Tests for RepositoryManager initialization."""

    def test_init_with_required_params(self):
        """Test initialization with required parameters only."""
        manager = RepositoryManager("https://github.com/user/repo.git")

        assert manager.repo_url == "https://github.com/user/repo.git"
        assert manager.github_token is None
        assert manager.clone_path is None
        assert manager.repo is None

    def test_init_with_all_params(self):
        """Test initialization with all parameters."""
        manager = RepositoryManager(
            "https://github.com/user/repo.git",
            clone_path="/tmp/repo",
            github_token="test_token",
        )

        assert manager.repo_url == "https://github.com/user/repo.git"
        assert manager.github_token == "test_token"
        assert manager.clone_path == "/tmp/repo"


class TestRepositoryManagerAuthentication:
    """Tests for repository authentication URL generation."""

    @pytest.mark.parametrize(
        "repo_url,token,expected_url",
        [
            pytest.param(
                "https://github.com/user/repo.git",
                "token123",
                "https://token123@github.com/user/repo.git",
                id="github_url_with_token",
            ),
            pytest.param(
                "https://github.com/user/repo.git",
                None,
                "https://github.com/user/repo.git",
                id="github_url_without_token",
            ),
            pytest.param(
                "git@github.com:user/repo.git",
                "token123",
                "git@github.com:user/repo.git",
                id="ssh_url_ignores_token",
            ),
        ],
    )
    def test_get_authenticated_url(self, repo_url, token, expected_url):
        """
        Test authentication URL generation.

        :param repo_url: Repository URL
        :param token: GitHub token
        :param expected_url: Expected authenticated URL
        """
        manager = RepositoryManager(repo_url, github_token=token)
        result = manager._get_authenticated_url()

        assert result == expected_url


class TestRepositoryManagerCloneErrors:
    """Tests for clone error handling."""

    @patch('research_system.repository.manager.Repo.clone_from')
    def test_clone_git_command_error(self, mock_clone):
        """Test that clone handles GitCommandError."""
        mock_clone.side_effect = git.exc.GitCommandError(
            'clone', 'Repository not found'
        )
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        
        with pytest.raises(CloneError, match="Failed to clone repository"):
            manager.clone_repository()
    
    @patch('research_system.repository.manager.Repo.clone_from')
    def test_clone_unexpected_error(self, mock_clone):
        """Test that clone handles unexpected errors."""
        mock_clone.side_effect = RuntimeError("Unexpected error")
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        
        with pytest.raises(CloneError, match="Unexpected error cloning"):
            manager.clone_repository()
    
    @patch('research_system.repository.manager.Repo')
    def test_open_invalid_repository(self, mock_repo):
        """Test that open handles InvalidGitRepositoryError."""
        mock_repo.side_effect = git.exc.InvalidGitRepositoryError("/invalid/path")
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        
        with pytest.raises(CloneError, match="Invalid Git repository"):
            manager.open_repository("/invalid/path")
    
    @patch('research_system.repository.manager.Repo')
    def test_open_path_not_found(self, mock_repo):
        """Test that open handles NoSuchPathError."""
        mock_repo.side_effect = git.exc.NoSuchPathError("/missing/path")
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        
        with pytest.raises(CloneError, match="Path does not exist"):
            manager.open_repository("/missing/path")


class TestRepositoryManagerClone:
    """Tests for repository cloning."""

    @patch('research_system.repository.manager.Repo')
    def test_clone_repository_to_temp_dir(self, mock_repo_class):
        """Test cloning repository to temporary directory."""
        mock_repo = Mock()
        mock_repo_class.clone_from.return_value = mock_repo

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.clone_repository()

        assert manager.repo == mock_repo
        mock_repo_class.clone_from.assert_called_once()
        assert manager._temp_dir is not None

    @patch('research_system.repository.manager.Repo')
    def test_clone_repository_to_specified_path(self, mock_repo_class):
        """Test cloning repository to specified path."""
        mock_repo = Mock()
        mock_repo_class.clone_from.return_value = mock_repo

        manager = RepositoryManager(
            "https://github.com/user/repo.git",
            clone_path="/tmp/test_repo",
        )
        manager.clone_repository()

        assert manager.repo == mock_repo
        mock_repo_class.clone_from.assert_called_with(
            "https://github.com/user/repo.git",
            "/tmp/test_repo",
        )

    @patch('research_system.repository.manager.Repo')
    def test_clone_with_authentication(self, mock_repo_class):
        """Test cloning with GitHub token authentication."""
        mock_repo = Mock()
        mock_repo_class.clone_from.return_value = mock_repo

        manager = RepositoryManager(
            "https://github.com/user/repo.git",
            github_token="token123",
        )
        manager.clone_repository()

        args, kwargs = mock_repo_class.clone_from.call_args
        assert "token123@github.com" in args[0]


class TestRepositoryManagerBranchErrors:
    """Tests for branch operation error handling."""

    def test_checkout_branch_git_error(self):
        """Test that checkout handles GitCommandError."""
        mock_git = Mock()
        mock_git.checkout.side_effect = git.exc.GitCommandError(
            'checkout', 'Branch not found'
        )
        
        mock_repo = Mock()
        mock_repo.git = mock_git
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo
        
        with pytest.raises(BranchError, match="Failed to checkout branch"):
            manager.checkout_branch("nonexistent")
    
    def test_list_branches_error(self):
        """Test that list_branches handles errors."""
        mock_repo = Mock()
        mock_repo.branches = PropertyMock(
            side_effect=Exception("Branch list error")
        )
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo
        
        with pytest.raises(BranchError, match="Failed to list branches"):
            manager.list_branches()
    
    def test_list_remote_branches_error(self):
        """Test that list_remote_branches handles errors."""
        mock_repo = Mock()
        mock_repo.remotes.origin.refs = PropertyMock(
            side_effect=Exception("Remote error")
        )
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo
        
        with pytest.raises(BranchError, match="Failed to list remote branches"):
            manager.list_remote_branches()


class TestRepositoryManagerBranches:
    """Tests for branch operations."""

    def test_checkout_branch(self):
        """Test checking out a branch."""
        mock_repo = Mock()
        mock_git = Mock()
        mock_repo.git = mock_git

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo

        manager.checkout_branch("develop")

        mock_git.checkout.assert_called_once_with("develop")

    def test_checkout_branch_without_repo(self):
        """Test that checkout raises error when repo not initialized."""
        manager = RepositoryManager("https://github.com/user/repo.git")

        with pytest.raises(
            RepositoryNotInitializedError,
            match="Repository must be cloned or opened"
        ):
            manager.checkout_branch("main")

    def test_list_branches(self):
        """Test listing local branches."""
        mock_branch1 = Mock()
        mock_branch1.name = "main"
        mock_branch2 = Mock()
        mock_branch2.name = "develop"

        mock_repo = Mock()
        mock_repo.branches = [mock_branch1, mock_branch2]

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo

        branches = manager.list_branches()

        assert branches == ["main", "develop"]

    def test_list_remote_branches(self):
        """Test listing remote branches."""
        mock_ref1 = Mock()
        mock_ref1.name = "origin/main"
        mock_ref2 = Mock()
        mock_ref2.name = "origin/feature"
        mock_ref3 = Mock()
        mock_ref3.name = "origin/HEAD"

        mock_origin = Mock()
        mock_origin.refs = [mock_ref1, mock_ref2, mock_ref3]

        mock_repo = Mock()
        mock_repo.remotes.origin = mock_origin

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo

        branches = manager.list_remote_branches()

        assert "main" in branches
        assert "feature" in branches
        assert "HEAD" not in branches

    def test_get_default_branch(self):
        """Test getting default branch."""
        mock_head_ref = Mock()
        mock_head_ref.name = "origin/main"

        mock_head = Mock()
        mock_head.reference = mock_head_ref

        mock_origin = Mock()
        mock_origin.refs.HEAD = mock_head

        mock_repo = Mock()
        mock_repo.remotes.origin = mock_origin

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo

        default_branch = manager.get_default_branch()

        assert default_branch == "main"


class TestRepositoryManagerCommitErrors:
    """Tests for commit operation error handling."""

    def test_iterate_commits_git_error(self):
        """Test that iterate_commits handles GitCommandError."""
        mock_repo = Mock()
        mock_repo.iter_commits.side_effect = git.exc.GitCommandError(
            'log', 'Invalid branch'
        )
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo
        
        with pytest.raises(CommitError, match="Failed to iterate commits"):
            manager.iterate_commits("nonexistent")
    
    def test_get_changed_files_error(self):
        """Test that get_changed_files handles errors."""
        mock_commit = Mock()
        mock_commit.hexsha = "abc123"
        mock_commit.parents = [Mock()]
        mock_commit.parents[0].diff.side_effect = Exception("Diff error")
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        
        with pytest.raises(CommitError, match="Failed to get changed files"):
            manager.get_changed_files(mock_commit)
    
    def test_get_all_files_error(self):
        """Test that get_all_files_in_commit handles errors."""
        mock_commit = Mock()
        mock_commit.hexsha = "abc123"
        mock_commit.tree.traverse.side_effect = Exception("Tree error")
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        
        with pytest.raises(CommitError, match="Failed to get files"):
            manager.get_all_files_in_commit(mock_commit)


class TestRepositoryManagerCommits:
    """Tests for commit operations."""

    def test_iterate_commits(self):
        """Test iterating through commits."""
        mock_commit1 = Mock()
        mock_commit2 = Mock()

        mock_repo = Mock()
        mock_repo.iter_commits.return_value = iter([mock_commit1, mock_commit2])

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo

        commits = list(manager.iterate_commits("main"))

        assert len(commits) == 2
        mock_repo.iter_commits.assert_called_once_with("main", max_count=None)

    def test_iterate_commits_with_max_count(self):
        """Test iterating commits with max count limit."""
        mock_repo = Mock()
        mock_repo.iter_commits.return_value = iter([])

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo

        list(manager.iterate_commits("main", max_count=10))

        mock_repo.iter_commits.assert_called_once_with("main", max_count=10)

    def test_get_commit_metadata(self):
        """Test extracting commit metadata."""
        mock_author = Mock()
        mock_author.name = "John Doe"
        mock_author.email = "john@example.com"

        mock_commit = Mock()
        mock_commit.hexsha = "abc123"
        mock_commit.author = mock_author
        mock_commit.committed_date = 1234567890
        mock_commit.message = "First line\nSecond line"

        manager = RepositoryManager("https://github.com/user/repo.git")
        metadata = manager.get_commit_metadata(mock_commit)

        assert metadata['sha'] == "abc123"
        assert metadata['author'] == "John Doe"
        assert metadata['email'] == "john@example.com"
        assert isinstance(metadata['date'], datetime)
        assert metadata['message'] == "First line"


class TestRepositoryManagerFileErrors:
    """Tests for file operation error handling."""

    def test_get_file_content_read_error(self):
        """Test that get_file_content handles read errors."""
        mock_blob = Mock()
        mock_blob.data_stream.read.side_effect = Exception("Read error")
        
        mock_tree = MagicMock()
        mock_tree.__getitem__.return_value = mock_blob
        
        mock_commit = Mock()
        mock_commit.tree = mock_tree
        mock_commit.hexsha = "abc123"
        
        manager = RepositoryManager("https://github.com/user/repo.git")
        
        with pytest.raises(FileError, match="Failed to read file"):
            manager.get_file_content(mock_commit, "test.txt")


class TestRepositoryManagerFiles:
    """Tests for file operations."""

    def test_get_changed_files_with_parent(self):
        """Test getting changed files for commit with parent."""
        mock_diff1 = Mock()
        mock_diff1.b_path = "file1.py"
        mock_diff2 = Mock()
        mock_diff2.b_path = "file2.py"

        mock_parent = Mock()
        mock_parent.diff.return_value = [mock_diff1, mock_diff2]

        mock_commit = Mock()
        mock_commit.parents = [mock_parent]

        manager = RepositoryManager("https://github.com/user/repo.git")
        changed_files = manager.get_changed_files(mock_commit)

        assert changed_files == ["file1.py", "file2.py"]

    @patch('research_system.repository.manager.git.NULL_TREE')
    def test_get_changed_files_first_commit(self, mock_null_tree):
        """Test getting changed files for first commit (no parents)."""
        mock_diff = Mock()
        mock_diff.b_path = "initial.py"

        mock_commit = Mock()
        mock_commit.parents = []
        mock_commit.diff.return_value = [mock_diff]

        manager = RepositoryManager("https://github.com/user/repo.git")
        changed_files = manager.get_changed_files(mock_commit)

        assert changed_files == ["initial.py"]

    def test_get_file_content(self):
        """Test getting file content at specific commit."""
        mock_blob = Mock()
        mock_blob.data_stream.read.return_value = b"file content"

        mock_tree = MagicMock()
        mock_tree.__getitem__.return_value = mock_blob

        mock_commit = Mock()
        mock_commit.tree = mock_tree
        mock_commit.hexsha = "abc123"

        manager = RepositoryManager("https://github.com/user/repo.git")
        content = manager.get_file_content(mock_commit, "test.txt")

        assert content == "file content"

    def test_get_file_content_not_found(self):
        """Test getting content for non-existent file."""
        mock_tree = MagicMock()
        mock_tree.__getitem__.side_effect = KeyError("File not found")

        mock_commit = Mock()
        mock_commit.tree = mock_tree
        mock_commit.hexsha = "abc123"

        manager = RepositoryManager("https://github.com/user/repo.git")

        with pytest.raises(FileError, match="File .* not found"):
            manager.get_file_content(mock_commit, "missing.txt")

    def test_get_all_files_in_commit(self):
        """Test getting all files in a commit."""
        mock_blob1 = Mock()
        mock_blob1.type = 'blob'
        mock_blob1.path = "file1.py"

        mock_blob2 = Mock()
        mock_blob2.type = 'blob'
        mock_blob2.path = "file2.py"

        mock_tree_item = Mock()
        mock_tree_item.type = 'tree'

        mock_tree = Mock()
        mock_tree.traverse.return_value = [
            mock_blob1,
            mock_tree_item,
            mock_blob2,
        ]

        mock_commit = Mock()
        mock_commit.tree = mock_tree

        manager = RepositoryManager("https://github.com/user/repo.git")
        files = manager.get_all_files_in_commit(mock_commit)

        assert files == ["file1.py", "file2.py"]


class TestRepositoryManagerCleanup:
    """Tests for cleanup operations."""

    def test_cleanup_with_repo(self):
        """Test cleanup closes repository."""
        mock_repo = Mock()

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager.repo = mock_repo

        manager.cleanup()

        mock_repo.close.assert_called_once()
        assert manager.repo is None

    def test_cleanup_with_temp_dir(self):
        """Test cleanup removes temporary directory."""
        mock_temp_dir = Mock()

        manager = RepositoryManager("https://github.com/user/repo.git")
        manager._temp_dir = mock_temp_dir

        manager.cleanup()

        mock_temp_dir.cleanup.assert_called_once()
        assert manager._temp_dir is None

    def test_context_manager_cleanup(self):
        """Test context manager calls cleanup on exit."""
        manager = RepositoryManager("https://github.com/user/repo.git")
        mock_repo = Mock()
        manager.repo = mock_repo

        with manager:
            pass

        mock_repo.close.assert_called_once()


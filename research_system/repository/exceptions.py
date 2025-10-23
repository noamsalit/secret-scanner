class RepositoryError(Exception):
    """Base exception for repository operations."""
    pass


class CloneError(RepositoryError):
    """Failed to clone repository."""
    pass


class BranchError(RepositoryError):
    """Branch operation failed."""
    pass


class CommitError(RepositoryError):
    """Commit operation failed."""
    pass


class FileError(RepositoryError):
    """File operation failed."""
    pass


class RepositoryNotInitializedError(RepositoryError):
    """Repository has not been initialized (cloned or opened)."""
    pass


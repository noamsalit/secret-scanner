import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


def init_logger(
    name: str = "research_system",
    log_dir: str = "logs",
    log_file: str = "research_system.log",
    max_bytes: int = 10485760,  # 10MB
    backup_count: int = 5,
    console_level: int = logging.INFO,
    file_level: int = logging.DEBUG,
) -> logging.Logger:
    """Initialize and configure a logger with console and file handlers.

    :param name: Logger name. Defaults to "research_system".
    :param log_dir: Directory to store log files. Defaults to "logs".
    :param log_file: Name of the log file. Defaults to "research_system.log".
    :param max_bytes: Maximum size of log file before rotation.
        Defaults to 10MB (10485760 bytes).
    :param backup_count: Number of backup log files to keep. Defaults to 5.
    :param console_level: Logging level for console output.
        Defaults to logging.INFO.
    :param file_level: Logging level for file output.
        Defaults to logging.DEBUG.
    :return: Configured logger instance.
    """
    # Create logger
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)  # Set to lowest level to capture all

    # Avoid adding handlers if they already exist
    if logger.handlers:
        return logger

    # Create formatters
    console_formatter = logging.Formatter(
        fmt="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_formatter = logging.Formatter(
        fmt="%(asctime)s - %(name)s - %(levelname)s - "
            "%(filename)s:%(lineno)d - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console_handler = logging.StreamHandler()
    console_handler.setLevel(console_level)
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    log_file_path = log_path / log_file
    file_handler = RotatingFileHandler(
        filename=str(log_file_path),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(file_level)
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    return logger


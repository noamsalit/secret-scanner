import click
import sys
import logging
from pathlib import Path
from research_system.models import ScanConfig
from research_system.config.config_loader import ConfigLoader
from research_system.service.scanner_service import SecretScannerService
from research_system.scanner.detectors.aws import AWSSecretDetector
from research_system.reporting.report_generator import ReportGenerator
from research_system.common.logger import init_logger


@click.group()
@click.version_option(version="1.0.0", prog_name="secret-scanner")
def cli():
    """AWS Secret Scanner - Scan Git repositories for leaked AWS credentials."""
    pass


@cli.command()
@click.option(
    '--config', '-c',
    type=click.Path(exists=True),
    help='Path to YAML configuration file'
)
@click.option(
    '--repo-url', '-r',
    help='Git repository URL'
)
@click.option(
    '--branch', '-b',
    default='main',
    help='Branch to scan (default: main)'
)
@click.option(
    '--num-commits', '-n',
    type=int,
    help='Number of commits to scan (default: all)'
)
@click.option(
    '--github-token', '-t',
    envvar='GITHUB_TOKEN',
    help='GitHub token for private repos (or set GITHUB_TOKEN env var)'
)
@click.option(
    '--checkpoint', '-p',
    type=click.Path(),
    help='Checkpoint file for resume capability'
)
@click.option(
    '--output', '-o',
    type=click.Path(),
    help='Output file for results (default: stdout)'
)
@click.option(
    '--format', '-f',
    type=click.Choice(['json', 'text', 'csv']),
    default='text',
    help='Output format (default: text)'
)
@click.option(
    '--log-level',
    type=click.Choice(['DEBUG', 'INFO', 'WARNING', 'ERROR'], case_sensitive=False),
    default='INFO',
    help='File logging level (default: INFO)'
)
@click.option(
    '--console-log-level',
    type=click.Choice(['DEBUG', 'INFO', 'WARNING', 'ERROR'], case_sensitive=False),
    default='WARNING',
    help='Console logging level (default: WARNING)'
)
@click.option(
    '--log-dir',
    type=click.Path(),
    default='logs',
    help='Directory for log files (default: logs)'
)
def scan(config, repo_url, branch, num_commits, github_token, checkpoint, output, format, 
         log_level, console_log_level, log_dir):
    """Scan a Git repository for AWS secrets."""
    
    logger = init_logger(
        name="secret_scanner",
        log_dir=log_dir,
        log_file="secret_scanner.log",
        console_level=getattr(logging, console_log_level.upper()),
        file_level=getattr(logging, log_level.upper()),
    )
    
    logger.info("=" * 80)
    logger.info("Starting AWS Secret Scanner")
    logger.info("=" * 80)
    
    if config:
        logger.info(f"Loading configuration from file: {config}")
        scan_config = ConfigLoader.load_from_yaml(config)
        logger.debug(f"Configuration loaded: repo_url={scan_config.repo_url}, branch={scan_config.branch}")
    elif repo_url:
        logger.info("Using configuration from CLI arguments")
        scan_config = ScanConfig(
            repo_url=repo_url,
            branch=branch,
            num_commits=num_commits,
            github_token=github_token,
            checkpoint_file=checkpoint,
        )
    else:
        logger.error("Configuration error: Either --config or --repo-url is required")
        click.echo("Error: Either --config or --repo-url is required", err=True)
        sys.exit(1)
    
    logger.info(f"Scan configuration: repository={scan_config.repo_url}, branch={scan_config.branch}, "
                f"num_commits={scan_config.num_commits or 'all'}")
    if scan_config.checkpoint_file:
        logger.info(f"Checkpoint file enabled: {scan_config.checkpoint_file}")
    
    click.echo(f"🔍 Scanning repository: {scan_config.repo_url}")
    click.echo(f"📍 Branch: {scan_config.branch}")
    if scan_config.num_commits:
        click.echo(f"📝 Commits: Last {scan_config.num_commits}")
    else:
        click.echo(f"📝 Commits: All")
    
    if scan_config.checkpoint_file:
        click.echo(f"💾 Checkpoint: {scan_config.checkpoint_file}")
    
    click.echo()
    
    try:
        logger.info("Initializing AWS secret detector")
        aws_detector = AWSSecretDetector()
        logger.debug(f"Detector supports types: {aws_detector.get_supported_types()}")
        
        logger.info("Initializing scanner service")
        service = SecretScannerService([aws_detector])
        
        logger.info("Starting repository scan")
        with click.progressbar(
            length=100,
            label='Scanning',
            show_percent=True
        ) as bar:
            results = service.scan_repository(scan_config)
            bar.update(100)
        
        logger.info(f"Scan completed: {results.total_findings} findings, "
                   f"{len(results.failures) if results.failures else 0} failures")
        
        logger.info(f"Generating report in {format} format")
        if format == 'json':
            output_str = ReportGenerator.to_json(results, pretty=True)
        elif format == 'csv':
            output_str = ReportGenerator.to_csv(results)
        else:
            output_str = ReportGenerator.to_text(results, detailed=True)
        
        if output:
            logger.info(f"Writing results to file: {output}")
            Path(output).write_text(output_str)
            click.echo(f"\n✅ Results saved to: {output}")
        else:
            logger.debug("Writing results to stdout")
            click.echo(output_str)
        
        logger.info("=" * 80)
        logger.info("Scan completed successfully")
        logger.info("=" * 80)
        
        if results.total_findings > 0:
            logger.warning(f"Exiting with code 1 due to {results.total_findings} findings")
            sys.exit(1)
        
    except Exception as e:
        logger.exception(f"Scan failed with error: {str(e)}")
        click.echo(f"\n❌ Error: {str(e)}", err=True)
        sys.exit(1)


@cli.command()
@click.argument('output_path', type=click.Path())
@click.option('--repo-url', '-r', required=True, help='Git repository URL')
@click.option('--branch', '-b', default='main', help='Branch to scan')
@click.option('--num-commits', '-n', type=int, help='Number of commits to scan')
def init_config(output_path, repo_url, branch, num_commits):
    """Generate a sample YAML configuration file."""
    
    config = ScanConfig(
        repo_url=repo_url,
        branch=branch,
        num_commits=num_commits,
    )
    
    ConfigLoader.save_to_yaml(config, output_path)
    click.echo(f"✅ Configuration file created: {output_path}")


if __name__ == '__main__':
    cli()


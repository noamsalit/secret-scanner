from pathlib import Path
from typing import Optional
import logging
import yaml
from research_system.models import ScanConfig

logger = logging.getLogger("secret_scanner.config")


class ConfigLoader:
    """Loads scan configuration from YAML files."""
    
    @staticmethod
    def load_from_yaml(config_path: str) -> ScanConfig:
        """
        Load scan configuration from YAML file.
        
        :param config_path: Path to YAML configuration file
        :return: ScanConfig object
        """
        logger.info(f"Loading configuration from: {config_path}")
        config_file = Path(config_path)
        if not config_file.exists():
            logger.error(f"Configuration file not found: {config_path}")
            raise FileNotFoundError(f"Config file not found: {config_path}")
        
        try:
            with open(config_file, 'r') as f:
                config_data = yaml.safe_load(f)
            
            config = ScanConfig(**config_data)
            logger.debug(f"Configuration loaded successfully: repo={config.repo_url}")
            return config
        except Exception as e:
            logger.error(f"Failed to parse configuration: {str(e)}")
            raise
    
    @staticmethod
    def save_to_yaml(config: ScanConfig, output_path: str) -> None:
        """
        Save scan configuration to YAML file.
        
        :param config: ScanConfig object
        :param output_path: Path to save YAML file
        """
        logger.info(f"Saving configuration to: {output_path}")
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)
        
        config_dict = config.model_dump(exclude_none=True)
        
        try:
            with open(output_file, 'w') as f:
                yaml.dump(config_dict, f, default_flow_style=False, sort_keys=False)
            logger.info("Configuration saved successfully")
        except Exception as e:
            logger.error(f"Failed to save configuration: {str(e)}")
            raise


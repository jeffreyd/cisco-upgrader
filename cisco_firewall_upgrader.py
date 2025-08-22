#!/usr/bin/env python3
"""
Cisco Firewall OS Upgrade Script
Reads CSV of firewall credentials and upgrades OS to latest version
"""

import csv
import logging
import multiprocessing as mp
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from typing import List, Optional, Tuple

import paramiko
from netmiko import ConnectHandler, NetmikoTimeoutException, NetmikoAuthenticationException


@dataclass
class FirewallDevice:
    """Represents a Cisco firewall device"""
    ip_address: str
    username: str
    password: str


class CiscoFirewallUpgrader:
    """Handles Cisco firewall OS upgrades"""
    
    def __init__(self, csv_file: str, max_workers: int = 4):
        self.csv_file = csv_file
        self.max_workers = max_workers
        self.logger = self._setup_logging()
    
    def _setup_logging(self) -> logging.Logger:
        """Setup logging configuration"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('cisco_upgrade.log'),
                logging.StreamHandler()
            ]
        )
        return logging.getLogger(__name__)
    
    def read_devices_from_csv(self) -> List[FirewallDevice]:
        """Read device information from CSV file"""
        devices = []
        try:
            with open(self.csv_file, 'r') as file:
                csv_reader = csv.DictReader(file)
                for row in csv_reader:
                    device = FirewallDevice(
                        ip_address=row['ip_address'],
                        username=row['username'],
                        password=row['password']
                    )
                    devices.append(device)
            self.logger.info(f"Loaded {len(devices)} devices from CSV")
            return devices
        except Exception as e:
            self.logger.error(f"Error reading CSV file: {e}")
            return []
    
    def connect_to_device(self, device: FirewallDevice) -> Optional[ConnectHandler]:
        """Establish SSH connection to Cisco device"""
        device_params = {
            'device_type': 'cisco_asa',
            'ip': device.ip_address,
            'username': device.username,
            'password': device.password,
            'timeout': 30,
            'banner_timeout': 20,
        }
        
        try:
            connection = ConnectHandler(**device_params)
            self.logger.info(f"Connected to {device.ip_address}")
            return connection
        except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
            self.logger.error(f"Failed to connect to {device.ip_address}: {e}")
            return None
        except Exception as e:
            self.logger.error(f"Unexpected error connecting to {device.ip_address}: {e}")
            return None
    
    def get_current_version(self, connection: ConnectHandler) -> Optional[str]:
        """Get current OS version from device"""
        try:
            output = connection.send_command("show version")
            # Parse version from show version output
            for line in output.split('\n'):
                if 'Software Version' in line or 'Cisco Adaptive Security Appliance Software Version' in line:
                    # Extract version number
                    version = line.split()[-1]
                    return version
            return None
        except Exception as e:
            self.logger.error(f"Error getting current version: {e}")
            return None
    
    def get_available_versions(self, connection: ConnectHandler) -> List[str]:
        """Get list of available OS versions that can be installed"""
        try:
            # Check bootflash for available images
            output = connection.send_command("dir bootflash:")
            available_versions = []
            
            for line in output.split('\n'):
                if '.bin' in line and 'asa' in line.lower():
                    # Extract filename
                    parts = line.split()
                    if len(parts) > 0:
                        filename = parts[-1]
                        if filename.endswith('.bin'):
                            available_versions.append(filename)
            
            return available_versions
        except Exception as e:
            self.logger.error(f"Error getting available versions: {e}")
            return []
    
    def determine_latest_version(self, available_versions: List[str]) -> Optional[str]:
        """Determine the latest/newest version from available versions"""
        if not available_versions:
            return None
        
        # Sort versions - this is a simplified approach
        # In production, you'd want more sophisticated version comparison
        sorted_versions = sorted(available_versions, reverse=True)
        return sorted_versions[0]
    
    def install_os_version(self, connection: ConnectHandler, version_file: str) -> bool:
        """Install the specified OS version"""
        try:
            self.logger.info(f"Installing OS version: {version_file}")
            
            # Set boot system to new image
            config_commands = [
                f'boot system disk0:/{version_file}',
                'write memory'
            ]
            
            connection.send_config_set(config_commands)
            
            # Reload the device
            self.logger.info("Reloading device...")
            connection.send_command("reload", expect_string="Proceed with reload?")
            connection.send_command("y")
            
            # Wait for device to come back online
            time.sleep(300)  # Wait 5 minutes for reload
            
            return True
            
        except Exception as e:
            self.logger.error(f"Error installing OS version: {e}")
            return False
    
    def upgrade_single_device(self, device: FirewallDevice) -> Tuple[str, bool, str]:
        """Upgrade a single firewall device"""
        ip = device.ip_address
        try:
            # Connect to device
            connection = self.connect_to_device(device)
            if not connection:
                return ip, False, "Failed to connect"
            
            # Get current version
            current_version = self.get_current_version(connection)
            if not current_version:
                connection.disconnect()
                return ip, False, "Could not determine current version"
            
            self.logger.info(f"{ip}: Current version is {current_version}")
            
            # Get available versions
            available_versions = self.get_available_versions(connection)
            if not available_versions:
                connection.disconnect()
                return ip, False, "No upgrade images found"
            
            # Determine latest version
            latest_version = self.determine_latest_version(available_versions)
            if not latest_version:
                connection.disconnect()
                return ip, False, "Could not determine latest version"
            
            self.logger.info(f"{ip}: Latest available version is {latest_version}")
            
            # Check if upgrade is needed
            if current_version in latest_version:
                connection.disconnect()
                return ip, True, f"Already running latest version ({current_version})"
            
            # Perform upgrade
            success = self.install_os_version(connection, latest_version)
            connection.disconnect()
            
            if success:
                return ip, True, f"Successfully upgraded from {current_version} to {latest_version}"
            else:
                return ip, False, "Upgrade failed"
                
        except Exception as e:
            return ip, False, f"Unexpected error: {e}"
    
    def run_upgrades(self):
        """Run OS upgrades on all devices using multiprocessing"""
        devices = self.read_devices_from_csv()
        if not devices:
            self.logger.error("No devices to upgrade")
            return
        
        self.logger.info(f"Starting upgrades for {len(devices)} devices with {self.max_workers} workers")
        
        with ProcessPoolExecutor(max_workers=self.max_workers) as executor:
            # Submit all tasks
            future_to_device = {
                executor.submit(self.upgrade_single_device, device): device 
                for device in devices
            }
            
            # Process completed tasks
            for future in as_completed(future_to_device):
                device = future_to_device[future]
                try:
                    ip, success, message = future.result()
                    status = "SUCCESS" if success else "FAILED"
                    self.logger.info(f"{ip}: {status} - {message}")
                except Exception as e:
                    self.logger.error(f"{device.ip_address}: Exception occurred - {e}")


def main():
    """Main function"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Cisco Firewall OS Upgrader')
    parser.add_argument('csv_file', help='CSV file containing firewall credentials')
    parser.add_argument('--workers', type=int, default=4, help='Number of worker processes (default: 4)')
    
    args = parser.parse_args()
    
    upgrader = CiscoFirewallUpgrader(args.csv_file, args.workers)
    upgrader.run_upgrades()


if __name__ == "__main__":
    main()
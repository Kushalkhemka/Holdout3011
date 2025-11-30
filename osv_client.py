#!/usr/bin/env python3
"""
OSV.dev API Client for Dependency Vulnerability Lookup
Queries OSV.dev database for known vulnerabilities in dependencies
"""

import json
import requests
import time
from typing import Dict, List, Any, Optional, Set
from pathlib import Path
from dataclasses import dataclass, asdict
import re
from urllib.parse import urljoin

@dataclass
class OSVVulnerability:
    """Represents a vulnerability from OSV.dev"""
    vuln_id: str
    summary: str
    details: str
    severity: List[Dict[str, Any]]
    affected_packages: List[Dict[str, Any]]
    references: List[Dict[str, Any]]
    published: str
    modified: str
    withdrawn: Optional[str] = None
    aliases: List[str] = None
    database_specific: Dict[str, Any] = None

@dataclass
class DependencyInfo:
    """Represents a dependency with version information"""
    name: str
    version: str
    package_manager: str  # npm, maven, composer, pip, conan, etc.
    file_path: str
    line_number: int
    is_direct: bool = True
    is_dev_dependency: bool = False

@dataclass
class VulnerabilityMatch:
    """Represents a vulnerability match for a dependency"""
    dependency: DependencyInfo
    vulnerability: OSVVulnerability
    is_vulnerable: bool
    affected_version_range: str
    severity_score: float
    cvss_score: Optional[float] = None
    exploit_available: bool = False

class OSVClient:
    """Client for OSV.dev API"""
    
    def __init__(self, base_url: str = "https://api.osv.dev/v1"):
        self.base_url = base_url
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Vulnerability-Scanner/1.0',
            'Content-Type': 'application/json'
        })
        self.rate_limit_delay = 0.1  # 100ms between requests
        
    def query_vulnerabilities_by_package(self, package_name: str, version: str, 
                                       package_manager: str) -> List[OSVVulnerability]:
        """Query vulnerabilities for a specific package and version"""
        try:
            # Normalize version string - OSV API may not accept version specifiers
            normalized_version = self._normalize_version(version)
            if not normalized_version:
                print(f"Skipping {package_name}: invalid version format '{version}'")
                return []
            
            # Prepare query payload
            query_payload = {
                "package": {
                    "name": package_name,
                    "ecosystem": package_manager
                },
                "version": normalized_version
            }
            
            # Make API request
            response = self._make_api_request("/query", query_payload)
            
            if not response:
                return []
            
            # Parse vulnerabilities
            vulnerabilities = []
            vulns = response.get("vulns", [])
            
            for vuln_data in vulns:
                vuln = OSVVulnerability(
                    vuln_id=vuln_data.get("id", ""),
                    summary=vuln_data.get("summary", ""),
                    details=vuln_data.get("details", ""),
                    severity=vuln_data.get("severity", []),
                    affected_packages=vuln_data.get("affected", []),
                    references=vuln_data.get("references", []),
                    published=vuln_data.get("published", ""),
                    modified=vuln_data.get("modified", ""),
                    withdrawn=vuln_data.get("withdrawn"),
                    aliases=vuln_data.get("aliases", []),
                    database_specific=vuln_data.get("database_specific", {})
                )
                vulnerabilities.append(vuln)
            
            return vulnerabilities
            
        except Exception as e:
            print(f"Error querying vulnerabilities for {package_name}: {str(e)}")
            return []
    
    def query_vulnerabilities_by_cve(self, cve_id: str) -> Optional[OSVVulnerability]:
        """Query vulnerability by CVE ID"""
        try:
            response = self._make_api_request(f"/vulns/{cve_id}")
            
            if not response:
                return None
            
            vuln = OSVVulnerability(
                vuln_id=response.get("id", ""),
                summary=response.get("summary", ""),
                details=response.get("details", ""),
                severity=response.get("severity", []),
                affected_packages=response.get("affected", []),
                references=response.get("references", []),
                published=response.get("published", ""),
                modified=response.get("modified", ""),
                withdrawn=response.get("withdrawn"),
                aliases=response.get("aliases", []),
                database_specific=response.get("database_specific", {})
            )
            
            return vuln
            
        except Exception as e:
            print(f"Error querying CVE {cve_id}: {str(e)}")
            return None
    
    def batch_query_vulnerabilities(self, dependencies: List[DependencyInfo]) -> List[VulnerabilityMatch]:
        """Batch query vulnerabilities for multiple dependencies"""
        matches = []
        
        print(f"Querying OSV.dev for {len(dependencies)} dependencies...")
        
        for i, dep in enumerate(dependencies):
            print(f"Querying {dep.name}@{dep.version} ({i+1}/{len(dependencies)})")
            
            vulns = self.query_vulnerabilities_by_package(
                dep.name, dep.version, dep.package_manager
            )
            
            for vuln in vulns:
                match = VulnerabilityMatch(
                    dependency=dep,
                    vulnerability=vuln,
                    is_vulnerable=self._is_version_vulnerable(dep.version, vuln),
                    affected_version_range=self._get_affected_version_range(vuln),
                    severity_score=self._calculate_severity_score(vuln),
                    cvss_score=self._extract_cvss_score(vuln),
                    exploit_available=self._check_exploit_availability(vuln)
                )
                matches.append(match)
            
            # Rate limiting
            time.sleep(self.rate_limit_delay)
        
        return matches
    
    def _make_api_request(self, endpoint: str, payload: Dict = None) -> Optional[Dict]:
        """Make API request to OSV.dev"""
        # Remove leading slash from endpoint to properly join with base_url
        endpoint = endpoint.lstrip('/')
        url = urljoin(self.base_url.rstrip('/') + '/', endpoint)
        
        try:
            if payload:
                response = self.session.post(url, json=payload, timeout=30)
            else:
                response = self.session.get(url, timeout=30)
            
            response.raise_for_status()
            return response.json()
            
        except requests.exceptions.RequestException as e:
            error_msg = str(e)
            if hasattr(e, 'response') and e.response is not None:
                try:
                    error_detail = e.response.json()
                    error_msg += f" - {error_detail}"
                except:
                    error_msg += f" - {e.response.text[:200]}"
            print(f"API request failed: {error_msg}")
            return None
        except json.JSONDecodeError as e:
            print(f"Failed to parse JSON response: {str(e)}")
            return None
    
    def _is_version_vulnerable(self, version: str, vuln: OSVVulnerability) -> bool:
        """Check if a version is vulnerable"""
        for affected in vuln.affected_packages:
            ranges = affected.get("ranges", [])
            for range_info in ranges:
                events = range_info.get("events", [])
                for event in events:
                    if "introduced" in event:
                        introduced_version = event["introduced"]
                        if self._version_compare(version, introduced_version) >= 0:
                            # Check if there's a fixed version
                            fixed_version = None
                            for fix_event in events:
                                if "fixed" in fix_event:
                                    fixed_version = fix_event["fixed"]
                                    break
                            
                            if fixed_version and self._version_compare(version, fixed_version) < 0:
                                return True
                            elif not fixed_version:
                                return True
        
        return False
    
    def _get_affected_version_range(self, vuln: OSVVulnerability) -> str:
        """Get affected version range string"""
        ranges = []
        for affected in vuln.affected_packages:
            for range_info in affected.get("ranges", []):
                events = range_info.get("events", [])
                range_str = ""
                for event in events:
                    if "introduced" in event:
                        range_str += f">={event['introduced']}"
                    elif "fixed" in event:
                        range_str += f"<{event['fixed']}"
                if range_str:
                    ranges.append(range_str)
        
        return ", ".join(ranges) if ranges else "Unknown"
    
    def _calculate_severity_score(self, vuln: OSVVulnerability) -> float:
        """Calculate severity score from vulnerability data"""
        severity_list = vuln.severity
        
        if not severity_list:
            return 0.0
        
        # Look for CVSS scores
        for severity in severity_list:
            severity_type = severity.get("type", "")
            if severity_type in ["CVSS_V3", "CVSS_V3_0", "CVSS_V3_1"]:
                score = severity.get("score")
                if score:
                    try:
                        return float(score)
                    except (ValueError, TypeError):
                        # If score is not a number, try to extract from vector
                        continue
            elif severity_type == "CVSS_V2":
                score = severity.get("score")
                if score:
                    try:
                        return float(score)
                    except (ValueError, TypeError):
                        continue
        
        # Fallback to severity level
        severity_levels = {
            "CRITICAL": 9.0,
            "HIGH": 7.0,
            "MEDIUM": 5.0,
            "LOW": 3.0,
            "INFO": 1.0
        }
        
        for severity in severity_list:
            level = severity.get("type", "").upper()
            if level in severity_levels:
                return severity_levels[level]
        
        return 0.0
    
    def _extract_cvss_score(self, vuln: OSVVulnerability) -> Optional[float]:
        """Extract CVSS score from vulnerability"""
        for severity in vuln.severity:
            severity_type = severity.get("type", "")
            if severity_type in ["CVSS_V3", "CVSS_V3_0", "CVSS_V3_1", "CVSS_V2"]:
                score = severity.get("score")
                if score:
                    try:
                        # Check if score is numeric
                        if isinstance(score, (int, float)):
                            return float(score)
                        # Try to convert string to float
                        score_str = str(score).strip()
                        # Skip CVSS vector strings (they start with "CVSS:")
                        if score_str.startswith("CVSS:"):
                            continue
                        return float(score_str)
                    except (ValueError, TypeError):
                        continue
        return None
    
    def _check_exploit_availability(self, vuln: OSVVulnerability) -> bool:
        """Check if exploit is available for vulnerability"""
        # Look for exploit indicators in references
        exploit_keywords = ["exploit", "poc", "proof of concept", "metasploit", "exploit-db"]
        
        for ref in vuln.references:
            url = ref.get("url", "").lower()
            for keyword in exploit_keywords:
                if keyword in url:
                    return True
        
        return False
    
    def _normalize_version(self, version: str) -> Optional[str]:
        """Normalize version string by removing specifiers and extracting base version"""
        if not version or version.lower() in ['latest', '*']:
            return None
        
        # Remove common version specifiers
        version = version.strip()
        
        # Remove leading specifiers: ^, ~, >=, <=, >, <, =
        version = re.sub(r'^[~^>=<]+\s*', '', version)
        
        # Extract version from ranges like ">=1.0.0 <2.0.0" -> "1.0.0"
        if ' ' in version:
            parts = version.split()
            for part in parts:
                part = re.sub(r'^[~^>=<]+\s*', '', part)
                if re.match(r'^\d+', part):
                    version = part
                    break
        
        # Remove trailing specifiers and metadata
        version = re.sub(r'[-+].*$', '', version)  # Remove -alpha, +build, etc.
        version = re.sub(r'\s.*$', '', version)  # Remove any trailing text
        
        # Validate it looks like a version number
        if re.match(r'^\d+', version):
            return version
        
        return None
    
    def _version_compare(self, version1: str, version2: str) -> int:
        """Compare two version strings"""
        def normalize_version(version):
            # Remove non-numeric characters except dots and hyphens
            version = re.sub(r'[^\d\.\-]', '', version)
            # Split by dots and convert to integers
            parts = []
            for part in version.split('.'):
                if '-' in part:
                    part = part.split('-')[0]
                try:
                    parts.append(int(part))
                except ValueError:
                    parts.append(0)
            return parts
        
        v1_parts = normalize_version(version1)
        v2_parts = normalize_version(version2)
        
        # Pad with zeros to make same length
        max_len = max(len(v1_parts), len(v2_parts))
        v1_parts.extend([0] * (max_len - len(v1_parts)))
        v2_parts.extend([0] * (max_len - len(v2_parts)))
        
        # Compare
        for i in range(max_len):
            if v1_parts[i] < v2_parts[i]:
                return -1
            elif v1_parts[i] > v2_parts[i]:
                return 1
        
        return 0

class DependencyParser:
    """Parser for different package manager dependency files"""
    
    def __init__(self):
        self.parsers = {
            "package.json": self._parse_package_json,
            "composer.json": self._parse_composer_json,
            "pom.xml": self._parse_pom_xml,
            "requirements.txt": self._parse_requirements_txt,
            "conanfile.txt": self._parse_conanfile_txt,
            "go.mod": self._parse_go_mod,
            "Cargo.toml": self._parse_cargo_toml
        }
    
    def parse_dependencies(self, target_dir: str) -> List[DependencyInfo]:
        """Parse all dependency files in target directory"""
        target_path = Path(target_dir)
        dependencies = []
        
        print(f"Scanning for dependency files in {target_dir}")
        
        for file_pattern, parser_func in self.parsers.items():
            files = list(target_path.rglob(file_pattern))
            
            for file_path in files:
                print(f"Parsing {file_path}")
                try:
                    deps = parser_func(file_path)
                    dependencies.extend(deps)
                except Exception as e:
                    print(f"Error parsing {file_path}: {str(e)}")
                    continue
        
        print(f"Found {len(dependencies)} dependencies")
        return dependencies
    
    def _parse_package_json(self, file_path: Path) -> List[DependencyInfo]:
        """Parse package.json file"""
        dependencies = []
        
        with open(file_path, 'r') as f:
            data = json.load(f)
        
        # Direct dependencies
        deps = data.get("dependencies", {})
        for name, version in deps.items():
            dep = DependencyInfo(
                name=name,
                version=version,
                package_manager="npm",
                file_path=str(file_path),
                line_number=0,  # JSON doesn't have line numbers
                is_direct=True,
                is_dev_dependency=False
            )
            dependencies.append(dep)
        
        # Dev dependencies
        dev_deps = data.get("devDependencies", {})
        for name, version in dev_deps.items():
            dep = DependencyInfo(
                name=name,
                version=version,
                package_manager="npm",
                file_path=str(file_path),
                line_number=0,
                is_direct=True,
                is_dev_dependency=True
            )
            dependencies.append(dep)
        
        return dependencies
    
    def _parse_composer_json(self, file_path: Path) -> List[DependencyInfo]:
        """Parse composer.json file"""
        dependencies = []
        
        with open(file_path, 'r') as f:
            data = json.load(f)
        
        # Require dependencies
        deps = data.get("require", {})
        for name, version in deps.items():
            dep = DependencyInfo(
                name=name,
                version=version,
                package_manager="composer",
                file_path=str(file_path),
                line_number=0,
                is_direct=True,
                is_dev_dependency=False
            )
            dependencies.append(dep)
        
        # Require-dev dependencies
        dev_deps = data.get("require-dev", {})
        for name, version in dev_deps.items():
            dep = DependencyInfo(
                name=name,
                version=version,
                package_manager="composer",
                file_path=str(file_path),
                line_number=0,
                is_direct=True,
                is_dev_dependency=True
            )
            dependencies.append(dep)
        
        return dependencies
    
    def _parse_pom_xml(self, file_path: Path) -> List[DependencyInfo]:
        """Parse pom.xml file"""
        dependencies = []
        
        # This is a simplified XML parser
        # In practice, you'd use xml.etree.ElementTree or lxml
        with open(file_path, 'r') as f:
            content = f.read()
        
        # Find dependency blocks
        dep_pattern = r'<dependency>.*?<groupId>(.*?)</groupId>.*?<artifactId>(.*?)</artifactId>.*?<version>(.*?)</version>.*?</dependency>'
        matches = re.findall(dep_pattern, content, re.DOTALL)
        
        for group_id, artifact_id, version in matches:
            name = f"{group_id}:{artifact_id}"
            dep = DependencyInfo(
                name=name,
                version=version,
                package_manager="maven",
                file_path=str(file_path),
                line_number=0,
                is_direct=True,
                is_dev_dependency=False
            )
            dependencies.append(dep)
        
        return dependencies
    
    def _parse_requirements_txt(self, file_path: Path) -> List[DependencyInfo]:
        """Parse requirements.txt file"""
        dependencies = []
        
        with open(file_path, 'r') as f:
            lines = f.readlines()
        
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            
            # Parse package==version format
            if '==' in line:
                name, version = line.split('==', 1)
            elif '>=' in line:
                name, version = line.split('>=', 1)
            elif '~=' in line:
                name, version = line.split('~=', 1)
            else:
                name = line
                version = "latest"
            
            dep = DependencyInfo(
                name=name.strip(),
                version=version.strip(),
                package_manager="pip",
                file_path=str(file_path),
                line_number=line_num,
                is_direct=True,
                is_dev_dependency=False
            )
            dependencies.append(dep)
        
        return dependencies
    
    def _parse_conanfile_txt(self, file_path: Path) -> List[DependencyInfo]:
        """Parse conanfile.txt file"""
        dependencies = []
        
        with open(file_path, 'r') as f:
            lines = f.readlines()
        
        in_requires = False
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            
            if line == "[requires]":
                in_requires = True
                continue
            elif line.startswith('[') and line != "[requires]":
                in_requires = False
                continue
            
            if in_requires and line and not line.startswith('#'):
                # Parse package/version format
                if '/' in line:
                    name, version = line.split('/', 1)
                else:
                    name = line
                    version = "latest"
                
                dep = DependencyInfo(
                    name=name.strip(),
                    version=version.strip(),
                    package_manager="conan",
                    file_path=str(file_path),
                    line_number=line_num,
                    is_direct=True,
                    is_dev_dependency=False
                )
                dependencies.append(dep)
        
        return dependencies
    
    def _parse_go_mod(self, file_path: Path) -> List[DependencyInfo]:
        """Parse go.mod file"""
        dependencies = []
        
        with open(file_path, 'r') as f:
            lines = f.readlines()
        
        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if line.startswith('require'):
                # Parse require line
                parts = line.split()
                if len(parts) >= 3:
                    name = parts[1]
                    version = parts[2]
                    
                    dep = DependencyInfo(
                        name=name,
                        version=version,
                        package_manager="go",
                        file_path=str(file_path),
                        line_number=line_num,
                        is_direct=True,
                        is_dev_dependency=False
                    )
                    dependencies.append(dep)
        
        return dependencies
    
    def _parse_cargo_toml(self, file_path: Path) -> List[DependencyInfo]:
        """Parse Cargo.toml file"""
        dependencies = []
        
        with open(file_path, 'r') as f:
            content = f.read()
        
        # Find [dependencies] section
        deps_pattern = r'\[dependencies\](.*?)(?=\[|$)'
        deps_match = re.search(deps_pattern, content, re.DOTALL)
        
        if deps_match:
            deps_content = deps_match.group(1)
            lines = deps_content.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                line = line.strip()
                if not line or line.startswith('[') or line.startswith('#'):
                    continue
                
                # Parse name = "version" format
                if '=' in line:
                    name, version = line.split('=', 1)
                    name = name.strip()
                    version = version.strip().strip('"')
                    
                    dep = DependencyInfo(
                        name=name,
                        version=version,
                        package_manager="cargo",
                        file_path=str(file_path),
                        line_number=line_num,
                        is_direct=True,
                        is_dev_dependency=False
                    )
                    dependencies.append(dep)
        
        return dependencies

def main():
    """Main function for testing OSV integration"""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python osv_client.py <target_directory>")
        return
    
    target_dir = sys.argv[1]
    
    print("="*80)
    print("OSV.DEV DEPENDENCY VULNERABILITY SCANNER")
    print("="*80)
    
    # Parse dependencies
    parser = DependencyParser()
    dependencies = parser.parse_dependencies(target_dir)
    
    if not dependencies:
        print("No dependencies found")
        return
    
    # Query OSV.dev
    client = OSVClient()
    matches = client.batch_query_vulnerabilities(dependencies)
    
    # Filter vulnerable dependencies
    vulnerable_matches = [m for m in matches if m.is_vulnerable]
    
    # Print results
    print("\n" + "="*80)
    print("VULNERABILITY SCAN RESULTS")
    print("="*80)
    print(f"Total dependencies: {len(dependencies)}")
    print(f"Vulnerable dependencies: {len(vulnerable_matches)}")
    
    if vulnerable_matches:
        print("\nVulnerable dependencies:")
        for match in vulnerable_matches[:10]:  # Show top 10
            dep = match.dependency
            vuln = match.vulnerability
            print(f"  {dep.name}@{dep.version} ({dep.package_manager})")
            print(f"    Vulnerability: {vuln.vuln_id}")
            print(f"    Severity: {match.severity_score:.1f}")
            print(f"    Summary: {vuln.summary}")
            print()
    
    # Save results
    results = {
        "scan_metadata": {
            "target_directory": target_dir,
            "total_dependencies": len(dependencies),
            "vulnerable_dependencies": len(vulnerable_matches),
            "scan_timestamp": time.strftime('%Y-%m-%d %H:%M:%S')
        },
        "dependencies": [asdict(dep) for dep in dependencies],
        "vulnerability_matches": [asdict(match) for match in matches]
    }
    
    with open("osv_scan_results.json", 'w') as f:
        json.dump(results, f, indent=2)
    
    print(f"Results saved to: osv_scan_results.json")

if __name__ == "__main__":
    main()













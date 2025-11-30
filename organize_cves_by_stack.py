#!/usr/bin/env python3
"""
Organize CVE JSON files into folders based on software stack names found in the JSON data.
Searches for product names anywhere in the JSON content.
"""

import json
import os
import shutil
from pathlib import Path
from typing import Dict, List, Set
import re

# Define software stack mappings
STACK_MAPPINGS = {
    "FreeRTOS": {
        "keywords": ["FreeRTOS", "freertos", "FreeRTOS Kernel", "FreeRTOS-Plus-TCP", 
                    "FreeRTOS Plus TCP", "FreeRTOS-Plus_TCP", "FreeRTOS+FAT"],
        "folder": "FreeRTOS"
    },
    "Elasticsearch": {
        "keywords": ["Elasticsearch", "elasticsearch", "ElasticSearch"],
        "folder": "Elasticsearch"
    },
    "Laravel": {
        "keywords": ["Laravel", "laravel"],
        "folder": "Laravel"
    },
    "FastAPI": {
        "keywords": ["FastAPI", "fastapi", "FastApi"],
        "folder": "FastAPI"
    }
}

def search_in_json(data: any, keywords: List[str], path: str = "") -> bool:
    """
    Recursively search for keywords anywhere in JSON data structure.
    Returns True if any keyword is found.
    """
    if isinstance(data, dict):
        for key, value in data.items():
            # Check key name
            key_str = str(key).lower()
            for keyword in keywords:
                if keyword.lower() in key_str:
                    return True
            
            # Check value
            if search_in_json(value, keywords, f"{path}.{key}"):
                return True
    elif isinstance(data, list):
        for item in data:
            if search_in_json(item, keywords, path):
                return True
    elif isinstance(data, str):
        data_lower = data.lower()
        for keyword in keywords:
            if keyword.lower() in data_lower:
                return True
    
    return False

def organize_cves(cves_dir: str, output_base_dir: str):
    """
    Organize CVE JSON files into folders based on software stack names.
    """
    cves_path = Path(cves_dir)
    output_path = Path(output_base_dir)
    
    # Create output directory structure
    output_path.mkdir(parents=True, exist_ok=True)
    
    # Statistics
    stats = {stack: {"count": 0, "files": []} for stack in STACK_MAPPINGS.keys()}
    unmatched_files = []
    matched_multiple = {}  # Files that match multiple stacks
    
    print("Scanning CVE JSON files...")
    print("=" * 80)
    
    # Find all JSON files (excluding delta files)
    json_files = list(cves_path.rglob("*.json"))
    json_files = [f for f in json_files if f.name not in ["delta.json", "deltaLog.json"]]
    
    total_files = len(json_files)
    print(f"Found {total_files} CVE JSON files to process\n")
    
    for idx, json_file in enumerate(json_files, 1):
        if idx % 1000 == 0:
            print(f"Processed {idx}/{total_files} files...")
        
        try:
            with open(json_file, 'r', encoding='utf-8') as f:
                content = f.read()
                data = json.loads(content)
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            print(f"Error reading {json_file}: {e}")
            continue
        
        # Check which stacks this file matches
        matching_stacks = []
        for stack_name, stack_info in STACK_MAPPINGS.items():
            if search_in_json(data, stack_info["keywords"]):
                matching_stacks.append(stack_name)
        
        if not matching_stacks:
            unmatched_files.append(str(json_file))
        elif len(matching_stacks) == 1:
            # Single match - copy to that folder
            stack_name = matching_stacks[0]
            folder_name = STACK_MAPPINGS[stack_name]["folder"]
            dest_folder = output_path / folder_name
            dest_folder.mkdir(parents=True, exist_ok=True)
            
            dest_file = dest_folder / json_file.name
            shutil.copy2(json_file, dest_file)
            
            stats[stack_name]["count"] += 1
            stats[stack_name]["files"].append(str(json_file))
        else:
            # Multiple matches - copy to all matching folders
            for stack_name in matching_stacks:
                folder_name = STACK_MAPPINGS[stack_name]["folder"]
                dest_folder = output_path / folder_name
                dest_folder.mkdir(parents=True, exist_ok=True)
                
                dest_file = dest_folder / json_file.name
                shutil.copy2(json_file, dest_file)
                
                stats[stack_name]["count"] += 1
                stats[stack_name]["files"].append(str(json_file))
            
            matched_multiple[str(json_file)] = matching_stacks
    
    # Print summary
    print("\n" + "=" * 80)
    print("ORGANIZATION SUMMARY")
    print("=" * 80)
    
    total_organized = 0
    for stack_name, stack_info in STACK_MAPPINGS.items():
        count = stats[stack_name]["count"]
        total_organized += count
        folder_name = stack_info["folder"]
        print(f"\n{stack_name}:")
        print(f"  Folder: {folder_name}/")
        print(f"  Files organized: {count}")
        print(f"  Output location: {output_path / folder_name}")
    
    print(f"\n{'=' * 80}")
    print(f"Total files organized: {total_organized}")
    print(f"Files matching multiple stacks: {len(matched_multiple)}")
    print(f"Unmatched files: {len(unmatched_files)}")
    
    # Save detailed report
    report_file = output_path / "organization_report.json"
    report = {
        "summary": {
            "total_files_scanned": total_files,
            "total_organized": total_organized,
            "unmatched_count": len(unmatched_files),
            "multiple_matches_count": len(matched_multiple)
        },
        "by_stack": {
            stack_name: {
                "folder": STACK_MAPPINGS[stack_name]["folder"],
                "count": stats[stack_name]["count"],
                "sample_files": stats[stack_name]["files"][:10]  # First 10 as samples
            }
            for stack_name in STACK_MAPPINGS.keys()
        },
        "multiple_matches": {
            file_path: stacks for file_path, stacks in list(matched_multiple.items())[:20]
        }
    }
    
    with open(report_file, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    
    print(f"\nDetailed report saved to: {report_file}")
    
    # Save list of unmatched files (first 100)
    if unmatched_files:
        unmatched_file = output_path / "unmatched_files.txt"
        with open(unmatched_file, 'w', encoding='utf-8') as f:
            f.write(f"Total unmatched files: {len(unmatched_files)}\n")
            f.write("=" * 80 + "\n\n")
            for file_path in unmatched_files[:100]:
                f.write(f"{file_path}\n")
        print(f"Unmatched files list (first 100) saved to: {unmatched_file}")

def main():
    import sys
    
    cves_dir = "/Users/kushalkhemka/Downloads/Holdout3011/cvelistV5-main/cves"
    output_dir = "/Users/kushalkhemka/Downloads/Holdout3011/organized_cves"
    
    if len(sys.argv) > 1:
        cves_dir = sys.argv[1]
    if len(sys.argv) > 2:
        output_dir = sys.argv[2]
    
    print("CVE Organization Script")
    print("=" * 80)
    print(f"Source directory: {cves_dir}")
    print(f"Output directory: {output_dir}")
    print()
    
    if not os.path.exists(cves_dir):
        print(f"Error: Source directory does not exist: {cves_dir}")
        return
    
    organize_cves(cves_dir, output_dir)
    print("\nOrganization complete!")

if __name__ == "__main__":
    main()


#!/usr/bin/env python3
"""
Packaging Script for Google Classroom Submission.

Creates a clean ZIP archive (task_1_sha3_256.zip) containing the project directory
with source code, tests, documentation, and screenshots.
Excludes build artifacts and cache directories (__pycache__, .pytest_cache).
"""

import sys
import zipfile
from pathlib import Path


def create_submission_package() -> Path:
    current_dir = Path(__file__).resolve().parent
    archive_path = current_dir / "task_1_sha3_256.zip"

    # Files to include (relative to task_1 directory)
    included_extensions = {".py", ".md", ".png", ".txt", ".bin"}
    excluded_dirs = {"__pycache__", ".pytest_cache"}

    print(f"[*] Packaging project from: {current_dir}")
    print(f"[*] Output archive:        {archive_path.name}")

    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zipf:
        for file_path in current_dir.rglob("*"):
            if file_path.is_file():
                # Skip the archive itself if it already exists
                if file_path.name == archive_path.name:
                    continue
                # Skip excluded directories
                if any(part in excluded_dirs for part in file_path.parts):
                    continue
                # Include only project files
                if file_path.suffix in included_extensions or file_path.name == "README.md":
                    # Archive path starts with root folder 'task_1/'
                    rel_path = file_path.relative_to(current_dir)
                    arcname = Path("task_1") / rel_path
                    zipf.write(file_path, arcname)
                    print(f"  + Added: {arcname}")

    print(f"\n[SUCCESS] Archive created: {archive_path}")
    print(f"[*] Archive size: {archive_path.stat().st_size / 1024:.2f} KB")

    # Verify archive contents
    with zipfile.ZipFile(archive_path, "r") as zipf:
        file_list = zipf.namelist()
        print(f"[*] Verified {len(file_list)} files in archive.")

    return archive_path


if __name__ == "__main__":
    create_submission_package()

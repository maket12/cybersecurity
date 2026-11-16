#!/usr/bin/env python3
"""
Packaging Script for Kuznyechik Laboratory Submission.
Creates a clean, portable ZIP archive (ziabkin_task_2_kuznyechik.zip)
containing source code, tests, documentation, and test data.
Excludes cache directories (__pycache__, .pytest_cache).
"""

import sys
import zipfile
from pathlib import Path


def create_submission_package() -> Path:
    current_dir = Path(__file__).resolve().parent
    archive_path = current_dir / "ziabkin_task_2_kuznyechik.zip"

    included_extensions = {".py", ".md", ".png", ".txt", ".bin", ".hex"}
    excluded_dirs = {"__pycache__", ".pytest_cache"}

    print(f"[*] Packaging Kuznyechik project from: {current_dir}")
    print(f"[*] Destination archive:              {archive_path.name}")

    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zipf:
        for file_path in current_dir.rglob("*"):
            if file_path.is_file():
                if file_path.name == archive_path.name:
                    continue
                if any(part in excluded_dirs for part in file_path.parts):
                    continue
                if file_path.suffix in included_extensions or file_path.name in ("README.md", "TASK.md"):
                    rel_path = file_path.relative_to(current_dir)
                    arcname = Path("task_2") / rel_path
                    zipf.write(file_path, arcname)
                    print(f"  + Added: {arcname}")

    print(f"\n[SUCCESS] Archive created: {archive_path}")
    print(f"[*] Archive size: {archive_path.stat().st_size / 1024:.2f} KB")

    with zipfile.ZipFile(archive_path, "r") as zipf:
        file_list = zipf.namelist()
        print(f"[*] Verified {len(file_list)} files packaged successfully.")

    return archive_path


if __name__ == "__main__":
    create_submission_package()

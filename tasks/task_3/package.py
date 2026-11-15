"""Packaging script for SPTP IoT Server and Protocol Laboratory Submission."""

import sys
import zipfile
from pathlib import Path


def create_submission_package() -> Path:
    current_dir = Path(__file__).resolve().parent
    archive_path = current_dir / "ziabkin_task_3_iot_server.zip"

    included_extensions = {".py", ".md", ".txt", ".bin", ".hex", ".json", ".ini"}
    excluded_dirs = {"__pycache__", ".pytest_cache"}

    print(f"[*] Packaging SPTP IoT Server project from: {current_dir}")
    print(f"[*] Destination archive:                     {archive_path.name}")

    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zipf:
        for file_path in current_dir.rglob("*"):
            if file_path.is_file():
                if file_path.name == archive_path.name:
                    continue
                if any(part in excluded_dirs for part in file_path.parts):
                    continue
                if file_path.suffix in included_extensions or file_path.name in ("README.md", "TASK.md", "PROTOCOL.md", "DEFENSE.md", "PROMPTS.md"):
                    rel_path = file_path.relative_to(current_dir)
                    arcname = Path("task_3") / rel_path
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

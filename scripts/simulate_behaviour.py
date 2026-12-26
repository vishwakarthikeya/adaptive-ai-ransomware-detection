"""Safe behavioural simulation script for generating endpoint file-system telemetry.

Strictly operates inside data/samples/sandbox/ with disposable files only.
Does NOT encrypt, corrupt, or touch any user files.
"""

import argparse
import time
from pathlib import Path
from typing import List

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SANDBOX_DIR = (PROJECT_ROOT / "data" / "samples" / "sandbox").resolve()


def _validate_sandbox_dir(sandbox_dir: Path) -> Path:
    resolved = sandbox_dir.resolve()
    if resolved != DEFAULT_SANDBOX_DIR and DEFAULT_SANDBOX_DIR not in resolved.parents:
        raise ValueError(
            f"Refusing to run outside dedicated sandbox directory: {DEFAULT_SANDBOX_DIR}"
        )
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def cleanup_simulation_files(created_files: List[Path]) -> int:
    """Remove only files explicitly created by this simulation run."""
    removed = 0
    for file_path in created_files:
        try:
            if file_path.exists() and file_path.is_file():
                file_path.unlink()
                removed += 1
        except OSError as exc:
            print(f"[WARN] Could not remove {file_path.name}: {exc}")
    return removed


def run_simulation(
    sandbox_dir: Path = DEFAULT_SANDBOX_DIR,
    file_count: int = 3,
    burst_writes: int = 4,
    cleanup: bool = True,
) -> dict:
    target_dir = _validate_sandbox_dir(sandbox_dir)
    created_files: List[Path] = []
    operations = {
        "created": 0,
        "modified": 0,
        "accessed": 0,
        "renamed": 0,
        "burst_writes": 0,
        "cleaned_up": 0,
    }

    try:
        # 1. File creation
        for i in range(file_count):
            fp = target_dir / f"sim_telemetry_{i}.txt"
            fp.write_text(f"Benign simulation payload #{i}\n", encoding="utf-8")
            created_files.append(fp)
            operations["created"] += 1
            time.sleep(0.1)

        # 2. Repeated modifications
        for fp in created_files:
            with fp.open("a", encoding="utf-8") as handle:
                handle.write("Appended benign telemetry line.\n")
            operations["modified"] += 1
            time.sleep(0.1)

        # 3. File access
        for fp in created_files:
            _ = fp.read_text(encoding="utf-8")
            operations["accessed"] += 1

        # 4. File renaming (safe extension change inside sandbox)
        renamed_list: List[Path] = []
        for idx, fp in enumerate(created_files):
            if idx % 2 == 0 and fp.exists():
                new_fp = fp.with_suffix(".sim_renamed")
                fp.rename(new_fp)
                renamed_list.append(new_fp)
                operations["renamed"] += 1
                time.sleep(0.1)
            else:
                renamed_list.append(fp)
        created_files = renamed_list

        # 5. Rapid burst modifications within short intervals
        if created_files:
            burst_target = created_files[0]
            for b in range(burst_writes):
                with burst_target.open("a", encoding="utf-8") as handle:
                    handle.write(f"Burst modification #{b}\n")
                operations["burst_writes"] += 1
                time.sleep(0.05)

        time.sleep(0.4)
    finally:
        if cleanup:
            operations["cleaned_up"] = cleanup_simulation_files(created_files)
            time.sleep(0.3)

    return operations


def main() -> None:
    parser = argparse.ArgumentParser(description="Safe behavioural simulation in sandbox.")
    parser.add_argument("--files", type=int, default=3, help="Number of disposable files.")
    parser.add_argument("--bursts", type=int, default=4, help="Number of burst writes.")
    parser.add_argument("--no-cleanup", action="store_true", help="Keep generated files.")
    args = parser.parse_args()

    stats = run_simulation(
        file_count=args.files,
        burst_writes=args.bursts,
        cleanup=not args.no_cleanup,
    )
    print("Simulation completed:", stats)


if __name__ == "__main__":
    main()

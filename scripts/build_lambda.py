"""Build a deterministic AWS Lambda deployment zip containing src/ and runtime dependencies."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
RUNTIME_PACKAGES = (
    "aws-lambda-powertools[tracer]>=3.3.0",
    "requests>=2.32.0",
)


def build_package(output_path: Path, include_deps: bool = True) -> Path:
    """Package src/ (and optional third-party runtime deps) into a zip archive."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="cloudshield-build-") as tmp_dir:
        stage_dir = Path(tmp_dir)

        if include_deps:
            cmd = [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--quiet",
                "--target",
                str(stage_dir),
                *RUNTIME_PACKAGES,
            ]
            subprocess.run(cmd, check=True)  # noqa: S603

        shutil.copytree(
            SRC_DIR,
            stage_dir / "src",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )

        with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for file_path in sorted(stage_dir.rglob("*")):
                if file_path.is_dir():
                    continue
                if "__pycache__" in file_path.parts or file_path.suffix in {".pyc", ".pyo"}:
                    continue
                arcname = file_path.relative_to(stage_dir).as_posix()
                zf.write(file_path, arcname)

    return output_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build CloudShield Lambda deployment zip.")
    parser.add_argument(
        "--output",
        default=str(PROJECT_ROOT / "dist" / "cloudshield-lambda.zip"),
        help="Destination zip path.",
    )
    parser.add_argument(
        "--no-deps",
        action="store_true",
        help="Package only src/ without installing pip runtime dependencies.",
    )
    args = parser.parse_args()
    result = build_package(Path(args.output), include_deps=not args.no_deps)
    print(f"Built Lambda package: {result} ({result.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()

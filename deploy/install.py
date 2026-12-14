"""Install the locked Linux runtime into the mapper pod's emptyDir."""
from pathlib import Path
import subprocess
import sys
import tomllib

root = Path(__file__).resolve().parents[1]
packages = tomllib.loads((root / "uv.lock").read_text())["package"]
requirements = []
for package in packages:
    if package["name"] in {"lograph", "tzdata"}:  # local code and a Windows-only dependency
        continue
    hashes = " ".join("--hash=" + wheel["hash"] for wheel in package["wheels"])
    requirements.append(f"{package['name']}=={package['version']} {hashes}")

subprocess.run([
    sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-cache-dir",
    "--only-binary=:all:", "--require-hashes", "--target", str(root / "deps"), "-r", "/dev/stdin",
], input="\n".join(requirements), text=True, check=True)

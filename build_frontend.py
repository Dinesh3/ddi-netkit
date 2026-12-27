import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).parent
FRONTEND = ROOT / "frontend"
STATIC = ROOT / "backend" / "static"

subprocess.run(["npm", "ci", "--prefix", str(FRONTEND)], check=True)
subprocess.run(["npm", "run", "build", "--prefix", str(FRONTEND)], check=True)
shutil.copytree(FRONTEND / "dist", STATIC, dirs_exist_ok=True)

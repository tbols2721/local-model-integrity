"""Limited offline source inventory and credential-signature checks."""
import ast
from pathlib import Path
import re
import subprocess
import sys

EXPECTED = {
    ".gitignore", "AGENTS.md", "README.md", "PIPELINE.md", "model_integrity.py",
    "tests/test_model_integrity.py", ".github/workflows/check.yml",
    ".github/ci/source-check.py", ".github/ci/secret-scan.sh",
}
PATTERNS = [
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----",
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})",
    r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
    r"(?<![A-Za-z0-9_])(?:hf_[A-Za-z0-9]{30,}|sk-(?:proj-|svcacct-)[A-Za-z0-9_-]{30,})",
]


def main():
    paths=set(subprocess.check_output(["git","ls-files","-z"]).decode().rstrip("\0").split("\0"))
    if paths != EXPECTED:
        print("Tracked source inventory differs from expected; review and update intentionally.",file=sys.stderr)
        return 1
    failures=0
    for name in sorted(paths):
        p=Path(name)
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 128*1024:
            print(f"Unexpected source file: {name}",file=sys.stderr)
            failures+=1
            continue
        try:
            text=p.read_text(encoding="utf8")
            if "\x00" in text or any(re.search(pattern,text) for pattern in PATTERNS):
                print(f"Binary or possible credential signature: {name} (value withheld)",file=sys.stderr)
                failures+=1
            if p.suffix==".py":
                ast.parse(text,filename=name)
            if p.suffix==".sh" and subprocess.run(["bash","-n",name],capture_output=True).returncode:
                failures+=1
        except (UnicodeError,OSError,SyntaxError):
            failures+=1
            print(f"Source read or syntax error: {name}",file=sys.stderr)
    print(f"Checked {len(paths)} source files, {failures} failures")
    return int(bool(failures))


if __name__=="__main__":
    sys.exit(main())

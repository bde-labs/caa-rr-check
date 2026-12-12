"""Export tree scan.

A public checkout has a real .git directory. NUL bytes there are normal.
A symlink still fails, including a symlink named .git. A NUL byte in a
project file still fails.
"""

from pathlib import Path


def project_tree_problem(root):
    root = Path(root)
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if ".git" in rel.parts[:-1]:
            continue
        if path.name == ".git" and not path.is_symlink():
            continue
        if path.is_symlink() or path.name == "__pycache__" or path.suffix == ".pyc":
            return "unexpected generated file: " + rel.as_posix()
        if path.is_file():
            data = path.read_bytes()
            if b"\0" in data:
                return "NUL in " + rel.as_posix()
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                return "not UTF-8: " + rel.as_posix()
    return None

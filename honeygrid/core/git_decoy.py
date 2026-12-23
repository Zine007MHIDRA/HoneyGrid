"""
Builds a minimal but genuine Git repository (one commit, clean working tree) without needing a git binary,
so the decoy also works on serverless hosts. Git only contacts a remote from a valid repository.
"""
import hashlib
import struct
import time
import zlib
from typing import Dict

README = b"# Internal Infrastructure Automation & Deployment Scripts\nCONFIDENTIAL - Property of Corporate DevSecOps.\n"
AUTHOR = "DevOps <devops@corp.internal>"


def build_git_repo_files(remote_url: str) -> Dict[str, bytes]:
    """Returns every file of the repository as {relative/path: content}."""
    files: Dict[str, bytes] = {"README.md": README}

    def add_object(kind: str, body: bytes) -> str:
        raw = f"{kind} {len(body)}".encode() + b"\0" + body
        sha = hashlib.sha1(raw).hexdigest()
        files[f".git/objects/{sha[:2]}/{sha[2:]}"] = zlib.compress(raw)
        return sha

    blob = add_object("blob", README)
    tree = add_object("tree", b"100644 README.md\0" + bytes.fromhex(blob))
    when = int(time.time()) - 45 * 86400  # a repository that has been around for a while
    commit = add_object("commit", (
        f"tree {tree}\nauthor {AUTHOR} {when} +0000\ncommitter {AUTHOR} {when} +0000\n\nAdd deployment scripts\n"
    ).encode())

    # Index with README.md staged, so `git status` is clean. Zeroed stat fields make git re-check the content.
    name = b"README.md"
    entry = struct.pack(">10I", 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, len(README)) + bytes.fromhex(blob) + struct.pack(">H", len(name)) + name
    entry += b"\0" * (8 - len(entry) % 8)
    index = b"DIRC" + struct.pack(">2I", 2, 1) + entry

    files[".git/index"] = index + hashlib.sha1(index).digest()
    files[".git/HEAD"] = b"ref: refs/heads/main\n"
    files[".git/refs/heads/main"] = f"{commit}\n".encode()
    files[".git/config"] = (
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n\tlogallrefupdates = true\n"
        f"[remote \"origin\"]\n\turl = {remote_url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
    ).encode()
    return files

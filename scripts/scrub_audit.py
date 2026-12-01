"""Mask secrets in an existing audit log with the rules the server applies from 0.6.4.

Run once, with the server stopped so nothing appends meanwhile:

    docker stop devops-mcp
    docker run --rm -v devops-mcp_audit_data:/audit -v /opt/devops-mcp:/app:ro -w /app \\
        --entrypoint python devops-mcp-mcp-server:latest scripts/scrub_audit.py /audit/audit.jsonl --apply
    docker start devops-mcp

Without --apply it only counts. Lines that do not change are written back byte for byte;
the file is replaced through a temporary file in the same directory, keeping its mode and owner.
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from security import mask_secrets  # noqa: E402


def scrub_record(record: dict) -> bool:
    changed = False
    args = record.get("args")
    if isinstance(args, dict):
        for key, value in args.items():
            if isinstance(value, str):
                masked = mask_secrets(value)
                if masked != value:
                    args[key] = masked
                    changed = True
    error = record.get("error")
    if isinstance(error, str):
        masked = mask_secrets(error)
        if masked != error:
            record["error"] = masked
            changed = True
    return changed


def scrub_lines(lines):
    out, changed = [], 0
    for line in lines:
        try:
            record = json.loads(line)
        except ValueError:
            out.append(line)
            continue
        if isinstance(record, dict) and scrub_record(record):
            out.append(json.dumps(record) + "\n")
            changed += 1
        else:
            out.append(line)
    return out, changed


def main(path: str, apply: bool) -> None:
    with open(path, encoding="utf-8", errors="surrogateescape") as fh:
        lines = fh.readlines()
    out, changed = scrub_lines(lines)
    print(f"{path}: {len(lines)} lines, {changed} with secrets masked")
    if not apply or not changed:
        return
    st = os.stat(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".audit-scrub-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.writelines(out)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, st.st_mode & 0o7777)
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError:
            pass
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
    print("rewritten")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: scrub_audit.py AUDIT.jsonl [--apply]")
    main(sys.argv[1], "--apply" in sys.argv[2:])

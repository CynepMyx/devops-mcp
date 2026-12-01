"""Tests for the audit trail written by call_tool().

The bug these pin down: every tool reports failure by returning {"error": ...}
instead of raising, so the finally-block in call_tool saw a normal return and
wrote result_status "ok". For five months the log recorded every blocked
command and every failed login as a success.

These tests go through call_tool and read the file back, because that is the
only place the lie was visible — a unit test of a classifier would have passed
against the broken code too.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

import server

UNROUTABLE = "192.0.2.1"  # TEST-NET-1, guaranteed to go nowhere


@pytest.fixture
def audit_file(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(server, "AUDIT_LOG_PATH", str(path))
    return path


def last_record(path) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.loads(fh.readlines()[-1])


def call(name: str, args: dict):
    """Drive the real handler. asyncio.run keeps pytest-asyncio out of requirements."""
    return asyncio.run(server.call_tool(name, args))


def test_blocked_command_is_not_recorded_as_ok(audit_file):
    call("ssh_exec", {
        "host": UNROUTABLE, "user": "root", "key": "/app/keys/none.pem",
        "command": "rm -rf /tmp/pwn", "confirmed": False,
    })
    record = last_record(audit_file)
    assert record["result_status"] == "refused"
    assert record["error"]


def test_missing_parameter_is_refused(audit_file):
    call("ssh_exec", {"host": UNROUTABLE, "user": "root", "key": "/app/keys/none.pem"})
    assert last_record(audit_file)["result_status"] == "refused"


def test_unreachable_host_is_recorded_as_error(audit_file):
    call("ssh_exec", {
        "host": UNROUTABLE, "user": "root", "key": "/app/keys/none.pem",
        "command": "uptime", "timeout": 2,
    })
    record = last_record(audit_file)
    assert record["result_status"] == "error"
    assert record["error"]


def test_unknown_tool_is_an_error(audit_file):
    call("no_such_tool", {})
    assert last_record(audit_file)["result_status"] == "error"


def test_successful_call_stays_ok(audit_file):
    call("system_info", {})
    record = last_record(audit_file)
    assert record["result_status"] == "ok"
    assert record["error"] is None


def test_file_put_without_confirmation_is_refused(audit_file):
    call("file_put", {
        "host": UNROUTABLE, "user": "root", "key": "/app/keys/none.pem",
        "path": "/etc/nginx/nginx.conf", "content": "worker_processes 1;",
    })
    assert last_record(audit_file)["result_status"] == "refused"


def test_credential_file_is_refused(audit_file):
    call("file_get", {
        "host": UNROUTABLE, "user": "root", "key": "/app/keys/none.pem",
        "path": "/etc/shadow",
    })
    record = last_record(audit_file)
    assert record["result_status"] == "refused"
    assert "credential" in record["error"].lower()


# --- what ends up in the record -------------------------------------------

def test_password_is_masked_and_key_path_is_kept():
    sanitized = server._sanitize_args({
        "host": "10.0.0.1", "user": "root",
        "key": "/app/keys/vps.pem", "password": "hunter2",
    })
    assert sanitized["password"] == "***"
    assert sanitized["key"] == "/app/keys/vps.pem", "which key we used is the point of the audit"
    assert sanitized["host"] == "10.0.0.1"


def test_key_field_holding_something_else_is_masked():
    assert server._sanitize_args({"key": "sk-live-abcdef"})["key"] == "***"


def test_file_content_is_stored_as_length_and_hash_only():
    """0.6.1: a one-line sudo password put as a file was logged verbatim (17.10.2026)."""
    for body in ("S3cret-pass!", "DB_PASSWORD=hunter2\n" + "x" * 5000):
        value = server._sanitize_args({"content": body})["content"]
        assert body[:6] not in value
        assert value.startswith(f"<{len(body)} chars, sha256=")


def test_other_long_values_keep_a_readable_head_and_a_hash():
    query = "SELECT " + "x, " * 200 + "1"
    value = server._sanitize_args({"query": query})["query"]
    assert value.startswith("SELECT x, ")
    assert "sha256=" in value


def test_password_fields_are_masked_whatever_their_prefix():
    sanitized = server._sanitize_args({"jump_password": "p4ss", "password": "p4ss"})
    assert sanitized == {"jump_password": "***", "password": "***"}


def test_passwords_in_a_command_are_masked():
    """0.6.4: the command is logged whole, and 100 logged commands carried a password."""
    value = server._sanitize_args({"command": "PGPASSWORD=hunter2 psql -c 'select 1'"})["command"]
    assert value == "PGPASSWORD=*** psql -c 'select 1'"


def test_password_does_not_reach_the_log_through_the_error(audit_file):
    call("ssh_exec", {
        "host": UNROUTABLE, "user": "root", "key": "/app/keys/none.pem",
        "command": "PGPASSWORD=hunter2 psql -c 'select 1'", "confirmed": False,
    })
    raw = audit_file.read_text(encoding="utf-8")
    assert "hunter2" not in raw
    assert last_record(audit_file)["result_status"] == "refused"


def test_command_output_never_reaches_the_log(audit_file, monkeypatch):
    """Secret-printing reads ask because their output lands in the conversation; the log
    itself has never stored output. This keeps it that way."""
    async def fake_ssh_exec(args):
        return {"stdout": "DB_PASSWORD=from-the-output", "stderr": "", "exit_code": 0}
    monkeypatch.setitem(server._DISPATCH, "ssh_exec", fake_ssh_exec)
    call("ssh_exec", {"host": UNROUTABLE, "user": "root", "key": "/app/keys/none.pem",
                      "command": "wp config get DB_PASSWORD", "confirmed": True})
    assert "from-the-output" not in audit_file.read_text(encoding="utf-8")
    assert last_record(audit_file)["result_status"] == "ok"


def test_ssh_command_is_never_truncated():
    """The validator caps commands at 1000 chars; that is short enough to keep whole."""
    command = "sed -i '" + "s/a/b/;" * 40 + "' /etc/nginx/nginx.conf"
    assert 200 < len(command) < 1000
    assert server._sanitize_args({"command": command})["command"] == command


def test_audit_survives_an_unwritable_path(monkeypatch, tmp_path):
    """A broken audit path must not take the tool call down with it."""
    monkeypatch.setattr(server, "AUDIT_LOG_PATH", str(tmp_path / "nope" / "\x00bad"))
    result = call("system_info", {})
    assert result and result[0].text

"""Run: .venv/bin/python test_positions.py"""
import json
import os
import tempfile
from collections import deque

from ban import LogMonitor


def monitor(d):
    m = LogMonitor.__new__(LogMonitor)  # no database, inotify or bans
    m.CONFIG_FILE, m.POSITIONS_FILE = f"{d}/config.json", f"{d}/positions.json"
    m.LOG_DIR_GLOB = f"{d}/*.log"
    m.config, m.positions, m.pending_cursor_updates = {}, {}, {}
    m.log_queue, m.active_blacklist, m.current_public_ip = deque(), set(), None
    m.ip_regex = __import__("re").compile(r"^(\S+)")
    m._initialize_config()
    return m


def load(p):
    with open(p) as f:
        return json.load(f)


def write(p, text):
    with open(p, "w") as f:
        f.write(text)


with tempfile.TemporaryDirectory() as d:
    a, b, c = (f"{d}/{n}.log" for n in "abc")
    write(a, "8.8.8.8 old\n8.8.8.8 new\n")
    inode = os.stat(a).st_ino
    write(f"{d}/config.json", json.dumps({"files": {a: {"server_name": "a", "cursor": 12, "inode": inode, "system_prompt_context": "x"}}}))

    # an old config: positions move out, nothing is read twice or skipped
    m = monitor(d)
    assert load(m.CONFIG_FILE) == {"files": {a: {"server_name": "a", "system_prompt_context": "x"}}}
    assert load(m.POSITIONS_FILE) == {a: {"cursor": 12, "inode": inode}}
    m._poll_log_files()
    assert [line.strip() for _, line in m.log_queue] == ["8.8.8.8 new"], m.log_queue

    # an edit made while running survives a new log file, which is read from 0
    conf = load(m.CONFIG_FILE)
    conf["files"][a]["system_prompt_context"] = "edited"
    write(m.CONFIG_FILE, json.dumps(conf))
    write(b, "9.9.9.9 first\n")
    m._add_new_file_to_config(b)
    assert load(m.CONFIG_FILE)["files"][a]["system_prompt_context"] == "edited"
    assert m.config["files"][a]["system_prompt_context"] == "edited" and b in load(m.CONFIG_FILE)["files"]
    m._poll_log_files()
    assert m.log_queue[-1][1].strip() == "9.9.9.9 first"

    # a half-finished edit is left alone, the new file is still watched
    write(m.CONFIG_FILE, "{ oops")
    m._add_new_file_to_config(c)
    assert open(m.CONFIG_FILE).read() == "{ oops" and c in m.config["files"]

    # saved positions win over a stale copy in the config
    write(m.CONFIG_FILE, json.dumps({"files": {a: {"server_name": "a", "cursor": 1}}}))
    assert monitor(d).positions[a]["cursor"] == 12

with tempfile.TemporaryDirectory() as d:  # first run: start at the end of each log
    write(f"{d}/a.log", "8.8.8.8 x\n")
    m = monitor(d)
    assert load(m.POSITIONS_FILE) == {f"{d}/a.log": {"cursor": 10}} and "cursor" not in m.config["files"][f"{d}/a.log"]
print("OK")

"""Patterns that should stay quiet. Still a demo file, not a library."""

import hashlib
import subprocess
import yaml


def load(text):
    return yaml.safe_load(text)


def load2(text):
    return yaml.load(text, Loader=yaml.SafeLoader)


def query(conn, name):
    return conn.execute("SELECT id FROM users WHERE name = ?", (name,))


def placeholder():
    password = "changeme"
    return password


def strong(password):
    return hashlib.sha256(password.encode()).hexdigest()


def run(cmd):
    return subprocess.run(["ls", cmd], check=False)

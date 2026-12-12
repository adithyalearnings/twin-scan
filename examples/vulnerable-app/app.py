"""Intentionally vulnerable demo. Every secret in this file is fake."""

import hashlib
import os
import pickle
import yaml

API_PASSWORD = "correct-horse-battery"

# TODO: remove the debug bypass before this demo is copied into a real service
banner = "DEMO ONLY " + ("x" * 150)


def load_session(blob):
    return pickle.loads(
        blob
    )


def run_report(user):
    os.system("python report.py " + user)


def load_cfg(text):
    return yaml.load(text)


def hash_pw(password):
    return hashlib.md5(password.encode()).hexdigest()


def checksum(data):
    return hashlib.md5(data).hexdigest()  # checksum


def read_upload(base, name):
    return open(os.path.join(base, name), "r", encoding="utf-8").read()


def lookup_user(conn, name):
    return conn.execute("SELECT id FROM users WHERE name = '" + name + "'")


def nested(a, b, c, d, e, f):
    if a:
        if b:
            if c:
                if d:
                    if e:
                        if f:
                            return 1
    return 0


def bloated(rows):
    total = 0
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    total += 1
    return total


def save(data):
    try:
        return data
    except Exception:
        pass

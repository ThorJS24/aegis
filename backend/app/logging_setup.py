"""Structured application log: one JSON object per line in data/aegis.log, rotated at 5 MB (3 backups). Never contains secrets or request bodies."""
import json
import logging
import time
from logging.handlers import RotatingFileHandler

from .config import DATA_DIR


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(record.created)), "level": record.levelname, "logger": record.name, "msg": record.getMessage()}
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)[-1500:]
        return json.dumps(out)


def setup() -> None:
    root = logging.getLogger("aegis")
    if root.handlers:
        return
    root.setLevel(logging.INFO)
    fh = RotatingFileHandler(DATA_DIR / "aegis.log", maxBytes=5_000_000, backupCount=3, encoding="utf-8")
    fh.setFormatter(JsonFormatter())
    root.addHandler(fh)
    root.propagate = False

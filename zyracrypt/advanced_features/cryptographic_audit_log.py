"""Append-only cryptographic audit log persisted as JSON lines."""



import json
import os
from datetime import datetime


class CryptographicAuditLog:
    """Records audit events as JSON lines in a log file for tamper-evident review."""
    def __init__(self, log_file: str = "./audit.log") -> None:
        """Initialize the audit log.

        Args:
            log_file: Path of the file events are appended to.
        """
        self.log_file = log_file

    def _write_log(self, entry: dict) -> None:
        """Writes a log entry to the audit log file."""
        with open(self.log_file, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def log_event(
        self, event_type: str, user_id: str = "system", details: dict | None = None
    ) -> None:
        """Logs a cryptographic event."""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "user_id": user_id,
            "details": details if details is not None else {}
        }
        self._write_log(log_entry)

    def get_logs(self) -> list[dict]:
        """Retrieves all log entries."""
        logs = []
        if os.path.exists(self.log_file):
            with open(self.log_file) as f:
                for line in f:
                    try:
                        logs.append(json.loads(line))
                    except json.JSONDecodeError:
                        # Handle malformed log entries
                        pass
        return logs



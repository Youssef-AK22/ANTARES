"""
Path Manager — Central location for all paths in the project.
Works on Linux (Pi/VM) and Windows without hardcoding.
"""
import os
from pathlib import Path


class Paths:
    """Central path resolver for AINT-RS."""

    def __init__(self):
        # Root = project directory (where run.py lives)
        self.root = Path(__file__).resolve().parent.parent

    @property
    def data(self):
        """Data folder (database, state files)."""
        p = self.root / "data"
        p.mkdir(exist_ok=True)
        return p

    @property
    def models(self):
        """Trained AI models."""
        p = self.root / "models"
        p.mkdir(exist_ok=True)
        return p

    @property
    def logs(self):
        """Log files."""
        p = self.root / "logs"
        p.mkdir(exist_ok=True)
        return p

    @property
    def backups(self):
        """Backup archives."""
        p = self.root / "backups"
        p.mkdir(exist_ok=True)
        return p

    @property
    def web(self):
        """Web templates and static files."""
        return self.root / "web"

    @property
    def templates(self):
        return self.web / "templates"

    @property
    def static(self):
        return self.web / "static"

    @property
    def config(self):
        """Main config file."""
        return self.root / "config.yaml"

    @property
    def database(self):
        """SQLite database file."""
        return self.data / "antares.db"

    @property
    def blocked_ports_file(self):
        """Persistent state for blocked ports."""
        return self.data / "blocked_ports.json"

    @property
    def blocked_ips_file(self):
        """Persistent state for blocked IPs."""
        return self.data / "blocked_ips.json"


# Singleton instance
paths = Paths()


if __name__ == "__main__":
    """Print all paths for debugging."""
    p = Paths()
    print(f"Root:      {p.root}")
    print(f"Data:      {p.data}")
    print(f"Models:    {p.models}")
    print(f"Logs:      {p.logs}")
    print(f"Backups:   {p.backups}")
    print(f"Config:    {p.config}")
    print(f"Database:  {p.database}")

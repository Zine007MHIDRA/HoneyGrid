import os
import socket
import sys
import threading
import time
from typing import Callable, Dict, List, Optional
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent
from honeygrid.models import IncidentEvent, Token
from honeygrid.database import list_tokens, record_incident
from honeygrid.alerts.discord import send_discord_alert

DEBOUNCE_SECONDS = 3.0

def normalize_path(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))

def registered_honeyfiles() -> List[Token]:
    return [t for t in list_tokens(is_admin=True) if t.token_type == "honeyfile" and t.metadata.get("target_path")]

class HoneyfileMonitor(FileSystemEventHandler):
    """
    Trips when a registered file is opened (which includes copying it), changed, moved or deleted.
    Changes come from directory notifications. Opens come from inotify on Linux and from an oplock on
    Windows, where directory notifications never report reads.
    """
    def __init__(self, load_tokens: Callable[[], List[Token]] = registered_honeyfiles, refresh_seconds: float = 5.0):
        super().__init__()
        self.load_tokens = load_tokens
        self.refresh_seconds = refresh_seconds
        self.files: Dict[str, Token] = {}
        self.armed: Dict[str, threading.Event] = {}
        self.cooldowns: Dict[str, float] = {}
        self.watched_dirs = set()
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self.observer = Observer()

    def start(self):
        self.observer.start()
        self.refresh()
        threading.Thread(target=self._refresh_loop, daemon=True).start()

    def stop(self):
        self.stopping.set()
        self.observer.stop()
        self.observer.join()

    def _refresh_loop(self):
        while not self.stopping.wait(self.refresh_seconds):
            try:
                self.refresh()
            except Exception as e:
                print(f"[!] Could not refresh honeyfiles: {e}")

    def refresh(self):
        """Starts watching honeyfiles that were registered since the last look."""
        for token in self.load_tokens():
            path = normalize_path(token.metadata["target_path"])
            if path in self.files or not os.path.isfile(path):
                continue
            directory = os.path.dirname(path)
            if directory not in self.watched_dirs:
                self.observer.schedule(self, path=directory, recursive=False)
                self.watched_dirs.add(directory)
            self.files[path] = token
            self.armed[path] = threading.Event()
            if sys.platform == "win32":
                from honeygrid.watchers.win_oplock import watch_opens
                threading.Thread(
                    target=watch_opens, daemon=True,
                    args=(path, lambda p=path: self.trip(p, "OPENED/COPIED"), self.stopping, self.armed[path])
                ).start()
            print(f"[*] Watching honeyfile: {path}")

    def on_modified(self, event: FileSystemEvent):
        self.trip(event.src_path, "MODIFIED")

    def on_opened(self, event: FileSystemEvent):
        self.trip(event.src_path, "OPENED/COPIED")

    def on_deleted(self, event: FileSystemEvent):
        self.trip(event.src_path, "DELETED/MOVED")

    def on_moved(self, event: FileSystemEvent):
        self.trip(event.src_path, "MOVED")
        self.trip(event.dest_path, "REPLACED")

    def trip(self, file_path: str, action: str):
        path = normalize_path(file_path)
        token: Optional[Token] = self.files.get(path)
        if not token:
            return
        # One action raises several events; report it once
        with self.lock:
            now = time.monotonic()
            if now - self.cooldowns.get(path, float("-inf")) < DEBOUNCE_SECONDS:
                return
            self.cooldowns[path] = now

        name = os.path.basename(token.metadata["target_path"])
        incident = IncidentEvent(
            token_id=token.id,
            attacker_ip=f"LocalHost ({socket.gethostname()})",
            is_local_ip=True,
            client_tool="Filesystem Access (Local Process / User)",
            user_agent=f"File {action}: {name}",
            http_method="FS_TRIPWIRE",
            request_path=token.metadata["target_path"],
            geo_country="Local Machine",
            geo_city="Host Filesystem",
            geo_region="Local",
            geo_isp="Internal File IO",
            geo_asn="N/A",
            mitre_technique="T1083: File and Directory Discovery"
        )
        try:
            record_incident(incident)
            print(f"[!] HONEYFILE TRIPPED: {path} was {action}!")
            send_discord_alert(incident, token)
        except Exception as e:
            print(f"[!] Could not report honeyfile trip for {path}: {e}")

def start_honeyfile_monitor() -> HoneyfileMonitor:
    """Watches every registered honeyfile in background threads."""
    monitor = HoneyfileMonitor()
    monitor.start()
    return monitor

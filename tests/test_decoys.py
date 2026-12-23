"""Each decoy is triggered the way an intruder would, and must record an incident."""
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import uvicorn
from fastapi.testclient import TestClient

from honeygrid import database
from honeygrid.config import settings
from honeygrid.core.generator import (
    create_git_honeytoken, create_honeyfile_tripwire, create_keepass_honeytoken, create_web_canary_token,
    generate_token_download_payload,
)
from honeygrid.core.pdf_canary import generate_canary_pdf_bytes
from honeygrid.core.rate_limit import canary_limiter
from honeygrid.database import get_token, init_db
from honeygrid.server.listener import app
from honeygrid.watchers import file_watcher
from honeygrid.watchers.file_watcher import HoneyfileMonitor

CHROME_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8"


def wait_until(condition, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return bool(condition())


class DecoyTestCase(unittest.TestCase):
    def setUp(self):
        init_db()
        # Decoys store resolved paths; TEMP can be a Windows short name such as RUNNER~1
        self.dir = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        for limiter_key in ("127.0.0.1", "testclient"):
            canary_limiter.record_success(limiter_key)
        # Never call a real webhook from a test
        for target in ("honeygrid.server.listener.send_discord_alert", "honeygrid.watchers.file_watcher.send_discord_alert"):
            patcher = patch(target)
            patcher.start()
            self.addCleanup(patcher.stop)


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class TestGitDecoy(DecoyTestCase):
    def setUp(self):
        super().setUp()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        thread = threading.Thread(target=self.server.run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(setattr, self.server, "should_exit", True)
        self.assertTrue(wait_until(lambda: self.server.started))
        patcher = patch.object(settings, "HONEYGRID_BASE_URL", f"http://127.0.0.1:{port}")
        patcher.start()
        self.addCleanup(patcher.stop)

    def git(self, repo, *args):
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never",
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        return subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True, timeout=30)

    def assert_trips(self, repo, token):
        self.assertEqual(self.git(repo, "fsck", "--strict").returncode, 0)
        self.assertEqual(self.git(repo, "status", "--porcelain").stdout, "", "a real checkout would be clean")
        self.assertIn("Add deployment scripts", self.git(repo, "log", "--oneline").stdout)
        self.assertEqual(get_token(token.id).trigger_count, 0)
        fetch = self.git(repo, "fetch")
        self.assertTrue(wait_until(lambda: get_token(token.id).trigger_count > 0), f"git fetch must trip the decoy: {fetch.stderr}")

    def test_generated_repo_trips_on_fetch(self):
        token, _ = create_git_honeytoken(str(self.dir / "repo"))
        self.assert_trips(self.dir / "repo", token)

    def test_downloaded_repo_trips_on_fetch(self):
        token, _ = create_git_honeytoken(str(self.dir / "server-copy"))
        content, _, _ = generate_token_download_payload(token)
        zipfile.ZipFile(io.BytesIO(content)).extractall(self.dir / "planted")
        self.assert_trips(self.dir / "planted", token)


@unittest.skipUnless(sys.platform.startswith(("win32", "linux")), "opens are only detected on Windows and Linux")
class TestFileDecoys(DecoyTestCase):
    def setUp(self):
        super().setUp()
        self.path = self.dir / "vault.kdbx"
        self.token, _ = create_keepass_honeytoken(str(self.path))
        self.tokens = [self.token]
        self.actions = []
        patcher = patch.object(file_watcher, "record_incident", lambda i: self.actions.append((i.token_id, i.user_agent)))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.monitor = HoneyfileMonitor(load_tokens=lambda: self.tokens, refresh_seconds=0.2)
        self.monitor.start()
        self.addCleanup(self.monitor.stop)
        self.wait_armed(self.path)

    def wait_armed(self, path):
        key = file_watcher.normalize_path(str(path))
        self.assertTrue(wait_until(lambda: key in self.monitor.files))
        if sys.platform == "win32":
            self.assertTrue(self.monitor.armed[key].wait(8))

    def assert_trips_once(self, act):
        time.sleep(0.5)
        self.assertEqual(self.actions, [], "an untouched decoy must stay quiet")
        act()
        self.assertTrue(wait_until(lambda: self.actions), "the decoy did not trip")
        time.sleep(0.5)
        self.assertEqual(len(self.actions), 1, self.actions)

    def test_reading_trips(self):
        self.assert_trips_once(self.path.read_bytes)

    def test_copying_trips(self):
        self.assert_trips_once(lambda: shutil.copy(self.path, self.dir / "stolen.kdbx"))

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_powershell_copy_trips(self):
        """Uses the same system copy as Explorer, which leaves the last-access time alone."""
        self.assert_trips_once(lambda: subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"Copy-Item '{self.path}' '{self.dir / 'stolen.kdbx'}'"], check=True))

    def test_changing_trips(self):
        def change():
            with open(self.path, "ab") as f:
                f.write(b"x")
        self.assert_trips_once(change)

    def test_moving_trips(self):
        self.assert_trips_once(lambda: self.path.rename(self.dir / "moved.kdbx"))

    def test_deleting_trips(self):
        self.assert_trips_once(self.path.unlink)

    def test_other_files_and_listing_stay_quiet(self):
        (self.dir / "notes.txt").write_text("x")
        (self.dir / "notes.txt").read_text()
        os.listdir(self.dir)
        self.path.stat()
        time.sleep(1)
        self.assertEqual(self.actions, [])

    def test_trips_again_after_the_debounce(self):
        with patch.object(file_watcher, "DEBOUNCE_SECONDS", 1.0):
            self.path.read_bytes()
            self.assertTrue(wait_until(lambda: len(self.actions) == 1))
            time.sleep(1.5)
            self.path.read_bytes()
            self.assertTrue(wait_until(lambda: len(self.actions) == 2))

    def test_decoy_registered_while_running_is_watched(self):
        late = self.dir / "secrets.txt"
        late.write_text("hunter2")
        token = create_honeyfile_tripwire(str(late), "Late")
        self.tokens = [self.token, token]
        self.wait_armed(late)
        late.read_text()
        self.assertTrue(wait_until(lambda: self.actions))
        self.assertEqual(self.actions[0][0], token.id)


class TestLinkDecoys(DecoyTestCase):
    def test_pdf_calls_the_canary_on_open_and_on_click(self):
        pdf = generate_canary_pdf_bytes("pdf_abc123", "Payroll trap")
        self.assertIn(b"/OpenAction", pdf)
        self.assertEqual(pdf.count(b"/t/pdf_abc123?source=pdf"), 2)

    def test_web_link_does_not_announce_itself(self):
        token, url = create_web_canary_token("Wiki")
        self.assertNotIn("canary", url)
        TestClient(app).get(f"/t/{token.id}", headers={"accept": "*/*"})
        self.assertEqual(get_token(token.id).trigger_count, 1)

    def test_browsers_get_the_fingerprinting_page(self):
        token, _ = create_web_canary_token("Wiki")
        for query in ("", "?source=pdf"):
            res = TestClient(app).get(f"/t/{token.id}{query}", headers={"accept": CHROME_ACCEPT})
            self.assertEqual(res.status_code, 401)
            self.assertIn("/telemetry", res.text)

    def test_embedded_image_still_gets_a_pixel(self):
        token, _ = create_web_canary_token("Wiki")
        res = TestClient(app).get(f"/t/{token.id}", headers={"accept": "image/avif,image/webp,*/*;q=0.8"})
        self.assertEqual(res.headers["content-type"], "image/gif")

    def test_decoys_can_be_created_on_a_read_only_host(self):
        with patch.object(Path, "write_bytes", side_effect=OSError("read-only")):
            git, _ = create_git_honeytoken(str(self.dir / "x" / "repo"))
            vault, _ = create_keepass_honeytoken(str(self.dir / "x" / "v.kdbx"))
        self.assertIsNotNone(get_token(git.id))
        self.assertIsNotNone(get_token(vault.id))
        self.assertTrue(generate_token_download_payload(git)[0])

    def test_simultaneous_queries_all_use_the_configured_database(self):
        database._writable_db_path.cache_clear()
        expected = database.get_db_path()
        with ThreadPoolExecutor(8) as pool:
            paths = set(pool.map(lambda _: database.get_db_path(), range(400)))
        self.assertEqual(paths, {expected})


if __name__ == "__main__":
    unittest.main()

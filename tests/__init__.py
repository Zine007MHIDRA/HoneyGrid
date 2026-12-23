import atexit
import os
import shutil
import tempfile

# The test suite always runs on its own temporary SQLite file and without webhooks, whatever .env says,
# so tests can never write fixtures into a real database or post fake alerts to a real channel.
_dir = tempfile.mkdtemp(prefix="honeygrid-tests-")
atexit.register(shutil.rmtree, _dir, ignore_errors=True)
os.environ["HONEYGRID_FORCE_SQLITE"] = "1"
os.environ["HONEYGRID_DB_PATH"] = os.path.join(_dir, "test.db")
os.environ["DISCORD_WEBHOOK_URL"] = ""
os.environ["DISCORD_SIGNUP_WEBHOOK_URL"] = ""

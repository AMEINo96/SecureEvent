import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()
SECURE_MODE = os.getenv("SECURE_MODE", "true").lower() == "true"
FLIGHT_API_ENABLED = os.getenv("FLIGHT_API_ENABLED", "false").lower() == "true"
FLIGHT_API_PROVIDER = os.getenv("FLIGHT_API_PROVIDER", "opensky").strip().lower()
FR24_API_TOKEN = os.getenv("FR24_API_TOKEN", "").strip()
SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
SESSION_LIFETIME = timedelta(minutes=30)

# Refuse predictable default signing keys in either mode.
SECRET_KEY = os.environ["SECRET_KEY"]
TICKET_KEY = os.environ["TICKET_KEY"].encode()
if len(SECRET_KEY) < 32 or len(TICKET_KEY) < 32:
    raise ValueError("Set SECRET_KEY and TICKET_KEY to independent random keys (32+ characters).")

OPENSKY_ACCESS_TOKEN = os.getenv("OPENSKY_ACCESS_TOKEN", "")
OPENSKY_CLIENT_ID = os.getenv("OPENSKY_CLIENT_ID", "")
OPENSKY_CLIENT_SECRET = os.getenv("OPENSKY_CLIENT_SECRET", "")

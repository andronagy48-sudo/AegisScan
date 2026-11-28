# ruff: noqa
# EXPECT: NONE
import os

API_KEY = os.environ.get("API_KEY", "")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")

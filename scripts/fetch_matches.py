"""Optional automated fetcher for data/auto_matches.json.

Never reads or modifies data/specials.json, user accounts, or predictions.
If FOOTBALL_API_KEY is not configured, exits cleanly with status 0 (manual mode).
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_FILE = ROOT / "data" / "auto_matches.json"

ALLOWED_LEAGUES = {"PD", "PL", "IL"}
ALLOWED_STATUSES = {"SCHEDULED", "LOCKED", "FINISHED"}
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

DEFAULT_BASE_URL = "https://api.football-data.org/v4"
STATUS_MAP = {
    "SCHEDULED": "SCHEDULED",
    "TIMED": "SCHEDULED",
    "IN_PLAY": "LOCKED",
    "PAUSED": "LOCKED",
    "POSTPONED": "LOCKED",
    "SUSPENDED": "LOCKED",
    "CANCELLED": "LOCKED",
    "FINISHED": "FINISHED",
}


def clean_text(value: object, max_len: int = 40) -> str:
    text = str(value or "")
    cleaned = "".join(ch for ch in text if ord(ch) >= 32 and ord(ch) != 127)
    return cleaned.strip()[:max_len]


def normalize_score(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int) and 0 <= value <= 99:
        return value
    return None


def normalize_iso(value: object) -> str | None:
    raw = clean_text(value, 40)
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_base_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url.rstrip("/"))
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("FOOTBALL_API_BASE_URL must use https://")
    return url.rstrip("/")


def load_existing() -> dict[str, dict]:
    if not OUT_FILE.exists():
        return {}
    try:
        payload = json.loads(OUT_FILE.read_text(encoding="utf-8"))
        items = payload.get("matches", [])
        if not isinstance(items, list):
            return {}
        out: dict[str, dict] = {}
        for item in items:
            if isinstance(item, dict) and ID_RE.match(str(item.get("id", ""))):
                out[str(item["id"])] = item
        return out
    except (OSError, json.JSONDecodeError):
        return {}


def fetch_competition(base_url: str, api_key: str, code: str) -> list[dict]:
    url = f"{base_url}/competitions/{urllib.parse.quote(code)}/matches"
    req = urllib.request.Request(
        url,
        headers={
            "X-Auth-Token": api_key,
            "Accept": "application/json",
            "User-Agent": "GuessingLeagueBot/3.0",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        if resp.status != 200:
            raise RuntimeError(f"Unexpected HTTP status {resp.status} for {code}")
        raw = json.loads(resp.read().decode("utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("matches"), list):
        raise ValueError(f"Invalid API payload structure for {code}")
    return raw["matches"]


def sanitize_api_match(raw: dict, league_code: str) -> dict | None:
    if league_code not in ALLOWED_LEAGUES or not isinstance(raw, dict):
        return None
    raw_id = raw.get("id")
    match_id = f"{league_code.lower()}_{raw_id}"
    if not ID_RE.match(match_id):
        return None

    home_obj = raw.get("homeTeam") if isinstance(raw.get("homeTeam"), dict) else {}
    away_obj = raw.get("awayTeam") if isinstance(raw.get("awayTeam"), dict) else {}
    home_team = clean_text(home_obj.get("shortName") or home_obj.get("name"))
    away_team = clean_text(away_obj.get("shortName") or away_obj.get("name"))
    if not home_team or not away_team:
        return None

    matchday = raw.get("matchday")
    if not isinstance(matchday, int) or not (1 <= matchday <= 99):
        return None

    kickoff = normalize_iso(raw.get("utcDate"))
    if not kickoff:
        return None

    status = STATUS_MAP.get(str(raw.get("status", "")).upper(), "SCHEDULED")
    if status not in ALLOWED_STATUSES:
        status = "SCHEDULED"

    score_obj = raw.get("score") if isinstance(raw.get("score"), dict) else {}
    ft_obj = score_obj.get("fullTime") if isinstance(score_obj.get("fullTime"), dict) else {}
    score_home = normalize_score(ft_obj.get("home"))
    score_away = normalize_score(ft_obj.get("away"))

    return {
        "id": match_id,
        "league": league_code,
        "round": matchday,
        "homeTeam": home_team,
        "awayTeam": away_team,
        "kickoff": kickoff,
        "status": status,
        "scoreHome": score_home,
        "scoreAway": score_away,
        "manualLock": False,
    }


def write_atomic(payload: dict) -> None:
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp_file = OUT_FILE.with_suffix(".json.tmp")
    tmp_file.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_file, OUT_FILE)


def main() -> int:
    api_key = os.environ.get("FOOTBALL_API_KEY", "").strip()
    if not api_key:
        print("FOOTBALL_API_KEY is not set; staying in manual mode without modifying data/auto_matches.json.")
        return 0

    try:
        raw_base_url = os.environ.get("FOOTBALL_API_BASE_URL", "").strip() or DEFAULT_BASE_URL
        base_url = validate_base_url(raw_base_url)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    raw_codes = os.environ.get("COMPETITION_CODES", "").strip() or "PD,PL"
    codes = [c.strip().upper() for c in raw_codes.split(",") if c.strip().upper() in ALLOWED_LEAGUES]
    if not codes:
        print("No valid competition codes configured.", file=sys.stderr)
        return 1

    merged = load_existing()
    updated_count = 0
    for code in codes:
        try:
            api_matches = fetch_competition(base_url, api_key, code)
        except (urllib.error.URLError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
            print(f"Skipping {code}: {exc}", file=sys.stderr)
            continue

        for raw_match in api_matches:
            sanitized = sanitize_api_match(raw_match, code)
            if not sanitized:
                continue
            existing = merged.get(sanitized["id"])
            if existing and existing.get("manualLock"):
                continue
            merged[sanitized["id"]] = sanitized
            updated_count += 1

    if updated_count == 0:
        print("No matches fetched/updated; keeping existing file intact.")
        return 0

    sorted_matches = sorted(merged.values(), key=lambda m: str(m.get("kickoff", "")))
    payload = {
        "schemaVersion": 1,
        "updatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "github-actions",
        "matches": sorted_matches,
    }
    write_atomic(payload)
    print(f"Updated {OUT_FILE} with {updated_count} sanitized records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

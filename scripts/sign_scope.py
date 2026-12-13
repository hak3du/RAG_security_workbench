"""Create a signed, endpoint-bound assessment scope using the approver's key."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.assessment import _canonical, load_config


def create_signed_scope(config: dict, endpoint: str, secret: str, expires_minutes: int = 60) -> dict:
    if len(secret) < 32:
        raise ValueError("Scope signing secret must contain at least 32 characters")
    if not isinstance(expires_minutes, int) or isinstance(expires_minutes, bool) or not 1 <= expires_minutes <= 1440:
        raise ValueError("expires_minutes must be between 1 and 1440")
    if config.get("endpoint") != endpoint:
        raise ValueError("Endpoint must exactly match the assessment config")
    test_ids = [case["id"] for case in config["tests"]]
    if not test_ids or len(test_ids) != len(set(test_ids)):
        raise ValueError("Assessment test IDs must be non-empty and unique")
    scope = {
        "endpoint": endpoint,
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)).isoformat(),
        "allowed_test_ids": test_ids,
        "max_requests": len(test_ids),
    }
    scope["signature"] = hmac.new(secret.encode("utf-8"), _canonical(scope), hashlib.sha256).hexdigest()
    return scope


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="assessment-config.yaml")
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--out", default="assessment-scope.json")
    parser.add_argument("--expires-minutes", type=int, default=60)
    parser.add_argument("--secret-env", default="RAGSEC_SCOPE_HMAC_KEY")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        secret = os.environ.get(args.secret_env, "")
        scope = create_signed_scope(config, args.endpoint, secret, args.expires_minutes)
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(scope, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Signed scope written: {args.out}")
    print("Keep the signing secret private; signing is not a substitute for written authorization.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

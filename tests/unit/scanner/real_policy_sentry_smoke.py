"""Exercise the actual patched Policy Sentry environment without cloud access.

Run with the Python interpreter containing the rebuilt Checkov dependencies.
This opt-in probe is not collected by the ordinary unit suite.
"""

from __future__ import annotations

import importlib.metadata
import json
import tempfile
from pathlib import Path


def main() -> None:
    from policy_sentry.shared.iam_data import get_service_prefix_data, load_iam_definition
    from policy_sentry.util.policy_files import get_actions_from_json_policy_file

    assert importlib.metadata.version("policy-sentry") == "0.13.2+secragraph.1"
    try:
        importlib.metadata.distribution("orjson")
    except importlib.metadata.PackageNotFoundError:
        pass
    else:
        raise AssertionError("the vulnerable orjson distribution must not be installed")

    definition = load_iam_definition()
    assert isinstance(definition, dict) and "s3" in definition
    assert get_service_prefix_data("s3") == definition["s3"]
    with tempfile.TemporaryDirectory(prefix="secragraph-policy-json-") as temporary:
        path = Path(temporary) / "policy.json"
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "Unicode_정상_정책",
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": "*",
                },
                {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"},
            ],
        }
        path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        assert set(get_actions_from_json_policy_file(path)) == {"s3:GetObject", "s3:ListBucket"}
        path.write_text("{", encoding="utf-8")
        assert get_actions_from_json_policy_file(path) == []
    print("policy_sentry_backport_smoke_passed")


if __name__ == "__main__":
    main()

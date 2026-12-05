"""
Simple Sentinel v2 Python SDK sample.

Run:
  export SENTINEL_ENDPOINT=http://localhost:8080
  export SENTINEL_APP_ID=app_global_corp_hierarchy
  export SENTINEL_API_KEY=snt_live_...
  export SENTINEL_TRANSPORT=http   # or grpc
  PYTHONPATH=sdks/python python3 sdks/python/sample/main.py
"""

import os
import sys

from sentinel_authz import (
    CanRequest,
    PrincipalInput,
    ResourceInput,
    SentinelClient,
    SentinelClientOptions,
    SentinelForbiddenError,
    SentinelUnauthorizedError,
    Transport,
)


def main() -> None:
    api_key = os.environ.get("SENTINEL_API_KEY")
    if not api_key:
        raise RuntimeError("Set SENTINEL_API_KEY to a scoped App API Key (snt_live_...).")

    transport = Transport.GRPC if os.environ.get("SENTINEL_TRANSPORT", "").lower() == "grpc" else Transport.HTTP

    with SentinelClient(
        SentinelClientOptions(
            endpoint=os.environ.get("SENTINEL_ENDPOINT", "http://localhost:8080"),
            grpc_endpoint=os.environ.get("SENTINEL_GRPC_ENDPOINT"),
            transport=transport,
            default_app_id=os.environ.get("SENTINEL_APP_ID", "app_global_corp_hierarchy"),
            api_key=api_key,
        )
    ) as sentinel:
        try:
            decision = sentinel.authz.can(
                CanRequest(
                    principal=PrincipalInput("User", "vp_marcus"),
                    action="View",
                    resource=ResourceInput("Document", "doc_emea_q4_plan"),
                )
            )
            print(f"[Can] allowed={decision['allowed']} decision={decision['decision']} v{decision['policyVersion']}")

            perms = sentinel.authz.permissions(
                {
                    "principal": {"type": "User", "id": "dir_priya"},
                    "resource": {"type": "Document", "id": "doc_emea_eng_arch"},
                }
            )
            print(f"[Permissions] allowed actions: {perms['permissions']}")
        except SentinelForbiddenError as err:
            print(f"Denied by App API Key policy: {err}", file=sys.stderr)
        except SentinelUnauthorizedError as err:
            print(f"Invalid, expired, or revoked API key: {err}", file=sys.stderr)


if __name__ == "__main__":
    main()

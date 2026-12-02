"""Explicit env-driven / CLI bootstrap for initial organization and admin user (no hardcoded credentials)."""
from __future__ import annotations

import argparse
import os

from app import db
from app.auth import security


def bootstrap_org_admin(
    org_name: str,
    org_slug: str,
    email: str,
    password: str,
    full_name: str = "Initial Admin",
) -> dict:
    org = db.get_organization_by_slug(org_slug)
    if org is None:
        org = db.create_organization(org_name, org_slug)
    existing = db.find_users_by_email(email, org["slug"])
    if existing:
        return {"organization": org, "user": {k: v for k, v in existing[0].items() if k != "password_hash"}, "created": False}
    pw_hash = security.hash_password(password)
    user = db.create_user(org["id"], email, pw_hash, role="ADMIN", full_name=full_name)
    db.audit(
        "bootstrap",
        "user_created",
        "user",
        user["id"],
        {"email": user["email"], "role": "ADMIN"},
        org_id=org["id"],
        actor_type="system",
    )
    return {"organization": org, "user": user, "created": True}


def bootstrap_from_env() -> dict | None:
    email = os.getenv("AEGIS_BOOTSTRAP_ADMIN_EMAIL", "").strip()
    password = os.getenv("AEGIS_BOOTSTRAP_ADMIN_PASSWORD", "")
    if not email or not password:
        return None
    org_name = os.getenv("AEGIS_BOOTSTRAP_ORG_NAME", db.DEFAULT_ORG_NAME).strip()
    org_slug = os.getenv("AEGIS_BOOTSTRAP_ORG_SLUG", db.DEFAULT_ORG_SLUG).strip()
    return bootstrap_org_admin(org_name, org_slug, email, password)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Create an AegisAI organization and initial ADMIN user.")
    ap.add_argument("--org-name", default=db.DEFAULT_ORG_NAME)
    ap.add_argument("--org-slug", default=db.DEFAULT_ORG_SLUG)
    ap.add_argument("--email", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--full-name", default="Platform Admin")
    args = ap.parse_args()
    db.init_db()
    res = bootstrap_org_admin(args.org_name, args.org_slug, args.email, args.password, args.full_name)
    print(f"org={res['organization']['slug']} user={res['user']['email']} created={res['created']}")

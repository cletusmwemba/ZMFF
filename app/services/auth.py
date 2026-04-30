from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import bcrypt

from app.services.db import JsonDB


DEFAULT_ADMIN_PASSWORD = "admin123"


class AuthService:
    def __init__(self, db: JsonDB):
        self.db = db
        # Make sure a usable admin account always exists in the local JSON database.
        self._ensure_default_admin()

    def _ensure_default_admin(self) -> None:
        data = self.db.read("users.json")
        users = data.get("users", [])
        changed = False
        # Allow the initial admin password to be overridden from the environment on first setup.
        admin_password = os.environ.get("ZMFF_INITIAL_ADMIN_PASSWORD", DEFAULT_ADMIN_PASSWORD)

        for user in users:
            if user.get("username") != "admin":
                continue
            if "password_reset_required" not in user:
                user["password_reset_required"] = True
                changed = True
            if "password_changed_at" not in user:
                user["password_changed_at"] = None
                changed = True
            if "is_active" not in user:
                user["is_active"] = True
                changed = True
            break
        else:
            users.append(
                {
                    "username": "admin",
                    "password_hash": self.hash_password(admin_password),
                    "role": "administrator",
                    "is_active": True,
                    "password_reset_required": True,
                    "password_changed_at": None,
                }
            )
            changed = True

        if changed:
            data["users"] = users
            self.db.write("users.json", data)

    @staticmethod
    def hash_password(password: str) -> str:
        # Passwords are never stored in plain text.
        return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    @staticmethod
    def verify_password(password: str, password_hash: str) -> bool:
        try:
            return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
        except Exception:
            return False

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        for user in self.db.read("users.json").get("users", []):
            if user.get("username") == username:
                return user
        return None

    def login(self, username: str, password: str) -> Dict[str, Any]:
        # Login only succeeds for active users with a valid bcrypt password match.
        user = self.get_user(username)
        if not user or not user.get("is_active", True):
            return {"ok": False, "message": "User not found or inactive"}
        if not self.verify_password(password, user.get("password_hash", "")):
            return {"ok": False, "message": "Invalid password"}
        return {
            "ok": True,
            "username": user.get("username", username),
            "role": user.get("role", "user"),
            "password_reset_required": bool(user.get("password_reset_required", False)),
        }

    def reset_password(self, username: str, new_password: str) -> Dict[str, Any]:
        # Reset clears the forced-reset flag and records when the password changed.
        new_password = str(new_password or "")
        if len(new_password) < 12:
            return {"ok": False, "message": "New password must be at least 12 characters long"}

        data = self.db.read("users.json")
        users = data.get("users", [])
        for user in users:
            if user.get("username") != username:
                continue
            user["password_hash"] = self.hash_password(new_password)
            user["password_reset_required"] = False
            user["password_changed_at"] = datetime.now(timezone.utc).isoformat()
            data["users"] = users
            self.db.write("users.json", data)
            return {"ok": True, "role": user.get("role", "user")}
        return {"ok": False, "message": "User not found"}

    def set_temporary_password(self, username: str, temporary_password: str) -> Dict[str, Any]:
        temporary_password = str(temporary_password or "")
        if len(temporary_password) < 12:
            return {"ok": False, "message": "Temporary password must be at least 12 characters long"}

        data = self.db.read("users.json")
        users = data.get("users", [])
        for user in users:
            if user.get("username") != username:
                continue
            user["password_hash"] = self.hash_password(temporary_password)
            user["password_reset_required"] = True
            user["password_changed_at"] = datetime.now(timezone.utc).isoformat()
            data["users"] = users
            self.db.write("users.json", data)
            return {"ok": True, "role": user.get("role", "user")}
        return {"ok": False, "message": "User not found"}

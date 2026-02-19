from __future__ import annotations
import bcrypt
from app.services.db import JsonDB

class AuthService:
    def __init__(self, db: JsonDB):
        self.db = db
        self._ensure_default_admin()

    def _ensure_default_admin(self) -> None:
        data = self.db.read("users.json")
        users = data.get("users", [])
        if any(u.get("username") == "admin" for u in users):
            return
        users.append({
            "username": "admin",
            "password_hash": self.hash_password("admin123"),
            "role": "administrator",
            "is_active": True
        })
        data["users"] = users
        self.db.write("users.json", data)

    @staticmethod
    def hash_password(password: str) -> str:
        return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

    @staticmethod
    def verify_password(password: str, password_hash: str) -> bool:
        try:
            return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
        except Exception:
            return False

    def login(self, username: str, password: str):
        for u in self.db.read("users.json").get("users", []):
            if u.get("username") == username and u.get("is_active", True):
                if self.verify_password(password, u.get("password_hash", "")):
                    return {"ok": True, "role": u.get("role", "user")}
                return {"ok": False, "message": "Invalid password"}
        return {"ok": False, "message": "User not found or inactive"}

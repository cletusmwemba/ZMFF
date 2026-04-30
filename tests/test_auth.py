import shutil
import uuid
from pathlib import Path

from app.services.auth import AuthService
from app.services.db import JsonDB


def _workspace_tmp(name: str) -> Path:
    path = Path("C:/Projects/ZMFF/.tmp/tests") / f"{name}_{uuid.uuid4().hex}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_default_admin_requires_password_reset():
    db = JsonDB(_workspace_tmp("auth_default"))
    db.ensure_initialized()

    auth = AuthService(db)
    result = auth.login("admin", "admin123")

    assert result["ok"] is True
    assert result["password_reset_required"] is True


def test_reset_password_clears_first_login_flag():
    db = JsonDB(_workspace_tmp("auth_reset"))
    db.ensure_initialized()
    auth = AuthService(db)

    reset = auth.reset_password("admin", "NewAdminPass123")
    assert reset["ok"] is True

    result = auth.login("admin", "NewAdminPass123")
    assert result["ok"] is True
    assert result["password_reset_required"] is False


def test_reset_password_rejects_short_values():
    db = JsonDB(_workspace_tmp("auth_short"))
    db.ensure_initialized()
    auth = AuthService(db)

    reset = auth.reset_password("admin", "short")

    assert reset["ok"] is False
    assert "at least 12 characters" in reset["message"]


def test_temporary_password_forces_next_login_reset():
    db = JsonDB(_workspace_tmp("auth_temporary"))
    db.ensure_initialized()
    auth = AuthService(db)

    changed = auth.set_temporary_password("admin", "Temporary1234")
    assert changed["ok"] is True

    result = auth.login("admin", "Temporary1234")
    assert result["ok"] is True
    assert result["password_reset_required"] is True

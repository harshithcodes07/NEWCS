import re
import time

import pytest

from cybershield import create_app, db, totp

PASSWORD = "StrongPass123"
ADMIN_PASSWORD = "AdminPass12345"


@pytest.fixture
def app(tmp_path):
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "test",
            "DATABASE_URL": "",
            "SQLITE_PATH": str(tmp_path / "test.db"),
            "ADMIN_USERNAME": "admin",
            "ADMIN_PASSWORD": ADMIN_PASSWORD,
        }
    )


def post(client, url, data=None, page="/login"):
    client.get(page)
    with client.session_transaction() as s:
        token = s.get("csrf", "")
    return client.post(url, data={**(data or {}), "csrf_token": token})


def register(client, name="alice"):
    return post(client, "/register", {"username": name, "password": PASSWORD}, "/register")


def login(client, name="alice", password=PASSWORD):
    return post(client, "/login", {"username": name, "password": password})


def test_register_login_dashboard_logout(app):
    c = app.test_client()
    assert register(c).status_code == 302
    assert login(c).headers["Location"] == "/dashboard"
    assert b"Welcome, alice" in c.get("/dashboard").data
    post(c, "/logout", page="/dashboard")
    assert c.get("/dashboard").status_code == 302


def test_csrf_required(app):
    assert app.test_client().post("/login", data={"username": "a"}).status_code == 400


def test_weak_password_rejected(app):
    c = app.test_client()
    post(c, "/register", {"username": "bob", "password": "weak"}, "/register")
    assert login(c, "bob", "weak").status_code == 401


def test_account_lockout_and_admin_unlock(app):
    c = app.test_client()
    register(c)
    for _ in range(5):
        assert login(c, password="wrong").status_code == 401
    assert login(c).status_code == 401  # correct password, but locked
    admin = app.test_client()
    login(admin, "admin", ADMIN_PASSWORD)
    assert b"Unlock" in admin.get("/admin").data
    post(admin, "/admin/unlock", {"username": "alice"}, "/admin")
    assert login(c).status_code == 302


def test_ip_block(app):
    c = app.test_client()
    for i in range(15):
        login(c, f"ghost{i}", "wrong")
    assert login(c, "admin", ADMIN_PASSWORD).status_code == 429


def test_normal_user_cannot_open_admin(app):
    c = app.test_client()
    register(c)
    login(c)
    assert c.get("/admin").status_code == 403


def test_detector_scores_attack_higher(app):
    detector = app.extensions["detector"]
    normal = dict(hour=14, user_failures=0, ip_failures=0, usernames_from_ip=1, new_ip=0, new_device=0)
    attack = dict(hour=3, user_failures=8, ip_failures=20, usernames_from_ip=9, new_ip=1, new_device=1)
    assert detector.score(normal)[0] < 60 <= detector.score(attack)[0]


def test_totp_rfc_vector_and_replay():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # RFC 6238 test secret
    assert totp.verify(secret, "287082", now=59) == 1
    assert totp.verify(secret, "287082", last_step=1, now=59) is None


def test_two_factor_login(app):
    c = app.test_client()
    register(c)
    login(c)
    page = c.get("/2fa").get_data(as_text=True)
    secret = re.search(r"<code>([A-Z2-7]+)</code>", page).group(1)
    step = int(time.time() // 30)
    post(c, "/2fa", {"code": totp.code_at(secret, step)}, "/2fa")
    post(c, "/logout", page="/dashboard")
    assert login(c).headers["Location"] == "/verify"
    assert c.get("/dashboard").status_code == 302  # password alone is not enough
    done = post(c, "/verify", {"code": totp.code_at(secret, step + 1)}, "/verify")
    assert done.headers["Location"] == "/dashboard"


def test_health_and_headers(app):
    r = app.test_client().get("/health")
    assert r.json == {"status": "ok"}
    assert r.headers["X-Frame-Options"] == "DENY"

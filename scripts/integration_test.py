"""Run the adapter's services with Docker the way OpsTend runs them, and try every action
of the glue against the real authentik.

    python scripts/integration_test.py GLUE_IMAGE

Used by CI (job "authentik"): it needs Docker and the glue image built as GLUE_IMAGE.
Each service of integration/opstend/adapter.yaml runs in its own container on one
network, by its service name, with the adapter's image, command, variables, volumes,
user and limits, the settings' variables (secrets made up as OpsTend makes them) and
OpsTend's hardening (all capabilities dropped but five, no new privileges, a read-only
root where the adapter says so). The glue is given a Directory that cannot be reached
(192.0.2.10, TEST-NET-1) with an authority, as OpsTend gives it.

The actions then run in one-off containers of the glue image, as OpsTend runs them.
Nothing here reaches the internet but the image downloads.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
ADAPTER = yaml.safe_load((ROOT / "integration/opstend/adapter.yaml").read_text(encoding="utf-8"))
NET = "identity-it"
PREFIX = "identity-it-"
CA = ROOT / "tests/data/ca1.pem"
CA_IN_CONTAINER = "/run/secrets/opstend-directory-ca.pem"
BASE = "dc=ipa,dc=example,dc=org"
DIRECTORY = {
    "OPSTEND_DIRECTORY_URL": "ldaps://192.0.2.10:636",
    "OPSTEND_DIRECTORY_CA_FILE": CA_IN_CONTAINER,
    "OPSTEND_DIRECTORY_TOKEN": secrets.token_hex(24),
    "OPSTEND_DIRECTORY_BIND_DN": f"uid=opstend-identity,cn=sysaccounts,cn=etc,{BASE}",
    "OPSTEND_DIRECTORY_BASE_DN": BASE,
}
BASE_URL = "https://auth.example.org"
API = "http://127.0.0.1:9000"
CAPABILITIES = ("CHOWN", "SETUID", "SETGID", "FOWNER", "DAC_OVERRIDE")


def sh(
    *args: str,
    check: bool = True,
    stdin: str | None = None,
    secret_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command. Secret values go in the environment of docker (named by --env NAME),
    never in its arguments, so a failure prints no secret."""
    env = {**os.environ, **(secret_env or {})}
    done = subprocess.run(args, check=False, capture_output=True, text=True, input=stdin, env=env)
    if check and done.returncode != 0:
        what = " ".join(a for a in args[:2])
        raise RuntimeError(f"{what} failed with {done.returncode}: {done.stderr.strip()}")
    return done


def env_args(values: dict[str, str]) -> list[str]:
    """--env NAME for each variable: docker takes the value from its own environment."""
    return [arg for name in values for arg in ("--env", name)]


def settings_env(values: dict[str, str]) -> dict[str, dict[str, str]]:
    """The variables each service gets from the settings, as OpsTend gives them."""
    out: dict[str, dict[str, str]] = {s["name"]: {} for s in ADAPTER["services"]}
    for setting in ADAPTER["settings"]:
        value = values.get(setting["name"])
        if value is None:
            continue
        targets = [{"env": setting["env"], "service": setting["service"]}, *setting.get("also", [])]
        for target in targets:
            out[target["service"]][target["env"]] = value
    return out


def values() -> dict[str, str]:
    out = {"base_url": BASE_URL, "email": "admin@example.org"}
    for setting in ADAPTER["settings"]:
        if setting["type"] == "secret" and setting.get("generate"):
            out[setting["name"]] = secrets.token_hex(24)  # as OpsTend makes them
    return out


def run_args(service: dict[str, Any], image: str, env: dict[str, str]) -> list[str]:
    args = [
        "docker",
        "run",
        "--detach",
        "--name",
        PREFIX + service["name"],
        "--network",
        NET,
        "--network-alias",
        service["name"],
        "--cap-drop=ALL",
        *(f"--cap-add={cap}" for cap in CAPABILITIES),
        "--security-opt=no-new-privileges",
        f"--cpus={service.get('cpus', 1)}",
        f"--memory={service.get('memory_mb', 512)}m",
        "--pids-limit=1024",
    ]
    if service.get("read_only", True):
        args += ["--read-only", "--tmpfs=/tmp:rw,size=64m"]
    if service.get("user"):
        args += ["--user", service["user"]]
    for volume in service.get("volumes", []):
        args += ["--volume", f"{PREFIX}{volume['name']}:{volume['path']}"]
    for port in service.get("ports", []):
        if port.get("exposure", "internal") != "internal":
            args += ["--publish", f"127.0.0.1:{port['container']}:{port['container']}"]
    for item in service.get("env", []):
        args += ["--env", f"{item['name']}={item['value']}"]
    args += env_args(env)
    if service["name"] == "glue":
        args += ["--volume", f"{CA}:{CA_IN_CONTAINER}:ro"]
    return [*args, image, *service.get("command", [])]


def glue_env(given: dict[str, dict[str, str]]) -> dict[str, str]:
    glue = next(s for s in ADAPTER["services"] if s["name"] == "glue")
    return {**{e["name"]: e["value"] for e in glue.get("env", [])}, **given["glue"], **DIRECTORY}


SECRET_KEYS = ("password", "client_secret")


def redacted(value: Any) -> Any:
    """The envelope with the values of secret fields hidden, for the log."""
    if isinstance(value, dict):
        return {k: "***" if k in SECRET_KEYS else redacted(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redacted(v) for v in value]
    return value


class Glue:
    """Runs an action in a one-off container of the glue, as OpsTend does."""

    def __init__(self, image: str, env: dict[str, str]) -> None:
        self.image = image
        self.env = env

    def __call__(
        self, action: str, *args: str, given: dict[str, Any] | None = None, preview: bool = False
    ) -> tuple[dict[str, Any], int]:
        cmd = ["docker", "run", "--rm", "-i", "--network", NET, "--read-only", "--cap-drop=ALL"]
        env = {**self.env, **({"OPSTEND_PREVIEW": "1"} if preview else {})}
        cmd += env_args(env)
        cmd += ["--volume", f"{CA}:{CA_IN_CONTAINER}:ro", "--user", "65532"]
        cmd += [self.image, action, "--", *args]
        stdin = json.dumps(given) if given is not None else ""
        done = sh(*cmd, check=False, stdin=stdin, secret_env=env)
        try:
            out = json.loads(done.stdout)
        except ValueError:
            raise AssertionError(f"{action}: not JSON: {done.stdout!r} {done.stderr!r}") from None
        print(f"{action} {' '.join(args)} -> {done.returncode} {json.dumps(redacted(out))[:300]}")
        return out, done.returncode

    def ok(self, action: str, *args: str, given: dict[str, Any] | None = None) -> Any:
        out, code = self(action, *args, given=given)
        assert code == 0, (action, out)
        assert "data" in out, (action, out)
        return out["data"]


def http(
    path: str,
    token: str | None = None,
    *,
    method: str = "GET",
    body: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any, dict[str, str]]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(API + path, data=data, method=method)
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    for name, value in (headers or {}).items():
        request.add_header(name, value)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args: Any) -> None:
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=10) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None, dict(response.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw) if raw else None
        except ValueError:
            parsed = raw.decode(errors="replace")[:200]
        return exc.code, parsed, dict(exc.headers)


PROBE = (
    "import sys, urllib.request, urllib.error\n"
    "try:\n"
    "    code = urllib.request.urlopen(sys.argv[1], timeout=5).status\n"
    "except urllib.error.HTTPError as exc:\n"
    "    code = exc.code\n"
    "print(code)\n"
)


def probe(image: str, url: str, expect: list[int] | None = None) -> bool:
    """Ask a URL from inside the network, with the Python of the glue image."""
    done = sh(
        "docker",
        "run",
        "--rm",
        "--network",
        NET,
        "--entrypoint",
        "/opt/glue/bin/python",
        image,
        "-c",
        PROBE,
        url,
        check=False,
    )
    return done.stdout.strip() in [str(c) for c in (expect or [200])]


def wait(what: str, test: Any, seconds: float = 420) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if test():
                print(f"ok: {what}")
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(3)
    raise AssertionError(f"{what}: not within {int(seconds)} s")


def start(glue_image: str) -> tuple[dict[str, str], dict[str, dict[str, str]]]:
    sh("docker", "network", "create", NET)
    chosen = values()
    given = settings_env(chosen)
    given["glue"].update(DIRECTORY)
    order = ["db", "server", "worker", "glue"]
    by_name = {s["name"]: s for s in ADAPTER["services"]}
    for name in order:
        service = by_name[name]
        image = glue_image if name == "glue" else service["image"]
        sh(*run_args(service, image, given[name]), secret_env=given[name])
        print(f"started {name}")
    return chosen, given


def check(glue_image: str) -> None:
    chosen, given = start(glue_image)
    token = chosen["bootstrap_token"]
    wait("authentik is ready", lambda: http("/-/health/ready/")[0] == 200)
    wait("the bootstrap token is accepted", lambda: http("/api/v3/admin/version/", token)[0] == 200)
    # The adapter's checks: OpsTend probes each service from inside the network.
    for service in ADAPTER["services"]:
        health = service.get("health")
        if health and health["kind"] == "http":
            url = f"http://{service['name']}:{health['port']}{health['path']}"
            wait(
                f"{service['name']} answers {health['path']}",
                lambda url=url: probe(glue_image, url),
            )
    for test in ADAPTER["tests"]:
        url = f"http://{test['service']}:{test['port']}{test['path']}"
        assert probe(glue_image, url, test["expect_status"]), test["name"]
        print(f"ok: test {test['name']!r}")
    glue = Glue(glue_image, glue_env(given))

    status = glue.ok("status")
    assert status["version"] == "2026.11.0", status
    assert glue.ok("admin-password")["password"] == chosen["bootstrap_password"]

    # The glue's own container made the Directory's source; the Directory is unreachable.
    wait(
        "the source of the Directory is made",
        lambda: http("/api/v3/sources/ldap/opstend-directory/", token)[0] == 200,
    )
    source = http("/api/v3/sources/ldap/opstend-directory/", token)[1]
    for key, wanted in {
        "server_uri": DIRECTORY["OPSTEND_DIRECTORY_URL"],
        "bind_cn": DIRECTORY["OPSTEND_DIRECTORY_BIND_DN"],
        "base_dn": BASE,
        "object_uniqueness_field": "ipaUniqueID",
        "sync_users_password": False,
        "password_login_update_internal_password": False,
    }.items():
        assert source[key] == wanted, (key, source[key])
    assert source["peer_certificate"], source
    state = glue.ok("source-status")
    assert state["configured"] is True, state
    assert state["connected"] is False, state
    assert state["error"], state

    # Guards: a group, a guarded name, the embedded outpost asks for sign-in.
    code, group, _ = http("/api/v3/core/groups/", token, method="POST", body={"name": "admins"})
    assert code == 201, (code, group)
    assert glue.ok("guard-add", "app.example.org", "admins") == {
        "hostname": "app.example.org",
        "groups": ["admins"],
    }
    assert glue.ok("guard-add", "app.example.org", "admins")["groups"] == ["admins"]
    out, code = glue("guard-add", "app.example.org", "nobody-has-this")
    assert code == 1, out
    assert "nobody-has-this" in out["error"], out
    assert glue.ok("guard-list") == [{"hostname": "app.example.org", "groups": ["admins"]}]
    forwarded = {
        "X-Forwarded-Host": "app.example.org",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Uri": "/",
        "X-Forwarded-Method": "GET",
    }

    def asks_for_sign_in() -> bool:
        code, _, headers = http("/outpost.goauthentik.io/auth/caddy", headers=forwarded)
        location = headers.get("Location", "")
        print(f"  auth/caddy for app.example.org: {code} {location[:120]}")
        return code == 302 and "app.example.org" in location

    wait("the embedded outpost asks for sign-in on the guarded name", asks_for_sign_in, 180)
    assert glue.ok("guard-remove", "app.example.org") == {
        "hostname": "app.example.org",
        "removed": True,
    }
    assert glue.ok("guard-remove", "app.example.org")["removed"] is False
    assert glue.ok("guard-list") == []

    # An OpenID Connect client with an asymmetric signature.
    client = glue.ok("client-key-add", "opstend-0123abcd")
    assert client["issuer"] == f"{BASE_URL}/application/o/opstend-client-opstend-0123abcd/"
    code, discovery, _ = http(
        "/application/o/opstend-client-opstend-0123abcd/.well-known/openid-configuration"
    )
    assert code == 200, (code, discovery)
    algs = discovery["id_token_signing_alg_values_supported"]
    assert set(algs) <= {"RS256", "ES256", "RS384", "RS512", "ES384", "ES512", "PS256"}, algs
    out, code = glue("client-key-add", "opstend-0123abcd")
    assert code == 1, out
    assert glue.ok("client-key-revoke", "opstend-0123abcd")["revoked"] is True

    # People and guests.
    guest = glue.ok("guest-add", given={"username": "guest1", "name": "A Guest"})
    assert len(guest["password"]) >= 20
    people = {p["username"]: p for p in glue.ok("people")}
    assert people["guest1"]["source"] == "own", people
    assert people["akadmin"]["source"] == "own", people
    assert glue.ok("mfa-reset", given={"username": "guest1"})["removed"] == 0
    out, code = glue("guest-remove", given={"username": "akadmin"})
    assert code == 1, out
    assert glue.ok("guest-remove", given={"username": "guest1"})["removed"] is True
    groups = {g["name"]: g for g in glue.ok("groups-list")}
    assert groups["admins"]["source"] == "own", groups

    # Previews change nothing.
    out, code = glue("guest-add", given={"username": "guest2", "name": "B"}, preview=True)
    assert code == 0, out
    assert "effect" in out, out
    assert "guest2" not in {p["username"] for p in glue.ok("people")}

    # No secret in the glue's log.
    log = sh("docker", "logs", PREFIX + "glue").stderr
    for name in ("bootstrap_token", "bootstrap_password"):
        assert chosen[name] not in log, name
    assert DIRECTORY["OPSTEND_DIRECTORY_TOKEN"] not in log
    print(log)
    print("all actions work against authentik")


def cleanup() -> None:
    for name in ("glue", "worker", "server", "db"):
        sh("docker", "rm", "-f", PREFIX + name, check=False)
    sh("docker", "network", "rm", NET, check=False)


def logs() -> None:
    for name in ("db", "server", "worker", "glue"):
        print(f"::group::log of {name}")
        done = sh("docker", "logs", "--tail", "200", PREFIX + name, check=False)
        print(done.stdout[-20000:], done.stderr[-20000:])
        print("::endgroup::")


def main() -> int:
    image = sys.argv[1]
    try:
        check(image)
    except BaseException:
        logs()
        raise
    finally:
        cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

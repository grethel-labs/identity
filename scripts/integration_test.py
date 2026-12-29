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
import tempfile
import time
import urllib.parse
import urllib.request
from http.client import HTTPConnection, HTTPException
from http.cookiejar import CookieJar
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
# Where the server is reachable on the machine that runs the test (9000 is often taken).
HOST_PORT = int(os.environ.get("IDENTITY_IT_PORT", "9000"))
API = f"http://127.0.0.1:{HOST_PORT}"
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
            args += ["--publish", f"127.0.0.1:{HOST_PORT}:{port['container']}"]
    for item in service.get("env", []):
        args += ["--env", f"{item['name']}={item['value']}"]
    args += env_args(env)
    if service["name"] == "glue":
        args += ["--volume", f"{CA}:{CA_IN_CONTAINER}:ro"]
    return [*args, image, *service.get("command", [])]


def glue_env(given: dict[str, dict[str, str]]) -> dict[str, str]:
    glue = next(s for s in ADAPTER["services"] if s["name"] == "glue")
    return {**{e["name"]: e["value"] for e in glue.get("env", [])}, **given["glue"], **DIRECTORY}


SECRET_KEYS = ("password", "client_secret", "secret")


def redacted(value: Any) -> Any:
    """The envelope with the values of secret fields hidden, for the log."""
    if isinstance(value, dict):
        return {k: "***" if k in SECRET_KEYS else redacted(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redacted(v) for v in value]
    return value


class Glue:
    """Runs an action in a one-off container of the glue, as OpsTend does."""

    def __init__(self, image: str, env: dict[str, str], ca: Path = CA) -> None:
        self.image = image
        self.env = env
        self.ca = ca

    def __call__(
        self, action: str, *args: str, given: dict[str, Any] | None = None, preview: bool = False
    ) -> tuple[dict[str, Any], int]:
        cmd = ["docker", "run", "--rm", "-i", "--network", NET, "--read-only", "--cap-drop=ALL"]
        env = {**self.env, **({"OPSTEND_PREVIEW": "1"} if preview else {})}
        cmd += env_args(env)
        cmd += ["--volume", f"{self.ca}:{CA_IN_CONTAINER}:ro", "--user", "65532"]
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
    """One request to the server, without following redirects; header names in lower case."""
    data = json.dumps(body).encode() if body is not None else None
    sent = {"Accept": "application/json"}
    if data is not None:
        sent["Content-Type"] = "application/json"
    if token:
        sent["Authorization"] = f"Bearer {token}"
    sent.update(headers or {})
    url = urllib.parse.urlsplit(API)
    connection = HTTPConnection(url.hostname or "", url.port, timeout=10)
    try:
        connection.request(method, path, body=data, headers=sent)
        response = connection.getresponse()
        raw = response.read()
        received = {name.lower(): value for name, value in response.getheaders()}
    finally:
        connection.close()
    try:
        parsed = json.loads(raw) if raw else None
    except ValueError:
        parsed = raw.decode(errors="replace")[:200]
    return response.status, parsed, received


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
        except (OSError, HTTPException):
            pass
        time.sleep(3)
    raise AssertionError(f"{what}: not within {int(seconds)} s")


LDAP_IMAGE = "identity-it-ldap:ci"
LDAP_PASSWORD = secrets.token_hex(24)
LDAP_ADMIN = f"uid=opstend-identity,cn=sysaccounts,cn=etc,{BASE}"
PEOPLE = f"cn=users,cn=accounts,{BASE}"
GROUPS = f"cn=groups,cn=accounts,{BASE}"


def certificates(folder: Path) -> Path:
    """An authority and a certificate for the host `ldap`; the authority's file."""
    ssl_ = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2"]
    # Python's strict check (the authentik image's) wants key usage on the authority.
    ssl_ += ["-addext", "keyUsage=critical,keyCertSign,cRLSign,digitalSignature"]
    sh(
        *ssl_,
        "-subj",
        "/CN=ci-ca",
        "-keyout",
        str(folder / "ca.key"),
        "-out",
        str(folder / "ca.pem"),
    )
    sh(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=ldap",
        "-addext",
        "subjectAltName=DNS:ldap",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-addext",
        "keyUsage=critical,digitalSignature,keyEncipherment",
        "-addext",
        "extendedKeyUsage=serverAuth",
        "-CA",
        str(folder / "ca.pem"),
        "-CAkey",
        str(folder / "ca.key"),
        "-keyout",
        str(folder / "server.key"),
        "-out",
        str(folder / "server.pem"),
    )
    (folder / "rootpw.conf").write_text(f"rootpw {LDAP_PASSWORD}\n")
    for file in folder.iterdir():
        file.chmod(0o644)  # slapd reads them as another user; all made for this run only
    folder.chmod(0o755)
    return folder / "ca.pem"


def ldap_add(ldif: str) -> None:
    """Add entries to the test Directory, as its administrator."""
    sh(
        "docker",
        "exec",
        "-i",
        "--env",
        "LDAPTLS_CACERT=/certs/ca.pem",
        "--env",
        "LDAPPW",
        PREFIX + "ldap",
        "sh",
        "-c",
        f'ldapadd -x -H ldaps://ldap:1636 -D "{LDAP_ADMIN}" -w "$LDAPPW"',
        stdin=ldif,
        secret_env={"LDAPPW": LDAP_PASSWORD},
    )


def person(uid: str, *, expired: bool = False) -> str:
    when = "20200101000000Z" if expired else "20990101000000Z"
    return (
        f"dn: uid={uid},{PEOPLE}\nobjectClass: inetOrgPerson\nobjectClass: ipaObject\n"
        f"uid: {uid}\ncn: {uid.title()}\nsn: {uid.title()}\n"
        f"ipaUniqueID: id-{uid}\nkrbPasswordExpiration: {when}\n"
        "krbLastPwdChange: 20260101000000Z\n\n"
    )


def user_pk(token: str, name: str) -> int:
    found = http(f"/api/v3/core/users/?username={name}", token)[1]["results"]
    return int(found[0]["pk"])


def group_of(token: str, name: str) -> dict[str, Any]:
    found = http(f"/api/v3/core/groups/?name={name}&include_users=true", token)[1]["results"]
    assert len(found) == 1, (name, found)
    return dict(found[0])


def add_member(token: str, group: str, name: str) -> None:
    pk = group_of(token, group)["pk"]
    code, said, _ = http(
        f"/api/v3/core/groups/{pk}/add_user/",
        token,
        method="POST",
        body={"pk": user_pk(token, name)},
    )
    assert code == 204, (code, said)


def may_use(token: str, client: str, name: str) -> bool:
    """authentik's own decision whether this account may use the client's application."""
    path = f"/api/v3/core/applications/opstend-client-{client}/check_access/"
    code, said, _ = http(f"{path}?for_user={user_pk(token, name)}", token)
    assert code == 200, (code, said)
    return bool(said["passing"])


def access_checks(glue: Glue, token: str) -> None:
    """Only the group of a client may use it; `*` lets every account in."""
    for name in ("inside", "outside"):
        glue.ok("guest-add", given={"username": name, "name": name.title()})
    made = glue.ok("client-key-add", given={"name": "vault"})
    assert made["group"] == "vault-users", made["group"]
    assert not may_use(token, "vault", "inside")
    add_member(token, "vault-users", "inside")
    assert may_use(token, "vault", "inside")
    assert not may_use(token, "vault", "outside")
    glue.ok("client-key-add", given={"name": "open", "group": "*"})
    assert may_use(token, "open", "inside")
    assert may_use(token, "open", "outside")
    for name in ("vault", "open"):
        assert glue.ok("client-key-remove", given={"name": name})["removed"] is True
    # The group and its members stay; a new client uses them.
    again = glue.ok("client-key-add", given={"name": "vault"})
    assert again["who_may_sign_in"].startswith("Members of vault-users can sign in (1 now)")
    assert glue.ok("client-key-remove", given={"name": "vault"})["removed"] is True
    print("ok: only members of a client's group may use it, `*` lets every account in")
    for name in ("inside", "outside"):
        glue.ok("guest-remove", given={"username": name})


def directory_access(glue: Glue, token: str) -> None:
    """A group of the Directory, and a group of authentik whose name the Directory takes
    later."""
    made = glue.ok("client-key-add", given={"name": "team", "group": "staff"})
    assert made["who_may_sign_in"].startswith("Members of staff can sign in (1 now)"), made
    assert may_use(token, "team", "dora")
    assert not may_use(token, "team", "emil")

    glue.ok("guest-add", given={"username": "frank", "name": "Frank"})
    glue.ok("client-key-add", given={"name": "later"})
    add_member(token, "later-users", "frank")
    before = group_of(token, "later-users")
    ldap_add(
        f"dn: cn=later-users,{GROUPS}\nobjectClass: groupOfNames\nobjectClass: ipaObject\n"
        f"cn: later-users\nipaUniqueID: id-later\nmember: uid=emil,{PEOPLE}\n\n"
    )
    read = glue.ok("source-sync")
    after = group_of(token, "later-users")
    # The Directory's group of that name is not read in: authentik's group stays as it was,
    # so the people of a client are kept where the answer of client-key-add said.
    assert read["groups"] == 1, read
    assert after["pk"] == before["pk"], (before, after)
    assert [u["username"] for u in after["users_obj"]] == ["frank"], after["users_obj"]
    assert may_use(token, "later", "frank")
    assert not may_use(token, "later", "emil")
    print("ok: a group made here is not taken over by a later group of the Directory")


def directory_check(glue_image: str, env: dict[str, str], folder: Path, token: str) -> None:
    """A person added to the Directory is known after `source-sync`, against a real
    authentik and a real LDAP server (with FreeIPA's layout)."""
    ca = certificates(folder)
    context = ROOT / "tests/data/ldap"
    sh(
        "docker",
        "build",
        "--tag",
        LDAP_IMAGE,
        "--file",
        str(context / "Containerfile"),
        str(context),
    )
    sh(
        "docker",
        "run",
        "--detach",
        "--name",
        PREFIX + "ldap",
        "--network",
        NET,
        "--network-alias",
        "ldap",
        "--volume",
        f"{folder}:/certs:ro",
        LDAP_IMAGE,
    )
    tree = "".join(
        f"dn: {dn}\nobjectClass: {kind}\n{attr}\n\n"
        for dn, kind, attr in (
            (BASE, "dcObject\nobjectClass: organization", "o: ci\ndc: ipa"),
            (f"cn=accounts,{BASE}", "organizationalRole", "cn: accounts"),
            (PEOPLE, "organizationalRole", "cn: users"),
            (GROUPS, "organizationalRole", "cn: groups"),
        )
    )
    group = (
        f"dn: cn=staff,{GROUPS}\nobjectClass: groupOfNames\nobjectClass: ipaObject\n"
        f"cn: staff\nipaUniqueID: id-staff\nmember: uid=dora,{PEOPLE}\n\n"
    )

    def ready() -> bool:
        done = sh(
            "docker",
            "exec",
            "--env",
            "LDAPTLS_CACERT=/certs/ca.pem",
            PREFIX + "ldap",
            "ldapsearch",
            "-x",
            "-H",
            "ldaps://ldap:1636",
            "-b",
            "",
            "-s",
            "base",
            check=False,
        )
        return done.returncode == 0

    wait("the test Directory answers", ready, 60)
    time.sleep(2)
    ldap_add(tree + person("dora", expired=True) + group)
    where = {
        **env,
        "OPSTEND_DIRECTORY_URL": "ldaps://ldap:1636",
        "OPSTEND_DIRECTORY_TOKEN": LDAP_PASSWORD,
    }
    glue = Glue(glue_image, where, ca)

    unknown = glue.ok("person-known", given={"username": "dora"})
    assert unknown == {"known": False, "second_factor": False, "setup_pending": False}, unknown
    read = glue.ok("source-sync")
    assert (read["people"], read["groups"]) == (1, 1), read
    known = glue.ok("person-known", given={"username": "dora"})
    assert known == {"known": True, "second_factor": False, "setup_pending": True}, known
    ldap_add(person("emil"))
    read = glue.ok("source-sync")
    assert (read["people"], read["groups"]) == (2, 1), read
    emil = glue.ok("person-known", given={"username": "emil"})
    assert emil == {"known": True, "second_factor": False, "setup_pending": False}, emil
    directory_access(glue, token)


def sign_in(address: str, name: str, password: str) -> tuple[str, str]:
    """authentik's sign-in flow as a browser at `address` drives it (the request comes
    from the machine's docker bridge, whose X-Forwarded-For authentik believes). The step
    reached and its message."""
    jar = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    url = f"{API}/api/v3/flows/executor/default-authentication-flow/?query="

    def call(body: dict[str, str] | None = None) -> dict[str, Any]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Forwarded-For": address,
        }
        for cookie in jar:
            if cookie.name == "authentik_csrf" and cookie.value:
                headers["X-authentik-CSRF"] = cookie.value
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(url, data, headers)
        with opener.open(request, timeout=30) as response:
            answer: dict[str, Any] = json.load(response)
        return answer

    step = call()
    for _ in range(4):
        kind = str(step.get("component"))
        if kind == "ak-stage-identification":
            step = call({"component": kind, "uid_field": name})
        elif kind == "ak-stage-password":
            step = call({"component": kind, "password": password})
            if step.get("component") == kind:
                return "refused", json.dumps(step.get("response_errors"))[:200]
        else:
            return kind, str(step.get("error_message") or "")
    return str(step.get("component")), ""


def sign_in_checks(glue: Glue, admin_password: str) -> None:
    """A stranger cannot lock anybody out; an administrator without a second factor is not
    let in by password alone (identity#14, identity#15)."""
    stranger, home, other = "203.0.113.5", "198.51.100.7", "198.51.100.8"
    carol = glue.ok("guest-add", given={"username": "carol", "name": "Carol"})["password"]
    for _ in range(20):
        sign_in(stranger, "carol", "not-the-password")
    step = sign_in(stranger, "carol", carol)
    assert step[0] == "ak-stage-access-denied", step
    assert "Fehlversuche" in step[1], step
    step = sign_in(home, "carol", carol)
    assert step[0] == "ak-stage-authenticator-validate", step
    print("ok: 20 wrong passwords from one address pause that address only")
    step = sign_in(other, "akadmin", admin_password)
    assert step[0] == "ak-stage-access-denied", step
    assert "second factor" in step[1], step
    opened = glue.ok("emergency-enrol")
    assert opened["username"] == "akadmin", opened
    step = sign_in(other, "akadmin", admin_password)
    assert step[0] == "ak-stage-authenticator-validate", step
    print("ok: akadmin is refused without a second factor until OpsTend opens the window")
    glue.ok("guest-remove", given={"username": "carol"})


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
        "Accept": "text/html",  # as a browser asks
    }

    def asks_for_sign_in() -> bool:
        code, _, headers = http("/outpost.goauthentik.io/auth/caddy", headers=forwarded)
        location = headers.get("location", "")
        print(f"  auth/caddy for app.example.org: {code} {location[:160]} {sorted(headers)}")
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
    # The same from the panel: the input on stdin.
    callback = "https://opstend.example.org/api/auth/oidc/callback"
    made = glue.ok("client-key-add", given={"name": "opstend", "redirects": [callback]})
    assert set(made) == {"who_may_sign_in", "group", "client_id", "issuer", "secret"}
    assert made["who_may_sign_in"].startswith("Nobody can sign in yet"), made
    code, discovery, _ = http(
        "/application/o/opstend-client-opstend/.well-known/openid-configuration"
    )
    assert code == 200, (code, discovery)
    assert glue.ok("client-key-remove", given={"name": "opstend"}) == {
        "name": "opstend",
        "removed": True,
    }

    access_checks(glue, token)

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

    sign_in_checks(glue, chosen["bootstrap_password"])

    with tempfile.TemporaryDirectory() as folder:
        directory_check(glue_image, glue_env(given), Path(folder), token)

    # No secret in the glue's log.
    log = sh("docker", "logs", PREFIX + "glue").stderr
    for name in ("bootstrap_token", "bootstrap_password"):
        assert chosen[name] not in log, name
    assert DIRECTORY["OPSTEND_DIRECTORY_TOKEN"] not in log
    print(log)
    print("all actions work against authentik")


def cleanup() -> None:
    for name in ("ldap", "glue", "worker", "server", "db"):
        sh("docker", "rm", "-f", PREFIX + name, check=False)
    sh("docker", "network", "rm", NET, check=False)


def logs() -> None:
    for name in ("db", "server", "worker", "glue", "ldap"):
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

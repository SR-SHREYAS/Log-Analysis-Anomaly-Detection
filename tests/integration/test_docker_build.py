"""Validate all Dockerfiles exist and have required instructions.

Run with:  pytest tests/integration/test_docker_build.py -v

This test suite verifies each service has a Dockerfile containing
the minimum required instructions (FROM, EXPOSE, CMD/ENTRYPOINT).
"""
import json
import os
import re
import subprocess

import pytest


REPO_ROOT = os.path.join(os.path.dirname(__file__), "..", "..")

SERVICES = [
    ("backend", 8080),
    ("processing-service", 8001),
    ("dashboard", 3001),
]


@pytest.mark.parametrize("service,expected_port", SERVICES, ids=[s[0] for s in SERVICES])
class TestDockerfile:
    """Validate Dockerfile structure for each service."""

    def _read_dockerfile(self, service):
        path = os.path.join(REPO_ROOT, service, "Dockerfile")
        assert os.path.exists(path), f"Dockerfile not found for {service}"
        with open(path) as f:
            return f.read()

    def test_dockerfile_exists(self, service, expected_port):
        path = os.path.join(REPO_ROOT, service, "Dockerfile")
        assert os.path.exists(path), f"Missing Dockerfile: {service}/Dockerfile"

    def test_has_from_instruction(self, service, expected_port):
        content = self._read_dockerfile(service)
        assert re.search(r"^FROM\s+", content, re.MULTILINE), f"{service}: missing FROM"

    def test_has_expose(self, service, expected_port):
        content = self._read_dockerfile(service)
        # Check that the expected port is exposed
        assert re.search(rf"EXPOSE.*{expected_port}", content), \
            f"{service}: expected EXPOSE {expected_port}"

    def test_has_cmd_or_entrypoint(self, service, expected_port):
        content = self._read_dockerfile(service)
        has_cmd = re.search(r"^(CMD|ENTRYPOINT)\s+", content, re.MULTILINE)
        assert has_cmd, f"{service}: missing CMD or ENTRYPOINT"

    def test_has_workdir(self, service, expected_port):
        content = self._read_dockerfile(service)
        assert re.search(r"^WORKDIR\s+", content, re.MULTILINE), f"{service}: missing WORKDIR"



def test_dashboard_build_has_a_go_only_runtime():
    with open(os.path.join(REPO_ROOT, "dashboard", "Dockerfile")) as f:
        frontend, api, runtime = re.split(r"^FROM\s+", f.read(), flags=re.MULTILINE)[1:]

    assert frontend.startswith("node:")
    assert "RUN npm ci" in frontend
    assert "RUN npm run build" in frontend
    assert api.startswith("golang:")
    assert "CGO_ENABLED=0 go build" in api
    assert "./cmd/api" in api
    assert runtime.startswith("alpine:")
    assert "COPY --from=api" in runtime
    assert "COPY --from=frontend /app/dist" in runtime
    assert 'CMD ["/app/dashboard-api"]' in runtime


def test_migrate_image_packages_the_binary_and_sql():
    with open(os.path.join(REPO_ROOT, "backend", "Dockerfile.migrate")) as f:
        builder, runtime = re.split(r"^FROM\s+", f.read(), flags=re.MULTILINE)[1:]

    assert builder.startswith("golang:")
    assert "CGO_ENABLED=0 go build -o /out/migrate ./cmd/migrate" in builder
    assert "COPY db/migrations/ /app/migrations/" in runtime
    assert "ENV MIGRATIONS_DIR=/app/migrations" in runtime
    assert re.search(r"^USER\s+[1-9]\d*:[1-9]\d*$", runtime, re.MULTILINE)
    assert 'ENTRYPOINT ["/app/migrate"]' in runtime
    assert 'CMD ["up"]' in runtime


def test_compose_gates_only_oracle_dependent_apps_on_migration():
    try:
        subprocess.run(["docker", "compose", "version"], check=True, capture_output=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("Docker Compose CLI required to render service dependencies")

    rendered = subprocess.run(
        ["docker", "compose", "config", "--format", "json"],
        cwd=REPO_ROOT,
        env={**os.environ, "ORACLE_DB_PASSWORD": "test-config", "ORACLE_APP_PASSWORD": "test-config",
             "ORACLE_DATA_VOLUME": "test-oracle-existing"},
        check=True,
        capture_output=True,
        text=True,
    )
    config = json.loads(rendered.stdout)
    services = config["services"]
    assert config["volumes"]["oracle_data"] == {"external": True, "name": "test-oracle-existing"}
    assert next(m for m in services["oracle"]["volumes"] if m["source"] == "oracle_data")["volume"]["nocopy"]
    migration = services["migrate"]
    assert migration["command"] == ["up"]
    assert migration.get("restart", "no") == "no"
    assert migration["depends_on"]["oracle"]["condition"] == "service_healthy"
    assert migration["environment"]["MIGRATIONS_DIR"] == "/app/migrations"
    assert migration["build"]["dockerfile"] == "backend/Dockerfile.migrate"
    for name in ("dashboard", "processing-service", "ingestion-service"):
        assert services[name]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    assert services["ingestion-service"]["depends_on"]["kafka"]["condition"] == "service_healthy"
    check = " ".join(services["oracle"]["healthcheck"]["test"]).lower()
    assert "user_tab_privs_recd" in check
    assert not re.search(r"\bfrom\s+logs\b", check)


def test_compose_auth_defaults_are_scoped_to_local_dashboard():
    try:
        subprocess.run(["docker", "compose", "version"], check=True, capture_output=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        pytest.skip("Docker Compose CLI required to render auth configuration")

    env = {key: value for key, value in os.environ.items() if not key.startswith("AUTH_")}
    rendered = subprocess.run(
        ["docker", "compose", "--env-file", "/dev/null", "config", "--format", "json"],
        cwd=REPO_ROOT,
        env={**env, "ORACLE_DB_PASSWORD": "test-config", "ORACLE_APP_PASSWORD": "test-config",
             "ORACLE_DATA_VOLUME": "test-oracle-existing"},
        check=True,
        capture_output=True,
        text=True,
    )
    services = json.loads(rendered.stdout)["services"]
    dashboard = services["dashboard"]
    assert dashboard["ports"][0]["host_ip"] == "127.0.0.1"
    assert dashboard["environment"]["AUTH_COOKIE_SECURE"] == "false"
    assert dashboard["environment"]["AUTH_REGISTRATION_ENABLED"] == "false"
    assert "AUTH_ALLOW_LEGACY_LOG_ACCESS" not in dashboard["environment"]
    for service in ("ingestion-service", "migrate", "processing-service"):
        assert not any(key.startswith("AUTH_") for key in services[service]["environment"])

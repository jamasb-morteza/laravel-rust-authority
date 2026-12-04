#!/usr/bin/env python3
"""Run native security fixtures on isolated official PostgreSQL major images.

Uses only a named ephemeral container, random localhost port and fresh databases.
Never uses a supplied database URL, production container or volume. No sudo.
"""
import argparse
import os
import re
import secrets
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = [
    "release::generated_native_sql_equivalence",
    "release::forward_migration_preserves_security_state",
    "approvals::durable_administrative_approvals",
    "workflows::final_guarded_workflows",
    "production::protected_capability_provisioning",
]


def run(args, *, timeout=60, **kwargs):
    return subprocess.run(args, cwd=ROOT, timeout=timeout, check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=["podman", "docker"], default="podman")
    parser.add_argument("major", type=int, nargs="+", choices=[15, 16, 17, 18])
    args = parser.parse_args()
    engine = args.engine
    # Compile once before any fixture starts. Keep ordinary Cargo target/cache.
    cargo = ["cargo", "test", "--locked", "-p", "authority-laravel", "--all-features", "--test", "postgres"]
    run(cargo + ["--no-run"], timeout=600)
    env = dict(os.environ)
    for key in list(env):
        if key.startswith(("AUTHORITY_TEST_", "AUTHORITY_BENCH_")):
            env.pop(key)
    for major in dict.fromkeys(args.major):
        image = f"docker.io/library/postgres:{major}"
        name = f"authority-matrix-{major}-{secrets.token_hex(8)}"
        password = secrets.token_hex(24)
        # Password goes in child env, not command line; no use of host auth.
        container_env = dict(env, POSTGRES_PASSWORD=password)
        started = False
        try:
            run([engine, "run", "--rm", "-d", "--name", name,
                 "-p", "127.0.0.1::5432", "-e", "POSTGRES_PASSWORD",
                 "-e", "POSTGRES_USER=authority_test",
                 "-e", "POSTGRES_DB=postgres", image],
                env=container_env, timeout=180, stdout=subprocess.DEVNULL)
            started = True
            port_output = run([engine, "port", name, "5432/tcp"],
                              capture_output=True, text=True).stdout.strip()
            match = re.fullmatch(r"127\.0\.0\.1:(\d{1,5})", port_output)
            if not match:
                raise RuntimeError("Unexpected container port mapping")
            port = int(match[1])
            # Wait for the final server, not the temporary initdb server.
            for _ in range(120):
                result = subprocess.run([engine, "exec", name, "pg_isready",
                                         "-h", "127.0.0.1", "-U", "authority_test",
                                         "-d", "postgres"], capture_output=True, timeout=5)
                if result.returncode == 0:
                    break
                time.sleep(.5)
            else:
                raise RuntimeError("Disposable PostgreSQL container not ready")
            def sql(query):
                return run([engine, "exec", name, "psql", "-X", "-qAt",
                            "-v", "ON_ERROR_STOP=1", "-U", "authority_test",
                            "-d", "postgres", "-c", query],
                           capture_output=True, text=True).stdout.strip()
            version = sql("SHOW server_version_num")
            if not version.isdecimal() or int(version) // 10000 != major:
                raise RuntimeError("Unexpected PostgreSQL server major")
            image_id = run([engine, "inspect", "--format", "{{.Image}}", name],
                           capture_output=True, text=True).stdout.strip()
            print(f"MATRIX_PG,{major},server_version_num={version},image={image_id}", flush=True)
            for i, test in enumerate(TESTS):
                db = f"authority_fixture_{i}"
                sql(f"CREATE DATABASE {db}")
                test_env = dict(env, AUTHORITY_TEST_DATABASE_URL=
                                f"postgresql://authority_test:{password}@127.0.0.1:{port}/{db}")
                run(cargo + ["--", "--ignored", "--exact", test],
                    env=test_env, timeout=180)
                print(f"MATRIX_FIXTURE,{major},{test},PASS", flush=True)
            print(f"MATRIX_PG,{major},PASS", flush=True)
        finally:
            # Remove only this unique container, never prune images/volumes.
            # Also attempt cleanup if run failed after container creation.
            result = subprocess.run([engine, "rm", "-f", "-v", name],
                                    capture_output=True, timeout=30)
            if started and result.returncode:
                remaining = subprocess.run([engine, "ps", "-a", "--filter", f"name=^{name}$", "--format", "{{.Names}}"],
                                           capture_output=True, text=True, timeout=30)
                if remaining.returncode or name in remaining.stdout.splitlines():
                    raise RuntimeError("Disposable container cleanup failed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Disposable PostgreSQL/Redis stress harness (Linux, no host service URLs).

Compile before starting the fixture; measure only the integration process
and its owned servers. All fault actions affect only child/fixture processes.
"""
import collections
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
SUITE = "stress::distributed_stress"
FEATURES = "distributed-cache"


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=20, **kwargs)


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def compile_test():
    command = ["cargo", "test", "--locked", "-p", "authority-laravel",
               "--features", FEATURES, "--test", "distributed_bench", "--no-run",
               "--message-format=json"]
    profile = os.environ.get("AUTHORITY_BENCH_PROFILE", "test")
    if profile not in ("test", "release"):
        raise ValueError("AUTHORITY_BENCH_PROFILE must be test or release")
    if profile == "release":
        command.append("--release")
    print(f"BENCH_PROFILE,{profile}", flush=True)
    started = time.monotonic()
    p = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, text=True)
    executable = None
    for line in p.stdout:
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if event.get("reason") == "compiler-message":
            print(event["message"].get("rendered") or "", end="", flush=True)
        if event.get("reason") == "compiler-artifact" and event.get("target", {}).get("name") == "distributed_bench":
            executable = event.get("executable") or executable
    if p.wait() != 0 or not executable:
        raise RuntimeError("Benchmark compilation failed")
    print(f"BENCH_COMPILE_SECONDS,{time.monotonic()-started:.3f}", flush=True)
    return executable


class Fixture:
    def __init__(self, root):
        self.root = root
        self.pg_port, self.redis_port = port(), port()
        while self.pg_port == self.redis_port:
            self.redis_port = port()
        self.password = secrets.token_hex(24)
        self.pg_dir = root / "pg"
        self.redis = None
        (root / "password").write_text(self.password + "\n")
        (root / "redis.conf").write_text(
            f"bind 127.0.0.1\nport {self.redis_port}\nprotected-mode yes\n"
            f"save \"\"\nappendonly no\ndir {root}\nrequirepass {self.password}\n")
        run(["initdb", "-D", str(self.pg_dir), "-U", "authority_test",
             "--auth-local=trust", "--auth-host=scram-sha-256",
             "--pwfile=" + str(root / "password"), "--no-locale"],
            stdout=subprocess.DEVNULL)

    def pg_start(self):
        run(["pg_ctl", "-D", str(self.pg_dir), "-l", str(self.root / "pg.log"),
             "-o", f"-h 127.0.0.1 -p {self.pg_port} -k {self.root} "
                   "-c max_connections=24 -c shared_buffers=64MB",
             "-w", "-t", "10", "start"], stdout=subprocess.DEVNULL)

    def pg_stop(self):
        if (self.pg_dir / "postmaster.pid").exists():
            run(["pg_ctl", "-D", str(self.pg_dir), "-m", "fast",
                 "-w", "-t", "10", "stop"], stdout=subprocess.DEVNULL)

    def redis_start(self):
        if self.redis is not None and self.redis.poll() is None:
            raise RuntimeError("Redis fixture already running")
        with (self.root / "redis.log").open("ab") as log:
            self.redis = subprocess.Popen(["redis-server", str(self.root / "redis.conf")],
                                          stdout=log, stderr=log)
        env = dict(os.environ, REDISCLI_AUTH=self.password)
        for _ in range(50):
            if self.redis.poll() is not None:
                break
            ping = subprocess.run(["redis-cli", "-h", "127.0.0.1", "-p",
                                   str(self.redis_port), "ping"], env=env,
                                  capture_output=True, text=True, timeout=2)
            if ping.returncode == 0 and ping.stdout.strip() == "PONG":
                return
            time.sleep(.1)
        raise RuntimeError("Disposable Redis did not start")

    def redis_stop(self):
        if self.redis is not None and self.redis.poll() is None:
            self.redis.terminate()
            try:
                self.redis.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.redis.kill()
                self.redis.wait(timeout=5)

    def roots(self, client):
        pg_pid = self.pg_dir / "postmaster.pid"
        pg = int(pg_pid.read_text().splitlines()[0]) if pg_pid.exists() else None
        return {"client": client, "postgres": pg,
                "redis": self.redis.pid if self.redis and self.redis.poll() is None else None}

    def control(self):
        request = self.root / "request"
        if not request.exists():
            return
        action = request.read_text()
        request.unlink()
        actions = {"pg_stop": self.pg_stop, "pg_start": self.pg_start,
                   "redis_stop": self.redis_stop, "redis_start": self.redis_start}
        if action not in actions:
            raise RuntimeError("Unknown fixture action")
        actions[action]()
        (self.root / "response.tmp").write_text("ok")
        (self.root / "response.tmp").rename(self.root / "response")
        print(f"FAULT,{action},PASS", flush=True)

    def close(self):
        try:
            self.redis_stop()
        finally:
            self.pg_stop()


class ResourceSamples:
    """Sample Linux process trees; summed RSS counts shared pages repeatedly."""
    def __init__(self):
        self.peak_rss = collections.defaultdict(int)
        self.cpu = collections.defaultdict(dict)
        self.peak_processes = collections.defaultdict(int)
        self.ticks = os.sysconf("SC_CLK_TCK")
        self.page_kib = os.sysconf("SC_PAGE_SIZE") // 1024

    def sample(self, roots):
        table = {}
        for proc in Path("/proc").iterdir():
            if not proc.name.isdecimal():
                continue
            try:
                # stat comm may contain spaces/parentheses; split after last ).
                fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
                table[int(proc.name)] = (int(fields[1]), int(fields[11]) + int(fields[12]),
                                         int(fields[19]), max(0, int(fields[21])) * self.page_kib)
            except (OSError, ValueError, IndexError):
                continue
        for name, root in roots.items():
            if root is None or root not in table:
                continue
            pids = {root}
            while True:
                added = {pid for pid, row in table.items() if row[0] in pids} - pids
                if not added:
                    break
                pids |= added
            self.peak_rss[name] = max(self.peak_rss[name], sum(table[p][3] for p in pids))
            self.peak_processes[name] = max(self.peak_processes[name], len(pids))
            for p in pids:
                _, ticks, started, _ = table[p]
                key = (p, started)
                old = self.cpu[name].get(key, (ticks, ticks))
                self.cpu[name][key] = (old[0], ticks)

    def report(self):
        for name in ("client", "postgres", "redis"):
            seconds = sum(last - first for first, last in self.cpu[name].values()) / self.ticks
            print(f"RESOURCES,{name},sampled_cpu_seconds={seconds:.3f},"
                  f"peak_summed_rss_mib={self.peak_rss[name]/1024:.2f},"
                  f"peak_processes={self.peak_processes[name]}", flush=True)


def main():
    for tool in ("cargo", "initdb", "pg_ctl", "redis-server", "redis-cli"):
        if not shutil.which(tool):
            raise RuntimeError(f"Missing required executable: {tool}")
    os.umask(0o077)
    exe = compile_test()
    with tempfile.TemporaryDirectory(prefix="authority-bench-") as directory:
        fixture = Fixture(Path(directory))
        process = None
        try:
            fixture.pg_start()
            fixture.redis_start()
            env = dict(os.environ,
                       AUTHORITY_TEST_DATABASE_URL=f"postgresql://authority_test:{fixture.password}@127.0.0.1:{fixture.pg_port}/postgres",
                       AUTHORITY_TEST_REDIS_URL=f"redis://:{fixture.password}@127.0.0.1:{fixture.redis_port}",
                       AUTHORITY_BENCH_CONTROL=directory)
            process = subprocess.Popen([exe, "--ignored", "--exact", SUITE, "--nocapture"],
                                       cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, text=True, bufsize=1)
            def relay():
                for line in process.stdout:
                    # Avoid printing fixture connection credentials even in errors.
                    print(line.replace(fixture.password, "[redacted]"), end="", flush=True)
            reader = threading.Thread(target=relay, daemon=True)
            reader.start()
            samples = ResourceSamples()
            start = time.monotonic()
            next_sample = start
            print("BENCH_HEADER,name,workers,operations,elapsed_s,ops_per_s,p50_ms,p95_ms,p99_ms,max_ms", flush=True)
            while process.poll() is None:
                fixture.control()
                now = time.monotonic()
                if now >= next_sample:
                    samples.sample(fixture.roots(process.pid))
                    next_sample = now + .25
                if now - start > 240:
                    raise RuntimeError("Benchmark exceeded 240 second safety deadline")
                time.sleep(.025)
            reader.join(timeout=5)
            samples.report()
            print(f"TOTAL_TEST_SECONDS,{time.monotonic()-start:.3f}", flush=True)
            if process.returncode:
                raise RuntimeError(f"Benchmark test failed: {process.returncode}")
            print("BENCHMARK_STATUS,PASS", flush=True)
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            fixture.close()


if __name__ == "__main__":
    main()

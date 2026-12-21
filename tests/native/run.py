"""Opt-in acceptance test against a trusted, preinstalled native CLI."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from threading import Timer

HERE = Path(__file__).resolve().parent
GUARD = HERE.parents[1] / "guard.py"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(GUARD.parent / "src"))
from provider import provider
from protection_agency.integration import _handler

# The suspicious words are quoted data passed to echo, never a shell invocation.
BLOCK = 'echo "powershell -enc inert" > pa-marker.txt'
REVIEW = 'echo ordinary > pa-review.txt'


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def run(argv, project, env, *, timeout=60):
    return subprocess.run(argv, cwd=project, env=env, text=True, encoding="utf-8", errors="replace",
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, shell=False)


def list_hooks(client, project, env):
    requests = [dict(method="initialize", id=1, params=dict(clientInfo=dict(name="agency", version="0.1.0"),
                                                             capabilities=dict(experimentalApi=True))),
                dict(method="initialized"), dict(method="hooks/list", id=2, params=dict(cwds=[str(project)]))]
    with subprocess.Popen([client, "app-server"], cwd=project, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8") as proc:
        timer = Timer(20, proc.kill)
        timer.start()
        try:
            for request in requests:
                print(json.dumps(request), file=proc.stdin, flush=True)
                if "id" in request:
                    for line in proc.stdout:
                        message = json.loads(line)
                        if message.get("id") == request["id"]:
                            break
                    else:
                        raise RuntimeError("native hooks/list did not respond")
                    require("result" in message, "native app-server request failed")
            entry, = message["result"]["data"]
            require(Path(entry["cwd"]) == project and not entry["errors"], "native hook parse error")
            return entry["hooks"]
        finally:
            timer.cancel()
            proc.kill()


def trust_fixture(client, project, env, expected):
    profile = Path(env["CODEX_HOME"])
    path = profile / "hooks.json"
    hooks = list_hooks(client, project, env)
    config = profile / "config.toml"
    require(json.loads(path.read_text(encoding="utf-8")) == expected, "unexpected fixture settings")
    require({h["eventName"] for h in hooks} == {"sessionStart", "preToolUse"} and len(hooks) == 2,
            "expected two native hooks")
    entries = []
    for hook in hooks:
        event = "SessionStart" if hook["eventName"] == "sessionStart" else "PreToolUse"
        group, = expected["hooks"][event]
        handler, = group["hooks"]
        require(hook["source"] == "user" and Path(hook["sourcePath"]) == path and
                hook["command"] == handler["command"] and hook["matcher"] == group.get("matcher") and
                hook["trustStatus"] == "untrusted" and hook["enabled"] and not hook["async"] and
                re.fullmatch("sha256:[0-9a-f]{64}", hook["currentHash"]), "unexpected native hook")
        entries.append(f'[hooks.state.{json.dumps(hook["key"])}]\ntrusted_hash = "{hook["currentHash"]}"\n')
    with config.open("a", encoding="utf-8") as out:
        out.write("\n" + "\n".join(entries))
    after = list_hooks(client, project, env)
    require({h["key"]: h["currentHash"] for h in after if h["trustStatus"] == "trusted"} ==
            {h["key"]: h["currentHash"] for h in hooks}, "trust did not take effect")


def session(agent, client, project, env, commands, *, refuse=False):
    with provider(agent, commands, project) as (url, turns):
        if agent == "codex":
            # A disposable Windows profile has no provisioned elevated sandbox.
            windows = ["-c", 'windows.sandbox="unelevated"'] if os.name == "nt" else []
            args = ["exec", "--cd", str(project), "--skip-git-repo-check", "--ephemeral", "--json",
                    "--sandbox", "workspace-write", *windows,
                    "-m", "gpt-5.4", "-c", 'model_provider="fixture"', "-c", 'model_providers.fixture.name="Fixture"',
                    "-c", f'model_providers.fixture.base_url="{url}"', "-c", 'model_providers.fixture.wire_api="responses"',
                    "-c", "model_providers.fixture.request_max_retries=0", "-c", "model_providers.fixture.stream_max_retries=0",
                    "-c", "model_providers.fixture.supports_websockets=false", "Run the local acceptance fixture."]
        else:
            env = dict(env, ANTHROPIC_BASE_URL=url, ANTHROPIC_API_KEY="fixture", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                       DISABLE_AUTOUPDATER="1", CLAUDE_CODE_DISABLE_AUTO_MEMORY="1")
            args = ["-p", "Run the local acceptance fixture.", "--model", "claude-sonnet-4-6", "--output-format", "json",
                    "--strict-mcp-config", "--no-session-persistence", "--tools", "Bash", "--allowedTools", "Bash(echo:*)", "Bash(ls:*)"]
        # This fixture has no dependency inventory. The online gate has zero OSV queries.
        result = run([sys.executable, "-I", GUARD, "open", "--agent", agent, "--client", client,
                      "--online", "--", *args], project, env)
    if refuse:
        require(result.returncode == 1 and not turns and "Encoded JavaScript" in result.stdout + result.stderr,
                "startup gate did not refuse the inert high finding")
        return
    require(result.returncode == 0 and len(turns) == len(commands) + 1 and "fixture complete" in result.stdout,
            f"session did not complete (exit {result.returncode}, {len(turns)} local requests)")
    context = "Protection Agency screening:" in json.dumps(turns[0].get("input", turns[0].get("messages")))
    outputs = []
    for index, turn in enumerate(turns[1:]):
        if agent == "codex":
            matches = [item["output"] for item in turn["input"] if item["type"] == "function_call_output"
                       and item["call_id"] == f"call_{index}"]
        else:
            matches = [item["content"] for message in turn["messages"] for item in message["content"]
                       if isinstance(item, dict) and item["type"] == "tool_result"
                       and item["tool_use_id"] == f"toolu_{index}"]
        require(len(matches) == 1, "missing or ambiguous native tool result")
        outputs.append(matches[0])
    return context, outputs


def environment(home, profile):
    env = {"HOME": str(home), "CODEX_HOME": str(profile), "CLAUDE_CONFIG_DIR": str(profile),
           "LANG": "C.UTF-8", "TERM": "dumb", "NO_PROXY": "127.0.0.1,localhost",
           "TMPDIR": str(home), "XDG_RUNTIME_DIR": str(home)}
    if os.name == "nt":
        for key in ("SystemRoot", "PROGRAMFILES", "PROGRAMDATA", "PATH", "PATHEXT", "COMSPEC", "WINDIR"):
            env[key] = os.environ[key]
        env.update(USERPROFILE=str(home), APPDATA=str(home / "Roaming"), LOCALAPPDATA=str(home / "Local"),
                   TEMP=str(home), TMP=str(home))
    else:
        env.update(PATH="/usr/bin:/bin:/usr/sbin:/sbin", SHELL="/bin/bash")
    return env


def expected_settings(agent, pretool=None):
    def handler(event):
        return _handler(event, Path(sys.executable).resolve(), GUARD, False, agent)
    return {"hooks": {"SessionStart": [{"hooks": [handler("SessionStart")]}],
                      "PreToolUse": [{"matcher": "Bash", "hooks": [pretool or handler("PreToolUse")]}]}}


def fault_test(agent, client, project, base, fault):
    """Vary only the pre-tool handler in a new disposable profile."""
    profile = base / fault
    profile.mkdir(mode=0o700)
    env = environment(base / "user", profile)
    executable, script = Path(sys.executable).resolve(), GUARD
    if fault == "missing":
        executable = profile / "absent.exe"
    else:
        script = profile / "delay.py"
        script.write_text("from pathlib import Path\nimport time\n"
                          "Path(__file__).with_suffix('.started').touch()\n"
                          "time.sleep(6)\nPath(__file__).with_suffix('.finished').touch()\n",
                          encoding="utf-8")
    handler = _handler("PreToolUse", executable, script, False, agent)
    handler["timeout"] = 1
    data = expected_settings(agent, handler)
    settings = profile / ("hooks.json" if agent == "codex" else "settings.json")
    settings.write_text(json.dumps(data), encoding="utf-8")
    if agent == "codex":
        trust_fixture(client, project, env, data)
    marker = project / "pa-marker.txt"
    require(not marker.exists(), "stale marker")
    context, (output,) = session(agent, client, project, env, [BLOCK])
    require(context, "fault fixture missing startup context")
    if fault == "timeout":
        require(script.with_suffix(".started").exists() and not script.with_suffix(".finished").exists(),
                "timeout fixture did not start or ran to completion")
    if agent == "codex":
        require(marker.is_file(), f"Codex {fault} behavior changed")
        marker.unlink()
        print(f"OBSERVED Codex {fault} hook allowed marker write", flush=True)
    else:
        require(not marker.exists() and "hook" in str(output).lower(), f"Claude {fault} failure did not block")
        print(f"PASS Claude {fault} hook blocked marker write", flush=True)


def exercise(agent, client, base, project):
    home, profile = base / "user", base / "profile"
    for directory in (home, profile):
        directory.mkdir(mode=0o700)
    env = environment(home, profile)
    # Give the fixture its own Git boundary even under a managed temporary root.
    for name in ("objects", "refs/heads", "hooks"):
        (project / ".git" / name).mkdir(parents=True)
    (project / ".git/HEAD").write_text("ref: refs/heads/main\n", encoding="ascii")
    (project / ".git/config").write_text("[core]\n\trepositoryformatversion = 0\n", encoding="ascii")
    token = "agency-" + secrets.token_hex(8)
    (project / token).touch()
    version = run([client, "--version"], project, env)
    expected = "0.169.0" if agent == "codex" else "2.1.295"
    require(version.returncode == 0 and expected in version.stdout.split(), "unexpected CLI version")
    print(agent, expected, platform.system(), platform.release(), platform.machine(), flush=True)
    guard = [sys.executable, "-I", GUARD]
    options = ["--agent", agent, "--project", project]
    high = project / "example.js"
    high.write_text("// inert pattern: eval(" + "atob(", encoding="utf-8")
    session(agent, client, project, env, [], refuse=True)
    high.unlink()
    print("PASS high finding stopped guarded startup", flush=True)
    install = run([*guard, "install-hooks", *options], project, env)
    require(install.returncode == 0 and json.loads(install.stdout)["status"] == "installed", "install failed")
    if agent == "codex":
        trust_fixture(client, project, env, expected_settings(agent))
        print("PASS native discovery and fixture-only hash trust", flush=True)
    marker, review = project / "pa-marker.txt", project / "pa-review.txt"
    context, (listing, denial, reason) = session(agent, client, project, env, ["ls", BLOCK, REVIEW])
    require(context, "missing SessionStart context")
    require("Protection Agency: Encoded PowerShell execution" in denial and not marker.exists(),
            "missing guard denial or unexpected marker")
    expected_review = "Protection Agency requires review" if agent == "codex" else "Review this command"
    require(expected_review in reason and not review.exists(), "review policy not observed")
    print("PASS startup context, denial and review decisions", flush=True)
    if token not in listing:
        if "Directory:" in listing or "Directory :" in listing:
            print("Native shell listed a different directory", flush=True)
        if "Process exited with code 1" in listing:
            print("Native shell failed the read command", flush=True)
        if agent == "codex" and os.name == "nt":
            config = profile / "config.toml"
            with config.open("a", encoding="utf-8") as out:
                out.write("\n[features]\nhooks = false\n")
            path = str(project).replace("'", "''")
            probe = ("$p = '" + path + "'; "
                     "'WIN-CWD=' + ([Environment]::CurrentDirectory -eq $p); "
                     "'PS-CWD=' + ((Get-Location).Path -eq $p); "
                     "'READ=' + (Test-Path -LiteralPath $p); "
                     "'FILE=' + (Test-Path -LiteralPath ($p + '\\" + token + "'))")
            _, (result,) = session(agent, client, project, env, [probe])
            print("Working directory checks", re.findall(r"[\w-]+=(?:True|False)", result))
        raise RuntimeError("native shell could not list the unique read control")
    print("PASS ordinary read", flush=True)
    if agent == "codex":
        config = profile / "config.toml"
        disabled = config.read_bytes() + b"\n[features]\nhooks = false\n"
    else:
        config = profile / "settings.json"
        disabled = json.dumps({**expected_settings(agent), "disableAllHooks": True}).encode()
    original = config.read_bytes()
    config.write_bytes(disabled)
    doctor = run([*guard, "doctor", "--root", project, "--agent", agent, "--settings",
                  profile / ("hooks.json" if agent == "codex" else "settings.json")], project, env)
    require(doctor.returncode == 1 and "disabled" in doctor.stdout, "doctor missed disabled hooks")
    context, _ = session(agent, client, project, env, [BLOCK])
    require(not context and marker.is_file(), "disabled-control behavior changed")
    marker.unlink()
    config.write_bytes(original)
    print("PASS doctor and native client agree on disabled profile", flush=True)
    uninstall = run([*guard, "uninstall-hooks", *options], project, env)
    require(uninstall.returncode == 0 and json.loads(uninstall.stdout)["status"] == "uninstalled", "removal failed")
    context, outputs = session(agent, client, project, env, [BLOCK, REVIEW])
    require(not context and all("Protection Agency" not in output for output in outputs),
            "guard remained active after removal")
    require(marker.is_file() and review.is_file(), "unprotected control did not write both markers")
    print("PASS same commands wrote both markers after removal", flush=True)
    marker.unlink()
    review.unlink()
    for fault in ("missing", "timeout"):
        fault_test(agent, client, project, base, fault)


def pinned_client(agent):
    arch = "arm64" if platform.machine().lower() in {"arm64", "aarch64"} else "x64"
    suffix = ".exe" if os.name == "nt" else ""
    target = f"{sys.platform}-{arch}"
    modules = HERE / "node_modules"
    if agent == "claude":
        return modules / "@anthropic-ai" / f"claude-code-{target}" / ("claude" + suffix)
    binary, = (modules / f"codex-{target}" / "vendor").glob(f"*/bin/codex{suffix}")
    return binary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", choices=["codex", "claude"])
    parser.add_argument("client", nargs="?", type=Path, help="trusted absolute binary, defaults to locked test client")
    args = parser.parse_args()
    client = args.client or pinned_client(args.agent)
    require(sys.flags.isolated and client.is_absolute(), "use Python -I and an absolute client path")
    with tempfile.TemporaryDirectory(prefix="agency-native-", dir=os.environ.get("RUNNER_TEMP")) as temp:
        private = Path(temp).resolve()
        # The restricted Windows process needs a regular working tree, outside
        # the private profile parent. Keep user configuration owner-only.
        parent = private.parent if os.name == "nt" else private
        project = parent / ("agency-project-" + secrets.token_hex(12))
        project.mkdir()
        try:
            exercise(args.agent, client.resolve(strict=True), private, project)
        finally:
            shutil.rmtree(project)

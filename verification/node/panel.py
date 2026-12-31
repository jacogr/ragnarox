# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Schedule process lifetimes only, then audit the stopped public Tiny archives."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import time

from lifecycle import ROOT, once, require
from listeners import layout

sys.path.insert(0, str(ROOT / "verification/storage"))
from restart import agreement, compare, inspect, read_stopped, summary


def prepare(binary, configs, runtime, *, epoch_offset=10):
    """Populate a new self-contained directory before starting the slot clock."""
    runtime.mkdir(mode=0o700)
    image = runtime / "ragnarox"
    shutil.copy(binary, image)
    commands = []
    overlay = runtime / "layout"
    # Every process has an independent exclusive writer and a fixed public identity.
    for index in range(6):
        data = runtime / str(index)
        data.mkdir(mode=0o700)
        config = runtime / f"{index}.rxn"
        shutil.copyfile(configs / config.name, config)
        once([image, "init", data, config], 0)
        commands.append([image, "run", data, config, "--loopback", overlay, "--mcp"])
    ports, payload = layout()
    epoch = int(time.time()) + epoch_offset
    overlay.write_bytes(payload + epoch.to_bytes(8, "little"))
    print(runtime, epoch, ports, flush=True)
    return commands, epoch


@contextmanager
def owner(command):
    """Keep process output outside the archive and require a clean signal stop."""
    runtime = command[0].parent
    with (runtime / f"{command[2].name}.err").open("ab") as errors, subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=errors, cwd=runtime, env={"PATH": ""}) as child:
        # Cleanup also runs when another owner fails its readiness check.
        try:
            yield child
            require(child.poll() is None, ("early exit", child.pid, child.returncode))
            child.send_signal(signal.SIGTERM)
            require(child.wait(timeout=5) == 0, ("unclean stop", child.pid))
        # Never leave a failed owner attached to a retained archive.
        finally:
            # Successful shutdown already reaped the process.
            if child.poll() is None:
                child.kill()


def ready(child):
    """Require the startup acknowledgement before starting a timed interval."""
    require(select.select([child.stdout], [], [], 5)[0], ("startup timeout", child.pid))
    require(child.stdout.readline() == b"ready\n", ("startup failed", child.pid))


def until(deadline, children):
    """Observe process exits without reading any live archive or choosing a block."""
    # Fail early if any scheduled owner exits during the observation window.
    while time.time() < deadline:
        require(all(p.poll() is None for p in children), "node stopped during interval")
        time.sleep(0.05)


def observe(runtime, epoch):
    """Run independent SDK checks on a fixed clock, with no control over node scheduling."""
    sdk = ROOT / "build/mcp-env/bin/python"
    logs = runtime / "observations"
    logs.mkdir()

    def sample(offset, name, count, *options):
        """Check exact ancestry and read intervals for each participating directory."""
        until(epoch + offset, [])
        script = "pressure" if name == "pressure" else "checkpoint"
        command = [sdk, "-B", ROOT / "verification/mcp" / f"{script}.py", runtime / "ragnarox"]
        command.extend(runtime / str(i) for i in range(count))
        command.extend(options)
        with (logs / f"{name}.json").open("xb") as out:
            subprocess.run(command, cwd=runtime, stdout=out, check=True, timeout=65)

    sample(10, "before", 6)
    require(time.time() < epoch + 16, "pre-outage sample ran late")
    sample(27, "offline", 5, "--before", logs / "before.json")
    require(time.time() < epoch + 34, "outage sample ran late")
    sample(38, "pressure", 1)
    sample(84, "recovered", 6, "--before", logs / "before.json", "--offline", logs / "offline.json")
    report = json.loads((logs / "recovered.json").read_bytes())
    require(report["checkpoint"]["slot"] == 11, "SDK did not observe common finality at slot 11")


def fork(runtime, commands, epoch):
    """Isolate the first scheduled proposer until the next fork has advanced."""
    with owner(commands[1]) as first:
        ready(first)
        until(epoch + 8.8, [first])
    shutil.copytree(runtime / "1", runtime / "alone")
    with ExitStack() as stack:
        owners = [stack.enter_context(owner(command)) for i, command in enumerate(commands) if i != 1]
        # Five peers start after slot one without its block.
        for child in owners:
            ready(child)
        until(epoch + 21, owners)
        owners.append(stack.enter_context(owner(commands[1])))
        ready(owners[-1])
        # Let voting drain after the last supported proposal at 66 seconds.
        until(epoch + 90, owners)


def verify_fork(runtime, nodes, level, result):
    """Compare the selected chain while preserving a local losing sibling."""
    isolated = inspect(read_stopped(runtime / "alone"), level, True)
    compare(isolated, nodes[1])
    require(result["slot"] == 11, "expected slot 11")
    anchor = result["finalized"]
    path = []
    history = nodes[0]["history"]
    # Recover the selected path independently of acceptance order.
    while anchor is not None:
        path.append(anchor)
        anchor = history[anchor]["parent"]
    require([history[h]["slot"] for h in reversed(path)] == [0, *range(2, 12)], "fork schedule")
    sibling = isolated["best"]
    require(isolated["history"][sibling]["slot"] == 1, "missing isolated proposal")
    require(isolated["history"][sibling]["parent"] == path[-1], "wrong sibling parent")
    # The other five owners must agree on every selected signed record.
    for node in nodes:
        require(node["best"] == result["finalized"], "best and finalized hashes")
        require(all(node["history"][h] == history[h] for h in path), "shared path")
        extra = set(node["history"]) - set(path)
        require(extra == ({sibling} if node["position"] == 1 else set()), "retained siblings")
    # The isolated prevote has no eligible CE 128 path for its sibling.
    for peer, missing in result["missing"].items():
        require(peer != 1 and missing == [[1, 1, 1]], "missing a vote on the selected chain")
    result["isolated"] = summary(isolated)
    return result


def run(runtime, commands, epoch, scenario):
    """Use fixed wall-clock outages independent of block or vote observations."""
    with ExitStack() as stack:
        owners = [stack.enter_context(owner(command)) for command in commands[:5]]
        with owner(commands[5]) as last:
            # Launch all six before waiting for any network work.
            for child in owners + [last]:
                ready(child)
            require(time.time() < epoch, "preroll exhausted")
            (runtime / "epoch").write_text(str(epoch))
            # The continuous case keeps all owners through the drain interval.
            if scenario == "continuous":
                until(epoch + 105, owners + [last])
                return
            until(epoch + 16, owners + [last])
        shutil.copytree(runtime / "5", runtime / "stopped")
        until(epoch + 34, owners)
        # Only a build with spaced suffix imports should hit this window.
        if scenario == "partial":
            with owner(commands[5]) as partial:
                ready(partial)
                until(time.time() + 0.85, owners + [partial])
            shutil.copytree(runtime / "5", runtime / "interrupted")
            until(epoch + 46, owners)
        owners.append(stack.enter_context(owner(commands[5])))
        ready(owners[-1])
        until(epoch + 105, owners)


def verify(runtime, scenario, level):
    """Compare signed safety history and the complete linear public Tiny branch."""
    def read(name):
        """Refuse an archive held by a live writer."""
        return inspect(read_stopped(runtime / name), level, True)

    nodes = [read(str(i)) for i in range(6)]
    result = agreement(nodes)
    # A fork can retain an extra signed proposal in the isolated archive.
    if scenario == "fork":
        return verify_fork(runtime, nodes, level, result)
    require(result["slot"] == 11 and result["best_slots"] == [11]*6, result)
    require(not result["missing"], result["missing"])
    # The normal schedule has no competing blocks or missing slots.
    for node in nodes:
        require(node["best"] == node["finalized"], "best is not finalized")
        require(node["history"] == nodes[0]["history"], "archive mismatch")
        require([v["slot"] for v in node["history"].values()] == list(range(12)), "slot coverage")
    result["nodes"] = [summary(node) for node in nodes]
    # The stopped validator retains its entire durable signing prefix.
    if scenario != "continuous":
        previous = read("stopped")
        require(previous["best"] == previous["finalized"], "unstable first stop")
        require(previous["history"][previous["best"]]["slot"] == 2, "wrong first stop")
        result["stopped"] = summary(previous)
        # A late stop after proof acceptance must fail this case.
        if scenario == "partial":
            middle = read("interrupted")
            compare(previous, middle)
            require(middle["finalized"] == previous["finalized"], "already finalized")
            require(middle["history"][middle["best"]]["slot"] == 3, "incomplete block recovery")
            require(middle["safety"] == previous["safety"], "safety changed before proof")
            previous = middle
            result["interrupted"] = summary(middle)
        compare(previous, nodes[5])
    return result


def main():
    """Keep all logs, inputs and databases for independent verification."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("configs", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--scenario", choices=("continuous", "restart", "partial", "fork"), default="restart")
    parser.add_argument("--level", choices=("0", "3"), default="3")
    args = parser.parse_args()
    runtime = args.runtime.resolve()
    commands, epoch = prepare(args.binary, args.configs, runtime)
    # Fork construction uses only the lifetimes of the six independent owners.
    if args.scenario == "fork":
        fork(runtime, commands, epoch)
    # The SDK client observes a fixed outage without affecting process scheduling.
    elif args.scenario == "restart":
        with ThreadPoolExecutor(max_workers=1) as pool:
            watcher = pool.submit(observe, runtime, epoch)
            run(runtime, commands, epoch, args.scenario)
            watcher.result()
    # Other scenarios use the same offline verifier with different stop times.
    else:
        run(runtime, commands, epoch, args.scenario)
    report = verify(runtime, args.scenario, args.level)
    (runtime / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["slot"], report["finalized"], report["root"])


# All process work requires the explicit CLI invocation.
if __name__ == "__main__":
    main()

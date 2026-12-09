"""Measure tunnel RTT while polling each node's preferred outer endpoint."""

import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

POLL = 0.2
WINDOW = 10
SAMPLES = 3 * WINDOW
RTT_MARGIN_MS = 5
CONFIRM_WINDOWS = 3
NODES = ("a", "b")


def status(hz, artifacts, node):
    socket = artifacts / f"hzd-{node}.sock"
    if not socket.exists():
        return {}
    result = subprocess.run(
        [hz, "status", "--json"],
        env={**os.environ, "HZD_SOCK_PATH": str(socket)},
        capture_output=True, text=True, timeout=2,
    )
    if result.returncode != 0:
        return {}
    peers = json.loads(result.stdout).get("peers") or []
    return next(iter(peers), {})


def observe(hz, artifacts):
    return {node: status(hz, artifacts, node) for node in NODES}


def ping(node, target, count):
    return subprocess.run(
        ["ip", "netns", "exec", f"hz-node-{node}", "ping", "-6", "-n",
         "-c", str(count), "-i", "0.2", "-W", "2", target],
        capture_output=True, text=True, timeout=15,
    )


def sample(node, target):
    result = ping(node, target, SAMPLES)
    replies = {
        int(seq): float(value)
        for seq, value in re.findall(r"icmp_seq=(\d+).*?time=([\d.]+) ms", result.stdout)
    }
    samples = list(replies.values())
    if not samples:
        raise RuntimeError(result.stdout + result.stderr)
    return {
        "received": len(samples),
        "loss": (SAMPLES - len(samples)) / SAMPLES,
        "median_ms": statistics.median(samples),
        "p95_ms": sorted(samples)[math.ceil(0.95 * len(samples)) - 1],
        "windows": [
            summarize_window([
                replies[seq]
                for seq in range(start, start + WINDOW)
                if seq in replies
            ])
            for start in range(1, SAMPLES + 1, WINDOW)
        ],
    }


def summarize_window(samples):
    return {
        "lost": WINDOW - len(samples),
        "median_ms": statistics.median(samples) if samples else None,
    }


def endpoint(peer):
    return peer.get("endpoint") if peer.get("path") == "direct" else None


def wan_packets():
    counts = {}
    for node, router in zip(NODES, (1, 2), strict=True):
        result = subprocess.check_output(
            ["ip", "netns", "exec", "hz-wan", "tc", "-j", "-s", "qdisc", "show", "dev",
             f"p-nat{router}"], text=True, timeout=2,
        )
        packets = {qdisc["handle"]: qdisc["packets"] for qdisc in json.loads(result)}
        counts[node] = {"ipv4": packets["10:"], "ipv6": packets["20:"]}
    return counts


def measure(hz, artifacts, v4_ms, v6_ms, mode):
    deadline = time.monotonic() + 90
    first_direct = {}
    candidates_at = None
    while time.monotonic() < deadline:
        peers = observe(hz, artifacts)
        now = time.monotonic()
        if candidates_at is None and all(p.get("endpoints") for p in peers.values()):
            candidates_at = now
        for node, peer in peers.items():
            if endpoint(peer):
                first_direct.setdefault(node, now)
        if candidates_at is not None and len(first_direct) == 2:
            break
        time.sleep(POLL)
    else:
        raise RuntimeError(f"Both peers did not reach Direct within 90 seconds: {peers}")

    # Give WireGuard traffic a chance to settle on the working endpoint.
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda node: ping(node, peers[node]["ipv6"], 15), NODES))
    before = wan_packets()
    observations = {node: [] for node in NODES}
    with ThreadPoolExecutor() as pool:
        samples = {node: pool.submit(sample, node, peers[node]["ipv6"]) for node in NODES}
        while True:
            for node, peer in observe(hz, artifacts).items():
                observations[node].append(endpoint(peer))
            if all(future.done() for future in samples.values()):
                break
            time.sleep(POLL)

    after = wan_packets()
    traffic = {
        node: {family: after[node][family] - before[node][family] for family in ("ipv4", "ipv6")}
        for node in NODES
    }
    directions = {}
    for node, future in samples.items():
        seen = observations[node]
        directions[node] = {
            **future.result(),
            "first_direct_ms_from_both_maps": round((first_direct[node] - candidates_at) * 1000),
            "endpoints": list(dict.fromkeys(seen)),
            "observed_changes": sum(left != right for left, right in zip(seen, seen[1:])),
        }
        if mode != "auto" and (
            None in seen or traffic[node][mode] < directions[node]["received"]
        ):
            raise RuntimeError(f"{node} did not carry samples on {mode}: {seen}, {traffic[node]}")
    return {
        "mode": mode,
        "one_way_delay_ms": {"ipv4": int(v4_ms), "ipv6": int(v6_ms)},
        "samples_per_direction": SAMPLES,
        "poll_interval_s": POLL,
        "wan_peer_udp_packets": traffic,
        "directions": directions,
    }


def preferred_family(ipv4, ipv6):
    if ipv4["lost"] != ipv6["lost"]:
        return "ipv4" if ipv4["lost"] < ipv6["lost"] else "ipv6"
    if ipv4["median_ms"] is None:
        return None
    return "ipv4" if ipv4["median_ms"] + RTT_MARGIN_MS < ipv6["median_ms"] else "ipv6"


def replay(windows, current="ipv6"):
    """Replay consecutive measured windows through the experimental selector."""
    pending = 0
    switches = 0
    for ipv4, ipv6 in windows:
        preferred = preferred_family(ipv4, ipv6)
        if preferred is None or preferred == current:
            pending = 0
            continue
        pending += 1
        if pending == CONFIRM_WINDOWS:
            current = preferred
            switches += 1
            pending = 0
    return {"selected_family": current, "switches": switches}


def compare(v4_path, v6_path):
    ipv4, ipv6 = [json.loads(Path(path).read_text()) for path in (v4_path, v6_path)]
    if (ipv4["mode"], ipv6["mode"]) != ("ipv4", "ipv6"):
        raise ValueError("Expected measurements for ipv4 and ipv6, in that order")
    if ipv4["one_way_delay_ms"] != ipv6["one_way_delay_ms"]:
        raise ValueError("Measurements must use the same injected delays")
    return {
        node: replay(zip(
            ipv4["directions"][node]["windows"],
            ipv6["directions"][node]["windows"],
            strict=True,
        ))
        for node in NODES
    }


if __name__ == "__main__":
    if sys.argv[1] == "compare":
        result = compare(*sys.argv[2:])
    else:
        hz, directory, ipv4, ipv6, mode = sys.argv[1:]
        result = measure(hz, Path(directory), ipv4, ipv6, mode)
    print(json.dumps(result, indent=2))

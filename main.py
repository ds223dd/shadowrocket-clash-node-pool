#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FoxDetector -> sing-box real tests -> Shadowrocket and Clash subscriptions."""
import base64
import copy
import hashlib
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
OUT = ROOT / "output"
STATE_FILE = DATA / "batch-state.json"
REPORT_FILE = OUT / "test-report.json"
SR_FILE = OUT / "shadowrocket.txt"
CLASH_FILE = OUT / "clash.yaml"

SOURCE_URL = "https://sub.foxdetector.com/en/top500/sing-box.json"
SUPPORTED = {"shadowsocks", "vmess", "vless", "trojan", "hysteria2", "tuic"}
BATCH_SIZE = 200
WORKERS = 20
TEST_TIMEOUT = 15
TEST_URL = "https://www.cloudflare.com/cdn-cgi/trace"
USER_AGENT = "Mozilla/5.0 node-pool-check/1.0"

def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return copy.deepcopy(default)

def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)

def fetch_source():
    request = urllib.request.Request(SOURCE_URL, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=45) as response:
        data = json.loads(response.read().decode("utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("outbounds"), list):
        raise RuntimeError("FoxDetector 返回的不是有效 sing-box JSON")
    return data

def extract_nodes(config):
    nodes = {}
    for item in config["outbounds"]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type", "")).lower()
        if kind not in SUPPORTED or not item.get("tag"):
            continue
        node = copy.deepcopy(item)
        key_data = {k: v for k, v in node.items() if k != "tag"}
        key = hashlib.sha256(
            json.dumps(key_data, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        nodes.setdefault(key, node)
    return nodes

def get_free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def test_node(node):
    port = get_free_port()
    test_outbound = copy.deepcopy(node)
    test_outbound["tag"] = "tested-node"
    config = {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "mixed", "tag": "local-in",
            "listen": "127.0.0.1", "listen_port": port
        }],
        "outbounds": [
            test_outbound,
            {"type": "direct", "tag": "direct"}
        ],
        "route": {"final": "tested-node"}
    }
    with tempfile.TemporaryDirectory(prefix="node-check-") as folder:
        config_path = Path(folder) / "config.json"
        config_path.write_text(json.dumps(config, ensure_ascii=False), encoding="utf-8")
        process = None
        started = time.monotonic()
        try:
            process = subprocess.Popen(
                ["sing-box", "run", "-c", str(config_path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            time.sleep(1)
            if process.poll() is not None:
                return {"ok": False, "latency_ms": None, "error": "sing-box 启动失败"}
            result = subprocess.run(
                [
                    "curl", "-sS", "-L", "--max-time", str(TEST_TIMEOUT),
                    "--proxy", f"socks5h://127.0.0.1:{port}",
                    "-A", USER_AGENT, TEST_URL,
                    "-o", os.devnull, "-w", "%{http_code}"
                ],
                capture_output=True, text=True
            )
            status = (result.stdout or "").strip()
            ok = result.returncode == 0 and status.startswith("2")
            return {
                "ok": ok,
                "latency_ms": round((time.monotonic() - started) * 1000) if ok else None,
                "http_status": status,
                "error": None if ok else (result.stderr or f"HTTP {status}")[:250]
            }
        except Exception as exc:
            return {"ok": False, "latency_ms": None, "error": str(exc)[:250]}
        finally:
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()

def parts(node):
    return str(node.get("server", "")), int(node.get("server_port", 0) or 0)

def tls_info(node):
    value = node.get("tls") or {}
    return value if isinstance(value, dict) else {}

def shadowrocket_link(node):
    kind = node.get("type")
    host, port = parts(node)
    if not host or not port:
        return None
    tag = urllib.parse.quote(str(node.get("tag", "node")), safe="")
    tls = tls_info(node)
    sni = tls.get("server_name", "")

    if kind == "shadowsocks":
        method, password = node.get("method"), node.get("password")
        if not method or password is None:
            return None
        raw = f"{method}:{password}@{host}:{port}".encode()
        token = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        return f"ss://{token}#{tag}"

    if kind == "vmess":
        transport = node.get("transport") or {}
        vmess = {
            "v": "2", "ps": str(node.get("tag", "node")),
            "add": host, "port": str(port), "id": node.get("uuid", ""),
            "aid": str(node.get("alter_id", 0)),
            "scy": node.get("security", "auto"),
            "net": transport.get("type", "tcp"),
            "tls": "tls" if tls.get("enabled") else "",
            "sni": sni
        }
        token = base64.b64encode(json.dumps(vmess, separators=(",", ":")).encode()).decode()
        return f"vmess://{token}"

    if kind == "vless":
        uid = node.get("uuid")
        if not uid:
            return None
        params = {}
        if tls.get("enabled"):
            params["security"] = "tls"
            if sni:
                params["sni"] = sni
            reality = tls.get("reality") or {}
            if reality.get("public_key"):
                params["security"] = "reality"
                params["pbk"] = reality["public_key"]
            if reality.get("short_id"):
                params["sid"] = reality["short_id"]
        transport = node.get("transport") or {}
        net = transport.get("type", "tcp")
        if net != "tcp":
            params["type"] = net
            if transport.get("path"):
                params["path"] = transport["path"]
            headers = transport.get("headers") or {}
            if headers.get("Host"):
                params["host"] = headers["Host"]
        if node.get("flow"):
            params["flow"] = node["flow"]
        query = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        return f"vless://{urllib.parse.quote(str(uid), safe='')}@{host}:{port}?{query}#{tag}"

    if kind == "trojan":
        password = node.get("password")
        if password is None:
            return None
        params = {"sni": sni} if sni else {}
        transport = node.get("transport") or {}
        if transport.get("type") and transport["type"] != "tcp":
            params["type"] = transport["type"]
            if transport.get("path"):
                params["path"] = transport["path"]
        return f"trojan://{urllib.parse.quote(str(password), safe='')}@{host}:{port}?{urllib.parse.urlencode(params)}#{tag}"

    if kind == "hysteria2":
        password = node.get("password")
        if password is None:
            return None
        params = {"sni": sni} if sni else {}
        obfs = node.get("obfs") or {}
        if isinstance(obfs, dict) and obfs.get("type"):
            params["obfs"] = obfs["type"]
            if obfs.get("password"):
                params["obfs-password"] = obfs["password"]
        return f"hysteria2://{urllib.parse.quote(str(password), safe='')}@{host}:{port}?{urllib.parse.urlencode(params)}#{tag}"

    if kind == "tuic":
        uid, password = node.get("uuid"), node.get("password")
        if not uid or password is None:
            return None
        params = {"congestion_control": node.get("congestion_control", "bbr")}
        if sni:
            params["sni"] = sni
        return f"tuic://{urllib.parse.quote(str(uid), safe='')}:{urllib.parse.quote(str(password), safe='')}@{host}:{port}?{urllib.parse.urlencode(params)}#{tag}"

    return None

def clash_proxy(node):
    kind = node.get("type")
    host, port = parts(node)
    if not host or not port:
        return None
    tls = tls_info(node)
    proxy = {"name": str(node.get("tag", f"{kind}-{host}")), "server": host, "port": port}

    if kind == "shadowsocks":
        proxy.update({"type": "ss", "cipher": node.get("method"), "password": node.get("password")})
        if node.get("plugin"):
            proxy["plugin"] = node["plugin"]
            if node.get("plugin_opts"):
                proxy["plugin-opts"] = node["plugin_opts"]
    elif kind == "vmess":
        transport = node.get("transport") or {}
        proxy.update({
            "type": "vmess", "uuid": node.get("uuid"),
            "alterId": node.get("alter_id", 0),
            "cipher": node.get("security", "auto"),
            "network": transport.get("type", "tcp")
        })
        if tls.get("enabled"):
            proxy["tls"] = True
            if tls.get("server_name"):
                proxy["servername"] = tls["server_name"]
    elif kind == "vless":
        transport = node.get("transport") or {}
        proxy.update({
            "type": "vless", "uuid": node.get("uuid"),
            "network": transport.get("type", "tcp")
        })
        if node.get("flow"):
            proxy["flow"] = node["flow"]
        if tls.get("enabled"):
            proxy["tls"] = True
            if tls.get("server_name"):
                proxy["servername"] = tls["server_name"]
            reality = tls.get("reality") or {}
            if reality.get("public_key"):
                proxy["reality-opts"] = {
                    "public-key": reality["public_key"],
                    "short-id": reality.get("short_id", "")
                }
    elif kind == "trojan":
        proxy.update({
            "type": "trojan", "password": node.get("password"),
            "sni": tls.get("server_name", host), "tls": True
        })
    elif kind == "hysteria2":
        proxy.update({
            "type": "hysteria2", "password": node.get("password"),
            "sni": tls.get("server_name", host)
        })
        obfs = node.get("obfs") or {}
        if isinstance(obfs, dict) and obfs.get("type"):
            proxy["obfs"] = obfs["type"]
            if obfs.get("password"):
                proxy["obfs-password"] = obfs["password"]
    elif kind == "tuic":
        proxy.update({
            "type": "tuic", "uuid": node.get("uuid"),
            "password": node.get("password"),
            "congestion-controller": node.get("congestion_control", "bbr"),
            "udp-relay-mode": node.get("udp_relay_mode", "native")
        })
        if tls.get("server_name"):
            proxy["sni"] = tls["server_name"]
    else:
        return None

    return {key: value for key, value in proxy.items() if value is not None}

def write_subscriptions(successful_nodes):
    sr_lines, clash_nodes = [], []
    for node in successful_nodes.values():
        link = shadowrocket_link(node)
        proxy = clash_proxy(node)
        if link:
            sr_lines.append(link)
        if proxy:
            clash_nodes.append(proxy)

    if not sr_lines or not clash_nodes:
        raise RuntimeError(
            "订阅生成失败：成功节点转换后为空。"
            f"Shadowrocket={len(sr_lines)}, Clash={len(clash_nodes)}"
        )

    OUT.mkdir(parents=True, exist_ok=True)
    SR_FILE.write_text("\n".join(sorted(set(sr_lines))) + "\n", encoding="utf-8")
    names = [item["name"] for item in clash_nodes]
    clash_doc = {
        "proxies": clash_nodes,
        "proxy-groups": [{
            "name": "自动选择", "type": "select",
            "proxies": names + ["DIRECT"]
        }],
        "rules": ["MATCH,自动选择"]
    }
    CLASH_FILE.write_text(
        yaml.safe_dump(clash_doc, allow_unicode=True, sort_keys=False),
        encoding="utf-8"
    )
    return len(set(sr_lines)), len(clash_nodes)

def main():
    if not shutil.which("sing-box"):
        raise RuntimeError("环境中没有 sing-box")
    if not shutil.which("curl"):
        raise RuntimeError("环境中没有 curl")

    DATA.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)

    nodes = extract_nodes(fetch_source())
    if not nodes:
        raise RuntimeError("FoxDetector 没有提供可处理的节点")

    state = load_json(STATE_FILE, {"keys": [], "cursor": 0, "successful": {}})
    keys = state.get("keys") or []
    cursor = int(state.get("cursor", 0))
    successful = state.get("successful") or {}

    if not keys:
        keys = list(nodes.keys())
        cursor = 0
        successful = {}

    batch = keys[cursor:cursor + BATCH_SIZE]
    results = {}

    def run_one(key):
        node = nodes.get(key)
        if node is None:
            return key, {"ok": False, "latency_ms": None, "error": "source node missing"}
        return key, test_node(node)

    with ThreadPoolExecutor(max_workers=WORKERS) as executor:
        futures = [executor.submit(run_one, key) for key in batch]
        for future in as_completed(futures):
            key, result = future.result()
            results[key] = result
            if result["ok"] and key in nodes:
                successful[key] = nodes[key]

    tested = len(results)
    passed = sum(1 for item in results.values() if item["ok"])
    failed = tested - passed
    cursor += len(batch)
    round_completed = cursor >= len(keys)

    sr_count = clash_count = 0
    if successful:
        sr_count, clash_count = write_subscriptions(successful)
    else:
        SR_FILE.write_text("", encoding="utf-8")
        CLASH_FILE.write_text(
            yaml.safe_dump({"proxies": [], "proxy-groups": [], "rules": []}, sort_keys=False),
            encoding="utf-8"
        )

    report = {
        "source": SOURCE_URL,
        "source_unique_nodes": len(nodes),
        "batch_size": len(batch),
        "batch_tested": tested,
        "batch_success": passed,
        "batch_failed": failed,
        "round_completed": round_completed,
        "round_progress": f"{min(cursor, len(keys))}/{len(keys)}",
        "successful_nodes_accumulated_this_round": len(successful),
        "shadowrocket_subscription_nodes": sr_count,
        "clash_subscription_nodes": clash_count
    }
    save_json(REPORT_FILE, report)

    if round_completed:
        save_json(STATE_FILE, {"keys": [], "cursor": 0, "successful": {}})
    else:
        save_json(STATE_FILE, {
            "keys": keys, "cursor": cursor, "successful": successful
        })

    print(json.dumps(report, ensure_ascii=False, indent=2))
    if not successful:
        raise RuntimeError("本批及本轮累计没有成功节点，订阅为空")
    if sr_count == 0 or clash_count == 0:
        raise RuntimeError("至少一种订阅没有生成节点")

if __name__ == "__main__":
    main()


import os
import json
import time
import base64
import hashlib
import subprocess
import tempfile
import urllib.request
from pathlib import Path
from datetime import datetime, timezone

SOURCE_URL = "https://sub.foxdetector.com/en/top500/sing-box.json"
SING_BOX = os.getenv("SING_BOX", "sing-box")
HISTORY_FILE = Path("data/node-history.json")
REPORT_FILE = Path("output/test-report.json")
SHADOWROCKET_FILE = Path("output/shadowrocket.txt")
CLASH_FILE = Path("output/clash.yaml")

TEST_URL = "https://www.cloudflare.com/cdn-cgi/trace"
TEST_TIMEOUT = 15
STABLE_SUCCESS_ROUNDS = 3
FAILED_ROUNDS_TO_REMOVE = 3
PORT = 20808

SUPPORTED = {
    "shadowsocks", "vmess", "vless", "trojan",
    "hysteria2", "tuic"
}
GROUP_TYPES = {"selector", "urltest", "url-test", "direct", "block", "dns"}

def now():
    return datetime.now(timezone.utc).isoformat()

def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default

def fetch_source():
    req = urllib.request.Request(
        SOURCE_URL,
        headers={"User-Agent": "C-Node-Pool/1.0"}
    )
    with urllib.request.urlopen(req, timeout=30) as response:
        return json.loads(response.read().decode("utf-8"))

def extract_nodes(config):
    nodes = []
    for item in config.get("outbounds", []):
        if not isinstance(item, dict):
            continue
        if item.get("type") not in SUPPORTED:
            continue
        if not item.get("tag"):
            continue
        nodes.append(item)
    return nodes

def node_id(node):
    # 不把密码等敏感字段写入历史记录
    stable = {
        k: v for k, v in node.items()
        if k not in {"tag", "password", "uuid", "private_key"}
    }
    stable["type"] = node.get("type")
    stable["server"] = node.get("server")
    stable["server_port"] = node.get("server_port")
    stable["tag"] = node.get("tag")
    raw = json.dumps(stable, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()

def deduplicate(nodes):
    result = {}
    for node in nodes:
        result.setdefault(node_id(node), node)
    return result

def make_test_config(all_outbounds, selected_tag):
    # 保留原始出站配置，以便节点引用其他出站时仍能解析
    return {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "mixed",
            "tag": "test-in",
            "listen": "127.0.0.1",
            "listen_port": PORT
        }],
        "outbounds": all_outbounds,
        "route": {"final": selected_tag}
    }

def test_node(all_outbounds, node):
    cfg = make_test_config(all_outbounds, node["tag"])
    with tempfile.TemporaryDirectory() as temp:
        config_path = Path(temp) / "config.json"
        config_path.write_text(
            json.dumps(cfg, ensure_ascii=False),
            encoding="utf-8"
        )

        process = subprocess.Popen(
            [SING_BOX, "run", "-c", str(config_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        try:
            time.sleep(1.5)
            if process.poll() is not None:
                return False, None, "sing-box启动失败"

            start = time.monotonic()
            result = subprocess.run(
                [
                    "curl", "-sS", "-L",
                    "--proxy", f"http://127.0.0.1:{PORT}",
                    "--connect-timeout", "8",
                    "--max-time", str(TEST_TIMEOUT),
                    TEST_URL
                ],
                capture_output=True,
                text=True,
                timeout=TEST_TIMEOUT + 3
            )
            latency = round((time.monotonic() - start) * 1000)

            if result.returncode == 0 and "ip=" in result.stdout:
                return True, latency, None

            error = (result.stderr or "HTTPS访问失败")[:300]
            return False, latency, error

        except Exception as exc:
            return False, None, str(exc)[:300]
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()

def b64(text):
    return base64.b64encode(text.encode()).decode()

def quote(value):
    from urllib.parse import quote as urlquote
    return urlquote(str(value), safe="")

def to_shadowrocket(node):
    typ = node.get("type")
    server = node.get("server")
    port = node.get("server_port")
    tag = quote(node.get("tag", "node"))

    if not server or not port:
        return None

    if typ == "trojan":
        return (
            f"trojan://{quote(node.get('password',''))}@{server}:{port}"
            f"?sni={quote(node.get('tls',{}).get('server_name',''))}#{tag}"
        )

    if typ == "vless":
        tls = node.get("tls", {})
        query = f"encryption=none&security={'tls' if tls.get('enabled') else 'none'}"
        if tls.get("server_name"):
            query += f"&sni={quote(tls['server_name'])}"
        return (
            f"vless://{node.get('uuid','')}@{server}:{port}"
            f"?{query}#{tag}"
        )

    if typ == "shadowsocks":
        method = node.get("method", "")
        password = node.get("password", "")
        userinfo = b64(f"{method}:{password}")
        return f"ss://{userinfo}@{server}:{port}#{tag}"

    if typ == "vmess":
        obj = {
            "v": "2",
            "ps": node.get("tag", "node"),
            "add": server,
            "port": str(port),
            "id": node.get("uuid", ""),
            "aid": str(node.get("alter_id", 0)),
            "scy": node.get("security", "auto"),
            "net": node.get("transport", {}).get("type", "tcp"),
            "tls": "tls" if node.get("tls", {}).get("enabled") else "",
            "sni": node.get("tls", {}).get("server_name", "")
        }
        return "vmess://" + b64(json.dumps(obj, separators=(",", ":")))

    if typ == "hysteria2":
        return (
            f"hysteria2://{quote(node.get('password',''))}@{server}:{port}"
            f"?sni={quote(node.get('tls',{}).get('server_name',''))}#{tag}"
        )

    if typ == "tuic":
        return (
            f"tuic://{node.get('uuid','')}:{quote(node.get('password',''))}"
            f"@{server}:{port}#{tag}"
        )

    return None

def to_clash(node):
    typ = node.get("type")
    item = {
        "name": node.get("tag", "node"),
        "type": typ,
        "server": node.get("server"),
        "port": node.get("server_port")
    }

    if typ == "shadowsocks":
        item.update({
            "cipher": node.get("method"),
            "password": node.get("password")
        })
    elif typ in {"vmess", "vless"}:
        item["uuid"] = node.get("uuid")
        if typ == "vmess":
            item["alterId"] = node.get("alter_id", 0)
            item["cipher"] = node.get("security", "auto")
    elif typ == "trojan":
        item["password"] = node.get("password")
    elif typ == "hysteria2":
        item["password"] = node.get("password")
    elif typ == "tuic":
        item["uuid"] = node.get("uuid")
        item["password"] = node.get("password")

    tls = node.get("tls", {})
    if tls.get("enabled"):
        item["tls"] = True
        if tls.get("server_name"):
            item["servername"] = tls["server_name"]
        if tls.get("insecure"):
            item["skip-cert-verify"] = True

    return item

def main():
    for path in [HISTORY_FILE, REPORT_FILE,
                 SHADOWROCKET_FILE, CLASH_FILE]:
        path.parent.mkdir(parents=True, exist_ok=True)

    source = fetch_source()
    nodes = extract_nodes(source)
    unique = deduplicate(nodes)

    history = read_json(HISTORY_FILE, {})
    report = {
        "time": now(),
        "source": SOURCE_URL,
        "source_nodes": len(nodes),
        "unique_nodes": len(unique),
        "tested": 0,
        "success": 0,
        "failed": 0,
        "results": []
    }

    stable_nodes = []

    for key, node in unique.items():
        history.setdefault(key, {
            "tag": node.get("tag"),
            "success_streak": 0,
            "failure_streak": 0,
            "stable": False,
            "last_seen": None
        })

        record = history[key]
        record["tag"] = node.get("tag")
        record["last_seen"] = now()

        ok, latency, error = test_node(
            source.get("outbounds", []), node
        )

        report["tested"] += 1
        if ok:
            report["success"] += 1
            record["success_streak"] += 1
            record["failure_streak"] = 0
            if record["success_streak"] >= STABLE_SUCCESS_ROUNDS:
                record["stable"] = True
        else:
            report["failed"] += 1
            record["failure_streak"] += 1
            record["success_streak"] = 0
            if record["failure_streak"] >= FAILED_ROUNDS_TO_REMOVE:
                record["stable"] = False

        report["results"].append({
            "id": key,
            "tag": node.get("tag"),
            "type": node.get("type"),
            "success": ok,
            "latency_ms": latency,
            "error": error
        })

        if record["stable"] and ok:
            stable_nodes.append(node)

    # 删除长期未在来源中出现的历史条目不做自动处理，保留历史
    HISTORY_FILE.write_text(
        json.dumps(history, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )
    REPORT_FILE.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

    sr_lines = []
    clash_nodes = []

    for node in stable_nodes:
        link = to_shadowrocket(node)
        if link:
            sr_lines.append(link)
        clash_nodes.append(to_clash(node))

    SHADOWROCKET_FILE.write_text(
        "\n".join(sr_lines) + ("\n" if sr_lines else ""),
        encoding="utf-8"
    )

    try:
        import yaml
        clash_doc = {
            "proxies": clash_nodes,
            "proxy-groups": [{
                "name": "自动选择",
                "type": "select",
                "proxies": [x["name"] for x in clash_nodes]
            }],
            "rules": ["MATCH,自动选择"]
        }
        CLASH_FILE.write_text(
            yaml.safe_dump(
                clash_doc, allow_unicode=True, sort_keys=False
            ),
            encoding="utf-8"
        )
    except ImportError:
        print("缺少 PyYAML，未生成 Clash 文件")

    print(json.dumps({
        "tested": report["tested"],
        "success": report["success"],
        "failed": report["failed"],
        "stable": len(stable_nodes),
        "shadowrocket_lines": len(sr_lines)
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()

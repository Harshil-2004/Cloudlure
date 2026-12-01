"""
parsers.py — 4-Layer Honeypot & CloudTrail Log Parsers + Fast SSH Sync
=======================================================================
Matches the exact schema and function contracts required by app.py.
Uses a single compressed SSH tar stream with atomic (.tmp) extraction,
syncs and parses both active and daily-rotated Cowrie logs (cowrie.json*),
extracts usernames + passwords across Web and Cowrie layers, and combines
CloudTrail LookupEvents + parallel S3 Trail Data Events for Layer 4.
"""

from __future__ import annotations

import glob
import gzip
import json
import os
import re
import subprocess
import tarfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import boto3
import pandas as pd
from botocore.exceptions import ClientError, NoCredentialsError

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────
EC2_HOST = "ubuntu@98.95.139.13"
SSH_KEY = os.path.expanduser(r"C:\Users\barot\Downloads\honeypot-key.pem")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
TRAIL_S3_BUCKET = "aws-cloudtrail-logs-463984225062-47ecb693"

REMOTE_PATHS = {
    "portscan": "/var/log/hp_scan.log",
    "web": "/opt/web-honeypot/web.log",
    "cowrie": "/home/cowrie/cowrie/var/log/cowrie/cowrie.json",
}

LOCAL_PATHS = {
    "portscan": os.path.join(LOG_DIR, "portscan.log"),
    "web": os.path.join(LOG_DIR, "web.log"),
    "cowrie": os.path.join(LOG_DIR, "cowrie.json"),
}


# ─────────────────────────────────────────────────────────────────────────────
# 1. EC2 Log Sync via Single Compressed SSH Stream (Fast + Atomic)
# ─────────────────────────────────────────────────────────────────────────────
def sync_ec2_logs() -> str:
    """
    Pulls all honeypot logs (including daily-rotated cowrie.json* files) in a
    SINGLE compressed SSH connection using sudo + tar, extracting atomically.
    """
    os.makedirs(LOG_DIR, exist_ok=True)
    if not os.path.exists(SSH_KEY):
        return "Cached Local Logs"

    temp_tar = os.path.join(LOG_DIR, ".sync_bundle.tar.gz")
    if os.path.exists(temp_tar):
        try:
            os.remove(temp_tar)
        except OSError:
            pass

    remote_cmd = (
        "sudo bash -c 'cd / && tar -czf - --ignore-failed-read "
        "var/log/hp_scan.log opt/web-honeypot/web.log "
        "home/cowrie/cowrie/var/log/cowrie/cowrie.json*' 2>/dev/null"
    )
    arc_map = {
        "var/log/hp_scan.log": LOCAL_PATHS["portscan"],
        "opt/web-honeypot/web.log": LOCAL_PATHS["web"],
    }

    synced_any = False
    try:
        with open(temp_tar, "wb") as out_f:
            res = subprocess.run(
                [
                    "ssh",
                    "-C",
                    "-i", SSH_KEY,
                    "-o", "StrictHostKeyChecking=no",
                    "-o", "ConnectTimeout=5",
                    EC2_HOST,
                    remote_cmd,
                ],
                timeout=15,
                stdout=out_f,
                stderr=subprocess.DEVNULL,
                check=False,
            )

        if res.returncode in (0, 1) and os.path.exists(temp_tar) and os.path.getsize(temp_tar) > 0:
            with tarfile.open(temp_tar, "r:gz") as tf:
                for member in tf.getmembers():
                    clean_name = member.name.lstrip("./")
                    if not member.isfile() or member.size == 0:
                        continue

                    final_dest = None
                    if clean_name in arc_map:
                        final_dest = arc_map[clean_name]
                    elif clean_name.startswith("home/cowrie/cowrie/var/log/cowrie/cowrie.json"):
                        final_dest = os.path.join(LOG_DIR, os.path.basename(clean_name))

                    if final_dest:
                        extracted = tf.extractfile(member)
                        if extracted:
                            tmp_file = final_dest + ".tmp"
                            with open(tmp_file, "wb") as f_out:
                                f_out.write(extracted.read())
                            os.replace(tmp_file, final_dest)
                            synced_any = True
    except Exception:
        pass
    finally:
        if os.path.exists(temp_tar):
            try:
                os.remove(temp_tar)
            except OSError:
                pass

    return "Live EC2 Sync" if synced_any else "Cached Local Logs"

# ─────────────────────────────────────────────────────────────────────────────
# 2. Layer 1 Parser — Network TCP SYN Port-Scan Logs (iptables / hp_scan.log)
# ─────────────────────────────────────────────────────────────────────────────
def parse_portscan_log(filepath: str) -> pd.DataFrame:
    cols = ["timestamp", "layer", "src_ip", "dst_port", "event_type", "target", "detail"]
    if not os.path.exists(filepath):
        return pd.DataFrame(columns=cols)

    records = []
    current_year = datetime.now(timezone.utc).year
    src_re = re.compile(r"SRC=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)")
    dpt_re = re.compile(r"DPT=([0-9]+)")
    iso_re = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s]*)")
    sys_re = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})")

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if "HP_SCAN:" not in line:
                continue
            src_m = src_re.search(line)
            dpt_m = dpt_re.search(line)
            if not src_m:
                continue

            src_ip = src_m.group(1)
            dst_port = int(dpt_m.group(1)) if dpt_m else 0

            ts = pd.NaT
            iso_m = iso_re.match(line)
            if iso_m:
                ts = pd.to_datetime(iso_m.group(1), errors="coerce", utc=True)
            else:
                sys_m = sys_re.match(line)
                if sys_m:
                    ts = pd.to_datetime(f"{current_year} {sys_m.group(1)}", errors="coerce", utc=True)

            records.append({
                "timestamp": ts,
                "layer": "1. Network Layer (TCP SYN)",
                "src_ip": src_ip,
                "dst_port": dst_port,
                "event_type": "tcp_syn",
                "target": f"Port {dst_port}",
                "detail": f"TCP SYN probe to destination port {dst_port}",
            })

    return pd.DataFrame(records, columns=cols)


# ─────────────────────────────────────────────────────────────────────────────
# 3. Layer 2 Parser — Web Application Honeypot (Nginx + Python HTTP)
# ─────────────────────────────────────────────────────────────────────────────
def parse_web_log(filepath: str) -> pd.DataFrame:
    cols = ["timestamp", "layer", "src_ip", "path", "username", "password", "event_type", "target", "detail"]
    if not os.path.exists(filepath):
        return pd.DataFrame(columns=cols)

    records = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            src_ip = data.get("src_ip") or data.get("client_ip") or "unknown"
            event_type = data.get("event", "http_request")
            method = data.get("method") or ("POST" if event_type == "login_attempt" else "GET")
            path = data.get("path", "/")

            nested = data.get("body") if isinstance(data.get("body"), dict) else (
                data.get("data") if isinstance(data.get("data"), dict) else {}
            )
            username = str(
                data.get("username") or data.get("user")
                or nested.get("username") or nested.get("user") or ""
            )
            password = str(
                data.get("password") or data.get("pass") or data.get("pwd")
                or nested.get("password") or nested.get("pass") or nested.get("pwd") or ""
            )

            cred_parts = []
            if username:
                cred_parts.append(f"user: {username}")
            if password:
                cred_parts.append(f"pass: {password}")
            elif event_type == "login_attempt":
                cred_parts.append("pass: [not captured]")

            cred_suffix = f" ({', '.join(cred_parts)})" if cred_parts else ""
            detail = f"{method} {path}{cred_suffix}"

            records.append({
                "timestamp": pd.to_datetime(data.get("timestamp"), errors="coerce", utc=True),
                "layer": "2. Web Layer (Port 80)",
                "src_ip": src_ip,
                "path": path,
                "username": username,
                "password": password,
                "event_type": event_type,
                "target": path,
                "detail": detail,
            })

    return pd.DataFrame(records, columns=cols)


# ─────────────────────────────────────────────────────────────────────────────
# 4. Layer 3 Parser — Cowrie SSH Honeypot (Port 2222 — All Rotated Files)
# ─────────────────────────────────────────────────────────────────────────────
def parse_cowrie_log(filepath: str) -> pd.DataFrame:
    cols = ["timestamp", "layer", "src_ip", "username", "password", "event_type", "target", "detail"]
    log_dir = os.path.dirname(filepath)
    cowrie_files = sorted(glob.glob(os.path.join(log_dir, "cowrie.json*")))
    if not cowrie_files:
        return pd.DataFrame(columns=cols)

    records = []
    cred_keywords = (".aws", "credentials", "env", "secret", "key", "s3", "config")

    for fpath in cowrie_files:
        if fpath.endswith(".tmp") or fpath.endswith(".gz"):
            continue
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue

                event_id = data.get("eventid", "")
                if not any(k in event_id for k in ("session.connect", "login.", "command.input")):
                    continue

                src_ip = data.get("src_ip", "unknown")
                username = str(data.get("username") or "")
                password = str(data.get("password") or "")
                cmd = str(data.get("input") or "")

                if "command.input" in event_id:
                    is_probe = any(k in cmd.lower() for k in cred_keywords)
                    prefix = "[CREDENTIAL PROBE] " if is_probe else ""
                    detail = f"{prefix}Command: {cmd}"
                elif "login" in event_id:
                    cred_parts = []
                    if username:
                        cred_parts.append(f"user: {username}")
                    if password:
                        cred_parts.append(f"pass: {password}")
                    cred_suffix = f" ({', '.join(cred_parts)})" if cred_parts else ""
                    detail = f"{event_id}{cred_suffix}"
                else:
                    detail = event_id

                records.append({
                    "timestamp": pd.to_datetime(data.get("timestamp"), errors="coerce", utc=True),
                    "layer": "3. SSH Layer / Cowrie (Port 2222)",
                    "src_ip": src_ip,
                    "username": username,
                    "password": password,
                    "event_type": event_id,
                    "target": "SSH:2222",
                    "detail": detail,
                })

    return pd.DataFrame(records, columns=cols)


# ─────────────────────────────────────────────────────────────────────────────
# 5. Layer 4 Parser — AWS CloudTrail (Management API + Parallel S3 Data Events)
# ─────────────────────────────────────────────────────────────────────────────
def parse_cloudtrail(
    decoy_user: str,
    aws_region: str,
    trail_bucket: str = TRAIL_S3_BUCKET,
) -> tuple[pd.DataFrame, str]:
    cols = [
        "timestamp", "layer", "src_ip", "identity",
        "username", "event_type", "target", "status", "detail",
    ]
    target_user = decoy_user.strip()
    region = aws_region.strip() or "us-east-1"
    records = []
    seen_ids = set()

    def _append_raw_event(raw: dict) -> None:
        ev_id = raw.get("eventID", "")
        if ev_id and ev_id in seen_ids:
            return

        user_identity = raw.get("userIdentity") or {}
        username = (
            user_identity.get("userName")
            or user_identity.get("arn", "").split("/")[-1]
            or ""
        )
        if target_user and username != target_user:
            return
        if ev_id:
            seen_ids.add(ev_id)

        event_name = raw.get("eventName", "UnknownAPI")
        event_source = raw.get("eventSource", "").replace(".amazonaws.com", "")
        src_ip = raw.get("sourceIPAddress", "unknown")
        user_agent = raw.get("userAgent", "")
        err_code = raw.get("errorCode", "")

        req_params = raw.get("requestParameters") or {}
        bucket = req_params.get("bucketName", "")
        key = req_params.get("key", "")
        target = f"s3://{bucket}/{key}".rstrip("/") if bucket else f"{event_source}:{event_name}"

        status = "DENIED" if err_code else "SUCCESS"
        detail = f"{event_source}:{event_name} -> {target} ({user_agent[:40]})"
        if err_code:
            detail += f" [{err_code}]"

        records.append({
            "timestamp": pd.to_datetime(raw.get("eventTime"), errors="coerce", utc=True),
            "layer": "4. Cloud IAM & S3 Layer (CloudTrail)",
            "src_ip": src_ip,
            "identity": username,
            "username": username,
            "event_type": f"{event_source}:{event_name}",
            "target": target,
            "status": status,
            "detail": detail,
        })

    try:
        # 1. Fetch Management Events via CloudTrail LookupEvents API
        ct_client = boto3.client("cloudtrail", region_name=region)
        start_time = datetime.now(timezone.utc) - timedelta(days=7)
        paginator = ct_client.get_paginator("lookup_events")
        lookup_attrs = (
            [{"AttributeKey": "Username", "AttributeValue": target_user}]
            if target_user
            else []
        )
        for page in paginator.paginate(LookupAttributes=lookup_attrs, StartTime=start_time):
            for ev in page.get("Events", []):
                raw = json.loads(ev.get("CloudTrailEvent", "{}"))
                _append_raw_event(raw)

        # 2. Fetch S3 Data Events (ListObjectsV2, GetObject) in parallel
        if trail_bucket:
            try:
                s3_client = boto3.client("s3", region_name=region)
                cutoff = datetime.now(timezone.utc) - timedelta(days=7)
                s3_pag = s3_client.get_paginator("list_objects_v2")
                recent_keys = []
                for page in s3_pag.paginate(Bucket=trail_bucket):
                    for obj in page.get("Contents", []):
                        if obj["Key"].endswith(".json.gz") and obj["LastModified"] >= cutoff:
                            recent_keys.append((obj["LastModified"], obj["Key"]))

                top_keys = [k for _, k in sorted(recent_keys, reverse=True)[:25]]

                def _read_s3_gz(key: str) -> list[dict]:
                    body = s3_client.get_object(Bucket=trail_bucket, Key=key)["Body"].read()
                    payload = json.loads(gzip.decompress(body).decode("utf-8"))
                    return payload.get("Records", [])

                with ThreadPoolExecutor(max_workers=10) as pool:
                    for batch in pool.map(_read_s3_gz, top_keys):
                        for raw in batch:
                            _append_raw_event(raw)
            except Exception:
                pass

        df = pd.DataFrame(records, columns=cols)
        if not df.empty:
            df = df.sort_values("timestamp", ascending=False).reset_index(drop=True)
        return df, ("Connected" if not df.empty else "No Events")

    except NoCredentialsError:
        return pd.DataFrame(columns=cols), "No Credentials"
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "ClientError")
        return pd.DataFrame(columns=cols), f"Error: {code}"
    except Exception as e:
        return pd.DataFrame(columns=cols), f"Error: {str(e)[:40]}"


# ─────────────────────────────────────────────────────────────────────────────
# 6. Unified DataFrame Builder
# ─────────────────────────────────────────────────────────────────────────────
def build_unified_df(*dfs: pd.DataFrame) -> pd.DataFrame:
    unified_cols = ["timestamp", "layer", "src_ip", "event_type", "target", "detail"]
    frames = []
    for df in dfs:
        if df is not None and not df.empty:
            sub = df.copy()
            for col in unified_cols:
                if col not in sub.columns:
                    sub[col] = ""
            frames.append(sub[unified_cols])

    if not frames:
        return pd.DataFrame(columns=unified_cols)

    merged = pd.concat(frames, ignore_index=True)
    merged["timestamp"] = pd.to_datetime(merged["timestamp"], errors="coerce", utc=True)
    merged = merged.sort_values("timestamp", ascending=False, na_position="last").reset_index(drop=True)
    return merged


# ─────────────────────────────────────────────────────────────────────────────
# 7. Realistic Fallback Kill-Chain Sample Data (for Offline / Empty Demo)
# ─────────────────────────────────────────────────────────────────────────────
def generate_sample_data() -> dict[str, pd.DataFrame]:
    now = datetime.now(timezone.utc)

    l1 = pd.DataFrame([
        {"timestamp": now - timedelta(minutes=25), "layer": "1. Network Layer (TCP SYN)", "src_ip": "152.59.52.16", "dst_port": 22, "event_type": "tcp_syn", "target": "Port 22", "detail": "TCP SYN probe to destination port 22"},
        {"timestamp": now - timedelta(minutes=24), "layer": "1. Network Layer (TCP SYN)", "src_ip": "152.59.52.16", "dst_port": 80, "event_type": "tcp_syn", "target": "Port 80", "detail": "TCP SYN probe to destination port 80"},
        {"timestamp": now - timedelta(minutes=24), "layer": "1. Network Layer (TCP SYN)", "src_ip": "152.59.52.16", "dst_port": 2222, "event_type": "tcp_syn", "target": "Port 2222", "detail": "TCP SYN probe to destination port 2222"},
        {"timestamp": now - timedelta(minutes=40), "layer": "1. Network Layer (TCP SYN)", "src_ip": "45.33.32.156", "dst_port": 443, "event_type": "tcp_syn", "target": "Port 443", "detail": "TCP SYN probe to destination port 443"},
        {"timestamp": now - timedelta(minutes=52), "layer": "1. Network Layer (TCP SYN)", "src_ip": "185.220.101.4", "dst_port": 8080, "event_type": "tcp_syn", "target": "Port 8080", "detail": "TCP SYN probe to destination port 8080"},
    ])

    l2 = pd.DataFrame([
        {"timestamp": now - timedelta(minutes=21), "layer": "2. Web Layer (Port 80)", "src_ip": "152.59.52.16", "path": "/", "username": "", "password": "", "event_type": "http_request", "target": "/", "detail": "GET /"},
        {"timestamp": now - timedelta(minutes=20), "layer": "2. Web Layer (Port 80)", "src_ip": "152.59.52.16", "path": "/admin", "username": "", "password": "", "event_type": "http_request", "target": "/admin", "detail": "GET /admin"},
        {"timestamp": now - timedelta(minutes=19), "layer": "2. Web Layer (Port 80)", "src_ip": "152.59.52.16", "path": "/login", "username": "admin", "password": "Password123!", "event_type": "login_attempt", "target": "/login", "detail": "POST /login (user: admin, pass: Password123!)"},
        {"timestamp": now - timedelta(minutes=35), "layer": "2. Web Layer (Port 80)", "src_ip": "185.220.101.4", "path": "/.env", "username": "", "password": "", "event_type": "http_request", "target": "/.env", "detail": "GET /.env"},
    ])

    l3 = pd.DataFrame([
        {"timestamp": now - timedelta(minutes=16), "layer": "3. SSH Layer / Cowrie (Port 2222)", "src_ip": "152.59.52.16", "username": "root", "password": "toor", "event_type": "cowrie.login.success", "target": "SSH:2222", "detail": "cowrie.login.success (user: root, pass: toor)"},
        {"timestamp": now - timedelta(minutes=15), "layer": "3. SSH Layer / Cowrie (Port 2222)", "src_ip": "152.59.52.16", "username": "root", "password": "", "event_type": "cowrie.command.input", "target": "SSH:2222", "detail": "Command: whoami && uname -a"},
        {"timestamp": now - timedelta(minutes=14), "layer": "3. SSH Layer / Cowrie (Port 2222)", "src_ip": "152.59.52.16", "username": "root", "password": "", "event_type": "cowrie.command.input", "target": "SSH:2222", "detail": "[CREDENTIAL PROBE] Command: cat ~/.aws/credentials"},
    ])

    l4 = pd.DataFrame([
        {"timestamp": now - timedelta(minutes=10), "layer": "4. Cloud IAM & S3 Layer (CloudTrail)", "src_ip": "152.59.52.16", "identity": "Decoy-Honeypot-user", "username": "Decoy-Honeypot-user", "event_type": "sts:GetCallerIdentity", "target": "sts:GetCallerIdentity", "status": "SUCCESS", "detail": "sts:GetCallerIdentity -> sts:GetCallerIdentity (aws-cli/2.15.0)"},
        {"timestamp": now - timedelta(minutes=9), "layer": "4. Cloud IAM & S3 Layer (CloudTrail)", "src_ip": "152.59.52.16", "identity": "Decoy-Honeypot-user", "username": "Decoy-Honeypot-user", "event_type": "s3:ListBuckets", "target": "s3:ListBuckets", "status": "SUCCESS", "detail": "s3:ListBuckets -> s3:ListBuckets (aws-cli/2.15.0)"},
        {"timestamp": now - timedelta(minutes=8), "layer": "4. Cloud IAM & S3 Layer (CloudTrail)", "src_ip": "152.59.52.16", "identity": "Decoy-Honeypot-user", "username": "Decoy-Honeypot-user", "event_type": "s3:ListObjectsV2", "target": "s3://decoy-s3-bucket", "status": "SUCCESS", "detail": "s3:ListObjectsV2 -> s3://decoy-s3-bucket (aws-cli/2.15.0)"},
        {"timestamp": now - timedelta(minutes=7), "layer": "4. Cloud IAM & S3 Layer (CloudTrail)", "src_ip": "152.59.52.16", "identity": "Decoy-Honeypot-user", "username": "Decoy-Honeypot-user", "event_type": "s3:GetObject", "target": "s3://decoy-s3-bucket/decoy_data.txt", "status": "SUCCESS", "detail": "s3:GetObject -> s3://decoy-s3-bucket/decoy_data.txt (aws-cli/2.15.0)"},
    ])

    return {"layer1": l1, "layer2": l2, "layer3": l3, "layer4": l4}
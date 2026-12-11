"""Palworld 开服接口（阿里云 FC 3.0，HTTP 触发器）

POST text/plain 的 JSON：{"action": "status" | "start", "password": "<进服密码>"}
用函数执行角色的 STS 凭证调用 ECS API（只允许本实例的 StartInstance・DescribeInstances）。
"""
import base64
import hashlib
import hmac
import json
import os
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

REGION = os.environ["REGION"]
INSTANCE_ID = os.environ["INSTANCE_ID"]
PASSWORD = os.environ["SERVER_PASSWORD"]


class EcsError(Exception):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code


def _pe(s):
    return urllib.parse.quote(str(s), safe="~")


def ecs(action, **params):
    q = {
        "Action": action,
        "Format": "JSON",
        "Version": "2014-05-26",
        "AccessKeyId": os.environ["ALIBABA_CLOUD_ACCESS_KEY_ID"],
        "SecurityToken": os.environ["ALIBABA_CLOUD_SECURITY_TOKEN"],
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "SignatureNonce": uuid.uuid4().hex,
        "Timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "RegionId": REGION,
        **params,
    }
    canon = "&".join(f"{_pe(k)}={_pe(v)}" for k, v in sorted(q.items()))
    to_sign = "GET&%2F&" + _pe(canon)
    key = (os.environ["ALIBABA_CLOUD_ACCESS_KEY_SECRET"] + "&").encode()
    q["Signature"] = base64.b64encode(hmac.new(key, to_sign.encode(), hashlib.sha1).digest()).decode()
    url = f"https://ecs.{REGION}.aliyuncs.com/?" + urllib.parse.urlencode(q, quote_via=urllib.parse.quote)
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        body = json.loads(e.read() or b"{}")
        raise EcsError(body.get("Code", str(e.code)), body.get("Message", ""))


def describe():
    inst = ecs("DescribeInstances", InstanceIds=json.dumps([INSTANCE_ID]))["Instances"]["Instance"][0]
    ips = inst.get("PublicIpAddress", {}).get("IpAddress", []) or [inst.get("EipAddress", {}).get("IpAddress")]
    return {
        "status": inst["Status"],  # Running / Starting / Stopping / Stopped
        "ip": ips[0] if ips and ips[0] else None,
        "startTime": inst.get("StartTime"),
    }


def resp(code, obj):
    return {
        "statusCode": code,
        # Access-Control-Allow-Origin 由 FC 自动回显请求的 Origin，自己再加会重复导致浏览器拒绝
        "headers": {"Content-Type": "application/json; charset=utf-8"},
        "body": json.dumps(obj, ensure_ascii=False),
    }


def handler(event, context):
    ev = json.loads(event)
    if ev.get("requestContext", {}).get("http", {}).get("method") != "POST":
        return resp(405, {"error": "method"})
    body = ev.get("body") or ""
    if ev.get("isBase64Encoded"):
        body = base64.b64decode(body).decode()
    try:
        req = json.loads(body)
    except ValueError:
        return resp(400, {"error": "bad_request"})
    if not hmac.compare_digest(str(req.get("password", "")).encode(), PASSWORD.encode()):
        return resp(403, {"error": "wrong_password"})
    try:
        if req.get("action") == "start":
            st = describe()
            if st["status"] == "Stopped":
                ecs("StartInstance", InstanceId=INSTANCE_ID)
            return resp(200, describe())
        if req.get("action") == "status":
            return resp(200, describe())
        return resp(400, {"error": "bad_action"})
    except EcsError as e:
        if "NoStock" in e.code:
            return resp(503, {"error": "no_stock"})
        if e.code == "IncorrectInstanceStatus":
            return resp(200, describe())
        return resp(502, {"error": "ecs", "code": e.code})

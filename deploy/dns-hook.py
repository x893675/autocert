#!/usr/bin/env python3
"""DNS_HOOK for Aliyun DNS: create or delete one TXT value.

autocert runs this as `<hook> create|delete <name> <value>`.
`name` is the full record name (`_acme-challenge.example.com`).
Both actions are idempotent.
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request

ENDPOINT = "https://alidns.aliyuncs.com/"
KEY_ID = os.environ["ALIBABA_CLOUD_ACCESS_KEY_ID"]
KEY_SECRET = os.environ["ALIBABA_CLOUD_ACCESS_KEY_SECRET"]
DOMAIN = os.environ["ALIDNS_DOMAIN"].rstrip(".").lower()


def percent_encode(value):
    return urllib.parse.quote(str(value), safe="-_.~")


def call(action, extra):
    params = {
        "Action": action,
        "Format": "JSON",
        "Version": "2015-01-09",
        "AccessKeyId": KEY_ID,
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "SignatureNonce": uuid.uuid4().hex,
        "Timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    params.update({key: str(value) for key, value in extra.items()})
    canonical = "&".join(
        f"{percent_encode(key)}={percent_encode(params[key])}" for key in sorted(params)
    )
    string_to_sign = "POST&" + percent_encode("/") + "&" + percent_encode(canonical)
    params["Signature"] = base64.b64encode(
        hmac.new((KEY_SECRET + "&").encode(), string_to_sign.encode(), hashlib.sha1).digest()
    ).decode()
    body = "&".join(
        f"{percent_encode(key)}={percent_encode(params[key])}" for key in params
    ).encode()
    request = urllib.request.Request(ENDPOINT, data=body, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            err = json.loads(raw)
        except json.JSONDecodeError:
            raise SystemExit(f"{action} HTTP {exc.code}: {raw[-400:]}")
        code = err.get("Code", "")
        if action == "AddDomainRecord" and code == "DomainRecordDuplicate":
            return err
        if action == "DeleteDomainRecord" and code in (
            "DomainRecordNotExists",
            "InvalidDomainRecord.ID",
        ):
            return err
        raise SystemExit(f"{action} failed: {code} {err.get('Message', '')}")


def host_record(name):
    name = name.rstrip(".").lower()
    if name == DOMAIN:
        return "@"
    suffix = "." + DOMAIN
    if not name.endswith(suffix):
        raise SystemExit(f"{name} is outside {DOMAIN}")
    return name[: -len(suffix)]


def txt_values(rr):
    page = 1
    found = []
    while True:
        body = call(
            "DescribeDomainRecords",
            {
                "DomainName": DOMAIN,
                "RRKeyWord": rr,
                "TypeKeyWord": "TXT",
                "PageNumber": page,
                "PageSize": 500,
            },
        )
        records = (body.get("DomainRecords") or {}).get("Record") or []
        if isinstance(records, dict):
            records = [records]
        found.extend(records)
        total = int(body.get("TotalCount") or 0)
        if page * 500 >= total or not records:
            break
        page += 1
    out = []
    for item in found:
        if item.get("RR") == rr and item.get("Type") == "TXT":
            out.append((item["RecordId"], str(item.get("Value", "")).strip().strip('"')))
    return out


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("create", "delete"):
        raise SystemExit("usage: dns-hook create|delete <name> <value>")
    action, rr, value = sys.argv[1], host_record(sys.argv[2]), sys.argv[3]
    existing = txt_values(rr)
    if action == "create":
        if any(current == value for _, current in existing):
            return
        call(
            "AddDomainRecord",
            {
                "DomainName": DOMAIN,
                "RR": rr,
                "Type": "TXT",
                "Value": value,
                "TTL": 600,
            },
        )
        return
    for record_id, current in existing:
        if current == value:
            call("DeleteDomainRecord", {"RecordId": record_id})


if __name__ == "__main__":
    main()

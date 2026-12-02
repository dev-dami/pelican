#!/usr/bin/env python3
"""Minimal S3-compatible mock for Pelican's e2e tests (card p6-store).

Python 3 stdlib only. Plain HTTP on 127.0.0.1, path-style buckets.
Every request must carry a valid AWS SigV4 Authorization header (checked
by recomputing the signature with the configured keys) and an
x-amz-content-sha256 equal to the body's real SHA-256; otherwise 403.
Supports PUT/GET/HEAD/DELETE object, ListObjectsV2 (list-type=2, prefix,
max-keys, continuation-token) and multipart upload (create, upload part,
complete, abort).

Usage: s3_mock.py --dir DIR --port-file FILE [--access-key AK --secret-key SK
                  --region R --log FILE --max-keys-cap N]
Writes the bound port to --port-file once listening. One JSON line per
request goes to --log: {"method","path","query","status","bytes"}.
"""
import argparse
import datetime
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

ARGS = None


def quote(s, safe):
    return urllib.parse.quote(s, safe=safe)


def canonical_query(raw):
    if not raw:
        return ""
    pairs = []
    for part in raw.split("&"):
        if part == "":
            continue
        k, _, v = part.partition("=")
        k = urllib.parse.unquote(k)
        v = urllib.parse.unquote(v)
        pairs.append((quote(k, "-_.~"), quote(v, "-_.~")))
    pairs.sort()
    return "&".join(f"{k}={v}" for k, v in pairs)


def hm(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def xml_escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "s3mock"

    def log_message(self, fmt, *args):  # quiet
        pass

    def record(self, status, nbytes=0):
        if ARGS.log:
            path, _, query = self.path.partition("?")
            with open(ARGS.log, "a") as f:
                f.write(json.dumps({"method": self.command, "path": path, "query": query, "status": status, "bytes": nbytes}) + "\n")

    def reply(self, status, body=b"", headers=None, head=False):
        self.send_response(status)
        hdrs = dict(headers or {})
        hdrs.setdefault("Content-Length", str(len(body)))
        if body and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/xml"
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        if body and not head:
            self.wfile.write(body)
        self.record(status, len(body))
        self.close_connection = True

    def error(self, status, code, msg):
        body = f"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>{xml_escape(msg)}</Message></Error>".encode()
        self.reply(status, body, head=self.command == "HEAD")

    def read_body(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        if n > 6 * 1024 * 1024 * 1024:
            raise ValueError("too large")
        # Streamed to a temp file: parts can be large.
        tmp = os.path.join(ARGS.dir, ".tmp-" + secrets.token_hex(8))
        h = hashlib.sha256()
        md5 = hashlib.md5()
        left = n
        with open(tmp, "wb") as f:
            while left > 0:
                chunk = self.rfile.read(min(left, 1 << 20))
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                md5.update(chunk)
                left -= len(chunk)
        if left:
            os.unlink(tmp)
            raise ValueError("short body")
        return tmp, h.hexdigest(), md5.hexdigest(), n

    def check_auth(self, body_sha):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("AWS4-HMAC-SHA256 "):
            return "missing or non-SigV4 Authorization header"
        fields = {}
        for item in auth[len("AWS4-HMAC-SHA256 "):].split(","):
            k, _, v = item.strip().partition("=")
            fields[k] = v
        try:
            ak, date8, region, service, term = fields["Credential"].split("/")
        except (KeyError, ValueError):
            return "bad Credential"
        if ak != ARGS.access_key:
            return "unknown access key"
        if region != ARGS.region or service != "s3" or term != "aws4_request":
            return "bad credential scope"
        amz_date = self.headers.get("x-amz-date", "")
        if not amz_date.startswith(date8):
            return "x-amz-date does not match the scope"
        try:
            t = datetime.datetime.strptime(amz_date, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            return "bad x-amz-date"
        if abs((datetime.datetime.now(datetime.timezone.utc) - t).total_seconds()) > 900:
            return "request time too skewed"
        payload = self.headers.get("x-amz-content-sha256", "")
        if payload != body_sha:
            return "x-amz-content-sha256 does not match the body"
        signed = fields.get("SignedHeaders", "").split(";")
        if "host" not in signed or "x-amz-date" not in signed or "x-amz-content-sha256" not in signed:
            return "host, x-amz-date and x-amz-content-sha256 must be signed"
        path, _, query = self.path.partition("?")
        lines = []
        for name in signed:
            v = self.headers.get(name)
            if v is None:
                return f"signed header {name} missing"
            lines.append(f"{name}:{' '.join(v.strip().split())}\n")
        creq = f"{self.command}\n{path}\n{canonical_query(query)}\n{''.join(lines)}\n{';'.join(signed)}\n{payload}"
        scope = f"{date8}/{region}/s3/aws4_request"
        sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(creq.encode()).hexdigest()}"
        k = hm(("AWS4" + ARGS.secret_key).encode(), date8)
        k = hm(k, region)
        k = hm(k, "s3")
        k = hm(k, "aws4_request")
        sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, fields.get("Signature", "")):
            return "SignatureDoesNotMatch"
        return None

    def split(self):
        path, _, query = self.path.partition("?")
        q = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
        parts = path.lstrip("/").split("/", 1)
        bucket = urllib.parse.unquote(parts[0])
        key = urllib.parse.unquote(parts[1]) if len(parts) > 1 else ""
        return bucket, key, q

    def obj_path(self, bucket, key):
        if ".." in key.split("/") or key.startswith("/"):
            raise ValueError("bad key")
        return os.path.join(ARGS.dir, "buckets", bucket, key)

    def handle_any(self):
        # Tests: <dir>/slow holds seconds every request waits first (a slow
        # backend: transfers must not block the daemon thread).
        slow = os.path.join(ARGS.dir, "slow")
        if os.path.exists(slow):
            try:
                time.sleep(float(open(slow).read().strip() or "0"))
            except ValueError:
                pass
        tmp = None
        try:
            try:
                tmp, sha, md5, n = self.read_body()
            except ValueError as e:
                return self.error(400, "BadRequest", str(e))
            why = self.check_auth(sha)
            if why:
                return self.error(403, "SignatureDoesNotMatch" if "Signature" in why else "AccessDenied", why)
            bucket, key, q = self.split()
            if bucket != ARGS.bucket:
                return self.error(404, "NoSuchBucket", bucket)
            m = self.command
            if key == "":
                if m == "GET" and q.get("list-type") == "2":
                    return self.list_v2(bucket, q)
                return self.error(400, "BadRequest", "unsupported bucket operation")
            p = self.obj_path(bucket, key)
            if m == "POST" and "uploads" in q:
                uid = secrets.token_hex(12)
                os.makedirs(os.path.join(ARGS.dir, "uploads", uid))
                with open(os.path.join(ARGS.dir, "uploads", uid, "key"), "w") as f:
                    f.write(key)
                return self.reply(200, f"<InitiateMultipartUploadResult><Bucket>{bucket}</Bucket><Key>{xml_escape(key)}</Key><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>".encode())
            if m == "PUT" and "uploadId" in q:
                d = os.path.join(ARGS.dir, "uploads", q["uploadId"])
                if not os.path.isdir(d) or not q.get("partNumber", "").isdigit():
                    return self.error(404, "NoSuchUpload", q.get("uploadId", ""))
                os.replace(tmp, os.path.join(d, "part-%05d" % int(q["partNumber"])))
                tmp = None
                return self.reply(200, headers={"ETag": f'"{md5}"'})
            if m == "POST" and "uploadId" in q:
                d = os.path.join(ARGS.dir, "uploads", q["uploadId"])
                if not os.path.isdir(d):
                    return self.error(404, "NoSuchUpload", q["uploadId"])
                with open(tmp, "rb") as f:
                    xml = f.read().decode()
                nums = [int(x.split("</PartNumber>")[0]) for x in xml.split("<PartNumber>")[1:]]
                if not nums or nums != sorted(nums):
                    return self.error(400, "InvalidPartOrder", "parts out of order")
                os.makedirs(os.path.dirname(p), exist_ok=True)
                out = p + ".mp-" + secrets.token_hex(4)
                with open(out, "wb") as o:
                    for num in nums:
                        pp = os.path.join(d, "part-%05d" % num)
                        if not os.path.exists(pp):
                            os.unlink(out)
                            return self.error(400, "InvalidPart", str(num))
                        sz = os.path.getsize(pp)
                        if num != nums[-1] and sz < 5 * 1024 * 1024:
                            os.unlink(out)
                            return self.error(400, "EntityTooSmall", f"part {num} is {sz} bytes")
                        with open(pp, "rb") as f:
                            while True:
                                b = f.read(1 << 20)
                                if not b:
                                    break
                                o.write(b)
                os.replace(out, p)
                for fn in os.listdir(d):
                    os.unlink(os.path.join(d, fn))
                os.rmdir(d)
                return self.reply(200, f"<CompleteMultipartUploadResult><Key>{xml_escape(key)}</Key><ETag>\"mp\"</ETag></CompleteMultipartUploadResult>".encode())
            if m == "DELETE" and "uploadId" in q:
                d = os.path.join(ARGS.dir, "uploads", q["uploadId"])
                if os.path.isdir(d):
                    for fn in os.listdir(d):
                        os.unlink(os.path.join(d, fn))
                    os.rmdir(d)
                return self.reply(204)
            if m == "PUT":
                os.makedirs(os.path.dirname(p), exist_ok=True)
                os.replace(tmp, p)
                tmp = None
                return self.reply(200, headers={"ETag": f'"{md5}"'})
            if m in ("GET", "HEAD"):
                if not os.path.isfile(p):
                    return self.error(404, "NoSuchKey", key)
                size = os.path.getsize(p)
                self.send_response(200)
                self.send_header("Content-Length", str(size))
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                if m == "GET":
                    with open(p, "rb") as f:
                        while True:
                            b = f.read(1 << 20)
                            if not b:
                                break
                            self.wfile.write(b)
                self.record(200, size)
                self.close_connection = True
                return
            if m == "DELETE":
                if os.path.isfile(p):
                    os.unlink(p)
                return self.reply(204)
            return self.error(405, "MethodNotAllowed", m)
        finally:
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)

    def list_v2(self, bucket, q):
        prefix = q.get("prefix", "")
        cap = min(int(q.get("max-keys", "1000") or "1000"), ARGS.max_keys_cap)
        root = os.path.join(ARGS.dir, "buckets", bucket)
        keys = []
        for dp, _, files in os.walk(root):
            for fn in files:
                if ".mp-" in fn:
                    continue
                full = os.path.join(dp, fn)
                k = os.path.relpath(full, root)
                if k.startswith(prefix):
                    keys.append((k, os.path.getsize(full)))
        keys.sort()
        start = q.get("continuation-token", "")
        if start:
            keys = [kv for kv in keys if kv[0] > start]
        page, more = keys[:cap], len(keys) > cap
        body = ["<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult>", f"<Name>{bucket}</Name><Prefix>{xml_escape(prefix)}</Prefix><KeyCount>{len(page)}</KeyCount>"]
        for k, sz in page:
            body.append(f"<Contents><Key>{xml_escape(k)}</Key><Size>{sz}</Size></Contents>")
        body.append(f"<IsTruncated>{'true' if more else 'false'}</IsTruncated>")
        if more:
            body.append(f"<NextContinuationToken>{xml_escape(page[-1][0])}</NextContinuationToken>")
        body.append("</ListBucketResult>")
        return self.reply(200, "".join(body).encode())

    do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = handle_any


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--port-file", required=True)
    ap.add_argument("--bucket", default="pelican-test")
    ap.add_argument("--access-key", default="AKIAPELICANTEST")
    ap.add_argument("--secret-key", default="pelican/test+secret/key")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--log", default="")
    ap.add_argument("--max-keys-cap", type=int, default=1000)
    ARGS = ap.parse_args()
    os.makedirs(os.path.join(ARGS.dir, "buckets", ARGS.bucket), exist_ok=True)
    os.makedirs(os.path.join(ARGS.dir, "uploads"), exist_ok=True)
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    with open(ARGS.port_file + ".tmp", "w") as f:
        f.write(str(srv.server_address[1]))
    os.replace(ARGS.port_file + ".tmp", ARGS.port_file)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    sys.exit(main())

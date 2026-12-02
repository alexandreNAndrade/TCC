#!/usr/bin/env python3
"""Nó JSON-RPC simulado + centro de controle de referência (apenas para testes).

Aceita TLS com autenticação mútua (perfil IEC 62351-3) e, com --master-key, verifica o HMAC e a
sequência de cada leitura, como faria o centro de controle.
"""
import argparse, hashlib, hmac, json, ssl, struct, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, default=18545)
ap.add_argument("--tls", action="store_true")
ap.add_argument("--cert", default="certs/server.crt")
ap.add_argument("--key", default="certs/server.key")
ap.add_argument("--ca", default="certs/ca.crt")
ap.add_argument("--master-key", help="arquivo com a chave mestra (hex) para verificar o MAC")
ap.add_argument("--key-lifetime", type=int, default=3600)
ap.add_argument("--source", default="insecure-dev", help="identidade assumida quando não há TLS")
args = ap.parse_args()

master = bytes.fromhex(open(args.master_key).read().strip()) if args.master_key else None
last_seq = {}

def session_key(key_id):
    prk = hmac.new(b"IEC62351-9/session-key/v1", master, hashlib.sha256).digest()
    return hmac.new(prk, b"key" + struct.pack(">I", key_id) + b"\x01", hashlib.sha256).digest()

def mac_input(key_id, seq, ts, source, payload):
    return (bytes([1]) + struct.pack(">IQQ", key_id, seq, ts) + struct.pack(">H", len(source)) + source
            + struct.pack(">I", len(payload)) + payload)

def say(*a):
    print(*a, file=sys.stderr, flush=True)

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cn = args.source
        if isinstance(self.connection, ssl.SSLSocket):
            cn = dict(x[0] for x in self.connection.getpeercert()["subject"])["commonName"]
        m = req["method"]
        if m == "eth_accounts":
            res = ["0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"]
        elif m == "eth_sendTransaction":
            d = req["params"][0]["data"][2:]
            sel, words = d[:8], [d[8 + 64 * i: 8 + 64 * (i + 1)] for i in range(4)]
            ts, val, seq, tag = int(words[0], 16), int(words[1], 16), int(words[2], 16), bytes.fromhex(words[3])
            if val >= 1 << 255: val -= 1 << 256
            line = f"TX de CN={cn} selector={sel} ts={ts} valor={val} seq={seq}"
            if master:
                key_id = ts // args.key_lifetime
                payload = struct.pack(">Qq", ts, val)
                exp = hmac.new(session_key(key_id), mac_input(key_id, seq, ts, cn.encode(), payload), hashlib.sha256).digest()
                mac_ok = hmac.compare_digest(exp, tag)
                fresh = seq > last_seq.get(cn, 0)
                if mac_ok and fresh: last_seq[cn] = seq
                line += f" MAC={'OK' if mac_ok else 'INVALIDO'} seq={'nova' if fresh else 'REPLAY'}"
            say(line)
            res = "0x" + "ab" * 32
        elif m == "eth_getTransactionReceipt":
            res = {"status": "0x1", "blockNumber": "0x1"}
        else:
            res = None
        body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

srv = HTTPServer(("127.0.0.1", args.port), H)
if args.tls:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)
    ctx.load_verify_locations(args.ca)
    ctx.verify_mode = ssl.CERT_REQUIRED          # autenticação mútua
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
say(f"nó simulado em 127.0.0.1:{args.port} tls={args.tls} verifica_mac={bool(master)}")
srv.serve_forever()

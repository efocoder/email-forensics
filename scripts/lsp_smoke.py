#!/usr/bin/env python3
"""Protocol smoke test for the actual LSP stdio process."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
subprocess.run(["cargo", "build", "--locked", "--bin", "email-forensics-lsp"], cwd=ROOT, check=True)
binary = ROOT / ("target/debug/email-forensics-lsp.exe" if sys.platform == "win32" else "target/debug/email-forensics-lsp")

def frame(value):
    body = json.dumps(value, separators=(",", ":")).encode()
    return b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body

def read_frame(stream):
    headers = b""
    while not headers.endswith(b"\r\n\r\n"):
        byte = stream.read(1)
        if not byte:
            raise AssertionError("LSP process closed before replying")
        headers += byte
    length = int(next(line.split(b":", 1)[1] for line in headers.split(b"\r\n") if line.lower().startswith(b"content-length:")))
    return json.loads(stream.read(length))

def read_response(stream, request_id):
    while True:
        message = read_frame(stream)
        if message.get("id") == request_id:
            return message

with tempfile.TemporaryDirectory(prefix="email-forensics-lsp-") as tmp:
    source = Path(tmp) / "synthetic.eml"
    text = "DKIM-Signature: v=1; a=rsa-sha256; d=example.org\n\nbody\n"
    source.write_text(text, encoding="utf-8", newline="")
    uri = source.as_uri()
    process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.stdin.write(frame({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"rootUri":Path(tmp).as_uri(),"capabilities":{"window":{"showDocument":{"support":True}}}}}))
    process.stdin.flush()
    init = read_frame(process.stdout)
    assert init["result"]["capabilities"]["hoverProvider"]
    assert "emailForensics.openFormattedEmail" in init["result"]["capabilities"]["executeCommandProvider"]["commands"]
    process.stdin.write(frame({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":uri,"languageId":"email","version":1,"text":text}}}))
    process.stdin.flush()
    process.stdin.write(frame({"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{"textDocument":{"uri":uri},"position":{"line":0,"character":2}}}))
    process.stdin.flush()
    opened = read_frame(process.stdout)
    assert opened["method"] == "textDocument/publishDiagnostics"
    assert opened["params"]["diagnostics"] == []
    hover = read_response(process.stdout, 2)
    assert "a=rsa-sha256" in hover["result"]["contents"]["value"]
    process.stdin.write(frame({"jsonrpc":"2.0","id":3,"method":"textDocument/codeAction","params":{"textDocument":{"uri":uri},"range":{"start":{"line":2,"character":0},"end":{"line":2,"character":0}}}}))
    process.stdin.flush()
    actions = read_response(process.stdout, 3)["result"]
    action = next(item for item in actions if "open formatted email" in item["title"].lower())
    assert action["command"]["command"] == "emailForensics.openFormattedEmail"
    assert source.read_text(encoding="utf-8") == text
    process.stdin.write(frame({"jsonrpc":"2.0","id":4,"method":"workspace/executeCommand","params":action["command"]}))
    process.stdin.flush()
    result = read_response(process.stdout, 4)
    assert result["result"]["opened"] is True
    show = read_frame(process.stdout)
    assert show["method"] == "window/showDocument"
    derivative = Path(show["params"]["uri"].removeprefix("file://"))
    formatted = derivative.read_text(encoding="utf-8")
    assert "DKIM-Signature:\n    v=1;\n    a=rsa-sha256;" in formatted
    assert source.read_text(encoding="utf-8") == text
    sidecar = Path(str(derivative) + ".provenance.json")
    assert json.loads(sidecar.read_text())["source_sha256"]
    process.stdin.write(frame({"jsonrpc":"2.0","id":show["id"],"result":{"success":True}}))
    process.stdin.flush()
    # Register the derivative snapshot and verify that the native reverse action
    # uses the provenance hash to locate the original source.
    process.stdin.write(frame({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":show["params"]["uri"],"languageId":"email","version":1,"text":formatted}}}))
    process.stdin.flush()
    read_frame(process.stdout)
    process.stdin.write(frame({"jsonrpc":"2.0","id":5,"method":"textDocument/codeAction","params":{"textDocument":{"uri":show["params"]["uri"]},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}}}}))
    process.stdin.flush()
    raw_actions = read_response(process.stdout, 5)["result"]
    raw = next(item for item in raw_actions if item["command"]["command"] == "emailForensics.openRawSource")
    process.stdin.write(frame({"jsonrpc":"2.0","id":6,"method":"workspace/executeCommand","params":raw["command"]}))
    process.stdin.flush()
    assert read_response(process.stdout, 6)["result"]["opened"] is True
    assert read_frame(process.stdout)["params"]["uri"] == uri
    process.stdin.write(frame({"jsonrpc":"2.0","id":"email-forensics-show-2","result":{"success":True}}))
    process.stdin.flush()
    process.stdin.write(frame({"jsonrpc":"2.0","id":7,"method":"shutdown","params":None}))
    process.stdin.flush()
    assert read_response(process.stdout, 7)["result"] is None
    process.stdin.write(frame({"jsonrpc":"2.0","method":"exit"}))
    process.stdin.flush()
    process.stdin.close()
    assert process.wait(timeout=5) == 0, process.stderr.read().decode()
print("LSP initialize, hover, formatted Code Action, showDocument, raw-source return, provenance, and clean shutdown passed; source remained unchanged.")

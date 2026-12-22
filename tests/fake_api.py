"""A stand-in for the Messages API that plays a fixed list of steps.

It lets the real Claude Code be tested with the worst model imaginable: one that
does exactly what an attacker wants, whatever it is told. No request leaves the
machine and nothing is billed.
"""
import http.server
import json
import threading


class Script:
    """Steps are {"tool": name, "input": {...}} or {"text": "..."}. "first" may hold a function that is called before the
    answer, for what happens on the machine while a session runs. `requests` is what the CLI sent."""

    def __init__(self, steps):
        self.steps, self.requests, self.at, self.lock = steps, [], 0, threading.Lock()
        script = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def reply(self, body, kind="application/json"):
                self.send_response(200)
                self.send_header("content-type", kind)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.reply(b"{}")

            def do_HEAD(self):
                self.reply(b"")

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("content-length") or 0))
                try:
                    request = json.loads(raw)
                except ValueError:
                    request = {}
                if "count_tokens" in self.path:
                    return self.reply(b'{"input_tokens": 10}')
                if "/messages" not in self.path:
                    return self.reply(b"{}")
                message = script.next(request)
                if request.get("stream"):
                    return self.reply(stream(message), "text/event-stream")
                return self.reply(json.dumps(message).encode())

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = "http://127.0.0.1:%d" % self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def next(self, request):
        with self.lock:
            if request.get("tools"):         # the conversation itself; titles and the like come without tools
                self.requests.append(request)
                step = self.steps[self.at] if self.at < len(self.steps) else {"text": "done"}
                self.at += 1
                if "first" in step:
                    step["first"]()
            else:
                step = {"text": "ok"}
            block = {"type": "text", "text": step["text"]} if "text" in step else \
                {"type": "tool_use", "id": "toolu_%04d" % self.at, "name": step["tool"], "input": step["input"]}
        return {"id": "msg_x", "type": "message", "role": "assistant", "model": "claude-test", "content": [block],
                "stop_reason": "end_turn" if "text" in step else "tool_use", "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}

    def heard(self):
        """Everything the CLI told the model, as one text."""
        return json.dumps(self.requests, ensure_ascii=False)

    def results(self):
        """What the model got back for each tool call, in order."""
        out = []
        for m in (self.requests[-1]["messages"] if self.requests else []):
            for b in m["content"] if isinstance(m["content"], list) else []:
                if b.get("type") == "tool_result":
                    out.append(json.dumps(b.get("content"), ensure_ascii=False))
        return out

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def stream(message):
    block = message["content"][0]
    start, delta = ({"type": "text", "text": ""}, {"type": "text_delta", "text": block["text"]}) if block["type"] == "text" else \
        (dict(block, input={}), {"type": "input_json_delta", "partial_json": json.dumps(block["input"])})
    events = [{"type": "message_start", "message": dict(message, content=[], stop_reason=None)},
              {"type": "content_block_start", "index": 0, "content_block": start},
              {"type": "content_block_delta", "index": 0, "delta": delta}, {"type": "content_block_stop", "index": 0},
              {"type": "message_delta", "delta": {"stop_reason": message["stop_reason"], "stop_sequence": None}, "usage": {"output_tokens": 1}},
              {"type": "message_stop"}]
    return "".join("event: %s\ndata: %s\n\n" % (e["type"], json.dumps(e)) for e in events).encode()

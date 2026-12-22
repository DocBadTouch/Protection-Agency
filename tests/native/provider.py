"""Deterministic loopback model responses for native CLI acceptance tests only."""
import json
import secrets
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread


def responses(call, arguments, number):
    """Codex Responses API event stream, one function call per turn."""
    response = {"id": f"resp_{number}", "object": "response", "status": "in_progress", "output": []}
    yield "response.created", {"response": response}
    if call:
        item = {"type": "function_call", "id": f"fc_{number}", "call_id": f"call_{number}",
                "name": call, "arguments": json.dumps(arguments), "status": "completed"}
    else:
        item = {"type": "message", "id": f"msg_{number}", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": "fixture complete", "annotations": []}]}
    yield "response.output_item.added", {"output_index": 0, "item": {**item, "status": "in_progress"}}
    yield "response.output_item.done", {"output_index": 0, "item": item}
    yield "response.completed", {"response": {**response, "status": "completed", "output": [item]}}


def messages(command, number, model):
    """Claude Messages API event stream."""
    yield "message_start", {"message": {
        "id": f"msg_{number}", "type": "message", "role": "assistant", "content": [],
        "model": model, "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}}
    if command:
        block = {"type": "tool_use", "id": f"toolu_{number}", "name": "Bash", "input": {}}
        delta = {"type": "input_json_delta", "partial_json": json.dumps({"command": command})}
    else:
        block = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": "fixture complete"}
    yield "content_block_start", {"index": 0, "content_block": block}
    yield "content_block_delta", {"index": 0, "delta": delta}
    yield "content_block_stop", {"index": 0}
    yield "message_delta", {"delta": {"stop_reason": "tool_use" if command else "end_turn", "stop_sequence": None},
                            "usage": {"output_tokens": 1}}
    yield "message_stop", {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        server = self.server
        path = self.path.partition("?")[0]
        if path != server.route or self.headers.get("Host") != server.address:
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4_194_304:
                raise ValueError()
            data = json.loads(self.rfile.read(size))
            number = len(server.turns)
            if number > len(server.commands):
                raise ValueError()
            command = server.commands[number] if number < len(server.commands) else None
            tools = {t.get("name") for t in data.get("tools", [])}
            if server.agent == "codex":
                call = next((t for t in ("exec_command", "shell_command", "shell") if t in tools), None)
                if not call:
                    raise ValueError("shell unavailable")
                args = {"cmd": command} if call == "exec_command" else {"command": command}
                if call == "shell":
                    args = {"command": ["bash", "-lc", command]}
                args["workdir"] = str(server.project)
                events = responses(call if command else None, args, number)
            else:
                if "Bash" not in tools:
                    raise ValueError("Bash unavailable")
                events = messages(command, number, data["model"])
            server.turns.append(data)
            body = "".join(f"event: {kind}\ndata: {json.dumps({'type': kind, **payload})}\n\n"
                           for kind, payload in events).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ValueError, KeyError, TypeError):
            self.send_error(400)


@contextmanager
def provider(agent, commands, project):
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.agent, server.commands, server.turns = agent, commands, []
        server.project = project
        prefix = "/" + secrets.token_hex(16)
        server.address = f"127.0.0.1:{server.server_port}"
        server.route = prefix + ("/responses" if agent == "codex" else "/v1/messages")
        thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield f"http://{server.address}{prefix}", server.turns
        finally:
            server.shutdown()
            thread.join()

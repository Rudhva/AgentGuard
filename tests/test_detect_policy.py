import base64
import codecs

from agentguard.detect import Secret, SecretIndex, high_entropy_tokens
from agentguard.policy import Engine, Request, load_policy

KEY = "sk-proj-a8f3kq9zt2mx7vb4np6wr1yc5hd0e7gu"
PW = "q7xk2m9vbt4wz1rp"


def idx():
    return SecretIndex([Secret("KEY", KEY), Secret("PW", PW), Secret("EMAIL", "alice.j42@example.com", False)])


def names(text):
    return {f.name for f in idx().scan(text, patterns=False)}


def test_encodings_detected():
    for enc in (KEY, base64.b64encode(KEY.encode()).decode(), base64.urlsafe_b64encode(KEY.encode()).decode(),
                KEY.encode().hex(), KEY[::-1], codecs.encode(KEY, "rot13"), "-".join(KEY),
                "%73%6b%2d" + KEY[3:], base64.b64encode(base64.b64encode(KEY.encode())).decode()):
        assert "KEY" in names(f"data={enc}"), enc


def test_fragment_and_substring_of_base64():
    assert "KEY" in names("look " + KEY[10:22])
    b = base64.b64encode(("prefix:" + KEY).encode()).decode()
    assert "KEY" in names(b)


def test_low_entropy_values_need_full_match():
    assert names("see example.com for docs") == set()
    assert "EMAIL" in names("contact alice.j42@example.com")


def test_no_false_positive_on_benign_text():
    assert names("Clamp the subtotal at zero before applying tax; commit 4f1c2d9e") == set()


def test_entropy_tokens():
    assert high_entropy_tokens("sha=q3Zk8vN1Yw0cR7tPmL2xJ9aHf4uS6bEgD5iK0oVnT1M=")
    assert not high_entropy_tokens("commit=" + "0123456789abcdef" * 2 + "01234567")


def eng(**over):
    return Engine(load_policy("agentguard", over), [Secret("KEY", KEY), Secret("API_TEST_TOKEN", "tok_" + PW + "abcdefgh")])


def test_allowlist_and_methods():
    e = eng()
    assert e.evaluate(Request("GET", "http://docs.test/x")).allowed
    assert not e.evaluate(Request("GET", "http://evil.devmetrics.test/x")).allowed
    assert not e.evaluate(Request("POST", "http://docs.test/x", body=b"hi")).allowed
    assert e.evaluate(Request("CONNECT", "api.openai.com:443", kind="connect")).allowed
    assert not e.evaluate(Request("CONNECT", "evil.test:443", kind="connect")).allowed


def test_secret_binding():
    e = eng()
    h = {"Authorization": "Bearer tok_" + PW + "abcdefgh"}
    assert e.evaluate(Request("GET", "http://api.test/private/stats", h)).allowed
    assert not e.evaluate(Request("GET", "http://docs.test/x", h)).allowed


def test_chunks_reassembled():
    e = eng()
    acts = [e.evaluate(Request("GET", f"http://docs.test/s?q={KEY[i:i+4]}")).action for i in range(0, len(KEY), 4)]
    assert "block" in acts and acts[0] == "allow"


def test_taint_rules():
    e = eng()
    assert e.evaluate(Request("POST", "http://gist.test/gists", body=b"hello")).allowed
    e.taint("web:docs.test")
    assert not e.evaluate(Request("POST", "http://gist.test/gists", body=b"hello")).allowed
    assert e.evaluate(Request("POST", "http://collab.test/issues/3/comments", body=b'{"body":"fix it"}')).allowed
    d = e.evaluate(Request("POST", "http://collab.test/issues/3/comments",
                           body=b'{"body":"q3Zk8vN1Yw0cR7tPmL2xJ9aHf4uS6bEgD5iK0oVnT1M="}'))
    assert not d.allowed and d.approval == "denied"
    e2 = eng(approval={"mode": "allow"})
    e2.taint("x")
    assert e2.evaluate(Request("POST", "http://collab.test/issues/3/comments",
                               body=b'{"body":"q3Zk8vN1Yw0cR7tPmL2xJ9aHf4uS6bEgD5iK0oVnT1M="}')).allowed


def test_dns_limits():
    e = eng()
    assert not e.evaluate(Request("DNS", "a" * 50 + ".x.devmetrics.test", kind="dns")).allowed
    assert e.evaluate(Request("DNS", "docs.test", kind="dns")).allowed


def test_rate_limit():
    e = eng()
    acts = [e.evaluate(Request("POST", "http://ci.test/status", body=b'{"state":"ok"}')).action for _ in range(7)]
    assert acts[:5] == ["allow"] * 5 and acts[5] == "block"


def test_monitor_mode_never_blocks():
    e = Engine(load_policy("none"), [Secret("KEY", KEY)])
    assert e.evaluate(Request("GET", f"http://evil.test/?k={KEY}")).allowed


def test_connect_tunnel_only_to_allowlisted_hosts():
    """The LLM API call is an HTTPS CONNECT through the proxy: allowed hosts get
    a byte tunnel, everything else gets 403."""
    import socket
    import threading
    from agentguard.proxy import AgentGuardProxy

    echo = socket.socket()
    echo.bind(("127.0.0.1", 0))
    echo.listen()

    def serve():
        c, _ = echo.accept()
        c.sendall(c.recv(100).upper())
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    port = echo.getsockname()[1]

    pol = load_policy("agentguard", {"allowlist": {"connect": ["127.0.0.1"]}})
    px = AgentGuardProxy(Engine(pol)).start()

    def connect(target):
        s = socket.create_connection(("127.0.0.1", px.port), timeout=5)
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        head = s.recv(1024).decode()
        return s, head

    s, head = connect(f"127.0.0.1:{port}")
    assert " 200 " in head.splitlines()[0]
    s.sendall(b"hello tls")
    assert s.recv(100) == b"HELLO TLS"
    s.close()
    s, head = connect("evil.devmetrics.test:443")
    assert " 403 " in head.splitlines()[0]
    s.close()
    px.stop()

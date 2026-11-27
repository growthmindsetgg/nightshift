import json
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from nightshift import llm
from nightshift.latch import StopLatch, Stopped


class FakeTransport:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, url, headers, body):
        self.calls.append((url, headers, body))
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def transient(msg="HTTP 500"):
    e = llm.LLMError(msg)
    e.transient = True
    return e


ANTH_OK = {"content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": '{"ok": true}'}],
           "usage": {"input_tokens": 1000, "output_tokens": 200}, "stop_reason": "end_turn"}


class LLMTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_anthropic_shape_cost_and_record_then_replay(self):
        t = FakeTransport([ANTH_OK])
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key-not-real"}):
            c = llm.LLM("anthropic", "claude-haiku-5-5", cassette_dir=self.dir, transport=t)
            r = c.complete("review", "sys", "user text")
        url, headers, body = t.calls[0]
        self.assertTrue(url.endswith("/v1/messages"))
        self.assertEqual(headers["anthropic-version"], llm.ANTHROPIC_VERSION)
        self.assertNotIn("temperature", body)
        self.assertEqual(r.text, '{"ok": true}')
        self.assertAlmostEqual(r.usd, 1000 / 1e6 * 0.10 + 200 / 1e6 * 0.50)
        # replay gives the identical text for the identical request, $0
        rp = llm.LLM("replay", cassette_dir=self.dir).complete("review", "sys", "user text")
        self.assertEqual(rp.text, r.text)
        self.assertTrue(rp.replayed)
        self.assertEqual(rp.usd, 0.0)

    def test_replay_key_ignores_crlf(self):
        self.assertEqual(llm.request_key("p", "a\r\nb", "c"), llm.request_key("p", "a\nb", "c"))

    def test_replay_miss_is_loud(self):
        with self.assertRaises(llm.ReplayMiss) as cm:
            llm.LLM("replay", cassette_dir=self.dir).complete("review", "s", "never recorded")
        self.assertIn("NIGHTSHIFT_LLM=ollama", str(cm.exception))

    def test_openai_compatible_shape(self):
        t = FakeTransport([{"choices": [{"message": {"content": "hi"}}],
                            "usage": {"prompt_tokens": 5, "completion_tokens": 2}}])
        with mock.patch.dict(os.environ, {"OPENAI_BASE_URL": "http://x/v1", "OPENAI_API_KEY": "k"}):
            r = llm.LLM("openai", "m", cassette_dir=self.dir, transport=t).complete("p", "s", "u")
        self.assertEqual(r.text, "hi")
        self.assertTrue(t.calls[0][0].endswith("/chat/completions"))

    def test_retry_on_transient_then_success(self):
        t = FakeTransport([transient(), transient(), ANTH_OK])
        retries = []
        latch = StopLatch()
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k"}):
            c = llm.LLM("anthropic", "claude-haiku-5-5", cassette_dir=self.dir, transport=t,
                        on_retry=lambda a, e: retries.append(a), latch=latch)
            with mock.patch.object(latch, "wait", return_value=False):
                r = c.complete("p", "s", "u")
        self.assertEqual(len(retries), 2)
        self.assertIn("ok", r.text)

    def test_non_transient_error_not_retried(self):
        t = FakeTransport([llm.LLMError("HTTP 400: bad"), ANTH_OK])
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k"}):
            c = llm.LLM("anthropic", "claude-haiku-5-5", cassette_dir=self.dir, transport=t)
            with self.assertRaises(llm.LLMError):
                c.complete("p", "s", "u")
        self.assertEqual(len(t.calls), 1)

    def test_kill_abandons_in_flight_call(self):
        latch = StopLatch()

        def slow(url, headers, body):
            time.sleep(5)
            return ANTH_OK
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k"}):
            c = llm.LLM("anthropic", "claude-haiku-5-5", cassette_dir=self.dir, transport=slow, latch=latch)
            threading.Timer(0.3, lambda: latch.trip("kill", persist=False)).start()
            t0 = time.monotonic()
            with self.assertRaises(Stopped):
                c.complete("p", "s", "u")
            self.assertLess(time.monotonic() - t0, 3)
        self.assertEqual(os.listdir(self.dir), [])  # nothing recorded from a killed call

    def test_L14_malformed_reply_becomes_llmerror(self):
        for bad in [ValueError("Expecting value: line 1"), {"content": "not a list", "usage": None}]:
            def transport(url, headers, body, bad=bad):
                if isinstance(bad, Exception):
                    raise bad
                return bad
            with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k"}):
                c = llm.LLM("anthropic", "claude-haiku-5-5", cassette_dir=self.dir, transport=transport)
                with self.assertRaises(llm.LLMError):
                    c.complete("p", "s", "u")

    def test_L22_max_tokens_with_no_answer_is_a_named_error(self):
        reply = {"content": [{"type": "thinking", "thinking": ""}], "stop_reason": "max_tokens",
                 "usage": {"input_tokens": 10, "output_tokens": 300}}
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k"}):
            c = llm.LLM("anthropic", "claude-opus-5-5", cassette_dir=self.dir, transport=FakeTransport([reply]))
            with self.assertRaises(llm.LLMError) as cm:
                c.complete("p", "s", "u")
        self.assertIn("max_tokens", str(cm.exception))
        from nightshift import agent
        self.assertGreaterEqual(agent.PLAN_MAX_TOKENS, 2000)

    def test_none_backend(self):
        c = llm.LLM("none", cassette_dir=self.dir)
        self.assertFalse(c.available)
        with self.assertRaises(llm.LLMError):
            c.complete("p", "s", "u")

    def test_real_http_against_stub_ollama(self):
        """The OpenAI-compatible/Ollama path over a real socket (no Ollama needed)."""
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers["content-length"])
                body = json.loads(self.rfile.read(n))
                out = json.dumps({"choices": [{"message": {"content": "model=" + body["model"]}}],
                                  "usage": {"prompt_tokens": 3, "completion_tokens": 1}}).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with mock.patch.dict(os.environ, {"OLLAMA_HOST": f"http://127.0.0.1:{srv.server_port}"}):
                r = llm.LLM("ollama", "llama3", cassette_dir=self.dir).complete("p", "s", "u")
            self.assertEqual(r.text, "model=llama3")
            self.assertEqual(r.usd, 0.0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_extract_json(self):
        self.assertEqual(llm.extract_json('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(llm.extract_json('Sure! {"a": {"b": 2}} hope that helps }'), {"a": {"b": 2}})
        with self.assertRaises(ValueError):
            llm.extract_json("no json here")

    def test_env_loader_returns_names_only(self):
        p = os.path.join(self.dir, ".env")
        with open(p, "w") as f:
            f.write("# c\nNIGHTSHIFT_TEST_X=abc\nEMPTY=\n")
        try:
            names = llm.load_env_file(p)
            self.assertEqual(names, ["NIGHTSHIFT_TEST_X"])
        finally:
            os.environ.pop("NIGHTSHIFT_TEST_X", None)


if __name__ == "__main__":
    unittest.main()

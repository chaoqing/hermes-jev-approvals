#!/usr/bin/env python3
"""Unit tests for the Cloudflare /ai/run dialect: envelope wrap, gateway header,
double-result unwrap, defaults. No network, no hermes imports.
"""
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile

os.environ.setdefault("JEV_APPROVAL_LOG",
                      str(pathlib.Path(tempfile.mkdtemp()) / "decisions.jsonl"))

_PLUGIN_DIR = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("typesafe_jev_cf", _PLUGIN_DIR / "__init__.py")
assert spec and spec.loader
plug = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plug)

CF_URL = "https://api.cloudflare.com/client/v4/accounts/acct123/ai/run"

ANSWERS = {"model": "jev-1.13.0",
           "answers": {"verdict": {"type": "choice", "choice": "DENY", "confidence": 0.9,
                                   "probabilities": {"APPROVE": 0.03, "DENY": 0.9,
                                                     "ESCALATE": 0.07}}},
           "usage": {"input_tokens": 10, "output_tokens": 2}}

failures = []


def check(name, cond):
    print(("PASS" if cond else "FAIL") + " " + name)
    if not cond:
        failures.append(name)


# --- detection --------------------------------------------------------------
check("detect api.cloudflare.com/ai/run", plug._is_cloudflare_run(CF_URL))
check("detect workers-ai rest path",
      plug._is_cloudflare_run("https://api.cloudflare.com/client/v4/accounts/a/ai/run/"))
check("reject other path", not plug._is_cloudflare_run(
    "https://api.cloudflare.com/client/v4/accounts/a/ai/gateway/x/chat/completions"))
check("reject lookalike host", not plug._is_cloudflare_run(
    "https://evil-cloudflare.com/client/v4/accounts/a/ai/run"))
check("reject typesafe host", not plug._is_cloudflare_run("https://api.typesafe.ai/v1"))

# --- request wrapping -------------------------------------------------------
body = {"state": {"command": "rm -rf /"}, "model": "typesafe/jev", "questions": {"q": 1}}
wrapped = plug._wrap_cloudflare(body)
check("model stays top-level", wrapped["model"] == "typesafe/jev")
check("state/questions move under input",
      wrapped["input"] == {"state": body["state"], "questions": body["questions"]})
check("no native keys leak beside input", set(wrapped) == {"model", "input"})

# --- response unwrapping ----------------------------------------------------
sync = {"success": True, "errors": [], "messages": [], "result": ANSWERS}
job = {"success": True, "result": {"state": "Completed", "result": ANSWERS}}
check("unwrap single result", plug._unwrap_cloudflare(sync) is ANSWERS)
check("unwrap async job", plug._unwrap_cloudflare(job) is ANSWERS)
err = {"success": False, "errors": [{"code": 7000, "message": "Invalid request body"}]}
check("error shape passes through", plug._unwrap_cloudflare(err) is err)
native = {"answers": {"x": 1}}
check("native shape untouched", plug._unwrap_cloudflare(native) is native)
bait = {"success": True, "result": {"narrative": "not a decision answer"}}
check("non-answers result untouched", plug._unwrap_cloudflare(bait) is bait)

# --- _post integration through the one network seam -------------------------
sent = {}


class FakeResp(io.BytesIO):
    status = 200
    headers = {"cf-ray": "test-ray"}


def fake_urlopen(req, timeout):
    sent["url"] = req.full_url
    sent["body"] = json.loads(req.data)
    sent["headers"] = {k.lower(): v for k, v in req.headers.items()}
    return FakeResp(json.dumps(job).encode())


os.environ["TEST_CF_TOKEN"] = "cf-token-under-test"
_real_setting, _real_urlopen = plug._setting, plug._urlopen
plug._setting = lambda k, default=None: {"key_env": "TEST_CF_TOKEN",
                                         "gateway_id": "ai-api"}.get(k, default)
plug._urlopen = fake_urlopen
try:
    got = plug._post(CF_URL, dict(body), 10.0)
finally:
    plug._setting, plug._urlopen = _real_setting, _real_urlopen

check("posts to the full endpoint untouched", sent["url"] == CF_URL)
check("wire body is the cf envelope",
      set(sent["body"]) == {"model", "input"} and "state" in sent["body"]["input"])
check("cf-aig-gateway-id header sent", sent["headers"].get("cf-aig-gateway-id") == "ai-api")
check("key_env token becomes Bearer",
      sent["headers"].get("authorization") == "Bearer cf-token-under-test")
check("_post returns unwrapped answers", got.get("answers") == ANSWERS["answers"])
check("transport metadata kept after unwrap",
      got[plug._TRANSPORT_KEY]["request_id"] == "test-ray")

# --- client defaults --------------------------------------------------------
client = plug.JevClient(base_url=CF_URL)
check("cf default model is the catalog alias", client._default_model() == "typesafe/jev")
check("typesafe default unchanged",
      plug.JevClient(base_url="https://api.typesafe.ai/v1")._default_model() == "jev-latest")

print()
if failures:
    print(f"{len(failures)} FAILED: {failures}")
    sys.exit(1)
print("all cloudflare-dialect checks passed")

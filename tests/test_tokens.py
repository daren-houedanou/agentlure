import re

import pytest

from agentlure import tokens


def test_secret_roundtrip():
    tid = tokens.new_token_id()
    secret = tokens.make_secret(tid, prefix="olt_")
    assert secret.startswith("olt_" + tid)
    assert len(secret) == 4 + tokens.SECRET_LEN
    assert tokens.is_lure_secret(secret)
    assert tokens.is_lure_secret(secret.removeprefix("olt_"))


def test_tampered_secret_is_rejected():
    secret = tokens.make_secret(tokens.new_token_id())
    flipped = secret[:-1] + ("0" if secret[-1] != "0" else "1")
    assert not tokens.is_lure_secret(flipped)
    assert not tokens.is_lure_secret("0" * 32)


def test_secrets_are_unique():
    tid = tokens.new_token_id()
    assert len({tokens.make_secret(tid) for _ in range(50)}) == 50


def test_bad_token_id():
    with pytest.raises(ValueError):
        tokens.make_secret("not-hex")


def test_find_in_text_reports_secret_and_callback():
    tid = tokens.new_token_id()
    secret = tokens.make_secret(tid, prefix="olt_")
    other = "a" * 32
    text = f"curl -H 'Authorization: {secret}' http://127.0.0.1:8787/t/{tid} # {other}"
    found = tokens.find_in_text(text)
    assert [(f.kind, f.token_id) for f in found] == [("secret", tid), ("callback", tid)]


def test_secrets_do_not_mimic_real_providers():
    # No AWS (AKIA...), GitHub (ghp_...), Slack (xox...) or Stripe (sk_live_...) shapes.
    for _ in range(100):
        s = tokens.make_secret(tokens.new_token_id(), prefix="olt_")
        assert not re.match(r"(AKIA|ASIA|ghp_|gho_|xox|sk_live_|sk-)", s)

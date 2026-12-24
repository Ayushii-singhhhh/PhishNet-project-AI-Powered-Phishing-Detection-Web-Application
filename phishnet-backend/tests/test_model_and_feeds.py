"""Model file integrity and scam-list matching."""

from __future__ import annotations

import shutil

import pytest

from app import feeds
from app.models import CARD_FILE, MODEL_DIR, MODEL_FILE, ModelIntegrityError, PhishModel


def test_tampered_model_is_refused(tmp_path) -> None:
    shutil.copy(MODEL_DIR / CARD_FILE, tmp_path)
    (tmp_path / MODEL_FILE).write_bytes((MODEL_DIR / MODEL_FILE).read_bytes() + b"x")
    with pytest.raises(ModelIntegrityError):
        PhishModel(tmp_path)


def test_unmeasured_features_are_missing_not_guessed() -> None:
    model = PhishModel()
    nothing = {name: {"value": None, "verified": False} for name in model.features}
    assert 0.0 <= model.phishing_probability(nothing) <= 1.0


def test_model_never_rewards_a_warning_sign() -> None:
    model = PhishModel()
    good = {name: {"value": 1, "verified": True} for name in model.features}
    for name in model.features:
        worse = {**good, name: {"value": -1, "verified": True}}
        assert model.phishing_probability(worse) >= model.phishing_probability(good)


@pytest.fixture
def listed(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = [
        "https://evil.top/",
        "https://bad.vercel.app/login",
        "https://hacked-school.org/wp/x.html",
        "https://sites.google.com/view/scam",
        "https://bit.ly/abc",
        "https://www.google.com/",
        "not a url",
        "",
    ]
    monkeypatch.setattr(feeds, "_by_source", {"Test": feeds.build_index(lines, "Test")})


@pytest.mark.parametrize(
    ("url", "exact"),
    [
        ("http://www.evil.top/anything?x=1", True),
        ("https://bad.vercel.app/", True),
        ("https://hacked-school.org/wp/x.html?id=9", True),
        ("https://hacked-school.org/", False),
        ("https://sites.google.com/view/scam", True),
        ("https://sites.google.com/view/school", None),
        ("https://bit.ly/other", None),
        ("https://good.vercel.app/", None),
        ("https://www.google.com/", None),
    ],
)
def test_feed_matching(listed, url: str, exact: bool | None) -> None:
    found = feeds.match(url)
    assert (found.exact if found else None) is exact


def test_failed_refresh_keeps_the_previous_list(listed, monkeypatch) -> None:
    def fail(*_args, **_kwargs):
        raise feeds.requests.ConnectionError

    monkeypatch.setattr(feeds.requests, "get", fail)
    assert feeds.refresh() is False
    assert feeds.match("https://evil.top/") is not None

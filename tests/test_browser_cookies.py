"""Loading an account's cookies into Chromium, with a CDP session that refuses what
Chromium refuses."""

from __future__ import annotations

import logging

import pytest

from muse2api.accounts import Account
from muse2api.drivers.browser.cdp import CDPError
from muse2api.drivers.browser.driver import BrowserDriver


class _ChromiumCookies:
    """Network.setCookie as Chromium sanitizes it: a ``__Host-`` cookie must be
    host-only (no Domain), on path ``/`` and secure, a prefixed cookie set by URL needs an
    https URL, and every cookie needs a url or a domain."""

    closed = False

    def __init__(self, refuse: tuple[str, ...] = ()) -> None:
        self.set: dict[str, dict] = {}
        self.refuse = refuse
        """Names Chromium refuses for a reason not modelled here (a bad name, a bad value)."""

    async def send(self, method: str, params: dict | None = None, timeout: float = 30.0) -> dict:
        assert method == "Network.setCookie"
        params = dict(params or {})
        name = params["name"]
        if name in self.refuse:
            raise CDPError("Sanitizing cookie failed")
        if "url" not in params and "domain" not in params:
            raise CDPError("At least one of the url or domain needs to be specified")
        if name.lower().startswith("__host-") and (
            "domain" in params or params.get("path") != "/" or not params.get("secure")
        ):
            raise CDPError("Sanitizing cookie failed")
        prefixed = name.lower().startswith(("__host-", "__secure-"))
        if prefixed and "url" in params and not params["url"].startswith("https://"):
            raise CDPError("Sanitizing cookie failed")
        if name.lower().startswith("__secure-") and not params.get("secure"):
            raise CDPError("Sanitizing cookie failed")
        self.set[name] = params
        return {}


async def test_host_prefixed_cookie_is_set_host_only_on_the_site():
    session = _ChromiumCookies()
    account = Account(id="a0", cookies={"hatch_sess": "s", "__Host-hatch_one_tap": "t"})
    await BrowserDriver._set_cookies(session, account)  # type: ignore[arg-type]
    host = session.set["__Host-hatch_one_tap"]
    assert host["url"] == "https://muse.ai/"
    assert "domain" not in host
    assert host["path"] == "/" and host["secure"] is True and host["value"] == "t"


async def test_other_cookies_keep_the_site_wide_domain():
    session = _ChromiumCookies()
    account = Account(
        id="a0",
        cookies={"hatch_sess": "s", "__Secure-x": "y", "empty": ""},
        cookie_expires={"hatch_sess": 4_000_000_000},
    )
    await BrowserDriver._set_cookies(session, account)  # type: ignore[arg-type]
    assert set(session.set) == {"hatch_sess", "__Secure-x"}
    for params in session.set.values():
        assert params["domain"] == ".muse.ai" and "url" not in params
        assert params["path"] == "/" and params["secure"] is True
    assert session.set["hatch_sess"]["expires"] == 4_000_000_000


@pytest.mark.parametrize("name", ["__Host-a", "__host-b"])
async def test_host_prefix_is_matched_like_chromium(name):
    # Chromium matches the __Host- prefix case-insensitively.
    session = _ChromiumCookies()
    await BrowserDriver._set_cookies(session, Account(id="a0", cookies={name: "v"}))  # type: ignore[arg-type]
    assert "domain" not in session.set[name]


async def test_a_refused_extra_cookie_is_skipped_and_the_rest_load(caplog):
    session = _ChromiumCookies(refuse=("bad_extra",))
    account = Account(
        id="a0",
        cookies={"hatch_sess": "s", "bad_extra": "secret-extra-value", "later": "l"},
    )
    with caplog.at_level(logging.WARNING):
        await BrowserDriver._set_cookies(session, account)  # type: ignore[arg-type]
    assert set(session.set) == {"hatch_sess", "later"}
    assert "bad_extra" in caplog.text
    assert "secret-extra-value" not in caplog.text


@pytest.mark.parametrize("name", ["hatch_sess", "hatch_gw", "hatch_vml", "hatch_native_auth_device"])
async def test_a_refused_session_cookie_still_fails(name, caplog):
    session = _ChromiumCookies(refuse=(name,))
    account = Account(id="a0", cookies={name: "secret-session-value", "other": "o"})
    with caplog.at_level(logging.DEBUG), pytest.raises(CDPError):
        await BrowserDriver._set_cookies(session, account)  # type: ignore[arg-type]
    assert "secret-session-value" not in caplog.text


async def test_a_closed_connection_is_not_mistaken_for_a_refused_cookie():
    session = _ChromiumCookies(refuse=("extra",))
    session.closed = True
    with pytest.raises(CDPError):
        await BrowserDriver._set_cookies(session, Account(id="a0", cookies={"extra": "e"}))  # type: ignore[arg-type]

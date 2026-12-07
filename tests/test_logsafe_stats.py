import json
import logging
import os
import re
import stat

import pytest

from finnproxy import logsafe
from finnproxy.stats import Stats


def test_only_fixed_vocabulary_is_logged(caplog):
    with caplog.at_level(logging.DEBUG, logger="finnproxy"):
        logsafe.log_event("upstream_connect_failed", prefix="datafeeder")
        logsafe.log_event("reload_failed")
    assert [r.getMessage() for r in caplog.records] == ["upstream_connect_failed prefix=datafeeder", "reload_failed"]


@pytest.mark.parametrize("code,prefix", [("GET /v1/bars/NVDA", None), ("upstream_connect_failed", "/v1/bars/NVDA"),
                                          ("upstream_connect_failed", "127.0.0.1"), ("made_up", None)])
def test_anything_outside_the_vocabulary_is_refused(code, prefix):
    with pytest.raises(ValueError):
        logsafe.log_event(code, prefix=prefix)


def test_route_id_may_be_logged(caplog):
    with caplog.at_level(logging.DEBUG, logger="finnproxy"):
        logsafe.log_event("upstream_timeout", prefix="eventhub", route="EH2")
    assert caplog.records[0].getMessage() == "upstream_timeout prefix=eventhub route=EH2"


def test_stats_counts_and_writes_atomically_mode_600(tmp_path):
    s = Stats(open_streams=lambda: 2, cert_days=lambda: 12)
    s.request("datafeeder", 200); s.request("datafeeder", 404); s.request("eventhub", 502); s.request(None, 404)
    s.refusal("route_not_allowed"); s.refusal("rate_limited"); s.refusal("too_many_streams"); s.upstream_error()
    f = tmp_path / "run" / "stats.json"
    s.write(f)
    d = json.loads(f.read_text())
    assert d["requests"]["datafeeder"] == {"2xx": 1, "4xx": 1}
    assert d["requests"]["eventhub"] == {"5xx": 1} and d["requests"]["unknown"] == {"4xx": 1}
    assert d["route_not_allowed"] == 1 and d["rate_limited"] == 1 and d["too_many_streams"] == 1 and d["upstream_errors"] == 1
    assert d["open_streams"] == 2 and d["cert_expiry_days"] == 12
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600
    assert not [p for p in f.parent.iterdir() if p.name != "stats.json"]


def test_stats_hold_no_address_path_or_token(tmp_path):
    s = Stats(open_streams=lambda: 0, cert_days=lambda: None)
    s.request("datafeeder", 401)
    f = tmp_path / "stats.json"
    s.write(f)
    text = f.read_text()
    assert not re.search(r"\d+\.\d+\.\d+\.\d+|/v1|df_|Bearer", text)

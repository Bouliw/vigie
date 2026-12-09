"""Fixes from the December 2026 review: proxies, slots, workbook columns, settings writes."""

import threading
import time
import urllib.request

import pytest

from vigie import userdirs
from vigie.assess import questionnaire
from vigie.atlas import agent


def test_a_provider_on_this_machine_is_reached_without_the_proxy():
    local = agent._opener("http://127.0.0.1:1234/v1/chat/completions")
    assert local is agent._opener("http://localhost:7860/api")
    # An empty ProxyHandler replaces the one built from HTTP(S)_PROXY and adds no handler itself
    assert not any(isinstance(h, urllib.request.ProxyHandler) for h in local.handlers)
    assert agent._opener("https://api.example.com/v1") is not local


def test_the_slot_is_given_back_when_the_exchange_is_really_over():
    done = threading.Event()

    def slow(system, user):
        time.sleep(0.3)
        return "late", "model"

    with pytest.raises(agent.AgentTimeout):
        agent._within(0.05, slow, "system", "user", done.set)
    assert not done.is_set()  # still running in the background
    assert done.wait(2)


def test_the_slot_is_given_back_when_nothing_is_asked():
    calls = []
    with pytest.raises(agent.AgentError):
        agent.ask(" ", atlas=None, contexts=[], finished=lambda: calls.append(1))
    assert calls == [1]


def test_workbook_columns_stop_at_xfd():
    assert questionnaire._column_index("XFD7", 0) == 16_383
    assert questionnaire._column_index("7", 3) == 3
    for reference in ("XFE1", "AAAA1", "ZZZZZZZZ1"):
        with pytest.raises(questionnaire.QuestionnaireError):
            questionnaire._column_index(reference, 0)


def test_settings_written_at_the_same_time_are_all_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(userdirs, "config_dir", lambda: tmp_path)
    threads = [
        threading.Thread(target=userdirs.save_config, args=({f"k{i}": i},)) for i in range(20)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    config = userdirs.load_config()
    assert all(config.get(f"k{i}") == i for i in range(20))
    assert not list(tmp_path.glob(".config.*.tmp"))

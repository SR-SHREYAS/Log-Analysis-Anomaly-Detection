"""Tests for processor.py detection helpers.

Run with:  pytest test_processor.py -v
"""
import time
from collections import deque
from threading import Event
from unittest.mock import MagicMock, patch

import numpy as np
import pytest
from sklearn.ensemble import IsolationForest

import processor
from processor import (
    KAFKA_RECONNECT_BACKOFF_MAX_MS,
    KAFKA_RECONNECT_BACKOFF_MS,
    KAFKA_RECONNECT_INITIAL_DELAY_SEC,
    KAFKA_RETRY_BACKOFF_MS,
    OLLAMA_COOLDOWN_SEC,
    OLLAMA_MODEL,
    TRAIN_INTERVAL,
    DatabaseWriteError,
    build_log_bindings,
    check_rate_anomaly,
    has_keyword_indicator,
    is_duplicate_kafka_coordinate,
    optional_text,
    persist_log,
    run_ai_analysis,
    train_if_needed,
)

# ---------------------------------------------------------------------------
# has_keyword_indicator
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("Database connection error", True),
    ("CRITICAL: out of memory", True),
    ("Task failed with code 1", True),
    ("User login successful", False),
    ("Health check passed", False),
    ("Cache refreshed", False),
    ("", False),
    ("Error", True),          # single word
    ("something went wrong with failover", True),   # "fail" substring in "failover"
])
def test_has_keyword_indicator(text, expected):
    assert has_keyword_indicator(text) is expected


# ---------------------------------------------------------------------------
# check_rate_anomaly
# ---------------------------------------------------------------------------

def _trained_model():
    """Return a small IsolationForest fitted on low-rate data."""
    x = np.array([[1.0], [2.0], [1.5], [3.0], [2.5], [1.8], [0.5], [4.0], [2.2], [1.2]])
    model = IsolationForest(contamination=0.05, random_state=42)
    model.fit(x)
    return model


def test_rate_anomaly_detects_high_rate():
    model = _trained_model()
    history = deque([[x] for x in [1.0, 2.0, 1.5, 3.0, 2.5, 1.8, 0.5, 4.0, 2.2, 1.2]], maxlen=50)
    assert check_rate_anomaly(100.0, history, model) is True


def test_rate_anomaly_ignores_low_rate():
    model = _trained_model()
    history = deque([[x] for x in [1.0, 2.0, 1.5, 3.0, 2.5, 1.8, 0.5, 4.0, 2.2, 1.2]], maxlen=50)
    # Rate is high but below the floor
    assert check_rate_anomaly(5.0, history, model) is False


def test_rate_anomaly_returns_false_when_model_none():
    history = deque([[1.0]], maxlen=50)
    assert check_rate_anomaly(100.0, history, None) is False


def test_rate_anomaly_returns_false_when_short_history():
    model = _trained_model()
    history = deque(maxlen=50)  # empty
    assert check_rate_anomaly(100.0, history, model) is False


# ---------------------------------------------------------------------------
# train_if_needed
# ---------------------------------------------------------------------------

def test_train_if_needed_creates_model_from_none():
    # Provide enough history (2D arrays as produced by the main loop)
    history = deque([[1.0], [2.0], [1.5], [3.0], [2.5], [1.8], [0.5], [4.0], [2.2], [1.2]])
    last_time = time.time() - TRAIN_INTERVAL - 10  # stale
    model = None
    new_model, _ = train_if_needed(model, history, last_time)
    assert new_model is not None
    assert hasattr(new_model, "predict")


def test_train_if_needed_skips_when_fresh():
    history = deque([1.0, 2.0])
    last_time = time.time() - 10  # well within interval
    model_old = _trained_model()
    new_model, t = train_if_needed(model_old, history, last_time)
    assert new_model is model_old  # same object, not retrained


def test_train_if_needed_skips_when_too_few_samples():
    history = deque([1.0])  # only 1 sample
    last_time = time.time() - TRAIN_INTERVAL - 10
    model, t = train_if_needed(None, history, last_time)
    assert model is None  # still None, couldn't train
    assert t == last_time  # last_train_time unchanged


# ---------------------------------------------------------------------------
# run_ai_analysis
# ---------------------------------------------------------------------------

def test_run_ai_analysis_cooldown():
    """When within cooldown window, should return cooldown message."""
    now = time.time()
    recent_failure = now - 5  # 5 seconds ago, well within 30s cooldown
    is_anom, summary, new_failure = run_ai_analysis(
        "some error", {"service": "test"}, recent_failure
    )
    assert is_anom is True
    assert "cooldown" in summary.lower()
    assert new_failure == recent_failure  # unchanged


def test_run_ai_analysis_ollama_returns_normal():
    """When Ollama returns 'Normal', the detector outcome is preserved."""
    log_data = {"service": "test"}
    past_failure = time.time() - OLLAMA_COOLDOWN_SEC - 10  # well past cooldown

    with patch("processor._ollama_client.chat") as mock_chat:
        mock_chat.return_value = {
            "message": {"content": "Normal"}
        }
        is_anom, summary, new_failure = run_ai_analysis(
            "some info log", log_data, past_failure
        )
    assert is_anom is True
    assert "Unavailable" in summary
    assert new_failure == past_failure


def test_run_ai_analysis_ollama_returns_analysis():
    """When Ollama returns analysis text, anomaly stands and summary is preserved."""
    log_data = {"service": "test"}
    past_failure = time.time() - OLLAMA_COOLDOWN_SEC - 10

    with patch("processor._ollama_client.chat") as mock_chat:
        mock_chat.return_value = {
            "message": {
                "content": (
                    "Database pool exhausted. Fix: restart pool, "
                    "increase max connections."
                )
            }
        }
        is_anom, summary, new_failure = run_ai_analysis(
            "DB connection error", log_data, past_failure
        )
    assert is_anom is True
    assert "Database pool exhausted" in summary
    assert new_failure == past_failure


def test_run_ai_analysis_ollama_exception():
    """When Ollama raises, should update failure time and return fallback."""
    log_data = {"service": "test"}
    past_failure = time.time() - OLLAMA_COOLDOWN_SEC - 10

    with patch("processor._ollama_client.chat", side_effect=Exception("Ollama down")):
        is_anom, summary, new_failure = run_ai_analysis(
            "some error", log_data, past_failure
        )
    assert is_anom is True
    assert "Unavailable" in summary
    # new_failure should be recent (updated to now)
    assert new_failure > past_failure


def test_run_ai_analysis_uses_configured_model():
    """The chat() call must use OLLAMA_MODEL, not a hardcoded model name."""
    log_data = {"service": "test"}
    past_failure = time.time() - OLLAMA_COOLDOWN_SEC - 10

    with patch("processor._ollama_client.chat") as mock_chat:
        mock_chat.return_value = {"message": {"content": "Normal"}}
        run_ai_analysis("some info log", log_data, past_failure)

    assert mock_chat.call_args.kwargs["model"] == OLLAMA_MODEL


def test_run_ai_analysis_uses_module_ollama_model(monkeypatch):
    """run_ai_analysis always uses the current module-level OLLAMA_MODEL
    rather than a hardcoded literal, so changing OLLAMA_MODEL changes the
    model used with no code change. (This does not exercise os.getenv itself.)
    (monkeypatch.setattr on the already-imported module is used instead of
    importlib.reload, because reloading processor.py re-executes its
    module-level prometheus_client.Counter/Histogram registrations and
    raises "Duplicated timeseries in CollectorRegistry".)
    """
    assert processor.OLLAMA_MODEL == "llama3.2:1b"  # unchanged default

    monkeypatch.setattr(processor, "OLLAMA_MODEL", "custom-model:latest")

    log_data = {"service": "test"}
    past_failure = time.time() - OLLAMA_COOLDOWN_SEC - 10
    with patch("processor._ollama_client.chat") as mock_chat:
        mock_chat.return_value = {"message": {"content": "Normal"}}
        processor.run_ai_analysis("some info log", log_data, past_failure)

    assert mock_chat.call_args.kwargs["model"] == "custom-model:latest"


def test_build_kafka_consumer_sets_backoff_config():
    with patch("processor.KafkaConsumer") as mock_consumer:
        class EmptyConsumer:
            def __iter__(self):
                return iter(())

            def close(self):
                return None

        with (
            patch("processor.TemplateMiner"),
            patch("processor.TemplateMinerConfig"),
            patch("processor.create_database_pool") as mock_pool,
            patch("processor.start_http_server"),
            patch("processor.start_health_server"),
            patch("processor.signal.signal"),
            patch("processor.os.path.exists", return_value=False),
            patch(
                "processor.os.getenv",
                side_effect=lambda key, default=None: {
                    "ORACLE_APP_PASSWORD": "test-password",
                    "KAFKA_BROKER": "localhost:9092",
                    "LOG_LEVEL": "INFO",
                }.get(key, default),
            ),
            patch("processor.threading.Event") as mock_event,
        ):
            ready_cursor = (
                mock_pool.return_value.acquire.return_value.cursor.return_value.__enter__.return_value
            )
            ready_cursor.execute.return_value = None
            mock_event.return_value.is_set.side_effect = [False, True]
            mock_consumer.return_value = EmptyConsumer()
            from processor import main

            main()

    _, kwargs = mock_consumer.call_args
    assert kwargs["retry_backoff_ms"] == KAFKA_RETRY_BACKOFF_MS
    assert kwargs["reconnect_backoff_ms"] == KAFKA_RECONNECT_BACKOFF_MS
    assert kwargs["reconnect_backoff_max_ms"] == KAFKA_RECONNECT_BACKOFF_MAX_MS
    assert kwargs["enable_auto_commit"] is False


def test_main_reconnects_with_exponential_backoff_sequence():
    stop_event = Event()
    waits = []

    class FailingConsumer:
        def __init__(self):
            self._count = 0

        def __iter__(self):
            return self

        def __next__(self):
            self._count += 1
            if self._count == 1:
                raise Exception("stream interrupted")
            raise StopIteration

        def close(self):
            return None

    def wait_fn(delay):
        waits.append(delay)
        if len(waits) >= 2:
            stop_event.set()
            return True
        return False

    with (
        patch(
            "processor.KafkaConsumer",
            side_effect=[Exception("connect fail"), FailingConsumer()],
        ),
        patch("processor.TemplateMiner"),
        patch("processor.TemplateMinerConfig"),
        patch("processor.create_database_pool") as mock_pool,
        patch("processor.start_http_server"),
        patch("processor.start_health_server"),
        patch("processor.signal.signal"),
        patch("processor.os.path.exists", return_value=False),
        patch(
            "processor.os.getenv",
            side_effect=lambda key, default=None: {
                "ORACLE_APP_PASSWORD": "test-password",
                "KAFKA_BROKER": "localhost:9092",
                "LOG_LEVEL": "INFO",
            }.get(key, default),
        ),
        patch("processor.threading.Event", return_value=stop_event),
    ):
        ready_cursor = (
            mock_pool.return_value.acquire.return_value.cursor.return_value.__enter__.return_value
        )
        ready_cursor.execute.return_value = None
        stop_event.wait = wait_fn
        from processor import main

        main()

    assert waits == [KAFKA_RECONNECT_INITIAL_DELAY_SEC, KAFKA_RECONNECT_INITIAL_DELAY_SEC]


def test_main_exponential_backoff_sequence_and_cap():
    stop_event = Event()
    waits = []

    def wait_fn(delay):
        waits.append(delay)
        if len(waits) >= 8:
            stop_event.set()
            return True
        return False

    with (
        patch("processor.KafkaConsumer", side_effect=Exception("connection fail")),
        patch("processor.TemplateMiner"),
        patch("processor.TemplateMinerConfig"),
        patch("processor.create_database_pool") as mock_pool,
        patch("processor.start_http_server"),
        patch("processor.start_health_server"),
        patch("processor.signal.signal"),
        patch("processor.os.path.exists", return_value=False),
        patch(
            "processor.os.getenv",
            side_effect=lambda key, default=None: {
                "ORACLE_APP_PASSWORD": "test-password",
                "KAFKA_BROKER": "localhost:9092",
                "LOG_LEVEL": "INFO",
            }.get(key, default),
        ),
        patch("processor.threading.Event", return_value=stop_event),
    ):
        ready_cursor = (
            mock_pool.return_value.acquire.return_value.cursor.return_value.__enter__.return_value
        )
        ready_cursor.execute.return_value = None
        stop_event.wait = wait_fn
        from processor import main

        main()

    assert waits == [1, 2, 4, 8, 16, 32, 60, 60]


# ---------------------------------------------------------------------------
# Oracle persistence
# ---------------------------------------------------------------------------

def test_optional_text_normalizes_oracle_empty_strings():
    assert optional_text("") is None
    assert optional_text(None) is None
    assert optional_text("trace-1") == "trace-1"


def test_build_log_bindings_preserves_kafka_coordinates():
    message = type("Message", (), {"topic": "raw-logs", "partition": 2, "offset": 42})()
    bindings = build_log_bindings(
        "Database error", {"service": "api", "level": "error", "timestamp": 100},
        3, True, "Investigate database", message,
    )
    assert bindings["kafka_topic"] == "raw-logs"
    assert bindings["kafka_partition"] == 2
    assert bindings["kafka_offset"] == 42
    assert bindings["level_value"] == "error"
    assert bindings["is_anomaly"] == "Y"
    assert bindings["timestamp_log"] == 100


def test_persist_log_commits_successfully():
    cursor = MagicMock()
    connection = MagicMock()
    connection.cursor.return_value.__enter__.return_value = cursor
    pool = MagicMock()
    pool.acquire.return_value = connection
    bindings = {"kafka_topic": "raw-logs", "kafka_partition": 0, "kafka_offset": 1}
    persist_log(pool, bindings)
    connection.commit.assert_called_once()
    cursor.execute.assert_called_once()


def test_persist_log_treats_only_replay_constraint_as_success(monkeypatch):
    class FakeIntegrityError(Exception):
        pass

    class OracleError:
        code = 1

        def __str__(self):
            return "ORA-00001: SENTINEL_APP.LOGS_KAFKA_COORDINATE_UK violated"

    monkeypatch.setattr(processor.oracledb, "IntegrityError", FakeIntegrityError)
    duplicate = FakeIntegrityError(OracleError())
    assert is_duplicate_kafka_coordinate(duplicate) is True

    cursor = MagicMock()
    cursor.execute.side_effect = duplicate
    connection = MagicMock()
    connection.cursor.return_value.__enter__.return_value = cursor
    pool = MagicMock()
    pool.acquire.return_value = connection

    assert persist_log(
        pool, {"kafka_topic": "raw-logs", "kafka_partition": 0, "kafka_offset": 1}
    ) is True
    connection.commit.assert_not_called()
    connection.rollback.assert_not_called()


def test_persist_log_raises_after_bounded_failures(monkeypatch):
    pool = MagicMock()
    pool.acquire.side_effect = RuntimeError("database down")
    monkeypatch.setattr("processor.DB_WRITE_RETRY_DELAY_SEC", 0)
    with pytest.raises(DatabaseWriteError):
        persist_log(pool, {"kafka_topic": "raw-logs", "kafka_partition": 0, "kafka_offset": 1})
    assert pool.acquire.call_count == 3


def test_versioned_event_is_scoped_and_never_falls_back():
    import json
    from uuid import uuid4

    event_id, org_id, key_id = uuid4(), uuid4(), uuid4()
    envelope = {
        "schema_version": 1,
        "event_id": str(event_id),
        "organization_id": str(org_id),
        "api_key_id": str(key_id),
        "accepted_at": "2026-12-07T12:00:00.123456789Z",
        "log": {"service": "api", "level": "ERROR", "message": "Connection failed", "labels": {"role": "primary"}},
    }
    event = processor.parse_event(json.dumps(envelope))
    assert event.organization_id == org_id
    assert event.api_key_id == key_id
    assert event.event_id == event_id
    assert event.accepted_at.microsecond == 123456
    for invalid in (
        dict(envelope, schema_version=True),
        dict(envelope, schema_version=2),
        dict(envelope, organization_id="missing"),
        {"organization_id": str(org_id), **envelope["log"]},
    ):
        with pytest.raises(processor.InvalidEvent):
            processor.parse_event(json.dumps(invalid))
    assert processor.parse_event(json.dumps(envelope["log"])).organization_id is None


def test_commit_advances_only_the_persisted_record_partition():
    from types import SimpleNamespace

    consumer = MagicMock()
    record = SimpleNamespace(topic="raw-logs", partition=1, offset=42)
    processor.commit_record(consumer, record)
    positions, = consumer.commit.call_args.args
    assert positions == {processor.TopicPartition("raw-logs", 1): processor.OffsetAndMetadata(43, None)}


def test_processing_context_isolates_overlapping_services_and_evicts(tmp_path):
    from datetime import datetime, timezone
    from uuid import uuid4

    contexts = processor.ProcessingContexts(3, 120, tmp_path)
    org_a, org_b = uuid4(), uuid4()
    same_service = {"service": "payments"}
    a = processor.IngestionEvent(same_service, org_a)
    b = processor.IngestionEvent(same_service, org_b)
    legacy = processor.IngestionEvent(same_service)
    state_a, state_b, state_legacy = (contexts.get(event, 0) for event in (a, b, legacy))
    for i in range(16):
        for state, org, rate, text in ((state_a, org_a, 1, "slow"), (state_b, org_b, 60, "fast")):
            event = processor.IngestionEvent(same_service, org, accepted_at=datetime.fromtimestamp(1000 + i / rate, timezone.utc))
            state.detect(event, text, 1000 + i / rate)
    assert state_a.miner is not state_b.miner
    assert state_a.history[-1][0] == pytest.approx(1)
    assert state_b.history[-1][0] == pytest.approx(60, rel=1e-4)
    assert not state_legacy.history
    assert state_a.model is not None and state_b.model is not None and state_a.model is not state_b.model
    assert state_a.path != state_b.path and state_a.path.is_file() and state_b.path.is_file()
    contexts.get(processor.IngestionEvent(same_service, uuid4()), 1)
    assert len(contexts.active) == 3
    restored = contexts.get(a, 2)
    assert restored is not state_a and restored.model is not None
    assert not restored.history
    contexts.get(b, 123)
    assert len(contexts.active) == 1

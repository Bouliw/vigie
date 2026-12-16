from datetime import datetime, timedelta, timezone

import pytest

from vigie.timeutils import UTC, ensure_utc, parse_iso8601

UTC_PLUS_2 = timezone(timedelta(hours=2))


class TestEnsureUtc:
    def test_converts_offset_to_utc(self):
        local = datetime(2024, 6, 1, 14, 0, tzinfo=UTC_PLUS_2)
        result = ensure_utc(local)
        assert result == datetime(2024, 6, 1, 12, 0, tzinfo=UTC)
        assert result.utcoffset() == timedelta(0)

    def test_rejects_naive_datetime(self):
        with pytest.raises(ValueError, match="naive"):
            ensure_utc(datetime(2024, 6, 1, 12, 0))


class TestParseIso8601:
    def test_trailing_z(self):
        expected = datetime(2019, 3, 19, 23, 34, 25, tzinfo=UTC)
        assert parse_iso8601("2019-03-19T23:34:25Z") == expected

    def test_seven_digit_fraction_is_truncated(self):
        # EVTX SystemTime format.
        result = parse_iso8601("2019-03-19T23:34:25.3754345Z")
        assert result.microsecond == 375434

    def test_short_fraction_is_padded(self):
        assert parse_iso8601("2024-01-01T00:00:00.5+00:00").microsecond == 500000

    def test_offset_is_converted(self):
        result = parse_iso8601("2024-06-01T14:00:00+02:00")
        assert result == datetime(2024, 6, 1, 12, 0, tzinfo=UTC)

    def test_space_separator(self):
        assert parse_iso8601("2024-06-01 12:00:00Z") == datetime(2024, 6, 1, 12, 0, tzinfo=UTC)

    def test_naive_uses_default_tz(self):
        result = parse_iso8601("2024-06-01T14:00:00", default_tz=UTC_PLUS_2)
        assert result == datetime(2024, 6, 1, 12, 0, tzinfo=UTC)

    def test_naive_without_default_is_rejected(self):
        with pytest.raises(ValueError, match="no timezone"):
            parse_iso8601("2024-06-01T14:00:00")

    @pytest.mark.parametrize("text", ["", "yesterday", "2024-13-01T00:00:00Z"])
    def test_invalid_input(self, text):
        with pytest.raises(ValueError):
            parse_iso8601(text)

    # Python 3.11 made fromisoformat() accept these and 3.10 rejects them: the result
    # must not depend on the interpreter (CI runs this file on 3.10 and on the latest).
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("2024-03-03T10:15:01.123+0100", datetime(2024, 3, 3, 9, 15, 1, 123000, tzinfo=UTC)),
            ("2024-03-03T10:15:01-0530", datetime(2024, 3, 3, 15, 45, 1, tzinfo=UTC)),
            ("2024-03-03T10:15:01+01", datetime(2024, 3, 3, 9, 15, 1, tzinfo=UTC)),
            ("2024-03-03T10:15:01,123Z", datetime(2024, 3, 3, 10, 15, 1, 123000, tzinfo=UTC)),
            ("2024-03-03 10:15:01,5", datetime(2024, 3, 3, 10, 15, 1, 500000, tzinfo=UTC)),
            ("2024-03-03 10:15:01.123 +0100", datetime(2024, 3, 3, 9, 15, 1, 123000, tzinfo=UTC)),
        ],
    )
    def test_forms_only_newer_pythons_read_are_read_everywhere(self, text, expected):
        assert parse_iso8601(text, default_tz=UTC) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("2024-03-03", datetime(2024, 3, 3, tzinfo=UTC)),
            ("2024-03-03T10Z", datetime(2024, 3, 3, 10, tzinfo=UTC)),
            ("2024-03-03T10:15z", datetime(2024, 3, 3, 10, 15, tzinfo=UTC)),
            ("2024-03-03t10:15:01-00:00", datetime(2024, 3, 3, 10, 15, 1, tzinfo=UTC)),
            ("  2024-03-03T10:15:01+14:00 ", datetime(2024, 3, 2, 20, 15, 1, tzinfo=UTC)),
        ],
    )
    def test_reduced_and_edge_forms(self, text, expected):
        assert parse_iso8601(text, default_tz=UTC) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "20240303T101501Z",  # basic format
            "2024-03-03T101501Z",
            "2024-W09-7T10:15:01Z",  # week date
            "2024-063T10:15:01Z",  # ordinal date
            "2024-03-03x10:15:01Z",  # separator other than T or a space
            "2024-03-03T24:00:00Z",
            "2024-03-03T23:59:60Z",  # leap second: datetime has none
            "2024-03-03T10:15:01+01:60",
            "2024-03-03T10:15:01+24:00",
            "2024-03-03T10:15:01+01:00:30",  # offset with seconds
            "2024-03-03T10:15:01.Z",  # empty fraction (3.10 read it)
            "2024-03-03T10:15:01Z+01:00",  # two offsets (3.10 read it)
            "2024-03-03+01:00",  # offset without a time (fromisoformat reads 01:00, naive)
            "٢٠٢٤-03-03T10:15:01Z",  # digits other than 0-9
        ],
    )
    def test_rejected_on_every_python(self, text):
        with pytest.raises(ValueError, match="invalid ISO 8601 timestamp"):
            parse_iso8601(text, default_tz=UTC)

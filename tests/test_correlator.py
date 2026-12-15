"""Tests for the DarkPulse identity correlation engine and scoring."""

from __future__ import annotations

import pytest

from darkpulse.core.aggregator import AggregatedResult, BreachRecord, QueryType, SourceResult
from darkpulse.core.correlator import IdentityGraph, IdentityNode, TimelineEntry
from darkpulse.core.scorer import FreshnessScorer, CredentialScore


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_record(**kwargs) -> BreachRecord:
    """Create a BreachRecord with sensible defaults."""
    defaults = dict(
        source="test",
        email="",
        username="",
        password="",
        hashed_password="",
        hash_type="",
        ip_address="",
        phone="",
        name="",
        domain="",
        breach_name="",
        breach_date=None,
        database_name="",
        is_stealer_log=False,
    )
    defaults.update(kwargs)
    return BreachRecord(**defaults)


def _make_aggregated(records: list[BreachRecord], query_value: str = "test") -> AggregatedResult:
    """Wrap records into an AggregatedResult."""
    sr = SourceResult(source_name="test", records=records)
    return AggregatedResult(
        query_type=QueryType.EMAIL,
        query_value=query_value,
        source_results=[sr],
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def graph() -> IdentityGraph:
    return IdentityGraph()


@pytest.fixture
def scorer() -> FreshnessScorer:
    return FreshnessScorer()


@pytest.fixture
def sample_records() -> list[BreachRecord]:
    """Records for jdoe@example.com from multiple sources."""
    return [
        _make_record(
            source="Dehashed",
            email="jdoe@example.com",
            username="johndoe",
            password="P@ssw0rd123",
            domain="example.com",
            breach_name="ExampleBreach2023",
            breach_date="2023-06-15",
        ),
        _make_record(
            source="Dehashed",
            email="jdoe@example.com",
            username="jdoe",
            hashed_password="5f4dcc3b5aa765d61d8327deb882cf99",
            hash_type="md5",
            ip_address="10.0.0.5",
            domain="example.com",
            breach_name="OldLeak2019",
            breach_date="2019-01-10",
        ),
        _make_record(
            source="HudsonRock",
            email="jdoe@example.com",
            username="johndoe",
            password="NewP@ss2024!",
            domain="example.com",
            breach_name="Stealer Log -- RedLine",
            breach_date="2024-02-20",
            is_stealer_log=True,
        ),
        _make_record(
            source="LeakCheck",
            email="jdoe@example.com",
            username="john.doe",
            hashed_password="5f4dcc3b5aa765d61d8327deb882cf99",
            hash_type="md5",
            domain="example.com",
            breach_name="AnotherSite2021",
            breach_date="2021-11-30",
        ),
        _make_record(
            source="HIBP",
            email="jdoe@example.com",
            domain="example.com",
            breach_name="MegaBreach2020",
            breach_date="2020-03-01",
        ),
    ]


@pytest.fixture
def multi_identity_records() -> list[BreachRecord]:
    """Records for two distinct identities."""
    return [
        _make_record(
            source="Dehashed",
            email="alice@example.com",
            username="alice_a",
            password="alice123",
            domain="example.com",
            breach_name="Breach_A",
            breach_date="2022-01-01",
        ),
        _make_record(
            source="Dehashed",
            email="bob@example.com",
            username="bobmaster",
            password="bob_pass",
            domain="example.com",
            breach_name="Breach_B",
            breach_date="2023-05-10",
        ),
        _make_record(
            source="Dehashed",
            email="alice@example.com",
            username="alice_work",
            password="workpass!",
            domain="example.com",
            breach_name="Breach_C",
            breach_date="2023-12-01",
        ),
    ]


# ---------------------------------------------------------------------------
# Identity graph building
# ---------------------------------------------------------------------------

class TestIdentityGraphBuilding:
    """Test that IdentityGraph correctly ingests and indexes records."""

    def test_ingest_creates_node(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        result = _make_aggregated(sample_records, "jdoe@example.com")
        graph.ingest(result)
        assert graph.total_identities >= 1

    def test_extracts_all_usernames(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None
        assert "johndoe" in node.usernames
        assert "jdoe" in node.usernames
        assert "john.doe" in node.usernames

    def test_extracts_all_breaches(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None
        assert "ExampleBreach2023" in node.breaches
        assert "OldLeak2019" in node.breaches
        assert "MegaBreach2020" in node.breaches

    def test_captures_passwords(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None
        assert node.has_plaintext
        assert "P@ssw0rd123" in node.passwords
        assert "NewP@ss2024!" in node.passwords

    def test_captures_hashes(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None
        assert "5f4dcc3b5aa765d61d8327deb882cf99" in node.hashes

    def test_captures_sources(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None
        assert "Dehashed" in node.sources
        assert "HudsonRock" in node.sources
        assert "HIBP" in node.sources


# ---------------------------------------------------------------------------
# Identity merging
# ---------------------------------------------------------------------------

class TestIdentityMerging:
    """Test that records sharing an email are grouped into one identity."""

    def test_merges_by_email(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        # All records share jdoe@example.com, so there should be one identity
        assert graph.total_identities == 1

    def test_separates_distinct_emails(
        self, graph: IdentityGraph, multi_identity_records: list[BreachRecord]
    ) -> None:
        graph.ingest_records(multi_identity_records)
        assert graph.total_identities == 2

        alice = graph.find_by_email("alice@example.com")
        bob = graph.find_by_email("bob@example.com")
        assert alice is not None
        assert bob is not None

    def test_merge_identities(self, graph: IdentityGraph, multi_identity_records: list[BreachRecord]) -> None:
        graph.ingest_records(multi_identity_records)
        merged = graph.merge_identities("alice@example.com", "bob@example.com")
        assert merged is not None
        assert graph.total_identities == 1
        assert "alice_a" in merged.usernames
        assert "bobmaster" in merged.usernames

    def test_usernames_within_identity(
        self, graph: IdentityGraph, multi_identity_records: list[BreachRecord]
    ) -> None:
        graph.ingest_records(multi_identity_records)
        alice = graph.find_by_email("alice@example.com")
        assert alice is not None
        assert "alice_a" in alice.usernames
        assert "alice_work" in alice.usernames
        assert "bobmaster" not in alice.usernames


# ---------------------------------------------------------------------------
# Timeline generation
# ---------------------------------------------------------------------------

class TestTimeline:
    """Test credential exposure timeline construction."""

    def test_timeline_has_entries(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None
        assert len(node.timeline) > 0

    def test_sorted_timeline_is_chronological(
        self, graph: IdentityGraph, sample_records: list[BreachRecord]
    ) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None

        sorted_tl = node.sorted_timeline
        dates = [e.date for e in sorted_tl if e.date]
        for i in range(len(dates) - 1):
            assert dates[i] <= dates[i + 1], "Timeline should be chronologically sorted"

    def test_stealer_log_in_timeline(
        self, graph: IdentityGraph, sample_records: list[BreachRecord]
    ) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None
        stealer_entries = [e for e in node.timeline if e.is_stealer_log]
        assert len(stealer_entries) >= 1


# ---------------------------------------------------------------------------
# Freshness scoring
# ---------------------------------------------------------------------------

class TestFreshnessScoring:
    """Test credential freshness/risk scoring."""

    def test_stealer_log_scores_highest(self, scorer: FreshnessScorer) -> None:
        stealer = _make_record(
            source="HudsonRock",
            is_stealer_log=True,
            password="stolen_pass",
            breach_date="2024-02-20",
        )
        regular = _make_record(
            source="Dehashed",
            password="regular_pass",
            breach_date="2024-02-20",
        )

        stealer_score = scorer.score_record(stealer)
        regular_score = scorer.score_record(regular)
        assert stealer_score.total_score > regular_score.total_score

    def test_recent_scores_higher_than_old(self, scorer: FreshnessScorer) -> None:
        recent = _make_record(
            password="pass1",
            breach_date="2024-01-01",
        )
        old = _make_record(
            password="pass2",
            breach_date="2015-01-01",
        )

        recent_score = scorer.score_record(recent)
        old_score = scorer.score_record(old)
        assert recent_score.total_score > old_score.total_score

    def test_score_range(self, scorer: FreshnessScorer) -> None:
        record = _make_record(
            password="test",
            breach_date="2022-06-15",
        )
        score = scorer.score_record(record)
        assert 0.0 <= score.total_score <= 100.0

    def test_plaintext_scores_higher_than_hash(self, scorer: FreshnessScorer) -> None:
        plaintext = _make_record(
            password="cleartext",
            breach_date="2023-01-01",
        )
        hashed = _make_record(
            hashed_password="5f4dcc3b5aa765d61d8327deb882cf99",
            hash_type="md5",
            breach_date="2023-01-01",
        )

        pt_score = scorer.score_record(plaintext)
        h_score = scorer.score_record(hashed)
        assert pt_score.total_score > h_score.total_score

    def test_missing_date_gets_moderate_score(self, scorer: FreshnessScorer) -> None:
        record = _make_record(
            password="pass",
            breach_date=None,
        )
        score = scorer.score_record(record)
        # Should not be maximum, but not zero either
        assert 10.0 <= score.freshness_score <= 30.0

    def test_risk_label_critical(self, scorer: FreshnessScorer) -> None:
        record = _make_record(
            password="cleartext",
            is_stealer_log=True,
            breach_date="2024-01-01",
        )
        score = scorer.score_record(record)
        assert score.risk_label == "critical"


# ---------------------------------------------------------------------------
# IdentityNode unit tests
# ---------------------------------------------------------------------------

class TestIdentityNode:
    """Test the IdentityNode data structure directly."""

    def test_create_node(self) -> None:
        node = IdentityNode(primary_email="test@example.com")
        assert node.primary_email == "test@example.com"
        assert "test@example.com" in node.emails

    def test_to_dict(self) -> None:
        node = IdentityNode(primary_email="test@example.com")
        node.usernames.add("user1")
        node.passwords.add("pass1")
        node.breaches.add("Breach1")

        d = node.to_dict()
        assert d["primary_email"] == "test@example.com"
        assert "user1" in d["usernames"]
        assert d["has_plaintext"] is True
        assert d["password_count"] == 1

    def test_exposure_count(self) -> None:
        node = IdentityNode(primary_email="test@example.com")
        node.records.append(_make_record(email="test@example.com"))
        node.records.append(_make_record(email="test@example.com"))
        assert node.exposure_count == 2


# ---------------------------------------------------------------------------
# Graph queries
# ---------------------------------------------------------------------------

class TestGraphQueries:
    """Test IdentityGraph lookup methods."""

    def test_find_by_email(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        node = graph.find_by_email("jdoe@example.com")
        assert node is not None
        assert node.primary_email == "jdoe@example.com"

    def test_find_by_email_not_found(self, graph: IdentityGraph) -> None:
        assert graph.find_by_email("nonexistent@example.com") is None

    def test_find_by_username(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        nodes = graph.find_by_username("johndoe")
        assert len(nodes) >= 1

    def test_find_by_domain(self, graph: IdentityGraph, multi_identity_records: list[BreachRecord]) -> None:
        graph.ingest_records(multi_identity_records)
        nodes = graph.find_by_domain("example.com")
        assert len(nodes) == 2

    def test_get_all_credentials(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        creds = graph.get_all_credentials()
        assert len(creds) >= 2
        emails = {c["email"] for c in creds}
        assert "jdoe@example.com" in emails

    def test_get_all_hashes(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        hashes = graph.get_all_hashes()
        assert len(hashes) >= 1
        assert any(h["hash"] == "5f4dcc3b5aa765d61d8327deb882cf99" for h in hashes)

    def test_summary(self, graph: IdentityGraph, sample_records: list[BreachRecord]) -> None:
        graph.ingest_records(sample_records)
        summary = graph.summary()
        assert summary["total_identities"] == 1
        assert summary["total_records"] == len(sample_records)
        assert summary["total_plaintext_passwords"] >= 2


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------

class TestEdgeCases:
    """Test correlation with unusual or incomplete data."""

    def test_empty_records(self, graph: IdentityGraph) -> None:
        graph.ingest_records([])
        assert graph.total_identities == 0

    def test_records_without_email(self, graph: IdentityGraph) -> None:
        record = _make_record(
            username="ghost",
            password="boo",
            breach_name="SpookyDB",
            breach_date="2022-10-31",
        )
        graph.ingest_records([record])
        assert graph.total_identities == 1

    def test_duplicate_credentials_across_sources(self, graph: IdentityGraph) -> None:
        """Same email from multiple sources should be in one identity."""
        r1 = _make_record(
            source="Dehashed",
            email="dup@example.com",
            username="dupuser",
            password="same_pass",
            breach_name="BreachX",
        )
        r2 = _make_record(
            source="Snusbase",
            email="dup@example.com",
            username="dupuser",
            password="same_pass",
            breach_name="BreachX",
        )
        graph.ingest_records([r1, r2])
        assert graph.total_identities == 1
        node = graph.find_by_email("dup@example.com")
        assert node is not None
        # Both records ingested, so exposure_count is 2
        assert node.exposure_count == 2

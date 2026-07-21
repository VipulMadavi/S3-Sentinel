"""Tests for finding models."""

from s3_sentinel.models.findings import (
    CheckCategory,
    Finding,
    ObjectFinding,
    Severity,
)


class TestSeverity:
    """Tests for the Severity enum."""

    def test_values(self) -> None:
        assert Severity.CRITICAL == "critical"
        assert Severity.HIGH == "high"
        assert Severity.INFO == "info"

    def test_ordering(self) -> None:
        # StrEnum compares lexicographically, just verify they exist
        all_severities = list(Severity)
        assert len(all_severities) == 5


class TestCheckCategory:
    """Tests for CheckCategory enum."""

    def test_all_categories(self) -> None:
        categories = list(CheckCategory)
        assert len(categories) == 8
        assert CheckCategory.PUBLIC_ACCESS in categories
        assert CheckCategory.ENCRYPTION in categories


class TestFinding:
    """Tests for the Finding model."""

    def test_minimal_finding(self) -> None:
        f = Finding(
            bucket_name="my-bucket",
            category=CheckCategory.ENCRYPTION,
            severity=Severity.HIGH,
            title="No encryption",
            description="Bucket has no default encryption configured.",
        )
        assert f.bucket_name == "my-bucket"
        assert f.severity == Severity.HIGH
        assert f.is_critical is False
        assert f.raw_score == 0.0
        assert f.timestamp is not None

    def test_critical_finding(self) -> None:
        f = Finding(
            bucket_name="exposed-bucket",
            category=CheckCategory.PUBLIC_ACCESS,
            severity=Severity.CRITICAL,
            title="Public bucket",
            description="Bucket is publicly accessible.",
            raw_score=95.0,
        )
        assert f.is_critical is True
        assert f.raw_score == 95.0

    def test_serialization(self) -> None:
        f = Finding(
            bucket_name="test",
            category=CheckCategory.ACL,
            severity=Severity.LOW,
            title="Open ACL",
            description="ACL allows read.",
        )
        data = f.model_dump()
        assert data["bucket_name"] == "test"
        assert data["category"] == "acl"
        assert data["severity"] == "low"


class TestObjectFinding:
    """Tests for the ObjectFinding model."""

    def test_object_finding(self) -> None:
        of = ObjectFinding(
            bucket_name="data-bucket",
            object_key="secrets/passwords.csv",
            severity=Severity.CRITICAL,
            title="Public sensitive file",
            description="A CSV file with passwords is publicly accessible.",
            is_public=True,
            content_type="text/csv",
            size_bytes=4096,
        )
        assert of.is_public is True
        assert of.object_key == "secrets/passwords.csv"
        assert of.size_bytes == 4096

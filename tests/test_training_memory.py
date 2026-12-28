from contextlib import closing
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from tools.px_training import memory


EXAMPLE = Path(__file__).resolve().parents[1] / "docs/examples/test-evidence/context.json"
EARLY = "2026-12-26T10:00:00Z"
LATER = "2026-12-28T10:00:00Z"


class TrainingMemoryTest(unittest.TestCase):
    def setUp(self):
        self.context = json.loads(EXAMPLE.read_bytes())
        self.cutoff = self.context["as_of"]
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        memory.init(self.db)

    def test_ingest_is_idempotent_and_retains_source_digest(self):
        self.assertEqual(memory.ingest(self.db, self.context), 6)
        self.assertEqual(memory.ingest(self.db, self.context), 0)
        memory.init(self.db)
        run = memory.lookup(self.db, "RUN-2", self.cutoff)
        self.assertEqual(run["source"]["path"], "docs/examples/test-evidence/context.json")
        self.assertEqual(run["source"]["pointer"], "/records/4")
        self.assertEqual(run["source"]["sha256"], hashlib.sha256(EXAMPLE.read_bytes()).hexdigest())
        self.assertEqual(memory.search(self.db, run["sha256"], self.cutoff), [run])

    def test_cutoff_applies_to_lookup_search_packs_and_untimed_coverage(self):
        memory.ingest(self.db, self.context)
        early_ids = {record["id"] for record in memory.pack(self.db, EARLY)["records"]}
        self.assertEqual(early_ids, {"SPEC-1", "CASE-7", "RUN-1", "NOTE-1"})
        self.assertEqual(memory.pack(self.db, EARLY)["known_gaps"], [])
        self.assertEqual(memory.search(self.db, "toy-counter-v1", EARLY), [])
        self.assertIsNone(memory.lookup(self.db, "RUN-2", EARLY))
        self.assertIsNone(memory.lookup(self.db, "COV-2", EARLY))
        coverage = memory.lookup(self.db, "COV-2", "2026-12-27T11:00:00+02:00")
        self.assertEqual(coverage["available_at"], "2026-12-27T09:00:00Z")

    def test_late_correction_preserves_earlier_record_and_context(self):
        memory.ingest(self.db, self.context)
        original = memory.lookup(self.db, "NOTE-1", self.cutoff)
        later = deepcopy(self.context)
        later["as_of"] = LATER
        later["records"].append({
            "id": "CORR-1",
            "kind": "correction",
            "text": "The initial review concerned the baseline run only.",
            "supersedes": "NOTE-1",
            "evidence": ["RUN-1"],
            "recorded_at": "2026-12-28T09:00:00Z",
        })
        self.assertEqual(memory.ingest(self.db, later), 1)
        self.assertIsNone(memory.lookup(self.db, "CORR-1", self.cutoff))
        self.assertEqual(memory.lookup(self.db, "NOTE-1", LATER), original)
        pack = memory.pack(self.db, LATER)
        self.assertIn("NOTE-1", {item["id"] for item in pack["manifest"]})
        self.assertEqual(next(item for item in pack["records"] if item["id"] == "CORR-1")["supersedes"], "NOTE-1")
        self.assertEqual([record["id"] for record in memory.search(self.db, "baseline run", LATER)], ["CORR-1"])

    def test_record_edits_and_out_of_scope_imports_are_atomic(self):
        memory.ingest(self.db, self.context)
        altered = deepcopy(self.context)
        altered["records"].insert(0, {"id": "SPEC-NEW", "kind": "contract", "revision": "v2", "text": "Sort labels."})
        altered["records"][1]["text"] = "Sort all labels in descending order."
        with self.assertRaisesRegex(ValueError, "use a new correction ID"):
            memory.ingest(self.db, altered)
        self.assertIsNone(memory.lookup(self.db, "SPEC-NEW", self.cutoff))
        altered["scope"] = "unrelated"
        with self.assertRaisesRegex(ValueError, "unexpected scope"):
            memory.ingest(self.db, altered)

    def test_missing_links_or_future_records_fail_ingestion(self):
        future = deepcopy(self.context)
        future["as_of"] = EARLY
        with self.assertRaisesRegex(ValueError, "later than the context cutoff"):
            memory.ingest(self.db, future)
        self.assertIsNone(memory.lookup(self.db, "RUN-1", EARLY))
        incomplete = deepcopy(self.context)
        incomplete["records"].pop(4)
        with self.assertRaisesRegex(ValueError, "missing linked record RUN-2"):
            memory.ingest(self.db, incomplete)
        self.assertIsNone(memory.lookup(self.db, "RUN-1", EARLY))

    def test_historical_method_revisions_remain_accessible(self):
        memory.ingest(self.db, self.context)
        old = memory.pack(self.db, EARLY)["methods"]
        current = memory.pack(self.db, self.cutoff)["methods"]
        self.assertIn("METHOD-COMPARE@1", {method["id"] for method in old})
        self.assertIn("METHOD-COMPARE@2", {method["id"] for method in current})
        self.assertIsNone(memory.lookup(self.db, "METHOD-COMPARE@2", EARLY))
        revision = memory.lookup(self.db, "METHOD-COMPARE@1", self.cutoff)
        self.assertTrue(revision["source_links"])

    def test_budget_keeps_evidence_and_reports_omitted_methods(self):
        memory.ingest(self.db, self.context)
        full = memory.pack(self.db, self.cutoff)
        full["omitted"]["methods"] = len(full["methods"])
        full["methods"] = []
        full["incomplete"] = True
        minimum = len(json.dumps(full, ensure_ascii=False, separators=(",", ":")).encode())
        self.assertEqual(memory.pack(self.db, self.cutoff, max_bytes=minimum), full)
        with self.assertRaisesRegex(ValueError, "mandatory evidence"):
            memory.pack(self.db, self.cutoff, max_bytes=minimum - 1)

    def test_search_literal_terms_and_fallback_respect_cutoff(self):
        memory.ingest(self.db, self.context)
        expected = memory.lookup(self.db, "COV-2", self.cutoff)
        self.assertEqual(memory.search(self.db, '"toy-counter-v1"', self.cutoff), [expected])
        self.db.execute("DROP TABLE IF EXISTS mem_fts")
        self.assertEqual(memory.search(self.db, '"toy-counter-v1"', self.cutoff), [expected])
        self.assertEqual(memory.search(self.db, '"toy-counter-v1"', EARLY), [])
        self.assertEqual(memory.search(self.db, "CASE-7", self.cutoff, limit=0), [])
        with self.assertRaisesRegex(ValueError, "timestamp"):
            memory.lookup(self.db, "CASE-7", "2026-12-27")

    def test_fractional_cutoffs_stay_ordered_within_same_second(self):
        context = deepcopy(self.context)
        context["records"][4]["recorded_at"] = "2026-12-27T09:00:00.030Z"
        context["records"].pop()
        memory.ingest(self.db, context)
        self.assertIsNone(memory.lookup(self.db, "RUN-2", "2026-12-27T09:00:00Z"))
        self.assertIsNone(memory.lookup(self.db, "RUN-2", "2026-12-27T09:00:00.02Z"))
        run = memory.lookup(self.db, "RUN-2", "2026-12-27T09:00:00.03Z")
        self.assertEqual(run["available_at"], "2026-12-27T09:00:00.030000Z")

    def test_read_detects_modified_payload_provenance_and_header(self):
        memory.ingest(self.db, self.context)
        self.db.execute("UPDATE mem_records SET payload = ? WHERE id = ?", ("{}", "CASE-7"))
        with self.assertRaisesRegex(ValueError, "memory integrity check failed for CASE-7"):
            memory.lookup(self.db, "CASE-7", self.cutoff)
        self.db.execute(
            "UPDATE mem_records SET available_at = ? WHERE id = ?", ("2026-12-25T00:00:00.000000+00:00", "RUN-2")
        )
        with self.assertRaisesRegex(ValueError, "memory integrity check failed for RUN-2"):
            memory.lookup(self.db, "RUN-2", EARLY)
        self.db.execute("UPDATE mem_snapshots SET header = ?", ("{}",))
        with self.assertRaisesRegex(ValueError, "context header integrity check failed"):
            memory.pack(self.db, self.cutoff)

    def test_expanded_method_library_has_citations_and_preserves_historical_packs(self):
        memory.ingest(self.db, self.context)
        historic = memory.pack(self.db, EARLY)["methods"]
        currently_available = memory.pack(self.db, self.cutoff)["methods"]
        self.assertEqual(len(historic), 3)
        self.assertGreaterEqual(len({entry["method"] for entry in currently_available}), 8)
        for method in currently_available:
            self.assertTrue(method["source_links"])
            for link in method["source_links"]:
                self.assertTrue((EXAMPLE.parents[3] / link.split("#", 1)[0]).is_file())

    def test_catalogue_suggestions_require_a_human_decision_and_persist(self):
        catalogue = memory.catalogue()
        first, second = catalogue[:2]
        run_id = "0000000000000001"
        with TemporaryDirectory() as directory:
            database = Path(directory) / "state.db"
            with closing(sqlite3.connect(database)) as db:
                db.row_factory = sqlite3.Row
                memory.init(db)
                pending = memory.propose(db, run_id, first["topic"], first["lesson_id"])
                rejected = memory.propose(db, run_id, second["topic"], second["lesson_id"])
                self.assertEqual(pending["status"], "pending")
                self.assertEqual(pending["text"], first["text"])
                self.assertEqual(memory.lessons(db), [])
                memory.decide_lesson(db, rejected["suggestion_id"], "reject")
            with closing(sqlite3.connect(database)) as db:
                db.row_factory = sqlite3.Row
                memory.init(db)
                self.assertEqual(memory.propose(db, run_id, first["topic"], first["lesson_id"]), pending)
                self.assertEqual(memory.lessons(db), [])
                accepted = memory.decide_lesson(db, pending["suggestion_id"], "accept")
                self.assertEqual(accepted["status"], "accepted")
                self.assertIsNotNone(accepted["decided_at"])
                self.assertEqual(memory.decide_lesson(db, pending["suggestion_id"], "accept"), accepted)
                with self.assertRaisesRegex(ValueError, "already has a decision"):
                    memory.decide_lesson(db, rejected["suggestion_id"], "accept")
            with closing(sqlite3.connect(database)) as db:
                db.row_factory = sqlite3.Row
                memory.init(db)
                repeat = memory.propose(db, "0000000000000002", first["topic"], first["lesson_id"])
                self.assertEqual(repeat["status"], "pending")
                memory.decide_lesson(db, repeat["suggestion_id"], "accept")
                self.assertEqual(memory.lessons(db), [accepted])

    def test_suggestions_require_a_matching_closed_catalogue_entry(self):
        entry = memory.catalogue()[0]
        with self.assertRaisesRegex(ValueError, "unknown lesson ID"):
            memory.propose(self.db, "0000000000000001", entry["topic"], "free-form suggestion")
        with self.assertRaisesRegex(ValueError, "unknown lesson ID"):
            memory.propose(self.db, "0000000000000001", "free-form topic", entry["lesson_id"])
        with self.assertRaisesRegex(ValueError, "invalid training run ID"):
            memory.propose(self.db, "RUN-1", entry["topic"], entry["lesson_id"])
        with self.assertRaisesRegex(ValueError, "unknown lesson suggestion ID"):
            memory.decide_lesson(self.db, 1, "accept")

    def test_retrieval_evaluation_detects_missing_evidence_and_passes_with_fixture(self):
        missing = memory.evaluate_retrieval(self.db, self.cutoff)
        self.assertFalse(missing["passed"])
        self.assertLess(missing["metrics"]["recall_at_3"], 1.0)
        memory.ingest(self.db, self.context)
        for cutoff in (EARLY, self.cutoff):
            result = memory.evaluate_retrieval(self.db, cutoff)
            self.assertTrue(result["passed"], result)
            self.assertEqual(result["metrics"]["recall_at_3"], 1.0)
            self.assertEqual(result["metrics"]["temporal_failures"], 0)
        self.db.execute("DROP TABLE IF EXISTS mem_fts")
        self.assertTrue(memory.evaluate_retrieval(self.db, self.cutoff)["passed"])

import json
import unittest

from tools.px_training.review import check, draft, evaluate


class ReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open("docs/examples/test-evidence/context.json", encoding="utf-8") as f:
            cls.context = json.load(f)

    def test_sample_draft_is_accepted(self):
        proposal = draft(self.context)
        result = check(self.context, proposal)
        self.assertTrue(result["accepted"], result["errors"])
        self.assertEqual(proposal["status"], "draft")

    def test_causal_claim_and_unknown_citation_rejected(self):
        proposal = draft(self.context)
        proposal["claims"][0]["text"] = "The change caused the result to pass."
        self.assertFalse(check(self.context, proposal)["accepted"])
        proposal = draft(self.context)
        proposal["claims"][0]["evidence"] = ["MISSING"]
        self.assertFalse(check(self.context, proposal)["accepted"])

    def test_held_out_labels(self):
        outcome = evaluate()
        self.assertTrue(outcome["passed"], outcome["summary"])


if __name__ == "__main__":
    unittest.main()

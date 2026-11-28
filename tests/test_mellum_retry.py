"""Split-and-retry in MellumClient.judge(): batches without an answer are asked again in smaller batches."""
import unittest

from test_mellum import Base, items_of, truth


class SplitRetryTest(Base):
    def test_empty_batches_are_split_and_answered(self):
        s = self.server(behaviour="empty_over5")
        c = self.client([s.url], budget_s=240)
        items = items_of(20)
        out = self.judge(c, items, batch_size=20)
        self.assertEqual(out, truth(items))
        st = c.stats_line()
        self.assertEqual(st["empty_answers"], 1)
        self.assertEqual(st["retry_batches"], 4)
        self.assertEqual(st["unanswered"], 0)

    def test_down_to_single_items(self):
        s = self.server(behaviour="empty_over1")
        c = self.client([s.url], budget_s=600)
        items = items_of(10)
        out = self.judge(c, items, batch_size=10)
        self.assertEqual(out, truth(items))
        self.assertEqual(c.stats_line()["retry_batches"], 2 + 10)

    def test_retries_stay_inside_the_budget(self):
        # 20-item batch takes 34 s on the virtual clock, 5-item batches 10 s each on 2 lanes: a 50 s budget
        # leaves room for the first try and only some of the retries; the rest stay without a verdict
        s = self.server(behaviour="empty_over5")
        c = self.client([s.url], budget_s=50)
        items = items_of(20)
        out = self.judge(c, items, batch_size=20)
        answered = [v for v in out if v is not None]
        self.assertTrue(0 < len(answered) < 20)
        for v, t in zip(out, truth(items)):
            if v is not None:
                self.assertEqual(v, t)
        self.assertGreater(c.stats_line()["budget_skipped_batches"], 0)

    def test_retry_can_be_switched_off(self):
        s = self.server(behaviour="empty_over5")
        c = self.client([s.url], budget_s=240, retry_sizes=())
        out = self.judge(c, items_of(20), batch_size=20)
        self.assertEqual(out, [None] * 20)
        self.assertEqual(c.stats_line()["retry_batches"], 0)

    def test_answered_batches_are_not_retried(self):
        s = self.server(behaviour="ok")
        c = self.client([s.url], budget_s=240)
        items = items_of(20)
        self.assertEqual(self.judge(c, items, batch_size=20), truth(items))
        self.assertEqual(c.stats_line()["retry_batches"], 0)
        self.assertEqual(len(s.requests), 1)

    def test_from_env_reads_retry_sizes(self):
        from gateway.mellum import MellumClient
        c = MellumClient.from_env({"MELLUM_MODE": "live", "MELLUM_URLS": "http://127.0.0.1:9", "MELLUM_RETRY_SIZES": "4,2"})
        self.assertEqual(c.retry_sizes, (4, 2))
        c.cache.close()
        c = MellumClient.from_env({"MELLUM_MODE": "live", "MELLUM_URLS": "http://127.0.0.1:9", "MELLUM_RETRY_SIZES": ""})
        self.assertEqual(c.retry_sizes, ())
        c.cache.close()


if __name__ == "__main__":
    unittest.main()


class ActualTokenChargeTest(Base):
    def test_empty_answer_charges_its_thinking(self):
        # an empty 20-item answer consumed max_tokens of thinking; with a 48k allowance that fills the
        # 50k-tokens-per-minute window, so the retries have to wait a minute and miss a 55 s budget
        s = self.server(behaviour="empty_over5")
        c = self.client([s.url], budget_s=55, max_tokens=48000)
        out = self.judge(c, items_of(20), batch_size=20)
        self.assertEqual(out, [None] * 20)
        self.assertGreater(c.stats_line()["budget_skipped_batches"], 0)

    def test_same_case_with_normal_allowance_retries(self):
        s = self.server(behaviour="empty_over5")
        c = self.client([s.url], budget_s=55, max_tokens=12000)
        items = items_of(20)
        self.assertEqual(self.judge(c, items, batch_size=20), truth(items))

    def test_charges_never_count_as_requests(self):
        from gateway.mellum import BudgetSimulator
        sim = BudgetSimulator(budget_s=600, rpm=2, tpm=10**9, count_wall=False)
        sim.reserve(5, 100, 0.0)
        sim.charge(0.0, 500)
        sim.charge(0.0, 500)
        # one real request in the window: a second one may still start at once under rpm=2
        self.assertEqual(sim.reserve(5, 100, 0.0)[1], 0.0)
        # a third must wait for the minute to pass
        self.assertGreaterEqual(sim.reserve(5, 100, 0.0)[1], 60.0)

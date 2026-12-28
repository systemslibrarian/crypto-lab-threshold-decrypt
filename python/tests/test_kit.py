"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest
from collections import Counter

from kit_checks import ROOT, FrameChecks, oracle, run_game

SCENES = json.loads((ROOT / "fixtures" / "elections.json").read_text(encoding="utf-8"))["elections"]


def is_prime(number):
    """Miller-Rabin with fixed bases."""
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(base, odd, number)
        if x not in (1, number - 1) and all((x := x * x % number) != number - 1 for _ in range(twos - 1)):
            return False
    return True


class ThresholdDecryptTests(FrameChecks, unittest.TestCase):
    EXERCISE = "ballots-and-quorums"
    SOLUTION = STARTER = "ballots_and_quorums.py"
    # This program counts the parties that sent something, and does not ask whether their proofs are valid.
    CONTROL = ("len(valid) >=", 'len(attempt["partials"]) >=')
    WRONG_ITEMS = (1, 0, "True", None, [True])

    def test_elections_worked_out_by_hand_are_reproduced(self):
        for one in SCENES:
            with self.subTest(one["why"]):
                expected = one["counted"] + one["opens"]
                outcomes = oracle.run_scene(one["scene"])
                self.assertEqual([outcome.answer for outcome in outcomes], expected)
                for outcome, total in zip(outcomes[len(one["counted"]):], one["opened_total"]):
                    self.assertEqual("opened as" in outcome.why, total is not None)
                    if total is not None:
                        self.assertIn(f"the total opened as {total}.", outcome.why)
                game = oracle.create_game(self.EXERCISE, one["scene"])
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), expected)

    def test_other_careless_programs_lose_every_game(self):
        careless = {
            "looks only at the vote": ("counted.append(real and for_this_ballot and not ballot[\"changed_after_proof\"])",
                                       "counted.append(ballot[\"vote\"] in (0, 1))"),
            "does not ask what the proof was made for": ("counted.append(real and for_this_ballot and not ballot[\"changed_after_proof\"])",
                                                         "counted.append(real)"),
            "rejects a ballot with a receipt": ("counted.append(real and", "counted.append(not ballot[\"receipt_shown\"] and real and"),
            "lets one bad partial spoil the attempt": ("opens.append(", "opens.append(len(valid) == len(attempt[\"partials\"]) and "),
        }
        for name, change in careless.items():
            with self.subTest(name):
                program = self.program(*change)
                self.assertFalse(any(run_game.play(program, self.EXERCISE).won for _ in range(25)))

    def test_every_game_makes_sense_and_all_answers_are_equally_likely(self):
        answers, solution = Counter(), self.program()
        for _ in range(7200):
            scene = oracle.draw_scene()
            self.assertIn((scene["parties"], scene["threshold"]), oracle.SCHEMES)
            self.assertEqual([ballot["voter"] for ballot in scene["ballots"]], [1, 2, 3, 4, 5])
            for ballot in scene["ballots"]:
                self.assertTrue(ballot["vote"] in (0, 1) or ballot["proof"] == "simulator")
            for attempt in scene["attempts"]:
                group = [partial["party"] for partial in attempt["partials"]]
                self.assertTrue(group and group == sorted(set(group)) and set(group) <= set(range(1, scene["parties"] + 1)))
            answers[tuple(solution(run_game.open_oracle(oracle.create_game(self.EXERCISE, scene))[0]))] += 1
        # (C(5,2) + C(5,3)) * (2^3 - 2) = 120 lists, 60 games each on average. 8 is about one deviation.
        self.assertEqual(len(answers), 120)
        self.assertTrue(all(10 < count < 125 for count in answers.values()))

    def test_the_group_and_the_shared_key(self):
        self.assertTrue(is_prime(oracle.P) and is_prime(oracle.Q) and oracle.P == 2 * oracle.Q + 1)
        self.assertEqual(pow(oracle.G, oracle.Q, oracle.P), 1)
        key, shares = oracle.share_key(5, 3)
        for group in ((1, 2, 3), (2, 4, 5)):
            self.assertEqual(oracle.combine({x: pow(oracle.G, shares[x], oracle.P) for x in group}), key)
        self.assertNotEqual(oracle.combine({x: pow(oracle.G, shares[x], oracle.P) for x in (1, 2)}), key)

    def test_the_honest_prover_refuses_other_votes_and_a_proof_fits_one_statement_only(self):
        key, _ = oracle.share_key(4, 2)
        for vote in (0, 1):
            ballot, r = oracle.encrypt(key, vote)
            proof = oracle.prove(key, ballot, vote, r, "election-1", 3)
            self.assertIsNone(oracle.check_ballot(key, ballot, proof, "election-1", 3))
            self.assertIsNotNone(oracle.check_ballot(key, ballot, proof, "election-1", 4))
            self.assertIsNotNone(oracle.check_ballot(key, ballot, proof, "election-2", 3))
            self.assertIsNotNone(oracle.check_ballot(key, oracle.encrypt(key, vote)[0], proof, "election-1", 3))
        ballot, r = oracle.encrypt(key, 2)
        with self.assertRaises(ValueError):
            oracle.prove(key, ballot, 2, r, "election-1", 3)
        self.assertIsNotNone(oracle.check_ballot(key, ballot, oracle.simulate_proof(key, ballot), "election-1", 3))


if __name__ == "__main__":
    unittest.main()

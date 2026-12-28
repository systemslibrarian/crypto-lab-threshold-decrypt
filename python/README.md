# Threshold Decrypt Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/ballots_and_quorums.py` and read it. It prints the five ballots and the three attempts.
2. Run it. It says False for everything, so it wins no games yet.

   ```sh
   python3 run_game.py starters/ballots_and_quorums.py
   ```

3. Replace the two TODO parts, so that your program names the ballots that are counted and the attempts
   that open the total.

On Windows, type `py` instead of `python3`.

## The exercise

Five voters send encrypted ballots. The ballot box checks the 0-or-1 proof on each ballot and adds the
ballots that pass. Then three groups of parties each try to open the encrypted total. Which ballots are
counted, and which attempts work?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `election` | the name of this election |
| `parties`, `threshold` | how many parties hold a share of the key, and how many valid partial decryptions are needed |
| `ballots` | a list of five ballots |
| `attempts` | a list of three attempts, each with a `name` and a list of `partials` |

Each ballot is a dictionary:

| Name | Value |
| --- | --- |
| `voter` | the number of the voter who sends the ballot, 1 to 5 |
| `vote` | the number inside the ciphertext: 0 (no), 1 (yes), 2 or -1 |
| `proof` | `prover` when the honest prover made the proof, `simulator` when both halves of it were invented |
| `proof_voter`, `proof_election` | the voter and the election for which the proof was made |
| `changed_after_proof` | `True` when the same vote was encrypted again afterwards and the old proof was kept |
| `receipt_shown` | `True` when the voter told somebody the random number inside the ballot |

Each partial decryption is a dictionary:

| Name | Value |
| --- | --- |
| `party` | the number of the party that sends it |
| `secret` | `own share` when the party used its share of the key, `made up` when it used another number |
| `opened` | `total` when the party worked on the encrypted total, or a ballot such as `ballot 3` |
| `changed_after_proof` | `True` when the party replaced its result afterwards and kept the old proof |

Every partial decryption carries its own proof. The lab leaves out the ones whose proof fails and
combines the rest.

`predict(scenario)` must return a list of eight answers. The first five are for the ballots, in order:
`True` if the ballot is counted. The last three are for the attempts, in order: `True` if the attempt
opens the total.

You win a game when all eight answers are right. At least two ballots are counted and at least two are
not. At least one attempt works and at least one does not. Guessing wins about 1 game in 120. You may
call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario.
The election runs only after your answer is in. Your program may use 4 seconds for each game. An error,
a broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## One difference from the page

The page works on the elliptic curve P-256. This kit uses powers modulo a prime of 256 bits instead,
because Python can do that without extra packages. Multiplying numbers here stands for adding points
there. The ballots, the proofs, the shared key and the checks follow the same steps, so the right answers
are the same. A prime of 256 bits is too small for real use of this kind.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the ballots, the proofs, the shared key and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need
  to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to run a real election. Real
systems should use a maintained and reviewed library.

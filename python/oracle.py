"""The Threshold Decrypt game: five ballots, three attempts to open the total, eight predictions.

Your job is to predict which ballots the ballot box counts, and which groups of parties can open the
encrypted total.

This file is a separate Python version of the game on the page. The page works on the P-256 curve.
Python has no curve arithmetic of its own, so this kit uses powers modulo a prime of 256 bits. The
steps are the same: exponential ElGamal ballots, a 0-or-1 proof on every ballot, a shared key, and a
Chaum-Pedersen proof on every partial decryption.
"""

import hashlib
import json
import secrets

from labkit.scenario import Game, Outcome, Round, draw_answers, shuffled, yes_or_no

EXERCISES = ("ballots-and-quorums",)
VOTERS = 5
ATTEMPTS = ["A1", "A2", "A3"]
SCHEMES = [(4, 2), (4, 3), (5, 2), (5, 3), (5, 4)]  # (number of parties, threshold)

RULES = yes_or_no("case", "True if the ballot is counted or the attempt opens the total, False if not.",
                  "that it is counted or opens", "that it is rejected or fails")

# P = 2Q + 1 is the largest prime below 2^256 for which Q is prime too. G = 4 has order Q.
P = 2**256 - 36113
Q = (P - 1) // 2
G = 4


# ---------- Small tools ----------

def scalar():
    return secrets.randbelow(Q - 1) + 1


def inverse(value):
    return pow(value, -1, P)


def challenge(*statement):
    """The Fiat-Shamir challenge: a hash of everything that the proof is about."""
    return int.from_bytes(hashlib.sha256(json.dumps(statement).encode()).digest(), "big") % Q


# ---------- Ballots and their 0-or-1 proofs ----------

def encrypt(key, vote):
    """Exponential ElGamal: (G^r, G^vote * key^r), and the randomness r."""
    r = scalar()
    return (pow(G, r, P), pow(G, vote % Q, P) * pow(key, r, P) % P), r


def _target(ballot, value):
    """The second part of the ballot without the vote `value`. It is key^r exactly when the vote is `value`."""
    return ballot[1] * inverse(pow(G, value, P)) % P


def _simulated_half(key, ballot, value):
    c, z = scalar(), scalar()
    first = pow(G, z, P) * inverse(pow(ballot[0], c, P)) % P
    second = pow(key, z, P) * inverse(pow(_target(ballot, value), c, P)) % P
    return [first, second, c, z]


def prove(key, ballot, vote, r, election, voter):
    """The honest prover. One half is real, the other is simulated, and the two challenges must add up."""
    if vote not in (0, 1):
        raise ValueError("Only the votes 0 and 1 have an honest proof.")
    w = scalar()
    halves = [_simulated_half(key, ballot, 0), _simulated_half(key, ballot, 1)]
    halves[vote] = [pow(G, w, P), pow(key, w, P), 0, 0]
    total = challenge("ballot", election, voter, key, ballot, [half[:2] for half in halves])
    c = (total - halves[1 - vote][2]) % Q
    halves[vote][2:] = [c, (w + c * r) % Q]
    return halves


def simulate_proof(key, ballot):
    """What a voter without a real proof can still do: invent both halves."""
    return [_simulated_half(key, ballot, 0), _simulated_half(key, ballot, 1)]


def check_ballot(key, ballot, proof, election, voter):
    """Return None when the proof is valid, or say which check failed."""
    total = challenge("ballot", election, voter, key, ballot, [half[:2] for half in proof])
    if (proof[0][2] + proof[1][2]) % Q != total:
        return "the two challenges do not add up to the hash of this ballot, this voter and this election"
    for value, (first, second, c, z) in enumerate(proof):
        if pow(G, z, P) != first * pow(ballot[0], c, P) % P or pow(key, z, P) != second * pow(_target(ballot, value), c, P) % P:
            return "an equation of the proof fails"
    return None


# ---------- The shared key and the partial decryptions ----------

def share_key(parties, threshold):
    """Every party deals a random polynomial. A party's share is the sum of the points it receives."""
    polynomials = [[scalar() for _ in range(threshold)] for _ in range(parties)]
    shares = {x: sum(a * x**k for poly in polynomials for k, a in enumerate(poly)) % Q for x in range(1, parties + 1)}
    return pow(G, sum(poly[0] for poly in polynomials) % Q, P), shares


def partial_decryption(secret, public_share, first):
    """first^secret with a Chaum-Pedersen proof that the same secret stands behind the public share."""
    w, point = scalar(), pow(first, secret, P)
    a, b = pow(G, w, P), pow(first, w, P)
    c = challenge("partial", public_share, first, point, a, b)
    return point, (a, b, c, (w + c * secret) % Q)


def check_partial(public_share, first, point, proof):
    a, b, c, z = proof
    return (c == challenge("partial", public_share, first, point, a, b)
            and pow(G, z, P) == a * pow(public_share, c, P) % P
            and pow(first, z, P) == b * pow(point, c, P) % P)


def combine(points):
    """Lagrange interpolation at 0, in the exponent."""
    result = 1
    for i, point in points.items():
        weight = 1
        for j in points:
            if j != i:
                weight = weight * j * pow(j - i, -1, Q) % Q
        result = result * pow(point, weight, P) % P
    return result


# ---------- Drawing a game ----------

def is_counted(ballot, election):
    return (ballot["vote"] in (0, 1) and ballot["proof"] == "prover" and ballot["proof_voter"] == ballot["voter"]
            and ballot["proof_election"] == election and not ballot["changed_after_proof"])


def is_valid_partial(partial):
    return partial["secret"] == "own share" and partial["opened"] == "total" and not partial["changed_after_proof"]


def _random_ballot(voter, counted, election, other_election):
    ballot = {"voter": voter, "vote": secrets.randbelow(2), "proof": "prover", "proof_voter": voter,
              "proof_election": election, "changed_after_proof": False, "receipt_shown": secrets.randbelow(2) == 1}
    if not counted:
        fault = secrets.choice(["not 0 or 1", "simulated", "other voter", "other election", "changed"])
        if fault == "not 0 or 1":
            ballot.update(vote=secrets.choice([2, -1]), proof="simulator")
        elif fault == "simulated":
            ballot.update(proof="simulator")
        elif fault == "other voter":
            ballot.update(proof_voter=secrets.choice([other for other in range(1, VOTERS + 1) if other != voter]))
        elif fault == "other election":
            ballot.update(proof_election=other_election)
        else:
            ballot.update(changed_after_proof=True)
    return ballot


def _draw_ballots(election, other_election):
    # At least two ballots count. With only one, the total would be that ballot itself, and a partial
    # decryption made for the ballot would fit the total as well.
    answers = draw_answers(VOTERS, 2)
    while True:
        ballots = [_random_ballot(voter, counted, election, other_election) for voter, counted in enumerate(answers, 1)]
        # One rejected ballot has an allowed vote and a real proof, but the proof belongs to something else.
        bound = any(ballot["proof"] == "prover" and not counted for ballot, counted in zip(ballots, answers))
        # One voter shows a receipt, and the ballot counts all the same.
        receipt = any(ballot["receipt_shown"] and counted for ballot, counted in zip(ballots, answers))
        if bound and receipt:
            return ballots


def _random_partial(party):
    partial = {"party": party, "secret": "own share", "opened": "total", "changed_after_proof": False}
    fault = secrets.randbelow(6)
    if fault == 0:
        partial.update(secret="made up")
    elif fault == 1:
        partial.update(opened=f"ballot {secrets.randbelow(VOTERS) + 1}")
    elif fault == 2:
        partial.update(changed_after_proof=True)
    return partial


def _draw_attempts(parties, threshold):
    answers = draw_answers(len(ATTEMPTS), 1)
    while True:
        attempts = []
        for name, opens in zip(ATTEMPTS, answers):
            while True:
                group = sorted(shuffled(range(1, parties + 1))[:1 + secrets.randbelow(parties)])
                partials = [_random_partial(party) for party in group]
                if (sum(map(is_valid_partial, partials)) >= threshold) == opens:
                    break
            attempts.append({"name": name, "partials": partials})
        # One attempt fails although enough parties sent something, and one opens although a partial is bad.
        enough_sent = any(len(one["partials"]) >= threshold and not opens for one, opens in zip(attempts, answers))
        bad_but_opens = any(opens and not all(map(is_valid_partial, one["partials"])) for one, opens in zip(attempts, answers))
        if enough_sent and bad_but_opens:
            return attempts


def draw_scene():
    first, second = shuffled(range(1, 10))[:2]
    election, other_election = f"election-{first}", f"election-{second}"
    parties, threshold = secrets.choice(SCHEMES)
    return {"election": election, "parties": parties, "threshold": threshold,
            "ballots": _draw_ballots(election, other_election), "attempts": _draw_attempts(parties, threshold)}


# ---------- Running it ----------

def _cast(key, ballot):
    """Do what the scene says for one ballot, and return the ciphertext and the proof that were sent."""
    sealed, r = encrypt(key, ballot["vote"])
    if ballot["proof"] == "simulator":
        proof = simulate_proof(key, sealed)
    else:
        proof = prove(key, sealed, ballot["vote"], r, ballot["proof_election"], ballot["proof_voter"])
    if ballot["changed_after_proof"]:
        sealed, r = encrypt(key, ballot["vote"])
    return sealed, proof


def _send_partial(partial, shares, total, sealed):
    """Do what the scene says for one party, and return what it sent."""
    first = total[0] if partial["opened"] == "total" else sealed[int(partial["opened"].split()[1]) - 1][0]
    secret = shares[partial["party"]] if partial["secret"] == "own share" else scalar()
    point, proof = partial_decryption(secret, pow(G, shares[partial["party"]], P), first)
    return (point * G % P if partial["changed_after_proof"] else point), proof


def run_scene(scene):
    key, shares = share_key(scene["parties"], scene["threshold"])
    outcomes, sealed, total, counted = [], [], (1, 1), 0
    for ballot in scene["ballots"]:
        ciphertext, proof = _cast(key, ballot)
        sealed.append(ciphertext)
        problem = check_ballot(key, ciphertext, proof, scene["election"], ballot["voter"])
        if problem is None:
            total = tuple(a * b % P for a, b in zip(total, ciphertext))
            counted += 1
            why = f"The ballot box accepted the proof of ballot {ballot['voter']} and added the ballot."
        else:
            why = f"The ballot box rejected ballot {ballot['voter']}: {problem}."
        outcomes.append(Outcome(problem is None, why))

    for attempt in scene["attempts"]:
        valid = {}
        for partial in attempt["partials"]:
            point, proof = _send_partial(partial, shares, total, sealed)
            if check_partial(pow(G, shares[partial["party"]], P), total[0], point, proof):
                valid[partial["party"]] = point
        sent, need = len(attempt["partials"]), scene["threshold"]
        if len(valid) < need:
            outcomes.append(Outcome(False, f"In {attempt['name']}, {len(valid)} of {sent} partial decryptions passed "
                                           f"the check, and {need} are needed."))
            continue
        used = dict(list(valid.items())[:need])
        opened = total[1] * inverse(combine(used)) % P
        tally = next((yes for yes in range(counted + 1) if pow(G, yes, P) == opened), None)
        outcomes.append(Outcome(tally is not None, f"In {attempt['name']}, {len(valid)} of {sent} partial decryptions passed "
                                                   f"the check, {need} are needed, and the total opened as {tally}."))
    return outcomes


def create_game(exercise, scene=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    scene = scene or draw_scene()
    names = [f"ballot {ballot['voter']}" for ballot in scene["ballots"]] + [f"attempt {one['name']}" for one in scene["attempts"]]
    return Game(RULES, Round(scene, names, lambda: run_scene(scene)))

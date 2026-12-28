def predict(scenario) -> list[bool]:
    info = scenario.info()

    counted = []
    for ballot in info["ballots"]:
        # The proof is valid only if it was really made for a vote of 0 or 1, and if it was made for
        # exactly this ciphertext, this voter and this election. All of them go into its hash.
        real = ballot["vote"] in (0, 1) and ballot["proof"] == "prover"
        for_this_ballot = ballot["proof_voter"] == ballot["voter"] and ballot["proof_election"] == info["election"]
        counted.append(real and for_this_ballot and not ballot["changed_after_proof"])
        # "receipt_shown" does not matter: the ballot and its proof stay the same.

    opens = []
    for attempt in info["attempts"]:
        # A partial decryption helps only if its own proof is valid for the total.
        valid = [partial for partial in attempt["partials"]
                 if partial["secret"] == "own share" and partial["opened"] == "total" and not partial["changed_after_proof"]]
        opens.append(len(valid) >= info["threshold"])

    return counted + opens

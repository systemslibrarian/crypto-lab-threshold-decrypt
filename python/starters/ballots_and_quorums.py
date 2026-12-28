def predict(scenario) -> list[bool]:
    info = scenario.info()
    print(info["election"], "-", info["threshold"], "of", info["parties"], "parties are needed")

    counted = []
    for ballot in info["ballots"]:
        print(ballot)
        # TODO: does the ballot box accept the proof on this ballot?
        counted.append(False)

    opens = []
    for attempt in info["attempts"]:
        print(attempt["name"])
        for partial in attempt["partials"]:
            print("  ", partial)
        # TODO: can these partial decryptions open the total?
        opens.append(False)

    # First one answer for each ballot, then one answer for each attempt.
    return counted + opens

import starter from '../python/starters/ballots_and_quorums.py?raw';
import solution from '../python/solutions/ballots_and_quorums.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createBallotsAndQuorumsGame } from './challenge/ballots-and-quorums';

export function mountThresholdDecryptChallenge(panel: HTMLElement): void {
  mountScenarioPanel(panel, {
    lab: 'threshold-decrypt',
    level: 'Advanced',
    goal: 'Predict which encrypted ballots are counted and which groups of parties can open the total.',
    intro:
      'In the Election Tally exhibit, a proof on every ballot stops a dishonest voter, and only a quorum can open the total. Now you get elections in which several things went wrong at once. You know what every voter and every party did. Write the rules that decide what the lab accepts, and then let the lab run the election with its real proofs.',
    rules:
      'Every game is a new election. At least 2 ballots are counted and at least 2 are not. At least 1 attempt opens the total and at least 1 does not. There are 120 possible lists of answers and all are equally likely, so guessing wins about 1 game in 120. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'ballots-and-quorums',
      label: 'Ballots and quorums',
      description:
        'Five voters send encrypted ballots, and the ballot box adds the ones whose 0-or-1 proof is valid. Then three groups of parties, called attempts, each try to open the encrypted total. Your program must decide for each ballot whether it is counted, and for each attempt whether it opens the total.',
      inputHint:
        'Return a list of 8 answers: first 5 for the ballots (True if counted), then 3 for the attempts (True if the total opens).',
      apiHint:
        'def predict(scenario) -> list[bool]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "election", "parties", "threshold", "ballots" and "attempts". Each ballot has "voter", "vote", "proof" ("prover" or "simulator"), "proof_voter" and "proof_election" (for whom the proof was made), "changed_after_proof" and "receipt_shown". Each attempt has "name" and "partials". Each partial has "party", "secret" ("own share" or "made up"), "opened" ("total" or a ballot such as "ballot 3") and "changed_after_proof".',
      explanation:
        'The success rate is the percentage of fresh elections for which all your predictions were right. It shows that your rules agree with the checks of this lab. It does not show that a voting system is secure: who may vote, and voters who sell a receipt, are not part of this game.',
      card: {
        construction:
          'Every ballot is an exponential ElGamal ciphertext with a 0-or-1 proof, as in the Election Tally exhibit. The honest prover needs a vote of 0 or 1 and the random number of the ballot. The simulator invents both halves of the proof. The hash in a proof covers the election, the voter, the group key and the ciphertext.',
        game: 'The ballot box checks every proof for the election and the voter who sent the ballot. In an attempt, each party sends a partial decryption with its own proof. The lab leaves out every partial whose proof fails and combines the rest, if enough are left.',
        budget: 'Reading the facts is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'Suppose that a program counts how many parties take part in an attempt and compares this number with the threshold. Before you run anything, decide whether it says "opens" too often, too rarely, or both.',
        notes: [
          '"changed_after_proof" on a ballot means that the same vote was encrypted again with a new random number.',
          '"receipt_shown" means that the voter told somebody the random number. The ballot itself was not changed.',
          'A partial for "ballot 3" was made for that one ballot and not for the total.',
        ],
        links: [
          { href: 'https://doi.org/10.1007/978-3-642-34961-4_38', label: 'Bernhard, Pereira, Warinschi: what a proof on a ballot must cover' },
          { href: 'https://doi.org/10.1109/csf.2011.27', label: 'Cortier, Smyth: copied ballots in Helios' },
          { href: 'https://doi.org/10.1007/3-540-48071-4_7', label: 'Chaum, Pedersen: the proof behind a partial decryption' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Ask what each proof was made for.',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'For each ballot the program asks two questions. Was the proof really made from a vote of 0 or 1? And was it made for exactly this ciphertext, this voter and this election? A copied ballot, a proof from another election and a new encryption with an old proof all fail, because the hash no longer fits. A shown receipt changes nothing, so the ballot counts. This is also why a valid ballot can be sold. For each attempt the program counts only the partials that were made with the party’s own share, for the total, and not changed later. The threshold is about valid partials, not about people in the room. A program that counts the parties is wrong in every game here.',
      createGame: () => createBallotsAndQuorumsGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 answers, for example <code>return [True, False, True, True, False, True, False, False]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and write next to each ballot what the ballot box checks.',
        'Write down your eight answers for that game before you change the program.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that it looks only at the vote. Find a ballot that it gets wrong and name the attack.',
        'Suppose that the hash in the proof did not cover the voter. Say which of your answers would change and what a dishonest voter could do.',
      ],
      handIn: 'Hand in your program, the exported results and your answers to the last two steps.',
    },
  });
}

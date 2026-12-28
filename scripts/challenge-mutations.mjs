/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/ballots-and-quorums.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every election that was worked out by hand, with the real proofs";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won only when every prediction is right", file: frame,
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "a changed ballot is sent as it was", owner: byHand,
    before: "ballot: one.changed_after_proof ? encryptVote(key, one.vote).ballot : ballot",
    after: "ballot" },
  { name: "every partial decryption is made for the total", owner: byHand,
    before: "one.opened === 'total' ? aggregate : sent[Number(one.opened.split(' ')[1]) - 1]!.ballot",
    after: "aggregate" },
  { name: "bad partial decryptions are kept", owner: byHand,
    before: "arrived)).valid) valid.push(arrived)",
    after: "arrived)) !== null) valid.push(arrived)" },
];

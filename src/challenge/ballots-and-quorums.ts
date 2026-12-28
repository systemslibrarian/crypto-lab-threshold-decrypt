/**
 * Challenge game: which ballots are counted, and which groups open the total.
 *
 * Every game is a new election. Five voters send encrypted ballots, some with a proof that does not
 * fit. Then three groups of parties try to open the encrypted total, some with bad partial
 * decryptions. The student predicts all eight outcomes. Then the lab runs the whole election with
 * its own key generation, ballot box and proof checks.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { checkAndSum, decodePoint, encryptVote, proveZeroOrOne, recoverSmallTally, simulateInvalidProof, type Ballot, type CastBallot } from '../election';
import { checkPartialDecryption, createPartialDecryptionWithProof, forgeSharePoint, randomScalar, type PartialDecryption } from '../elgamal';
import { combinePartialDecryptions, runDistributedKeyGeneration } from '../threshold';
import { createScenarioGame, drawAnswers, pick, randomBelow, shuffled, yesOrNo, type Outcome } from './scenario-game';

export const VOTERS = 5;
const ATTEMPTS = ['A1', 'A2', 'A3'] as const;
/** Number of parties and threshold. */
const SCHEMES = [[4, 2], [4, 3], [5, 2], [5, 3], [5, 4]] as const;

export interface BallotCase {
  readonly voter: number;
  readonly vote: number;
  readonly proof: 'prover' | 'simulator';
  /** The voter and the election for which the proof was made. */
  readonly proof_voter: number;
  readonly proof_election: string;
  /** The vote was encrypted again and the old proof was kept. */
  readonly changed_after_proof: boolean;
  readonly receipt_shown: boolean;
}
export interface PartialCase {
  readonly party: number;
  readonly secret: 'own share' | 'made up';
  /** "total", or "ballot N" for a partial decryption of one ballot. */
  readonly opened: string;
  readonly changed_after_proof: boolean;
}
export interface Attempt { readonly name: string; readonly partials: readonly PartialCase[] }
export interface Scene {
  readonly election: string;
  readonly parties: number;
  readonly threshold: number;
  readonly ballots: readonly BallotCase[];
  readonly attempts: readonly Attempt[];
}

export const rules = yesOrNo({
  exercise: 'ballots-and-quorums',
  noun: 'case',
  shape: 'True if the ballot is counted or the attempt opens the total, False if not.',
  yes: 'that it is counted or opens',
  no: 'that it is rejected or fails',
});

/** On paper: a ballot counts when its proof was made for exactly this ballot, this voter and this election. */
export const isCounted = (ballot: BallotCase, election: string): boolean =>
  (ballot.vote === 0 || ballot.vote === 1) && ballot.proof === 'prover' && ballot.proof_voter === ballot.voter
  && ballot.proof_election === election && !ballot.changed_after_proof;
export const isValidPartial = (one: PartialCase): boolean => one.secret === 'own share' && one.opened === 'total' && !one.changed_after_proof;

export interface Reading { readonly right: boolean[]; readonly careless: Readonly<Record<string, boolean[]>> }
/** The right answers, and those of five careless programs. Each must be wrong somewhere in every game. */
export function readScene({ election, threshold, ballots, attempts }: Scene): Reading {
  const read = (counts: (ballot: BallotCase) => boolean, opens: (partials: readonly PartialCase[]) => boolean) =>
    [...ballots.map(counts), ...attempts.map((one) => opens(one.partials))];
  const counts = (ballot: BallotCase) => isCounted(ballot, election);
  const opens = (partials: readonly PartialCase[]) => partials.filter(isValidPartial).length >= threshold;
  return {
    right: read(counts, opens),
    careless: {
      countsTheParties: read(counts, (partials) => partials.length >= threshold),
      looksOnlyAtTheVote: read((ballot) => ballot.vote === 0 || ballot.vote === 1, opens),
      asksOnlyForARealProof: read((ballot) => ballot.proof === 'prover', opens),
      aReceiptSpoilsTheBallot: read((ballot) => counts(ballot) && !ballot.receipt_shown, opens),
      oneBadPartialSpoilsAll: read(counts, (partials) => opens(partials) && partials.every(isValidPartial)),
    },
  };
}

/* ---------- Drawing an election ---------- */

function drawBallot(voter: number, counted: boolean, election: string, otherElection: string): BallotCase {
  const good: BallotCase = {
    voter, vote: randomBelow(2), proof: 'prover', proof_voter: voter, proof_election: election,
    changed_after_proof: false, receipt_shown: randomBelow(2) === 1,
  };
  if (counted) return good;
  return pick([
    { ...good, vote: pick([2, -1]), proof: 'simulator' as const },
    { ...good, proof: 'simulator' as const },
    { ...good, proof_voter: pick([1, 2, 3, 4, 5].filter((other) => other !== voter)) },
    { ...good, proof_election: otherElection },
    { ...good, changed_after_proof: true },
  ]);
}

function drawPartial(party: number): PartialCase {
  const good: PartialCase = { party, secret: 'own share', opened: 'total', changed_after_proof: false };
  return pick([good, good, good, { ...good, secret: 'made up' }, { ...good, opened: `ballot ${1 + randomBelow(VOTERS)}` }, { ...good, changed_after_proof: true }]);
}

/** Draw the answers first, then an election that has them and in which every careless rule is wrong. */
export function drawScene(): Scene {
  const [first, second] = shuffled([1, 2, 3, 4, 5, 6, 7, 8, 9]);
  const election = `election-${first}`;
  const [parties, threshold] = pick(SCHEMES);
  // At least two ballots count. With only one, the total would be that ballot itself, and a partial
  // decryption made for the ballot would fit the total as well.
  const answers = [...drawAnswers(VOTERS, 2), ...drawAnswers(ATTEMPTS.length, 1)];
  for (;;) {
    const scene: Scene = {
      election, parties, threshold,
      ballots: answers.slice(0, VOTERS).map((counted, place) => drawBallot(place + 1, counted, election, `election-${second}`)),
      attempts: ATTEMPTS.map((name, place) => {
        for (;;) {
          const group = shuffled(Array.from({ length: parties }, (_, id) => id + 1)).slice(0, 1 + randomBelow(parties)).sort((a, b) => a - b);
          const partials = group.map(drawPartial);
          if (partials.filter(isValidPartial).length >= threshold === answers[VOTERS + place]) return { name, partials };
        }
      }),
    };
    const { right, careless } = readScene(scene);
    if (Object.values(careless).every((one) => one.some((answer, place) => answer !== right[place]))) return scene;
  }
}

/* ---------- Running it ---------- */

/** Do what the scene says for one voter, and return what arrives at the ballot box. */
async function cast(key: string, election: string, one: BallotCase): Promise<CastBallot> {
  const context = { electionId: election, voterIndex: one.voter - 1 };
  const { ballot, r } = encryptVote(key, one.vote);
  const proof = one.proof === 'simulator'
    ? simulateInvalidProof(key, ballot)
    : await proveZeroOrOne(key, ballot, one.vote, r, { electionId: one.proof_election, voterIndex: one.proof_voter - 1 });
  return { ballot: one.changed_after_proof ? encryptVote(key, one.vote).ballot : ballot, proof, context };
}

export async function runScene({ election, parties, threshold, ballots, attempts }: Scene): Promise<Outcome<boolean>[]> {
  const dkg = runDistributedKeyGeneration({ participants: parties, threshold });
  const key = dkg.groupPublicKeyHex;
  const sent = await Promise.all(ballots.map((one) => cast(key, election, one)));
  const { checks, accepted, aggregate } = await checkAndSum(key, sent, true);
  const outcomes = ballots.map(({ voter }, place): Outcome<boolean> => {
    const { valid, challengeMatches, reason } = checks[place]!;
    return {
      answer: valid,
      why: valid
        ? `The ballot box accepted the proof of ballot ${voter} and added the ballot.`
        : `The ballot box rejected ballot ${voter}: ${challengeMatches ? reason : 'the proof does not fit this ballot, this voter and this election'}.`,
      evidence: { challenge_matches: challengeMatches, reason },
    };
  });
  for (const { name, partials } of attempts) outcomes.push(await open(name, partials));
  return outcomes;

  async function open(name: string, partials: readonly PartialCase[]): Promise<Outcome<boolean>> {
    const valid: PartialDecryption[] = [];
    for (const one of partials) {
      const party = dkg.partyShares.find((share) => share.id === one.party)!;
      const sealed: Ballot = one.opened === 'total' ? aggregate : sent[Number(one.opened.split(' ')[1]) - 1]!.ballot;
      const made = await createPartialDecryptionWithProof(party.id, one.secret === 'own share' ? party.privateShare : randomScalar(), party.publicShareHex, sealed.c1Hex);
      const arrived = one.changed_after_proof ? { ...made, sharePointHex: forgeSharePoint(made.sharePointHex) } : made;
      if ((await checkPartialDecryption(party.publicShareHex, aggregate.c1Hex, arrived)).valid) valid.push(arrived);
    }
    const passed = `In ${name}, ${valid.length} of ${partials.length} partial decryptions passed the check`;
    const evidence = { valid_parties: valid.map((one) => one.participantId), needed: threshold };
    if (valid.length < threshold) return { answer: false, why: `${passed}, and ${threshold} are needed.`, evidence: { ...evidence, opened_total: null } };
    const point = decodePoint(aggregate.c2Hex).subtract(decodePoint(combinePartialDecryptions(valid, threshold)));
    const { value } = recoverSmallTally(point, accepted.length);
    return { answer: value !== null, why: `${passed}, ${threshold} are needed, and the total opened as ${value}.`, evidence: { ...evidence, opened_total: value } };
  }
}

/** One fresh game for the browser Challenge. */
export function createBallotsAndQuorumsGame(scene: Scene = drawScene()): StudentGame<boolean[]> {
  return createScenarioGame(rules, {
    info: {
      ...scene,
      ballots: scene.ballots.map((one) => ({ ...one })),
      attempts: scene.attempts.map(({ name, partials }) => ({ name, partials: partials.map((one) => ({ ...one })) })),
    },
    names: [...scene.ballots.map((one) => `ballot ${one.voter}`), ...scene.attempts.map((one) => `attempt ${one.name}`)],
    run: () => runScene(scene),
  });
}

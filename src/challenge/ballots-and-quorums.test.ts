import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/elections.json';
import { VOTERS, createBallotsAndQuorumsGame, drawScene, readScene, runScene, type Scene } from './ballots-and-quorums';

/** Elections with answers worked out by hand. The Python kit reproduces the same file. */
const elections = fixture.elections as unknown as { why: string; scene: Scene; counted: boolean[]; opens: boolean[]; opened_total: (number | null)[] }[];

/** A student's program, written again here from the rules of the game. */
const judge = ({ election, threshold, ballots, attempts }: Scene, checkEachProof = true): boolean[] => [
  ...ballots.map((one) => one.proof === 'prover' && one.proof_voter === one.voter && one.proof_election === election && !one.changed_after_proof),
  ...attempts.map(({ partials }) => {
    const valid = partials.filter((one) => !checkEachProof || (one.secret === 'own share' && one.opened === 'total' && !one.changed_after_proof));
    return valid.length >= threshold;
  }),
];

describe('Ballots and quorums Challenge', () => {
  it('reproduces every election that was worked out by hand, with the real proofs', async () => {
    expect(elections).toHaveLength(4);
    for (const { why, scene, counted, opens, opened_total } of elections) {
      const outcomes = await runScene(scene);
      expect(outcomes.map((one) => one.answer), why).toEqual([...counted, ...opens]);
      expect(outcomes.slice(VOTERS).map((one) => (one.evidence as { opened_total: number | null }).opened_total), why).toEqual(opened_total);
      expect(readScene(scene).right, why).toEqual([...counted, ...opens]);
    }
  }, 30_000);

  it('gives the program the election and nothing about the outcome', async () => {
    const { scene } = elections[0]!;
    expect(await createBallotsAndQuorumsGame(scene).oracles.info!(null)).toEqual(scene);
  });

  it('is won in fresh games by checking each proof, and never by counting the parties', async () => {
    for (let trial = 0; trial < 4; trial += 1) {
      const scene = drawScene();
      const game = createBallotsAndQuorumsGame(scene);
      const info = await game.oracles.info!(null) as unknown as Scene;
      expect(await game.finish(game.parseResult(judge(info)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createBallotsAndQuorumsGame(scene);
      const lost = await careless.finish(careless.parseResult(judge(info, false)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted that it is counted or opens\. In A[1-3], \d of \d partial decryptions passed the check, and \d are needed\./);
    }
  }, 60_000);

  it('draws all 120 lists of answers, and all five careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 2000; draw += 1) {
      const scene = drawScene();
      const { right, careless } = readScene(scene);
      const counted = right.slice(0, VOTERS).filter(Boolean).length;
      const opens = right.slice(VOTERS).filter(Boolean).length;
      expect(counted >= 2 && counted <= 3 && opens >= 1 && opens <= 2).toBe(true);
      expect(scene.threshold).toBeLessThan(scene.parties);
      for (const [rule, answers] of Object.entries(careless)) expect(answers, rule).not.toEqual(right);
      lists.add(right.join());
    }
    // Each list is missing after 2,000 draws with a chance of about 1 in 18 million.
    expect(lists.size).toBe(120);
  });

  it('says why a ballot was rejected and how many partial decryptions were good', async () => {
    const whys = (await runScene(elections[0]!.scene)).map((one) => one.why);
    expect(whys[0]).toBe('The ballot box accepted the proof of ballot 1 and added the ballot.');
    expect(whys[1]).toBe('The ballot box rejected ballot 2: the proof does not fit this ballot, this voter and this election.');
    expect(whys.join(' ')).toMatch(/partial decryptions passed the check, 2 are needed, and the total opened as 3\./);
  });
});

# crypto-lab-threshold-decrypt

## What It Is
This demo shows threshold decryption where a ciphertext encrypted with `encryptToGroupPublicKey` needs a quorum of valid partial decryptions. Keys are generated with `runDistributedKeyGeneration`, which produces Shamir-style secret shares so no single party holds the full decryption secret. Each party calls `createPartialDecryptionWithProof`, and **Attempt recovery** runs `checkPartialDecryption` over every partial and refuses to combine if any selected one fails. Recovery requires `t` cooperating parties out of `n`, so it tolerates up to `n − t` unavailable parties. With `t = n`, every party is required. This availability calculation is separate from the confidentiality consequence of `t` parties colluding.

The demo opens with an interactive **"why t points pin a secret"** exhibit. Reveal share dots to see how `t` points fix one curve and its secret at `x=0`. Bare Shamir sharing with uniformly random coefficients provides unconditional secrecy against a coalition holding fewer than `t` private shares. The later P-256 exhibits publish elliptic-curve points and rely on computational assumptions for confidentiality. Heavy terms (Feldman-VSS, DKG, Chaum-Pedersen, NIZK) each carry an inline plain-language gloss.

**Exhibit 6 — Election Tally** adds exponential ElGamal ballots on the same DKG key: seven voters encrypt 0 or 1, the ballot box adds ciphertexts, and a quorum opens only the total. Every ballot carries a disjunctive Chaum–Pedersen proof; the default box verifies its four equations and challenge sum before including it. Disabling proof checking exposes plausible but wrong totals from votes of 2 or −1. A public receipt demonstrates the remaining limitation: valid ballots and correct tallying do not provide receipt-freeness.

## When to Use It
- Use this when decryption authority must be shared across operators, because one compromised operator alone cannot decrypt.
- Use this for quorum-based key custody, because the scheme enforces a configurable `t-of-n` threshold before plaintext recovery.
- Use this when you need cryptographic validation of each participant step, because partial decryptions include Chaum-Pedersen NIZK proofs.
- Use this when one process must decrypt immediately without coordination, threshold decryption is the wrong fit, because it requires collecting enough cooperating parties.
- Do NOT treat this as production decryption infrastructure — it is a teaching demo, not an audited library.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-threshold-decrypt](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/)**

Start with **Exhibit 0**, the polynomial explorer: toggle share dots on and off and watch `t` points collapse the fan of candidate curves down to one (pinning the secret) while `t-1` leave a spread of equally-valid secrets. Then adjust party count and the threshold slider, and — before trusting the DKG — flip the **trusted-dealer vs. DKG** contrast to see what problem distributed key generation actually solves (a lone dealer who splits the key still held the whole key). Run distributed key generation, encrypt a message, then generate each party's partial decryption and verify its Chaum-Pedersen NIZK proof: the verifier shows all **three equalities** it checks with a ✓/✗ on each, so when you inject a cheating partial — a party that keeps its proof bytes but submits a different `d` — you see exactly which equation the forgery breaks, and why. `d` appears in only one of the two equations, so `c1^s = a2·d^c` fails while `g^s = a1·y^c` still holds: the response really does open the party's public key, it just does not open the `d` that was handed over, and binding those two bases together is precisely the job of a Chaum-Pedersen proof. The Fiat-Shamir challenge check fails alongside it, because `d` is hashed into the transcript. In the combination step you pick a cooperating set against a live quorum meter and attempt recovery — `t` valid partials reconstruct the plaintext while `t-1` (or any set containing a rejected partial) fails. A final security panel models how many compromised parties it takes to break confidentiality for the configured `t-of-n`.

In Exhibit 6, cast the votes, tally the encrypted ballots, and open the total with the selected quorum; then try an over-vote with proof checking off and on, replay a ballot at another voter index, or reveal one voter's randomness to check a transferable receipt.

## Challenge: Ballots and Quorums

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| one election: five ballots, each with the way its proof was made, and three groups of parties with the partial decryptions that they send | a list of eight answers: `True` for a ballot that is counted, and `True` for a group that opens the total |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then runs the whole election with the code of Exhibits 1 to 6: it makes the shared key, encrypts and proves each ballot, checks the ballot box, and lets each group open the total.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | A ballot counts when its proof was made for exactly this ballot, this voter and this election. A group opens the total when enough of its own partial decryptions are valid. |
| The starter, which answers `False` for everything | none | In every game at least two ballots are counted. |
| A program that counts the parties and not the valid proofs | none | Every game has a group that is large enough but sends bad partial decryptions. |
| The best guess without the facts | 1 in 120 | The answers are drawn first, and the 120 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The result is about what the checks accept. It says nothing about parties that work together to read a single ballot.

The rules of the game are in `src/challenge/ballots-and-quorums.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `threshold-decrypt-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else, so it works with powers modulo a 256-bit prime and not on the P-256 curve. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong
- A ballot box that sums without checking validity proofs can count a dishonest voter's encrypted 2 or −1, even when every threshold partial verifies. A MAC from that same voter cannot prove the value is a permitted vote.
- A Fiat–Shamir proof must bind the whole statement and election context. This exhibit hashes the domain tag, election id, voter index, generator, group public key, ciphertext and all four commitments.
- A valid ballot can still be a receipt for sale: revealing its randomness lets a third party check the vote publicly. This teaching system does not implement receipt-freeness, eligibility or a complete election protocol.
- Invalid share verification flow: if implementations skip `verifyPartialDecryption`, malformed or malicious partial decryptions can be accepted and break recovery correctness.
- Wrong threshold configuration: setting `t` too low weakens compromise resistance, while setting it too high can make decryption unavailable during normal outages.
- Inconsistent participant indexing: Lagrange interpolation depends on exact party identifiers, so index mismatch across parties yields failed reconstruction.
- Partial participation assumptions: workflows that expect all parties online can deadlock if fewer than `t` parties are available at decryption time.
- Key share leakage concentration: if enough private shares leak across systems to meet `t`, confidentiality is lost even if each individual leak seemed limited.

## Real-World Usage
- HashiCorp Vault (Shamir unseal): Vault uses threshold key shares for unsealing so one administrator cannot unseal alone.
- AWS CloudHSM key ceremonies: multi-operator controls use quorum-style procedures so critical key actions require cooperating custodians.
- GPG split-key operational workflows: teams split decryption authority across custodians for controlled emergency access.
- Threshold wallet and custody platforms: institutional crypto custody systems use threshold key shares to remove single-key escrow risk.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-threshold-decrypt
cd crypto-lab-threshold-decrypt
npm install
npm run dev
```

## Verification
The cryptographic core is covered by a Vitest suite (`npm test`) that exercises the ElGamal/AES-GCM round trip, Chaum-Pedersen proof acceptance and rejection (including the per-equation breakdown behind Exhibit 3), Shamir/Lagrange reconstruction, Feldman-VSS key generation, and the full `t`-of-`n` decryption path — plus a happy-dom UI smoke test of the demo wiring. The Exhibit 0 polynomial visualization runs the same Shamir construction over small integers and is separately tested to confirm `t` points reconstruct the exact secret while fewer admit distinct secrets. The same suite runs in CI on every push before deployment, alongside a strict axe-core WCAG 2.1 AA gate in the shipped dark theme.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 16 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

The election extension adds an independent verifier built directly from Noble P-256 points and Node SHA-256, twenty randomized seven-voter elections, all-zero/infinity and out-of-range cases, replay rejection, and public receipt checks. Browser tests independently verify every displayed ballot, all aggregate partial proofs, Lagrange combination, bounded search and the receipt equations. They also cover stale asynchronous results, key and input retirement, and no-op edits. Accessibility drives the entire old and new workflow at desktop/380px and the election at 320px.

`npm run test:mutations` builds six concrete mutations, requires a named browser assertion failure against the exact served bundle with zero retries, and restores byte-identical source/build output followed by a green owning test. See `mutation-evidence.json` and `extension-handoff.md`.

```bash
npm install
npm test        # run the test suite
npm run dev     # serve the demo locally
npm run build   # type-check and produce the production bundle
```

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Shamir secret sharing.** Adi Shamir. How to share a secret. Communications of the ACM 22(11), 1979, pp. 612-613. [doi:10.1145/359168.359176](https://doi.org/10.1145/359168.359176). Original publication of the threshold sharing construction used in the lab.
- **ElGamal construction.** T. Elgamal. A public key cryptosystem and a signature scheme based on discrete logarithms. IEEE Transactions on Information Theory, 1985, pp. 469-472. [doi:10.1109/TIT.1985.1057074](https://doi.org/10.1109/TIT.1985.1057074). Original construction reference for the group-based encryption example; the lab separately describes its curve-group adaptation.
- **The share-verification layer.** Paul Feldman. A practical scheme for non-interactive verifiable secret sharing. 28th Annual Symposium on Foundations of Computer Science, pp. 427–438, 1987. [doi:10.1109/SFCS.1987.4](https://doi.org/10.1109/SFCS.1987.4). Feldman’s original verifiable secret-sharing construction grounds the coefficient commitments and share checks in the key-sharing layer. The lab separately defines its distributed dealing and threshold-decryption composition.
- **Chaum–Pedersen proof foundation.** David Chaum, Torben Pryds Pedersen. Wallet Databases with Observers. CRYPTO ’92, LNCS 740, pp. 89–105, 1993. [doi:10.1007/3-540-48071-4_7](https://doi.org/10.1007/3-540-48071-4_7). Original source of the Chaum–Pedersen equality-of-discrete-logarithms proof used to verify partial decryptions. The lab separately specifies its non-interactive transcript and curve-group adaptation.
- **Origin of threshold decryption without a trusted dealer.** Torben Pryds Pedersen. A Threshold Cryptosystem without a Trusted Party. Advances in Cryptology — EUROCRYPT ’91, LNCS 547, pp. 522–526, 1991. [doi:10.1007/3-540-46416-6_47](https://doi.org/10.1007/3-540-46416-6_47). Proposes a threshold cryptosystem in which the parties generate the key themselves, each sharing its own secret verifiably, so no trusted party ever holds the whole key. This is the setup behind Exhibit 1’s DKG mode, which the lab contrasts with a single trusted dealer.
- **Attack on key generation from parallel Feldman sharings.** Rosario Gennaro, Stanisław Jarecki, Hugo Krawczyk, Tal Rabin. Secure Distributed Key Generation for Discrete-Log Based Cryptosystems. Journal of Cryptology 20(1), 2007, pp. 51–83. [doi:10.1007/s00145-006-0347-3](https://doi.org/10.1007/s00145-006-0347-3). Shows that distributed key generation built from parallel Feldman sharings (Pedersen’s Joint-Feldman protocol) lets an adversary bias the generated key away from uniform, and gives a replacement protocol that keeps it uniform. Exhibit 1’s DKG follows the same pattern: every party acts as a Feldman dealer and the shares are summed.
- **Weak Fiat–Shamir attacks on Helios.** David Bernhard, Olivier Pereira, Bogdan Warinschi. How Not to Prove Yourself: Pitfalls of the Fiat-Shamir Heuristic and Applications to Helios. Advances in Cryptology – ASIACRYPT 2012, LNCS 7658, pp. 626–643, 2012. [doi:10.1007/978-3-642-34961-4_38](https://doi.org/10.1007/978-3-642-34961-4_38). Shows that hashing only the prover’s commitment, and not the statement being proved, gives unsound proofs when a cheating prover can choose its statement, and that Helios’s use of this weak form lets malicious parties change an election result. Exhibit 6 hashes the full statement and election context into every ballot proof for this reason.
- **Ballot-replay attack on Helios ballot secrecy.** Véronique Cortier, Ben Smyth. Attacking and Fixing Helios: An Analysis of Ballot Secrecy. 2011 IEEE 24th Computer Security Foundations Symposium (CSF), pp. 297–311, 2011. [doi:10.1109/csf.2011.27](https://doi.org/10.1109/csf.2011.27). Finds a flaw in Helios 2.0, exploited in a mock election, in which an adversary casts a copy of another voter’s ballot and learns that voter’s choice from the tally, and gives a fix. Exhibit 6’s replay button tries such a copy under another voter index, and the index hashed into the proof makes it fail.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Shamir Gate](https://systemslibrarian.github.io/crypto-lab-shamir-gate/)
- [VSS Gate](https://systemslibrarian.github.io/crypto-lab-vss-gate/)
- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Paillier Gate](https://systemslibrarian.github.io/crypto-lab-paillier-gate/)
- [ElGamal Plain](https://systemslibrarian.github.io/crypto-lab-elgamal-plain/)
- [Frozen Heart](https://systemslibrarian.github.io/crypto-lab-frozen-heart/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

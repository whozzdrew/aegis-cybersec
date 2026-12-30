# Landscape

What else exists, where Aegis fits, and when you should use something else.

## What organizations said about existing products

The UK's National Cyber Security Centre tried external attack surface management products with real organizations and [published what it learned](https://ncsc.gov.uk/files/Active-Cyber-Defence-2-ASM-experiment.pdf): 10 products, 27 organizations and 35 trials. Four observations shaped Aegis.

| NCSC observation                                                                       | What Aegis does about it                                                                                                  |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Many organizations worried about the impact of being scanned                           | A fixed, short list of ordinary requests, evenly spaced, with a budget. [All of them are documented](what-aegis-sends.md) |
| Larger organizations often needed security sign-off or change board approval first     | That document is written to be attached to a change request, and receipts show afterwards what happened                   |
| Severity ratings for the same kind of issue varied considerably between tools          | Every rule states why it has its severity, and [the priority sum is shown](scoring.md)                                    |
| Findings were harder to act on when a tool could not explain how it had found an asset | Every asset records how Aegis learned about it, for example which certificate named it                                    |

These are design responses. Aegis has not been evaluated by the NCSC and was not part of its trials.

## Open source

[Round-ups published in 2026](https://www.cloudspress.com/open-source-attack-surface-management/) describe open source attack surface management as a toolchain that you assemble, not one finished platform. The usual parts are Amass, ProjectDiscovery's subfinder, httpx, naabu and nuclei, and frameworks such as reNgine and reconFTW.

Those tools go much further than Aegis in discovery and in detection. If you do authorized security testing and want breadth, use them. They leave it to you to decide what may be scanned.

Two projects are closer:

- **[Artemis](https://github.com/CERT-Polska/Artemis)** from CERT Polska (BSD-3-Clause) is a modular vulnerability scanner. It looks for actual vulnerabilities, which Aegis does not.
- **[CASM](https://github.com/G2CV/CASM)** (AGPLv3) records evidence and compares results with a baseline, as Aegis does. It also has scope allowlists. If you want a tool of this kind that runs from the command line and writes files, look at it.

## What Aegis adds

Evidence, change tracking, scope lists and rate limits all exist elsewhere. Aegis combines them with four things that are the reason it exists:

1. **Authorization is enforced cryptographically by the component that sends packets.** Ownership has to be proven, and is proven again before each scan. The result reaches the prober as a signed, expiring grant, which the prober checks itself. It does not rely on a configuration file being right.
2. **Receipts for requests**, which the owner of a scanned system can compare with their own logs.
3. **Scoring with the arithmetic shown**, small enough to check by hand.
4. **Unknown as a first-class result.** A check that failed to run is not a pass, does not close a finding, and is not reported as a change.

We have not surveyed every tool, and this page does not claim that no other has any one of these.

## Aegis does not replace a vulnerability scanner

Aegis will not tell you that a server runs software with a known flaw, that a form is open to injection, or that a database listens on an unusual port. It does not look. It tells you which hosts you have, whether their outward configuration is sound, and what changed.

| You want to                                             | Use                                                |
| ------------------------------------------------------- | -------------------------------------------------- |
| Know which hosts you expose, and hear when that changes | Aegis                                              |
| Show a change board exactly what will be sent           | Aegis                                              |
| Find known vulnerabilities on your hosts                | A vulnerability scanner, such as Artemis or nuclei |
| Enumerate as many subdomains as possible                | Amass or subfinder                                 |
| Find open ports                                         | naabu, or another port scanner                     |
| Assess an organization you do not control               | Not Aegis: it requires proof of ownership          |

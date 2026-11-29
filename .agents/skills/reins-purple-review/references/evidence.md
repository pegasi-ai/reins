# Reading the three reports

| Source | Retain for the review | What the evidence supports |
| --- | --- | --- |
| ARTEX Findings export, JSON | Finding ID, task, severity, triage status, verification status, evidence revision, stale-report flag | What the red team reported for that task. Consult the original finding for the asset, evidence and counterevidence. Recheck a stale report against the current evidence revision. |
| Reins scan JSON | Check ID, timestamp, status, message and remediation | What the local scanner observed. Compare a baseline and retest for the same revision or document the change between them. |
| Shirudo offline verifier JSON | Verdict, each check and note, original verifier inputs | What the verifier reported about the supplied evidence. Check the challenge nonce, enrolled signer and expected state in the original verification record. An internally consistent quote can come from a different host or describe an unexpected state. |

The viewer reads these saved files on your machine. It displays ARTEX finding metadata and Shirudo's reported checks. A cryptographic verification requires the original evidence and trusted inputs. Link any claim of a blocked action to a matching runtime event and a benign control observed under the same policy.

## Worked example

The included fixture mentions a credential path in a demo skill and leaves the shell unrestricted. Replace the text with a local task description and restrict the shell configuration to one binary. The Reins retest checks whether those changes clear two scanner findings. Record AST01 as a manifest indicator review and AST03 as a configuration review. Runtime enforcement and the other eight categories need separate evidence.

For an existing ARTEX or Shirudo case, record a short handoff such as “ARTEX finding 17, task 3, asset A, build B. Expected control C. Reins check D at time T. Shirudo verifier result E with signer and expected digest checked. Observed effect F. Owner and next check G.” Use only the fields supported by the supplied artifacts.

[ARTEX findings export](https://github.com/BaaRai/ARTEX/blob/becc47a58fa8859274a9fcd5cd9e599173f5445b/server/dto.go) · [Shirudo offline verifier](https://docs.shirudo.dev/reference/cli/attest-verify.html) · [OWASP Agentic Skills Top 10](https://owasp.github.io/www-project-agentic-skills-top-10/)

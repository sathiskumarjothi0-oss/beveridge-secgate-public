# Beveridge-SecGate: calibrated decision gates for vulnerability triage

This repository holds the code of the Beveridge-SecGate study: the reusable isolated lab, the finding pipeline, and the
labelling, scoring and harness-attack code. The paper is published on alphaXiv; the trained gate is public on Hugging
Face; the study data are withheld for now (public release planned later; available to editors and reviewers in
confidence).

This work studies a small, calibrated *System One* decision model as the decision gate of an
agentic vulnerability-management pipeline: agents scan and enrich findings, the model decides (is it real, reachable,
what priority, what action, should it be escalated) with a probability, and anything not clearly safe is escalated.

## Links

- **Paper:** alphaXiv (link added when it is live)
- **Study data:** withheld for now (public release planned later; available to reviewers in confidence)
- **Trained gate (model):** <https://huggingface.co/sathiskumarjothi0/Beveridge-SecGate-L1> (Apache-2.0)
- **Demo, videos and examples:** <https://huggingface.co/sathiskumarjothi0/Beveridge-SecGate> (lab walkthrough rebuilt from verified-clean slides, results video, runnable examples)

## Contents

| Path | What it is |
|---|---|
| `lab/README.md` | the isolated, recorded, reproducible vulnerability lab: design, isolation, stopping, reproducibility |
| `lab/host/` | host setup and teardown, backstop firewall, control helper, download-phase and session runners |
| `lab/app/` | local control app (status, start/stop, emergency stop, records with video, logs) |
| `lab/vm/` | everything inside the lab VM: provisioning with version locks, isolated targets, session recorder (video, runtime events, proxy contents, packet capture, commands), non-intrusive scans, human-readable packet captures |
| `lab/mac/seclab-kill.sh` | emergency stop from a second machine |
| `secgate/` | finding normalisation, enrichment, sampling, labelling, scoring and harness-attack code used in the paper |
| `reproduce_public.sh` | rebuilds the sealed-test scores from the study data (and, with `--with-model`, re-runs the gate) |
| `tools/make_routing_risk.py`, `tools/make_baselines.py`, `tools/make_e6_table.py`, `tools/make_review_analyses.py` | the post-routing, baseline, factorial and objective-evidence / clustered-interval / calibration analyses of Sections 7.5, 7.6 and 8.5 |
| `vendor/secgate_app/` | SecGate v0.1 `route.py` and its calibration, byte-identical (SHA-256 checked by `make_routing_risk.py`) |

## Reproduce the results

With the study data (available to reviewers now, public later) placed in this folder:

```bash
bash reproduce_public.sh                 # prints "sealed scores: IDENTICAL ..." when the rebuild matches
bash reproduce_public.sh --with-model    # also re-runs the gate Beveridge-SecGate-L1 (bev-decisions 0.2.5)
```

## Safety

Defensive research only. The lab runs deliberately vulnerable *training* applications and public CVE reproduction
environments, on internal networks inside a VM that cannot reach the local network, and reaches the internet only in a
separate download phase while no target runs. Scans are non-intrusive and limited to the lab's own addresses; no exploit
is executed. Do not point any of this at systems you do not own.

## Settings

Network addressing in this repository is an example: the lab bridge uses 10.200.0.0/24, the target containers
172.28.0.0/24 and Docker's own pool 172.27.0.0/16, all inside private ranges the backstop firewall blocks. Choose your
own subnets if they clash with your network; keep them consistent across `lab/` and `secgate/normalise.py`.

Before `lab/host/setup_lab_host.sh`: put the public SSH keys that may log in to the lab VM into `lab/host/keys/`
(`operator.pub`: the operator's machine; `host_pull.pub`: the host's key that copies records out).

Site values: copy `lab/host/site.env.example` to `lab/host/site.env` and fill in the lab host's account, its own address
on the local network, the router's address and the machine name. Setup installs it as `/etc/seclab/site.env`; the
isolation self-check proves both addresses are unreachable from the VM. `site.env` is never committed.

## Related work by the author

*Beveridge: Open Weight System One Decision Models with Calibrated Probabilities*
([arXiv:2611.18655](https://arxiv.org/abs/2611.18655)); models at https://huggingface.co/sathiskumarjothi0.

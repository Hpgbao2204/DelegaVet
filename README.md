# DelegaVet

Vetting EIP-7702 delegations before signature: sound authority inference over delegate bytecode.

## Layout

| Path | Content |
|---|---|
| `delegavet/` | Core analysis: program IR, authority atoms, two-context fact inference, validation composition, writer closure, verdict, context check |
| `tests/` | Unit tests on hand-written delegates (running examples and the eight flaw patterns with repaired twins) |
| `hpc/` | Slurm job scripts for the UIT HPC cluster (H200) |

## Quick start

```bash
uv venv && uv pip install -e ".[dev]"
uv run pytest
```

The analysis core has no third-party dependencies. Decompilation (Gigahorse), data collection, baselines,
and experiment drivers are added on top of it.

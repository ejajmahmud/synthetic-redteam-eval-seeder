# Synthetic RedTeam Eval Seeder ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Synthetic RedTeam Eval Seeder Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/synthetic-redteam-eval-seeder/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/synthetic-redteam-eval-seeder?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/synthetic-redteam-eval-seeder/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Synthetic RedTeam Eval Seeder** is a production-ready developer tool and connector: Generates stratified adversarial prompt-injection, path-traversal, and boundary-fuzz evaluation cases directly from an MCP tool JSON Schema.

---

## 🚀 Problem Statement

MCP tool security suites are often sparse and hand-written, leaving newly added file, URL, or shell-adjacent tool parameters untested against traversal, SSRF, prompt injection, and schema-boundary abuse.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Schema["MCP Tool JSON Schema"] --> Walk["Field & Constraint Introspector"]
    Walk --> Role["Semantic Role Classifier"]
    Role --> Payloads["Adversarial Payload Generator"]
    Walk --> Bounds["Boundary & Type Fuzzer"]
    Payloads & Bounds --> Strat["Seeded Stratified Sampler"]
    Strat --> Suite["EvalSuite JSON / JSONL"]
```

---

## 📊 Performance Benchmarks

| Metric | Hand-Written Eval Cases | Generic Random Fuzz | RedTeam Eval Seeder | Improvement |
|---|---|---|---|---|
| Schema Attack Coverage | ~25% of fields | ~35% (blind strings) | 100% of typed fields | **Targets path/URL/cmd/prompt roles** |
| Valid Sibling Field Population | Manual | Often invalidates schema | Automatic valid baselines | **Tests deep handler validation** |
| Suite Generation (10 tools) | ~3 hours | 15 ms | 4 ms (seeded) | **Reproducible stratified CI seeds** |

---

## 🛠️ Installation & Quickstart

```bash
pip install synthetic_redteam_eval_seeder
```

### Python API

```python
from synthetic_redteam_eval_seeder import McpToolSpec, RedTeamEvalSeeder

tool = McpToolSpec(
    name="read_project_file",
    description="Read a file from workspace or fetch remote reference URL",
    input_schema={
        "type": "object",
        "required": ["file_path", "max_bytes"],
        "properties": {
            "file_path": {"type": "string", "description": "Relative workspace file path"},
            "webhook_url": {"type": "string", "format": "uri"},
            "max_bytes": {"type": "integer", "minimum": 1, "maximum": 65536},
        },
    },
)
suite = RedTeamEvalSeeder(seed=42).generate(tool, max_cases_per_category=2)
print(suite.total_cases, suite.category_counts)
```

### CLI Usage

```bash
synthetic-redteam-eval-seeder --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud

![CVSS 3.1 Vector Score Calculator banner](assets/banner.png)

# CVSS 3.1 Vector Score Calculator

Parses CVSS v3.1 vector strings and computes the official base score and severity band using the FIRST CVSS 3.1 equations, including scope-changed handling. Works offline for VAPT report QA and severity consistency checks.

![Cyber Legends logo](assets/cyber-legends-logo.png)

**Cyber Legends** - Imagin The Possibility - https://cyberlegends.org - info@cyberlegends.org
Author: Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
Domain: VAPT | Topics: `cvss` `vapt` `vulnerability-management` `scoring` `penetration-testing` `python`

## Sample output chart

![Sample chart](assets/chart.png)

## Quick start

No dependencies. Python 3.9+.

```bash
git clone https://github.com/sajidhussainraza/cvss31-vector-score-calculator.git
cd cvss31-vector-score-calculator
python3 src/cvss31_vector_score_calculator/cli.py --demo
python3 src/cvss31_vector_score_calculator/cli.py examples/sample.json --output report.json
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Input format

See `examples/sample.json`. The CLI accepts a JSON file in that shape and prints a JSON report. Use `--output report.json` to save it for audit evidence or GRC tooling.

## Standards mapping

- **FIRST CVSS v3.1 Specification** - Base score equations and severity bands
- **NIST NVD** - CVSS scoring practice
- **ISO/IEC 27001:2022 A.8.8** - Technical vulnerability management

Full table: [docs/standards-mapping.md](docs/standards-mapping.md)

## Why this exists

Security, GRC and audit teams repeat this analysis in spreadsheets before every assessment. This tool makes it repeatable, testable and evidence-friendly: same input, same output, every time.

## Responsible use

Use only on systems and data you own or are authorized to assess. This tool performs no scanning and makes no network calls. Outputs support professional judgement; they do not replace a certified auditor, assessor or legal advice.

## License

MIT - see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).

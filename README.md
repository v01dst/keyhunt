# keyhunt

Scan files and directory trees for leaked secrets — AWS keys, GitHub/GitLab
tokens, OpenAI/Anthropic keys, Google API keys, Slack tokens, private-key
headers, JWTs, bearer tokens, credential URLs and generic secret assignments.
Findings are **always masked** in output (first 4 chars + length only).
Pure Python stdlib.

```bash
keyhunt .                              # scan a tree (exit 1 on critical findings)
keyhunt src config.py --json
keyhunt . --exclude "*.md" --fail-on warning
```

```text
src/config.py:3:11 [critical] aws-access-key-id AKIA…LE (20 chars)
```

- Default skips `.git/`, `node_modules/`, venvs, binary files and files > 1 MB.
- Suppress a line with a trailing `# keyhunt:allow` comment.
- Exit codes: `0` clean (at/above threshold), `1` findings, `2` bad path.

```python
import keyhunt

findings = keyhunt.scan_tree(".")
findings = keyhunt.scan_text('password = "hunter2hunter"', path="x.py")
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT — see `LICENSE`.

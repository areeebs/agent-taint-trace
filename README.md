# Agent Taint Trace

Propagate untrusted-input labels through agent spans and flag sensitive sinks without an approval reference.

A security-oriented trace analyzer for exported JSON events. It propagates taint from web pages, email, documents, and skill content through parent-child span links, then flags tainted data reaching side-effecting tools without an approval reference. Missing parents and duplicate IDs are surfaced instead of silently ignored.

This is a small, explicit taint model over supplied traces—not a replacement for OpenTelemetry, runtime enforcement, or a full information-flow system.

## Install and run

Requires Python 3.11 or newer. The tool uses only the standard library.

~~~sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
agent-taint-audit examples/input.json
~~~

Run the regression suite:

~~~sh
python -m unittest discover -s tests -v
~~~

## Design constraints

This project is a local, deterministic analysis component. It does not call a model, contact a provider, or make changes to external systems. Findings are evidence for review, not a guarantee that an application is safe.

## References

- [OpenTelemetry Trace API](https://opentelemetry.io/docs/specs/otel/trace/api/)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)

## License

MIT. See LICENSE.

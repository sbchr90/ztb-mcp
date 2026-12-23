# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for security problems. Report them privately through GitHub: on the repository's **Security** tab, choose **Report a vulnerability**.

Examples of what counts:
- a secret or token reaching tool output or logs;
- a redaction gap;
- path injection through a tool parameter;
- a way to reach credential endpoints, or write endpoints that aren't enabled;
- a write that runs without the confirmation it should need, or with a preview that doesn't match what is sent.

If you find a real API key, token or tenant data committed anywhere in this repository, report it the same way. Never repeat the value in the report.

## Supported versions

Only the latest release gets fixes.

## Scope

This project talks to the Zscaler ZTB API on your behalf. It isn't an official Zscaler product. Report vulnerabilities in the ZTB service itself to Zscaler, not here.

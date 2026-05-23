# `services/compose_advisor.py`

Companion to `cis_advisor.py` — implements CIS Docker Benchmark v1.8.0
Chapter 5 ("Container Runtime Configuration") against docker-compose
YAML files. Each compose service is run through the same set of checks
(`_CHECKS` list) and any findings are accumulated into a flat list with
service name, rule citation, severity, and a concrete suggestion. The
analyzer is synchronous; `stream_compose_advisor` wraps it as an async
generator with the same `tool/type/file` event shape every other scanner
uses, so the orchestrator doesn't have to special-case it. We cover 16
rules including the highest-impact ones for container security: 5.5
(privileged), 5.4 (dangerous capabilities), 5.32 (docker socket
mount), 5.10/5.16/5.17/5.31 (host namespace sharing), 5.13 (read-only
root), 5.14 (no-new-privileges), 5.22/5.25 (seccomp/AppArmor). The
remaining Chapter 5 rules either need runtime introspection (which we
can't do statically) or are duplicates of features covered elsewhere.

## Algorithm — YAML walk + per-service rule application

There's no real algorithm in the textbook sense — this is structured
data inspection, but two implementation patterns are worth calling out.

### 1. Compose's dual-syntax volume parsing

Compose supports both a short form (`"./host:/container:ro"`) and a
long form (`{type: bind, source: ..., target: ...}`) for the same
concept. CIS 5.6 / 5.32 need the source path to make any decision, so
we normalize both shapes before checking:

```python
def _check_5_6_host_volumes(name, svc, findings):
    """Sensitive paths mounted from host, plus the special socket-mount check."""
    for vol in svc.get("volumes") or []:
        # Compose supports both string short-form and dict long-form.
        if isinstance(vol, dict):
            src, target = vol.get("source", ""), vol.get("target", "")
        elif isinstance(vol, str):
            parts = vol.split(":")
            src    = parts[0] if len(parts) >= 2 else ""
            target = parts[1] if len(parts) >= 2 else ""
        else:
            continue

        if not src.startswith("/"):
            continue  # named volume / relative path — skip
        ...
```

The same pattern recurs in `_parse_host_port`, `_check_5_4_capabilities`
(string vs list cap_add), `_check_no_new_privs` (string vs list
security_opt). The `_as_list` helper exists specifically to fold this
normalization into one place.

### 2. Check dispatch via a list

Each rule check is a function with the same signature
`(name, svc, findings) -> None`, and they're collected in a module-level
list:

```python
_CHECKS = [
    _check_5_5_privileged,
    _check_5_4_capabilities,
    _check_5_6_host_volumes,
    _check_5_7_ssh,
    _check_5_8_privileged_ports,
    _check_namespace_sharing,
    _check_resource_limits,
    _check_read_only,
    _check_no_new_privs,
    _check_seccomp_apparmor,
]
```

Then `analyze_compose` is just a double loop:

```python
for svc_name, svc in services.items():
    if not isinstance(svc, dict):
        continue
    for check in _CHECKS:
        check(svc_name, svc, findings)
```

**Why this shape.** Adding a new CIS check is one new function + one
line in `_CHECKS`, no orchestration changes. Each function is testable
in isolation. The list also doubles as a manifest — anyone reading
`_CHECKS` sees every rule we implement at a glance.

**Rule promotion to critical.** Some Chapter 5 rules are unambiguously
catastrophic — `5.5` privileged containers, `5.32` docker socket mount.
Those use `severity="critical"` directly in the Finding. Together with
the `_CRITICAL_CIS_RULES` set in `scoring.py`, these are guaranteed to
short-circuit the overall verdict to `POLICY_REJECTED` regardless of
how many low-severity findings exist alongside them.

This file is mostly data-driven rule application, not algorithmic — the
hard work is in *knowing what to check*, not how. The 100-word
description above plus the rule list cover the file end-to-end.

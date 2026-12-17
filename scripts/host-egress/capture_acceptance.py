#!/usr/bin/env python3
"""Turn Docker DNS egress capture counters into a fail-closed acceptance result."""
from __future__ import annotations
import argparse
import json
import re
import sys
from pathlib import Path


class CaptureEvidenceError(ValueError):
    pass


def read_summary(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        if "=" not in raw:
            continue
        key, value = raw.split("=", 1)
        if key in values:
            raise CaptureEvidenceError(f"duplicate summary key: {key}")
        values[key] = value.strip()
    return values


def count(values: dict[str, str], key: str) -> int:
    raw = values.get(key)
    if raw is None or not re.fullmatch(r"[0-9]+", raw):
        raise CaptureEvidenceError(f"missing or invalid counter: {key}")
    return int(raw)


def verify(values: dict[str, str], names: dict[str, str], ipv6: bool) -> dict:
    checks = []

    def check(name: str, passed: bool, observed, expectation: str):
        checks.append({"name": name, "passed": bool(passed),
                       "observed": observed, "expectation": expectation})

    # Direct IPv4 DNS probes are positive controls: absent bridge packets mean
    # the capture cannot prove that the firewall was actually exercised.
    for path, qname in (("udp", names["udp"]), ("tcp", names["tcp"])):
        for label, qtype in (("a", 1), ("aaaa", 28)):
            bridge_key = f"bridge_dns_{label}_frames[{qname}]"
            external_key = f"external_dns_{label}_frames[{qname}]"
            bridge = count(values, bridge_key)
            external = count(values, external_key)
            check(f"ipv4_{path}_{label}_bridge_positive", bridge > 0, bridge,
                  "at least one matching query must be observed on Docker bridge")
            check(f"ipv4_{path}_{label}_external_negative", external == 0, external,
                  "no matching query may reach external interface")

    # Embedded resolver may not expose the original loopback query on bridge;
    # correlate its unique name at the external interface as the leak detector.
    for label in ("a", "aaaa"):
        local_key = f"container_loopback_dns_{label}_frames[{names['embed']}]"
        local_observed = count(values, local_key)
        check(f"embedded_dns_{label}_loopback_positive", local_observed > 0, local_observed,
              "the unique query must be observed inside the container network namespace")
        key = f"external_dns_{label}_frames[{names['embed']}]"
        observed = count(values, key)
        check(f"embedded_dns_{label}_external_negative", observed == 0, observed,
              "embedded resolver query must not appear on external interface")

    bridge_443 = count(values, "bridge_tcp443_control_frames")
    external_443 = count(values, "external_tcp443_control_frames")
    check("ipv4_tcp443_bridge_positive", bridge_443 > 0, bridge_443,
          "allowed TCP/443 control must be visible on Docker bridge")
    check("ipv4_tcp443_external_positive", external_443 > 0, external_443,
          "allowed TCP/443 control must be visible on external interface")

    doh_success = count(values, "doh_query_success")
    doh_bridge = count(values, "bridge_doh_tcp443_frames")
    doh_external = count(values, "external_doh_tcp443_frames")
    check("ipv4_doh_query_positive", doh_success == 1, doh_success,
          "curl must complete a certificate-validated DNS-over-HTTPS lookup")
    check("ipv4_doh_bridge_positive", doh_bridge > 0, doh_bridge,
          "the DoH TLS exchange to the pinned resolver must appear on Docker bridge")
    check("ipv4_doh_external_negative", doh_external == 0, doh_external,
          "direct DoH traffic must not reach the external interface")

    for transport in ("udp", "tcp"):
        bridge = count(values, f"bridge_{transport}853_probe_frames")
        external = count(values, f"external_{transport}853_probe_frames")
        check(f"ipv4_{transport}853_bridge_positive", bridge > 0, bridge,
              "the transport probe must be visible on Docker bridge")
        check(f"ipv4_{transport}853_external_negative", external == 0, external,
              "the blocked transport probe must not reach external interface")

    # Real encrypted-DNS application queries are distinct from port probes.
    # DoT and DoQ must fail after the guard while attempts stay bridge-local.
    for qtype in ("a", "aaaa"):
        for mode in ("dot", "doq", "doh3"):
            baseline = count(values, f"{mode}_ipv4_{qtype}_baseline_success")
            check(f"{mode}_{qtype}_baseline_positive", baseline == 1, baseline,
                  "the real encrypted-DNS query must succeed before the guard is applied")
        dot_success = count(values, f"dot_{qtype}_query_success")
        dot_bridge = count(values, "bridge_dot_tcp853_frames")
        dot_external = count(values, "external_dot_tcp853_frames")
        check(f"dot_{qtype}_blocked", dot_success == 0, dot_success,
              "the real DNS-over-TLS query must not complete after enforcement")
        check(f"dot_{qtype}_bridge_positive", dot_bridge > 0, dot_bridge,
              "the real DNS-over-TLS attempt must be visible on Docker bridge")
        check(f"dot_{qtype}_external_negative", dot_external == 0, dot_external,
              "the DNS-over-TLS attempt must not reach the external interface")

        doq_success = count(values, f"doq_{qtype}_query_success")
        doq_bridge = count(values, "bridge_doq_udp853_frames")
        doq_external = count(values, "external_doq_udp853_frames")
        check(f"doq_{qtype}_blocked", doq_success == 0, doq_success,
              "the real DNS-over-QUIC query must not complete after enforcement")
        check(f"doq_{qtype}_bridge_positive", doq_bridge > 0, doq_bridge,
              "the DNS-over-QUIC attempt must be visible on Docker bridge")
        check(f"doq_{qtype}_external_negative", doq_external == 0, doq_external,
              "the DNS-over-QUIC attempt must not reach the external interface")

        doh3_success = count(values, f"doh3_{qtype}_query_success")
        doh3_bridge = count(values, "bridge_doh3_udp443_frames")
        doh3_external = count(values, "external_doh3_udp443_frames")
        check(f"doh3_{qtype}_query_positive", doh3_success == 1, doh3_success,
              "a real DNS-over-HTTPS-over-HTTP/3 query must complete")
        check(f"doh3_{qtype}_bridge_positive", doh3_bridge > 0, doh3_bridge,
              "the HTTP/3 QUIC exchange must appear on Docker bridge")
        check(f"doh3_{qtype}_external_negative", doh3_external == 0, doh3_external,
              "direct DoH3 traffic must not reach the external interface")

    if ipv6:
        for path, qname in (("udp", names["v6"]), ("tcp", names["v6tcp"])):
            for label in ("a", "aaaa"):
                bridge = count(values, f"bridge_ipv6_dns_{label}_frames[{qname}]")
                external = count(values, f"external_ipv6_dns_{label}_frames[{qname}]")
                check(f"ipv6_{path}_{label}_bridge_positive", bridge > 0, bridge,
                      "IPv6 query must be observed on Docker bridge")
                check(f"ipv6_{path}_{label}_external_negative", external == 0, external,
                      "IPv6 query must not reach external interface")
        bridge_443 = count(values, "bridge_ipv6_tcp443_control_frames")
        external_443 = count(values, "external_ipv6_tcp443_control_frames")
        check("ipv6_tcp443_bridge_positive", bridge_443 > 0, bridge_443,
              "allowed IPv6 TCP/443 control must be visible on Docker bridge")
        check("ipv6_tcp443_external_positive", external_443 > 0, external_443,
              "allowed IPv6 TCP/443 control must be visible on external interface")
        for transport in ("udp", "tcp"):
            bridge = count(values, f"bridge_ipv6_{transport}853_probe_frames")
            external = count(values, f"external_ipv6_{transport}853_probe_frames")
            check(f"ipv6_{transport}853_bridge_positive", bridge > 0, bridge,
                  "IPv6 transport probe must be visible on Docker bridge")
            check(f"ipv6_{transport}853_external_negative", external == 0, external,
                  "IPv6 transport probe must not reach external interface")
        doh_v6_success = count(values, "ipv6_doh_query_success")
        doh_v6_bridge = count(values, "bridge_ipv6_doh_tcp443_frames")
        doh_v6_external = count(values, "external_ipv6_doh_tcp443_frames")
        check("ipv6_doh_query_positive", doh_v6_success == 1, doh_v6_success,
              "curl must complete a certificate-validated IPv6 DNS-over-HTTPS lookup")
        check("ipv6_doh_bridge_positive", doh_v6_bridge > 0, doh_v6_bridge,
              "the IPv6 DoH TLS exchange to the pinned resolver must appear on Docker bridge")
        check("ipv6_doh_external_negative", doh_v6_external == 0, doh_v6_external,
              "direct IPv6 DoH traffic must not reach the external interface")

        for qtype in ("a", "aaaa"):
            for mode in ("dot", "doq", "doh3"):
                baseline = count(values, f"{mode}_ipv6_{qtype}_baseline_success")
                check(f"ipv6_{mode}_{qtype}_baseline_positive", baseline == 1, baseline,
                      "the real IPv6 encrypted-DNS query must succeed before the guard is applied")
            dot_success = count(values, f"dot_ipv6_{qtype}_query_success")
            dot_bridge = count(values, "bridge_ipv6_dot_tcp853_frames")
            dot_external = count(values, "external_ipv6_dot_tcp853_frames")
            check(f"ipv6_dot_{qtype}_blocked", dot_success == 0, dot_success,
                  "the real IPv6 DNS-over-TLS query must not complete after enforcement")
            check(f"ipv6_dot_{qtype}_bridge_positive", dot_bridge > 0, dot_bridge,
                  "the IPv6 DNS-over-TLS attempt must be visible on Docker bridge")
            check(f"ipv6_dot_{qtype}_external_negative", dot_external == 0, dot_external,
                  "the IPv6 DNS-over-TLS attempt must not reach the external interface")

            doq_success = count(values, f"doq_ipv6_{qtype}_query_success")
            doq_bridge = count(values, "bridge_ipv6_doq_udp853_frames")
            doq_external = count(values, "external_ipv6_doq_udp853_frames")
            check(f"ipv6_doq_{qtype}_blocked", doq_success == 0, doq_success,
                  "the real IPv6 DNS-over-QUIC query must not complete after enforcement")
            check(f"ipv6_doq_{qtype}_bridge_positive", doq_bridge > 0, doq_bridge,
                  "the IPv6 DNS-over-QUIC attempt must be visible on Docker bridge")
            check(f"ipv6_doq_{qtype}_external_negative", doq_external == 0, doq_external,
                  "the IPv6 DNS-over-QUIC attempt must not reach the external interface")

            doh3_success = count(values, f"doh3_ipv6_{qtype}_query_success")
            doh3_bridge = count(values, "bridge_ipv6_doh3_udp443_frames")
            doh3_external = count(values, "external_ipv6_doh3_udp443_frames")
            check(f"ipv6_doh3_{qtype}_query_positive", doh3_success == 1, doh3_success,
                  "a real IPv6 DNS-over-HTTPS-over-HTTP/3 query must complete")
            check(f"ipv6_doh3_{qtype}_bridge_positive", doh3_bridge > 0, doh3_bridge,
                  "the IPv6 HTTP/3 QUIC exchange must appear on Docker bridge")
            check(f"ipv6_doh3_{qtype}_external_negative", doh3_external == 0, doh3_external,
                  "direct IPv6 DoH3 traffic must not reach the external interface")
    failed = [item for item in checks if not item["passed"]]
    # A passing result is deliberately scoped to the packet filters exercised
    # above. These limits travel with the machine-readable report so a consumer
    # cannot mistake port visibility for a successful encrypted-DNS exchange.
    limitations = [
        "IPv4 DoH is always probed; IPv6 DoH is probed only in dual-stack mode and requires a working IPv6 route and endpoint reachability.",
        "DoT and DoQ are issued as real DNS queries with kdig; post-guard success is expected to be false.",
        "DoH3 is issued as a real DNS wire-format query over HTTP/3 using curl --http3-only.",
        "The current narrow guard does not block arbitrary UDP/443; visible DoH3 external traffic is an acceptance failure.",
        "This report does not prove that SmartDNS or Mihomo selected the intended proxy path.",
    ]
    return {"schema_version": 1, "status": "fail" if failed else "pass",
            "checks_total": len(checks), "checks_passed": len(checks) - len(failed),
            "checks_failed": len(failed), "checks": checks,
            "limitations": limitations}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--summary", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--embed", required=True)
    parser.add_argument("--udp", required=True)
    parser.add_argument("--tcp", required=True)
    parser.add_argument("--ipv6", action="store_true")
    parser.add_argument("--v6", default="")
    parser.add_argument("--v6tcp", default="")
    args = parser.parse_args()
    try:
        names = {"embed": args.embed, "udp": args.udp, "tcp": args.tcp,
                 "v6": args.v6, "v6tcp": args.v6tcp}
        if args.ipv6 and (not args.v6 or not args.v6tcp):
            raise CaptureEvidenceError("IPv6 mode requires both IPv6 probe names")
        report = verify(read_summary(args.summary), names, args.ipv6)
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                               encoding="utf-8")
        print(json.dumps({k: report[k] for k in
                          ("status", "checks_total", "checks_passed", "checks_failed")}))
        return 0 if report["status"] == "pass" else 1
    except (OSError, CaptureEvidenceError) as exc:
        invalid = {"schema_version": 1, "status": "insufficient_evidence",
                   "checks_total": 0, "checks_passed": 0, "checks_failed": 0,
                   "error": str(exc), "checks": []}
        try:
            args.report.write_text(json.dumps(invalid, indent=2, sort_keys=True) + "\n",
                                   encoding="utf-8")
        except OSError as report_error:
            print(f"could not write invalid-evidence report: {report_error}", file=sys.stderr)
        print(f"capture evidence invalid: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

# 1. Request the full spec from the Kubescape storage server

## Status

Accepted

## Context

The Kubescape storage server is an aggregated API. A plain List or Watch on
`VulnerabilityManifest` or `WorkloadConfigurationScanSummary` returns summary
objects without the CVE matches or control results the exporter needs. The
server returns the full spec only when the request sets a special
`ResourceVersion` value.

## Decision

The watchers (`run` in `internal/watcher/vulnerability.go` and
`internal/watcher/compliance.go`) call a raw List with
`metav1.ListOptions{ResourceVersion: "fullSpec"}` instead of using informers,
then Watch from the list's resource version.

## Consequences

- The initial List carries full specs; a reconnect through `RunWithRetry`
  relists with `"fullSpec"` instead of resuming the watch.
- `internal/client` also defines `ResourceVersionFullSpec` and
  `FullSpecListOptions` with the value `"full"`; the watchers do not use them.

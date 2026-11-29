package store

import "time"

type CVE struct {
	ID             string
	Severity       string
	Description    string
	FixState       string
	FixVersions    []string
	CVSSScore      float64
	PackageName    string
	PackageVersion string
	PackageType    string
}

type ImageData struct {
	Name      string
	Tag       string
	CVEs      []CVE
	UpdatedAt time.Time
}

type WorkloadKey struct {
	Namespace    string
	WorkloadKind string
	WorkloadName string
	Container    string
}

type WorkloadData struct {
	Key       WorkloadKey
	ImageTag  string
	CVEs      []CVE
	UpdatedAt time.Time
}

type ComplianceControl struct {
	ID       string
	Name     string
	Severity string
	Status   string
}

type ComplianceData struct {
	Key       WorkloadKey
	Controls  []ComplianceControl
	UpdatedAt time.Time
}

type SeverityCounts struct {
	Severity string
	Fixable  bool
	Count    int
}

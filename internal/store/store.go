package store

import (
	"sync"
	"sync/atomic"
)

type Store struct {
	mu         sync.RWMutex
	images     map[string]*ImageData
	workloads  map[WorkloadKey]*WorkloadData
	compliance map[WorkloadKey]*ComplianceData

	vulnReady       atomic.Bool
	complianceReady atomic.Bool
}

func New() *Store {
	return &Store{
		images:     make(map[string]*ImageData),
		workloads:  make(map[WorkloadKey]*WorkloadData),
		compliance: make(map[WorkloadKey]*ComplianceData),
	}
}

func (s *Store) UpdateImage(manifestName string, data *ImageData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.images[manifestName] = data
}

func (s *Store) DeleteImage(manifestName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.images, manifestName)
}

func (s *Store) UpdateWorkload(key WorkloadKey, data *WorkloadData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.workloads[key] = data
}

func (s *Store) DeleteWorkload(key WorkloadKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.workloads, key)
}

func (s *Store) UpdateCompliance(key WorkloadKey, data *ComplianceData) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.compliance[key] = data
}

func (s *Store) DeleteCompliance(key WorkloadKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.compliance, key)
}

func (s *Store) GetAllImages() map[string]*ImageData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]*ImageData, len(s.images))
	for k, v := range s.images {
		cp := *v
		cp.CVEs = make([]CVE, len(v.CVEs))
		copy(cp.CVEs, v.CVEs)
		out[k] = &cp
	}
	return out
}

func (s *Store) GetAllWorkloads() map[WorkloadKey]*WorkloadData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[WorkloadKey]*WorkloadData, len(s.workloads))
	for k, v := range s.workloads {
		cp := *v
		cp.CVEs = make([]CVE, len(v.CVEs))
		copy(cp.CVEs, v.CVEs)
		out[k] = &cp
	}
	return out
}

func (s *Store) GetAllCompliance() map[WorkloadKey]*ComplianceData {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[WorkloadKey]*ComplianceData, len(s.compliance))
	for k, v := range s.compliance {
		cp := *v
		cp.Controls = make([]ComplianceControl, len(v.Controls))
		copy(cp.Controls, v.Controls)
		out[k] = &cp
	}
	return out
}

func (s *Store) SetVulnReady() {
	s.vulnReady.Store(true)
}

func (s *Store) SetComplianceReady() {
	s.complianceReady.Store(true)
}

func (s *Store) IsReady() bool {
	return s.vulnReady.Load() && s.complianceReady.Load()
}

'use strict';
// Read-only dataset loaders with SHA-256 provenance for packaged consumption.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', 'data');

function loadJsonDataset(filename) {
  const filePath = path.join(DATA_DIR, filename);
  const raw = fs.readFileSync(filePath, 'utf8');
  const data = JSON.parse(raw);
  const sha256 = crypto.createHash('sha256').update(raw).digest('hex');
  return {
    name: data.name ?? data.suite ?? filename,
    version: data.version ?? null,
    count: Array.isArray(data.cases) ? data.cases.length : 0,
    sha256,
    cases: data.cases ?? [],
    data,
  };
}

const loadTextCases = () => loadJsonDataset('test-cases.json');
const loadAgentCases = () => loadJsonDataset('agent-cases.json');
const loadDepsCases = () => loadJsonDataset('deps-cases.json');
const loadAdversarialMonitorCases = () => loadJsonDataset('adversarial-monitor-cases.json');
const loadPrivacyCases = () => loadJsonDataset('privacy-cases.json');
const loadIncidentCases = () => loadJsonDataset('incident-cases.json');
const loadEvidenceLedger = () => loadJsonDataset('evidence-ledger.json');

module.exports = {
  loadJsonDataset,
  loadTextCases,
  loadAgentCases,
  loadDepsCases,
  loadAdversarialMonitorCases,
  loadPrivacyCases,
  loadIncidentCases,
  loadEvidenceLedger,
};
